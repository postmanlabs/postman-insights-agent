package daemonset

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/akitasoftware/akita-libs/akid"
	"github.com/postmanlabs/postman-insights-agent/printer"
	"github.com/postmanlabs/postman-insights-agent/rest"
	"github.com/postmanlabs/postman-insights-agent/version"
	"k8s.io/apimachinery/pkg/types"
)

// sendTelemetry sends telemetry data for the Daemonset.
// It logs the current time when telemetry is being sent and creates a context with a timeout.
// The telemetry data is sent using the FrontClient's PostDaemonsetAgentTelemetry method.
// If there is an error during the process, it logs the error.
func (d *Daemonset) sendTelemetry() {
	printer.Debugf("Sending telemetry, time: %s\n", time.Now().UTC())

	ctx, cancel := context.WithTimeout(context.Background(), apiContextTimeout)
	defer cancel()

	d.Coverage.EvictTerminalTargets(terminalRetention(d.TelemetryInterval))
	snapshot := d.Coverage.Snapshot()

	// rest.DaemonsetTelemetryRequest keeps its fields opaque to DaemonSet
	// implementation types, so CoverageStage keys are stringified here.
	stageCounts := make(map[string]int, len(snapshot.StageCounts))
	for stage, count := range snapshot.StageCounts {
		stageCounts[string(stage)] = count
	}

	// Degraded reflects problems the agent already knows about from the prior
	// interval: last heartbeat failed to deliver, or the coverage tracker is
	// dropping targets at capacity. "failed" is not reachable from here -- a
	// process that failed outright would not be sending this heartbeat at
	// all; that case is what heartbeat staleness (derived backend-side from
	// heartbeat age) exists to catch instead.
	wantState := rest.AgentStateHealthy
	if d.lastTelemetryFailed || snapshot.TruncatedTargets > 0 {
		wantState = rest.AgentStateDegraded
	}
	if wantState != d.agentState {
		d.agentState = wantState
		d.agentStateSince = time.Now().UTC()
	}
	agentStateSince := d.agentStateSince

	// reading it here, so that mode does not change during a single window
	verboseTelemetry := d.verboseTelemetry.Load()

	// The counter map accumulated since the last flush rides along as
	// Events on this same heartbeat POST, instead of one HTTP request per
	// (event, target) pair -- 40 pods x ~6 events used to mean ~240 requests
	// per interval. drainTelemetryEvents resets the window unconditionally
	// (see its own comment), so a delivery failure below still drops exactly
	// one window's counters rather than silently growing the buffer forever.
	events := d.drainTelemetryEvents(time.Now().UTC(), verboseTelemetry)

	reqPayload := rest.DaemonsetTelemetryRequest{
		Type:              rest.TelemetryTypeSnapshot,
		Event:             "agent_heartbeat",
		AgentID:           snapshot.AgentID,
		Sequence:          atomic.AddUint64(&d.telemetrySequence, 1),
		SchemaVersion:     "v1",
		KubernetesCluster: d.ClusterName,
		UserID:            d.InsightsUserID,
		TeamID:            d.InsightsTeamID,
		AgentVersion:      version.ReleaseVersion().String(),
		GitVersion:        version.GitVersion(),
		AgentState:        d.agentState,
		AgentStateSince:   &agentStateSince,
		TruncatedTargets:  snapshot.TruncatedTargets,
		Events:            events,
	}

	// Targets and StageCounts carry pod identity, so they are only sent once
	// the backend has switched this team to verbose.
	if verboseTelemetry {
		reqPayload.Targets = snapshot.Targets
		reqPayload.StageCounts = stageCounts
	}

	resp, err := d.FrontClient.PostDaemonsetAgentTelemetry(ctx, reqPayload)
	d.lastTelemetryFailed = err != nil
	if err != nil {
		printer.Errorf("Failed to send telemetry: %v\n", err)
		return
	}
	d.verboseTelemetry.Store(resp.Telemetry.Verbose)
}

// verboseOnlyTelemetryEvents are the pod lifecycle events: they describe a
// target's journey through onboarding rather than counting drops, so they are
// only sent when the backend has switched this team to verbose. Every other
// counter, including apidump_start_failed, is always sent.
//
// Sources: coverageEventName in coverage.go, and the reportTelemetryEvent
// calls in apidump/apidump.go. A new lifecycle event added there belongs here.
var verboseOnlyTelemetryEvents = map[string]struct{}{
	"pod_discovered":            {},
	"discovery_filter_passed":   {},
	"discovery_filter_rejected": {},
	"pod_configured":            {},
	"pod_configuration_failed":  {},
	"pod_stopped":               {},
	"pod_failed":                {},
	"host_network_skipped":      {},

	"service_resolution_started": {},
	"service_resolved":           {},
	"apidump_started":            {},
	"capture_started":            {},
}

func (d *Daemonset) recordTelemetryEvent(targetID, event string) {
	d.recordTelemetryCount(targetID, event, 1)
}

// recordTelemetryCount adds an interval delta without requiring one callback
// invocation per observed packet or message.
func (d *Daemonset) recordTelemetryCount(targetID, event string, count uint64) {
	// Disabled telemetry never logs or sends these counters, and shutdown
	// returns without draining them, so recording would only grow memory.
	if !d.telemetryEnabled || event == "" || count == 0 {
		return
	}
	d.telemetryEventsMu.Lock()
	defer d.telemetryEventsMu.Unlock()
	if d.telemetryEvents == nil {
		d.telemetryEvents = make(map[string]map[string]uint64)
	}
	if d.telemetryEvents[event] == nil {
		d.telemetryEvents[event] = make(map[string]uint64)
	}
	d.telemetryEvents[event][targetID] += count
}

// drainTelemetryEvents empties the in-memory counter buffer accumulated
// since the last flush and returns it as inline batch events for a
// caller to attach to whatever single request it is about to send (the
// periodic heartbeat, or the terminal agent_stopped event). The window is
// reset unconditionally, before the caller's POST is even attempted: gating
// the reset on a successful send would let the counter window silently
// extend across failures, and any counter describing delivery could then
// only ever be recorded when delivery worked -- unable to report the
// failure it exists to report. A dropped window is visible via the sequence
// gap; a silently merged one is not visible at all.
func (d *Daemonset) drainTelemetryEvents(windowEnd time.Time, verboseTelemetry bool) []rest.DaemonsetTelemetryRequest {
	d.telemetryEventsMu.Lock()
	pending := d.telemetryEvents
	windowStart := d.telemetryWindowStart
	d.telemetryEvents = make(map[string]map[string]uint64)
	d.telemetryWindowStart = windowEnd
	d.telemetryEventsMu.Unlock()

	var events []rest.DaemonsetTelemetryRequest
	for event, targets := range pending {
		if _, verboseOnly := verboseOnlyTelemetryEvents[event]; verboseOnly && !verboseTelemetry {
			continue
		}
		for targetID, count := range targets {
			// Best-effort as of drain time, not as of when each increment
			// happened: a target discovered mid-window resolves its service
			// partway through, so a window's total can end up attributed to
			// a service the target settled on only near the end of it. That
			// is the same imprecision StageCounts already has (a
			// point-in-time gauge, not a per-increment attribution), and
			// resolving it exactly would mean stamping identity on every
			// single recordTelemetryEvent call instead of once per window.
			serviceID, userID, teamID := d.Coverage.TargetIdentity(targetID)
			events = append(events, rest.DaemonsetTelemetryRequest{
				Type:        rest.TelemetryTypeEvents,
				Event:       event,
				TargetID:    targetID,
				ServiceID:   serviceID,
				UserID:      userID,
				TeamID:      teamID,
				Count:       count,
				CounterType: rest.CounterTypeIntervalDelta,
				WindowStart: &windowStart,
				WindowEnd:   &windowEnd,
			})
		}
	}
	return events
}

// dumpPodsApiDumpProcessState logs the current state of active pods.
// It prints a formatted table with the pod name, service ID, and current state for each pod.
func (d *Daemonset) dumpPodsApiDumpProcessState() {
	logf := printer.Infof

	const hrBr = "================================================================================" +
		"===========================================================================================\n"

	logf("Dumping pods api dump process state, time: %s\n", time.Now().UTC())

	logf(hrBr)
	logf(" %-30v%-30v%-10v%-40v%-70v\n", "serviceID", "currentState", "reproMode", "podUID", "podName")
	logf(hrBr)

	d.PodArgsByNameMap.Range(func(k, v interface{}) bool {
		podUID := k.(types.UID)
		podArgs := v.(*PodArgs)
		logf(" %-30v%-30v%-10v%-40v%-70v\n",
			d.loggedServiceID(podUID, podArgs),
			podArgs.PodTrafficMonitorState,
			podArgs.ReproMode,
			podUID,
			podArgs.PodName,
		)
		return true
	})
	logf(hrBr)
}

// loggedServiceID is the service ID to print for a monitored pod. It can come
// from two places:
//   - podArgs.InsightsProjectID: set only when POSTMAN_INSIGHTS_PROJECT_ID is.
//   - the coverage tracker: the backend-resolved ID, the only source in
//     discovery and workspace-id mode (where InsightsProjectID stays unset).
func (d *Daemonset) loggedServiceID(podUID types.UID, podArgs *PodArgs) string {
	configured := akid.String(podArgs.InsightsProjectID)
	if d.Coverage == nil {
		return configured
	}
	resolved, _, _ := d.Coverage.TargetIdentity(string(podUID))
	if resolved == "" || resolved == akid.String(akid.ServiceID{}) {
		return configured
	}
	return resolved
}
