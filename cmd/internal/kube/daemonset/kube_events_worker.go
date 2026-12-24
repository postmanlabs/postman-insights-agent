package daemonset

import (
	"encoding/json"
	"fmt"
	stdmaps "maps"
	"slices"
	"strconv"
	"sync"

	"github.com/akitasoftware/akita-libs/akid"
	"github.com/akitasoftware/go-utils/maps"
	"github.com/google/uuid"
	"github.com/pkg/errors"
	"github.com/postmanlabs/postman-insights-agent/apispec"
	"github.com/postmanlabs/postman-insights-agent/deployment"
	"github.com/postmanlabs/postman-insights-agent/printer"
	"github.com/spf13/viper"
	coreV1 "k8s.io/api/core/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
)

type baseEnvVarsError struct {
	podName      string
	missingAttrs []string
}

type allRequiredEnvVarsAbsentError struct {
	baseEnvVarsError
}

func (e *allRequiredEnvVarsAbsentError) Error() string {
	errMsg := fmt.Sprintf("All required environment variables are absent. "+
		"PodName: %s Missing env vars: %v\n", e.podName, e.missingAttrs)
	return errMsg
}

type requiredEnvVarMissingError struct {
	baseEnvVarsError
}

func (e *requiredEnvVarMissingError) Error() string {
	errMsg := fmt.Sprintf("One or more required environment variables are missing. "+
		"PodName: %s Missing env vars: %v\n", e.podName, e.missingAttrs)
	return errMsg
}

type requiredContainerConfig struct {
	projectID   string
	apiKey      string
	workspaceID string
	systemEnv   string
}

type containerConfig struct {
	requiredContainerConfig requiredContainerConfig
	disableReproMode        string
	dropNginxTraffic        string
	agentRateLimit          string
	alwaysCapturePayloads   string
	serviceName             string // POSTMAN_INSIGHTS_SERVICE_NAME (per-pod override for discovery mode)
}

// containerValidationResult holds the result of validating a container's required config.
// Used to pick the "best" container in a pod (most valid attrs) and to report errors.
type containerValidationResult struct {
	ValidAttrCount   int      // number of valid required attributes (for selection)
	MissingAttrs     []string // env var names that are required but missing
	ValidationErrors []string // e.g. "X must be a valid UUID"
}

func (r containerValidationResult) hasValidationErrors() bool {
	return len(r.ValidationErrors) > 0
}

func (r containerValidationResult) hasMissingAttrs() bool {
	return len(r.MissingAttrs) > 0
}

func (r containerValidationResult) hasNoAttrsSet() bool {
	return r.ValidAttrCount == 0
}

type podEventType int

const (
	podAdded podEventType = iota
	podModified
	podDeleted
)

type podEvent struct {
	eventType podEventType
	pod       coreV1.Pod
}

type podEventDispatcher struct {
	queue    workqueue.Interface
	stopOnce sync.Once
	wg       sync.WaitGroup
}

func newPodEventDispatcher() *podEventDispatcher {
	return &podEventDispatcher{queue: workqueue.New()}
}

func (p *podEventDispatcher) start(d *Daemonset) {
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		for {
			item, shutdown := p.queue.Get()
			if shutdown {
				return
			}

			event, ok := item.(*podEvent)
			if ok {
				switch event.eventType {
				case podAdded:
					d.handlePodAddEvent(event.pod)
				case podModified:
					d.handlePodModifyEvent(event.pod)
				case podDeleted:
					d.handlePodDeleteEvent(event.pod)
				}
			}
			p.queue.Done(item)
		}
	}()
}

func (p *podEventDispatcher) enqueue(event *podEvent) {
	p.queue.Add(event)
}

func (p *podEventDispatcher) stop() {
	p.stopOnce.Do(func() {
		p.queue.ShutDownWithDrain()
		p.wg.Wait()
	})
}

// registerPodEventHandlers connects pod lifecycle events from the shared
// informer to the daemonset's existing lifecycle handlers.
func (d *Daemonset) registerPodEventHandlers(done <-chan struct{}) error {
	if d.KubeClient.PodInformer == nil {
		return errors.New("pod informer is not initialized")
	}

	d.podEventDispatcher = newPodEventDispatcher()
	d.podEventDispatcher.start(d)
	dispatcher := d.podEventDispatcher
	go func() {
		<-done
		dispatcher.stop()
	}()

	_, err := d.KubeClient.PodInformer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj interface{}) {
			pod, ok := obj.(*coreV1.Pod)
			if !ok {
				printer.Errorf("Got unexpected pod add event object: %T\n", obj)
				return
			}
			logPodInformerEvent("podAdded", pod)
			dispatcher.enqueue(&podEvent{eventType: podAdded, pod: *pod.DeepCopy()})
		},
		UpdateFunc: func(_, newObj interface{}) {
			pod, ok := newObj.(*coreV1.Pod)
			if !ok {
				printer.Errorf("Got unexpected pod update event object: %T\n", newObj)
				return
			}
			logPodInformerEvent("podModified", pod)
			dispatcher.enqueue(&podEvent{eventType: podModified, pod: *pod.DeepCopy()})
		},
		DeleteFunc: func(obj interface{}) {
			pod, ok := podFromDeleteEvent(obj)
			if !ok {
				printer.Errorf("Got unexpected pod delete event object: %T\n", obj)
				return
			}
			logPodInformerEvent("podDeleted", pod)
			dispatcher.enqueue(&podEvent{eventType: podDeleted, pod: *pod.DeepCopy()})
		},
	})
	if err != nil {
		d.stopPodEventDispatcher()
	}
	return err
}

func logPodInformerEvent(eventType string, pod *coreV1.Pod) {
	printer.Debugf(
		"informer event=%s namespace=%s name=%s uid=%s phase=%s resourceVersion=%s\n",
		eventType,
		pod.Namespace,
		pod.Name,
		pod.UID,
		pod.Status.Phase,
		pod.ResourceVersion,
	)
}

func (d *Daemonset) stopPodEventDispatcher() {
	if d.podEventDispatcher != nil {
		d.podEventDispatcher.stop()
		d.podEventDispatcher = nil
	}
}

func podFromDeleteEvent(obj interface{}) (*coreV1.Pod, bool) {
	switch event := obj.(type) {
	case *coreV1.Pod:
		return event, true
	case cache.DeletedFinalStateUnknown:
		pod, ok := event.Obj.(*coreV1.Pod)
		return pod, ok
	case *cache.DeletedFinalStateUnknown:
		pod, ok := event.Obj.(*coreV1.Pod)
		return pod, ok
	default:
		return nil, false
	}
}

// handlePodAddEvent handles the event when a pod is added to the Kubernetes cluster.
// It performs the following steps:
// 1. Check if the pod does not have the agent sidecar container.
// 2. In discovery mode, apply pod filter; skip if the pod doesn't pass.
// 3. Adds the pod arguments to a map and change state to PodPending.
func (d *Daemonset) handlePodAddEvent(pod coreV1.Pod) {
	// Informer handler registration replays objects already in the cache. Do not
	// recreate state for pods reconciled before the handlers were registered.
	if _, loaded := d.PodArgsByNameMap.Load(pod.UID); loaded {
		return
	}
	if podHasFinished(pod) {
		return
	}

	// Filter out pods that do not have the agent sidecar container
	podsWithoutAgentSidecar, err := d.KubeClient.FilterPodsByContainerImage([]coreV1.Pod{pod}, agentImage, true)
	if err != nil {
		printer.Errorf("Failed to filter pod by container image: %v\n", err)
		return
	}
	if len(podsWithoutAgentSidecar) == 0 {
		// Deliberately not entered into the coverage tracker at all, not even
		// as pod_discovered. A pod carrying the agent sidecar is that
		// sidecar's target, not this daemonset's, so it does not belong in
		// this funnel -- and running the agent alongside sidecar-injected
		// deployments is supported (see docs/discovery-mode.md), so these are
		// not hypothetical. Observing them here would strand them at
		// pod_discovered forever: they never reach PodArgsByNameMap, so
		// handlePodDeleteEvent cannot mark them terminal, and a non-terminal
		// target is never evicted -- each one would hold a maxTargets slot for
		// the life of the process.
		printer.Infof("Pod already has agent sidecar container, skipping, podUID: %s\n", pod.UID)
		return
	}

	d.observeCoverage(pod, CoveragePodDiscovered, "", "")

	// In discovery mode, apply pod filter before adding to the map.
	if d.DiscoveryMode && d.PodFilter != nil {
		result := d.PodFilter.Evaluate(pod)
		if !result.ShouldCapture {
			d.observeCoverage(pod, CoverageDiscoveryFilterRejected, result.Reason, "")
			printer.Debugf("Pod %s/%s skipped by discovery filter: %s\n", pod.Namespace, pod.Name, result.Reason)
			return
		}
		d.observeCoverage(pod, CoverageDiscoveryFilterPassed, "passed_filters", result.ServiceName)
		printer.Debugf("Pod %s/%s passed discovery filter, service: %s\n", pod.Namespace, pod.Name, result.ServiceName)
	}

	// Empty podArgs object for PodPending state
	args := NewPodArgs(pod.Name)
	printer.Debugf("Pod is in pending state. Adding it to the map, pod name: %s\n", pod.Name)

	err = d.addPodArgsToMap(pod.UID, args, PodPending)
	if err != nil {
		// Another Add callback may have won the LoadOrStore race.
		if _, loaded := d.PodArgsByNameMap.Load(pod.UID); loaded {
			return
		}
		printer.Errorf("Failed to add pod args to map, pod name: %s, error: %v\n", pod.Name, err)
		return
	}

	// A pod can already be Running when its initial Add event is delivered.
	// There may be no later status transition to trigger Modify.
	if pod.Status.Phase == coreV1.PodRunning {
		d.handlePodModifyEvent(pod)
	}
}

// handlePodDeleteEvent handles the deletion event of a pod.
// It performs the following actions:
// 1. Retrieves the pod arguments from the internal map using the pod UID.
// 2. Changes the pod traffic monitor state to PodSucceeded/PodFailed/PodTerminated.
// 3. Stops the API dump process for the pod.
func (d *Daemonset) handlePodDeleteEvent(pod coreV1.Pod) {
	// Check if we are interested in the pod
	podArgs, err := d.getPodArgsFromMap(pod.UID)
	if err != nil {
		printer.Debugf("Failed to get podArgs for pod UID %s: %v\n", pod.UID, err)
		return
	}

	var podStatus PodTrafficMonitorState
	switch pod.Status.Phase {
	case coreV1.PodSucceeded:
		podStatus = PodSucceeded
		d.observeCoverage(pod, CoveragePodStopped, "succeeded", "")
	case coreV1.PodFailed:
		podStatus = PodFailed
		d.observeCoverage(pod, CoveragePodFailed, "pod_phase_failed", "")
	default:
		printer.Errorf("Pod status is in unknown state, pod name: %s, status: %s\n", podArgs.PodName, pod.Status.Phase)
		podStatus = PodTerminated
		d.observeCoverage(pod, CoveragePodStopped, "terminated", "")
	}

	err = podArgs.changePodTrafficMonitorState(podStatus, TrafficMonitoringRunning)
	if err != nil {
		printer.Errorf("Failed to change pod state, pod name: %s, from: %s to: %s, error: %v\n",
			podArgs.PodName, podArgs.PodTrafficMonitorState, podStatus, err)
		return
	}

	err = d.SignalApiDumpProcessToStop(pod.UID, errors.Errorf("got pod delete event, pod: %s", podArgs.PodName))
	if err != nil {
		printer.Errorf("Failed to stop api dump process, pod name: %s, error: %v\n", podArgs.PodName, err)
	}
}

// handlePodModifyEvent handles the modification event of a pod.
// It performs the following actions:
// 1. Retrieves the pod arguments from the internal map using the pod UID.
// 2. Changes the pod traffic monitor state to PodRunning if the pod status is running.
// 3. Inspects the pod for required environment variables.
// 4. Starts the API dump process for the pod.
func (d *Daemonset) handlePodModifyEvent(pod coreV1.Pod) {
	// Check if we are interested in the pod
	podArgs, err := d.getPodArgsFromMap(pod.UID)
	if err != nil {
		printer.Debugf("Failed to get podArgs for pod UID %s: %v\n", pod.UID, err)
		return
	}

	// Check if the pods status is running
	if podReadyToConfigure(pod) && podArgs.PodTrafficMonitorState == PodPending {
		printer.Debugf("Pod is running, starting api dump process, pod name: %s\n", podArgs.PodName)
		err := d.inspectPodForEnvVars(pod, podArgs)
		if err != nil {
			d.observeCoverage(pod, CoveragePodConfigurationFailed, "configuration_error", "")
			d.observeCoverageError(pod, err)
			switch e := err.(type) {
			case *allRequiredEnvVarsAbsentError:
				printer.Debugf("%s", e.Error())
			case *requiredEnvVarMissingError:
				printer.Errorf("%s", e.Error())
			default:
				printer.Errorf("Failed to inspect pod for env vars, pod name: %s, error: %v\n", pod.Name, err)
			}

			// remove pod from map if required env vars are missing
			d.PodArgsByNameMap.Delete(pod.UID)
			return
		}
		d.observeCoverage(pod, CoveragePodConfigured, "configured", "")
		if d.Coverage != nil {
			d.Coverage.SetProjectInfo(string(pod.UID), akid.String(podArgs.InsightsProjectID), podArgs.WorkspaceID)
		}

		err = podArgs.changePodTrafficMonitorState(PodRunning, PodPending)
		if err != nil {
			printer.Errorf("Failed to change pod state, pod name: %s, from: %s to: %s, error: %v\n",
				podArgs.PodName, podArgs.PodTrafficMonitorState, PodRunning, err)
			return
		}

		// Start monitoring the pod
		err = d.StartApiDumpProcess(pod.UID)
		if err != nil {
			// See the identical comment at StartProcessInExistingPods's call
			// site: this is a local bookkeeping failure before the capture
			// goroutine launches, not a transient step towards capturing.
			d.observeCoverage(pod, CoveragePodFailed, "apidump_start_failed", "")
			printer.Errorf("Failed to start api dump process, pod name: %s, error: %v\n", podArgs.PodName, err)
			return
		}
	}
}

// podHasFinished reports whether all of the pod's containers have exited for
// good, so it will not produce traffic.
func podHasFinished(pod coreV1.Pod) bool {
	return pod.Status.Phase == coreV1.PodSucceeded || pod.Status.Phase == coreV1.PodFailed
}

// podReadyToConfigure reports whether every container has started, so that
// none of their env vars is missed.
func podReadyToConfigure(pod coreV1.Pod) bool {
	return pod.Status.Phase == coreV1.PodRunning
}

// inspectPodForEnvVars reads the POSTMAN_INSIGHTS_* environment variables of
// every container in the pod through the CRI, and configures podArgs from them
// with configurePod.
func (d *Daemonset) inspectPodForEnvVars(pod coreV1.Pod, podArgs *PodArgs) error {
	podArgs.HostNetwork = pod.Spec.HostNetwork

	// Get the UUIDs of all containers in the pod
	containerUUIDs, err := d.KubeClient.GetContainerUUIDs(pod)
	if err != nil {
		return errors.Wrapf(err, "failed to get container UUIDs for pod: %s", pod.Name)
	}

	if len(containerUUIDs) == 0 {
		return errors.New("no running containers found in the pod")
	}

	containerConfigMap := maps.NewMap[string, containerConfig]()

	// Iterate over all containers in the pod to check for the required environment variables
	for _, containerUUID := range containerUUIDs {
		envVars, err := d.CRIClient.GetEnvVars(containerUUID)
		if err != nil {
			printer.Debugf("Failed to get environment variables for pod/container : %s/%s\n", pod.Name, containerUUID)
			continue
		}

		containerEnvVars := containerConfig{
			requiredContainerConfig: requiredContainerConfig{},
		}
		if projectID, exists := envVars[POSTMAN_INSIGHTS_PROJECT_ID]; exists {
			containerEnvVars.requiredContainerConfig.projectID = projectID
		}
		if apiKey, exists := envVars[POSTMAN_INSIGHTS_API_KEY]; exists {
			containerEnvVars.requiredContainerConfig.apiKey = apiKey
		}
		if workspaceID, exists := envVars[POSTMAN_INSIGHTS_WORKSPACE_ID]; exists {
			containerEnvVars.requiredContainerConfig.workspaceID = workspaceID
		}
		if systemEnv, exists := envVars[POSTMAN_INSIGHTS_SYSTEM_ENV]; exists {
			containerEnvVars.requiredContainerConfig.systemEnv = systemEnv
		}
		if disableReproMode, exists := envVars[POSTMAN_INSIGHTS_DISABLE_REPRO_MODE]; exists {
			containerEnvVars.disableReproMode = disableReproMode
		}
		if dropNginxTraffic, exists := envVars[POSTMAN_INSIGHTS_DROP_NGINX_TRAFFIC]; exists {
			containerEnvVars.dropNginxTraffic = dropNginxTraffic
		}
		if agentRateLimit, exists := envVars[POSTMAN_INSIGHTS_AGENT_RATE_LIMIT]; exists {
			containerEnvVars.agentRateLimit = agentRateLimit
		}
		if alwaysCapturePayloads, exists := envVars[POSTMAN_INSIGHTS_ALWAYS_CAPTURE_PAYLOADS]; exists {
			containerEnvVars.alwaysCapturePayloads = alwaysCapturePayloads
		}
		if svcName, exists := envVars[POSTMAN_INSIGHTS_SERVICE_NAME]; exists {
			containerEnvVars.serviceName = svcName
		}
		containerConfigMap[containerUUID] = containerEnvVars
	}

	return d.configurePod(pod, podArgs, containerUUIDs, containerConfigMap)
}

// configurePod configures podArgs from the environment variables of the pod's
// containers, keyed by container ID. The service settings come from one main
// container (see selectMainContainer); the repro mode opt-out applies to the
// whole pod if any container sets it, so that a sidecar chosen as the main
// container cannot hide it.
func (d *Daemonset) configurePod(
	pod coreV1.Pod,
	podArgs *PodArgs,
	containerUUIDs []string,
	containerConfigMap map[string]containerConfig,
) error {
	disableReproMode := podDisablesReproMode(pod.Name, containerConfigMap)

	// In discovery mode, check whether the pod has explicit service IDs
	// (projectID or workspaceID+systemEnv). If so, use the traditional/workspace
	// flow for that pod instead of auto-discovery's RegisterDiscoveredService.
	// Pods without explicit IDs continue to use auto-discovery unchanged.
	if d.DiscoveryMode {
		// Prefer the container with explicit workspace/project IDs (hybrid mode).
		// Do not use containerUUIDs[0]: sidecars like istio-proxy are often first
		// and lack POSTMAN_INSIGHTS_* env vars on the application container.
		mainUUID, mainConfig, _ := selectMainContainer(containerConfigMap)
		if mainUUID == "" && len(containerUUIDs) > 0 {
			mainUUID = containerUUIDs[0]
			if cfg, ok := containerConfigMap[mainUUID]; ok {
				mainConfig = cfg
			}
		}

		deployment.SetK8sTraceTags(pod, podArgs.TraceTags)
		podArgs.ContainerUUID = mainUUID

		return d.applyDiscoveryModeConfig(pod, podArgs, mainConfig, disableReproMode)
	}

	mainUUID, mainContainerConfig, validation := selectMainContainer(containerConfigMap)

	deployment.SetK8sTraceTags(pod, podArgs.TraceTags)
	podArgs.ContainerUUID = mainUUID

	if validation.hasValidationErrors() {
		return errors.Errorf("Invalid configuration for pod %s: %v", pod.Name, validation.ValidationErrors)
	}
	if validation.hasMissingAttrs() {
		if validation.hasNoAttrsSet() {
			return &allRequiredEnvVarsAbsentError{
				baseEnvVarsError: baseEnvVarsError{
					missingAttrs: validation.MissingAttrs,
					podName:      pod.Name,
				},
			}
		}
		return &requiredEnvVarMissingError{
			baseEnvVarsError: baseEnvVarsError{
				missingAttrs: validation.MissingAttrs,
				podName:      pod.Name,
			},
		}
	}

	req := mainContainerConfig.requiredContainerConfig

	if req.workspaceID != "" {
		// Workspace mode
		podArgs.WorkspaceID = req.workspaceID
		podArgs.SystemEnv = req.systemEnv
		podArgs.PodCreds = PodCreds{
			InsightsAPIKey:      req.apiKey,
			InsightsEnvironment: d.InsightsEnvironment,
		}
	} else {
		// Traditional mode
		if err := akid.ParseIDAs(req.projectID, &podArgs.InsightsProjectID); err != nil {
			return errors.Wrap(err, "failed to parse project ID")
		}
		podArgs.PodCreds = PodCreds{
			InsightsAPIKey:      req.apiKey,
			InsightsEnvironment: d.InsightsEnvironment,
		}
	}

	d.applyOptionalPodConfig(pod, podArgs, mainContainerConfig, disableReproMode)
	return nil
}

// podDisablesReproMode reports whether any container in the pod sets
// POSTMAN_INSIGHTS_DISABLE_REPRO_MODE to true. A value that does not parse as a
// boolean is logged and ignored, as if the container did not set it; it does
// not undo a true value in another container.
func podDisablesReproMode(podName string, containerConfigMap map[string]containerConfig) bool {
	for containerUUID, cfg := range containerConfigMap {
		value := cfg.disableReproMode
		if value == "" {
			continue
		}
		disable, err := strconv.ParseBool(value)
		if err != nil {
			printer.Errorf("Invalid value for %s in pod %s, container %s: %q. Error: %v. Ignoring it.\n",
				POSTMAN_INSIGHTS_DISABLE_REPRO_MODE, podName, containerUUID, value, err)
			continue
		}
		if disable {
			printer.Infof("%s is set to true in pod %s, container %s\n",
				POSTMAN_INSIGHTS_DISABLE_REPRO_MODE, podName, containerUUID)
			return true
		}
	}
	return false
}

// applyOptionalPodConfig sets the per-pod settings that do not decide which
// service the pod reports to: dropping NGINX traffic, the rate limit, the
// always-capture paths and repro mode. Each one is independent of the others;
// in particular the rate limit and the always-capture paths apply whether
// repro mode is on or off. cfg is the main container's configuration;
// disableReproMode is the pod-level opt-out from podDisablesReproMode.
func (d *Daemonset) applyOptionalPodConfig(pod coreV1.Pod, podArgs *PodArgs, cfg containerConfig, disableReproMode bool) {
	// Check if Nginx traffic should be dropped, with a default fallback to the DaemonSet config
	podArgs.DropNginxTraffic = parseBoolConfig(cfg.dropNginxTraffic, "dropNginxTraffic", pod.Name, viper.GetBool("drop-nginx-traffic"))

	podArgs.AgentRateLimit = d.InsightsRateLimit
	if cfg.agentRateLimit != "" {
		if limit, err := strconv.ParseFloat(cfg.agentRateLimit, 64); err == nil {
			podArgs.AgentRateLimit = limit
		} else {
			printer.Stderr.Warningf(
				"POSTMAN_INSIGHTS_AGENT_RATE_LIMIT value: '%v' could not be parsed: %v, using default: '%v'\n",
				cfg.agentRateLimit, err, apispec.DefaultRateLimit)
		}
	}
	if podArgs.AgentRateLimit <= 0.0 {
		podArgs.AgentRateLimit = apispec.DefaultRateLimit
	}

	podArgs.AlwaysCapturePayloads = parseSliceConfig(cfg.alwaysCapturePayloads, "alwaysCapturePayloads", pod.Name)

	// Repro mode is on only when the DaemonSet turns it on and the pod does
	// not turn it off.
	if !d.InsightsReproModeEnabled {
		printer.Infof("Repro mode is disabled at the DaemonSet level for pod: %s\n", pod.Name)
		podArgs.ReproMode = false
		return
	}
	podArgs.ReproMode = !disableReproMode
}

// applyDiscoveryModeConfig processes the container config for a pod running under
// discovery mode. If the pod has explicit service IDs (projectID or
// workspaceID+systemEnv), it configures podArgs for the traditional/workspace
// apidump flow. Otherwise, it sets up auto-discovery via RegisterDiscoveredService.
// Optional per-pod configs (DropNginxTraffic, ReproMode, etc.) are applied in
// both cases; disableReproMode is the pod-level opt-out from
// podDisablesReproMode.
func (d *Daemonset) applyDiscoveryModeConfig(pod coreV1.Pod, podArgs *PodArgs, mainConfig containerConfig, disableReproMode bool) error {
	req := mainConfig.requiredContainerConfig
	hasExplicitIDs := req.projectID != "" || req.workspaceID != ""

	if hasExplicitIDs {
		// Pod has explicit service IDs; route to the traditional/workspace
		// apidump flow instead of RegisterDiscoveredService.
		printer.Infof("Pod %s has explicit service IDs; using them instead of auto-discovery.\n", pod.Name)

		if req.workspaceID != "" && req.projectID != "" {
			return errors.Errorf("pod %s: %s and %s are mutually exclusive; set one or the other, not both",
				pod.Name, POSTMAN_INSIGHTS_WORKSPACE_ID, POSTMAN_INSIGHTS_PROJECT_ID)
		}

		if req.workspaceID != "" {
			if _, err := uuid.Parse(req.workspaceID); err != nil {
				return errors.Errorf("pod %s: %s must be a valid UUID, got %q", pod.Name, POSTMAN_INSIGHTS_WORKSPACE_ID, req.workspaceID)
			}
			if req.systemEnv == "" {
				return errors.Errorf("pod %s: %s is required when %s is set", pod.Name, POSTMAN_INSIGHTS_SYSTEM_ENV, POSTMAN_INSIGHTS_WORKSPACE_ID)
			}
			if _, err := uuid.Parse(req.systemEnv); err != nil {
				return errors.Errorf("pod %s: %s must be a valid UUID, got %q", pod.Name, POSTMAN_INSIGHTS_SYSTEM_ENV, req.systemEnv)
			}
			podArgs.WorkspaceID = req.workspaceID
			podArgs.SystemEnv = req.systemEnv
		} else {
			if err := akid.ParseIDAs(req.projectID, &podArgs.InsightsProjectID); err != nil {
				return errors.Wrapf(err, "pod %s: failed to parse %s", pod.Name, POSTMAN_INSIGHTS_PROJECT_ID)
			}
		}

		// Use pod's own API key if available, otherwise fall back to the
		// DaemonSet-level key so pods only need to set IDs, not credentials.
		apiKey := req.apiKey
		if apiKey == "" {
			apiKey = d.InsightsAPIKey
		}
		if apiKey == "" {
			return errors.Errorf("pod %s: no API key configured; set %s on the pod or provide a DaemonSet-level key",
				pod.Name, POSTMAN_INSIGHTS_API_KEY)
		}
		podArgs.PodCreds = PodCreds{
			InsightsAPIKey:      apiKey,
			InsightsEnvironment: d.InsightsEnvironment,
		}
	} else {
		// No explicit IDs: use auto-discovery (RegisterDiscoveredService).
		if d.ClusterName == "" {
			return errors.Errorf("pod %s: discovery mode requires a cluster name (set POSTMAN_INSIGHTS_CLUSTER_NAME)", pod.Name)
		}

		serviceName := mainConfig.serviceName
		if serviceName == "" {
			serviceName = deriveServiceName(pod)
		}

		podArgs.DiscoveryMode = true
		podArgs.DiscoveryServiceName = serviceName
		podArgs.ClusterName = d.ClusterName
		podArgs.Namespace = pod.Namespace
		podArgs.WorkloadName = deriveWorkloadName(pod)
		podArgs.WorkloadType = deriveWorkloadType(pod)
		podArgs.Labels = pod.Labels
		podArgs.PodCreds = PodCreds{
			InsightsAPIKey:      d.InsightsAPIKey,
			InsightsEnvironment: d.InsightsEnvironment,
		}
	}

	// Apply optional per-pod configs regardless of which path was taken.
	d.applyOptionalPodConfig(pod, podArgs, mainConfig, disableReproMode)
	return nil
}

// parseBoolConfig parses a boolean configuration value, logs errors if parsing fails,
// and returns the parsed value along with a default fallback.
func parseBoolConfig(configValue, configName, podName string, defaultValue bool) bool {
	if configValue == "" {
		return defaultValue
	}

	parsedValue, err := strconv.ParseBool(configValue)
	if err != nil {
		printer.Errorf("Invalid value for %s in pod %s: %s. Error: %v. Defaulting to %v.\n", configName, podName, configValue, err, defaultValue)
		return defaultValue
	}

	printer.Infof("%s is set to %v for pod: %s\n", configName, parsedValue, podName)
	return parsedValue
}

// parseSliceConfig parses a slice configuration value, logs errors if parsing fails,
// and returns the parsed value. Here the configValue should be a JSON string.
func parseSliceConfig(configValue, configName, podName string) []string {
	if configValue == "" {
		return []string{}
	}

	var parsedValue []string
	if err := json.Unmarshal([]byte(configValue), &parsedValue); err != nil {
		printer.Errorf("Invalid value for %s in pod %s: %s. Error: %v. Skipping.\n", configName, podName, configValue, err)
		return []string{}
	}

	printer.Infof("%s is set to %v for pod: %s\n", configName, parsedValue, podName)
	return parsedValue
}

// selectMainContainer picks the container in the pod with the most valid required
// attributes (for deciding which container's config to use). Returns its UUID, config,
// and validation result. Ties go to the lowest container ID, so the choice is
// the same every time the pod is inspected.
func selectMainContainer(containerConfigMap map[string]containerConfig) (uuid string, config containerConfig, result containerValidationResult) {
	result.ValidAttrCount = -1
	for _, u := range slices.Sorted(stdmaps.Keys(containerConfigMap)) {
		cfg := containerConfigMap[u]
		v := validateContainerConfig(cfg.requiredContainerConfig)
		if v.ValidAttrCount > result.ValidAttrCount {
			uuid = u
			config = cfg
			result = v
		}
	}
	return uuid, config, result
}

// validateContainerConfig validates a container's required config.
// - ValidAttrCount: used to pick the "best" container (higher = more complete config).
// - MissingAttrs: required env var names that are not set.
// - ValidationErrors: format errors (e.g. invalid UUID).
// Rules: apiKey is always required. Either (projectID for traditional mode) or
// (workspaceID + systemEnv as valid UUIDs for workspace mode) must be present.
func validateContainerConfig(cfg requiredContainerConfig) containerValidationResult {
	var r containerValidationResult

	// API key is required in both modes
	if cfg.apiKey != "" {
		r.ValidAttrCount++
	} else {
		r.MissingAttrs = append(r.MissingAttrs, POSTMAN_INSIGHTS_API_KEY)
	}

	isWorkspaceMode := cfg.workspaceID != "" || cfg.systemEnv != ""

	if isWorkspaceMode {
		// Workspace mode: workspaceID and systemEnv required, both must be valid UUIDs
		if cfg.workspaceID == "" {
			r.MissingAttrs = append(r.MissingAttrs, POSTMAN_INSIGHTS_WORKSPACE_ID)
		} else if _, err := uuid.Parse(cfg.workspaceID); err != nil {
			r.ValidationErrors = append(r.ValidationErrors, fmt.Sprintf("%s must be a valid UUID", POSTMAN_INSIGHTS_WORKSPACE_ID))
		} else {
			r.ValidAttrCount++
		}
		if cfg.systemEnv == "" {
			r.MissingAttrs = append(r.MissingAttrs, POSTMAN_INSIGHTS_SYSTEM_ENV)
		} else if _, err := uuid.Parse(cfg.systemEnv); err != nil {
			r.ValidationErrors = append(r.ValidationErrors, fmt.Sprintf("%s must be a valid UUID", POSTMAN_INSIGHTS_SYSTEM_ENV))
		} else {
			r.ValidAttrCount++
		}
	} else {
		// Traditional mode: projectID required
		if cfg.projectID != "" {
			r.ValidAttrCount++
		} else {
			r.MissingAttrs = append(r.MissingAttrs, POSTMAN_INSIGHTS_PROJECT_ID)
		}
	}

	return r
}
