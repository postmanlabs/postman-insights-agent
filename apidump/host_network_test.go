package apidump

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/akitasoftware/go-utils/optionals"
)

func TestRun_OnHostNetworkTrue_WaitsWithoutCaptureOrFailureTelemetry(t *testing.T) {
	stop := make(chan error, 1)
	events := map[string]uint64{}
	var categories []string
	var skipReasons []string
	args := Args{
		OnHostNetwork: true,
		Interfaces:    []string{"no-such-interface"},
		DaemonsetArgs: optionals.Some(DaemonsetArgs{
			StopChan: stop,
			ReportTelemetryCount: func(event string, count uint64) {
				events[event] += count
			},
			SetFailureCategory: func(category string) {
				categories = append(categories, category)
			},
			SetHostNetworkSkipped: func(reason string) {
				skipReasons = append(skipReasons, reason)
			},
		}),
	}
	done := make(chan error, 1)
	go func() { done <- newSession(&args).Run() }()

	select {
	case err := <-done:
		t.Fatalf("Run() returned before the stop signal: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	stop <- errors.New("stop")

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run() = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run() did not stop")
	}
	if len(events) != 0 {
		t.Fatalf("telemetry = %v, want none", events)
	}
	if len(categories) != 0 {
		t.Fatalf("failure categories = %v, want none", categories)
	}
	if len(skipReasons) != 1 {
		t.Fatalf("SetHostNetworkSkipped calls = %v, want exactly one", skipReasons)
	}
}

// Uses the injectable waitForHostNetworkStopSignal seam instead of real
// SIGINT/SIGTERM, so the test can end the wait itself instead of leaking a
// goroutine and a live OS signal subscription.
func TestRun_OnHostNetworkTrueWithoutDaemonset_WaitsForSignal(t *testing.T) {
	released := make(chan struct{})
	original := waitForHostNetworkStopSignal
	waitForHostNetworkStopSignal = func() { <-released }
	t.Cleanup(func() { waitForHostNetworkStopSignal = original })

	args := Args{
		OnHostNetwork: true,
		Interfaces:    []string{"no-such-interface"},
	}
	done := make(chan error, 1)
	go func() { done <- newSession(&args).Run() }()

	select {
	case err := <-done:
		t.Fatalf("Run() returned before the wait was released: %v", err)
	case <-time.After(100 * time.Millisecond):
	}

	close(released)

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run() = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run() did not return after the wait was released")
	}
}

// A confirmed host-network pod skips capture, but a user-supplied --command
// is a workload wrapper, not a capture feature: Run() must still reach
// ExecCommand and return once it's done, rather than waiting on the stop
// channel or a signal. runCommand always switches credentials (even to the
// caller's own uid/gid), which needs privileges most test environments
// don't have, so this intentionally picks a command that fails at the
// credential/exec step itself: what's under test is that Run() reaches
// runCommand and returns its wrapped error promptly, not that a real
// subprocess completes successfully.
func TestRun_OnHostNetworkTrue_ReachesExecCommand(t *testing.T) {
	args := Args{
		OnHostNetwork: true,
		Interfaces:    []string{"no-such-interface"},
		ExecCommand:   "/no/such/binary-" + t.Name(),
		DaemonsetArgs: optionals.Some(DaemonsetArgs{}),
	}
	done := make(chan error, 1)
	go func() { done <- newSession(&args).Run() }()

	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "failed to run subcommand") {
			t.Fatalf("Run() = %v, want a wrapped \"failed to run subcommand\" error", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run() did not return; it must not wait for a signal when a command was supplied")
	}
}

func TestRun_OnHostNetworkFalse_EnumeratesInterfacesAndReportsFailure(t *testing.T) {
	events := map[string]uint64{}
	var categories []string
	args := Args{
		Interfaces: []string{"no-such-interface"},
		DaemonsetArgs: optionals.Some(DaemonsetArgs{
			ReportTelemetryCount: func(event string, count uint64) {
				events[event] += count
			},
			SetFailureCategory: func(category string) {
				categories = append(categories, category)
			},
		}),
	}

	err := newSession(&args).Run()
	if err == nil || !strings.Contains(err.Error(), "no-such-interface") {
		t.Fatalf("Run() = %v, want interface enumeration error", err)
	}
	if events["apidump_start_failed"] != 1 || events["apidump_started"] != 0 {
		t.Fatalf("telemetry = %v, want one start failure and no start", events)
	}
	if len(categories) != 1 || categories[0] != "interface_enumeration" {
		t.Fatalf("failure categories = %v, want [interface_enumeration]", categories)
	}
}
