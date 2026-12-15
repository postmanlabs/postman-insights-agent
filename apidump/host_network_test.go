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
}

func TestRun_OnHostNetworkTrueWithoutDaemonset_WaitsForSignal(t *testing.T) {
	args := Args{
		OnHostNetwork: true,
		Interfaces:    []string{"no-such-interface"},
	}
	done := make(chan error, 1)
	go func() { done <- newSession(&args).Run() }()

	select {
	case err := <-done:
		t.Fatalf("Run() returned before a signal: %v", err)
	case <-time.After(100 * time.Millisecond):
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
