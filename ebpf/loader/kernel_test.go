// SPDX-License-Identifier: Apache-2.0

package loader

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestKernelOlderThanMin(t *testing.T) {
	for release, want := range map[string]bool{
		"5.4.0-216-generic":                true,
		"4.18.0-553.el8_10.x86_64":         true,
		"5.8.0-63-generic":                 true,
		"5.9.16":                           true,
		"5.10.0":                           false,
		"5.10.245-243.979.amzn2.x86_64":    false,
		"5.15.0-140-generic":               false,
		"6.1.190-216.392.amzn2023.aarch64": false,
		"6.12.115-140.210.amzn2023.x86_64": false,
		"7.0.14-linuxkit":                  false,
		"":                                 false,
		"unknown":                          false,
	} {
		if got := kernelOlderThanMin(release); got != want {
			t.Errorf("kernelOlderThanMin(%q) = %v, want %v", release, got, want)
		}
	}
}

func TestExplainLoadError(t *testing.T) {
	verifier := errors.New("ebpf: BPF verifier rejected program:\nunknown func bpf_ringbuf_reserve#131")

	err := explainLoadError("5.4.0-216-generic", verifier)
	if !errors.Is(err, ErrKernelTooOld) {
		t.Fatalf("errors.Is(%v, ErrKernelTooOld) = false", err)
	}
	if !errors.Is(err, verifier) {
		t.Errorf("the load error is not kept: %v", err)
	}
	want := "HTTPS capture needs Linux 5.10 or later, and this node runs Linux 5.4.0-216-generic"
	if got := err.Error(); got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	if got := fmt.Sprintf("%v", err); got != want {
		t.Errorf("%%v = %q, want %q", got, want)
	}
	if got := fmt.Sprintf("%+v", err); !strings.HasPrefix(got, want+": ") || !strings.Contains(got, "unknown func bpf_ringbuf_reserve#131") {
		t.Errorf("%%+v = %q, want the message and the verifier output", got)
	}

	for _, release := range []string{"5.10.245-243.979.amzn2.aarch64", "5.15.0-140-generic", "6.12.115", "unknown"} {
		if got := explainLoadError(release, verifier); got != verifier {
			t.Errorf("explainLoadError(%q) = %v, want the load error unchanged", release, got)
		}
	}
	if got := explainLoadError("5.4.0", nil); got != nil {
		t.Errorf("explainLoadError with no error = %v, want nil", got)
	}
}
