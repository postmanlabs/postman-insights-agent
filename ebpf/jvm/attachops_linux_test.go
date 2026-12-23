//go:build linux

package jvm

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPlatformOpsNeedsSetIDCaps(t *testing.T) {
	const both = 1<<unix.CAP_SETUID | 1<<unix.CAP_SETGID
	tests := []struct {
		name    string
		caps    uint64
		err     error
		missing string
	}{
		{name: "both", caps: both},
		{name: "no CAP_SETUID", caps: 1 << unix.CAP_SETGID, missing: "lacks CAP_SETUID,"},
		{name: "no CAP_SETGID", caps: 1 << unix.CAP_SETUID, missing: "lacks CAP_SETGID,"},
		{name: "neither", caps: 1 << unix.CAP_SYS_PTRACE, missing: "lacks CAP_SETUID and CAP_SETGID,"},
		{name: "unreadable", err: errors.New("capget failed")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			orig := effectiveCaps
			t.Cleanup(func() { effectiveCaps = orig })
			effectiveCaps = func() (uint64, error) { return tc.caps, tc.err }

			ops, err := platformOps("/helper")
			if tc.missing == "" {
				if err != nil || ops == nil {
					t.Fatalf("platformOps = %v, %v; want ops", ops, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.missing) {
				t.Fatalf("platformOps error = %v; want it to contain %q", err, tc.missing)
			}
		})
	}
}

func TestEffectiveCapsReadsOwnSet(t *testing.T) {
	if _, err := effectiveCaps(); err != nil {
		t.Fatalf("effectiveCaps: %v", err)
	}
}
