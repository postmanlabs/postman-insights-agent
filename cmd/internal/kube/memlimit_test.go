package kube

import (
	"errors"
	"math"
	"os"
	"runtime/debug"
	"testing"

	"github.com/KimMachineGun/automemlimit/memlimit"
	"github.com/stretchr/testify/assert"
)

func TestSetGoMemoryLimit(t *testing.T) {
	const previous = int64(3 << 30)
	gib := memlimit.Limit(1 << 30)

	tests := []struct {
		name       string
		gomemlimit string
		container  memlimit.Provider
		want       int64
	}{
		{name: "90% of the container's limit", container: gib, want: 966367641},
		{name: "GOMEMLIMIT wins", gomemlimit: "3GiB", container: gib, want: previous},
		{
			name:      "no container limit",
			container: func() (uint64, error) { return 0, memlimit.ErrNoLimit },
			want:      math.MaxInt64,
		},
		{
			name:      "unreadable container limit",
			container: func() (uint64, error) { return 0, errors.New("unreadable") },
			want:      previous,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("GOMEMLIMIT", tt.gomemlimit)
			// Set but empty is an error to the library, so unset it.
			t.Setenv("AUTOMEMLIMIT", "")
			os.Unsetenv("AUTOMEMLIMIT")
			original := debug.SetMemoryLimit(previous)
			t.Cleanup(func() { debug.SetMemoryLimit(original) })

			setGoMemoryLimit(tt.container)

			assert.Equal(t, tt.want, debug.SetMemoryLimit(-1))
		})
	}
}
