package usage

import (
	"runtime"
	"runtime/debug"
	"testing"

	"github.com/c9s/goprocinfo/linux"
	"github.com/stretchr/testify/require"
)

// The high-water mark after clearVmHWM is the current resident set size, so
// memory touched and given back before the clear no longer counts.
func TestClearVmHWM(t *testing.T) {
	const size = 64 << 20

	before := touch(t, size)
	runtime.GC()
	debug.FreeOSMemory()

	require.NoError(t, clearVmHWM())

	after, err := linux.ReadProcessStatus(selfStatusFile)
	require.NoError(t, err)
	// VmHWM is in kB.
	require.Less(t, after.VmHWM, before.VmHWM-size/2/1024,
		"VmHWM %d kB after the clear, %d kB before", after.VmHWM, before.VmHWM)
}

// Touches size bytes of new memory and returns the status read while it is
// still live.
func touch(t *testing.T, size int) *linux.ProcessStatus {
	buf := make([]byte, size)
	for i := range buf {
		buf[i] = 1
	}
	status, err := linux.ReadProcessStatus(selfStatusFile)
	require.NoError(t, err)
	runtime.KeepAlive(buf)
	return status
}
