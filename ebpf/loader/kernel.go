// SPDX-License-Identifier: Apache-2.0

package loader

import (
	"errors"
	"fmt"
)

// The oldest kernel HTTPS capture supports, and the oldest one tested. The
// programs need CO-RE and the BPF ring buffer (5.8), and avoid fetching
// atomics, which need 5.12 on x86_64 and about 5.18 on arm64.
const (
	minKernelMajor = 5
	minKernelMinor = 10
)

// ErrKernelTooOld is matched (errors.Is) by the error Load returns when the
// programs fail to load on a kernel older than 5.10.
var ErrKernelTooOld = errors.New("HTTPS capture needs Linux 5.10 or later")

// kernelTooOldError explains a load failure on a kernel older than 5.10. Its
// message is short, for the agent's log; the load error (the verifier's
// output) is kept for %+v and errors.Unwrap.
type kernelTooOldError struct {
	release string
	cause   error
}

func (e *kernelTooOldError) Error() string {
	return fmt.Sprintf("%v, and this node runs Linux %s", ErrKernelTooOld, e.release)
}

func (e *kernelTooOldError) Is(target error) bool { return target == ErrKernelTooOld }

func (e *kernelTooOldError) Unwrap() error { return e.cause }

func (e *kernelTooOldError) Format(f fmt.State, verb rune) {
	if verb == 'v' && f.Flag('+') {
		fmt.Fprintf(f, "%s: %+v", e.Error(), e.cause)
		return
	}
	fmt.Fprint(f, e.Error())
}

// explainLoadError returns a kernelTooOldError for a load failure on a kernel
// release older than 5.10, and err unchanged otherwise. The kernel is only
// blamed after the load failed: distribution kernels that report an older
// version but carry the needed BPF backports still load.
func explainLoadError(release string, err error) error {
	if err == nil || !kernelOlderThanMin(release) {
		return err
	}
	return &kernelTooOldError{release: release, cause: err}
}

// kernelOlderThanMin reports whether a kernel release ("5.4.0-216-generic")
// is older than 5.10. A release it cannot parse is not called older.
func kernelOlderThanMin(release string) bool {
	var major, minor int
	if _, err := fmt.Sscanf(release, "%d.%d", &major, &minor); err != nil {
		return false
	}
	return major < minKernelMajor || major == minKernelMajor && minor < minKernelMinor
}
