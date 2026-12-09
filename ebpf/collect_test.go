// SPDX-License-Identifier: Apache-2.0

package ebpf

import (
	"errors"
	"fmt"
	"testing"
)

func TestWrapLoadError(t *testing.T) {
	tooOld := fmt.Errorf("%w, and this node runs Linux 5.4.0", ErrKernelTooOld)
	if got := wrapLoadError(tooOld); got != tooOld {
		t.Errorf("wrapLoadError(kernel too old) = %v, want it unchanged so %%+v reaches the loader's formatter", got)
	}

	other := errors.New("map create: permission denied")
	got := wrapLoadError(other)
	if !errors.Is(got, other) {
		t.Errorf("wrapLoadError(%v) = %v, want it to wrap the error", other, got)
	}
	if want := "ebpf: load: map create: permission denied"; got.Error() != want {
		t.Errorf("wrapLoadError(%v) = %q, want %q", other, got.Error(), want)
	}
}
