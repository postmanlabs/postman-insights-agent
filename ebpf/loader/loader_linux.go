// SPDX-License-Identifier: Apache-2.0

//go:build linux && insights_bpf

package loader

import (
	"errors"
	"fmt"
	"math"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

// bpf2go targets are limited to the *host* arch: cross-arch compilation
// requires either libbpf >= 1.3 (which defines synthetic per-arch pt_regs
// structs) or per-arch vmlinux.h headers. Debian bookworm ships libbpf 1.1,
// so we cross-compile in CI on Linux/amd64 runners. On a developer machine,
// generate locally for whichever arch the host kernel exposes via
// /sys/kernel/btf/vmlinux.
//
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target native -cc clang -cflags "-O2 -g -Wall -Werror -fms-extensions -Wno-missing-declarations -Wno-microsoft-anon-tag" libssl ../programs/libssl.bpf.c -- -I../programs

// Loader owns the loaded BPF objects (maps + programs) for a single Insights
// Agent process. One Loader serves all target processes; per-process state
// (which PIDs to trace, which libssl path to probe) is communicated via maps
// and per-target link.Link handles owned by the uprobes package.
type Loader struct {
	libssl *libsslObjects

	// java is nil unless Config.EnableJava was set and the Java programs
	// loaded and attached; javaErr says why they did not.
	java    *javaTLS
	javaErr error
}

// Load reads the embedded BPF ELF, instantiates maps and programs, and returns
// a Loader ready for uprobe attachment.
func Load(cfg Config) (*Loader, error) {
	// RLIMIT_MEMLOCK matters on kernels < 5.11 where BPF objects are charged
	// against locked memory. No-op on newer kernels but harmless.
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("ebpf: remove memlock: %w", err)
	}

	spec, err := loadLibssl()
	if err != nil {
		return nil, fmt.Errorf("ebpf: load libssl spec: %w", err)
	}

	// Override .rodata constants declared in libssl.bpf.c.
	if err := spec.Variables["enforce_pid_allowlist"].Set(cfg.bpfEnforce()); err != nil {
		return nil, fmt.Errorf("ebpf: set enforce_pid_allowlist: %w", err)
	}
	if err := spec.Variables["max_capture_bytes"].Set(cfg.bpfMaxCapture()); err != nil {
		return nil, fmt.Errorf("ebpf: set max_capture_bytes: %w", err)
	}

	objs := &libsslObjects{}
	if err := spec.LoadAndAssign(objs, &ebpf.CollectionOptions{}); err != nil {
		// Verifier errors deserve full output — they're the dominant failure mode.
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			err = fmt.Errorf("ebpf: BPF verifier rejected program:\n%+v", ve)
		} else {
			err = fmt.Errorf("ebpf: load and assign: %w", err)
		}
		return nil, explainLoadError(kernelRelease(), err)
	}

	l := &Loader{libssl: objs}
	if cfg.EnableJava {
		l.java, l.javaErr = loadJavaTLS(cfg, objs)
	}
	return l, nil
}

// kernelRelease returns the running kernel's release, such as
// "5.10.245-243.979.amzn2.x86_64", or "" when uname fails.
func kernelRelease() string {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return ""
	}
	return unix.ByteSliceToString(u.Release[:])
}

// Close releases all maps and programs. Callers MUST close any link.Link
// handles for attached probes BEFORE calling Close on the loader.
func (l *Loader) Close() error {
	if l.java != nil {
		_ = l.java.close()
	}
	if l.libssl != nil {
		return l.libssl.Close()
	}
	return nil
}

func (l *Loader) EventsMap() *ebpf.Map        { return l.libssl.Events }
func (l *Loader) TargetPIDsMap() *ebpf.Map    { return l.libssl.TargetPids }
func (l *Loader) CountersMap() *ebpf.Map      { return l.libssl.Counters }
func (l *Loader) RateBucketsMap() *ebpf.Map   { return l.libssl.PidRateBuckets }
func (l *Loader) SSLFdMap() (*ebpf.Map, bool) { return l.libssl.SslCtxToFd, true }

// SetRateCapPerSec updates the BPF-side per-PID rate cap (tokens/sec). 0
// disables rate limiting.
func (l *Loader) SetRateCapPerSec(v uint32) error {
	if err := l.libssl.RateCapPerSec.Set(v); err != nil {
		return err
	}
	if l.java != nil {
		return l.java.objs.RateCapPerSec.Set(v)
	}
	return nil
}

// RefillRateBucket sets a single PID's bucket to `tokens`. Userspace calls
// this once per second from the per-PID refill goroutine.
func (l *Loader) RefillRateBucket(pid uint32, tokens uint64) error {
	if tokens > math.MaxInt64 {
		tokens = math.MaxInt64
	}
	signed := int64(tokens) // struct rate_bucket's tokens is signed
	return l.libssl.PidRateBuckets.Update(&pid, &signed, ebpf.UpdateAny)
}

// DeleteRateBucket removes a PID from the rate-bucket map (called on PID exit).
func (l *Loader) DeleteRateBucket(pid uint32) error {
	return l.libssl.PidRateBuckets.Delete(&pid)
}

// SetMaxCaptureBytes updates the BPF-side max_capture_bytes knob at runtime.
// Used by the CPU thermostat to throttle copy work without reloading. Requires
// Linux 5.5+ (BPF_F_MMAPABLE on the global's data section).
func (l *Loader) SetMaxCaptureBytes(v uint32) error {
	if err := l.libssl.MaxCaptureBytes.Set(v); err != nil {
		return err
	}
	if l.java != nil {
		return l.java.objs.MaxCaptureBytes.Set(v)
	}
	return nil
}

// GetMaxCaptureBytes reads the current BPF-side knob value.
func (l *Loader) GetMaxCaptureBytes() (uint32, error) {
	var v uint32
	if err := l.libssl.MaxCaptureBytes.Get(&v); err != nil {
		return 0, err
	}
	return v, nil
}

// Counter indices — must match the BPF C source.
const (
	CounterEventsEmitted uint32 = 0
	CounterEventsDropped uint32 = 1
	CounterReadFailed    uint32 = 2
	CounterBytesCaptured uint32 = 3
)

// ReadCounter sums the per-CPU values for a counter index.
func (l *Loader) ReadCounter(idx uint32) (uint64, error) {
	var perCPU []uint64
	if err := l.libssl.Counters.Lookup(&idx, &perCPU); err != nil {
		return 0, fmt.Errorf("ebpf: read counter %d: %w", idx, err)
	}
	var sum uint64
	for _, v := range perCPU {
		sum += v
	}
	return sum, nil
}

func (l *Loader) SSLReadProgs() (entry, exit *ebpf.Program) {
	return l.libssl.UprobeSslRead, l.libssl.UretprobeSslRead
}
func (l *Loader) SSLReadExProgs() (entry, exit *ebpf.Program) {
	return l.libssl.UprobeSslReadEx, l.libssl.UretprobeSslReadEx
}
func (l *Loader) SSLWriteProgs() (entry, exit *ebpf.Program) {
	return l.libssl.UprobeSslWrite, l.libssl.UretprobeSslWrite
}
func (l *Loader) SSLWriteExProgs() (entry, exit *ebpf.Program) {
	return l.libssl.UprobeSslWriteEx, l.libssl.UretprobeSslWriteEx
}
func (l *Loader) SSLSetFDProg() *ebpf.Program {
	return l.libssl.UprobeSslSetFd
}
func (l *Loader) SSLFreeProg() *ebpf.Program {
	return l.libssl.UprobeSslFree
}
func (l *Loader) SSLNewProg() *ebpf.Program {
	return l.libssl.UretprobeSslNew
}

// OpenExecutable is a thin wrapper around link.OpenExecutable so callers
// don't have to import cilium/ebpf/link directly.
func OpenExecutable(path string) (*link.Executable, error) {
	return link.OpenExecutable(path)
}
