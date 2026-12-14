// Package discovery enumerates the processes that the eBPF subsystem should
// attach uprobes to, and the JVMs whose Java agents it controls.
//
// The discovery loop polls /proc, tracks process liveness, and emits Target
// events for both newly-seen and exited processes so the uprobes Manager can
// attach and detach cleanly.

package discovery

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"syscall"
	"time"

	"github.com/postmanlabs/postman-insights-agent/ebpf/jvm"
	"github.com/postmanlabs/postman-insights-agent/ebpf/uprobes"
)

// Target represents a discovery event: a process newly seen, or a process
// that disappeared. The receiver branches on Removed. A process is emitted
// again, with the same PID and start time, when it gains a libssl mapping or
// becomes a JVM after it was first emitted, so receivers must treat a PID
// they already have as an update.
type Target struct {
	PID uint32
	// StartTime is when the process started (clock ticks after boot). A PID
	// seen again with a different start time is a new process: discovery
	// emits a Removed event for the old one first.
	StartTime uint64
	// Lib is the libssl the process uses, when it uses one. At least one of
	// Lib and JVM is set when Removed is false.
	Lib *uprobes.LibSSLPath
	// JVM is set when the process is a JVM and WatchOpts.JVMs is on.
	JVM     *jvm.Process
	Seen    time.Time
	Removed bool // true → process has exited; uprobes should be detached
}

// WatchOpts customises the discovery loop.
type WatchOpts struct {
	// Interval between /proc scans. Default 2s when unset.
	Interval time.Duration

	// ProcRoot defaults to /proc. DaemonSet deployments pass /host/proc so
	// the PIDs we discover match BPF-emitted root-namespace PIDs.
	ProcRoot string

	// NetnsInodeFilter, when non-zero, restricts discovery to PIDs whose
	// /proc/<pid>/ns/net inode matches, preventing duplicate captures across
	// pod replicas.
	NetnsInodeFilter uint64

	// JVMs also emits JVMs (Target.JVM), whether or not they use libssl.
	JVMs bool
}

// ScanProc walks /proc once and returns every PID that has a libssl mapping.
// Equivalent to ScanProcAt("/proc").
func ScanProc() ([]Target, error) { return ScanProcAt("/proc") }

// ScanProcAt walks the specified /proc mount and returns every PID that has
// a libssl mapping. Use /host/proc when running inside a DaemonSet so the
// scanned PIDs match BPF's root-namespace view.
func ScanProcAt(procRoot string) ([]Target, error) {
	return scanProc(procRoot, nil, false)
}

// scanProc walks procRoot and returns the processes that use libssl, and with
// jvms also the JVMs. keep, when set, is checked first, so the maps of
// processes out of scope are never read.
func scanProc(procRoot string, keep func(pid uint32) bool, jvms bool) ([]Target, error) {
	if procRoot == "" {
		procRoot = "/proc"
	}
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, fmt.Errorf("discovery: read %s: %w", procRoot, err)
	}

	var targets []Target
	now := time.Now()
	self := uint32(os.Getpid())

	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		pid64, err := strconv.ParseUint(ent.Name(), 10, 32)
		if err != nil {
			continue // not a pid dir
		}
		pid := uint32(pid64)

		// Skip our own PID — uprobing ourselves causes recursion.
		if pid == self {
			continue
		}
		if keep != nil && !keep(pid) {
			continue
		}
		start, err := jvm.StartTime(procRoot, pid)
		if err != nil {
			continue // exited
		}

		tgt := Target{PID: pid, StartTime: start, Seen: now}
		if lib, err := uprobes.FindLibSSLAnyAt(procRoot, pid); err == nil {
			tgt.Lib = lib
		}
		if jvms {
			if p, err := jvm.Inspect(procRoot, pid, nil); err == nil && p.StartTime == start {
				tgt.JVM = p
			}
		}
		if tgt.Lib != nil || tgt.JVM != nil {
			targets = append(targets, tgt)
		}
	}

	return targets, nil
}

// Watch returns a channel of Target events, polling /proc at interval:
//
//   - One Target{Removed:false, Lib:...} when a PID first appears with
//     libssl mapped (or, with opts.JVMs, as a JVM).
//   - One Target{Removed:true} when an emitted PID disappears or a new
//     process reuses it.
//
// Receivers must treat repeated non-removed events for the same PID as updates.
// WatchWith accepts additional options.
func Watch(ctx context.Context, interval time.Duration) <-chan Target {
	return WatchWith(ctx, WatchOpts{Interval: interval})
}

// gained reports whether a process seen as prev is now also something it was
// not: a libssl user or a JVM. A mapping that is missing from one scan (the
// process is changing its maps) is not a change.
func gained(prev, now Target) bool {
	return (prev.Lib == nil && now.Lib != nil) || (prev.JVM == nil && now.JVM != nil)
}

// pidNetnsInode returns the network-namespace inode for pid by stat-ing
// <procRoot>/<pid>/ns/net. Returns 0 on any error (treated as "no match").
func pidNetnsInode(procRoot string, pid uint32) uint64 {
	if procRoot == "" {
		procRoot = "/proc"
	}
	path := fmt.Sprintf("%s/%d/ns/net", procRoot, pid)
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return 0
	}
	return st.Ino
}

// WatchWith is Watch with explicit discovery options.
func WatchWith(ctx context.Context, opts WatchOpts) <-chan Target {
	if opts.Interval <= 0 {
		opts.Interval = 2 * time.Second
	}
	out := make(chan Target, 64)
	seen := make(map[uint32]Target)

	allowed := func(pid uint32) bool {
		if opts.NetnsInodeFilter != 0 {
			return pidNetnsInode(opts.ProcRoot, pid) == opts.NetnsInodeFilter
		}
		return true
	}

	go func() {
		defer close(out)
		t := time.NewTicker(opts.Interval)
		defer t.Stop()

		scan := func() {
			ts, err := scanProc(opts.ProcRoot, allowed, opts.JVMs)
			if err != nil {
				return
			}

			// Build a set of currently-visible PIDs that pass the filter.
			current := make(map[uint32]Target, len(ts))
			for _, tgt := range ts {
				current[tgt.PID] = tgt
			}

			// Emit Added events for PIDs newly seen or newly in-scope.
			for pid, tgt := range current {
				if prev, was := seen[pid]; was {
					if prev.StartTime == tgt.StartTime {
						if !gained(prev, tgt) {
							continue
						}
						// Seen before, but it now maps libssl (loaded
						// after start) or is a JVM (exec'd): emit the
						// update.
						select {
						case out <- tgt:
							seen[pid] = tgt
						case <-ctx.Done():
							return
						}
						continue
					}
					// The PID was reused: the process seen before is gone.
					select {
					case out <- Target{PID: pid, StartTime: prev.StartTime, Removed: true, Seen: time.Now()}:
						delete(seen, pid)
					case <-ctx.Done():
						return
					}
				}
				select {
				case out <- tgt:
					seen[pid] = tgt
				case <-ctx.Done():
					return
				}
			}

			// Emit Removed events for PIDs that disappeared or fell out of
			// the namespace filter.
			for pid := range seen {
				if _, still := current[pid]; still {
					continue
				}
				select {
				case out <- Target{PID: pid, StartTime: seen[pid].StartTime, Removed: true, Seen: time.Now()}:
					delete(seen, pid)
				case <-ctx.Done():
					return
				}
			}
		}

		scan() // immediate
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				scan()
			}
		}
	}()

	return out
}
