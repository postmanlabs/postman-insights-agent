//go:build linux

package jvm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/postmanlabs/postman-insights-agent/ebpf/jvm/attach"
)

// clockTicksPerSecond is USER_HZ, the unit of /proc/<pid>/stat times; 100 on
// every Linux architecture the agent supports.
const clockTicksPerSecond = 100

// linuxOps is attachOps for real JVMs.
type linuxOps struct {
	helperPath string
}

// platformOps fails when the agent cannot run the helper as a JVM's user.
// That needs CAP_SETGID for every JVM (the helper's supplementary groups are
// always set) and CAP_SETUID for a JVM of another user. The agent is given
// both, so it asks for both: without them attaches would fail and be retried,
// so the caller turns attach off once instead.
func platformOps(helperPath string) (attachOps, error) {
	if missing := missingSetIDCaps(); len(missing) > 0 {
		return nil, fmt.Errorf("the agent lacks %s, needed to run the attach helper as each JVM's user",
			strings.Join(missing, " and "))
	}
	return linuxOps{helperPath: helperPath}, nil
}

// missingSetIDCaps returns the names of CAP_SETUID and CAP_SETGID when they
// are not in the agent's effective set. It returns none when the set cannot
// be read, so that attach is tried as before. A variable for tests.
var missingSetIDCaps = func() []string {
	eff, err := effectiveCaps()
	if err != nil {
		return nil
	}
	var missing []string
	for _, c := range []struct {
		bit  uint
		name string
	}{{unix.CAP_SETUID, "CAP_SETUID"}, {unix.CAP_SETGID, "CAP_SETGID"}} {
		if eff&(1<<c.bit) == 0 {
			missing = append(missing, c.name)
		}
	}
	return missing
}

// effectiveCaps returns the agent's effective capability set. A variable for
// tests.
var effectiveCaps = func() (uint64, error) {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return 0, err
	}
	return uint64(data[0].Effective) | uint64(data[1].Effective)<<32, nil
}

func (o linuxOps) alive(p *Process) bool { return Alive(p) }

// inspectTimeout bounds one inspect run of the helper.
const inspectTimeout = 30 * time.Second

func (o linuxOps) inspect(ctx context.Context, p *Process) (gateInfo, error) {
	var info gateInfo
	dir := filepath.Join(p.ProcRoot, strconv.FormatUint(uint64(p.PID), 10))

	uptime, err := os.ReadFile(filepath.Join(p.ProcRoot, "uptime"))
	if err != nil {
		return info, err
	}
	up, err := strconv.ParseFloat(strings.Fields(string(uptime) + " 0")[0], 64)
	if err != nil {
		return info, fmt.Errorf("uptime: %w", err)
	}
	info.age = time.Duration((up - float64(p.StartTime)/clockTicksPerSecond) * float64(time.Second))

	status, err := os.ReadFile(filepath.Join(dir, "status"))
	if err != nil {
		return info, err
	}
	info.sigQuitCaught = sigQuitCaught(status)

	// The JVM's perf data and environment are readable only by its user.
	// The helper reads them as that user: reading them here, as root,
	// would take a capability that bypasses every file permission on the
	// node (DAC_OVERRIDE or DAC_READ_SEARCH).
	res, err := o.runHelper(ctx, p, attach.Request{
		Version:   attach.RequestVersion1,
		Op:        attach.OpInspect,
		ProcRoot:  p.ProcRoot,
		PID:       p.PID,
		StartTime: p.StartTime,
		NSPID:     p.NSPID,
	}, inspectTimeout)
	if err != nil {
		return info, err
	}
	switch {
	case res.Outcome == attach.Inspected && res.Inspection != nil:
	case res.Reason == attach.ReasonInspectFailed:
		return info, errors.New(res.Detail)
	default:
		return info, fmt.Errorf("%s: %s", res.Reason, res.Detail)
	}
	if entries := res.Inspection.PerfData; entries != nil {
		// HotSpot joins the arguments with spaces, so one containing spaces
		// splits; whether attach is on comes from the JVM itself instead.
		info.args = strings.Fields(entries["java.rt.vmArgs"] + " " + entries["java.rt.vmFlags"])
		info.attachOn, info.attachKnown = perfDataAttach(entries)
		info.argsSource = "hsperfdata"
		return info, nil
	}
	cmdline, err := os.ReadFile(filepath.Join(dir, "cmdline"))
	if err != nil {
		return info, err
	}
	info.args, info.argsSource = argsFromCmdline(cmdline, res.Inspection.JavaOptions), "command line and environment"
	return info, nil
}

// sigQuitCaught reports whether /proc/<pid>/status shows a SIGQUIT handler.
// HotSpot installs one unless started with -Xrs; without it, SIGQUIT would
// kill the JVM.
func sigQuitCaught(status []byte) bool {
	for line := range strings.SplitSeq(string(status), "\n") {
		if v, ok := strings.CutPrefix(line, "SigCgt:"); ok {
			mask, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			return err == nil && mask&(1<<(uint(syscall.SIGQUIT)-1)) != 0
		}
	}
	return false
}

// agentJarName is the jar's name in the container.
const agentJarName = "postman-insights-java-agent.jar"

func (o linuxOps) stage(p *Process, jar []byte, dirName string, now time.Time) (string, error) {
	root, err := openRoot(p)
	if err != nil {
		return "", err
	}
	defer unix.Close(root)
	return stageWithRetry(root, jar, dirName, now)
}

// stageWithRetry is stageIn, run once more when a file or directory it was
// using is removed under it (ENOENT): another Insights agent's cleanup may
// remove an old copy just as this agent reuses it. The second run creates
// the copy anew, and no cleanup removes a copy that young.
func stageWithRetry(root int, jar []byte, dirName string, now time.Time) (string, error) {
	p, err := stageIn(root, jar, dirName, now)
	if errors.Is(err, unix.ENOENT) {
		p, err = stageIn(root, jar, dirName, now)
	}
	return p, err
}

// afterCopyCheck, when set, runs in stageIn between its check of an existing
// copy and its use; tests remove the copy there.
var afterCopyCheck func()

// afterStatBeforeOpen, when set, runs in stagedJarMatches between its pre-open
// checks and opening the jar; tests replace the directory entry there.
var afterStatBeforeOpen func()

// stageIn copies jar to /tmp/.postman-insights/<dirName>/ in the container
// whose root is open as root, and returns its path there. It sets the jar's
// modification time to now, also when the copy is there already, so other
// Insights agents leave the copy alone while it is about to be loaded (see
// removeStaleCopiesIn).
func stageIn(root int, jar []byte, dirName string, now time.Time) (string, error) {
	agentDir, err := openAgentDir(root, true)
	if err != nil {
		return "", err
	}
	defer unix.Close(agentDir)
	dir, err := openOwnedDir(agentDir, dirName, true)
	if err != nil {
		return "", fmt.Errorf("%s: %w", dirName, err)
	}
	defer unix.Close(dir)

	// Only a verified copy is safe to reuse; a same-size file may have been
	// planted between the check of the directory and the open of the jar.
	if !stagedJarMatches(dir, jar) {
		if err := writeFileAtomic(dir, agentJarName, jar); err != nil {
			return "", err
		}
	}
	if afterCopyCheck != nil {
		afterCopyCheck()
	}
	ts := unix.NsecToTimespec(now.UnixNano())
	if err := unix.UtimesNanoAt(dir, agentJarName, []unix.Timespec{ts, ts}, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return "", fmt.Errorf("set the modification time of %s: %w", agentJarName, err)
	}
	return path.Join(agentDirParent, agentDirName, dirName, agentJarName), nil
}

func stagedJarMatches(dir int, jar []byte) bool {
	var st unix.Stat_t
	if err := unix.Fstatat(dir, agentJarName, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return false
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || int(st.Uid) != os.Geteuid() || st.Size != int64(len(jar)) || st.Mode&0o022 != 0 {
		return false
	}
	if afterStatBeforeOpen != nil {
		afterStatBeforeOpen()
	}
	fd, err := unix.Openat(dir, agentJarName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	f := os.NewFile(uintptr(fd), agentJarName)
	defer f.Close()
	if err := unix.Fstat(fd, &st); err != nil {
		return false
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || int(st.Uid) != os.Geteuid() || st.Size != int64(len(jar)) || st.Mode&0o022 != 0 {
		return false
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false
	}
	want := sha256.Sum256(jar)
	return bytes.Equal(h.Sum(nil), want[:])
}

// attachTimeout bounds one attach run of the helper, which bounds each of its
// steps itself.
const attachTimeout = 2 * time.Minute

func (o linuxOps) attach(ctx context.Context, p *Process, req attach.Request) (attach.Result, error) {
	return o.runHelper(ctx, p, req, attachTimeout)
}

// maxHelperOutputSize bounds each of the helper's stdout and stderr.
const maxHelperOutputSize = 1 << 20

// cappedBuffer discards output beyond its cap while still accepting writes,
// so a helper writing too much cannot block on a full pipe.
type cappedBuffer struct {
	bytes.Buffer
	tooLarge bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	keep := maxHelperOutputSize - b.Len()
	if len(p) > keep {
		b.tooLarge = true
		p = p[:keep]
	}
	_, _ = b.Buffer.Write(p)
	return n, nil
}

func (b *cappedBuffer) ReadFrom(r io.Reader) (int64, error) {
	var total int64
	buf := make([]byte, 32*1024)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			_, _ = b.Write(buf[:n])
			total += int64(n)
		}
		if err != nil {
			if err == io.EOF {
				err = nil
			}
			return total, err
		}
	}
}

// runHelper runs the helper as p's user to perform req.
func (o linuxOps) runHelper(ctx context.Context, p *Process, req attach.Request, timeout time.Duration) (attach.Result, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return attach.Result{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, o.helperPath)
	// The helper runs as the JVM's user, with no supplementary groups and
	// so no capabilities, and dies with this process.
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: p.UID, Gid: p.GID, Groups: []uint32{}},
		Pdeathsig:  syscall.SIGKILL,
	}
	cmd.Env = []string{}
	cmd.Dir = "/"
	cmd.Stdin = bytes.NewReader(body)
	var stdout, stderr cappedBuffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	runErr := cmd.Run()
	if stdout.tooLarge {
		return attach.Result{}, errors.New("stdout output too large")
	}
	if stderr.tooLarge {
		return attach.Result{}, errors.New("stderr output too large")
	}

	var res attach.Result
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		if runErr == nil {
			runErr = err
		}
		return attach.Result{}, fmt.Errorf("%s: %v (%s)", o.helperPath, runErr, strings.TrimSpace(stderr.String()))
	}
	return res, nil
}
