//go:build linux

package jvm

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// fakeTmpRoot returns a fake container root (standing in for /proc/<pid>/root)
// whose /tmp directory has exactly the given mode, bypassing Mkdir's umask
// masking. It skips the test when openat2 (Linux 5.6+) is unavailable, as
// containerRoot does.
func fakeTmpRoot(t *testing.T, mode os.FileMode) (string, int) {
	t.Helper()
	root := t.TempDir()
	tmp := filepath.Join(root, "tmp")
	require.NoError(t, os.Mkdir(tmp, mode))
	require.NoError(t, os.Chmod(tmp, mode)) // Mkdir's mode is masked by umask
	fd, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	t.Cleanup(func() { unix.Close(fd) })
	if probe, err := unix.Openat2(fd, "tmp", &unix.OpenHow{Flags: unix.O_PATH, Resolve: unix.RESOLVE_IN_ROOT}); errors.Is(err, unix.ENOSYS) {
		t.Skip("openat2 is not available")
	} else if err == nil {
		unix.Close(probe)
	}
	return root, fd
}

// A same-size file planted where the jar is staged must not be trusted just
// because its size matches; stageIn must detect the content mismatch and
// rewrite it with the real jar.
func TestStageJarRejectsSameSizePlantedJar(t *testing.T) {
	root, fd := containerRoot(t)
	jar := []byte("PK\x03\x04 a jar")
	now := time.Now().Truncate(time.Second)

	got, err := stageIn(fd, jar, "agent-0123", now)
	require.NoError(t, err)

	planted := bytes.Repeat([]byte("e"), len(jar))
	require.NoError(t, os.WriteFile(filepath.Join(root, got), planted, 0o644))

	_, err = stageIn(fd, jar, "agent-0123", now.Add(time.Minute))
	require.NoError(t, err)

	content, err := os.ReadFile(filepath.Join(root, got))
	require.NoError(t, err)
	assert.Equal(t, jar, content, "a same-size planted file must be overwritten with the real jar")
}

// A pre-existing jar with correct content but group- or world-writable
// permissions must not be reused as-is: another user holding write access to
// it could modify it after this check and before the JVM opens it by path.
// Reuse must require the jar to already be non-writable by anyone but the
// agent, and rewrite it (to the safe 0644 mode) otherwise.
func TestStageJarRewritesWritableExistingJar(t *testing.T) {
	root, fd := containerRoot(t)
	jar := []byte("PK\x03\x04 a jar")
	now := time.Now().Truncate(time.Second)

	got, err := stageIn(fd, jar, "agent-0123", now)
	require.NoError(t, err)

	// Correct content, but world-writable: a vulnerable implementation reuses
	// this file as-is instead of rewriting it to a safe mode.
	require.NoError(t, os.Chmod(filepath.Join(root, got), 0o666))

	_, err = stageIn(fd, jar, "agent-0123", now.Add(time.Minute))
	require.NoError(t, err)

	st, err := os.Stat(filepath.Join(root, got))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o644), st.Mode().Perm(),
		"a writable existing jar must be rewritten to a safe mode, not reused as-is")
}

// A directory entry can change between the type/size check and the open that
// follows it. If it's replaced with a FIFO, opening it without O_NONBLOCK
// blocks until a writer appears, stalling the whole serial attach/cleanup
// loop outside the helper's own timeout. The open must use O_NONBLOCK and
// keep validating the opened descriptor, exactly like the cleanup path
// already does.
func TestStageJarDoesNotBlockWhenEntryBecomesFIFOBeforeOpen(t *testing.T) {
	root, fd := containerRoot(t)
	jar := []byte("PK\x03\x04 a jar")
	now := time.Now().Truncate(time.Second)

	got, err := stageIn(fd, jar, "agent-0123", now)
	require.NoError(t, err)
	jarPath := filepath.Join(root, got)

	afterStatBeforeOpen = func() {
		require.NoError(t, os.Remove(jarPath))
		require.NoError(t, unix.Mkfifo(jarPath, 0o644))
	}
	t.Cleanup(func() { afterStatBeforeOpen = nil })

	done := make(chan struct{})
	go func() {
		stageIn(fd, jar, "agent-0123", now.Add(time.Minute))
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("stageIn blocked opening a FIFO substituted for the jar; the open must use O_NONBLOCK")
	}
}

// /tmp owned by the agent and not world-writable (the ordinary case, e.g.
// 0755) must still work even without the sticky bit.
func TestStageJarAllowsNonWorldWritableTmpWithoutSticky(t *testing.T) {
	_, fd := fakeTmpRoot(t, 0o755)
	_, err := stageIn(fd, []byte("jar"), "agent-0123", time.Now())
	assert.NoError(t, err)
}

// A world-writable /tmp without the sticky bit lets any other process in the
// container replace what's staged there; refuse to stage into it at all.
func TestStageJarRefusesWorldWritableTmpWithoutSticky(t *testing.T) {
	_, fd := fakeTmpRoot(t, 0o777)
	_, err := stageIn(fd, []byte("jar"), "agent-0123", time.Now())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "world-writable without the sticky bit")
}

// A group-writable /tmp without the sticky bit lets other members of that
// group replace what's staged there, even though it's owned by the agent.
func TestStageJarRefusesGroupWritableTmpWithoutSticky(t *testing.T) {
	_, fd := fakeTmpRoot(t, 0o775)
	_, err := stageIn(fd, []byte("jar"), "agent-0123", time.Now())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "without the sticky bit")
}

// A /tmp owned by a user who isn't root or this agent can be renamed away by
// its owner at any time, including right after this check — the sticky bit
// only stops OTHER users from doing that, not the directory's own owner.
func TestStageJarRefusesTmpOwnedByAnotherUser(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("chown needs root")
	}
	root, fd := fakeTmpRoot(t, 0o700)
	require.NoError(t, os.Chown(filepath.Join(root, "tmp"), 1000, 1000))

	_, err := stageIn(fd, []byte("jar"), "agent-0123", time.Now())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "owned by uid 1000")
}

// With create=false, a container that has no agent directory yet must report
// errNoControlDir so callers treat it as a quiet no-op, even when /tmp itself
// would otherwise fail the parent-safety check (world-writable, no sticky
// bit). Checking for the missing directory must happen before the
// parent-safety guard runs.
func TestOpenAgentDirMissingDirectoryIsNoopEvenWithUnsafeTmp(t *testing.T) {
	_, fd := fakeTmpRoot(t, 0o777)
	_, err := openAgentDir(fd, false)
	assert.ErrorIs(t, err, errNoControlDir,
		"a missing agent directory must be reported as a no-op, not as an unsafe-/tmp error")
}
