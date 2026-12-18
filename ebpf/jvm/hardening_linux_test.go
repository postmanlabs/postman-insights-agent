//go:build linux

package jvm

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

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

// /tmp owned by the agent and not world-writable (the ordinary case, e.g.
// 0755) must still work even without the sticky bit.
func TestStageJarAllowsNonWorldWritableTmpWithoutSticky(t *testing.T) {
	root := t.TempDir()
	tmp := filepath.Join(root, "tmp")
	require.NoError(t, os.Mkdir(tmp, 0o755))
	require.NoError(t, os.Chmod(tmp, 0o755)) // Mkdir's mode is masked by umask
	fd, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	t.Cleanup(func() { unix.Close(fd) })

	_, err = stageIn(fd, []byte("jar"), "agent-0123", time.Now())
	assert.NoError(t, err)
}

// A world-writable /tmp without the sticky bit lets any other process in the
// container replace what's staged there; refuse to stage into it at all.
func TestStageJarRefusesWorldWritableTmpWithoutSticky(t *testing.T) {
	root := t.TempDir()
	tmp := filepath.Join(root, "tmp")
	require.NoError(t, os.Mkdir(tmp, 0o777))
	require.NoError(t, os.Chmod(tmp, 0o777)) // Mkdir's mode is masked by umask
	fd, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	t.Cleanup(func() { unix.Close(fd) })

	_, err = stageIn(fd, []byte("jar"), "agent-0123", time.Now())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "world-writable without the sticky bit")
}
