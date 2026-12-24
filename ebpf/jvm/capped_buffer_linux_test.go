//go:build linux

package jvm

import (
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
)

func TestCappedBufferKeepsBytesUnderCap(t *testing.T) {
	var b cappedBuffer
	n, err := b.Write([]byte("hello"))
	assert.NoError(t, err)
	assert.Equal(t, 5, n)
	assert.Equal(t, "hello", b.String())
	assert.False(t, b.tooLarge)
}

func TestCappedBufferDiscardsPastCapButReportsFullWrite(t *testing.T) {
	var b cappedBuffer
	over := strings.Repeat("x", maxHelperOutputSize+10)

	n, err := b.Write([]byte(over))

	assert.NoError(t, err, "must not error, so os/exec keeps draining the pipe")
	assert.Equal(t, len(over), n, "must report the full length written, per io.Writer")
	assert.Equal(t, maxHelperOutputSize, b.Len(), "stored content must stop at the cap")
	assert.True(t, b.tooLarge)
}

func TestCappedBufferAccumulatesAcrossWritesBeforeCapping(t *testing.T) {
	var b cappedBuffer
	half := maxHelperOutputSize / 2

	_, _ = b.Write(make([]byte, half))
	assert.False(t, b.tooLarge)

	_, _ = b.Write(make([]byte, half))
	assert.False(t, b.tooLarge, "exactly at the cap is not yet too large")

	_, _ = b.Write([]byte("one more byte"))
	assert.True(t, b.tooLarge)
	assert.Equal(t, maxHelperOutputSize, b.Len())
}

// cappedBuffer embeds bytes.Buffer, which promotes an unbounded ReadFrom.
// Calling it directly must still respect the cap, not just Write: os/exec
// drains a subprocess's pipe with io.Copy, which can select ReadFrom instead
// of repeated Write calls.
func TestCappedBufferReadFromRespectsCap(t *testing.T) {
	var b cappedBuffer
	over := strings.NewReader(strings.Repeat("x", maxHelperOutputSize+10))

	_, err := b.ReadFrom(over)

	assert.NoError(t, err)
	assert.Equal(t, maxHelperOutputSize, b.Len(), "stored content must stop at the cap even via ReadFrom")
	assert.True(t, b.tooLarge, "must flag oversized input read via ReadFrom, not just via Write")
}

// iotest.OneByteReader does not implement io.WriterTo, so io.Copy falls back
// to the destination's ReadFrom, mirroring how os/exec copies a pipe into a
// Writer that isn't an *os.File.
func TestCappedBufferCapsWhenCopiedInto(t *testing.T) {
	var b cappedBuffer
	over := strings.Repeat("x", maxHelperOutputSize+10)

	_, err := io.Copy(&b, iotest.OneByteReader(strings.NewReader(over)))

	assert.NoError(t, err)
	assert.Equal(t, maxHelperOutputSize, b.Len(), "stored content must stop at the cap even via io.Copy")
	assert.True(t, b.tooLarge)
}
