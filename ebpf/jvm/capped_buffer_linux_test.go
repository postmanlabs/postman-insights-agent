//go:build linux

package jvm

import (
	"strings"
	"testing"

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
