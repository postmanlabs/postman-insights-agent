package events

import (
	"bytes"
	"testing"
)

func TestNewBuffer(t *testing.T) {
	b := NewBuffer(8)
	if !b.Empty() {
		t.Error("new buffer should be empty")
	}
	if b.Full() {
		t.Error("new buffer should not be full")
	}
	if got := b.Used(); got != 0 {
		t.Errorf("Used() = %d, want 0", got)
	}
	if got := b.Free(); got != 8 {
		t.Errorf("Free() = %d, want 8", got)
	}
	if got := b.Bytes(); len(got) != 0 {
		t.Errorf("Bytes() = %q, want empty", got)
	}
}

func TestBufferAppend(t *testing.T) {
	b := NewBuffer(8)
	b.Append([]byte("abc"))
	b.Append([]byte("de"))
	if got := b.Bytes(); !bytes.Equal(got, []byte("abcde")) {
		t.Errorf("Bytes() = %q, want %q", got, "abcde")
	}
	if got := b.Used(); got != 5 {
		t.Errorf("Used() = %d, want 5", got)
	}
	if got := b.Free(); got != 3 {
		t.Errorf("Free() = %d, want 3", got)
	}
}

func TestBufferAppendEmpty(t *testing.T) {
	b := NewBuffer(4)
	b.Append(nil)
	if !b.Empty() {
		t.Error("buffer should still be empty after appending nothing")
	}
}

func TestBufferAppendOverflowPanics(t *testing.T) {
	b := NewBuffer(4)
	b.Append([]byte("abc"))
	defer func() {
		if recover() == nil {
			t.Error("appending past capacity should panic")
		}
	}()
	b.Append([]byte("de"))
}

func TestBufferConsume(t *testing.T) {
	b := NewBuffer(8)
	b.Append([]byte("abcdef"))
	b.Consume(2)
	if got := b.Bytes(); !bytes.Equal(got, []byte("cdef")) {
		t.Errorf("Bytes() = %q, want %q", got, "cdef")
	}
	if got := b.Used(); got != 4 {
		t.Errorf("Used() = %d, want 4", got)
	}

	b.Consume(4)
	if !b.Empty() {
		t.Error("buffer should be empty after consuming everything")
	}
}

func TestBufferFull(t *testing.T) {
	b := NewBuffer(4)
	b.Append([]byte("abc"))
	if b.Full() {
		t.Error("buffer with 1 free byte should not be full")
	}
	b.Append([]byte("d"))
	if !b.Full() {
		t.Error("buffer should be full")
	}
}

func TestBufferFullZeroSize(t *testing.T) {
	b := NewBuffer(0)
	if !b.Full() {
		t.Error("zero-sized buffer should be full")
	}
	if !b.Empty() {
		t.Error("zero-sized buffer should be empty")
	}
}

func TestBufferEmpty(t *testing.T) {
	b := NewBuffer(4)
	if !b.Empty() {
		t.Error("new buffer should be empty")
	}
	b.Append([]byte("ab"))
	if b.Empty() {
		t.Error("buffer with data should not be empty")
	}
	b.Consume(1)
	if b.Empty() {
		t.Error("buffer with remaining data should not be empty")
	}
	b.Consume(1)
	if !b.Empty() {
		t.Error("buffer should be empty once all data is consumed")
	}
}

func TestBufferUsed(t *testing.T) {
	b := NewBuffer(10)
	b.Append([]byte("hello"))
	if got := b.Used(); got != 5 {
		t.Errorf("Used() = %d, want 5", got)
	}
	b.Consume(3)
	if got := b.Used(); got != 2 {
		t.Errorf("Used() = %d, want 2", got)
	}
	if got := b.Used(); got != uint(len(b.Bytes())) {
		t.Errorf("Used() = %d, want len(Bytes()) = %d", got, len(b.Bytes()))
	}
}

func TestBufferFree(t *testing.T) {
	b := NewBuffer(10)
	if got := b.Free(); got != 10 {
		t.Errorf("Free() = %d, want 10", got)
	}
	b.Append([]byte("hello"))
	if got := b.Free(); got != 5 {
		t.Errorf("Free() = %d, want 5", got)
	}
	b.Append([]byte("world"))
	if got := b.Free(); got != 0 {
		t.Errorf("Free() = %d, want 0", got)
	}
}

func TestBufferCompact(t *testing.T) {
	b := NewBuffer(8)
	b.Append([]byte("abcdefgh"))
	b.Consume(5)
	b.Compact()
	if got := b.Bytes(); !bytes.Equal(got, []byte("fgh")) {
		t.Errorf("Bytes() = %q, want %q", got, "fgh")
	}
	if got := b.Free(); got != 5 {
		t.Errorf("Free() = %d, want 5", got)
	}
	if b.Full() {
		t.Error("buffer should not be full after Compact")
	}

	b.Append([]byte("ijklm"))
	if got := b.Bytes(); !bytes.Equal(got, []byte("fghijklm")) {
		t.Errorf("Bytes() = %q, want %q", got, "fghijklm")
	}
}

func TestBufferCompactOverlapping(t *testing.T) {
	// The remaining data overlaps its destination; copy must handle that.
	b := NewBuffer(6)
	b.Append([]byte("abcdef"))
	b.Consume(2)
	b.Compact()
	if got := b.Bytes(); !bytes.Equal(got, []byte("cdef")) {
		t.Errorf("Bytes() = %q, want %q", got, "cdef")
	}
}

func TestBufferCompactEmpty(t *testing.T) {
	b := NewBuffer(4)
	b.Append([]byte("abcd"))
	b.Consume(4)
	b.Compact()
	if !b.Empty() {
		t.Error("buffer should be empty")
	}
	if got := b.Free(); got != 4 {
		t.Errorf("Free() = %d, want 4", got)
	}
}

func TestBufferClear(t *testing.T) {
	b := NewBuffer(4)
	b.Append([]byte("abcd"))
	b.Consume(1)
	b.Clear()
	if !b.Empty() {
		t.Error("buffer should be empty after Clear")
	}
	if got := b.Used(); got != 0 {
		t.Errorf("Used() = %d, want 0", got)
	}
	if got := b.Free(); got != 4 {
		t.Errorf("Free() = %d, want 4", got)
	}
	if b.Full() {
		t.Error("buffer should not be full after Clear")
	}
}

func TestBufferBytes(t *testing.T) {
	b := NewBuffer(8)
	b.Append([]byte("abcdef"))
	b.Consume(2)
	got := b.Bytes()
	if !bytes.Equal(got, []byte("cdef")) {
		t.Errorf("Bytes() = %q, want %q", got, "cdef")
	}
	// Bytes returns a view into the buffer, not a copy.
	got[0] = 'X'
	if got := b.Bytes(); !bytes.Equal(got, []byte("Xdef")) {
		t.Errorf("Bytes() = %q, want %q", got, "Xdef")
	}
}

func TestBufferConsumeDoesNotFree(t *testing.T) {
	b := NewBuffer(8)
	b.Append([]byte("abcdef"))
	b.Consume(2)
	// Consuming does not free space for appending; only Compact does.
	if got := b.Free(); got != 2 {
		t.Errorf("Free() = %d, want 2", got)
	}
}

func TestBufferFullAfterConsume(t *testing.T) {
	b := NewBuffer(4)
	b.Append([]byte("abcd"))
	// Still full after consuming, since the tail hasn't moved.
	b.Consume(2)
	if !b.Full() {
		t.Error("buffer should remain full after Consume")
	}
}

func TestBufferCapacity(t *testing.T) {
	b := NewBuffer(8)
	if got := b.Capacity(); got != 8 {
		t.Errorf("Capacity() = %d, want 8", got)
	}
	b.Append([]byte("abc"))
	b.Consume(1)
	if got := b.Capacity(); got != 8 {
		t.Errorf("Capacity() = %d, want 8 regardless of contents", got)
	}
}

func TestBufferGrowBy(t *testing.T) {
	b := NewBuffer(4)
	b.Append([]byte("abcd"))
	b.GrowBy(4)
	if got := b.Capacity(); got != 8 {
		t.Errorf("Capacity() = %d, want 8", got)
	}
	if got := b.Free(); got != 4 {
		t.Errorf("Free() = %d, want 4", got)
	}
	if got := b.Bytes(); !bytes.Equal(got, []byte("abcd")) {
		t.Errorf("Bytes() = %q, want %q", got, "abcd")
	}

	b.Append([]byte("efgh"))
	if got := b.Bytes(); !bytes.Equal(got, []byte("abcdefgh")) {
		t.Errorf("Bytes() = %q, want %q", got, "abcdefgh")
	}
	if !b.Full() {
		t.Error("buffer should be full")
	}
}

func TestBufferGrowByKeepsHead(t *testing.T) {
	// Growing an uncompacted buffer keeps both cursors where they were.
	b := NewBuffer(4)
	b.Append([]byte("abcd"))
	b.Consume(2)
	b.GrowBy(2)
	if got := b.Bytes(); !bytes.Equal(got, []byte("cd")) {
		t.Errorf("Bytes() = %q, want %q", got, "cd")
	}
	if got := b.Free(); got != 2 {
		t.Errorf("Free() = %d, want 2", got)
	}
	b.Compact()
	if got := b.Free(); got != 4 {
		t.Errorf("Free() = %d, want 4 after Compact", got)
	}
}

func TestBufferGrowByRepeated(t *testing.T) {
	b := NewBuffer(2)
	want := []byte{}
	for i := 0; i < 5; i++ {
		chunk := []byte{byte('a' + 2*i), byte('a' + 2*i + 1)}
		if b.Free() < 2 {
			b.GrowBy(2)
		}
		b.Append(chunk)
		want = append(want, chunk...)
	}
	if got := b.Capacity(); got != 10 {
		t.Errorf("Capacity() = %d, want 10", got)
	}
	if got := b.Bytes(); !bytes.Equal(got, want) {
		t.Errorf("Bytes() = %q, want %q", got, want)
	}
}
