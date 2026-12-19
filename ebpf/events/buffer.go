package events

// A queue-like buffer with two cursors.
// Writes (appends) to the tail.
// Reads (consumes) from the head.
// The buffer owns the underlying memory.
// It is conceptually similar to bytes.Buffer but:
// - gives access to the data (slice) w/o copying via io.Writer
// - has Compact() which moves the data to the start of the underlying storage
//
// +----------------------------------+
// | consumed |     data     | free   |
// +----------------------------------+
// |          ^head          ^tail
type Buffer struct {
	buf        []byte
	head, tail uint
}

func NewBuffer(size uint) Buffer {
	return Buffer{
		buf:  make([]byte, size),
		head: 0,
		tail: 0,
	}
}

// Append adds buf at the end (tail) of the buffer
func (b *Buffer) Append(buf []byte) {
	n := uint(len(buf))
	if n > b.Free() {
		panic("Buffer overflow")
	}
	copy(b.buf[b.tail:b.tail+n], buf)
	b.tail += uint(len(buf))
}

// Consume advances the head by count bytes
func (b *Buffer) Consume(count uint) {
	if count > b.Used() {
		panic("Buffer underflow")
	}

	b.head += count
}

// Full returns true if no more bytes can be appended
func (b *Buffer) Full() bool {
	return b.tail == uint(len(b.buf))
}

// Empty returns true if len(b.Bytes()) == 0
func (b *Buffer) Empty() bool {
	return b.head == b.tail
}

// Used returns len(b.Bytes())
func (b *Buffer) Used() uint {
	return b.tail - b.head
}

// Free returns the number of bytes that can be appended
func (b *Buffer) Free() uint {
	return uint(len(b.buf)) - b.tail
}

// Compact moves bytes between head and tail to the start of the underlying buffer
func (b *Buffer) Compact() {
	size := b.tail - b.head
	copy(b.buf[:size], b.buf[b.head:b.tail])
	b.head = 0
	b.tail = size
}

// Clear resets the buffer so b.Empty() returns true
func (b *Buffer) Clear() {
	b.head = 0
	b.tail = 0
}

// Bytes returns the bytes between the head and the tail
func (b *Buffer) Bytes() []byte {
	return b.buf[b.head:b.tail]
}

func (b *Buffer) Capacity() uint {
	return uint(len(b.buf))
}

// GrowBy resizes the buffer to be the current size + incr.
// The slice previously returned by Bytes() is invalidated.
func (b *Buffer) GrowBy(incr uint) {
	newBuf := make([]byte, uint(len(b.buf))+incr)
	copy(newBuf, b.buf)
	b.buf = newBuf
}
