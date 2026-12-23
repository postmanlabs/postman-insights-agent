// Minimum-viable HTTP/2 frame decoder for the eBPF capture path.
//
// Why this is in the adapter rather than akinet
// -----------------------------------------------
// akinet.TCPParser is documented "SINGLE USE — new parser instance per
// message". HTTP/2 multiplexes many streams over one connection and HPACK
// header compression is stateful across the entire connection, so the
// akinet "fresh parser per message" model doesn't fit. We keep the akinet
// pipeline for HTTP/1, but for HTTP/2 we maintain stateful per-flow
// decoders here and emit ParsedNetworkTraffic directly.
//
// Scope (minimum viable implementation):
//   - Preface detection (RFC 7540 §3.5).
//   - Frame header decoding (9-byte frame header per §4.1).
//   - HEADERS + CONTINUATION frame handling with HPACK decoding to recover
//     :method / :path / :authority / :status and user headers.
//   - DATA frame body bytes attached to the request/response that most
//     recently arrived on the same stream.
//   - Stream-level demultiplexing (multiple in-flight streams).
//
// Out of scope (deliberate gaps):
//   - HTTP/2 server push (PUSH_PROMISE).
//   - Priority frames, GOAWAY semantics, WINDOW_UPDATE handling.
//   - Trailer decoding.
//   - Stream-level state machine validation (we accept any sequence the
//     wire shows).
//
// References:
//   RFC 7540 (HTTP/2)
//   RFC 7541 (HPACK)
//   golang.org/x/net/http2/hpack (used for HPACK decoding)

package events

import (
	"encoding/binary"
	"fmt"
	"net/http"
	"net/url"
	"runtime/debug"
	"strconv"
	"sync"
	"time"

	"github.com/akitasoftware/akita-libs/akinet"
	"github.com/akitasoftware/akita-libs/memview"
	"github.com/google/uuid"
	"golang.org/x/net/http2/hpack"
)

// H2Preface is the connection preface that every HTTP/2 client sends after
// the TLS handshake (RFC 7540 §3.5).
const H2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// Frame type IDs we care about (RFC 7540 §6).
const (
	h2FrameData         uint8 = 0x0
	h2FrameHeaders      uint8 = 0x1
	h2FramePriority     uint8 = 0x2
	h2FrameRstStream    uint8 = 0x3
	h2FrameSettings     uint8 = 0x4
	h2FramePushPromise  uint8 = 0x5
	h2FramePing         uint8 = 0x6
	h2FrameGoaway       uint8 = 0x7
	h2FrameWindowUpdate uint8 = 0x8
	h2FrameContinuation uint8 = 0x9
)

// HEADERS / CONTINUATION flag bits.
const (
	h2FlagEndStream  uint8 = 0x1
	h2FlagAck        uint8 = 0x1 // SETTINGS, PING
	h2FlagEndHeaders uint8 = 0x4
	h2FlagPadded     uint8 = 0x8
	h2FlagPriority   uint8 = 0x20
)

// h2State is the per-flow (per FlowKey) HTTP/2 decoder state.
type h2State struct {
	mu sync.Mutex

	// `pending` accumulates incoming bytes until we have at least a full
	// frame to parse.
	pending []byte

	// HPACK decoder. State across all HEADERS+CONTINUATION frames on this
	// flow (RFC 7541 §3.2).
	hpack *hpack.Decoder

	// In-progress HEADERS+CONTINUATION sequence: HPACK requires CONTINUATION
	// frames to be feed contiguously to the decoder. We accumulate the
	// header block fragment bytes here until END_HEADERS is set.
	headerBlock      []byte
	headersStreamID  uint32
	headersEndStream bool
	// headersStart is when the block's HEADERS frame started to arrive.
	headersStart time.Time

	// frameStart is when the first byte of the frame at the front of pending
	// was read.
	frameStart time.Time

	// Per-stream state, keyed by stream ID.
	streams map[uint32]*h2Stream

	// flowBytes is the sum of flowCharge across streams.
	flowBytes int

	// frames orders stream activity instead of a wall clock: the ordering
	// is deterministic and never ties, so the least-active stream is always
	// well-defined.
	frames uint64

	// conn is the shared per-TLS-connection state. The witness namespace
	// (bidiID) lives here rather than being snapshotted, so that when the
	// adapter regenerates conn.bidiID for a reused SSL* pointer, BOTH direction
	// decoders emit under the new id and request/response still pair. Read the
	// id via s.bidiID().
	conn *tlsConnState

	// epoch is the conn.h2Epoch value this decoder last reset at. When the
	// shared epoch advances (a new connection began on the reused SSL*, detected
	// via the client preface on either direction), feed() resets this decoder's
	// per-connection state so we don't carry stream/HPACK state across
	// connections. See tlsConnState.h2Epoch.
	epoch uint64

	// resets holds the stream IDs reset by RST_STREAM since the last
	// takeResets call. RST_STREAM ends a stream for both peers, so the IDs
	// must reach the opposite direction's decoder too.
	resets []uint32

	// hpackErrors counts HEADERS+CONTINUATION decode failures. Non-zero on
	// a flow strongly suggests we attached mid-connection and missed the
	// dynamic-table state. Exposed via HPACKErrors() for telemetry.
	hpackErrors uint64

	// badPaths counts requests dropped because their :path is not a valid
	// request-target. Read and reset by takeBadPaths.
	badPaths uint64

	// hpackDesynced latches true after the first HPACK decode failure. A
	// decode failure proves the encoder's dynamic table diverged from ours
	// (we attached mid-connection and missed the inserts that populated it).
	// This is UNRECOVERABLE: we can never reconstruct entries we never saw.
	// Critically, a desynced table can still decode later blocks *without
	// error* yet return the WRONG header values (a stale/mis-indexed dynamic
	// entry), which would emit corrupt method/path/status into the UI. So once
	// desynced we stop decoding HEADERS on this connection entirely and emit
	// nothing further from it — dropping the connection is strictly safer than
	// risking silently-wrong data. New connections (caught at their preface)
	// are unaffected and decode normally.
	hpackDesynced bool

	// continuationFrames counts CONTINUATION frames in the current header
	// block.
	continuationFrames int

	// budgetErr latches the first per-flow budget violation, so the caller
	// can drop only this flow.
	budgetErr error

	// Oversized payloads are discarded as they arrive so pending stays bounded.
	// skipEndStream is set only for DATA; emission waits for the last payload byte.
	skipBytes     int
	skipStreamID  uint32
	skipEndStream bool
}

// BudgetErr returns the first budget violation on this flow, if any.
func (s *h2State) BudgetErr() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.budgetErr
}

// HPACKErrors returns the number of HEADERS decode failures on this flow.
// Use it to detect the mid-connection-attach failure mode.
func (s *h2State) HPACKErrors() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hpackErrors
}

// Desynced reports whether this flow's HPACK context has irrecoverably
// diverged (mid-connection attach), i.e. we've stopped emitting witnesses from
// it. Used for the h2_hpack_desyncs telemetry counter.
func (s *h2State) Desynced() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hpackDesynced
}

// h2Stream accumulates pseudo-headers + body for a single HTTP/2 stream.
type h2Stream struct {
	// start is when the message's first headers were read.
	start time.Time

	// Pseudo-headers extracted from HEADERS.
	method    string
	path      string
	authority string
	scheme    string
	status    int

	// User headers.
	header http.Header

	// headerBytes counts retained decoded header bytes across all header blocks,
	// including trailers.
	headerBytes int

	// Body bytes accumulated from DATA frames. Capped at h2MaxStreamBytes to
	// bound memory.
	body []byte

	// lastActive is the flow's frame counter at the stream's latest HEADERS
	// or DATA frame; the stream-limit eviction drops the smallest value.
	lastActive uint64

	// gRPC flag (set when content-type starts with application/grpc).
	// When true, DATA frame payloads are parsed as length-prefixed gRPC
	// messages (1 byte compressed flag + 4 bytes BE length + N bytes msg).
	isGRPC bool

	// gRPC message reassembly: protobuf-message bytes can be split across
	// DATA frames; we buffer here and split out one message at a time.
	grpcMessages [][]byte

	// grpcBytes counts grpcMessages including their 5-byte prefixes and slice
	// headers, so a flood of empty messages still counts against the stream limit.
	grpcBytes int

	// flowCharge is what this stored stream contributes to its flow's flowBytes.
	flowCharge int

	// truncated ends body reassembly at a size limit or discarded DATA frame;
	// later bytes cannot be joined to the retained prefix without inventing a
	// contiguous body. gRPC keeps only its already-complete messages.
	truncated bool
}

// h2MaxStreamBytes bounds the bytes kept per stream: a plain body, or the
// gRPC messages plus the partial one being reassembled.
const h2MaxStreamBytes = 1 * 1024 * 1024

// h2GRPCMsgOverhead is the slice header each split-out message keeps in
// grpcMessages. Untyped so limits built from it stay usable as any integer
// type; a test pins it to unsafe.Sizeof([]byte(nil)).
const h2GRPCMsgOverhead = 24

// h2MaxGRPCMsgLen is the largest message whose 5-byte prefix and slice header
// fit with it in h2MaxStreamBytes. Truncating larger messages on the prefix
// avoids buffering up to the stream limit first.
const h2MaxGRPCMsgLen = h2MaxStreamBytes - 5 - h2GRPCMsgOverhead

// h2MaxHeaderBlockBytes bounds the accumulated HEADERS+CONTINUATION bytes of
// one header block. RFC 7540 sets no limit on a block spread across
// CONTINUATION frames, so without this a peer grows headerBlock without
// bound. Well above any legitimate block — proxies default to 8-64 KB.
const h2MaxHeaderBlockBytes = 64 * 1024

// h2MaxStreamHeaderBytes is the per-stream budget for decoded header bytes,
// counted per field as len(name)+len(value)+32 (RFC 7541 §4.1). It bounds both
// repeated HEADERS on an open stream and HPACK indexed amplification within one
// block.
const h2MaxStreamHeaderBytes = 256 * 1024

// h2MaxFlowBytes bounds what all streams of one flow direction keep together:
// bodies, gRPC messages with their slice headers, and decoded headers. Past it
// the least recently active streams are evicted; the flow is never dropped.
const h2MaxFlowBytes = 16 * 1024 * 1024

// h2MaxContinuationFrames bounds the number of CONTINUATION frames in one
// header block. A flood of tiny frames burns CPU even when each is small;
// legitimate blocks are 1-2 frames.
const h2MaxContinuationFrames = 32

// h2MaxStreams bounds the number of concurrently open streams remembered per
// connection. At the limit the least recently active stream is evicted, not
// the lowest ID: a long-lived streaming RPC opened first keeps the lowest ID,
// and a cancel (RST_STREAM) is seen only in the direction that sent it, so
// the other direction's entry survives the cancel and goes stale.
const h2MaxStreams = 1000

// h2MaxPendingBytes bounds pending, the raw bytes buffered while we wait for
// a frame to complete. A frame may declare up to 16 MiB in its header, so
// without this cap a single forged frame header makes us buffer the declared
// size before it can be parsed.
const h2MaxPendingBytes = 1 * 1024 * 1024

// h2BudgetExceeded is latched when any per-flow limit trips.
type h2BudgetExceeded struct{ what string }

func (e h2BudgetExceeded) Error() string { return "http2: budget exceeded: " + e.what }

type h2DecoderPanic struct {
	value any
	stack []byte
}

func (e h2DecoderPanic) Error() string { return fmt.Sprintf("http2: decoder panic: %v", e.value) }

func newH2State(conn *tlsConnState) *h2State {
	return &h2State{
		hpack:   hpack.NewDecoder(4096, nil),
		streams: map[uint32]*h2Stream{},
		conn:    conn,
	}
}

// takeResets returns the stream IDs reset by RST_STREAM during the last
// feeds, together with the epoch they were reset in, and clears the record.
func (s *h2State) takeResets() ([]uint32, uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids, epoch := s.resets, s.epoch
	s.resets = nil
	return ids, epoch
}

// resetStreams removes the given stream IDs from this decoder. epoch is the
// epoch of the decoder that saw the reset: a reset only applies within one
// connection, so a mismatched epoch means the IDs belong to another
// connection on a reused SSL* and must not be deleted here.
func (s *h2State) resetStreams(ids []uint32, epoch uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.epoch != epoch {
		return
	}
	for _, id := range ids {
		s.removeStream(id)
	}
}

// bidiID returns the live per-connection witness namespace. It is read fresh
// (not snapshotted) so a mid-life regeneration by the adapter is reflected in
// every subsequently emitted stream on this connection.
func (s *h2State) bidiID() akinet.TCPBidiID {
	return s.conn.bidiID
}

// resetForNewConnection clears the per-connection decode state when the reused
// SSL* pointer rolls to a new connection. HPACK state and stream state are
// strictly per-connection (RFC 7540/7541), so carrying them across connections
// would desync the dynamic table and collide stream IDs. It intentionally does
// NOT touch s.pending (the caller is mid-parse) or the shared conn/epoch.
func (s *h2State) resetForNewConnection() {
	s.hpack = hpack.NewDecoder(4096, nil)
	s.streams = map[uint32]*h2Stream{}
	s.flowBytes = 0
	s.headerBlock = s.headerBlock[:0]
	s.headersStreamID = 0
	s.headersEndStream = false
	s.hpackDesynced = false
	s.continuationFrames = 0
	s.budgetErr = nil
	s.skipBytes = 0
}

// IsHTTP2Preface returns true if the given bytes start with the HTTP/2
// connection preface or look like a SETTINGS frame at stream_id=0 (which is
// what the server sends back as its half of the preface).
// isH2ClientPreface reports whether b begins with the HTTP/2 client connection
// preface ("PRI * HTTP/2.0..."). Unlike IsHTTP2Preface it does NOT match the
// server-side SETTINGS frame, so it fires exactly once per connection (on the
// client-write side). The adapter uses it to regenerate the per-connection
// bidiID exactly once when an SSL* pointer is reused for a new connection.
func isH2ClientPreface(b []byte) bool {
	return len(b) >= len(H2Preface) && string(b[:len(H2Preface)]) == H2Preface
}

func IsHTTP2Preface(b []byte) bool {
	if len(b) >= len(H2Preface) && string(b[:len(H2Preface)]) == H2Preface {
		return true
	}
	// Server-side: starts with SETTINGS frame (type=4, stream_id=0).
	// Frame header is 9 bytes: length(3), type(1), flags(1), R+streamID(4).
	if len(b) >= 9 {
		typ := b[3]
		streamID := binary.BigEndian.Uint32(b[5:9]) & 0x7fffffff
		if typ == h2FrameSettings && streamID == 0 {
			return true
		}
	}
	return false
}

// IsHTTP2Frame is a heuristic for detecting an HTTP/2 frame header mid-
// stream. We use this when we attach to a process AFTER the preface has
// already been exchanged (common for gotls, since the TLS handshake +
// preface complete before our uprobes catch the first non-handshake
// read/write).
//
// An HTTP/2 frame header (RFC 7540 §4.1) is 9 bytes:
//
//	length(3) | type(1) | flags(1) | R+streamID(4, top bit reserved=0)
//
// We require:
//   - at least 9 bytes,
//   - type byte in [0, 9] (the defined HTTP/2 frame types),
//   - the reserved top bit of stream-id is zero,
//   - declared length is reasonable (<= 16 MiB, the HTTP/2 max frame size
//     ceiling is 2^24-1, but practical SETTINGS_MAX_FRAME_SIZE never
//     exceeds 16 MiB), and
//   - if there's a second frame header after the first, IT also passes the
//     same type-byte test. Two valid frame headers back-to-back is a
//     strong signal we're looking at HTTP/2 rather than coincidentally-
//     shaped HTTP/1.
func IsHTTP2Frame(b []byte) bool {
	if len(b) < 9 {
		return false
	}
	if !looksLikeH2FrameHeader(b) {
		return false
	}
	length := uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
	// If we have a second frame after the first, validate it too.
	offset := 9 + int(length)
	if offset+9 <= len(b) {
		return looksLikeH2FrameHeader(b[offset:])
	}
	// Only one frame visible — single-header heuristic.
	return true
}

func looksLikeH2FrameHeader(b []byte) bool {
	if len(b) < 9 {
		return false
	}
	typ := b[3]
	if typ > h2FrameContinuation {
		return false
	}
	if b[5]&0x80 != 0 {
		// Reserved high bit of stream-id must be zero.
		return false
	}
	length := uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
	if length > 16<<20 {
		return false
	}
	streamID := binary.BigEndian.Uint32(b[5:9]) & 0x7fffffff
	// RFC 7540 stream-id requirements per frame type. Rejecting these
	// kills false positives on all-zero / random byte streams.
	switch typ {
	case h2FrameData, h2FrameHeaders, h2FramePriority, h2FrameRstStream,
		h2FramePushPromise, h2FrameContinuation:
		if streamID == 0 {
			return false
		}
	case h2FrameSettings, h2FramePing, h2FrameGoaway:
		if streamID != 0 {
			return false
		}
	}
	return true
}

// feed accepts new bytes from the eBPF event stream and parses any complete
// HTTP/2 frames. Returns the list of fully-decoded ParsedNetworkTraffic
// messages produced (HTTPRequest or HTTPResponse).
//
// The function consumes all bytes it can; partial frames are retained in
// state.pending for the next call.
func (s *h2State) feed(data []byte, now time.Time, ifaceTag string) (out []akinet.ParsedNetworkTraffic) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// A panic here would take down capture for the whole node; latch it so
	// the caller drops only this flow. Decoder state is untrustworthy after a
	// panic, so streams completed earlier in this feed call are discarded too.
	defer func() {
		if r := recover(); r != nil {
			s.budgetErr = h2DecoderPanic{value: r, stack: debug.Stack()}
			out = nil
		}
	}()

	if len(s.pending) == 0 {
		s.frameStart = now
	}
	s.pending = append(s.pending, data...)
	buffered := len(s.pending)

	// Peer direction (the one that does NOT carry the client preface, e.g. the
	// server's SETTINGS side) picks up a connection roll lazily: when it sees
	// the shared epoch has advanced past the one it last reset at, it resets its
	// own per-connection decode state so it decodes the new connection under the
	// new (regenerated) bidiID and a fresh HPACK context.
	if s.epoch != s.conn.h2Epoch {
		s.epoch = s.conn.h2Epoch
		s.resetForNewConnection()
	}

	for {
		// Whatever follows a carried-over frame arrived with this read.
		if len(s.pending) < buffered {
			s.frameStart = now
		}
		if s.skipBytes > 0 {
			if pnt, ok := s.discardSkipped(now, ifaceTag); ok {
				out = append(out, pnt)
			}
			if s.skipBytes > 0 {
				return out
			}
		}
		// Only a frame boundary may start a new connection: payload bytes can
		// contain the preface at any capture-event split.
		if isH2ClientPreface(s.pending) {
			s.rollConnection()
			s.pending = s.pending[len(H2Preface):]
			continue
		}
		if len(s.pending) < 9 {
			return out
		}
		// Frame header (RFC 7540 §4.1):
		//   length (24): bytes 0..2
		//   type (8):    byte 3
		//   flags (8):   byte 4
		//   R+streamID:  bytes 5..8 (top bit reserved)
		length := uint32(s.pending[0])<<16 | uint32(s.pending[1])<<8 | uint32(s.pending[2])
		ftype := s.pending[3]
		fflags := s.pending[4]
		streamID := binary.BigEndian.Uint32(s.pending[5:9]) & 0x7fffffff
		if len(s.pending)-9 < int(length) {
			// HEADERS, CONTINUATION and PUSH_PROMISE carry HPACK
			// dynamic-table state, so skipping one would desync the decoder.
			if 9+int64(length) > h2MaxPendingBytes && ftype != h2FrameHeaders &&
				ftype != h2FrameContinuation && ftype != h2FramePushPromise {
				s.beginSkip(ftype, fflags, streamID, int(length))
				continue
			}
			// Frame not yet complete — wait for more bytes.
			if len(s.pending) > h2MaxPendingBytes {
				s.budgetErr = h2BudgetExceeded{"pending bytes"}
			}
			return out
		}
		payload := s.pending[9 : 9+length]

		// Process the frame.
		if pnt, ok := s.handleFrame(ftype, fflags, streamID, payload, now, ifaceTag); ok {
			out = append(out, pnt)
		}
		if s.budgetErr != nil {
			return out
		}

		// Consume the frame from pending.
		s.pending = s.pending[9+length:]
	}
}

// rollConnection starts a new connection on a reused SSL*. A second preface
// bumps the shared epoch and regenerates bidiID so this connection's stream
// 1/3/5... do not collide with the previous one's on witness ID.
func (s *h2State) rollConnection() {
	if s.conn.h2Seen {
		s.conn.h2Epoch++
		s.conn.bidiID = akinet.TCPBidiID(uuid.New())
	}
	s.conn.h2Seen = true
	s.epoch = s.conn.h2Epoch
	s.resetForNewConnection()
}

// beginSkip ends body reassembly before discarding a known stream's DATA
// payload; only complete gRPC messages and an ungapped plain prefix survive.
func (s *h2State) beginSkip(ftype, flags uint8, streamID uint32, length int) {
	s.frames++
	s.pending = s.pending[9:]
	s.skipBytes = length
	s.skipEndStream = ftype == h2FrameData && flags&h2FlagEndStream != 0
	if ftype != h2FrameData {
		return
	}
	s.skipStreamID = streamID
	if st := s.streams[streamID]; st != nil {
		st.lastActive = s.frames
		st.truncated = true
		if st.isGRPC {
			st.body = nil
		}
		s.rechargeStream(streamID, st)
	}
}

// discardSkipped returns a stream only after an END_STREAM DATA payload has
// been fully discarded.
func (s *h2State) discardSkipped(now time.Time, ifaceTag string) (akinet.ParsedNetworkTraffic, bool) {
	n := min(s.skipBytes, len(s.pending))
	s.pending = s.pending[n:]
	s.skipBytes -= n
	if s.skipBytes > 0 || !s.skipEndStream {
		return akinet.ParsedNetworkTraffic{}, false
	}
	return s.emitStream(s.skipStreamID, now, ifaceTag)
}

func (s *h2State) handleFrame(ftype, flags uint8, streamID uint32, payload []byte, now time.Time, ifaceTag string) (akinet.ParsedNetworkTraffic, bool) {
	s.frames++
	switch ftype {
	case h2FrameHeaders:
		return s.handleHeaders(flags, streamID, payload, now, ifaceTag)
	case h2FrameContinuation:
		return s.handleContinuation(flags, streamID, payload, now, ifaceTag)
	case h2FrameData:
		return s.handleData(flags, streamID, payload, now, ifaceTag)
	case h2FrameRstStream:
		s.removeStream(streamID)
		s.resets = append(s.resets, streamID)
		return akinet.ParsedNetworkTraffic{}, false
	case h2FrameSettings, h2FramePing, h2FramePriority,
		h2FrameGoaway, h2FrameWindowUpdate, h2FramePushPromise:
		// Frames we deliberately don't handle yet — see scope comment.
		return akinet.ParsedNetworkTraffic{}, false
	}
	return akinet.ParsedNetworkTraffic{}, false
}

// handleHeaders processes a HEADERS frame. If END_HEADERS is set we decode
// immediately; otherwise we buffer for subsequent CONTINUATION frames.
func (s *h2State) handleHeaders(flags uint8, streamID uint32, payload []byte, now time.Time, ifaceTag string) (akinet.ParsedNetworkTraffic, bool) {
	// Strip padding if present.
	if flags&h2FlagPadded != 0 && len(payload) > 0 {
		padLen := int(payload[0])
		if 1+padLen <= len(payload) {
			payload = payload[1 : len(payload)-padLen]
		}
	}
	// Strip priority block if present.
	if flags&h2FlagPriority != 0 && len(payload) >= 5 {
		payload = payload[5:]
	}

	s.headerBlock = append(s.headerBlock[:0], payload...)
	s.headersStreamID = streamID
	s.headersStart = s.frameStart
	s.headersEndStream = flags&h2FlagEndStream != 0
	s.continuationFrames = 0
	if len(s.headerBlock) > h2MaxHeaderBlockBytes {
		s.budgetErr = h2BudgetExceeded{"header block bytes"}
		return akinet.ParsedNetworkTraffic{}, false
	}

	if flags&h2FlagEndHeaders != 0 {
		return s.finalizeHeaderBlock(now, ifaceTag)
	}
	return akinet.ParsedNetworkTraffic{}, false
}

func (s *h2State) handleContinuation(flags uint8, streamID uint32, payload []byte, now time.Time, ifaceTag string) (akinet.ParsedNetworkTraffic, bool) {
	if streamID != s.headersStreamID {
		// Spec violation; drop.
		return akinet.ParsedNetworkTraffic{}, false
	}
	s.continuationFrames++
	s.headerBlock = append(s.headerBlock, payload...)
	if s.continuationFrames > h2MaxContinuationFrames {
		s.budgetErr = h2BudgetExceeded{"continuation frames"}
		return akinet.ParsedNetworkTraffic{}, false
	}
	if len(s.headerBlock) > h2MaxHeaderBlockBytes {
		s.budgetErr = h2BudgetExceeded{"header block bytes"}
		return akinet.ParsedNetworkTraffic{}, false
	}
	if flags&h2FlagEndHeaders != 0 {
		return s.finalizeHeaderBlock(now, ifaceTag)
	}
	return akinet.ParsedNetworkTraffic{}, false
}

func (s *h2State) finalizeHeaderBlock(now time.Time, ifaceTag string) (akinet.ParsedNetworkTraffic, bool) {
	// Once this connection's HPACK context has proven desynced, do not decode
	// further HEADERS: the dynamic table is unreliable, so a "successful" decode
	// could still yield wrong values. Consume the block and emit nothing. Frame
	// parsing (which is length-prefixed and independent of HPACK) continues
	// unaffected, so we stay in sync at the frame level.
	if s.hpackDesynced {
		s.headerBlock = s.headerBlock[:0]
		return akinet.ParsedNetworkTraffic{}, false
	}

	st := s.streams[s.headersStreamID]
	isNew := st == nil
	if isNew {
		st = &h2Stream{header: http.Header{}}
	}
	st.lastActive = s.frames
	// An interim response such as 100 Continue is not the start of the response.
	if isNew || (st.status >= 100 && st.status < 200) {
		st.start = s.headersStart
	}
	s.hpack.SetEmitEnabled(st.headerBytes < h2MaxStreamHeaderBytes)
	s.hpack.SetEmitFunc(func(f hpack.HeaderField) {
		s.retainHeader(st, f)
	})
	_, err := s.hpack.Write(s.headerBlock)
	s.headerBlock = s.headerBlock[:0]
	if err == nil {
		err = s.hpack.Close()
	}
	if err != nil {
		// Mid-connection attach: the encoder's HPACK dynamic table was built
		// across HEADERS frames we never observed, so it has irrecoverably
		// diverged from ours. Latch desync so we stop trusting this connection
		// (see hpackDesynced). Counter is exposed via HPACKErrors() for
		// telemetry.
		s.hpackErrors++
		s.hpackDesynced = true
		if !isNew {
			s.rechargeStream(s.headersStreamID, st)
		}
		return akinet.ParsedNetworkTraffic{}, false
	}

	if s.headersEndStream {
		// A new stream ending on HEADERS is never stored or charged.
		s.removeStream(s.headersStreamID)
		return s.emit(st, s.headersStreamID, now, ifaceTag)
	}
	if isNew {
		s.insertStream(st)
		return akinet.ParsedNetworkTraffic{}, false
	}
	s.rechargeStream(s.headersStreamID, st)
	return akinet.ParsedNetworkTraffic{}, false
}

// Header emission past the budget is disabled, but decoding must continue to
// update HPACK's dynamic table.
func (s *h2State) retainHeader(st *h2Stream, f hpack.HeaderField) {
	size := len(f.Name) + len(f.Value) + 32
	if st.headerBytes+size > h2MaxStreamHeaderBytes {
		s.hpack.SetEmitEnabled(false)
		return
	}
	st.headerBytes += size
	switch f.Name {
	case ":method":
		st.method = f.Value
	case ":path":
		st.path = f.Value
	case ":authority":
		st.authority = f.Value
	case ":scheme":
		st.scheme = f.Value
	case ":status":
		if n, err := strconv.Atoi(f.Value); err == nil {
			st.status = n
		}
	default:
		if !isPseudoHeader(f.Name) {
			st.header.Add(f.Name, f.Value)
		}
		if f.Name == "content-type" && len(f.Value) >= len("application/grpc") &&
			f.Value[:len("application/grpc")] == "application/grpc" {
			st.isGRPC = true
		}
	}
}

// leastActive returns the stored stream idle for the most frames, skipping
// except, which is the stream being charged or not yet stored.
func (s *h2State) leastActive(except uint32) (uint32, bool) {
	victim, oldest, found := uint32(0), uint64(0), false
	for id, st := range s.streams {
		if id == except {
			continue
		}
		if !found || st.lastActive < oldest {
			victim, oldest, found = id, st.lastActive, true
		}
	}
	return victim, found
}

func (s *h2State) insertStream(st *h2Stream) {
	// Eviction is O(h2MaxStreams); revisit if it shows in profiles.
	if len(s.streams) >= h2MaxStreams {
		if victim, ok := s.leastActive(s.headersStreamID); ok {
			s.removeStream(victim)
		}
	}
	s.streams[s.headersStreamID] = st
	s.rechargeStream(s.headersStreamID, st)
}

// rechargeStream keeps the flow total equal to what its stored streams retain.
// Only the stream that changed is protected from flow-budget eviction.
func (s *h2State) rechargeStream(id uint32, st *h2Stream) {
	s.flowBytes += len(st.body) + st.grpcBytes + st.headerBytes - st.flowCharge
	st.flowCharge = len(st.body) + st.grpcBytes + st.headerBytes
	for s.flowBytes > h2MaxFlowBytes {
		victim, ok := s.leastActive(id)
		if !ok {
			return
		}
		s.removeStream(victim)
	}
}

func (s *h2State) removeStream(id uint32) {
	st := s.streams[id]
	if st == nil {
		return
	}
	s.flowBytes -= st.flowCharge
	delete(s.streams, id)
}

func (s *h2State) handleData(flags uint8, streamID uint32, payload []byte, now time.Time, ifaceTag string) (akinet.ParsedNetworkTraffic, bool) {
	// Strip padding.
	if flags&h2FlagPadded != 0 && len(payload) > 0 {
		padLen := int(payload[0])
		if 1+padLen <= len(payload) {
			payload = payload[1 : len(payload)-padLen]
		}
	}

	st := s.streams[streamID]
	if st == nil {
		// DATA before HEADERS — drop.
		return akinet.ParsedNetworkTraffic{}, false
	}
	st.lastActive = s.frames

	// For gRPC streams, peel off as many complete length-prefixed messages
	// as st.body contains. Each message becomes its own entry in
	// st.grpcMessages so the downstream emitter can attach the
	// per-message bytes to its event. Partial trailing bytes stay in
	// st.body until the next DATA frame arrives.
	if st.isGRPC {
		// Splitting out messages moves bytes from body to grpcBytes, so only
		// this append grows what the stream keeps.
		cut := false
		if !st.truncated {
			avail := h2MaxStreamBytes - len(st.body) - st.grpcBytes
			if len(payload) > avail {
				payload = payload[:avail]
				cut = true
			}
			st.body = append(st.body, payload...)
		}
		for !st.truncated && len(st.body) >= 5 {
			compressedFlag := st.body[0]
			_ = compressedFlag // surfaced via grpc-encoding header; we just demux
			msgLen := binary.BigEndian.Uint32(st.body[1:5])
			// Checked before any arithmetic: 5+msgLen wraps in uint32 for
			// msgLen near 4 GiB.
			if msgLen > h2MaxGRPCMsgLen {
				st.truncateGRPC()
				break
			}
			if len(st.body)-5 < int(msgLen) {
				// Incomplete message — wait for the next DATA frame.
				break
			}
			// Splitting adds the message's slice header; never split when that
			// would exceed the stream's retained-byte budget.
			if st.grpcBytes+5+int(msgLen)+h2GRPCMsgOverhead > h2MaxStreamBytes {
				st.truncateGRPC()
				break
			}
			msg := append([]byte(nil), st.body[5:5+msgLen]...)
			st.grpcMessages = append(st.grpcMessages, msg)
			st.grpcBytes += 5 + len(msg) + h2GRPCMsgOverhead
			st.body = st.body[5+msgLen:]
			if len(st.body)+st.grpcBytes > h2MaxStreamBytes {
				st.truncateGRPC()
				break
			}
		}
		if cut {
			st.truncateGRPC()
		}
	} else if !st.truncated {
		avail := h2MaxStreamBytes - len(st.body)
		if avail > 0 {
			if len(payload) > avail {
				payload = payload[:avail]
			}
			st.body = append(st.body, payload...)
		}
	}

	if flags&h2FlagEndStream != 0 {
		return s.emitStream(streamID, now, ifaceTag)
	}
	s.rechargeStream(streamID, st)
	return akinet.ParsedNetworkTraffic{}, false
}

// truncateGRPC stops reassembly for the rest of the stream, keeping the
// messages already split out.
func (st *h2Stream) truncateGRPC() {
	st.truncated = true
	st.body = nil
}

// emitStream produces a ParsedNetworkTraffic from a completed stream and
// removes the stream state.
func (s *h2State) emitStream(streamID uint32, now time.Time, ifaceTag string) (akinet.ParsedNetworkTraffic, bool) {
	st := s.streams[streamID]
	s.removeStream(streamID)
	return s.emit(st, streamID, now, ifaceTag)
}

func (s *h2State) emit(st *h2Stream, streamID uint32, now time.Time, ifaceTag string) (akinet.ParsedNetworkTraffic, bool) {
	if st == nil {
		return akinet.ParsedNetworkTraffic{}, false
	}

	pnt := akinet.ParsedNetworkTraffic{
		Interface:         ifaceTag,
		TransportSecurity: akinet.TransportSecurityTLS,
		ObservationTime:   st.start,
		FinalPacketTime:   now,
	}

	// For gRPC, the "body" we attach to the emitted event is the
	// concatenation of the protobuf-message payloads with their
	// length-prefix framing stripped. This matches what an application-
	// layer gRPC handler observes (the protobuf bytes, not the framing).
	// We also stamp synthetic headers so downstream observability can
	// tell a gRPC event apart from a plain h2 event:
	//   x-pi-grpc-messages: <count>
	//   x-pi-grpc-total-bytes: <bytes>
	//   x-pi-grpc-truncated: true when either size limit was exceeded
	body := st.body
	if st.isGRPC {
		total := 0
		for _, m := range st.grpcMessages {
			total += len(m)
		}
		body = make([]byte, 0, total)
		for _, m := range st.grpcMessages {
			body = append(body, m...)
		}
		st.header.Set("X-Pi-Grpc-Messages", strconv.Itoa(len(st.grpcMessages)))
		st.header.Set("X-Pi-Grpc-Total-Bytes", strconv.Itoa(total))
		if st.truncated {
			st.header.Set("X-Pi-Grpc-Truncated", "true")
		}
	}

	if st.method != "" {
		// Request.
		st.finalizeRequestMeta()
		u, err := parseH2RequestURL(st.path)
		if err != nil {
			s.badPaths++
			return akinet.ParsedNetworkTraffic{}, false
		}
		if st.scheme != "" {
			u.Scheme = st.scheme
		}
		if st.authority != "" {
			u.Host = st.authority
			if st.header.Get("Host") == "" {
				st.header.Set("Host", st.authority)
			}
		}
		pnt.Content = akinet.HTTPRequest{
			StreamID:   uuid.UUID(s.bidiID()),
			Seq:        int(streamID),
			Method:     st.method,
			ProtoMajor: 2,
			ProtoMinor: 0,
			URL:        u,
			Host:       st.authority,
			Header:     st.header,
			Body:       memview.New(body),
		}
		return pnt, true
	}
	if st.status != 0 {
		pnt.Content = akinet.HTTPResponse{
			StreamID:   uuid.UUID(s.bidiID()),
			Seq:        int(streamID),
			StatusCode: st.status,
			ProtoMajor: 2,
			ProtoMinor: 0,
			Header:     st.header,
			Body:       memview.New(body),
		}
		return pnt, true
	}
	return akinet.ParsedNetworkTraffic{}, false
}

// parseH2RequestURL parses :path into a URL the way HTTP/1 parses its
// request-target (http.ReadRequest uses url.ParseRequestURI), so the query
// lands in RawQuery and is redacted like any query, instead of staying in
// Path, which is uploaded as the path template. A request without :path
// (CONNECT) gets an empty URL. A :path HTTP/1 would reject returns an error,
// and the caller drops the request: keeping the raw string in Path would
// upload its query unredacted.
func parseH2RequestURL(path string) (*url.URL, error) {
	if path == "" {
		return &url.URL{}, nil
	}
	return url.ParseRequestURI(path)
}

// takeBadPaths returns the number of requests dropped for an invalid :path
// since the last call.
func (s *h2State) takeBadPaths() uint64 {
	n := s.badPaths
	s.badPaths = 0
	return n
}

// finalizeRequestMeta backfills pseudo-headers gRPC clients sometimes omit
// from literal HPACK fields (relying on the dynamic table or a plain Host
// header instead).
func (st *h2Stream) finalizeRequestMeta() {
	if st.authority == "" {
		if h := st.header.Get("Host"); h != "" {
			st.authority = h
		}
	}
	if st.scheme == "" && st.isGRPC {
		st.scheme = "https"
	}
}

func isPseudoHeader(name string) bool {
	return len(name) > 0 && name[0] == ':'
}
