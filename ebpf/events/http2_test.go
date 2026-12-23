package events

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/akitasoftware/akita-libs/akinet"
	"github.com/google/uuid"
	"golang.org/x/net/http2/hpack"
)

// buildHeadersFrame constructs an HTTP/2 HEADERS frame with END_HEADERS and
// optionally END_STREAM set.
func buildHeadersFrame(t *testing.T, streamID uint32, endStream bool, fields []hpack.HeaderField) []byte {
	t.Helper()
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	for _, f := range fields {
		if err := enc.WriteField(f); err != nil {
			t.Fatalf("hpack encode: %v", err)
		}
	}
	payload := hbuf.Bytes()
	frame := make([]byte, 9+len(payload))
	// length (24 bits)
	frame[0] = byte(len(payload) >> 16)
	frame[1] = byte(len(payload) >> 8)
	frame[2] = byte(len(payload))
	frame[3] = h2FrameHeaders
	var flags uint8 = h2FlagEndHeaders
	if endStream {
		flags |= h2FlagEndStream
	}
	frame[4] = flags
	// stream ID (31 bits, R bit = 0)
	frame[5] = byte(streamID >> 24)
	frame[6] = byte(streamID >> 16)
	frame[7] = byte(streamID >> 8)
	frame[8] = byte(streamID)
	copy(frame[9:], payload)
	return frame
}

func buildDataFrame(streamID uint32, endStream bool, body []byte) []byte {
	frame := make([]byte, 9+len(body))
	frame[0] = byte(len(body) >> 16)
	frame[1] = byte(len(body) >> 8)
	frame[2] = byte(len(body))
	frame[3] = h2FrameData
	if endStream {
		frame[4] = h2FlagEndStream
	}
	frame[5] = byte(streamID >> 24)
	frame[6] = byte(streamID >> 16)
	frame[7] = byte(streamID >> 8)
	frame[8] = byte(streamID)
	copy(frame[9:], body)
	return frame
}

// TestH2_RequestNoBody — HEADERS with END_STREAM emits an HTTPRequest.
func TestH2_RequestNoBody(t *testing.T) {
	s := newH2State(&tlsConnState{bidiID: akinet.TCPBidiID(uuid.New())})
	frame := buildHeadersFrame(t, 1, true, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":path", Value: "/users/42"},
		{Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: "api.example.com"},
		{Name: "accept", Value: "application/json"},
	})
	out := s.feed(frame, time.Now(), "iface-1")
	if len(out) != 1 {
		t.Fatalf("expected 1 PNT, got %d", len(out))
	}
	req, ok := out[0].Content.(akinet.HTTPRequest)
	if !ok {
		t.Fatalf("expected HTTPRequest, got %T", out[0].Content)
	}
	if req.Method != "GET" {
		t.Errorf("Method = %q, want GET", req.Method)
	}
	if req.URL.Path != "/users/42" {
		t.Errorf("Path = %q, want /users/42", req.URL.Path)
	}
	if req.Host != "api.example.com" {
		t.Errorf("Host = %q, want api.example.com", req.Host)
	}
	if got := req.Header.Get("accept"); got != "application/json" {
		t.Errorf("accept = %q, want application/json", got)
	}
}

// TestH2_RequestWithBody — HEADERS + DATA(END_STREAM) → HTTPRequest with body.
func TestH2_RequestWithBody(t *testing.T) {
	s := newH2State(&tlsConnState{bidiID: akinet.TCPBidiID(uuid.New())})
	headers := buildHeadersFrame(t, 3, false, []hpack.HeaderField{
		{Name: ":method", Value: "POST"},
		{Name: ":path", Value: "/echo"},
		{Name: ":authority", Value: "h2.local"},
	})
	body := buildDataFrame(3, true, []byte(`{"hello":"world"}`))

	all := append(headers, body...)
	out := s.feed(all, time.Now(), "iface-1")
	if len(out) != 1 {
		t.Fatalf("expected 1 PNT, got %d", len(out))
	}
	req := out[0].Content.(akinet.HTTPRequest)
	if req.Method != "POST" {
		t.Errorf("Method = %q", req.Method)
	}
	if req.Body.String() != `{"hello":"world"}` {
		t.Errorf("Body = %q", req.Body.String())
	}
}

// TestH2_Response — :status pseudo-header yields an HTTPResponse.
func TestH2_Response(t *testing.T) {
	s := newH2State(&tlsConnState{bidiID: akinet.TCPBidiID(uuid.New())})
	frame := buildHeadersFrame(t, 1, true, []hpack.HeaderField{
		{Name: ":status", Value: "204"},
		{Name: "content-length", Value: "0"},
	})
	out := s.feed(frame, time.Now(), "iface-1")
	if len(out) != 1 {
		t.Fatalf("expected 1 PNT, got %d", len(out))
	}
	resp, ok := out[0].Content.(akinet.HTTPResponse)
	if !ok {
		t.Fatalf("expected HTTPResponse, got %T", out[0].Content)
	}
	if resp.StatusCode != 204 {
		t.Errorf("StatusCode = %d, want 204", resp.StatusCode)
	}
}

// TestH2_Preface — preface is stripped before frame parsing.
func TestH2_Preface(t *testing.T) {
	s := newH2State(&tlsConnState{bidiID: akinet.TCPBidiID(uuid.New())})
	frame := buildHeadersFrame(t, 1, true, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":path", Value: "/"},
	})
	all := append([]byte(H2Preface), frame...)
	out := s.feed(all, time.Now(), "iface-1")
	if len(out) != 1 {
		t.Fatalf("expected 1 PNT after preface, got %d", len(out))
	}
}

// TestH2_MultipleStreams — interleaved frames on two streams produce two PNTs.
func TestH2_MultipleStreams(t *testing.T) {
	s := newH2State(&tlsConnState{bidiID: akinet.TCPBidiID(uuid.New())})
	h1 := buildHeadersFrame(t, 1, false, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":path", Value: "/a"},
	})
	h3 := buildHeadersFrame(t, 3, false, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":path", Value: "/b"},
	})
	d1 := buildDataFrame(1, true, []byte("first"))
	d3 := buildDataFrame(3, true, []byte("second"))

	// Interleave.
	all := append(h1, h3...)
	all = append(all, d3...)
	all = append(all, d1...)
	out := s.feed(all, time.Now(), "iface-1")
	if len(out) != 2 {
		t.Fatalf("expected 2 PNTs, got %d", len(out))
	}
	paths := map[string]string{}
	for _, p := range out {
		r := p.Content.(akinet.HTTPRequest)
		paths[r.URL.Path] = r.Body.String()
	}
	if paths["/a"] != "first" {
		t.Errorf("stream 1 body = %q, want first", paths["/a"])
	}
	if paths["/b"] != "second" {
		t.Errorf("stream 3 body = %q, want second", paths["/b"])
	}
}

// TestH2_ChunkedDelivery — bytes split across multiple feed calls reassemble.
func TestH2_ChunkedDelivery(t *testing.T) {
	s := newH2State(&tlsConnState{bidiID: akinet.TCPBidiID(uuid.New())})
	frame := buildHeadersFrame(t, 1, true, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":path", Value: "/chunked"},
	})
	var got []akinet.ParsedNetworkTraffic
	// Feed one byte at a time.
	for i := 0; i < len(frame); i++ {
		got = append(got, s.feed(frame[i:i+1], time.Now(), "iface-1")...)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 PNT, got %d", len(got))
	}
	if got[0].Content.(akinet.HTTPRequest).URL.Path != "/chunked" {
		t.Errorf("Path = %q", got[0].Content.(akinet.HTTPRequest).URL.Path)
	}
}

// TestIsHTTP2Preface covers both detection paths.
func TestIsHTTP2Preface(t *testing.T) {
	if !IsHTTP2Preface([]byte(H2Preface)) {
		t.Error("preface bytes should detect as h2")
	}
	settings := []byte{0, 0, 0, h2FrameSettings, 0, 0, 0, 0, 0}
	if !IsHTTP2Preface(settings) {
		t.Error("zero-length SETTINGS frame should detect as h2")
	}
	if IsHTTP2Preface([]byte("GET / HTTP/1.1\r\n")) {
		t.Error("HTTP/1.1 should NOT detect as h2")
	}
}

// Ensure http import isn't pruned.
var _ = http.Header{}

// TestIsHTTP2Frame: mid-stream detection accepts plausible frame headers,
// rejects all-zero garbage (DATA frame on stream 0 is illegal), and rejects
// HTTP/1.1 plaintext.
func TestIsHTTP2Frame(t *testing.T) {
	// A HEADERS frame on stream 1 — a typical first-frame-after-attach.
	hdr := buildHeadersFrame(t, 1, true, []hpack.HeaderField{
		{Name: ":method", Value: "POST"},
		{Name: ":path", Value: "/svc.Foo/Bar"},
	})
	if !IsHTTP2Frame(hdr) {
		t.Error("HEADERS frame should detect as h2")
	}

	// All-zero — type=0 (DATA), stream_id=0 — illegal per RFC 7540 §6.1.
	zeros := make([]byte, 64)
	if IsHTTP2Frame(zeros) {
		t.Error("all-zero garbage must not detect as h2 (DATA on stream 0 is illegal)")
	}

	// HTTP/1.1 ASCII shouldn't be confused with an h2 frame header.
	if IsHTTP2Frame([]byte("GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")) {
		t.Error("HTTP/1.1 request must not detect as h2 frame")
	}

	// SETTINGS on stream != 0 is illegal — must reject.
	badSettings := []byte{0, 0, 0, h2FrameSettings, 0, 0, 0, 0, 1}
	if IsHTTP2Frame(badSettings) {
		t.Error("SETTINGS frame on non-zero stream must not detect")
	}
}

// TestH2_AuthorityFromHostHeader — when :authority is omitted but a plain
// Host header is present (common for gRPC over HTTP/2), the emitted URL must
// not be "https:///path".
func TestH2_AuthorityFromHostHeader(t *testing.T) {
	s := newH2State(&tlsConnState{bidiID: akinet.TCPBidiID(uuid.New())})
	frame := buildHeadersFrame(t, 5, true, []hpack.HeaderField{
		{Name: ":method", Value: "POST"},
		{Name: ":path", Value: "/phase5c2.Greeter/SayHello"},
		{Name: ":scheme", Value: "https"},
		{Name: "host", Value: "localhost:8446"},
		{Name: "content-type", Value: "application/grpc+proto"},
	})
	out := s.feed(frame, time.Now(), "iface-1")
	if len(out) != 1 {
		t.Fatalf("expected 1 PNT, got %d", len(out))
	}
	req := out[0].Content.(akinet.HTTPRequest)
	if req.URL.Host != "localhost:8446" {
		t.Errorf("URL.Host = %q, want localhost:8446", req.URL.Host)
	}
	if got := req.URL.String(); got != "https://localhost:8446/phase5c2.Greeter/SayHello" {
		t.Errorf("URL = %q, want https://localhost:8446/phase5c2.Greeter/SayHello", got)
	}
}

// TestH2_GRPCFraming: a gRPC stream (content-type: application/grpc) with
// a length-prefixed message inside DATA should be decoded and the message
// body should equal the protobuf payload (framing stripped).
func TestH2_GRPCFraming(t *testing.T) {
	s := newH2State(&tlsConnState{bidiID: akinet.TCPBidiID(uuid.New())})

	// Build a gRPC request: HEADERS with :method=POST, :path=/svc/Method,
	// content-type: application/grpc, followed by a DATA frame whose
	// payload is [0 (uncompressed)][4-byte BE length][payload bytes].
	headers := buildHeadersFrame(t, 1, false, []hpack.HeaderField{
		{Name: ":method", Value: "POST"},
		{Name: ":path", Value: "/demo.MyService/Check"},
		{Name: ":authority", Value: "localhost"},
		{Name: ":scheme", Value: "https"},
		{Name: "content-type", Value: "application/grpc+proto"},
	})

	payload := []byte("hello-proto-bytes")
	framed := append([]byte{0, 0, 0, 0, byte(len(payload))}, payload...)
	data := buildDataFrame(1, true, framed)

	got := s.feed(append(headers, data...), time.Now(), "iface-1")
	if len(got) != 1 {
		t.Fatalf("expected 1 PNT, got %d", len(got))
	}
	req, ok := got[0].Content.(akinet.HTTPRequest)
	if !ok {
		t.Fatalf("expected HTTPRequest, got %T", got[0].Content)
	}
	if req.URL.Path != "/demo.MyService/Check" {
		t.Errorf("Path = %q", req.URL.Path)
	}
	if req.Body.String() != string(payload) {
		t.Errorf("Body = %q, want %q (framing should be stripped)", req.Body.String(), payload)
	}
	if req.Header.Get("X-Pi-Grpc-Messages") != "1" {
		t.Errorf("X-Pi-Grpc-Messages = %q, want \"1\"", req.Header.Get("X-Pi-Grpc-Messages"))
	}
	if req.Header.Get("X-Pi-Grpc-Total-Bytes") != "17" {
		t.Errorf("X-Pi-Grpc-Total-Bytes = %q, want \"17\"", req.Header.Get("X-Pi-Grpc-Total-Bytes"))
	}
}

// TestH2_GRPCFramingSplit: a gRPC message that arrives split across two
// DATA frames must be reassembled (framing reassembly).
func TestH2_GRPCFramingSplit(t *testing.T) {
	s := newH2State(&tlsConnState{bidiID: akinet.TCPBidiID(uuid.New())})

	headers := buildHeadersFrame(t, 3, false, []hpack.HeaderField{
		{Name: ":method", Value: "POST"},
		{Name: ":path", Value: "/svc/Foo"},
		{Name: "content-type", Value: "application/grpc"},
	})
	payload := bytes.Repeat([]byte{'x'}, 100)
	framed := append([]byte{0, 0, 0, 0, byte(len(payload))}, payload...)

	// Split the framed bytes mid-payload across two DATA frames.
	part1 := buildDataFrame(3, false, framed[:30])
	part2 := buildDataFrame(3, true, framed[30:])

	got := s.feed(headers, time.Now(), "iface-1")
	got = append(got, s.feed(part1, time.Now(), "iface-1")...)
	got = append(got, s.feed(part2, time.Now(), "iface-1")...)
	if len(got) != 1 {
		t.Fatalf("expected 1 PNT, got %d", len(got))
	}
	req := got[0].Content.(akinet.HTTPRequest)
	if req.Body.String() != string(payload) {
		t.Errorf("reassembled body len=%d, want %d", req.Body.Len(), len(payload))
	}
}

func rawFrame(ftype, flags uint8, streamID uint32, payload []byte) []byte {
	f := buildDataFrame(streamID, false, payload)
	f[3] = ftype
	f[4] = flags
	return f
}

func grpcHeaders(t *testing.T, streamID uint32) []byte {
	return buildHeadersFrame(t, streamID, false, []hpack.HeaderField{
		{Name: ":method", Value: "POST"},
		{Name: ":path", Value: "/svc/M"},
		{Name: "content-type", Value: "application/grpc"},
	})
}

func newTestH2State() *h2State {
	return newH2State(&tlsConnState{bidiID: akinet.TCPBidiID(uuid.New())})
}

func feedH2Chunks(s *h2State, data []byte, now time.Time) (out []akinet.ParsedNetworkTraffic) {
	for off := 0; off < len(data); off += MaxEventPayload {
		out = append(out, s.feed(data[off:min(off+MaxEventPayload, len(data))], now, "iface-1")...)
	}
	return out
}

// skippedDataPrefaceAttack returns a DATA frame large enough to enter skip
// mode, with a forged preface + HEADERS placed so it starts at a capture-event
// boundary inside the skipped payload. prefixLen counts the bytes fed before
// this frame, which is what fixes that alignment.
func skippedDataPrefaceAttack(t *testing.T, prefixLen int) []byte {
	t.Helper()
	payload := make([]byte, h2MaxPendingBytes+2*MaxEventPayload)
	forged := buildHeadersFrame(t, 3, true, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":path", Value: "/forged"},
	})
	attack := append([]byte(H2Preface), forged...)
	offset := MaxEventPayload - (prefixLen+9)%MaxEventPayload
	copy(payload[offset:], attack)
	return rawFrame(h2FrameData, 0, 1, payload)
}

// retainedHeaderBytes uses the RFC 7541 §4.1 size for each header entry.
func retainedHeaderBytes(h http.Header) int {
	n := 0
	for name, values := range h {
		for _, value := range values {
			n += len(name) + len(value) + 32
		}
	}
	return n
}

// streamRetainedBytes measures what a stream holds without trusting the
// decoder's own accounting, so a budget can't pass by undercounting.
func streamRetainedBytes(st *h2Stream) int {
	n := len(st.body) + st.headerBytes
	for _, m := range st.grpcMessages {
		n += len(m) + int(unsafe.Sizeof(m))
	}
	return n
}

func flowRetainedBytes(s *h2State) int {
	n := 0
	for _, st := range s.streams {
		n += streamRetainedBytes(st)
	}
	return n
}

// Each stream holds just under h2MaxStreamBytes: 60 messages of 16000 bytes.
const flowTestMsgs, flowTestMsgSize = 60, 16000

// feedGRPCMessages sends one flowTestMsgSize message per DATA frame; the last
// frame carries END_STREAM when end is set.
func feedGRPCMessages(s *h2State, id uint32, count int, end bool) (out []akinet.ParsedNetworkTraffic) {
	msg := make([]byte, 5+flowTestMsgSize)
	binary.BigEndian.PutUint32(msg[1:5], flowTestMsgSize)
	for i := 0; i < count; i++ {
		out = append(out, s.feed(buildDataFrame(id, end && i == count-1, msg), time.Now(), "iface-1")...)
	}
	return out
}

func fillGRPCStream(t *testing.T, s *h2State, id uint32) {
	s.feed(grpcHeaders(t, id), time.Now(), "iface-1")
	feedGRPCMessages(s, id, flowTestMsgs, false)
}

func assertHeaderCap(t *testing.T, s *h2State, out []akinet.ParsedNetworkTraffic, n int) []akinet.HTTPRequest {
	t.Helper()
	if err := s.BudgetErr(); err != nil {
		t.Fatalf("BudgetErr = %v, want nil", err)
	}
	if s.Desynced() || s.HPACKErrors() != 0 {
		t.Fatalf("HPACK desynced = %v, errors = %d, want no decode errors", s.Desynced(), s.HPACKErrors())
	}
	if len(out) != n {
		t.Fatalf("emitted %d PNTs, want %d", len(out), n)
	}
	reqs := make([]akinet.HTTPRequest, n)
	for i, pnt := range out {
		req, ok := pnt.Content.(akinet.HTTPRequest)
		if !ok {
			t.Fatalf("PNT %d content = %T, want HTTPRequest", i, pnt.Content)
		}
		if got := retainedHeaderBytes(req.Header); got > h2MaxStreamHeaderBytes {
			t.Errorf("PNT %d retained decoded header bytes = %d, want <= %d", i, got, h2MaxStreamHeaderBytes)
		}
		reqs[i] = req
	}
	return reqs
}

func TestH2_GRPCLengthOverLimit_TruncatesStream(t *testing.T) {
	for _, msgLen := range []uint32{0xFFFFFFFA, 0xFFFFFFFB, 0xFFFFFFFF, h2MaxGRPCMsgLen + 1} {
		t.Run(fmt.Sprintf("%#x_msg_skipped_stream_emits_truncated", msgLen), func(t *testing.T) {
			s := newTestH2State()
			prefix := []byte{0, byte(msgLen >> 24), byte(msgLen >> 16), byte(msgLen >> 8), byte(msgLen)}
			data := buildDataFrame(1, true, append(prefix, 'x'))

			out := s.feed(append(grpcHeaders(t, 1), data...), time.Now(), "iface-1")

			if err := s.BudgetErr(); err != nil {
				t.Fatalf("BudgetErr = %v, want nil; recovered panics have prefix %q", err, "http2: decoder panic:")
			}
			if len(out) != 1 {
				t.Fatalf("expected 1 PNT, got %d", len(out))
			}
			h := out[0].Content.(akinet.HTTPRequest).Header
			if h.Get("X-Pi-Grpc-Truncated") != "true" || h.Get("X-Pi-Grpc-Messages") != "0" {
				t.Errorf("truncated=%q messages=%q, want \"true\" and \"0\"",
					h.Get("X-Pi-Grpc-Truncated"), h.Get("X-Pi-Grpc-Messages"))
			}
		})
	}
}

func TestH2_EmptyGRPCMessageFlood_TruncatesWithinStreamBudget(t *testing.T) {
	s := newTestH2State()
	s.feed(grpcHeaders(t, 1), time.Now(), "iface-1")
	empties := make([]byte, 5*10000)

	for i := 0; i < 30; i++ {
		s.feed(buildDataFrame(1, false, empties), time.Now(), "iface-1")
	}

	if err := s.BudgetErr(); err != nil {
		t.Errorf("BudgetErr = %v, want nil", err)
	}
	st := s.streams[1]
	if !st.truncated {
		t.Fatalf("expected stream truncation after %d empty messages", 30*10000)
	}
	// Each empty message still costs a slice header, so counting only its
	// 5-byte prefix would let one stream hold several times h2MaxStreamBytes.
	if n := streamRetainedBytes(st); n > h2MaxStreamBytes {
		t.Errorf("stream retains %d bytes for %d empty messages, want <= %d", n, len(st.grpcMessages), h2MaxStreamBytes)
	}
}

func TestH2_GRPCDataFrameOverflow(t *testing.T) {
	tests := []struct {
		name     string
		messages []int
		trailing bool
	}{
		{
			name:     "second_message_in_final_frame_keeps_complete_first_message",
			messages: []int{h2MaxGRPCMsgLen - 10, 10},
		},
		{
			name:     "trailing_byte_in_final_frame_keeps_largest_complete_message",
			messages: []int{h2MaxGRPCMsgLen},
			trailing: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// gRPC message framing: 1 flag byte + 4-byte BE length.
			var data []byte
			for _, n := range tc.messages {
				off := len(data)
				data = append(data, make([]byte, 5+n)...)
				binary.BigEndian.PutUint32(data[off+1:off+5], uint32(n))
			}
			if tc.trailing {
				data = append(data, 0)
			}

			s := newTestH2State()
			now := time.Now()
			out := s.feed(grpcHeaders(t, 1), now, "iface-1")
			// Send DATA in 16 KiB frames (the h2 default max frame size),
			// leaving the last frame to carry the overflow.
			const frameSize = 16384
			tail := len(data) - frameSize
			for off := 0; off < tail; off += frameSize {
				end := min(off+frameSize, tail)
				out = append(out, s.feed(buildDataFrame(1, false, data[off:end]), now, "iface-1")...)
			}
			out = append(out, s.feed(buildDataFrame(1, true, data[tail:]), now, "iface-1")...)

			if len(out) != 1 {
				t.Fatalf("emitted %d PNTs, want 1", len(out))
			}
			req, ok := out[0].Content.(akinet.HTTPRequest)
			if !ok {
				t.Fatalf("emitted %T, want HTTPRequest", out[0].Content)
			}
			want := tc.messages[0]
			if got := int(req.Body.Len()); got != want {
				t.Errorf("body length = %d, want %d", got, want)
			}
			if got := req.Header.Get("X-Pi-Grpc-Messages"); got != "1" {
				t.Errorf("X-Pi-Grpc-Messages = %q, want \"1\"", got)
			}
			if got := req.Header.Get("X-Pi-Grpc-Total-Bytes"); got != fmt.Sprint(want) {
				t.Errorf("X-Pi-Grpc-Total-Bytes = %q, want %d", got, want)
			}
			if got := req.Header.Get("X-Pi-Grpc-Truncated"); got != "true" {
				t.Errorf("X-Pi-Grpc-Truncated = %q, want \"true\"", got)
			}
		})
	}
}

func TestH2_RSTStream_EvictsStream(t *testing.T) {
	s := newTestH2State()
	for id := uint32(1); id < 2000; id += 2 {
		s.feed(grpcHeaders(t, id), time.Now(), "iface-1")
		s.feed(rawFrame(h2FrameRstStream, 0, id, []byte{0, 0, 0, 8}), time.Now(), "iface-1")
	}

	if len(s.streams) != 0 {
		t.Errorf("streams = %d, want 0", len(s.streams))
	}
	if err := s.BudgetErr(); err != nil {
		t.Errorf("BudgetErr = %v, want nil", err)
	}
}

func TestH2_StreamLimitReached_EvictsLeastRecentlyActive(t *testing.T) {
	s := newTestH2State()
	var out []akinet.ParsedNetworkTraffic
	for id := uint32(1); id < 4000; id += 2 {
		out = append(out, s.feed(grpcHeaders(t, id), time.Now(), "iface-1")...)
	}

	final := uint32(4001)
	done := append(grpcHeaders(t, final), buildDataFrame(final, true, []byte{0, 0, 0, 0, 'x'})...)
	out = append(out, s.feed(done, time.Now(), "iface-1")...)

	if len(s.streams) > h2MaxStreams {
		t.Errorf("streams = %d, want <= %d", len(s.streams), h2MaxStreams)
	}
	if err := s.BudgetErr(); err != nil {
		t.Errorf("BudgetErr = %v, want nil", err)
	}
	if _, ok := s.streams[1]; ok {
		t.Error("stream 1 still present, want evicted")
	}
	if _, ok := s.streams[3999]; !ok {
		t.Error("latest unfinished stream evicted, want present")
	}
	if len(out) != 1 {
		t.Fatalf("emitted %d PNTs, want 1", len(out))
	}
	req, ok := out[0].Content.(akinet.HTTPRequest)
	if !ok || req.Seq != int(final) {
		t.Errorf("emitted stream = %v, want %d", out[0].Content, final)
	}
}

func TestH2_FailedDecodeOnNewStreamAtLimit_KeepsExistingStreams(t *testing.T) {
	s := newTestH2State()
	now := time.Now()
	for id := uint32(1); id < uint32(2*h2MaxStreams); id += 2 {
		s.feed(grpcHeaders(t, id), now, "iface-1")
	}
	newID := uint32(2*h2MaxStreams + 1)

	s.feed(rawFrame(h2FrameHeaders, h2FlagEndHeaders, newID, []byte{0xff, 0x7f}), now, "iface-1")

	if _, ok := s.streams[1]; !ok {
		t.Error("oldest live stream was evicted")
	}
	if _, ok := s.streams[newID]; ok {
		t.Error("new stream was inserted after failed HPACK decode")
	}
	if !s.Desynced() {
		t.Error("Desynced = false, want true")
	}
}

func TestH2_ActiveStreamAtStreamLimit_KeepsActiveStream(t *testing.T) {
	s := newTestH2State()
	now := time.Now()
	out := s.feed(grpcHeaders(t, 1), now, "iface-1")
	// Each batch opens 100 fresh streams, then touches stream 1, so stream 1
	// is never the least recently active when the limit trips and eviction runs.
	const batchSize = 100
	batches := h2MaxStreams/batchSize + 1
	message := []byte{0, 0, 0, 0, 3, 'a', 'b', 'c'}
	for batch := 0; batch < batches; batch++ {
		// Odd stream IDs, in blocks 2*batchSize wide so batches don't overlap.
		first := 2*batch*batchSize + 3
		last := first + 2*batchSize
		for id := first; id < last; id += 2 {
			out = append(out, s.feed(grpcHeaders(t, uint32(id)), now, "iface-1")...)
		}
		out = append(out, s.feed(buildDataFrame(1, false, message), now, "iface-1")...)
	}
	out = append(out, s.feed(buildDataFrame(1, true, message), now, "iface-1")...)

	if err := s.BudgetErr(); err != nil {
		t.Fatalf("BudgetErr = %v, want nil", err)
	}
	if len(out) != 1 {
		t.Fatalf("emitted %d PNTs, want active stream 1's request", len(out))
	}
	req, ok := out[0].Content.(akinet.HTTPRequest)
	if !ok {
		t.Fatalf("emitted %T, want HTTPRequest", out[0].Content)
	}
	if req.Seq != 1 {
		t.Errorf("emitted stream = %d, want 1", req.Seq)
	}
	want := batches + 1
	if got := req.Header.Get("X-Pi-Grpc-Messages"); got != fmt.Sprint(want) {
		t.Errorf("X-Pi-Grpc-Messages = %q, want %d", got, want)
	}
	if n := len(s.streams); n > h2MaxStreams {
		t.Errorf("open streams = %d, want <= %d", n, h2MaxStreams)
	}
}

func TestH2_ContinuationFlood_LatchesBudgetErr(t *testing.T) {
	s := newTestH2State()
	b := rawFrame(h2FrameHeaders, 0, 1, []byte{0x82})
	for i := 0; i <= h2MaxContinuationFrames; i++ {
		b = append(b, rawFrame(h2FrameContinuation, 0, 1, []byte{0x84})...)
	}

	s.feed(b, time.Now(), "iface-1")

	if err := s.BudgetErr(); err == nil || err.Error() != "http2: budget exceeded: continuation frames" {
		t.Errorf("BudgetErr = %v, want continuation frames budget error", err)
	}
}

func TestH2_HugeHeaderBlock_LatchesBudgetErr(t *testing.T) {
	s := newTestH2State()
	b := rawFrame(h2FrameHeaders, 0, 1, make([]byte, 1024))
	for i := 0; i < h2MaxHeaderBlockBytes/(16*1024)+1; i++ {
		b = append(b, rawFrame(h2FrameContinuation, 0, 1, make([]byte, 16*1024))...)
	}

	s.feed(b, time.Now(), "iface-1")

	if err := s.BudgetErr(); err == nil || err.Error() != "http2: budget exceeded: header block bytes" {
		t.Errorf("BudgetErr = %v, want header block bytes budget error", err)
	}
}

func TestH2_IncompleteFrameOverPendingCap_LatchesBudgetErr(t *testing.T) {
	for _, ftype := range []uint8{h2FrameHeaders, h2FrameContinuation, h2FramePushPromise} {
		t.Run(fmt.Sprintf("frame_type_%d_latches_budget_err", ftype), func(t *testing.T) {
			s := newTestH2State()
			prefix := rawFrame(h2FrameSettings, 0, 0, []byte{0, 4, 0xFF, 0xFF, 0xFF})
			payload := make([]byte, h2MaxPendingBytes)
			switch ftype {
			case h2FrameContinuation:
				prefix = append(prefix, rawFrame(h2FrameHeaders, 0, 1, []byte{0x82})...)
			case h2FramePushPromise:
				prefix = append(prefix, buildHeadersFrame(t, 1, false, []hpack.HeaderField{
					{Name: ":method", Value: "GET"},
					{Name: ":path", Value: "/"},
				})...)
				binary.BigEndian.PutUint32(payload[:4], 3)
			}
			hdr := []byte{0xFF, 0xFF, 0xFF, ftype, 0, 0, 0, 0, 1}
			data := append(prefix, hdr...)
			data = append(data, payload...)

			feedH2Chunks(s, data, time.Now())

			if err := s.BudgetErr(); err == nil || err.Error() != "http2: budget exceeded: pending bytes" {
				t.Errorf("BudgetErr = %v, want pending bytes budget error", err)
			}
		})
	}
}

func TestH2_DataFrameOverPendingLimit_TruncatesOnlyThatStream(t *testing.T) {
	s := newTestH2State()
	now := time.Now()
	var out []akinet.ParsedNetworkTraffic
	out = append(out, s.feed(grpcHeaders(t, 1), now, "iface-1")...)

	// A nonzero byte beyond the gRPC prefix catches accidental payload retention.
	payload := make([]byte, h2MaxPendingBytes+64*1024)
	payload[4] = 0x80
	frame := rawFrame(h2FrameData, h2FlagEndStream, 1, payload)
	const chunk = 16 * 1024
	for off := 0; off < len(frame); off += chunk {
		end := min(off+chunk, len(frame))
		out = append(out, s.feed(frame[off:end], now, "iface-1")...)
		if err := s.BudgetErr(); err != nil {
			t.Fatalf("BudgetErr = %v after %d/%d bytes, want nil", err, end, len(frame))
		}
	}

	msg := []byte("ok")
	framed := append([]byte{0, 0, 0, 0, byte(len(msg))}, msg...)
	out = append(out, s.feed(grpcHeaders(t, 3), now, "iface-1")...)
	out = append(out, s.feed(buildDataFrame(3, true, framed), now, "iface-1")...)

	if err := s.BudgetErr(); err != nil {
		t.Fatalf("BudgetErr = %v, want nil", err)
	}
	if len(out) != 2 {
		t.Fatalf("expected 2 PNTs, got %d", len(out))
	}
	req := out[0].Content.(akinet.HTTPRequest)
	if req.Seq != 1 {
		t.Errorf("first PNT Seq = %d, want 1", req.Seq)
	}
	if got := req.Header.Get("X-Pi-Grpc-Truncated"); got != "true" {
		t.Errorf("stream 1 X-Pi-Grpc-Truncated = %q, want \"true\"", got)
	}
	req = out[1].Content.(akinet.HTTPRequest)
	if req.Seq != 3 {
		t.Errorf("second PNT Seq = %d, want 3", req.Seq)
	}
	if got := req.Header.Get("X-Pi-Grpc-Truncated"); got != "" {
		t.Errorf("stream 3 X-Pi-Grpc-Truncated = %q, want unset", got)
	}
	if got := req.Body.String(); got != string(msg) {
		t.Errorf("stream 3 body = %q, want %q", got, msg)
	}
}

func TestH2_PrefaceInsideSkippedData_DiscardsPayloadAndKeepsConnection(t *testing.T) {
	s := newTestH2State()
	now := time.Now()
	data := append([]byte(H2Preface), grpcHeaders(t, 1)...)
	data = append(data, skippedDataPrefaceAttack(t, len(data))...)
	data = append(data, buildDataFrame(1, true, nil)...)

	out := feedH2Chunks(s, data, now)

	if err := s.BudgetErr(); err != nil {
		t.Fatalf("BudgetErr = %v, want nil", err)
	}
	if s.conn.h2Epoch != 0 {
		t.Errorf("epoch = %d, want 0", s.conn.h2Epoch)
	}
	if len(out) != 1 {
		t.Fatalf("emitted %d PNTs, want only real stream 1", len(out))
	}
	req, ok := out[0].Content.(akinet.HTTPRequest)
	if !ok {
		t.Fatalf("emitted %T, want HTTPRequest", out[0].Content)
	}
	if req.URL.Path != "/svc/M" || req.Seq != 1 {
		t.Errorf("path = %q, stream = %d, want /svc/M on stream 1", req.URL.Path, req.Seq)
	}
	if req.Header.Get("X-Pi-Grpc-Truncated") != "true" {
		t.Errorf("X-Pi-Grpc-Truncated = %q, want true", req.Header.Get("X-Pi-Grpc-Truncated"))
	}
}

func TestH2_SkippedPlainData_StopsBodyAtGap(t *testing.T) {
	s := newTestH2State()
	now := time.Now()
	data := buildHeadersFrame(t, 1, false, []hpack.HeaderField{
		{Name: ":method", Value: "POST"},
		{Name: ":path", Value: "/plain"},
	})
	data = append(data, buildDataFrame(1, false, []byte("AAAAAAAAAA"))...)
	data = append(data, rawFrame(h2FrameData, 0, 1, bytes.Repeat([]byte("B"), h2MaxPendingBytes+MaxEventPayload))...)
	data = append(data, buildDataFrame(1, true, []byte("CCCCCCCCCC"))...)

	out := feedH2Chunks(s, data, now)

	if err := s.BudgetErr(); err != nil {
		t.Fatalf("BudgetErr = %v, want nil", err)
	}
	if len(out) != 1 {
		t.Fatalf("emitted %d PNTs, want 1", len(out))
	}
	req := out[0].Content.(akinet.HTTPRequest)
	if got := req.Body.String(); got != "AAAAAAAAAA" {
		t.Errorf("body = %q, want %q without bytes after the skipped frame", got, "AAAAAAAAAA")
	}
}

func TestH2_PrefaceAfterSkippedData_RollsConnectionOnce(t *testing.T) {
	s := newTestH2State()
	now := time.Now()
	data := append([]byte(H2Preface), grpcHeaders(t, 1)...)
	data = append(data, rawFrame(h2FrameData, h2FlagEndStream, 1, make([]byte, h2MaxPendingBytes+MaxEventPayload))...)
	next := append([]byte(H2Preface), grpcHeaders(t, 1)...)
	next = append(next, buildDataFrame(1, true, []byte{0, 0, 0, 0, 1, 'x'})...)
	data = append(data, next...)

	out := feedH2Chunks(s, data, now)

	if s.conn.h2Epoch != 1 {
		t.Errorf("epoch = %d, want 1", s.conn.h2Epoch)
	}
	if s.skipBytes != 0 {
		t.Errorf("skipBytes = %d after reuse, want 0", s.skipBytes)
	}
	if err := s.BudgetErr(); err != nil {
		t.Fatalf("BudgetErr = %v, want nil", err)
	}
	if len(out) != 2 {
		t.Fatalf("emitted %d PNTs, want old and new requests", len(out))
	}
	oldReq := out[0].Content.(akinet.HTTPRequest)
	newReq := out[1].Content.(akinet.HTTPRequest)
	if oldReq.StreamID == newReq.StreamID {
		t.Errorf("old and new StreamID = %s, want distinct connection namespaces", oldReq.StreamID)
	}
	if newReq.Body.String() != "x" {
		t.Errorf("new connection body = %q, want x", newReq.Body.String())
	}
}

func TestH2_SharedEpochDuringSkippedData_ResetsSkipState(t *testing.T) {
	conn := &tlsConnState{bidiID: akinet.TCPBidiID(uuid.New()), h2Seen: true}
	s := newH2State(conn)
	now := time.Now()
	out := feedH2Chunks(s, grpcHeaders(t, 1), now)
	frame := rawFrame(h2FrameData, h2FlagEndStream, 1, make([]byte, h2MaxPendingBytes+2*MaxEventPayload))
	out = append(out, feedH2Chunks(s, frame[:MaxEventPayload], now)...)
	if s.skipBytes == 0 {
		t.Fatal("oversized DATA did not enter skip mode")
	}

	conn.h2Epoch++
	conn.bidiID = akinet.TCPBidiID(uuid.New())
	newHeaders := buildHeadersFrame(t, 3, true, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":path", Value: "/new-connection"},
	})
	out = append(out, feedH2Chunks(s, newHeaders, now)...)

	if err := s.BudgetErr(); err != nil {
		t.Fatalf("BudgetErr = %v, want nil", err)
	}
	if s.skipBytes != 0 {
		t.Errorf("skipBytes = %d after connection reset, want 0", s.skipBytes)
	}
	if len(out) != 1 {
		t.Fatalf("emitted %d PNTs, want only the new connection request", len(out))
	}
	req := out[0].Content.(akinet.HTTPRequest)
	if req.URL.Path != "/new-connection" || req.StreamID != uuid.UUID(conn.bidiID) {
		t.Errorf("path = %q, StreamID = %s, want /new-connection under %s", req.URL.Path, req.StreamID, conn.bidiID)
	}
}

func TestH2_RepeatedHeadersOnOpenStream_CapsRetainedDecodedHeaderBytes(t *testing.T) {
	s := newTestH2State()
	now := time.Now()
	var out []akinet.ParsedNetworkTraffic
	out = append(out, s.feed(grpcHeaders(t, 1), now, "iface-1")...)

	value := strings.Repeat("v", 4096)
	for i := 0; i < 160; i++ {
		// Without indexing, repeated blocks stay small and leave the dynamic table untouched.
		block := buildHeadersFrame(t, 1, false, []hpack.HeaderField{
			{Name: fmt.Sprintf("x-padding-%02d", i), Value: value, Sensitive: true},
		})
		if len(block)-9 >= h2MaxHeaderBlockBytes {
			t.Fatalf("header block = %d bytes, want < %d", len(block)-9, h2MaxHeaderBlockBytes)
		}
		out = append(out, s.feed(block, now, "iface-1")...)
	}
	out = append(out, s.feed(buildDataFrame(1, true, []byte{0, 0, 0, 0, 0}), now, "iface-1")...)

	reqs := assertHeaderCap(t, s, out, 1)
	req := reqs[0]
	if req.Seq != 1 || req.URL.Path != "/svc/M" || req.Method != "POST" {
		t.Errorf("Seq = %d, Path = %q, Method = %q, want 1, /svc/M, POST", req.Seq, req.URL.Path, req.Method)
	}
}

func TestH2_HPACKIndexedAmplification_CapsRetainedDecodedHeaderBytesAndKeepsTableInSync(t *testing.T) {
	s := newTestH2State()
	now := time.Now()
	var out []akinet.ParsedNetworkTraffic
	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	for _, f := range []hpack.HeaderField{
		{Name: ":method", Value: "POST"},
		// Keep the large entry at index 62.
		{Name: ":path", Value: "/svc/M", Sensitive: true},
		{Name: "content-type", Value: "application/grpc", Sensitive: true},
	} {
		if err := enc.WriteField(f); err != nil {
			t.Fatalf("hpack encode: %v", err)
		}
	}
	// One entry below the 4096-byte dynamic-table limit expands on every reference.
	if err := enc.WriteField(hpack.HeaderField{Name: "x-padding", Value: strings.Repeat("v", 4000)}); err != nil {
		t.Fatalf("hpack encode: %v", err)
	}
	// Index 62 is the first dynamic-table entry and fits the one-byte indexed representation.
	for i := 0; i < 3000; i++ {
		block.WriteByte(0xbe)
	}
	payload := block.Bytes()
	if len(payload) >= h2MaxHeaderBlockBytes {
		t.Fatalf("header block = %d bytes, want < %d", len(payload), h2MaxHeaderBlockBytes)
	}
	out = append(out, s.feed(rawFrame(h2FrameHeaders, h2FlagEndHeaders|h2FlagEndStream, 1, payload), now, "iface-1")...)

	var next bytes.Buffer
	nextEnc := hpack.NewEncoder(&next)
	for _, f := range []hpack.HeaderField{
		{Name: ":method", Value: "POST"},
		{Name: ":path", Value: "/after-amplification", Sensitive: true},
		{Name: "content-type", Value: "application/grpc", Sensitive: true},
	} {
		if err := nextEnc.WriteField(f); err != nil {
			t.Fatalf("hpack encode: %v", err)
		}
	}
	next.WriteByte(0xbe)
	frame := rawFrame(h2FrameHeaders, h2FlagEndHeaders|h2FlagEndStream, 3, next.Bytes())
	out = append(out, s.feed(frame, now, "iface-1")...)

	reqs := assertHeaderCap(t, s, out, 2)
	first, second := reqs[0], reqs[1]
	if first.Seq != 1 || first.URL.Path != "/svc/M" {
		t.Errorf("stream 1 Seq = %d, Path = %q, want 1, /svc/M", first.Seq, first.URL.Path)
	}
	if second.Seq != 3 || second.URL.Path != "/after-amplification" || second.Method != "POST" {
		t.Errorf("stream 3 Seq = %d, Path = %q, Method = %q, want 3, /after-amplification, POST",
			second.Seq, second.URL.Path, second.Method)
	}
	if got := second.Header.Get("X-Padding"); got != strings.Repeat("v", 4000) {
		t.Errorf("stream 3 X-Padding length = %d, want 4000", len(got))
	}
}

func fillH2Streams(t *testing.T, s *h2State) {
	t.Helper()
	now := time.Now()
	for id := uint32(1); id < uint32(2*h2MaxStreams); id += 2 {
		s.feed(grpcHeaders(t, id), now, "iface-1")
	}
}

func TestH2_EndStreamHeadersAtStreamLimit_DoesNotEvictLiveStream(t *testing.T) {
	s := newTestH2State()
	fillH2Streams(t, s)
	const id = 2*h2MaxStreams + 1

	out := s.feed(buildHeadersFrame(t, id, true, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":path", Value: "/at-limit"},
		{Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: "example.com"},
	}), time.Now(), "iface-1")

	if len(out) != 1 {
		t.Fatalf("emitted %d PNTs, want the complete GET", len(out))
	}
	req, ok := out[0].Content.(akinet.HTTPRequest)
	if !ok {
		t.Fatalf("emitted %T, want HTTPRequest", out[0].Content)
	}
	if req.Method != "GET" || req.URL.Path != "/at-limit" || req.Seq != id {
		t.Errorf("request = %s %s on stream %d, want GET /at-limit on stream %d", req.Method, req.URL.Path, req.Seq, id)
	}
	if _, ok := s.streams[1]; !ok {
		t.Error("stream 1 evicted by a request that needed no retained stream state")
	}
	if n := len(s.streams); n != h2MaxStreams {
		t.Errorf("open streams = %d, want %d", n, h2MaxStreams)
	}
}

func TestH2_LowestStreamTouchedAtLimit_EvictsSecondLowest(t *testing.T) {
	s := newTestH2State()
	fillH2Streams(t, s)
	now := time.Now()
	s.feed(buildDataFrame(1, false, nil), now, "iface-1")
	const id = 2*h2MaxStreams + 1

	s.feed(grpcHeaders(t, id), now, "iface-1")

	if _, ok := s.streams[1]; !ok {
		t.Error("recently active lowest-ID stream was evicted")
	}
	if _, ok := s.streams[3]; ok {
		t.Error("least recently active second-lowest stream is still present")
	}
	if _, ok := s.streams[id]; !ok {
		t.Errorf("new stream %d was not inserted", id)
	}
	if n := len(s.streams); n != h2MaxStreams {
		t.Errorf("open streams = %d, want %d", n, h2MaxStreams)
	}
}

func TestH2Feed_NilConnection_RecoversPanicAsBudgetErr(t *testing.T) {
	s := newTestH2State()
	s.conn = nil

	out := s.feed(buildHeadersFrame(t, 1, true, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":path", Value: "/panic"},
	}), time.Now(), "iface-1")

	if len(out) != 0 {
		t.Errorf("emitted %d PNTs after the decoder panic, want 0", len(out))
	}
	if err := s.BudgetErr(); err == nil || !strings.HasPrefix(err.Error(), "http2: decoder panic:") {
		t.Errorf("BudgetErr = %v, want decoder panic prefix", err)
	}
}

func TestH2_ExactlyMaxContinuationFrames_EmitsRequest(t *testing.T) {
	fields := []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":path", Value: "/continued"},
		{Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: "example.com"},
		{Name: "x-padding", Value: strings.Repeat("v", 128), Sensitive: true},
	}
	block := buildHeadersFrame(t, 1, true, fields)[9:]
	parts := h2MaxContinuationFrames + 1
	if len(block) < parts {
		t.Fatalf("header block = %d bytes, need at least %d for non-empty fragments", len(block), parts)
	}

	s := newTestH2State()
	now := time.Now()
	var out []akinet.ParsedNetworkTraffic
	head := rawFrame(h2FrameHeaders, h2FlagEndStream, 1, block[:len(block)/parts])
	out = append(out, s.feed(head, now, "iface-1")...)
	for i := 0; i < h2MaxContinuationFrames; i++ {
		start := (i + 1) * len(block) / parts
		end := (i + 2) * len(block) / parts
		flags := uint8(0)
		if i == h2MaxContinuationFrames-1 {
			flags = h2FlagEndHeaders
		}
		frame := rawFrame(h2FrameContinuation, flags, 1, block[start:end])
		out = append(out, s.feed(frame, now, "iface-1")...)
	}

	if err := s.BudgetErr(); err != nil {
		t.Fatalf("BudgetErr = %v, want nil at exactly %d CONTINUATION frames", err, h2MaxContinuationFrames)
	}
	if s.HPACKErrors() != 0 || s.Desynced() {
		t.Fatalf("HPACK errors = %d, desynced = %v, want a valid decoded block", s.HPACKErrors(), s.Desynced())
	}
	if len(out) != 1 {
		t.Fatalf("emitted %d PNTs, want 1", len(out))
	}
	req, ok := out[0].Content.(akinet.HTTPRequest)
	if !ok {
		t.Fatalf("emitted %T, want HTTPRequest", out[0].Content)
	}
	if req.Method != "GET" || req.URL.Path != "/continued" || req.Host != "example.com" {
		t.Errorf("request = %s %s host %q, want GET /continued host example.com", req.Method, req.URL.Path, req.Host)
	}
}

func TestH2_SingleOversizedHeaderBlock_LatchesBudgetErr(t *testing.T) {
	frame := buildHeadersFrame(t, 1, true, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":path", Value: "/large-headers"},
		{Name: ":scheme", Value: "https"},
		{Name: "x-padding", Value: strings.Repeat("v", 2*h2MaxHeaderBlockBytes), Sensitive: true},
	})
	if len(frame)-9 <= h2MaxHeaderBlockBytes {
		t.Fatalf("header block = %d bytes, want > %d", len(frame)-9, h2MaxHeaderBlockBytes)
	}
	if len(frame) > h2MaxPendingBytes {
		t.Fatalf("frame = %d bytes, want to fit the pending budget %d", len(frame), h2MaxPendingBytes)
	}

	s := newTestH2State()
	settings := rawFrame(h2FrameSettings, 0, 0, []byte{0, 4, 0xFF, 0xFF, 0xFF})
	out := feedH2Chunks(s, append(settings, frame...), time.Now())

	if err := s.BudgetErr(); err == nil || err.Error() != "http2: budget exceeded: header block bytes" {
		t.Errorf("BudgetErr = %v, want header block bytes budget error", err)
	}
	if len(out) != 0 {
		t.Errorf("emitted %d PNTs from an over-budget header block, want 0", len(out))
	}
}

// The overhead is untyped so limits built from it stay usable as any integer
// type; this keeps it honest on the platforms the agent is built for.
func TestH2GRPCMsgOverhead_MatchesSliceHeader(t *testing.T) {
	if got, want := h2GRPCMsgOverhead, int(unsafe.Sizeof([]byte(nil))); got != want {
		t.Errorf("h2GRPCMsgOverhead = %d, want the slice header size %d", got, want)
	}
}

func TestH2ResetStreams_OldEpoch_KeepsNewConnectionStream(t *testing.T) {
	s := newTestH2State()
	s.epoch = 1
	s.conn.h2Epoch = 1
	s.streams[1] = &h2Stream{}

	s.resetStreams([]uint32{1}, 0)

	if _, ok := s.streams[1]; !ok {
		t.Error("old connection reset deleted the new connection's stream")
	}
}

func TestH2_StreamsOverFlowBudget_EvictsLeastRecentlyActive(t *testing.T) {
	s := newTestH2State()
	streams := h2MaxFlowBytes/(flowTestMsgs*flowTestMsgSize) + 8
	for i := 0; i < streams; i++ {
		fillGRPCStream(t, s, uint32(2*i+1))
	}

	if err := s.BudgetErr(); err != nil {
		t.Fatalf("BudgetErr = %v, want nil: the flow budget evicts streams, it never drops the flow", err)
	}
	if n := flowRetainedBytes(s); n > h2MaxFlowBytes {
		t.Errorf("flow retains %d bytes across %d streams, want <= %d", n, len(s.streams), h2MaxFlowBytes)
	}
	if _, ok := s.streams[1]; ok {
		t.Error("stream 1, the least recently active, survived past the flow budget")
	}
	if st := s.streams[uint32(2*streams-1)]; st == nil || len(st.grpcMessages) != flowTestMsgs {
		t.Errorf("newest stream evicted or truncated, want it kept with %d messages", flowTestMsgs)
	}
}

func TestH2_ActiveStreamOverFlowBudget_KeepsActiveStream(t *testing.T) {
	s := newTestH2State()
	s.feed(grpcHeaders(t, 1), time.Now(), "iface-1")
	streams := h2MaxFlowBytes/(flowTestMsgs*flowTestMsgSize) + 8
	for i := 0; i < streams; i++ {
		fillGRPCStream(t, s, uint32(2*i+3))
		feedGRPCMessages(s, 1, 1, false)
	}
	out := feedGRPCMessages(s, 1, 1, true)

	if err := s.BudgetErr(); err != nil {
		t.Fatalf("BudgetErr = %v, want nil", err)
	}
	if len(out) != 1 {
		t.Fatalf("emitted %d PNTs, want active stream 1's request", len(out))
	}
	req, ok := out[0].Content.(akinet.HTTPRequest)
	if !ok {
		t.Fatalf("emitted %T, want HTTPRequest", out[0].Content)
	}
	if got, want := req.Header.Get("X-Pi-Grpc-Messages"), fmt.Sprint(streams+1); got != want || req.Seq != 1 {
		t.Errorf("stream %d emitted %s messages, want stream 1 with %s", req.Seq, got, want)
	}
	if got := req.Header.Get("X-Pi-Grpc-Truncated"); got != "" {
		t.Errorf("X-Pi-Grpc-Truncated = %q, want unset", got)
	}
}

// A stream that leaves the decoder must give its bytes back to the flow
// budget, or a long-lived connection would start evicting live streams once
// it had carried h2MaxFlowBytes in total.
func TestH2_ReleasedStreams_FreeFlowBudget(t *testing.T) {
	tests := []struct {
		name    string
		release func(s *h2State, id uint32)
	}{
		{"end_stream_frees_budget", func(s *h2State, id uint32) {
			feedGRPCMessages(s, id, 1, true)
		}},
		{"rst_stream_frees_budget", func(s *h2State, id uint32) {
			s.feed(rawFrame(h2FrameRstStream, 0, id, []byte{0, 0, 0, 8}), time.Now(), "iface-1")
		}},
		{"peer_reset_frees_budget", func(s *h2State, id uint32) {
			s.resetStreams([]uint32{id}, s.epoch)
		}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestH2State()
			batch := h2MaxFlowBytes/(flowTestMsgs*flowTestMsgSize) - 1
			for i := 0; i < batch; i++ {
				id := uint32(2*i + 1)
				fillGRPCStream(t, s, id)
				tc.release(s, id)
			}
			for i := batch; i < 2*batch; i++ {
				fillGRPCStream(t, s, uint32(2*i+1))
			}

			if len(s.streams) != batch {
				t.Errorf("open streams = %d, want the %d of the second batch: released bytes were not returned", len(s.streams), batch)
			}
			for i := batch; i < 2*batch; i++ {
				if st := s.streams[uint32(2*i+1)]; st == nil || len(st.grpcMessages) != flowTestMsgs {
					t.Errorf("stream %d evicted or truncated with the flow under budget", 2*i+1)
				}
			}
		})
	}
}

func TestH2_HeaderFloodAcrossStreams_StaysWithinFlowBudget(t *testing.T) {
	s := newTestH2State()
	value := strings.Repeat("v", 50_000)
	streams := h2MaxFlowBytes/h2MaxStreamHeaderBytes + 8
	for i := 0; i < streams; i++ {
		id := uint32(2*i + 1)
		s.feed(grpcHeaders(t, id), time.Now(), "iface-1")
		for j := 0; j < 6; j++ {
			s.feed(buildHeadersFrame(t, id, false, []hpack.HeaderField{
				{Name: fmt.Sprintf("x-flood-%d", j), Value: value, Sensitive: true},
			}), time.Now(), "iface-1")
		}
	}

	if err := s.BudgetErr(); err != nil {
		t.Fatalf("BudgetErr = %v, want nil", err)
	}
	if n := flowRetainedBytes(s); n > h2MaxFlowBytes {
		t.Errorf("flow retains %d bytes of headers across %d streams, want <= %d", n, len(s.streams), h2MaxFlowBytes)
	}
}

func FuzzH2FeedChunks(f *testing.F) {
	request := rawFrame(h2FrameHeaders, h2FlagEndHeaders|h2FlagEndStream, 1, []byte{0x82, 0x84, 0x87, 0x41, 0x8b, 0x9d, 0x29, 0xad, 0x17, 0x18, 0x63, 0xc7, 0x8f, 0x0b, 0x97})
	f.Add(append([]byte(H2Preface), request...))

	payload := make([]byte, h2MaxPendingBytes+MaxEventPayload)
	settings := rawFrame(h2FrameSettings, 0, 0, []byte{0, 4, 0xFF, 0xFF, 0xFF})
	forged := rawFrame(h2FrameHeaders, h2FlagEndHeaders|h2FlagEndStream, 3, []byte{0x82, 0x84, 0x87, 0x41, 0x8b, 0x9d, 0x29, 0xad, 0x17, 0x18, 0x63, 0xc7, 0x8f, 0x0b, 0x97})
	attack := append(settings, []byte(H2Preface)...)
	attack = append(attack, forged...)
	copy(payload[MaxEventPayload-9:], attack)
	f.Add(rawFrame(h2FrameData, 0, 1, payload))

	continued := rawFrame(h2FrameHeaders, h2FlagEndStream, 1, []byte{0x82})
	continued = append(continued, rawFrame(h2FrameContinuation, 0, 1, []byte{0x84, 0x87, 0x41, 0x8b, 0x9d, 0x29, 0xad, 0x17, 0x18, 0x63, 0xc7, 0x8f, 0x0b, 0x97})...)
	continued = append(continued, rawFrame(h2FrameContinuation, h2FlagEndHeaders, 1, nil)...)
	f.Add(continued)

	f.Fuzz(func(t *testing.T, b []byte) {
		s := newTestH2State()
		now := time.Now()
		for off := 0; off < len(b); {
			size := int(b[off])
			if off+1 < len(b) {
				size = size<<8 | int(b[off+1])
			}
			n := MaxEventPayload - size%MaxEventPayload
			end := min(off+n, len(b))
			s.feed(b[off:end], now, "iface-1")
			off = end
		}
		if err := s.BudgetErr(); err != nil && strings.HasPrefix(err.Error(), "http2: decoder panic:") {
			t.Fatal(err)
		}
	})
}

func FuzzH2Feed(f *testing.F) {
	f.Add(buildDataFrame(1, true, []byte{0, 0xFF, 0xFF, 0xFF, 0xFB}))
	f.Add(rawFrame(h2FrameContinuation, h2FlagEndHeaders, 1, []byte{0x82}))
	f.Fuzz(func(t *testing.T, b []byte) {
		s := newTestH2State()
		hdrs := buildHeadersFrame(t, 1, false, []hpack.HeaderField{
			{Name: ":method", Value: "POST"},
			{Name: "content-type", Value: "application/grpc"},
		})
		s.feed(append(hdrs, b...), time.Now(), "iface-1")
		if err := s.BudgetErr(); err != nil && strings.Contains(err.Error(), "panic") {
			t.Fatal(err)
		}
	})
}

// h2RequestFor feeds one HEADERS(END_STREAM) request with the given :path
// and returns what the decoder emitted.
func h2RequestFor(t *testing.T, s *h2State, streamID uint32, path string) []akinet.ParsedNetworkTraffic {
	t.Helper()
	return s.feed(buildHeadersFrame(t, streamID, true, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":path", Value: path},
		{Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: "api.example.com"},
	}), time.Now(), "iface-1")
}

// TestH2_PathMatchesHTTP1 checks that :path becomes the same URL as the
// HTTP/1 request line, so the query goes through query redaction instead of
// staying in the path template.
func TestH2_PathMatchesHTTP1(t *testing.T) {
	for _, target := range []string{
		"/users/42",
		"/v1/items?token=s3cr3t&user=bob",
		"/health?probe=1",
		"/x?",
		"/a%20b/c?q=a%26b",
		"/a%2Fb?x=1",
		"/search?q=1;2&q=3",
		"*",
	} {
		t.Run(target, func(t *testing.T) {
			h1, err := http.ReadRequest(bufio.NewReader(strings.NewReader(
				"GET " + target + " HTTP/1.1\r\nHost: api.example.com\r\n\r\n")))
			if err != nil {
				t.Fatalf("HTTP/1 parse: %v", err)
			}

			out := h2RequestFor(t, newTestH2State(), 1, target)
			if len(out) != 1 {
				t.Fatalf("expected 1 PNT, got %d", len(out))
			}
			req := out[0].Content.(akinet.HTTPRequest)
			if req.URL.Path != h1.URL.Path || req.URL.RawPath != h1.URL.RawPath ||
				req.URL.RawQuery != h1.URL.RawQuery || req.URL.ForceQuery != h1.URL.ForceQuery {
				t.Errorf("URL = {Path: %q, RawPath: %q, RawQuery: %q, ForceQuery: %v}, HTTP/1 gives {%q, %q, %q, %v}",
					req.URL.Path, req.URL.RawPath, req.URL.RawQuery, req.URL.ForceQuery,
					h1.URL.Path, h1.URL.RawPath, h1.URL.RawQuery, h1.URL.ForceQuery)
			}
			if req.URL.Scheme != "https" || req.URL.Host != "api.example.com" {
				t.Errorf("Scheme, Host = %q, %q, want https, api.example.com", req.URL.Scheme, req.URL.Host)
			}
		})
	}
}

// TestH2_MalformedPath_DropsRequest checks that a :path HTTP/1 would reject
// is dropped and counted, never uploaded with its query in the path, and
// that the connection keeps decoding.
func TestH2_MalformedPath_DropsRequest(t *testing.T) {
	for _, target := range []string{"/%zz?token=s3cr3t", "items?token=s3cr3t"} {
		t.Run(target, func(t *testing.T) {
			if _, err := http.ReadRequest(bufio.NewReader(strings.NewReader(
				"GET " + target + " HTTP/1.1\r\nHost: api.example.com\r\n\r\n"))); err == nil {
				t.Fatalf("HTTP/1 accepts %q; the test needs a target it rejects", target)
			}

			s := newTestH2State()
			if out := h2RequestFor(t, s, 1, target); len(out) != 0 {
				t.Fatalf("expected the request to be dropped, got %+v", out[0].Content)
			}
			if got := s.takeBadPaths(); got != 1 {
				t.Errorf("bad paths = %d, want 1", got)
			}

			out := h2RequestFor(t, s, 3, "/ok?x=1")
			if len(out) != 1 || out[0].Content.(akinet.HTTPRequest).URL.Path != "/ok" {
				t.Fatalf("next stream on the connection: got %+v", out)
			}
		})
	}
}

// TestH2_NoPath keeps a request without :path (CONNECT) with an empty URL.
func TestH2_NoPath(t *testing.T) {
	s := newTestH2State()
	out := s.feed(buildHeadersFrame(t, 1, true, []hpack.HeaderField{
		{Name: ":method", Value: "CONNECT"},
		{Name: ":authority", Value: "api.example.com:443"},
	}), time.Now(), "iface-1")
	if len(out) != 1 {
		t.Fatalf("expected 1 PNT, got %d", len(out))
	}
	if u := out[0].Content.(akinet.HTTPRequest).URL; u.Path != "" || u.RawQuery != "" {
		t.Errorf("URL = %+v, want no path or query", u)
	}
	if got := s.takeBadPaths(); got != 0 {
		t.Errorf("bad paths = %d, want 0", got)
	}
}

// A message starts with its first headers and ends with its stream.
func TestH2_MessageTimes(t *testing.T) {
	headers := func(endStream bool, name, value string) []byte {
		return buildHeadersFrame(t, 1, endStream, []hpack.HeaderField{{Name: name, Value: value}})
	}
	noContent := headers(true, ":status", "204")
	settings := rawFrame(h2FrameSettings, 0, 0, make([]byte, 6))
	for name, tc := range map[string]struct {
		reads      [][]byte // one every 10s, from 10s
		start, end int64    // seconds
	}{
		"headers split across reads": {
			reads: [][]byte{noContent[:4], noContent[4:]},
			start: 10, end: 20,
		},
		"headers after a split frame": {
			reads: [][]byte{settings[:4], append(settings[4:len(settings):len(settings)], noContent...)},
			start: 20, end: 20,
		},
		"ending on headers": {
			reads: [][]byte{headers(true, ":status", "204")},
			start: 10, end: 10,
		},
		"body in several frames": {
			reads: [][]byte{
				headers(false, ":status", "200"),
				buildDataFrame(1, false, []byte("foo")),
				buildDataFrame(1, true, []byte("bar")),
			},
			start: 10, end: 30,
		},
		"trailers": {
			reads: [][]byte{
				headers(false, ":status", "200"),
				buildDataFrame(1, false, []byte("foo")),
				headers(true, "grpc-status", "0"),
			},
			start: 10, end: 30,
		},
		"after an interim response": {
			reads: [][]byte{
				headers(false, ":status", "100"),
				headers(false, ":status", "200"),
				buildDataFrame(1, true, []byte("foo")),
			},
			start: 20, end: 30,
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newTestH2State()
			var out []akinet.ParsedNetworkTraffic
			for i, read := range tc.reads {
				out = append(out, s.feed(read, time.Unix(int64(10*(i+1)), 0), "iface-1")...)
			}
			if len(out) != 1 {
				t.Fatalf("got %d messages, want 1", len(out))
			}
			start, end := out[0].ObservationTime.Unix(), out[0].FinalPacketTime.Unix()
			if start != tc.start || end != tc.end {
				t.Errorf("times = %d to %d, want %d to %d", start, end, tc.start, tc.end)
			}
		})
	}
}
