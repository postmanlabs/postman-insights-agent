package events

import (
	"bytes"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/akitasoftware/akita-libs/akinet"
	akihttp "github.com/akitasoftware/akita-libs/akinet/http"
	"github.com/akitasoftware/akita-libs/buffer_pool"
	"github.com/akitasoftware/akita-libs/memview"
	"github.com/postmanlabs/postman-insights-agent/printer"
	"golang.org/x/net/http2/hpack"
)

// feed copies `data` into a single SSLEvent and pushes it through Feed.
// Splits at MaxEventPayload boundaries to mirror what the BPF side does.
func feed(t *testing.T, a *Adapter, pid uint32, ssl uint64, dir uint8, data []byte) {
	t.Helper()
	mono := time.Unix(0, 0)
	for off := 0; off < len(data); off += MaxEventPayload {
		end := off + MaxEventPayload
		if end > len(data) {
			end = len(data)
		}
		ev := &SSLEvent{
			PID:         pid,
			TID:         pid,
			SSLCtx:      ssl,
			Direction:   dir,
			LenCaptured: uint32(end - off),
			LenTotal:    uint32(end - off),
			TimestampNS: uint64(off), // monotonically increasing
		}
		copy(ev.Payload[:], data[off:end])
		a.Feed(ev, mono)
	}
}

func newTestAdapter(t testing.TB) (*Adapter, chan akinet.ParsedNetworkTraffic) {
	t.Helper()
	pool, err := buffer_pool.MakeBufferPool(64*1024*1024, 4096)
	if err != nil {
		t.Fatalf("buffer pool: %v", err)
	}
	fs := akinet.TCPParserFactorySelector{
		akihttp.NewHTTPRequestParserFactory(pool),
		akihttp.NewHTTPResponseParserFactory(pool),
	}
	out := make(chan akinet.ParsedNetworkTraffic, 32)
	return NewAdapter(fs, out), out
}

// One complete HTTP/1.1 request in a single eBPF event yields one HTTPRequest.
func TestAdapter_SimpleRequest(t *testing.T) {
	a, out := newTestAdapter(t)
	req := []byte("GET /hello HTTP/1.1\r\nHost: example.com\r\n\r\n")

	feed(t, a, 100, 0xAAAA, DirEgress, req)

	select {
	case pnt := <-out:
		r, ok := pnt.Content.(akinet.HTTPRequest)
		if !ok {
			t.Fatalf("expected HTTPRequest, got %T", pnt.Content)
		}
		if r.Method != "GET" {
			t.Errorf("Method = %q, want GET", r.Method)
		}
		if r.URL == nil || r.URL.Path != "/hello" {
			t.Errorf("URL path = %v, want /hello", r.URL)
		}
		if pnt.Interface != "ebpf-pid-100" {
			t.Errorf("Interface = %q, want ebpf-pid-100", pnt.Interface)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for HTTPRequest")
	}
}

// A complete HTTP/1.1 response with body yields one HTTPResponse.
func TestAdapter_SimpleResponse(t *testing.T) {
	a, out := newTestAdapter(t)
	resp := []byte("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")

	feed(t, a, 200, 0xBBBB, DirIngress, resp)

	select {
	case pnt := <-out:
		r, ok := pnt.Content.(akinet.HTTPResponse)
		if !ok {
			t.Fatalf("expected HTTPResponse, got %T", pnt.Content)
		}
		if r.StatusCode != 200 {
			t.Errorf("StatusCode = %d, want 200", r.StatusCode)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for HTTPResponse")
	}
}

// HTTP keep-alive: two requests on one flow → two HTTPRequest emissions.
func TestAdapter_PipelinedRequests(t *testing.T) {
	a, out := newTestAdapter(t)
	pipeline := []byte(
		"GET /a HTTP/1.1\r\nHost: x\r\n\r\n" +
			"POST /b HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nfoo")

	feed(t, a, 300, 0xCCCC, DirEgress, pipeline)

	var got []akinet.HTTPRequest
	deadline := time.After(2 * time.Second)
loop:
	for {
		select {
		case pnt := <-out:
			if r, ok := pnt.Content.(akinet.HTTPRequest); ok {
				got = append(got, r)
				if len(got) == 2 {
					break loop
				}
			}
		case <-deadline:
			break loop
		}
	}
	if len(got) != 2 {
		t.Fatalf("got %d requests, want 2", len(got))
	}
	if got[0].Method != "GET" || got[0].URL.Path != "/a" {
		t.Errorf("first: %s %s", got[0].Method, got[0].URL)
	}
	if got[1].Method != "POST" || got[1].URL.Path != "/b" {
		t.Errorf("second: %s %s", got[1].Method, got[1].URL)
	}
	if got[0].Seq == got[1].Seq {
		t.Errorf("pipelined requests should have distinct pair indices, both Seq=%d", got[0].Seq)
	}
}

// Ingress request + egress response on the same TLS connection share StreamID
// and Seq so BackendCollector can pair them (mirrors pcap tcpStream.bidiID).
func TestAdapter_RequestResponsePairing(t *testing.T) {
	a, out := newTestAdapter(t)
	const pid uint32 = 52837
	const sslCtx uint64 = 0xDEADBEEF

	req := []byte("GET / HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n")
	resp := []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")

	feed(t, a, pid, sslCtx, DirIngress, req)
	feed(t, a, pid, sslCtx, DirEgress, resp)

	var reqContent akinet.HTTPRequest
	var respContent akinet.HTTPResponse
	for i := 0; i < 2; i++ {
		pnt := <-out
		switch c := pnt.Content.(type) {
		case akinet.HTTPRequest:
			reqContent = c
		case akinet.HTTPResponse:
			respContent = c
		}
	}

	if reqContent.StreamID != respContent.StreamID {
		t.Fatalf("StreamID mismatch: req=%v resp=%v", reqContent.StreamID, respContent.StreamID)
	}
	if reqContent.Seq != respContent.Seq {
		t.Fatalf("Seq mismatch: req=%d resp=%d", reqContent.Seq, respContent.Seq)
	}
}

// Repeated GET / on keep-alive must not reuse the same pair index.
func TestAdapter_KeepAliveDistinctPairKeys(t *testing.T) {
	a, out := newTestAdapter(t)
	const pid uint32 = 52837
	const sslCtx uint64 = 0xDEADBEEF

	req := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	feed(t, a, pid, sslCtx, DirIngress, req)
	first := (<-out).Content.(akinet.HTTPRequest)

	feed(t, a, pid, sslCtx, DirIngress, req)
	second := (<-out).Content.(akinet.HTTPRequest)

	if first.StreamID != second.StreamID {
		t.Fatalf("keep-alive requests should share StreamID")
	}
	if first.Seq == second.Seq {
		t.Fatalf("keep-alive requests must not collide on Seq: both %d", first.Seq)
	}
}

// GET requests with query strings must preserve RawQuery through the adapter.
func TestAdapter_RequestWithQueryParams(t *testing.T) {
	a, out := newTestAdapter(t)
	cases := []struct {
		name     string
		reqLine  string
		wantPath string
		wantRaw  string
	}{
		{
			name:     "single param",
			reqLine:  "GET /phase5b2?q=hello HTTP/1.1\r\nHost: svc:8443\r\n\r\n",
			wantPath: "/phase5b2",
			wantRaw:  "q=hello",
		},
		{
			name:     "multiple params",
			reqLine:  "GET /phase5b2?foo=bar&baz=1 HTTP/1.1\r\nHost: svc:8443\r\n\r\n",
			wantPath: "/phase5b2",
			wantRaw:  "foo=bar&baz=1",
		},
		{
			name:     "encoded",
			reqLine:  "GET /phase5b2?name=John%20Doe&filter=a%26b HTTP/1.1\r\nHost: svc:8443\r\n\r\n",
			wantPath: "/phase5b2",
			wantRaw:  "name=John%20Doe&filter=a%26b",
		},
		{
			name:     "empty value",
			reqLine:  "GET /phase5b2?key=&other=x HTTP/1.1\r\nHost: svc:8443\r\n\r\n",
			wantPath: "/phase5b2",
			wantRaw:  "key=&other=x",
		},
		{
			name:     "repeated keys",
			reqLine:  "GET /phase5b2?tag=a&tag=b HTTP/1.1\r\nHost: svc:8443\r\n\r\n",
			wantPath: "/phase5b2",
			wantRaw:  "tag=a&tag=b",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			feed(t, a, 800, 0x8000+uint64(len(tc.name)), DirEgress, []byte(tc.reqLine))

			select {
			case pnt := <-out:
				r, ok := pnt.Content.(akinet.HTTPRequest)
				if !ok {
					t.Fatalf("expected HTTPRequest, got %T", pnt.Content)
				}
				if r.Method != "GET" {
					t.Errorf("Method = %q, want GET", r.Method)
				}
				if r.URL == nil {
					t.Fatal("URL is nil")
				}
				if r.URL.Path != tc.wantPath {
					t.Errorf("Path = %q, want %q", r.URL.Path, tc.wantPath)
				}
				if r.URL.RawQuery != tc.wantRaw {
					t.Errorf("RawQuery = %q, want %q", r.URL.RawQuery, tc.wantRaw)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for HTTPRequest")
			}
		})
	}
}

// A single request split across multiple eBPF events (one byte per event)
// is still parsed correctly. This simulates the worst case of TLS records
// arriving as many small SSL_read return values.
func TestAdapter_ChunkedDelivery(t *testing.T) {
	a, out := newTestAdapter(t)
	req := []byte("GET /chunk HTTP/1.1\r\nHost: x\r\n\r\n")

	mono := time.Unix(0, 0)
	for i, b := range req {
		ev := &SSLEvent{
			PID: 400, TID: 400, SSLCtx: 0xDDDD, Direction: DirEgress,
			LenCaptured: 1, LenTotal: 1, TimestampNS: uint64(i),
		}
		ev.Payload[0] = b
		a.Feed(ev, mono)
	}

	select {
	case pnt := <-out:
		r, ok := pnt.Content.(akinet.HTTPRequest)
		if !ok {
			t.Fatalf("expected HTTPRequest, got %T", pnt.Content)
		}
		if r.URL.Path != "/chunk" {
			t.Errorf("URL = %v", r.URL)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out")
	}
}

// Garbage bytes that no factory will ever accept must drop the flow rather
// than buffering forever.
func TestAdapter_GarbageDropsFlow(t *testing.T) {
	a, out := newTestAdapter(t)
	garbage := make([]byte, MaxPendingPerFlow+1024)
	for i := range garbage {
		garbage[i] = '\x00'
	}

	feed(t, a, 500, 0xEEEE, DirEgress, garbage)

	if a.FlowsDropped == 0 {
		t.Errorf("expected FlowsDropped > 0, got 0")
	}
	select {
	case pnt := <-out:
		t.Errorf("unexpected emission: %+v", pnt)
	default:
	}
}

// requestWithBigHeader builds a GET request carrying an X-Big header whose
// value is n bytes long.
func requestWithBigHeader(n int) []byte {
	return []byte("GET /big HTTP/1.1\r\nHost: x\r\nX-Big: " + strings.Repeat("a", n) + "\r\n\r\n")
}

// A header block larger than one event payload stays pending across events
// until its end arrives, and then parses.
func TestAdapter_LargeHeaderAcrossEvents(t *testing.T) {
	a, out := newTestAdapter(t)
	req := requestWithBigHeader(2*MaxEventPayload + 4*1024)

	feed(t, a, 510, 0xF00D, DirEgress, req)

	select {
	case pnt := <-out:
		r, ok := pnt.Content.(akinet.HTTPRequest)
		if !ok {
			t.Fatalf("expected HTTPRequest, got %T", pnt.Content)
		}
		if r.URL.Path != "/big" {
			t.Errorf("URL = %v", r.URL)
		}
		if got := len(r.Header.Get("X-Big")); got != 2*MaxEventPayload+4*1024 {
			t.Errorf("X-Big length = %d, want %d", got, 2*MaxEventPayload+4*1024)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out")
	}
	if a.FlowsDropped != 0 {
		t.Errorf("FlowsDropped = %d, want 0", a.FlowsDropped)
	}
}

// feedGrowing feeds req one event at a time, starting the flow's pending
// buffer at startSize so drain has to grow it. It returns the largest pending
// capacity seen, failing if the bytes held ever exceed the cap.
func feedGrowing(t *testing.T, a *Adapter, pid uint32, ssl uint64, req []byte, startSize int) int {
	t.Helper()
	key := FlowKey{PID: pid, SSLCtx: ssl, Direction: DirEgress}

	feed(t, a, pid, ssl, DirEgress, req[:MaxEventPayload])
	st := a.flows[key]
	if st == nil || st.pending == nil {
		t.Fatal("expected a flow with a pending buffer after the first event")
	}
	small := bytes.NewBuffer(make([]byte, 0, startSize))
	small.Write(st.pending.Bytes())
	st.pending = small

	var maxSeen int
	for off := MaxEventPayload; off < len(req); off += MaxEventPayload {
		end := min(off+MaxEventPayload, len(req))
		feed(t, a, pid, ssl, DirEgress, req[off:end])
		if st.pending == nil {
			// Released: the message completed, or was abandoned.
			continue
		}
		if n := st.pending.Len(); n > MaxPendingBufferSize {
			t.Fatalf("pending = %d bytes, want <= %d", n, MaxPendingBufferSize)
		}
		maxSeen = max(maxSeen, st.pending.Cap())
	}
	return maxSeen
}

// A flow whose pending buffer starts small grows it, one event payload at a
// time, to fit a large header block.
func TestAdapter_PendingBufferGrows(t *testing.T) {
	a, out := newTestAdapter(t)
	const headerLen = 3*MaxEventPayload + 4*1024
	req := requestWithBigHeader(headerLen)

	maxSeen := feedGrowing(t, a, 515, 0xF00F, req, 2*MaxEventPayload)

	if maxSeen <= 2*MaxEventPayload {
		t.Errorf("pending capacity peaked at %d, want growth past %d", maxSeen, 2*MaxEventPayload)
	}
	select {
	case pnt := <-out:
		r, ok := pnt.Content.(akinet.HTTPRequest)
		if !ok {
			t.Fatalf("expected HTTPRequest, got %T", pnt.Content)
		}
		if got := len(r.Header.Get("X-Big")); got != headerLen {
			t.Errorf("X-Big length = %d, want %d", got, headerLen)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out")
	}
	if a.FlowsDropped != 0 {
		t.Errorf("FlowsDropped = %d, want 0", a.FlowsDropped)
	}
}

// A growing pending buffer stops at the cap and abandons the message instead
// of growing without bound.
func TestAdapter_PendingBufferGrowthCapped(t *testing.T) {
	a, out := newTestAdapter(t)
	req := requestWithBigHeader(MaxPendingBufferSize)

	feedGrowing(t, a, 516, 0xF010, req, 2*MaxEventPayload)

	if st := a.flows[FlowKey{PID: 516, SSLCtx: 0xF010, Direction: DirEgress}]; st.pending != nil {
		t.Errorf("pending = %d bytes, want nil after abandoning the message", st.pending.Len())
	}
	select {
	case pnt := <-out:
		t.Errorf("unexpected emission: %+v", pnt)
	default:
	}
}

// A header block that outgrows the pending buffer before it ends abandons
// that message, along with the event that overflowed it, instead of panicking.
// When the header ends in that event, the flow carries on with the next
// message.
func TestAdapter_OversizedHeaderAbandonsMessage(t *testing.T) {
	a, out := newTestAdapter(t)
	req := requestWithBigHeader(MaxPendingBufferSize)

	feed(t, a, 520, 0xF00E, DirEgress, req)

	select {
	case pnt := <-out:
		t.Errorf("unexpected emission: %+v", pnt)
	default:
	}

	feed(t, a, 520, 0xF00E, DirEgress, []byte("GET /next HTTP/1.1\r\nHost: x\r\n\r\n"))
	select {
	case pnt := <-out:
		if r := pnt.Content.(akinet.HTTPRequest); r.URL.Path != "/next" {
			t.Errorf("URL = %v, want /next", r.URL)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for the request after the oversized one")
	}
	if a.FlowsDropped != 0 {
		t.Errorf("FlowsDropped = %d, want 0", a.FlowsDropped)
	}
}

// A message that fits in one event is parsed in place: no pending buffer is
// allocated for it.
func TestAdapter_SingleEventLeavesNoPending(t *testing.T) {
	a, out := newTestAdapter(t)
	req := []byte("GET /one HTTP/1.1\r\nHost: x\r\n\r\n")

	feed(t, a, 530, 0xF011, DirEgress, req)

	<-out
	if st := a.flows[FlowKey{PID: 530, SSLCtx: 0xF011, Direction: DirEgress}]; st.pending != nil {
		t.Errorf("pending = %d bytes, want nil", st.pending.Len())
	}
}

// Bytes an event leaves unconsumed are kept as pending, and the buffer is
// released once the next event completes the message.
func TestAdapter_PendingReleasedAfterMessage(t *testing.T) {
	a, out := newTestAdapter(t)
	key := FlowKey{PID: 531, SSLCtx: 0xF012, Direction: DirEgress}
	req := []byte("GET /split HTTP/1.1\r\nHost: x\r\n\r\n")

	feed(t, a, key.PID, key.SSLCtx, DirEgress, req[:25])
	st := a.flows[key]
	if st.pending == nil || st.pending.Len() != 25 {
		t.Fatalf("pending after first event = %v, want 25 bytes", st.pending)
	}

	feed(t, a, key.PID, key.SSLCtx, DirEgress, req[25:])
	select {
	case pnt := <-out:
		if r := pnt.Content.(akinet.HTTPRequest); r.URL.Path != "/split" {
			t.Errorf("URL = %v", r.URL)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out")
	}
	if st.pending != nil {
		t.Errorf("pending = %d bytes after the message, want nil", st.pending.Len())
	}
}

// A body spread over several events is consumed as it arrives, so nothing is
// kept pending between them.
func TestAdapter_BodyAcrossEventsNotPending(t *testing.T) {
	a, out := newTestAdapter(t)
	key := FlowKey{PID: 532, SSLCtx: 0xF013, Direction: DirEgress}
	body := strings.Repeat("b", 2*MaxEventPayload+100)
	req := []byte("POST /up HTTP/1.1\r\nHost: x\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body)

	for off := 0; off < len(req); off += MaxEventPayload {
		end := min(off+MaxEventPayload, len(req))
		feed(t, a, key.PID, key.SSLCtx, DirEgress, req[off:end])
		if st := a.flows[key]; st.pending != nil {
			t.Fatalf("pending = %d bytes after event at %d, want nil", st.pending.Len(), off)
		}
	}
	select {
	case pnt := <-out:
		r := pnt.Content.(akinet.HTTPRequest)
		if r.Body.String() != body {
			t.Errorf("body length = %d, want %d", r.Body.Len(), len(body))
		}
		r.ReleaseBuffers()
	case <-time.After(2 * time.Second):
		t.Fatal("timed out")
	}
}

// Two distinct (pid, ssl_ctx) flows are tracked independently.
func TestAdapter_DistinctFlows(t *testing.T) {
	a, out := newTestAdapter(t)
	req1 := []byte("GET /one HTTP/1.1\r\nHost: x\r\n\r\n")
	req2 := []byte("GET /two HTTP/1.1\r\nHost: x\r\n\r\n")

	// Interleave bytes from two flows.
	feed(t, a, 600, 0xF001, DirEgress, req1[:10])
	feed(t, a, 700, 0xF002, DirEgress, req2[:10])
	feed(t, a, 600, 0xF001, DirEgress, req1[10:])
	feed(t, a, 700, 0xF002, DirEgress, req2[10:])

	paths := map[string]bool{}
	deadline := time.After(2 * time.Second)
	for len(paths) < 2 {
		select {
		case pnt := <-out:
			if r, ok := pnt.Content.(akinet.HTTPRequest); ok {
				paths[r.URL.Path] = true
			}
		case <-deadline:
			t.Fatalf("only saw %v", paths)
		}
	}
	if !paths["/one"] || !paths["/two"] {
		t.Errorf("expected both /one and /two, got %v", paths)
	}
}

// control sends a control event (KindJava*) through Feed.
func control(a *Adapter, kind uint8, pid uint32, ssl uint64, payload string) {
	ev := &SSLEvent{PID: pid, TID: pid, SSLCtx: ssl, Kind: kind, LenCaptured: uint32(len(payload)), LenTotal: uint32(len(payload))}
	copy(ev.Payload[:], payload)
	a.Feed(ev, time.Unix(0, 0))
}

// A response delimited by the connection's close (no Content-Length) is
// emitted when the Java agent reports the close, and the connection is
// forgotten.
func TestAdapter_JavaCloseCompletesResponse(t *testing.T) {
	a, out := newTestAdapter(t)
	const ssl = 1<<63 | 7
	feed(t, a, 100, ssl, DirIngress, []byte("GET /stream HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	feed(t, a, 100, ssl, DirEgress, []byte("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nall of it"))
	if _, ok := (<-out).Content.(akinet.HTTPRequest); !ok {
		t.Fatal("first message is not the request")
	}
	select {
	case pnt := <-out:
		t.Fatalf("response emitted before the close: %T", pnt.Content)
	default:
	}

	control(a, KindJavaClose, 100, ssl, "")
	select {
	case pnt := <-out:
		resp, ok := pnt.Content.(akinet.HTTPResponse)
		if !ok {
			t.Fatalf("got %T, want HTTPResponse", pnt.Content)
		}
		if resp.StatusCode != 200 {
			t.Errorf("status %d", resp.StatusCode)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the close did not complete the response")
	}
	if n, _ := a.Snapshot(); n != 0 {
		t.Errorf("%d flows left after the close", n)
	}
	if len(a.conns) != 0 {
		t.Errorf("%d connections left after the close", len(a.conns))
	}

	// A close for a connection the adapter does not know is harmless.
	control(a, KindJavaClose, 100, 1<<63|8, "")
}

// HEARTBEATs count Java agents as alive, and capturing when active; an agent
// not heard from for javaAgentAliveFor is no longer counted.
func TestAdapter_JavaHeartbeats(t *testing.T) {
	a, out := newTestAdapter(t)
	control(a, KindJavaHeartbeat, 100, 1<<63, "agent_version=1.0.0\nstate=active\n")
	control(a, KindJavaHeartbeat, 200, 1<<63, "agent_version=1.0.0\nstate=dormant\n")
	control(a, KindJavaHeartbeat, 200, 1<<63, "agent_version=1.0.0\nstate=dormant\n")
	select {
	case pnt := <-out:
		t.Fatalf("a heartbeat produced traffic: %T", pnt.Content)
	default:
	}
	if n, _ := a.Snapshot(); n != 0 {
		t.Errorf("a heartbeat created %d flows", n)
	}
	s := a.Stats()
	if s.JavaAgentsAlive != 2 || s.JavaAgentsCapturing != 1 {
		t.Errorf("alive %d, capturing %d; want 2, 1", s.JavaAgentsAlive, s.JavaAgentsCapturing)
	}

	a.javaAgents[200].lastSeen = time.Now().Add(-javaAgentAliveFor - time.Second)
	s = a.Stats()
	if s.JavaAgentsAlive != 1 || s.JavaAgentsCapturing != 1 {
		t.Errorf("alive %d, capturing %d after one went quiet; want 1, 1", s.JavaAgentsAlive, s.JavaAgentsCapturing)
	}
	a.GC(time.Now(), time.Minute)
	if len(a.javaAgents) != 1 {
		t.Errorf("%d agents kept after GC, want 1", len(a.javaAgents))
	}
}

// Events of a kind the adapter does not know are ignored.
func TestAdapter_UnknownKind(t *testing.T) {
	a, out := newTestAdapter(t)
	control(a, 99, 100, 0xAAAA, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	select {
	case pnt := <-out:
		t.Fatalf("emitted %T", pnt.Content)
	default:
	}
}

// A Java event carries its connection's addresses from the kernel: the
// adapter uses them without a Resolver, for both directions of the
// connection.
func TestAdapter_KernelTuple(t *testing.T) {
	a, out := newTestAdapter(t)
	const ssl = 1<<63 | 9
	tuple := ConnTuple{Family: ConnFamilyInet, LocalPort: 8443, RemotePort: 51234}
	copy(tuple.LocalAddr[:], []byte{10, 0, 0, 5})
	copy(tuple.RemoteAddr[:], []byte{10, 0, 0, 9})
	mono := time.Unix(0, 0)
	for i, m := range []struct {
		dir  uint8
		data string
	}{
		{DirIngress, "GET /tuple HTTP/1.1\r\nHost: example.com\r\n\r\n"},
		{DirEgress, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"},
	} {
		ev := &SSLEvent{PID: 100, TID: 100, SSLCtx: ssl, Direction: m.dir, Tuple: tuple,
			LenCaptured: uint32(len(m.data)), LenTotal: uint32(len(m.data)), TimestampNS: uint64(i)}
		copy(ev.Payload[:], m.data)
		a.Feed(ev, mono)
	}
	req, resp := <-out, <-out
	if req.SrcIP.String() != "10.0.0.9" || req.SrcPort != 51234 || req.DstIP.String() != "10.0.0.5" || req.DstPort != 8443 {
		t.Errorf("request %s:%d -> %s:%d", req.SrcIP, req.SrcPort, req.DstIP, req.DstPort)
	}
	if resp.SrcIP.String() != "10.0.0.5" || resp.SrcPort != 8443 || resp.DstIP.String() != "10.0.0.9" || resp.DstPort != 51234 {
		t.Errorf("response %s:%d -> %s:%d", resp.SrcIP, resp.SrcPort, resp.DstIP, resp.DstPort)
	}
}

// A connection's addresses that first come with its CLOSE (its earlier
// events had none) are those of the response the close completes.
func TestAdapter_KernelTupleOnClose(t *testing.T) {
	a, out := newTestAdapter(t)
	const ssl = 1<<63 | 10
	feed(t, a, 100, ssl, DirIngress, []byte("GET /late HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	feed(t, a, 100, ssl, DirEgress, []byte("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nall of it"))
	if req := <-out; req.SrcIP != nil && !req.SrcIP.IsUnspecified() {
		t.Fatalf("the request has addresses %s:%d before any event carried them", req.SrcIP, req.SrcPort)
	}

	tuple := ConnTuple{Family: ConnFamilyInet, LocalPort: 8443, RemotePort: 51234}
	copy(tuple.LocalAddr[:], []byte{10, 0, 0, 5})
	copy(tuple.RemoteAddr[:], []byte{10, 0, 0, 9})
	a.Feed(&SSLEvent{PID: 100, TID: 100, SSLCtx: ssl, Kind: KindJavaClose, FD: -1, Tuple: tuple}, time.Unix(0, 0))
	select {
	case resp := <-out:
		if resp.SrcIP.String() != "10.0.0.5" || resp.SrcPort != 8443 || resp.DstIP.String() != "10.0.0.9" || resp.DstPort != 51234 {
			t.Errorf("response %s:%d -> %s:%d", resp.SrcIP, resp.SrcPort, resp.DstIP, resp.DstPort)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the close did not complete the response")
	}
}

// Close waits for a Feed in progress, blocked sending on Out, and later Feed
// calls send nothing, so Out can be closed after Close while events still
// arrive.
func TestAdapter_Close(t *testing.T) {
	a, _ := newTestAdapter(t)
	out := make(chan akinet.ParsedNetworkTraffic) // unbuffered: Feed blocks in the send
	a.Out = out
	req := []byte("GET /hello HTTP/1.1\r\nHost: example.com\r\n\r\n")

	fed := make(chan struct{})
	go func() {
		defer close(fed)
		feed(t, a, 100, 0xAAAA, DirEgress, req)
	}()
	closed := make(chan struct{})
	go func() {
		// Close only once the Feed holds the adapter, blocked in the send.
		for a.mu.TryLock() {
			a.mu.Unlock()
			runtime.Gosched()
		}
		a.Close()
		close(closed)
	}()

	select {
	case <-closed:
		t.Fatal("Close returned while a Feed was still sending")
	case <-time.After(200 * time.Millisecond):
	}
	select {
	case <-out:
	case <-time.After(2 * time.Second):
		t.Fatal("the Feed in progress sent nothing")
	}
	<-fed
	<-closed

	close(out)
	feed(t, a, 100, 0xBBBB, DirEgress, req) // would panic sending on the closed Out
}

// The adapter counts the data events it is fed, OpenSSL's with their bytes and
// Java's apart, whether or not they parse; control events are not counted.
func TestAdapter_FedCounters(t *testing.T) {
	a, _ := newTestAdapter(t)
	req := []byte("GET /hello HTTP/1.1\r\nHost: example.com\r\n\r\n")
	feed(t, a, 100, 0xAAAA, DirEgress, req)
	feed(t, a, 100, 0xBBBB, DirEgress, []byte("not http"))
	feed(t, a, 200, 1<<63|7, DirEgress, req)
	control(a, KindJavaHeartbeat, 200, 0, "")

	s := a.Stats()
	if s.EventsFed != 2 || s.BytesFed != uint64(len(req)+len("not http")) || s.JavaEventsFed != 1 {
		t.Errorf("fed events=%d bytes=%d java=%d, want 2, %d, 1", s.EventsFed, s.BytesFed, s.JavaEventsFed, len(req)+len("not http"))
	}
}

// h2StreamState returns the decoder's epoch and whether the stream is still
// tracked, under the adapter and decoder locks.
func h2StreamState(t *testing.T, a *Adapter, key FlowKey, streamID uint32) (uint64, bool) {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	f := a.flows[key]
	if f == nil || f.h2 == nil {
		t.Fatal("ingress HTTP/2 decoder missing")
	}
	f.h2.mu.Lock()
	defer f.h2.mu.Unlock()
	_, ok := f.h2.streams[streamID]
	return f.h2.epoch, ok
}

func TestAdapter_H2RSTStream_EvictsStreamFromBothDirections(t *testing.T) {
	a, _ := newTestAdapter(t)
	const pid uint32 = 600
	const ssl uint64 = 0xBAD
	settings := rawFrame(h2FrameSettings, 0, 0, nil)

	request := append([]byte(H2Preface), settings...)
	request = append(request, grpcHeaders(t, 1)...)
	feed(t, a, pid, ssl, DirEgress, request)
	response := append(settings, buildHeadersFrame(t, 1, false, []hpack.HeaderField{
		{Name: ":status", Value: "200"},
		{Name: "content-type", Value: "application/grpc"},
	})...)
	feed(t, a, pid, ssl, DirIngress, response)

	key := FlowKey{PID: pid, SSLCtx: ssl, Direction: DirIngress}
	if _, ok := h2StreamState(t, a, key, 1); !ok {
		t.Fatal("ingress stream 1 absent before RST_STREAM, want present")
	}

	reset := rawFrame(h2FrameRstStream, 0, 1, []byte{0, 0, 0, 8})
	feed(t, a, pid, ssl, DirEgress, reset)

	if _, ok := h2StreamState(t, a, key, 1); ok {
		t.Error("ingress stream 1 present after egress RST_STREAM, want evicted")
	}
}

// A reset seen on a reused SSL* after the new connection's client preface
// belongs to the new epoch; the other direction still decodes the previous
// connection and must keep its same-numbered stream.
func TestAdapter_H2RSTStream_DifferentConnectionEpochs_KeepsPeerStream(t *testing.T) {
	a, _ := newTestAdapter(t)
	const pid uint32 = 600
	const ssl uint64 = 0xBAD
	settings := rawFrame(h2FrameSettings, 0, 0, nil)
	response := buildHeadersFrame(t, 1, false, []hpack.HeaderField{
		{Name: ":status", Value: "200"},
	})

	request := append([]byte(H2Preface), settings...)
	request = append(request, grpcHeaders(t, 1)...)
	feed(t, a, pid, ssl, DirEgress, request)
	feed(t, a, pid, ssl, DirIngress, append(settings, response...))

	// New connection on the same SSL*: the preface bumps the shared epoch and
	// only the client-write direction has rolled to it so far.
	feed(t, a, pid, ssl, DirEgress, append([]byte(H2Preface), settings...))
	feed(t, a, pid, ssl, DirEgress, rawFrame(h2FrameRstStream, 0, 1, []byte{0, 0, 0, 8}))

	key := FlowKey{PID: pid, SSLCtx: ssl, Direction: DirIngress}
	epoch, ok := h2StreamState(t, a, key, 1)
	if epoch != 0 {
		t.Errorf("ingress epoch=%d, want 0 (previous connection)", epoch)
	}
	if !ok {
		t.Error("ingress stream 1 evicted by a later connection's RST_STREAM, want kept")
	}
}

func TestAdapter_H2ContinuationFlood_DropsOnlyOffendingFlow(t *testing.T) {
	a, out := newTestAdapter(t)
	const pid uint32 = 600
	const ssl uint64 = 0xBAD
	key := FlowKey{PID: pid, SSLCtx: ssl, Direction: DirEgress}

	flood := append([]byte(H2Preface), rawFrame(h2FrameHeaders, 0, 1, []byte{0x82})...)
	for i := 0; i <= h2MaxContinuationFrames; i++ {
		flood = append(flood, rawFrame(h2FrameContinuation, 0, 1, []byte{0x84})...)
	}
	feed(t, a, pid, ssl, DirEgress, flood)

	stats := a.Stats()
	if stats.FlowsDropped != 1 || stats.H2FlowsDropped != 1 {
		t.Fatalf("FlowsDropped = %d, H2FlowsDropped = %d, want 1 and 1", stats.FlowsDropped, stats.H2FlowsDropped)
	}
	if stats.H2DecoderPanics != 0 {
		t.Errorf("H2DecoderPanics = %d after a budget drop, want 0", stats.H2DecoderPanics)
	}
	a.mu.Lock()
	flow := a.flows[key]
	dropped, h2 := flow.dropped, flow.h2
	a.mu.Unlock()
	if !dropped || h2 != nil {
		t.Errorf("flow dropped = %v, h2 = %p, want true and nil", dropped, h2)
	}

	feed(t, a, pid, ssl, DirEgress, buildHeadersFrame(t, 3, true, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":path", Value: "/dropped"},
	}))
	stats = a.Stats()
	if stats.FlowsDropped != 1 || stats.H2FlowsDropped != 1 {
		t.Errorf("after more bytes FlowsDropped = %d, H2FlowsDropped = %d, want 1 and 1", stats.FlowsDropped, stats.H2FlowsDropped)
	}
	select {
	case pnt := <-out:
		t.Fatalf("dropped flow emitted %T, want no output", pnt.Content)
	default:
	}

	request := append([]byte(H2Preface), buildHeadersFrame(t, 1, true, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":path", Value: "/ok"},
	})...)
	feed(t, a, pid, ssl+1, DirEgress, request)
	select {
	case pnt := <-out:
		req, ok := pnt.Content.(akinet.HTTPRequest)
		if !ok {
			t.Fatalf("other flow emitted %T, want HTTPRequest", pnt.Content)
		}
		if req.URL.Path != "/ok" {
			t.Errorf("other flow path = %q, want %q", req.URL.Path, "/ok")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("other flow emitted nothing, want HTTPRequest")
	}
}

func TestAdapter_H2PrefaceInsideSkippedData_KeepsSharedEpochAndPeerResponse(t *testing.T) {
	a, out := newTestAdapter(t)
	const pid uint32 = 600
	const ssl uint64 = 0xBAD
	egress := FlowKey{PID: pid, SSLCtx: ssl, Direction: DirEgress}
	ingress := FlowKey{PID: pid, SSLCtx: ssl, Direction: DirIngress}

	request := append([]byte(H2Preface), grpcHeaders(t, 1)...)
	feed(t, a, pid, ssl, DirEgress, request)
	response := buildHeadersFrame(t, 1, false, []hpack.HeaderField{
		{Name: ":status", Value: "200"},
	})
	feed(t, a, pid, ssl, DirIngress, response)
	feed(t, a, pid, ssl, DirEgress, skippedDataPrefaceAttack(t, 0))

	if epoch, ok := h2StreamState(t, a, ingress, 1); epoch != 0 || !ok {
		t.Fatalf("ingress epoch = %d, stream present = %v, want 0 and true", epoch, ok)
	}
	feed(t, a, pid, ssl, DirEgress, buildDataFrame(1, true, nil))
	feed(t, a, pid, ssl, DirIngress, buildDataFrame(1, true, []byte("response")))

	var reqs []akinet.HTTPRequest
	var resps []akinet.HTTPResponse
	for len(out) > 0 {
		switch msg := (<-out).Content.(type) {
		case akinet.HTTPRequest:
			reqs = append(reqs, msg)
		case akinet.HTTPResponse:
			resps = append(resps, msg)
		default:
			t.Fatalf("emitted %T, want HTTP request or response", msg)
		}
	}
	if len(reqs) != 1 || reqs[0].URL.Path != "/svc/M" || reqs[0].Seq != 1 {
		t.Errorf("requests = %+v, want only real /svc/M on stream 1", reqs)
	}
	if len(resps) != 1 || resps[0].StatusCode != 200 || resps[0].Body.String() != "response" {
		t.Fatalf("responses = %+v, want real 200 response with intact body", resps)
	}
	if len(reqs) == 1 && len(resps) == 1 && reqs[0].StreamID != resps[0].StreamID {
		t.Errorf("request StreamID = %s, response = %s, want matching connection", reqs[0].StreamID, resps[0].StreamID)
	}
	if epoch, ok := h2StreamState(t, a, egress, 1); epoch != 0 || ok {
		t.Errorf("egress epoch = %d, completed stream present = %v, want 0 and false", epoch, ok)
	}
	if stats := a.Stats(); stats.FlowsDropped != 0 || stats.H2FlowsDropped != 0 {
		t.Errorf("FlowsDropped = %d, H2FlowsDropped = %d, want 0 and 0", stats.FlowsDropped, stats.H2FlowsDropped)
	}
}

func TestAdapter_H2RecoveredPanic_DropsOnlyThatFlow(t *testing.T) {
	a, out := newTestAdapter(t)
	const pid uint32 = 600
	const badSSL uint64 = 0xBAD
	const goodSSL uint64 = 0x600D
	badKey := FlowKey{PID: pid, SSLCtx: badSSL, Direction: DirEgress}

	feed(t, a, pid, badSSL, DirEgress, append([]byte(H2Preface), grpcHeaders(t, 1)...))
	a.mu.Lock()
	a.flows[badKey].h2.conn = nil
	a.mu.Unlock()
	before := a.Stats()

	feed(t, a, pid, badSSL, DirEgress, grpcHeaders(t, 3))

	stats := a.Stats()
	if stats.FlowsDropped != before.FlowsDropped+1 || stats.H2FlowsDropped != before.H2FlowsDropped+1 {
		t.Fatalf("drop counters = (%d, %d), before = (%d, %d), want each +1",
			stats.FlowsDropped, stats.H2FlowsDropped, before.FlowsDropped, before.H2FlowsDropped)
	}
	a.mu.Lock()
	flow := a.flows[badKey]
	dropped, h2 := flow.dropped, flow.h2
	a.mu.Unlock()
	if !dropped || h2 != nil {
		t.Errorf("panicking flow dropped = %v, h2 = %p, want true and nil", dropped, h2)
	}

	request := append([]byte(H2Preface), buildHeadersFrame(t, 1, true, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":path", Value: "/unaffected"},
		{Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: "example.com"},
	})...)
	feed(t, a, pid, goodSSL, DirEgress, request)

	select {
	case pnt := <-out:
		req, ok := pnt.Content.(akinet.HTTPRequest)
		if !ok {
			t.Fatalf("other flow emitted %T, want HTTPRequest", pnt.Content)
		}
		if req.URL.Path != "/unaffected" || req.Method != "GET" {
			t.Errorf("other flow request = %s %s, want GET /unaffected", req.Method, req.URL.Path)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("other flow emitted nothing after the first flow's panic")
	}
	if stats := a.Stats(); stats.FlowsDropped != before.FlowsDropped+1 || stats.H2FlowsDropped != before.H2FlowsDropped+1 {
		t.Errorf("healthy flow changed drop counters to (%d, %d)", stats.FlowsDropped, stats.H2FlowsDropped)
	}
}

func TestAdapter_H2RecoveredPanics_CountsEachAndLogsStackOnce(t *testing.T) {
	var logs bytes.Buffer
	prev := printer.Stderr
	printer.Stderr = printer.NewP(&logs)
	t.Cleanup(func() { printer.Stderr = prev })

	a, _ := newTestAdapter(t)
	const pid uint32 = 600
	for _, ssl := range []uint64{0xBAD, 0xBAD2} {
		feed(t, a, pid, ssl, DirEgress, append([]byte(H2Preface), grpcHeaders(t, 1)...))
		a.mu.Lock()
		a.flows[FlowKey{PID: pid, SSLCtx: ssl, Direction: DirEgress}].h2.conn = nil
		a.mu.Unlock()
		feed(t, a, pid, ssl, DirEgress, grpcHeaders(t, 3))
	}

	stats := a.Stats()
	if stats.H2DecoderPanics != 2 || stats.H2FlowsDropped != 2 {
		t.Errorf("H2DecoderPanics = %d, H2FlowsDropped = %d, want 2 and 2", stats.H2DecoderPanics, stats.H2FlowsDropped)
	}
	// One stack per adapter: a repeatable panic across many connections must
	// not flood the customer's logs; the counter carries the rest.
	if n := strings.Count(logs.String(), "HTTP/2 decoder panic"); n != 1 {
		t.Errorf("logged %d decoder panics, want 1:\n%s", n, logs.String())
	}
	if !strings.Contains(logs.String(), "goroutine ") {
		t.Errorf("panic log has no stack:\n%s", logs.String())
	}
}

func TestAdapter_H2GRPCLengthOverflow_TruncatesOnlyThatStream(t *testing.T) {
	a, out := newTestAdapter(t)
	data := append([]byte(H2Preface), grpcHeaders(t, 1)...)
	data = append(data, buildDataFrame(1, true, []byte{0, 0xFF, 0xFF, 0xFF, 0xFF})...)
	data = append(data, buildHeadersFrame(t, 3, true, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":path", Value: "/ok"},
	})...)

	feed(t, a, 600, 0xBAD, DirEgress, data)

	if s := a.Stats(); s.H2FlowsDropped != 0 || s.FlowsDropped != 0 {
		t.Errorf("H2FlowsDropped=%d FlowsDropped=%d, want 0 and 0", s.H2FlowsDropped, s.FlowsDropped)
	}
	var paths []string
	for len(out) > 0 {
		pnt := <-out
		req, ok := pnt.Content.(akinet.HTTPRequest)
		if !ok {
			t.Fatalf("emitted %T, want HTTPRequest", pnt.Content)
		}
		paths = append(paths, req.URL.Path)
	}
	if len(paths) != 2 || paths[0] != "/svc/M" || paths[1] != "/ok" {
		t.Errorf("emitted paths %v, want [/svc/M /ok]", paths)
	}
}

// An HTTP/2 request with an invalid :path is dropped and counted, and the
// next request on the connection is emitted with its query split out.
func TestAdapter_H2BadPath_DroppedAndCounted(t *testing.T) {
	a, out := newTestAdapter(t)
	data := append([]byte(H2Preface), buildHeadersFrame(t, 1, true, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":path", Value: "/%zz?token=s3cr3t"},
	})...)
	data = append(data, buildHeadersFrame(t, 3, true, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":path", Value: "/ok?token=s3cr3t"},
	})...)

	feed(t, a, 600, 0xBAD, DirEgress, data)

	if s := a.Stats(); s.H2BadPaths != 1 || s.FlowsDropped != 0 {
		t.Errorf("H2BadPaths=%d FlowsDropped=%d, want 1 and 0", s.H2BadPaths, s.FlowsDropped)
	}
	if len(out) != 1 {
		t.Fatalf("emitted %d messages, want 1", len(out))
	}
	req := (<-out).Content.(akinet.HTTPRequest)
	if req.URL.Path != "/ok" || req.URL.RawQuery != "token=s3cr3t" {
		t.Errorf("Path, RawQuery = %q, %q, want /ok, token=s3cr3t", req.URL.Path, req.URL.RawQuery)
	}
}

func TestReleaseBuffers_MessageWithoutPoolBuffer_DoesNotPanic(t *testing.T) {
	akinet.HTTPRequest{Method: "GET", Body: memview.New([]byte("x"))}.ReleaseBuffers()
	akinet.HTTPResponse{StatusCode: 200, Body: memview.New([]byte("x"))}.ReleaseBuffers()
}

// One pool chunk, so it is used up by the first body unless released after each response.
func TestReleaseBuffers_OneChunkPool(t *testing.T) {
	hdr := []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 16\r\n\r\n")
	body := []byte(`{"status": "ok"}`)
	tests := []struct {
		name    string
		release bool
		want    []int // body length of each response
	}{
		{"not_released_bodies_after_first_are_empty", false, []int{16, 0, 0, 0, 0}},
		{"released_every_body_is_kept", true, []int{16, 16, 16, 16, 16}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pool, err := buffer_pool.MakeBufferPool(4096, 4096)
			if err != nil {
				t.Fatal(err)
			}
			fs := akinet.TCPParserFactorySelector{akihttp.NewHTTPRequestParserFactory(pool), akihttp.NewHTTPResponseParserFactory(pool)}
			out := make(chan akinet.ParsedNetworkTraffic, 32)
			a := NewAdapter(fs, out)
			var got []int
			for range tt.want {
				feed(t, a, 4747, 0xC0DE, DirEgress, hdr)
				feed(t, a, 4747, 0xC0DE, DirEgress, body)
				select {
				case p := <-out:
					got = append(got, int(p.Content.(akinet.HTTPResponse).Body.Len()))
					if tt.release {
						p.Content.ReleaseBuffers()
					}
				case <-time.After(time.Second):
					t.Fatalf("response %d not emitted", len(got)+1)
				}
			}
			t.Logf("body lengths: %v", got)
			if fmt.Sprint(got) != fmt.Sprint(tt.want) {
				t.Fatalf("body lengths %v, want %v", got, tt.want)
			}
		})
	}
}

// A flow forgotten by GC mid-body (libssl has no close event) must give its
// pool chunks back, or later responses on other flows lose their bodies.
func TestAdapter_GCForgetsFlowMidBody_NextResponseKeepsBody(t *testing.T) {
	pool, err := buffer_pool.MakeBufferPool(4096, 4096)
	if err != nil {
		t.Fatal(err)
	}
	fs := akinet.TCPParserFactorySelector{akihttp.NewHTTPRequestParserFactory(pool), akihttp.NewHTTPResponseParserFactory(pool)}
	out := make(chan akinet.ParsedNetworkTraffic, 8)
	a := NewAdapter(fs, out)

	feed(t, a, 4848, 0xA, DirEgress, []byte("HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\npartia"))
	gcAt := time.Unix(0, 0).Add(time.Hour)
	if n := a.GC(gcAt, 30*time.Second); n != 1 {
		t.Fatalf("GC forgot %d flows, want 1", n)
	}
	for len(out) > 0 {
		m := <-out
		if !m.FinalPacketTime.Before(gcAt.Add(-30 * time.Second)) {
			t.Errorf("FinalPacketTime %v is the GC time, want the last packet's time", m.FinalPacketTime)
		}
		m.Content.ReleaseBuffers()
	}

	feed(t, a, 4848, 0xB, DirEgress, []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
	select {
	case m := <-out:
		if n := m.Content.(akinet.HTTPResponse).Body.Len(); n != 2 {
			t.Fatalf("next response body length %d, want 2: the forgotten flow kept the pool's only chunk", n)
		}
	case <-time.After(time.Second):
		t.Fatal("next response not emitted")
	}
}

// Close must end a parser left mid-body and give chunks back.
func TestAdapter_CloseWithFlowMidBody_ReleaseBuffers(t *testing.T) {
	pool, err := buffer_pool.MakeBufferPool(4096, 4096)
	if err != nil {
		t.Fatal(err)
	}
	fs := akinet.TCPParserFactorySelector{akihttp.NewHTTPRequestParserFactory(pool), akihttp.NewHTTPResponseParserFactory(pool)}
	out := make(chan akinet.ParsedNetworkTraffic, 8)
	a := NewAdapter(fs, out)

	feed(t, a, 4848, 0xA, DirEgress, []byte("HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\npartia"))
	a.Close()

	probe := pool.NewBuffer()
	defer probe.Release()
	// The pool only had one chunk so if it was returned, it can be grabbed here
	if _, err := probe.Write([]byte("x")); err != nil {
		t.Fatalf("buffer was not returned on Close: %v", err)
	}
}

// sslEvents splits data into egress events of at most MaxEventPayload bytes,
// as the BPF side does.
func sslEvents(pid uint32, ssl uint64, data []byte) []*SSLEvent {
	var evs []*SSLEvent
	for off := 0; off < len(data); off += MaxEventPayload {
		end := min(off+MaxEventPayload, len(data))
		ev := &SSLEvent{
			PID:         pid,
			TID:         pid,
			SSLCtx:      ssl,
			Direction:   DirEgress,
			LenCaptured: uint32(end - off),
			LenTotal:    uint32(end - off),
			TimestampNS: uint64(off),
		}
		copy(ev.Payload[:], data[off:end])
		evs = append(evs, ev)
	}
	return evs
}

// BenchmarkAdapter_FeedPendingCycle measures Feed over the pending buffer's
// whole life: a header block that grows it to MaxPendingBufferSize, then
// small requests that are parsed in place and leave no pending buffer.
func BenchmarkAdapter_FeedPendingCycle(b *testing.B) {
	const pid, ssl = 900, 0xBEEF
	const smallPerCycle = 8

	// The request is exactly MaxPendingBufferSize long and its header block
	// ends with its last byte, so the pending buffer must hold all of it.
	overhead := len(requestWithBigHeader(0))
	big := sslEvents(pid, ssl, requestWithBigHeader(MaxPendingBufferSize-overhead))
	small := sslEvents(pid, ssl, []byte("GET /small HTTP/1.1\r\nHost: x\r\n\r\n"))
	cycle := append([]*SSLEvent{}, big...)
	for range smallPerCycle {
		cycle = append(cycle, small...)
	}
	var cycleBytes int64
	for _, ev := range cycle {
		cycleBytes += int64(ev.LenCaptured)
	}

	a, out := newTestAdapter(b)
	key := FlowKey{PID: pid, SSLCtx: ssl, Direction: DirEgress}
	mono := time.Unix(0, 0)
	feedAll := func(evs []*SSLEvent) int {
		emitted := 0
		for _, ev := range evs {
			a.Feed(ev, mono)
			for drained := false; !drained; {
				select {
				case pnt := <-out:
					pnt.Content.ReleaseBuffers()
					emitted++
				default:
					drained = true
				}
			}
		}
		return emitted
	}

	// Check once, untimed, that a cycle does what it claims: the big request's
	// last event fills the pending buffer to MaxPendingBufferSize and completes
	// it, and the buffer is released afterwards.
	last := len(big) - 1
	feedAll(big[:last])
	if st := a.flows[key]; st == nil || st.pending == nil ||
		st.pending.Len()+int(big[last].LenCaptured) != MaxPendingBufferSize {
		b.Fatal("pending buffer will not reach MaxPendingBufferSize")
	}
	if got := feedAll(cycle[last:]); got != 1+smallPerCycle {
		b.Fatalf("emitted %d messages, want %d", got, 1+smallPerCycle)
	}
	if st := a.flows[key]; st.pending != nil || a.FlowsDropped != 0 {
		b.Fatalf("pending = %v, FlowsDropped = %d after a cycle, want nil, 0", st.pending, a.FlowsDropped)
	}

	b.SetBytes(cycleBytes)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		feedAll(cycle)
	}
}
