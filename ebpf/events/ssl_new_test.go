// SPDX-License-Identifier: Apache-2.0

package events

import (
	"testing"
	"time"

	"github.com/akitasoftware/akita-libs/akinet"
	"github.com/google/uuid"
	"golang.org/x/net/http2/hpack"
)

// nginx frees an SSL* when a connection closes, and malloc often hands the
// same address to the next connection. The adapter keys a connection's state
// by (pid, SSL*), so SSL_new returning the address (KindSSLNew) must end the
// old connection; otherwise the new one inherits its state until the idle
// timeout (INS-622). SSL_free sends nothing: after SSL_up_ref it does not end
// the connection.

// drainMessages returns the request paths and response statuses emitted so
// far, in order.
func drainMessages(out chan akinet.ParsedNetworkTraffic) (paths []string, statuses []int) {
	deadline := time.After(300 * time.Millisecond)
	for {
		select {
		case pnt := <-out:
			switch c := pnt.Content.(type) {
			case akinet.HTTPRequest:
				if c.URL != nil {
					paths = append(paths, c.URL.Path)
				}
			case akinet.HTTPResponse:
				statuses = append(statuses, c.StatusCode)
			}
		case <-deadline:
			return paths, statuses
		}
	}
}

func h2Request(t *testing.T, path string) []byte {
	t.Helper()
	return append([]byte(H2Preface), buildHeadersFrame(t, 1, true, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":scheme", Value: "https"},
		{Name: ":path", Value: path},
		{Name: ":authority", Value: "x"},
	})...)
}

// An HTTP/1.1 connection on an SSL* that last carried HTTP/2.
func TestAdapter_SSLNew_H2ThenH1(t *testing.T) {
	a, out := newTestAdapter(t)
	const pid, ssl = 900, 0x5511

	feed(t, a, pid, ssl, DirIngress, h2Request(t, "/h2"))
	if paths, _ := drainMessages(out); len(paths) != 1 || paths[0] != "/h2" {
		t.Fatalf("HTTP/2 connection: requests %v, want [/h2]", paths)
	}
	control(a, KindSSLNew, pid, ssl, "")

	feed(t, a, pid, ssl, DirIngress, []byte("GET /h1 HTTP/1.1\r\nHost: x\r\n\r\n"))
	feed(t, a, pid, ssl, DirEgress, []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
	paths, statuses := drainMessages(out)
	if len(paths) != 1 || paths[0] != "/h1" || len(statuses) != 1 || statuses[0] != 200 {
		t.Errorf("HTTP/1.1 connection on the reused SSL*: requests %v, responses %v; want [/h1] and [200]", paths, statuses)
	}
	if s := a.Stats(); s.ConnsReused != 1 {
		t.Errorf("ConnsReused = %d, want 1", s.ConnsReused)
	}
}

// An HTTP/1.1 connection on an SSL* whose last connection closed with its
// request body unfinished. The unfinished request is emitted as it was at the
// close, as the idle timeout and the Java agent's close do.
func TestAdapter_SSLNew_UnfinishedH1ThenH1(t *testing.T) {
	a, out := newTestAdapter(t)
	const pid, ssl = 901, 0x5512

	feed(t, a, pid, ssl, DirIngress, []byte("POST /first HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n0123456789"))
	control(a, KindSSLNew, pid, ssl, "") // the connection closed; SSL_new returns its SSL* again
	feed(t, a, pid, ssl, DirIngress, []byte("GET /second HTTP/1.1\r\nHost: x\r\n\r\n"))
	if paths, _ := drainMessages(out); len(paths) != 2 || paths[0] != "/first" || paths[1] != "/second" {
		t.Errorf("requests %v, want [/first /second]", paths)
	}
}

// An HTTP/2 connection on an SSL* that last carried HTTP/2 starts with a
// fresh HPACK context and witness namespace.
func TestAdapter_SSLNew_H2ThenH2(t *testing.T) {
	a, out := newTestAdapter(t)
	const pid, ssl = 902, 0x5513

	var ids []uuid.UUID
	for _, path := range []string{"/one", "/two"} {
		control(a, KindSSLNew, pid, ssl, "")
		feed(t, a, pid, ssl, DirIngress, h2Request(t, path))
		select {
		case pnt := <-out:
			r, ok := pnt.Content.(akinet.HTTPRequest)
			if !ok || r.URL == nil || r.URL.Path != path {
				t.Fatalf("got %+v, want the request for %s", pnt.Content, path)
			}
			ids = append(ids, r.StreamID)
		case <-time.After(2 * time.Second):
			t.Fatalf("no request for %s", path)
		}
	}
	if ids[0] == ids[1] {
		t.Errorf("both connections have stream ID %v", ids[0])
	}
}

// A response delimited by the connection's close (no Content-Length) is
// emitted when SSL_new returns its SSL* for the next connection, ending when
// it was last seen (not when the SSL* came back), and the old connection is
// forgotten.
func TestAdapter_SSLNew_CompletesResponse(t *testing.T) {
	a, out := newTestAdapter(t)
	const pid, ssl = 903, 0x5514

	feed(t, a, pid, ssl, DirIngress, []byte("GET /stream HTTP/1.1\r\nHost: x\r\n\r\n"))
	feed(t, a, pid, ssl, DirEgress, []byte("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nall of it"))
	if paths, statuses := drainMessages(out); len(paths) != 1 || len(statuses) != 0 {
		t.Fatalf("before the next SSL_new: requests %v, responses %v; want 1 request and no response", paths, statuses)
	}
	lastSeen := a.flows[FlowKey{PID: pid, SSLCtx: ssl, Direction: DirEgress}].lastSeen
	// The SSL* comes back 5 s after the response's last bytes.
	a.Feed(&SSLEvent{PID: pid, TID: pid, SSLCtx: ssl, Kind: KindSSLNew, TimestampNS: uint64(lastSeen.Add(5 * time.Second).UnixNano())}, time.Unix(0, 0))
	select {
	case pnt := <-out:
		resp, ok := pnt.Content.(akinet.HTTPResponse)
		if !ok || resp.StatusCode != 200 {
			t.Fatalf("after the next SSL_new: got %+v, want the 200 response", pnt.Content)
		}
		if !pnt.FinalPacketTime.Equal(lastSeen) {
			t.Errorf("FinalPacketTime = %v, want the response's last-seen time %v", pnt.FinalPacketTime, lastSeen)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the next SSL_new did not complete the response")
	}
	if n, _ := a.Snapshot(); n != 0 || len(a.conns) != 0 {
		t.Errorf("%d flows and %d connections left after the next SSL_new", n, len(a.conns))
	}
}

// SSL_new returning an SSL* the adapter has no state for (the usual case, a
// fresh address; or another process's) changes nothing and is not counted.
func TestAdapter_SSLNew_Unknown(t *testing.T) {
	a, out := newTestAdapter(t)
	feed(t, a, 904, 0x5515, DirIngress, []byte("GET /kept HTTP/1.1\r\nHost: x\r\n"))
	control(a, KindSSLNew, 904, 0x5516, "")
	control(a, KindSSLNew, 905, 0x5515, "")
	feed(t, a, 904, 0x5515, DirIngress, []byte("\r\n"))
	if paths, _ := drainMessages(out); len(paths) != 1 || paths[0] != "/kept" {
		t.Errorf("requests %v, want [/kept]", paths)
	}
	if s := a.Stats(); s.ConnsReused != 0 {
		t.Errorf("ConnsReused = %d, want 0", s.ConnsReused)
	}
}

// Without SSL_new, traffic on an SSL* is one connection, whatever happened in
// between (SSL_free after SSL_up_ref sends nothing): its messages keep their
// state.
func TestAdapter_SSLNew_NoEventKeepsConnection(t *testing.T) {
	a, out := newTestAdapter(t)
	const pid, ssl = 906, 0x5517

	feed(t, a, pid, ssl, DirIngress, []byte("POST /body HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n01234"))
	feed(t, a, pid, ssl, DirIngress, []byte("56789GET /next HTTP/1.1\r\nHost: x\r\n\r\n"))
	if paths, _ := drainMessages(out); len(paths) != 2 || paths[0] != "/body" || paths[1] != "/next" {
		t.Errorf("requests %v, want [/body /next]", paths)
	}
}
