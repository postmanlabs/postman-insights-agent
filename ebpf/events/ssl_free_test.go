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
// by (pid, SSL*), so SSL_free (KindSSLFree) must end it; otherwise the next
// connection inherits it until the idle timeout (INS-622).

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
func TestAdapter_SSLFree_H2ThenH1(t *testing.T) {
	a, out := newTestAdapter(t)
	const pid, ssl = 900, 0x5511

	feed(t, a, pid, ssl, DirIngress, h2Request(t, "/h2"))
	if paths, _ := drainMessages(out); len(paths) != 1 || paths[0] != "/h2" {
		t.Fatalf("HTTP/2 connection: requests %v, want [/h2]", paths)
	}
	control(a, KindSSLFree, pid, ssl, "")

	feed(t, a, pid, ssl, DirIngress, []byte("GET /h1 HTTP/1.1\r\nHost: x\r\n\r\n"))
	feed(t, a, pid, ssl, DirEgress, []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
	paths, statuses := drainMessages(out)
	if len(paths) != 1 || paths[0] != "/h1" || len(statuses) != 1 || statuses[0] != 200 {
		t.Errorf("HTTP/1.1 connection on the reused SSL*: requests %v, responses %v; want [/h1] and [200]", paths, statuses)
	}
	if s := a.Stats(); s.ConnsClosed != 1 {
		t.Errorf("ConnsClosed = %d, want 1", s.ConnsClosed)
	}
}

// An HTTP/1.1 connection on an SSL* whose last connection closed with its
// request body unfinished. The unfinished request is emitted as it was at the
// close, as the idle timeout and the Java agent's close do.
func TestAdapter_SSLFree_UnfinishedH1ThenH1(t *testing.T) {
	a, out := newTestAdapter(t)
	const pid, ssl = 901, 0x5512

	feed(t, a, pid, ssl, DirIngress, []byte("POST /first HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n0123456789"))
	control(a, KindSSLFree, pid, ssl, "")
	feed(t, a, pid, ssl, DirIngress, []byte("GET /second HTTP/1.1\r\nHost: x\r\n\r\n"))
	if paths, _ := drainMessages(out); len(paths) != 2 || paths[0] != "/first" || paths[1] != "/second" {
		t.Errorf("requests %v, want [/first /second]", paths)
	}
}

// An HTTP/2 connection on an SSL* that last carried HTTP/2 starts with a
// fresh HPACK context and witness namespace.
func TestAdapter_SSLFree_H2ThenH2(t *testing.T) {
	a, out := newTestAdapter(t)
	const pid, ssl = 902, 0x5513

	var ids []uuid.UUID
	for _, path := range []string{"/one", "/two"} {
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
		control(a, KindSSLFree, pid, ssl, "")
	}
	if ids[0] == ids[1] {
		t.Errorf("both connections have stream ID %v", ids[0])
	}
}

// A response delimited by the connection's close (no Content-Length) is
// emitted at SSL_free, and the connection is forgotten.
func TestAdapter_SSLFree_CompletesResponse(t *testing.T) {
	a, out := newTestAdapter(t)
	const pid, ssl = 903, 0x5514

	feed(t, a, pid, ssl, DirIngress, []byte("GET /stream HTTP/1.1\r\nHost: x\r\n\r\n"))
	feed(t, a, pid, ssl, DirEgress, []byte("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nall of it"))
	if paths, statuses := drainMessages(out); len(paths) != 1 || len(statuses) != 0 {
		t.Fatalf("before the free: requests %v, responses %v; want 1 request and no response", paths, statuses)
	}
	control(a, KindSSLFree, pid, ssl, "")
	if _, statuses := drainMessages(out); len(statuses) != 1 || statuses[0] != 200 {
		t.Errorf("after the free: responses %v, want [200]", statuses)
	}
	if n, _ := a.Snapshot(); n != 0 || len(a.conns) != 0 {
		t.Errorf("%d flows and %d connections left after the free", n, len(a.conns))
	}
}

// SSL_free of an SSL* the adapter has not seen data on (a handshake that
// failed, another process's) changes nothing and is not counted.
func TestAdapter_SSLFree_Unknown(t *testing.T) {
	a, out := newTestAdapter(t)
	feed(t, a, 904, 0x5515, DirIngress, []byte("GET /kept HTTP/1.1\r\nHost: x\r\n"))
	control(a, KindSSLFree, 904, 0x5516, "")
	control(a, KindSSLFree, 905, 0x5515, "")
	feed(t, a, 904, 0x5515, DirIngress, []byte("\r\n"))
	if paths, _ := drainMessages(out); len(paths) != 1 || paths[0] != "/kept" {
		t.Errorf("requests %v, want [/kept]", paths)
	}
	if s := a.Stats(); s.ConnsClosed != 0 {
		t.Errorf("ConnsClosed = %d, want 0", s.ConnsClosed)
	}
}
