package trace

import (
	"container/list"
	"io"
	"time"

	"github.com/akitasoftware/akita-libs/akinet"
	"github.com/akitasoftware/akita-libs/memview"
)

const (
	// Shorter than pairCacheExpiration, so that a drop is usually recorded while
	// a request still waiting downstream can be attributed to it.
	heldResponseTimeout = 50 * time.Second

	// Per collector. The DaemonSet has several for each pod it monitors, so
	// these stay small.
	heldResponsesMaxEntries = 1000
	heldResponsesMaxBytes   = 1024 * 1024

	// What a header field costs beyond its text, as the HTTP/2 decoder counts it.
	heldHeaderFieldOverhead = 32
)

// A response that arrived before its request did.
type heldResponse struct {
	key    requestKey
	pnt    akinet.ParsedNetworkTraffic
	heldAt time.Time

	// Records why the response had no request when it arrived.
	countReason func()
}

// size counts the bytes holding the response keeps alive.
func (h heldResponse) size() int64 {
	r := h.pnt.Content.(akinet.HTTPResponse)
	size := r.Body.Len()
	for name, values := range r.Header {
		for _, value := range values {
			size += int64(len(name) + len(value) + heldHeaderFieldOverhead)
		}
	}
	for _, cookie := range r.Cookies {
		size += int64(len(cookie.Raw) + heldHeaderFieldOverhead)
	}
	return size
}

// heldResponses keeps responses in arrival order, bounded in number and in
// total size.
type heldResponses struct {
	byKey map[requestKey]*list.Element
	order *list.List
	bytes int64
}

func newHeldResponses() *heldResponses {
	return &heldResponses{
		byKey: make(map[requestKey]*list.Element),
		order: list.New(),
	}
}

// add holds a copy of h and returns the responses given up to make room for it, which
// include h itself if it is too large to hold at all.
func (hs *heldResponses) add(h heldResponse) (evicted []heldResponse) {
	if old, ok := hs.take(h.key); ok {
		evicted = append(evicted, old)
	}
	if h.size() > heldResponsesMaxBytes {
		return append(evicted, h)
	}

	h.pnt.Content = detachResponse(h.pnt.Content.(akinet.HTTPResponse))
	hs.byKey[h.key] = hs.order.PushBack(h)
	hs.bytes += h.size()

	for hs.order.Len() > heldResponsesMaxEntries || hs.bytes > heldResponsesMaxBytes {
		evicted = append(evicted, hs.remove(hs.order.Front()))
	}
	return evicted
}

func (hs *heldResponses) take(key requestKey) (heldResponse, bool) {
	e, ok := hs.byKey[key]
	if !ok {
		return heldResponse{}, false
	}
	return hs.remove(e), true
}

func (hs *heldResponses) takeOldestBefore(cutoff time.Time) (heldResponse, bool) {
	e := hs.order.Front()
	if e == nil || !e.Value.(heldResponse).heldAt.Before(cutoff) {
		return heldResponse{}, false
	}
	return hs.remove(e), true
}

func (hs *heldResponses) remove(e *list.Element) heldResponse {
	h := hs.order.Remove(e).(heldResponse)
	delete(hs.byKey, h.key)
	hs.bytes -= h.size()
	return h
}

// answers reports whether a held response can belong to the request that
// shares its key. Pipelined requests in packet capture can share one, so there
// the response must have started while the request was still being sent, as an
// early reply does. Otherwise it answers another request, which may be one a
// filter removed. eBPF, which captures the TLS traffic, gives every exchange its
// own key.
func answers(response, request akinet.ParsedNetworkTraffic) bool {
	if request.TransportSecurity == akinet.TransportSecurityTLS {
		return true
	}
	started := response.ObservationTime
	return !started.Before(request.ObservationTime) && !started.After(request.FinalPacketTime)
}

// afterRequest moves an early response to start just after its request ended,
// keeping its duration. The back end drops witnesses whose processing latency
// is zero or negative.
func afterRequest(response, request akinet.ParsedNetworkTraffic) akinet.ParsedNetworkTraffic {
	earliest := request.FinalPacketTime.Add(time.Microsecond)
	if response.ObservationTime.Before(earliest) {
		duration := max(response.FinalPacketTime.Sub(response.ObservationTime), 0)
		response.ObservationTime = earliest
		response.FinalPacketTime = earliest.Add(duration)
	}
	return response
}

// detachResponse copies the body, whose buffer the capture loop reuses as soon
// as Process returns. The copy owns no pool buffer, so it must not be released.
func detachResponse(r akinet.HTTPResponse) akinet.HTTPResponse {
	body := make([]byte, r.Body.Len())
	_, _ = io.ReadFull(r.Body.CreateReader(), body) // body is exactly that long
	return akinet.HTTPResponse{
		StreamID:         r.StreamID,
		Seq:              r.Seq,
		StatusCode:       r.StatusCode,
		ProtoMajor:       r.ProtoMajor,
		ProtoMinor:       r.ProtoMinor,
		Header:           r.Header,
		Body:             memview.New(body),
		BodyDecompressed: r.BodyDecompressed,
		Cookies:          r.Cookies,
	}
}
