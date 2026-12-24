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

	// Set by heldResponses.add, so that removing takes off what adding counted.
	size int64
}

// responseSize counts the bytes holding the response keeps alive.
func responseSize(r akinet.HTTPResponse) int64 {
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

// add holds a copy of h. It returns the response already held under the same
// key, and those given up to stay within the limits, which include h itself if
// it is too large to hold at all.
func (hs *heldResponses) add(h heldResponse) (replaced, crowdedOut []heldResponse) {
	if old, ok := hs.take(h.key); ok {
		replaced = append(replaced, old)
	}
	response := h.pnt.Content.(akinet.HTTPResponse)
	h.size = responseSize(response)
	if h.size > heldResponsesMaxBytes {
		return replaced, append(crowdedOut, h)
	}

	h.pnt.Content = detachResponse(response)
	hs.byKey[h.key] = hs.order.PushBack(h)
	hs.bytes += h.size

	for hs.order.Len() > heldResponsesMaxEntries || hs.bytes > heldResponsesMaxBytes {
		crowdedOut = append(crowdedOut, hs.remove(hs.order.Front()))
	}
	return replaced, crowdedOut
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
	hs.bytes -= h.size
	return h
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

// detachResponse copies the body, because the caller of Process returns its
// buffer to the pool as soon as Process returns. The copy owns no pool buffer,
// so it must not be released.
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
