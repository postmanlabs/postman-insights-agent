package trace

import (
	"container/list"
	"io"
	"time"

	"github.com/akitasoftware/akita-libs/akinet"
	"github.com/akitasoftware/akita-libs/memview"
)

const (
	// Shorter than pairCacheExpiration, so a drop is recorded while a request
	// still waiting downstream can be attributed to it.
	heldResponseTimeout = 50 * time.Second

	// Per collector.
	heldResponsesMaxEntries = 1000
	heldResponsesMaxBytes   = 10 * 1024 * 1024
)

// A response that arrived before its request did.
type heldResponse struct {
	key    requestKey
	pnt    akinet.ParsedNetworkTraffic
	heldAt time.Time

	// Records why the response had no request when it arrived.
	countReason func()
}

func (h heldResponse) size() int64 {
	return h.pnt.Content.(akinet.HTTPResponse).Body.Len()
}

// heldResponses keeps responses in arrival order, bounded in number and in
// total body size.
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

// afterRequest moves an early response's timestamps to just after its request
// ended. The back end drops witnesses whose processing latency is zero or
// negative.
func afterRequest(response, request akinet.ParsedNetworkTraffic) akinet.ParsedNetworkTraffic {
	earliest := request.FinalPacketTime.Add(time.Microsecond)
	if response.ObservationTime.Before(earliest) {
		response.ObservationTime = earliest
	}
	if response.FinalPacketTime.Before(response.ObservationTime) {
		response.FinalPacketTime = response.ObservationTime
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
