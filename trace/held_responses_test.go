package trace

import (
	"net/http"
	"net/url"
	"regexp"
	"testing"
	"time"

	"github.com/akitasoftware/akita-libs/akinet"
	"github.com/akitasoftware/akita-libs/memview"
	"github.com/google/uuid"
	"github.com/postmanlabs/postman-insights-agent/capturestats"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type recordingCollector struct {
	messages []akinet.ParsedNetworkContent
	closed   bool
}

func (c *recordingCollector) Process(pnt akinet.ParsedNetworkTraffic) error {
	c.messages = append(c.messages, pnt.Content)
	return nil
}

func (c *recordingCollector) Close() error {
	c.closed = true
	return nil
}

func newHoldingCollector(t *testing.T, witnessesPerMinute float64) (*rateLimitCollector, *recordingCollector, *capturestats.Stats) {
	stats := capturestats.New()
	rateLimit := NewRateLimit(witnessesPerMinute, stats)
	t.Cleanup(rateLimit.Stop)
	require.Eventually(t, rateLimit.IntervalStarted, time.Second, time.Millisecond)

	next := &recordingCollector{}
	c := rateLimit.NewCollector(next, NewPacketCounter(), stats, nil).(*rateLimitCollector)
	return c, next, stats
}

// captured wraps a message as eBPF delivers it.
func captured(content akinet.ParsedNetworkContent) akinet.ParsedNetworkTraffic {
	return akinet.ParsedNetworkTraffic{Content: content, TransportSecurity: akinet.TransportSecurityTLS}
}

func request(streamID uuid.UUID, seq int) akinet.ParsedNetworkTraffic {
	return captured(akinet.HTTPRequest{StreamID: streamID, Seq: seq})
}

func response(streamID uuid.UUID, seq int, body []byte) akinet.ParsedNetworkTraffic {
	return captured(akinet.HTTPResponse{StreamID: streamID, Seq: seq, Body: memview.New(body)})
}

func TestRateLimit_HeldResponseFollowsItsRequest(t *testing.T) {
	c, next, stats := newHoldingCollector(t, 1000)
	streamID := uuid.New()

	body := []byte("early")
	require.NoError(t, c.Process(response(streamID, 1, body)))
	assert.Empty(t, next.messages)
	copy(body, "reuse")

	require.NoError(t, c.Process(request(streamID, 1)))
	require.Len(t, next.messages, 2)
	assert.IsType(t, akinet.HTTPRequest{}, next.messages[0])
	held := next.messages[1].(akinet.HTTPResponse)
	assert.Equal(t, "early", held.Body.String())

	assert.Empty(t, c.RequestArrivalTimes)
	assert.Empty(t, c.ActiveRequestStreams)
	assert.Zero(t, stats.Snapshot().ResponsesDroppedNoMatchingRequest)
}

func TestRateLimit_DropsHeldResponseOfRateLimitedRequest(t *testing.T) {
	// One request per epoch.
	c, next, stats := newHoldingCollector(t, 0.2)
	require.NoError(t, c.Process(request(uuid.New(), 1)))

	streamID := uuid.New()
	require.NoError(t, c.Process(response(streamID, 1, nil)))
	require.NoError(t, c.Process(request(streamID, 1)))

	assert.Len(t, next.messages, 1)
	assert.Zero(t, c.heldResponses.order.Len())
	assert.Empty(t, c.RateLimitedRequestKeys)
	assert.EqualValues(t, 1, stats.Snapshot().ResponsesDroppedNoMatchingRequest)
	assert.EqualValues(t, 1, stats.Snapshot().ResponsesDroppedNoMatchingRequestRateLimited)
}

func TestRateLimit_GivesUpOnHeldResponses(t *testing.T) {
	c, next, stats := newHoldingCollector(t, 1000)
	require.NoError(t, c.Process(response(uuid.New(), 1, nil)))

	c.dropHeldResponses(time.Now().Add(-heldResponseTimeout))
	assert.Zero(t, stats.Snapshot().ResponsesDroppedNoMatchingRequest)

	c.dropHeldResponses(time.Now().Add(time.Second))
	assert.EqualValues(t, 1, stats.Snapshot().ResponsesDroppedNoMatchingRequest)

	require.NoError(t, c.Process(response(uuid.New(), 1, nil)))
	require.NoError(t, c.Close())
	assert.EqualValues(t, 2, stats.Snapshot().ResponsesDroppedNoMatchingRequest)
	assert.Empty(t, next.messages)
	assert.True(t, next.closed)
}

func TestRateLimit_DoesNotHoldInterimResponses(t *testing.T) {
	c, next, stats := newHoldingCollector(t, 1000)
	streamID := uuid.New()

	interim := response(streamID, 1, nil)
	interim.Content = akinet.HTTPResponse{StreamID: streamID, Seq: 1, StatusCode: http.StatusContinue}
	require.NoError(t, c.Process(interim))
	require.NoError(t, c.Process(request(streamID, 1)))

	assert.Len(t, next.messages, 1)
	assert.EqualValues(t, 1, stats.Snapshot().ResponsesDroppedNoMatchingRequest)

	upgrade := uuid.New()
	switching := captured(akinet.HTTPResponse{StreamID: upgrade, Seq: 1, StatusCode: http.StatusSwitchingProtocols})
	require.NoError(t, c.Process(switching))
	require.NoError(t, c.Process(request(upgrade, 1)))
	assert.Len(t, next.messages, 3)
}

// In packet capture, pipelined requests can share a key, so a response held for
// one could be passed on as the answer to another.
func TestRateLimit_DoesNotHoldPacketCaptureResponses(t *testing.T) {
	c, next, stats := newHoldingCollector(t, 1000)
	streamID := uuid.New()

	early := response(streamID, 1, []byte("secret"))
	early.TransportSecurity = akinet.TransportSecurityPlaintext
	later := request(streamID, 1)
	later.TransportSecurity = akinet.TransportSecurityPlaintext
	require.NoError(t, c.Process(early))
	assert.EqualValues(t, 1, stats.Snapshot().ResponsesDroppedNoMatchingRequest)
	require.NoError(t, c.Process(later))

	require.Len(t, next.messages, 1)
	assert.IsType(t, akinet.HTTPRequest{}, next.messages[0])
}

func TestRateLimit_CountsResponsesThereIsNoRoomToHold(t *testing.T) {
	c, _, stats := newHoldingCollector(t, 1000)
	streamID := uuid.New()

	require.NoError(t, c.Process(response(streamID, 1, nil)))
	require.NoError(t, c.Process(response(streamID, 1, nil)))
	assert.Zero(t, stats.Snapshot().HeldResponsesCapacityEvicted)

	require.NoError(t, c.Process(response(uuid.New(), 1, make([]byte, heldResponsesMaxBytes+1))))
	assert.EqualValues(t, 1, stats.Snapshot().HeldResponsesCapacityEvicted)
}

func TestHeldResponses_CountHeaders(t *testing.T) {
	large := heldResponse{
		key: requestKey{"stream", 1},
		pnt: akinet.ParsedNetworkTraffic{Content: akinet.HTTPResponse{
			Header: http.Header{"X": {string(make([]byte, heldResponsesMaxBytes))}},
		}},
	}
	_, crowdedOut := newHeldResponses().add(large)
	assert.Len(t, crowdedOut, 1)

	// Each field costs memory even when it has no text.
	large.pnt.Content = akinet.HTTPResponse{
		Header: http.Header{"X": make([]string, heldResponsesMaxBytes/32)},
	}
	_, crowdedOut = newHeldResponses().add(large)
	assert.Len(t, crowdedOut, 1)
}

// An excluded request never reaches the rate limiter, so nothing of its early
// response may get past it.
func TestRateLimit_DropsEarlyResponseOfExcludedRequest(t *testing.T) {
	c, next, stats := newHoldingCollector(t, 1000)
	filtered := NewHTTPPathFilterCollector([]*regexp.Regexp{regexp.MustCompile("/private")}, c, stats)
	streamID := uuid.New()

	require.NoError(t, filtered.Process(response(streamID, 1, []byte("secret"))))
	require.NoError(t, filtered.Process(captured(akinet.HTTPRequest{
		StreamID: streamID, Seq: 1, URL: &url.URL{Path: "/private"},
	})))
	require.NoError(t, filtered.Close())

	assert.Empty(t, next.messages)
	assert.EqualValues(t, 1, stats.Snapshot().ResponsesDroppedNoMatchingRequest)
}

func TestHeldResponses_Bounds(t *testing.T) {
	held := func(seq, size int) heldResponse {
		return heldResponse{
			key: requestKey{"stream", seq},
			pnt: response(uuid.Nil, seq, make([]byte, size)),
		}
	}
	seqs := func(responses []heldResponse) (result []int) {
		for _, h := range responses {
			result = append(result, h.key.SequenceNumber)
		}
		return result
	}
	assertAdd := func(hs *heldResponses, h heldResponse, wantReplaced, wantCrowdedOut []int) {
		t.Helper()
		replaced, crowdedOut := hs.add(h)
		assert.Equal(t, wantReplaced, seqs(replaced))
		assert.Equal(t, wantCrowdedOut, seqs(crowdedOut))
	}

	hs := newHeldResponses()
	for i := 0; i < heldResponsesMaxEntries; i++ {
		assertAdd(hs, held(i, 0), nil, nil)
	}
	assertAdd(hs, held(heldResponsesMaxEntries, 0), nil, []int{0})

	hs = newHeldResponses()
	assertAdd(hs, held(1, heldResponsesMaxBytes/2), nil, nil)
	assertAdd(hs, held(2, heldResponsesMaxBytes/2), nil, nil)
	assertAdd(hs, held(3, 1), nil, []int{1})
	assertAdd(hs, held(4, heldResponsesMaxBytes+1), nil, []int{4})
	assertAdd(hs, held(2, 1), []int{2}, nil)
	assert.EqualValues(t, 2, hs.bytes)
}

func TestAfterRequest(t *testing.T) {
	end := time.Now()
	sent := akinet.ParsedNetworkTraffic{FinalPacketTime: end}

	early := afterRequest(akinet.ParsedNetworkTraffic{
		ObservationTime: end.Add(-time.Second),
		FinalPacketTime: end.Add(-time.Second + time.Millisecond),
	}, sent)
	assert.Equal(t, end.Add(time.Microsecond), early.ObservationTime)
	assert.Equal(t, end.Add(time.Microsecond+time.Millisecond), early.FinalPacketTime)

	late := akinet.ParsedNetworkTraffic{
		ObservationTime: end.Add(time.Second),
		FinalPacketTime: end.Add(2 * time.Second),
	}
	assert.Equal(t, late, afterRequest(late, sent))
}
