package apidump

import (
	"testing"
	"time"

	"github.com/akitasoftware/akita-libs/akinet"
	akihttp "github.com/akitasoftware/akita-libs/akinet/http"
	"github.com/akitasoftware/akita-libs/buffer_pool"
	"github.com/postmanlabs/postman-insights-agent/capturestats"
	"github.com/postmanlabs/postman-insights-agent/ebpf/events"
	"github.com/postmanlabs/postman-insights-agent/trace"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type contentRecorder struct {
	requests, responses int
	statuses            []int

	requestEnd, responseStart time.Time
}

func (r *contentRecorder) Process(t akinet.ParsedNetworkTraffic) error {
	switch c := t.Content.(type) {
	case akinet.HTTPRequest:
		r.requests++
		r.requestEnd = t.FinalPacketTime
	case akinet.HTTPResponse:
		r.responses++
		r.statuses = append(r.statuses, c.StatusCode)
		r.responseStart = t.ObservationTime
	}
	return nil
}

func (r *contentRecorder) Close() error { return nil }

type sslRead struct {
	direction uint8
	data      string
}

// passRateLimiter feeds reads, a second apart, through the eBPF adapter and on
// to a rate limiter, and returns what got past it.
func passRateLimiter(t *testing.T, reads []sslRead) (*contentRecorder, capturestats.Snapshot) {
	pool, err := buffer_pool.MakeBufferPool(1024*1024, 4096)
	require.NoError(t, err)
	// Feed blocks when the channel is full, and each read completes at most one
	// message.
	out := make(chan akinet.ParsedNetworkTraffic, len(reads))
	adapter := events.NewAdapter(akinet.TCPParserFactorySelector{
		akihttp.NewHTTPRequestParserFactory(pool),
		akihttp.NewHTTPResponseParserFactory(pool),
	}, out)

	recorder := &contentRecorder{}
	stats := capturestats.New()
	rateLimit := trace.NewRateLimit(1000, stats)
	defer rateLimit.Stop()
	// The first sampling interval starts in the background.
	require.Eventually(t, rateLimit.AllowOther, time.Second, time.Millisecond)
	limiter := rateLimit.NewCollector(recorder, trace.NewPacketCounter(), stats, nil)

	for i, r := range reads {
		ev := &events.SSLEvent{PID: 1, TID: 1, SSLCtx: 1, Direction: r.direction,
			LenCaptured: uint32(len(r.data)), LenTotal: uint32(len(r.data))}
		copy(ev.Payload[:], r.data)
		adapter.Feed(ev, time.Unix(int64(i), 0))
	}
	close(out)
	for pnt := range out {
		require.NoError(t, limiter.Process(pnt))
	}
	require.NoError(t, limiter.Close())
	return recorder, stats.Snapshot()
}

// A server may answer before it has read the whole request body, for example
// to reject an upload. Both halves must still get past the rate limiter.
func TestRateLimitKeepsResponseSentBeforeRequestBodyEnds(t *testing.T) {
	const (
		bodyStart = "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 10\r\n\r\nhello"
		bodyEnd   = "world"
		response  = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	)

	for name, reads := range map[string][]sslRead{
		"response after the request": {
			{events.DirIngress, bodyStart}, {events.DirIngress, bodyEnd}, {events.DirEgress, response},
		},
		"response before the request body ends": {
			{events.DirIngress, bodyStart}, {events.DirEgress, response}, {events.DirIngress, bodyEnd},
		},
	} {
		t.Run(name, func(t *testing.T) {
			recorder, stats := passRateLimiter(t, reads)

			assert.Equal(t, 1, recorder.requests, "requests past the rate limiter")
			assert.Equal(t, 1, recorder.responses, "responses past the rate limiter")
			assert.Zero(t, stats.ResponsesDroppedNoMatchingRequest, "responses the rate limiter discarded")
			// The back end drops zero and negative processing latencies.
			assert.True(t, recorder.responseStart.After(recorder.requestEnd), "response starts after the request ends")
		})
	}
}

// 100 Continue comes before the request body, and is not the answer to the
// request. The final response it displaces must not answer the next one.
func TestRateLimitDoesNotPairInterimResponse(t *testing.T) {
	recorder, _ := passRateLimiter(t, []sslRead{
		{events.DirIngress, "POST /upload HTTP/1.1\r\nHost: example.com\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n"},
		{events.DirEgress, "HTTP/1.1 100 Continue\r\n\r\n"},
		{events.DirIngress, "hello"},
		{events.DirEgress, "HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n"},
		{events.DirIngress, "GET /next HTTP/1.1\r\nHost: example.com\r\n\r\n"},
		{events.DirEgress, "HTTP/1.1 204 No Content\r\n\r\n"},
	})

	assert.Equal(t, 2, recorder.requests)
	assert.Equal(t, []int{204}, recorder.statuses)
}
