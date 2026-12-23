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

	requestEnd, responseStart time.Time
}

func (r *contentRecorder) Process(t akinet.ParsedNetworkTraffic) error {
	switch t.Content.(type) {
	case akinet.HTTPRequest:
		r.requests++
		r.requestEnd = t.FinalPacketTime
	case akinet.HTTPResponse:
		r.responses++
		r.responseStart = t.ObservationTime
	}
	return nil
}

func (r *contentRecorder) Close() error { return nil }

// A server may answer before it has read the whole request body, for example
// to reject an upload. Both halves must still get past the rate limiter.
func TestRateLimitKeepsResponseSentBeforeRequestBodyEnds(t *testing.T) {
	const (
		bodyStart = "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 10\r\n\r\nhello"
		bodyEnd   = "world"
		response  = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	)
	type read struct {
		direction uint8
		data      string
	}

	for name, reads := range map[string][]read{
		"response after the request": {
			{events.DirIngress, bodyStart}, {events.DirIngress, bodyEnd}, {events.DirEgress, response},
		},
		"response before the request body ends": {
			{events.DirIngress, bodyStart}, {events.DirEgress, response}, {events.DirIngress, bodyEnd},
		},
	} {
		t.Run(name, func(t *testing.T) {
			pool, err := buffer_pool.MakeBufferPool(1024*1024, 4096)
			require.NoError(t, err)
			out := make(chan akinet.ParsedNetworkTraffic, 4)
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

			assert.Equal(t, 1, recorder.requests, "requests past the rate limiter")
			assert.Equal(t, 1, recorder.responses, "responses past the rate limiter")
			assert.Zero(t, stats.Snapshot().ResponsesDroppedNoMatchingRequest, "responses the rate limiter discarded")
			// The back end drops zero and negative processing latencies.
			assert.True(t, recorder.responseStart.After(recorder.requestEnd), "response starts after the request ends")
		})
	}
}
