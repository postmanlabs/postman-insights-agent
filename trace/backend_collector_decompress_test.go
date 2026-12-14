package trace

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"testing"

	"github.com/akitasoftware/akita-libs/akinet"
	"github.com/akitasoftware/akita-libs/memview"
	"github.com/google/uuid"
	"github.com/postmanlabs/postman-insights-agent/capturestats"
	"github.com/postmanlabs/postman-insights-agent/learn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// gzipTwice returns gzip(gzip(prefix + n bytes of 'a')) without holding the
// expanded payload in memory.
func gzipTwice(t *testing.T, prefix string, n int64) []byte {
	t.Helper()

	var buf bytes.Buffer
	outer, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	require.NoError(t, err)
	inner, err := gzip.NewWriterLevel(outer, gzip.BestCompression)
	require.NoError(t, err)

	_, err = io.WriteString(inner, prefix)
	require.NoError(t, err)
	chunk := bytes.Repeat([]byte{'a'}, 32*1024)
	for left := n; left > 0; left -= int64(len(chunk)) {
		if left < int64(len(chunk)) {
			chunk = chunk[:left]
		}
		_, err := inner.Write(chunk)
		require.NoError(t, err)
	}
	require.NoError(t, inner.Close())
	require.NoError(t, outer.Close())
	return buf.Bytes()
}

func jsonResponse(body []byte, encs ...string) akinet.ParsedNetworkTraffic {
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	for _, e := range encs {
		h.Add("Content-Encoding", e)
	}
	return akinet.ParsedNetworkTraffic{
		Content: akinet.HTTPResponse{
			StreamID:   uuid.New(),
			Seq:        1,
			StatusCode: 200,
			ProtoMajor: 1,
			ProtoMinor: 1,
			Header:     h,
			Body:       memview.New(body),
		},
	}
}

func TestClassifyParseHTTPError_TooManyEncodings(t *testing.T) {
	t.Run("wrapped_sentinel_classified_too_many_encodings", func(t *testing.T) {
		err := fmt.Errorf("failed to decode body: %w", learn.ErrTooManyStackedEncodings)
		assert.Equal(t, "too_many_encodings", classifyParseHTTPError(err))
	})

	t.Run("parse_http_error_classified_too_many_encodings", func(t *testing.T) {
		encs := make([]string, learn.MaxStackedEncodings+1)
		for i := range encs {
			encs[i] = "identity"
		}
		pnt := jsonResponse([]byte(`{}`), encs...)

		_, err := learn.ParseHTTP(pnt.Content)
		require.Error(t, err)
		assert.Equal(t, "too_many_encodings", classifyParseHTTPError(err))
	})
}

func TestBackendCollector_IncrementsBodyDecompressionCapped(t *testing.T) {
	tests := []struct {
		name string
		body []byte
		want uint64
	}{
		{"bomb_over_cap_counted_once", gzipTwice(t, `"`, 2*learn.MaxDecompressedBodySize), 1},
		{"small_body_not_counted", gzipTwice(t, `{"ok": true}`, 0), 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stats := capturestats.New()
			counts := newRecordingCountReporter()
			c := &BackendCollector{stats: stats, telemetryCountReporter: counts.report}

			require.NoError(t, c.Process(jsonResponse(tt.body, "gzip", "gzip")))

			snap := stats.Snapshot()
			assert.Equal(t, tt.want, snap.BodyDecompressionCapped)
			assert.Zero(t, snap.WitnessParseFailed, "a capped body must not drop the witness")
		})
	}
}
