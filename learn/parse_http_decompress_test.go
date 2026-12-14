package learn

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	pb "github.com/akitasoftware/akita-ir/go/api_spec"
	"github.com/andybalholm/brotli"
	"github.com/golang/protobuf/proto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// bomb returns prefix followed by n bytes of 'a', compressed with encs in the
// order they are applied (the order a Content-Encoding header lists them).
// It streams through the compressors, so n never has to fit in memory.
func bomb(t *testing.T, prefix string, n int64, encs ...string) []byte {
	t.Helper()

	var buf bytes.Buffer
	var w io.Writer = &buf
	closers := make([]io.Closer, len(encs))
	for i := len(encs) - 1; i >= 0; i-- {
		switch encs[i] {
		case "gzip":
			gw, err := gzip.NewWriterLevel(w, gzip.BestCompression)
			require.NoError(t, err)
			w, closers[i] = gw, gw
		case "br":
			bw := brotli.NewWriter(w)
			w, closers[i] = bw, bw
		default:
			t.Fatalf("bomb: unsupported encoding %q", encs[i])
		}
	}

	_, err := io.WriteString(w, prefix)
	require.NoError(t, err)
	chunk := bytes.Repeat([]byte{'a'}, 32*1024)
	for left := n; left > 0; left -= int64(len(chunk)) {
		if left < int64(len(chunk)) {
			chunk = chunk[:left]
		}
		_, err := w.Write(chunk)
		require.NoError(t, err)
	}
	for _, c := range closers {
		require.NoError(t, c.Close())
	}
	return buf.Bytes()
}

func encodingHeaders(encs ...string) http.Header {
	h := http.Header{}
	h.Set("Content-Type", "text/plain")
	for _, e := range encs {
		h.Add("Content-Encoding", e)
	}
	return h
}

// The +1 guard keeps an uncapped stream from being drained in full while still
// proving it would have gone past the cap.
func drain(t *testing.T, r io.Reader) int64 {
	t.Helper()
	n, err := io.Copy(io.Discard, io.LimitReader(r, MaxDecompressedBodySize+1))
	require.NoError(t, err)
	return n
}

func responseBody(t *testing.T, pw *PartialWitness) *pb.Data {
	t.Helper()
	for _, d := range pw.Witness.GetMethod().GetResponses() {
		if d.GetMeta().GetHttp().GetBody() != nil {
			return d
		}
	}
	t.Fatal("witness has no body data")
	return nil
}

func TestDecodeBody_CapsBrotliBomb(t *testing.T) {
	in := bomb(t, "", 2*MaxDecompressedBodySize, "br")
	require.Less(t, len(in), 1024, "bomb should be tiny compared to what it expands to")

	r, err := decodeBody(encodingHeaders("br"), bytes.NewReader(in), false)
	require.NoError(t, err)

	assert.LessOrEqual(t, drain(t, r), int64(MaxDecompressedBodySize), "%d compressed bytes expanded past the cap", len(in))
	assert.True(t, r.truncated)
}

func TestDecodeBody_CapsStackedGzipBomb(t *testing.T) {
	in := bomb(t, "", 2*MaxDecompressedBodySize, "gzip", "gzip")
	require.Less(t, len(in), 1024, "bomb should be tiny compared to what it expands to")

	r, err := decodeBody(encodingHeaders("gzip", "gzip"), bytes.NewReader(in), false)
	require.NoError(t, err)

	assert.LessOrEqual(t, drain(t, r), int64(MaxDecompressedBodySize), "%d compressed bytes expanded past the cap", len(in))
	assert.True(t, r.truncated)
}

func TestDecodeBody_RejectsTooManyStackedEncodings(t *testing.T) {
	over := strings.Repeat("identity,", MaxStackedEncodings) + "identity"
	atLimit := strings.TrimSuffix(strings.Repeat("identity,", MaxStackedEncodings), ",")

	tests := []struct {
		name    string
		headers http.Header
		wantErr bool
	}{
		{"separate_lines_over_limit_rejected", encodingHeaders(strings.Split(over, ",")...), true},
		{"single_comma_line_over_limit_rejected", encodingHeaders(over), true},
		{"mixed_lines_over_limit_rejected", encodingHeaders(atLimit, "identity"), true},
		{"exactly_at_limit_accepted", encodingHeaders(atLimit), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := decodeBody(tt.headers, strings.NewReader("hi"), false)
			if !tt.wantErr {
				require.NoError(t, err)
				return
			}
			assert.True(t, errors.Is(err, ErrTooManyStackedEncodings), "got %v", err)
			assert.Nil(t, r)
		})
	}
}

func TestDecodeBody_SplitsCommaSeparatedEncodings(t *testing.T) {
	const want = `{"hello": "world"}`
	in := bomb(t, want, 0, "gzip", "br")

	r, err := decodeBody(encodingHeaders("gzip, br"), bytes.NewReader(in), false)
	require.NoError(t, err)

	got, err := io.ReadAll(r)
	require.NoError(t, err)
	assert.Equal(t, want, string(got))
}

func TestDecodeBody_UnderCapDecodesNormally(t *testing.T) {
	const want = `{"hello": "world"}`
	in := bomb(t, want, 0, "gzip")

	r, err := decodeBody(encodingHeaders("gzip"), bytes.NewReader(in), false)
	require.NoError(t, err)

	got, err := io.ReadAll(r)
	require.NoError(t, err)
	assert.Equal(t, want, string(got))
	assert.False(t, r.truncated)
}

// cappedReader is documented to tell "exactly N bytes" apart from "truncated".
func TestDecodeBody_ExactlyCapBytes_NotTruncated(t *testing.T) {
	in := bomb(t, "", MaxDecompressedBodySize, "gzip")

	r, err := decodeBody(encodingHeaders("gzip"), bytes.NewReader(in), false)
	require.NoError(t, err)

	assert.Equal(t, int64(MaxDecompressedBodySize), drain(t, r))
	assert.False(t, r.truncated)
}

func assertCappedWitness(t *testing.T, pw *PartialWitness, err error) {
	t.Helper()
	require.NoError(t, err)
	require.NotNil(t, pw)
	assert.True(t, pw.BodyDecompressionCapped)

	body := responseBody(t, pw)
	assert.Equal(t, pb.HTTPBody_TRUNCATION_ERROR, body.GetMeta().GetHttp().GetBody().GetErrors())
	assert.LessOrEqual(t, proto.Size(body), MaxDecompressedBodySize+1024)
}

func TestParseHTTPBodyJSON_RespectsDecompressionCap(t *testing.T) {
	in := bomb(t, `"`, 2*MaxDecompressedBodySize, "br")
	resp := newTestHTTPResponse(200, in, "application/json", map[string][]string{"Content-Encoding": {"br"}}, nil)

	pw, err := ParseHTTP(resp)
	assertCappedWitness(t, pw, err)
}

func TestParseHTTPBodyYAML_RespectsDecompressionCap(t *testing.T) {
	in := bomb(t, `key: "`, 2*MaxDecompressedBodySize, "br")
	resp := newTestHTTPResponse(200, in, "application/yaml", map[string][]string{"Content-Encoding": {"br"}}, nil)

	pw, err := ParseHTTP(resp)
	assertCappedWitness(t, pw, err)
}

// Multipart without a boundary fails before reading much of the stream, so the
// cap is first hit by the re-decode feeding captureUnparsableBody.
func TestCaptureUnparsableBody_RespectsDecompressionCap(t *testing.T) {
	in := bomb(t, "", 2*MaxDecompressedBodySize, "br")
	resp := newTestHTTPResponse(200, in, "multipart/form-data", map[string][]string{"Content-Encoding": {"br"}}, nil)

	pw, err := ParseHTTP(resp)
	assertCappedWitness(t, pw, err)
	assert.LessOrEqual(t, len(responseBody(t, pw).GetPrimitive().GetStringValue().GetValue()), MaxDecompressedBodySize)
}

func TestCaptureUnparsableBody_Truncated_MarksTruncationError(t *testing.T) {
	d := captureUnparsableBody(strings.NewReader("partial"), "application/json", 200, true)
	assert.Equal(t, pb.HTTPBody_TRUNCATION_ERROR, d.GetMeta().GetHttp().GetBody().GetErrors())

	d = captureUnparsableBody(strings.NewReader("partial"), "application/json", 200, false)
	assert.Equal(t, pb.HTTPBody_PARSING_ERROR, d.GetMeta().GetHttp().GetBody().GetErrors())
}
