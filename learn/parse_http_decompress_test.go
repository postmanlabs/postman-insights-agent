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

func gzipMember(t *testing.T, body string, extraSize int) []byte {
	t.Helper()

	var buf bytes.Buffer
	w, err := gzip.NewWriterLevel(&buf, gzip.NoCompression)
	require.NoError(t, err)
	w.Header.Extra = bytes.Repeat([]byte{'x'}, extraSize)
	_, err = io.WriteString(w, body)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	return buf.Bytes()
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

type repeatingReader struct {
	data []byte
	off  int
}

func (r *repeatingReader) Read(p []byte) (int, error) {
	read := 0
	for len(p) > 0 {
		n := copy(p, r.data[r.off:])
		r.off = (r.off + n) % len(r.data)
		p = p[n:]
		read += n
	}
	return read, nil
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

func TestDecodeBody_IntermediateLayerOverCap_MarksWitnessTruncated(t *testing.T) {
	const memberSize = 32 * 1024
	members := make([][]byte, MaxDecompressedBodySize/memberSize+1)
	members[0] = gzipMember(t, `"`, memberSize)
	for i := 1; i < len(members); i++ {
		members[i] = gzipMember(t, "", memberSize)
	}

	in := bomb(t, string(bytes.Join(members, nil)), 0, "br")
	require.Less(t, len(in), memberSize)

	r, err := decodeBody(encodingHeaders("gzip", "br"), bytes.NewReader(in), false)
	require.NoError(t, err)
	got, err := io.ReadAll(r)
	if err != nil {
		assert.ErrorIs(t, err, io.ErrUnexpectedEOF)
	}
	assert.Equal(t, `"`, string(got))
	assert.True(t, r.truncated)

	resp := newTestHTTPResponse(200, in, "application/json", map[string][]string{"Content-Encoding": {"gzip", "br"}}, nil)
	pw, err := ParseHTTP(resp)
	assertCappedWitness(t, pw, err)
}

func TestDecodeBody_ConcatenatedGzipMembers_BoundsInputAndMarksWitnessTruncated(t *testing.T) {
	const inputLimit = 4 * MaxDecompressedBodySize
	// An endless stream of valid members cannot terminate header parsing on its own.
	body := io.MultiReader(bytes.NewReader(gzipMember(t, "small", 0)), &repeatingReader{data: gzipMember(t, "", 65535)})
	counted := &countingReader{r: io.LimitReader(body, 2*inputLimit)}

	r, err := decodeBody(encodingHeaders("gzip"), counted, false)
	require.NoError(t, err)
	got, err := io.ReadAll(r)
	assert.ErrorIs(t, err, io.ErrUnexpectedEOF)
	assert.Equal(t, "small", string(got))
	assert.True(t, r.truncated)
	assert.LessOrEqual(t, counted.n, int64(inputLimit+1))

	encoded := bytes.Join(membersForInputBound(t), nil)
	resp := newTestHTTPResponse(200, encoded, "text/plain", map[string][]string{"Content-Encoding": {"gzip"}}, nil)
	pw, err := ParseHTTP(resp)
	assertCappedWitness(t, pw, err)
}

func membersForInputBound(t *testing.T) [][]byte {
	t.Helper()

	members := make([][]byte, 4*MaxDecompressedBodySize/(32*1024)+1)
	for i := range members {
		members[i] = gzipMember(t, "", 32*1024)
	}
	return members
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

func TestDecodeBody_CommaDenseHeaderOverLimit_RejectsWithBoundedAllocation(t *testing.T) {
	header := "identity,identity,identity,identity,identity," + strings.Repeat("identity,", 100000) + "identity"
	allocs := testing.AllocsPerRun(20, func() {
		r, err := decodeBody(encodingHeaders(header), strings.NewReader("hi"), false)
		assert.True(t, errors.Is(err, ErrTooManyStackedEncodings), "got %v", err)
		assert.Nil(t, r)
	})
	assert.Less(t, allocs, 30.0)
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

// A final boundary with no trailing CRLF, ending exactly at the cap, is a
// valid multipart EOF, so the parse succeeds even though bytes were cut off.
func TestParseHTTP_MultipartFinalBoundaryAtCap_MarksTruncatedWithoutPanic(t *testing.T) {
	const head = "--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n"
	const tail = "\r\n--b--"

	var buf bytes.Buffer
	w, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	require.NoError(t, err)
	_, err = io.WriteString(w, head)
	require.NoError(t, err)
	_, err = io.Copy(w, io.LimitReader(neverEnding('a'), int64(MaxDecompressedBodySize-len(head)-len(tail))))
	require.NoError(t, err)
	_, err = io.WriteString(w, tail+"trailing bytes past the cap")
	require.NoError(t, err)
	require.NoError(t, w.Close())

	resp := newTestHTTPResponse(200, buf.Bytes(), "multipart/form-data; boundary=b", map[string][]string{"Content-Encoding": {"gzip"}}, nil)

	var pw *PartialWitness
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("ParseHTTP panicked: %v", r)
			}
		}()
		pw, err = ParseHTTP(resp)
	}()
	assertCappedWitness(t, pw, err)
}

type neverEnding byte

func (b neverEnding) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(b)
	}
	return len(p), nil
}

// Without Content-Encoding, the trial decompression is the only thing that
// expands the body, so it must report hitting its own cap.
func TestParseHTTP_FallbackDecompressionOverCap(t *testing.T) {
	tests := []struct {
		name   string
		prefix string
	}{
		{"unparsable_clipped_body_marks_truncated", `"`},
		{"parsable_clipped_prefix_marks_truncated", `{}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := bomb(t, tt.prefix, 2*MaxFallbackOutput, "gzip")
			require.Less(t, len(in), MaxFallbackInput)

			pw, err := ParseHTTP(newTestHTTPResponse(200, in, "application/json", map[string][]string{}, nil))
			assertCappedWitness(t, pw, err)
			if tt.name == "unparsable_clipped_body_marks_truncated" {
				body := responseBody(t, pw).GetPrimitive().GetStringValue().GetValue()
				assert.NotEmpty(t, body)
				assert.True(t, strings.HasPrefix(body, tt.prefix+strings.Repeat("a", 1024)), "captured body lost the decompressed filler")
			}
		})
	}
}

func TestCaptureUnparsableBody_Truncated_MarksTruncationError(t *testing.T) {
	d := captureUnparsableBody(strings.NewReader("partial"), "application/json", 200, true)
	assert.Equal(t, pb.HTTPBody_TRUNCATION_ERROR, d.GetMeta().GetHttp().GetBody().GetErrors())

	d = captureUnparsableBody(strings.NewReader("partial"), "application/json", 200, false)
	assert.Equal(t, pb.HTTPBody_PARSING_ERROR, d.GetMeta().GetHttp().GetBody().GetErrors())
}
