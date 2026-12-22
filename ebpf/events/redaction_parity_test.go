package events

import (
	"encoding/base64"
	"regexp"
	"testing"

	pb "github.com/akitasoftware/akita-ir/go/api_spec"
	"github.com/akitasoftware/akita-libs/akid"
	"github.com/akitasoftware/akita-libs/akinet"
	kgxapi "github.com/akitasoftware/akita-libs/api_schema"
	"github.com/akitasoftware/akita-libs/spec_util"
	"github.com/akitasoftware/go-utils/optionals"
	"github.com/golang/mock/gomock"
	"github.com/google/uuid"
	"github.com/postmanlabs/postman-insights-agent/apispec"
	"github.com/postmanlabs/postman-insights-agent/capturestats"
	"github.com/postmanlabs/postman-insights-agent/data_masks"
	mockrest "github.com/postmanlabs/postman-insights-agent/rest"
	"github.com/postmanlabs/postman-insights-agent/telemetry"
	"github.com/postmanlabs/postman-insights-agent/trace"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2/hpack"
	"google.golang.org/protobuf/proto"
)

// The same request captured over HTTP/1 and over HTTP/2 must upload the same
// witness: path template without the query, query values zeroed (default) or
// redacted by key (repro mode, error response). Before the HTTP/2 :path was
// split into path and query, the query stayed in the path template and was
// uploaded in the clear.
//
// The query also carries a composite key, user[password], which is redacted by
// its last part over both protocols.
func TestH2RedactionMatchesHTTP1(t *testing.T) {
	const target = "/v1/items?token=s3cr3t&user=bob&user%5Bpassword%5D=hunter2"

	h1 := []byte("GET " + target + " HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
	h1Resp := []byte("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")

	h2 := append([]byte(H2Preface), buildHeadersFrame(t, 1, true, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":path", Value: target},
		{Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: "api.example.com"},
	})...)
	h2Resp := buildHeadersFrame(t, 1, true, []hpack.HeaderField{
		{Name: ":status", Value: "404"},
		{Name: "content-length", Value: "0"},
	})

	for _, tc := range []struct {
		name         string
		repro        bool
		wantToken    string
		wantUser     string
		wantPassword string
	}{
		{"default", false, "", "", ""},
		{"repro", true, data_masks.RedactionString, "bob", data_masks.RedactionString},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w1 := witnessFor(t, tc.repro, h1, h1Resp)
			w2 := witnessFor(t, tc.repro, h2, h2Resp)

			for name, w := range map[string]*pb.Witness{"HTTP/1": w1, "HTTP/2": w2} {
				meta := spec_util.HTTPMetaFromMethod(w.GetMethod())
				require.NotNil(t, meta, name)
				assert.Equal(t, "/v1/items", meta.GetPathTemplate(), name)
				assert.Equal(t, map[string]string{
					"token":          tc.wantToken,
					"user":           tc.wantUser,
					"user[password]": tc.wantPassword,
				}, queryValues(w), name)
			}

			m1, m2 := spec_util.HTTPMetaFromMethod(w1.GetMethod()), spec_util.HTTPMetaFromMethod(w2.GetMethod())
			assert.Equal(t, m1.GetMethod(), m2.GetMethod())
			assert.Equal(t, m1.GetHost(), m2.GetHost())
			q1, q2 := queryArgs(w1), queryArgs(w2)
			assert.Len(t, q2, len(q1))
			for k, d := range q1 {
				assert.True(t, proto.Equal(d, q2[k]), "query arg %q differs: HTTP/1 %v, HTTP/2 %v", k, d, q2[k])
			}
		})
	}
}

// witnessFor feeds one request and its response through the adapter and the
// backend collector, and returns the uploaded witness.
func witnessFor(t *testing.T, repro bool, req, resp []byte) *pb.Witness {
	t.Helper()
	a, out := newTestAdapter(t)
	feed(t, a, 700, 0xC0FFEE, DirIngress, req)
	feed(t, a, 700, 0xC0FFEE, DirEgress, resp)
	require.Len(t, out, 2, "adapter emitted %d messages, want a request and a response", len(out))

	ctrl := gomock.NewController(t)
	lc := mockrest.NewMockLearnClient(ctrl)
	var witnesses []*pb.Witness
	lc.EXPECT().AsyncReportsUpload(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().
		Do(func(_, _ any, r *kgxapi.UploadReportsRequest) {
			for _, wr := range r.Witnesses {
				bs, err := base64.URLEncoding.DecodeString(wr.WitnessProto)
				require.NoError(t, err)
				w := &pb.Witness{}
				require.NoError(t, proto.Unmarshal(bs, w))
				witnesses = append(witnesses, w)
			}
		}).Return(nil)
	lc.EXPECT().GetDynamicAgentConfigForService(gomock.Any(), gomock.Any()).AnyTimes().
		Return(kgxapi.NewServiceAgentConfig(), nil)

	svc := akid.NewServiceID(uuid.New())
	redactor, err := data_masks.NewRedactor(svc, lc)
	require.NoError(t, err)
	col := trace.NewBackendCollector(svc, nil, akid.NewLearnSessionID(uuid.New()), lc, redactor,
		optionals.None[int](), trace.NewPacketCounter(), repro, optionals.None[[]string](), nil,
		apispec.DefaultMaxWintessUploadBuffers, telemetry.Default(),
		trace.TelemetryOptions{Stats: capturestats.New()})
	for len(out) > 0 {
		require.NoError(t, col.Process(<-out))
	}
	require.NoError(t, col.Close())
	require.Len(t, witnesses, 1)
	return witnesses[0]
}

// queryArgs returns the witness's query arguments by key.
func queryArgs(w *pb.Witness) map[string]*pb.Data {
	args := map[string]*pb.Data{}
	for _, d := range w.GetMethod().GetArgs() {
		if q := d.GetMeta().GetHttp().GetQuery(); q != nil {
			args[q.GetKey()] = d
		}
	}
	return args
}

// queryValues returns each query argument's string value.
func queryValues(w *pb.Witness) map[string]string {
	vals := map[string]string{}
	for k, d := range queryArgs(w) {
		vals[k] = d.GetPrimitive().GetStringValue().GetValue()
	}
	return vals
}

// Path filters match the path without the query, over HTTP/2 as over HTTP/1:
// before the HTTP/2 :path was split into path and query, `^/health$` missed
// `/health?probe=1` over HTTP/2.
func TestH2PathFiltersIgnoreQuery(t *testing.T) {
	health := regexp.MustCompile(`^/health$`)
	for _, tc := range []struct {
		name   string
		filter func(trace.Collector) trace.Collector
		want   []string
	}{
		{"exclude", func(c trace.Collector) trace.Collector {
			return trace.NewHTTPPathFilterCollector([]*regexp.Regexp{health}, c, capturestats.New())
		}, []string{"/v1/items"}},
		{"allowlist", func(c trace.Collector) trace.Collector {
			return trace.NewHTTPPathAllowlistCollector([]*regexp.Regexp{health}, c, capturestats.New())
		}, []string{"/health"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, out := newTestAdapter(t)
			data := []byte(H2Preface)
			for i, path := range []string{"/health?probe=1", "/v1/items?probe=1"} {
				data = append(data, buildHeadersFrame(t, uint32(2*i+1), true, []hpack.HeaderField{
					{Name: ":method", Value: "GET"},
					{Name: ":path", Value: path},
				})...)
			}
			feed(t, a, 800, 0xF117E2, DirIngress, data)

			rec := &pathRecorder{}
			col := tc.filter(rec)
			for len(out) > 0 {
				require.NoError(t, col.Process(<-out))
			}
			require.NoError(t, col.Close())
			assert.Equal(t, tc.want, rec.paths)
		})
	}
}

// pathRecorder is a trace.Collector that records the request paths it gets.
type pathRecorder struct{ paths []string }

func (r *pathRecorder) Process(pnt akinet.ParsedNetworkTraffic) error {
	if req, ok := pnt.Content.(akinet.HTTPRequest); ok {
		r.paths = append(r.paths, req.URL.Path)
	}
	return nil
}

func (r *pathRecorder) Close() error { return nil }
