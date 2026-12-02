package pcap

import (
	"bytes"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/akitasoftware/akita-libs/akid"
	"github.com/akitasoftware/akita-libs/akinet"
	akihttp "github.com/akitasoftware/akita-libs/akinet/http"
	"github.com/akitasoftware/akita-libs/buffer_pool"
	"github.com/akitasoftware/akita-libs/memview"
	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/reassembly"
	"github.com/google/uuid"
	"github.com/postmanlabs/postman-insights-agent/capturestats"
)

var (
	dummyIP1           = net.ParseIP("127.0.0.1")
	dummyIP2           = net.ParseIP("10.0.0.1")
	dummyNetFlow       = gopacket.NewFlow(layers.EndpointIPv4, dummyIP1, dummyIP2)
	dummyTCPPacketFlow = gopacket.NewFlow(layers.EndpointTCPPort, []byte{0, 80}, []byte{0, 81})
	dummyBidiID        = akinet.TCPBidiID(uuid.New())
)

func dummyPNT(c akinet.ParsedNetworkContent) akinet.ParsedNetworkTraffic {
	return akinet.ParsedNetworkTraffic{
		SrcIP:           dummyIP1,
		SrcPort:         80,
		DstIP:           dummyIP2,
		DstPort:         81,
		Content:         c,
		ObservationTime: testTime,
		FinalPacketTime: testTime,
	}
}

type fakeScatterGather struct {
	saved, data memview.MemView
	keepFrom    int
	isEnd       bool
	skip        int

	// Capture time of every byte in this call, saved bytes included; testTime
	// if zero.
	ts time.Time
}

func (sg fakeScatterGather) Lengths() (int, int) {
	return int(sg.saved.Len() + sg.data.Len()), int(sg.saved.Len())
}

func (sg fakeScatterGather) Fetch(l int) []byte {
	all := sg.saved.DeepCopy()
	all.Append(sg.data)
	return []byte(all.SubView(0, int64(l)).String())
}

func (sg *fakeScatterGather) KeepFrom(k int) {
	sg.keepFrom = k
}

func (sg fakeScatterGather) CaptureInfo(offset int) gopacket.CaptureInfo {
	if !sg.ts.IsZero() {
		return gopacket.CaptureInfo{Timestamp: sg.ts}
	}
	return gopacket.CaptureInfo{Timestamp: testTime}
}

func (sg fakeScatterGather) AssemblerContext(offset int) reassembly.AssemblerContext {
	return &assemblerCtxWithSeq{ci: sg.CaptureInfo(offset)}
}

func (sg fakeScatterGather) Info() (direction reassembly.TCPFlowDirection, start bool, end bool, skip int) {
	return reassembly.TCPFlowDirection(false), false, sg.isEnd, sg.skip
}

func (sg fakeScatterGather) Stats() reassembly.TCPAssemblyStats {
	panic("unimplemented")
}

// chanSink is a ParsedNetworkTrafficSink that blocks on a channel, so tests
// see every PNT instead of having it dropped when the buffer is full.
type chanSink chan akinet.ParsedNetworkTraffic

func (c chanSink) Enqueue(t akinet.ParsedNetworkTraffic) {
	c <- t
}

func newTestTCPFlow(out chan akinet.ParsedNetworkTraffic, fs akinet.TCPParserFactorySelector, stats *capturestats.Stats) *tcpFlow {
	s := newTCPStream(&fakeClock{testTime}, dummyNetFlow, chanSink(out), fs, stats, false, nil, "")
	s.bidiID = dummyBidiID
	return newTCPFlow(s, dummyNetFlow, dummyTCPPacketFlow, nil)
}

type tcpFlowTestCase struct {
	name     string
	inputs   []string
	expected []akinet.ParsedNetworkTraffic
}

func runTCPFlowTestCase(c tcpFlowTestCase) error {
	sg := &fakeScatterGather{}

	out := make(chan akinet.ParsedNetworkTraffic, 100) // buffer a lot so it doesn't block
	fs := akinet.TCPParserFactorySelector([]akinet.TCPParserFactory{
		princeParserFactory{},
		pineappleParserFactory{},
	})
	f := newTestTCPFlow(out, fs, capturestats.New())

	for i, input := range c.inputs {
		sg.data = memview.New([]byte(input))
		sg.keepFrom = -1
		sg.isEnd = i == len(c.inputs)-1

		f.reassembled(sg)

		// ScatterGather bookkeeping
		if sg.keepFrom >= 0 {
			all := sg.saved.DeepCopy()
			all.Append(sg.data)
			sg.saved = all.SubView(int64(sg.keepFrom), all.Len())
		} else {
			sg.saved.Clear()
		}
		sg.data.Clear()
	}
	f.flushInProgress()

	if len(c.expected) == 0 && len(out) > 0 {
		return fmt.Errorf("[%s] expected no results, got %d, input=%s", c.name, len(out), c.inputs)
	}

	actual := make([]akinet.ParsedNetworkTraffic, 0, len(c.expected))
	for i := 0; i < len(c.expected); i++ {
		select {
		case pnc := <-out:
			actual = append(actual, pnc)
		case <-time.After(5 * time.Second):
			return fmt.Errorf("[%s] timed out waiting for result, got %d so far", c.name, len(actual))
		}
	}

	if diff := netParseCmp(c.expected, actual); diff != "" {
		return fmt.Errorf("[%s] found diff:\n%s", c.name, diff)
	}
	return nil
}

func TestTCPFlow(t *testing.T) {
	testCases := []tcpFlowTestCase{
		{
			name:   "unparsable single byte",
			inputs: []string{"?"},
			expected: []akinet.ParsedNetworkTraffic{
				dummyPNT(akinet.DroppedBytes(len("?"))),
			},
		},
		{
			name:   "discard single byte from front and back",
			inputs: []string{"?prince|bread!|&"},
			expected: []akinet.ParsedNetworkTraffic{
				dummyPNT(akinet.DroppedBytes(len("?"))),
				dummyPNT(akinet.AkitaPrince("bread!")),
				dummyPNT(akinet.DroppedBytes(len("&"))),
			},
		},
		{
			name:   "discard single byte from front and back - segmented",
			inputs: []string{"?pr", "ince|bre", "ad!|&"},
			expected: []akinet.ParsedNetworkTraffic{
				dummyPNT(akinet.DroppedBytes(len("?"))),
				dummyPNT(akinet.AkitaPrince("bread!")),
				dummyPNT(akinet.DroppedBytes(len("&"))),
			},
		},
		{
			name:   "discard multiple bytes from front and back - segmented",
			inputs: []string{"hellopr", "ince|bre", "ad!", "|bye"},
			expected: []akinet.ParsedNetworkTraffic{
				dummyPNT(akinet.DroppedBytes(len("hello"))),
				dummyPNT(akinet.AkitaPrince("bread!")),
				dummyPNT(akinet.DroppedBytes(len("bye"))),
			},
		},
		{
			name:   "two requests back to back - same packet with empty end packet",
			inputs: []string{"prince|bread!|prince|yay!|", ""},
			expected: []akinet.ParsedNetworkTraffic{
				dummyPNT(akinet.AkitaPrince("bread!")),
				dummyPNT(akinet.AkitaPrince("yay!")),
			},
		},
		{
			name:   "two requests back to back - same packet",
			inputs: []string{"prince|bread!|prince|yay!|"},
			expected: []akinet.ParsedNetworkTraffic{
				dummyPNT(akinet.AkitaPrince("bread!")),
				dummyPNT(akinet.AkitaPrince("yay!")),
			},
		},
		{
			name:   "two requests back to back - segmented",
			inputs: []string{"pr", "ince|bre", "ad!|pr", "ince|yay!|"},
			expected: []akinet.ParsedNetworkTraffic{
				dummyPNT(akinet.AkitaPrince("bread!")),
				dummyPNT(akinet.AkitaPrince("yay!")),
			},
		},
		{
			name:   "second request incomplete",
			inputs: []string{"pr", "ince|bre", "ad!|pr", "ince|ya"},
			expected: []akinet.ParsedNetworkTraffic{
				dummyPNT(akinet.AkitaPrince("bread!")),
				dummyPNT(akinet.DroppedBytes(len("prince|ya"))),
			},
		},
		{
			name:   "empty last packet",
			inputs: []string{"pr", "ince|bre", "ad!|pr", "ince|yay!|", ""},
			expected: []akinet.ParsedNetworkTraffic{
				dummyPNT(akinet.AkitaPrince("bread!")),
				dummyPNT(akinet.AkitaPrince("yay!")),
			},
		},
	}

	for _, c := range testCases {
		if err := runTCPFlowTestCase(c); err != nil {
			t.Error(err)
		}
	}
}

// A lost packet leaves a gap that the assembler waits on, queueing everything
// after it. When the flush finally skips the gap, it hands every queued message
// to the stream in a single ReassembledSG call. All of them must be parsed
// then; otherwise the backlog only drains one message per later packet, and
// this direction falls permanently behind the other one.
func TestTCPFlowFlushAfterGapParsesAllQueuedMessages(t *testing.T) {
	out := make(chan akinet.ParsedNetworkTraffic, 100)
	fs := akinet.TCPParserFactorySelector([]akinet.TCPParserFactory{princeParserFactory{}})
	streamFactory := newTCPStreamFactory(&fakeClock{testTime}, chanSink(out), fs, capturestats.New(), false, nil, "", false)
	assembler := reassembly.NewAssembler(reassembly.NewStreamPool(streamFactory))

	ts := testTime
	assemble := func(payload string, seq uint32) {
		pkt := CreatePacketWithSeq(ip1, ip2, port1, port2, []byte(payload), seq)
		pkt.Metadata().CaptureInfo.Timestamp = ts
		ts = ts.Add(time.Millisecond)
		tcp := pkt.TransportLayer().(*layers.TCP)
		assembler.AssembleWithContext(pkt.NetworkLayer().NetworkFlow(), tcp, contextFromTCPPacket(pkt, tcp))
	}

	// Each message is a packet of its own, as with keep-alive requests.
	msgs := []string{"prince|one|", "prince|two|", "prince|three|", "prince|four|", "prince|five|"}
	seq := uint32(100)
	for i, m := range msgs {
		// The kernel dropped "two".
		if i != 1 {
			assemble(m, seq)
		}
		seq += uint32(len(m))
	}

	// Skip the gap, as ParseFromInterface's ticker does once the queued data is
	// older than StreamTimeoutSeconds.
	assembler.FlushWithOptions(reassembly.FlushOptions{T: ts.Add(time.Second)})

	var got []akinet.AkitaPrince
	for len(out) > 0 {
		if p, ok := (<-out).Content.(akinet.AkitaPrince); ok {
			got = append(got, p)
		}
	}
	expected := []akinet.AkitaPrince{"one", "three", "four", "five"}
	if diff := netParseCmp(expected, got); diff != "" {
		t.Errorf("messages parsed by the time the gap was flushed:\n%s", diff)
	}
}

// Accepts only input that starts with "fail^", so it never skips over a prince
// message the way the prince and pineapple factories skip leading bytes. Its
// parser always fails, consuming all of its input as the HTTP parser does.
type failParserFactory struct{}

const failProtoHeader = "fail^"

func (failParserFactory) Name() string {
	return "FailParserFactory"
}

func (failParserFactory) Accepts(input *akinet.ParseBuffer) (akinet.AcceptDecision, uint) {
	if bytes.HasPrefix(input.Bytes(), []byte(failProtoHeader)) {
		return akinet.Accept, 0
	}
	return akinet.NeedMoreData, input.Remaining()
}

func (failParserFactory) CreateParser(id akinet.TCPBidiID, seq, ack reassembly.Sequence) akinet.TCPParser {
	return failParser{}
}

type failParser struct{}

func (failParser) Name() string {
	return "fail!"
}

func (failParser) Parse(input *akinet.ParseBuffer, isEnd bool) (akinet.ParsedNetworkContent, error) {
	input.Advance(input.Remaining())
	return nil, fmt.Errorf("fail parser always fails")
}

func (failParser) Abort() akinet.ParsedNetworkContent {
	return nil
}

// When one message in a call fails to parse, the messages before it are still
// emitted. The failed parser consumes the rest of the call's data, so the
// messages after it are reported as dropped bytes rather than parsed.
func TestTCPFlowParseFailureMidCall(t *testing.T) {
	out := make(chan akinet.ParsedNetworkTraffic, 10)
	fs := akinet.TCPParserFactorySelector([]akinet.TCPParserFactory{
		failParserFactory{},
		princeParserFactory{},
	})
	f := newTestTCPFlow(out, fs, capturestats.New())

	const rest = failProtoHeader + "bad^prince|three|prince|four|"
	sg := &fakeScatterGather{
		data:  memview.New([]byte("prince|one|prince|two|" + rest)),
		isEnd: false,
	}
	f.reassembled(sg)

	var actual []akinet.ParsedNetworkTraffic
	for len(out) > 0 {
		actual = append(actual, <-out)
	}
	expected := []akinet.ParsedNetworkTraffic{
		dummyPNT(akinet.AkitaPrince("one")),
		dummyPNT(akinet.AkitaPrince("two")),
		dummyPNT(akinet.DroppedBytes(len(rest))),
	}
	if diff := netParseCmp(expected, actual); diff != "" {
		t.Errorf("found diff:\n%s", diff)
	}
}

// A message spread over several calls is timed from the capture time of its
// first byte to that of its last, not of the call that started it.
func TestTCPFlowMessageTimesSpanCalls(t *testing.T) {
	out := make(chan akinet.ParsedNetworkTraffic, 10)
	fs := akinet.TCPParserFactorySelector([]akinet.TCPParserFactory{princeParserFactory{}})
	f := newTestTCPFlow(out, fs, capturestats.New())

	start := testTime.Add(time.Second)
	end := start.Add(3 * time.Second)
	sg := &fakeScatterGather{}
	for i, input := range []string{"prince|br", "ea", "d!|"} {
		sg.data = memview.New([]byte(input))
		sg.ts = start.Add(time.Duration(i) * 1500 * time.Millisecond)
		f.reassembled(sg)
	}

	if len(out) != 1 {
		t.Fatalf("expected exactly one PNT, got %d", len(out))
	}
	pnt := <-out
	if pnt.Content != akinet.AkitaPrince("bread!") {
		t.Fatalf("content = %v, want bread!", pnt.Content)
	}
	if !pnt.ObservationTime.Equal(start) || !pnt.FinalPacketTime.Equal(end) {
		t.Errorf("times = [%v, %v], want [%v, %v]", pnt.ObservationTime, pnt.FinalPacketTime, start, end)
	}
}

// Bytes still waiting for a parser to be chosen when the flow ends are reported
// as dropped at the time they were captured.
func TestTCPFlowUnparsedBytesAtCloseKeepCaptureTime(t *testing.T) {
	out := make(chan akinet.ParsedNetworkTraffic, 10)
	fs := akinet.TCPParserFactorySelector([]akinet.TCPParserFactory{princeParserFactory{}})
	f := newTestTCPFlow(out, fs, capturestats.New())

	// Too short for the prince factory to decide, so it asks for more data.
	captured := testTime.Add(time.Second)
	sg := &fakeScatterGather{data: memview.New([]byte("pr")), ts: captured, keepFrom: -1}
	f.reassembled(sg)
	if sg.keepFrom != 0 {
		t.Fatalf("keepFrom = %d, want 0", sg.keepFrom)
	}
	f.flushInProgress()

	if len(out) != 1 {
		t.Fatalf("expected exactly one PNT, got %d", len(out))
	}
	pnt := <-out
	if pnt.Content != akinet.DroppedBytes(2) {
		t.Fatalf("content = %v, want 2 dropped bytes", pnt.Content)
	}
	if !pnt.ObservationTime.Equal(captured) || !pnt.FinalPacketTime.Equal(captured) {
		t.Errorf("times = [%v, %v], want both %v", pnt.ObservationTime, pnt.FinalPacketTime, captured)
	}
}

// When the connection closes before the whole response body arrives, the
// response must still be emitted, carrying every body byte seen so far, and
// nothing may be reported as dropped. It ends with the last data seen.
func TestTCPFlowConnectionClosedMidResponse(t *testing.T) {
	const header = "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n"

	testCases := []struct {
		name   string
		inputs []string // The last one is delivered with isEnd set, unless noEnd.
		noEnd  bool     // The flow ends with reassemblyComplete alone.
	}{
		{
			name:   "close arrives with the last data",
			inputs: []string{header + "hello", " wor"},
		},
		{
			name:   "close arrives after the last data",
			inputs: []string{header + "hello", " wor", ""},
		},
		{
			name:   "flow completes without a close",
			inputs: []string{header + "hello", " wor"},
			noEnd:  true,
		},
	}

	for _, c := range testCases {
		t.Run(c.name, func(t *testing.T) {
			pool, err := buffer_pool.MakeBufferPool(1024*1024, 4*1024)
			if err != nil {
				t.Fatalf("creating buffer pool: %v", err)
			}

			out := make(chan akinet.ParsedNetworkTraffic, 10)
			fs := akinet.TCPParserFactorySelector([]akinet.TCPParserFactory{
				akihttp.NewHTTPResponseParserFactory(pool),
			})
			f := newTestTCPFlow(out, fs, capturestats.New())

			// One second per call. "hello" and " wor" are the first two calls.
			start := testTime.Add(time.Second)
			end := start.Add(time.Second)
			sg := &fakeScatterGather{}
			for i, input := range c.inputs {
				sg.data = memview.New([]byte(input))
				sg.isEnd = !c.noEnd && i == len(c.inputs)-1
				sg.ts = start.Add(time.Duration(i) * time.Second)
				f.reassembled(sg)
			}
			f.flushInProgress()

			if len(out) != 1 {
				t.Fatalf("expected exactly one PNT, got %d", len(out))
			}
			pnt := <-out
			if !pnt.ObservationTime.Equal(start) || !pnt.FinalPacketTime.Equal(end) {
				t.Errorf("times = [%v, %v], want [%v, %v]", pnt.ObservationTime, pnt.FinalPacketTime, start, end)
			}
			resp, ok := pnt.Content.(akinet.HTTPResponse)
			if !ok {
				t.Fatal("expected an HTTP response")
			}
			if resp.StatusCode != 200 {
				t.Errorf("status code = %d, want 200", resp.StatusCode)
			}
			if got := resp.Body.String(); got != "hello wor" {
				t.Errorf("body = %q, want %q", got, "hello wor")
			}
		})
	}
}

// When the assembler gives up on a hole, the bytes it delivers next belong
// to some later point in the stream. The message that was in flight must be
// finished with what it had, not fed those bytes: otherwise the 200 below
// would swallow the 404 as more of its body.
func TestTCPFlowHoleFlushesMessageInProgress(t *testing.T) {
	pool, err := buffer_pool.MakeBufferPool(1024*1024, 4*1024)
	if err != nil {
		t.Fatalf("creating buffer pool: %v", err)
	}

	stats := capturestats.New()
	out := make(chan akinet.ParsedNetworkTraffic, 10)
	fs := akinet.TCPParserFactorySelector([]akinet.TCPParserFactory{
		akihttp.NewHTTPResponseParserFactory(pool),
	})
	f := newTestTCPFlow(out, fs, stats)

	sg := &fakeScatterGather{
		data: memview.New([]byte("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nhello")),
	}
	f.reassembled(sg)
	if len(out) != 0 {
		t.Fatalf("expected the 200 to still be in progress, got %d PNTs", len(out))
	}

	// The rest of the 200's body was lost. As the real assembler does, the
	// delivery after the hole carries no saved bytes.
	sg = &fakeScatterGather{
		data: memview.New([]byte("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")),
		skip: 95,
	}
	f.reassembled(sg)

	if got := stats.Snapshot().TCPHoleSkipped; got != 95 {
		t.Errorf("TCPHoleSkipped = %d, want 95", got)
	}
	if len(out) != 2 {
		t.Fatalf("expected exactly two PNTs, got %d", len(out))
	}
	expected := []struct {
		status int
		body   string
	}{
		{200, "hello"},
		{404, ""},
	}
	for _, e := range expected {
		resp, ok := (<-out).Content.(akinet.HTTPResponse)
		if !ok {
			t.Fatalf("expected an HTTP %d response", e.status)
		}
		if resp.StatusCode != e.status {
			t.Errorf("status code = %d, want %d", resp.StatusCode, e.status)
		}
		if got := resp.Body.String(); got != e.body {
			t.Errorf("%d body = %q, want %q", e.status, got, e.body)
		}
	}
}

// Bytes held back while no parser could be chosen yet are reported as dropped
// at a hole, and are not reported a second time when the stream ends.
func TestTCPFlowHoleDropsBytesAwaitingParser(t *testing.T) {
	testCases := []struct {
		name     string
		tail     string
		isEnd    bool
		expected []akinet.ParsedNetworkTraffic
	}{
		{
			name: "message after the hole",
			tail: "prince|yay!|",
			expected: []akinet.ParsedNetworkTraffic{
				dummyPNT(akinet.DroppedBytes(len("pr"))),
				dummyPNT(akinet.AkitaPrince("yay!")),
			},
		},
		{
			name:  "stream ends at the hole",
			isEnd: true,
			expected: []akinet.ParsedNetworkTraffic{
				dummyPNT(akinet.DroppedBytes(len("pr"))),
			},
		},
	}

	for _, c := range testCases {
		t.Run(c.name, func(t *testing.T) {
			stats := capturestats.New()
			out := make(chan akinet.ParsedNetworkTraffic, 10)
			fs := akinet.TCPParserFactorySelector([]akinet.TCPParserFactory{
				princeParserFactory{},
				pineappleParserFactory{},
			})
			f := newTestTCPFlow(out, fs, stats)

			// Too short to pick a parser.
			f.reassembled(&fakeScatterGather{data: memview.New([]byte("pr")), keepFrom: -1})
			if len(out) != 0 {
				t.Fatalf("expected the parser to still be undecided, got %d PNTs", len(out))
			}

			f.reassembled(&fakeScatterGather{
				data:     memview.New([]byte(c.tail)),
				keepFrom: -1,
				isEnd:    c.isEnd,
				skip:     10,
			})
			f.flushInProgress()

			if got := stats.Snapshot().TCPHoleSkipped; got != 10 {
				t.Errorf("TCPHoleSkipped = %d, want 10", got)
			}
			if len(out) != len(c.expected) {
				t.Fatalf("expected exactly %d PNTs, got %d", len(c.expected), len(out))
			}
			actual := make([]akinet.ParsedNetworkTraffic, 0, len(c.expected))
			for range c.expected {
				actual = append(actual, <-out)
			}
			if diff := netParseCmp(c.expected, actual); diff != "" {
				t.Errorf("found diff:\n%s", diff)
			}
		})
	}
}

// A hole can come in the stream's final delivery. The message in flight is
// still finished with what it had, followed by whatever came after the hole.
func TestTCPFlowHoleAtStreamEnd(t *testing.T) {
	testCases := []struct {
		name     string
		tail     string
		expected []int
	}{
		{"nothing after the hole", "", []int{200}},
		{"message after the hole", "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", []int{200, 404}},
	}

	for _, c := range testCases {
		t.Run(c.name, func(t *testing.T) {
			pool, err := buffer_pool.MakeBufferPool(1024*1024, 4*1024)
			if err != nil {
				t.Fatalf("creating buffer pool: %v", err)
			}

			stats := capturestats.New()
			out := make(chan akinet.ParsedNetworkTraffic, 10)
			fs := akinet.TCPParserFactorySelector([]akinet.TCPParserFactory{
				akihttp.NewHTTPResponseParserFactory(pool),
			})
			f := newTestTCPFlow(out, fs, stats)

			f.reassembled(&fakeScatterGather{
				data: memview.New([]byte("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nhello")),
			})
			f.reassembled(&fakeScatterGather{
				data:  memview.New([]byte(c.tail)),
				skip:  95,
				isEnd: true,
			})
			f.flushInProgress()

			if got := stats.Snapshot().TCPHoleSkipped; got != 95 {
				t.Errorf("TCPHoleSkipped = %d, want 95", got)
			}
			if len(out) != len(c.expected) {
				t.Fatalf("expected exactly %d PNTs, got %d", len(c.expected), len(out))
			}
			for _, status := range c.expected {
				resp, ok := (<-out).Content.(akinet.HTTPResponse)
				if !ok {
					t.Fatalf("expected an HTTP %d response", status)
				}
				if resp.StatusCode != status {
					t.Errorf("status code = %d, want %d", resp.StatusCode, status)
				}
			}
		})
	}
}

// feedWithoutEnd delivers inputs to f without isEnd, as when the stream is
// flushed before it closes, re-supplying the bytes each call keeps.
func feedWithoutEnd(f *tcpFlow, inputs []string) {
	sg := &fakeScatterGather{}
	for _, input := range inputs {
		sg.data = memview.New([]byte(input))
		sg.keepFrom = -1
		f.reassembled(sg)

		if sg.keepFrom >= 0 {
			all := sg.saved.DeepCopy()
			all.Append(sg.data)
			sg.saved = all.SubView(int64(sg.keepFrom), all.Len())
		} else {
			sg.saved.Clear()
		}
		sg.data.Clear()
	}
}

func newHTTPResponseTestFlow(t *testing.T, out chan akinet.ParsedNetworkTraffic) *tcpFlow {
	t.Helper()
	pool, err := buffer_pool.MakeBufferPool(1024*1024, 4*1024)
	if err != nil {
		t.Fatalf("creating buffer pool: %v", err)
	}
	fs := akinet.TCPParserFactorySelector([]akinet.TCPParserFactory{
		akihttp.NewHTTPResponseParserFactory(pool),
	})
	return newTestTCPFlow(out, fs, capturestats.New())
}

// A stream that ends in the middle of a header block reports the whole
// partial header, which the parser kept unconsumed, as dropped bytes.
func TestTCPFlowEndsMidHeaderReportsDroppedBytes(t *testing.T) {
	inputs := []string{"HTTP/1.1 200 OK\r\n", "Content-Length: 5\r\n"}
	out := make(chan akinet.ParsedNetworkTraffic, 10)
	f := newHTTPResponseTestFlow(t, out)

	feedWithoutEnd(f, inputs)
	f.flushInProgress()

	if len(out) != 1 {
		t.Fatalf("expected exactly one PNT, got %d", len(out))
	}
	want := akinet.DroppedBytes(len(inputs[0]) + len(inputs[1]))
	if got := (<-out).Content; got != want {
		t.Errorf("content = %#v, want %#v", got, want)
	}
}

// A chunked response that ends in the middle of a chunk-size line is
// finalized with the chunks received, and the partial line, which the parser
// kept unconsumed, is reported as dropped bytes.
func TestTCPFlowEndsMidChunkSizeReportsDroppedBytes(t *testing.T) {
	const partialLine = "1a"
	inputs := []string{
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
		partialLine,
	}
	out := make(chan akinet.ParsedNetworkTraffic, 10)
	f := newHTTPResponseTestFlow(t, out)

	feedWithoutEnd(f, inputs)
	f.flushInProgress()

	if len(out) != 2 {
		t.Fatalf("expected exactly two PNTs, got %d", len(out))
	}
	resp, ok := (<-out).Content.(akinet.HTTPResponse)
	if !ok {
		t.Fatal("expected an HTTP response first")
	}
	if got := resp.Body.String(); got != "hello" {
		t.Errorf("body = %q, want %q", got, "hello")
	}
	want := akinet.DroppedBytes(len(partialLine))
	if got := (<-out).Content; got != want {
		t.Errorf("content = %#v, want %#v", got, want)
	}
}

// newPooledResponse returns an HTTP response whose body holds every chunk of a
// fresh two-chunk pool, along with the pool and its full size in bytes.
func newPooledResponse(t *testing.T) (akinet.HTTPResponse, buffer_pool.BufferPool, int) {
	t.Helper()

	const chunkSize = 16
	const poolSize = 2 * chunkSize
	pool, err := buffer_pool.MakeBufferPool(poolSize, chunkSize)
	if err != nil {
		t.Fatal(err)
	}

	body := pool.NewBuffer()
	if _, err := body.Write(make([]byte, poolSize)); err != nil {
		t.Fatalf("filling body: %v", err)
	}
	resp := akinet.FromStdResponse(uuid.New(), 0, &http.Response{StatusCode: 200, Header: http.Header{}}, body)
	return resp, pool, poolSize
}

// poolHasRoom reports whether n bytes can still be taken from pool.
func poolHasRoom(pool buffer_pool.BufferPool, n int) bool {
	probe := pool.NewBuffer()
	defer probe.Release()
	_, err := probe.Write(make([]byte, n))
	return err == nil
}

// An event dropped because the channel is full must give its body buffers back
// to the pool, or the pool runs dry and later bodies come out empty.
func TestEnqueueReleasesBuffersOfDroppedEvent(t *testing.T) {
	resp, pool, poolSize := newPooledResponse(t)
	stats := capturestats.New()
	p := &NetworkTrafficParser{
		pntCh: make(chan akinet.ParsedNetworkTraffic), // Nobody reads: always full.
		stats: stats,
	}

	p.Enqueue(dummyPNT(resp))

	if got := stats.Snapshot().PNTDropped; got != 1 {
		t.Fatalf("PNTDropped = %d, want 1", got)
	}
	if !poolHasRoom(pool, poolSize) {
		t.Fatal("dropped event did not return its buffers to the pool")
	}
}

// Every drop lands in exactly one kind, so the kinds always sum to the total.
func TestEnqueueCountsDroppedEventsByKind(t *testing.T) {
	stats := capturestats.New()
	p := &NetworkTrafficParser{
		pntCh: make(chan akinet.ParsedNetworkTraffic), // Nobody reads: always full.
		stats: stats,
	}

	// Zero-value HTTP messages have no buffer to release, so build real ones.
	pool, err := buffer_pool.MakeBufferPool(64, 16)
	if err != nil {
		t.Fatal(err)
	}
	newReq := func() akinet.HTTPRequest {
		return akinet.FromStdRequest(uuid.New(), 0,
			&http.Request{Method: "GET", URL: &url.URL{Path: "/"}, Header: http.Header{}},
			pool.NewBuffer())
	}
	resp, _, _ := newPooledResponse(t)

	for _, c := range []akinet.ParsedNetworkContent{
		newReq(),
		newReq(),
		resp,
		akinet.TCPConnectionMetadata{},
		akinet.DroppedBytes(10),
		akinet.TLSClientHello{},
		akinet.HTTP2ConnectionPreface{},
	} {
		p.Enqueue(dummyPNT(c))
	}

	snap := stats.Snapshot()
	want := map[capturestats.PNTKind]uint64{
		capturestats.PNTKindHTTPRequest:           2,
		capturestats.PNTKindHTTPResponse:          1,
		capturestats.PNTKindTCPConnectionMetadata: 1,
		capturestats.PNTKindUnparsedBytes:         1,
		capturestats.PNTKindTLSHandshake:          1,
		capturestats.PNTKindOther:                 1,
	}
	var sum uint64
	for k := capturestats.PNTKind(0); k < capturestats.PNTKindCount; k++ {
		if got := snap.PNTDroppedByKind[k]; got != want[k] {
			t.Errorf("kind %s = %d, want %d", k.Name(), got, want[k])
		}
		sum += snap.PNTDroppedByKind[k]
	}
	if sum != snap.PNTDropped || snap.PNTDropped != 7 {
		t.Fatalf("kinds sum to %d, PNTDropped = %d, want both 7", sum, snap.PNTDropped)
	}
}

// A delivered event keeps its buffers: the consumer releases them after use.
func TestEnqueueKeepsBuffersOfDeliveredEvent(t *testing.T) {
	resp, pool, _ := newPooledResponse(t)
	stats := capturestats.New()
	out := make(chan akinet.ParsedNetworkTraffic, 1)
	p := &NetworkTrafficParser{pntCh: out, stats: stats}

	p.Enqueue(dummyPNT(resp))

	if got := stats.Snapshot().PNTDropped; got != 0 {
		t.Fatalf("PNTDropped = %d, want 0", got)
	}
	if poolHasRoom(pool, 1) {
		t.Fatal("delivered event's buffers were released before the consumer saw it")
	}
	delivered := <-out
	if delivered.Content.(akinet.HTTPResponse).Body.Len() == 0 {
		t.Fatal("delivered event lost its body")
	}
}

type tcpFlags struct {
	syn, ack, fin, rst bool
}

// Drives an assembler with hand-built TCP packets, one millisecond apart, and
// returns the TCP-connection reports it produced. The assembler is flushed
// before returning, so every connection still open is reported.
type connReportHarness struct {
	t         *testing.T
	out       chan akinet.ParsedNetworkTraffic
	assembler *reassembly.Assembler
	ts        time.Time
}

func newConnReportHarness(t *testing.T, trackMetadata bool) *connReportHarness {
	out := make(chan akinet.ParsedNetworkTraffic, 100)
	fs := akinet.TCPParserFactorySelector([]akinet.TCPParserFactory{princeParserFactory{}})
	streamFactory := newTCPStreamFactory(&fakeClock{testTime}, chanSink(out), fs, capturestats.New(), false, nil, "eth0", trackMetadata)
	return &connReportHarness{
		t:         t,
		out:       out,
		assembler: reassembly.NewAssembler(reassembly.NewStreamPool(streamFactory)),
		ts:        testTime,
	}
}

func (h *connReportHarness) send(src, dst net.IP, srcPort, dstPort int, flags tcpFlags, seq uint32, payload string) time.Time {
	ethernetLayer, ipLayer, tcpLayer := createPacketLayers(src, dst, srcPort, dstPort, seq)
	tcpLayer.SYN, tcpLayer.ACK, tcpLayer.FIN, tcpLayer.RST = flags.syn, flags.ack, flags.fin, flags.rst
	buffer := gopacket.NewSerializeBuffer()
	gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true},
		ethernetLayer, ipLayer, tcpLayer, gopacket.Payload(payload))
	pkt := gopacket.NewPacket(buffer.Bytes(), layers.LayerTypeEthernet, gopacket.Default)

	ts := h.ts
	h.ts = h.ts.Add(time.Millisecond)
	pkt.Metadata().CaptureInfo.Timestamp = ts
	tcp := pkt.TransportLayer().(*layers.TCP)
	h.assembler.AssembleWithContext(pkt.NetworkLayer().NetworkFlow(), tcp, contextFromTCPPacket(pkt, tcp))
	return ts
}

func (h *connReportHarness) reports() []akinet.ParsedNetworkTraffic {
	h.assembler.FlushAll()
	return h.drain()
}

// Flushes the assembler as ParseFromInterface's ticker does at time now, with
// the production flush and close timeouts, and returns the reports produced.
func (h *connReportHarness) tick(now time.Time) []akinet.ParsedNetworkTraffic {
	h.assembler.FlushWithOptions(reassembly.FlushOptions{
		T:  now.Add(-time.Duration(StreamTimeoutSeconds) * time.Second),
		TC: now.Add(-time.Duration(StreamCloseTimeoutSeconds) * time.Second),
	})
	return h.drain()
}

// Returns the TCP-connection reports produced so far, without flushing.
func (h *connReportHarness) drain() []akinet.ParsedNetworkTraffic {
	var got []akinet.ParsedNetworkTraffic
	for len(h.out) > 0 {
		pnt := <-h.out
		if c, ok := pnt.Content.(akinet.TCPConnectionMetadata); ok {
			// Connection IDs are random; check them for presence only.
			if c.ConnectionID == (akid.ConnectionID{}) {
				h.t.Errorf("connection report without a connection ID")
			}
			c.ConnectionID = akid.ConnectionID{}
			pnt.Content = c
			got = append(got, pnt)
		}
	}
	return got
}

func connReport(src, dst net.IP, srcPort, dstPort int, first, last time.Time, initiator akinet.TCPConnectionInitiator, end akinet.TCPConnectionEndState) akinet.ParsedNetworkTraffic {
	return akinet.ParsedNetworkTraffic{
		SrcIP:           src,
		SrcPort:         srcPort,
		DstIP:           dst,
		DstPort:         dstPort,
		Content:         akinet.TCPConnectionMetadata{Initiator: initiator, EndState: end},
		ObservationTime: first,
		FinalPacketTime: last,
		Interface:       "eth0",
	}
}

func connReportCmp(expected, got []akinet.ParsedNetworkTraffic) string {
	return cmp.Diff(expected, got, cmpopts.EquateComparable(akid.ConnectionID{}))
}

// A full connection is reported once, when it closes, from its own handshake
// and teardown. The ACK that follows the teardown arrives on what the assembler
// takes for a new connection, and must not be reported.
func TestTCPConnectionReportFullLifetime(t *testing.T) {
	h := newConnReportHarness(t, true)

	first := h.send(ip1, ip2, port1, port2, tcpFlags{syn: true}, 100, "")
	h.send(ip2, ip1, port2, port1, tcpFlags{syn: true, ack: true}, 500, "")
	h.send(ip1, ip2, port1, port2, tcpFlags{ack: true}, 101, "prince|one|")
	h.send(ip1, ip2, port1, port2, tcpFlags{fin: true, ack: true}, 112, "")
	last := h.send(ip2, ip1, port2, port1, tcpFlags{fin: true, ack: true}, 501, "")

	// The connection is reported as soon as both sides have closed it.
	expected := []akinet.ParsedNetworkTraffic{
		connReport(ip1, ip2, port1, port2, first, last, akinet.SourceInitiator, akinet.ConnectionClosed),
	}
	if diff := connReportCmp(expected, h.drain()); diff != "" {
		t.Errorf("connection reports:\n%s", diff)
	}

	h.send(ip1, ip2, port1, port2, tcpFlags{ack: true}, 113, "")
	if got := h.reports(); len(got) != 0 {
		t.Errorf("expected no report for the final ACK, got %v", got)
	}
}

// A connection observed mid-stream has no handshake to name its initiator. Its
// source is the first packet's, and an RST marks it reset even after a FIN.
func TestTCPConnectionReportMidStream(t *testing.T) {
	h := newConnReportHarness(t, true)

	// A stray ACK does not start the connection.
	h.send(ip1, ip2, port1, port2, tcpFlags{ack: true}, 100, "")
	first := h.send(ip2, ip1, port2, port1, tcpFlags{ack: true}, 500, "prince|one|")
	h.send(ip2, ip1, port2, port1, tcpFlags{fin: true, ack: true}, 511, "")
	last := h.send(ip1, ip2, port1, port2, tcpFlags{rst: true}, 100, "")

	expected := []akinet.ParsedNetworkTraffic{
		connReport(ip2, ip1, port2, port1, first, last, akinet.UnknownTCPConnectionInitiator, akinet.ConnectionReset),
	}
	if diff := connReportCmp(expected, h.reports()); diff != "" {
		t.Errorf("connection reports:\n%s", diff)
	}
}

// The SYN-ACK alone names the initiator when the SYN was missed: the
// connection's first packet is the server's, so its destination initiated it.
func TestTCPConnectionReportInitiatorFromSYNACK(t *testing.T) {
	h := newConnReportHarness(t, true)

	first := h.send(ip2, ip1, port2, port1, tcpFlags{syn: true, ack: true}, 500, "")
	last := h.send(ip1, ip2, port1, port2, tcpFlags{ack: true}, 101, "prince|one|")

	expected := []akinet.ParsedNetworkTraffic{
		connReport(ip2, ip1, port2, port1, first, last, akinet.DestInitiator, akinet.ConnectionOpen),
	}
	if diff := connReportCmp(expected, h.reports()); diff != "" {
		t.Errorf("connection reports:\n%s", diff)
	}
}

// Only RSTs and pure ACKs: nothing to report.
func TestTCPConnectionReportIgnoresStrayPackets(t *testing.T) {
	h := newConnReportHarness(t, true)

	h.send(ip1, ip2, port1, port2, tcpFlags{ack: true}, 100, "")
	h.send(ip2, ip1, port2, port1, tcpFlags{rst: true}, 500, "")

	if got := h.reports(); len(got) != 0 {
		t.Errorf("expected no connection reports, got %v", got)
	}
}

// A packet carrying both FIN and RST marks the connection reset, not closed.
func TestTCPConnectionReportFINAndRST(t *testing.T) {
	h := newConnReportHarness(t, true)

	first := h.send(ip1, ip2, port1, port2, tcpFlags{syn: true}, 100, "")
	h.send(ip2, ip1, port2, port1, tcpFlags{syn: true, ack: true}, 500, "")
	last := h.send(ip1, ip2, port1, port2, tcpFlags{fin: true, rst: true, ack: true}, 101, "")

	expected := []akinet.ParsedNetworkTraffic{
		connReport(ip1, ip2, port1, port2, first, last, akinet.SourceInitiator, akinet.ConnectionReset),
	}
	if diff := connReportCmp(expected, h.reports()); diff != "" {
		t.Errorf("connection reports:\n%s", diff)
	}
}

// A connection whose teardown is never seen is reported once it has been idle
// for the close timeout, and not before. Activity on either side postpones the
// report.
func TestTCPConnectionReportIdleTimeout(t *testing.T) {
	h := newConnReportHarness(t, true)
	closeTimeout := time.Duration(StreamCloseTimeoutSeconds) * time.Second

	first := h.send(ip1, ip2, port1, port2, tcpFlags{syn: true}, 100, "")
	h.send(ip2, ip1, port2, port1, tcpFlags{syn: true, ack: true}, 500, "")
	idleSince := h.send(ip1, ip2, port1, port2, tcpFlags{ack: true}, 101, "prince|one|")

	// Past the flush timeout, and right up to the close timeout, the
	// connection is still open.
	for _, now := range []time.Time{
		idleSince.Add(time.Duration(StreamTimeoutSeconds)*time.Second + time.Millisecond),
		idleSince.Add(closeTimeout),
	} {
		if got := h.tick(now); len(got) != 0 {
			t.Fatalf("at %v idle: expected no report, got %v", now.Sub(idleSince), got)
		}
	}

	// The server replies just before the close timeout, which restarts it.
	h.ts = idleSince.Add(closeTimeout - time.Second)
	last := h.send(ip2, ip1, port2, port1, tcpFlags{ack: true}, 501, "prince|two|")
	if got := h.tick(idleSince.Add(closeTimeout + time.Millisecond)); len(got) != 0 {
		t.Fatalf("expected the reply to postpone the report, got %v", got)
	}
	if got := h.tick(last.Add(closeTimeout)); len(got) != 0 {
		t.Fatalf("expected no report before the close timeout since the reply, got %v", got)
	}

	expected := []akinet.ParsedNetworkTraffic{
		connReport(ip1, ip2, port1, port2, first, last, akinet.SourceInitiator, akinet.ConnectionOpen),
	}
	if diff := connReportCmp(expected, h.tick(last.Add(closeTimeout+time.Millisecond))); diff != "" {
		t.Errorf("connection reports:\n%s", diff)
	}

	// The connection is gone: later ticks and the final flush report nothing.
	if got := h.tick(last.Add(2 * closeTimeout)); len(got) != 0 {
		t.Errorf("expected no further reports, got %v", got)
	}
	if got := h.reports(); len(got) != 0 {
		t.Errorf("expected no reports from the final flush, got %v", got)
	}
}

// Without tracking, a full connection produces no connection report, not even
// when the remaining connections are flushed.
func TestTCPConnectionNoReport(t *testing.T) {
	h := newConnReportHarness(t, false)

	h.send(ip1, ip2, port1, port2, tcpFlags{syn: true}, 100, "")
	h.send(ip2, ip1, port2, port1, tcpFlags{syn: true, ack: true}, 500, "")
	h.send(ip1, ip2, port1, port2, tcpFlags{ack: true}, 101, "prince|one|")
	h.send(ip1, ip2, port1, port2, tcpFlags{fin: true, ack: true}, 112, "")
	h.send(ip2, ip1, port2, port1, tcpFlags{fin: true, ack: true}, 501, "")

	if got := h.reports(); len(got) != 0 {
		t.Errorf("expected no connection reports, got %v", got)
	}
}
