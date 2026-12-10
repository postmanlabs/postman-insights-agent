package pcap

import (
	"bytes"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/akitasoftware/akita-libs/akinet"
	"github.com/akitasoftware/go-utils/optionals"
	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/gopacket"
	"github.com/google/gopacket/reassembly"
	"github.com/postmanlabs/postman-insights-agent/capturestats"
)

var (
	ip1      = net.IP{1, 2, 3, 4}
	port1    = 1234
	ip2      = net.IP{8, 8, 8, 8}
	port2    = 53
	brokerIP = net.IP{172, 16, 12, 3}
)

type fakePcap []gopacket.Packet

func (f fakePcap) capturePackets(done <-chan struct{}, interfaceName, bpfFilter string, targetNetworkNamespaceOpt optionals.Optional[string], stats *capturestats.Stats, telemetryCountReporter func(string, uint64)) (<-chan gopacket.Packet, error) {
	outChan := make(chan gopacket.Packet)
	go func() {
		defer close(outChan)
		for _, p := range f {
			select {
			case <-done:
				return
			case outChan <- p:
			}
		}
	}()
	return outChan, nil
}

func (f fakePcap) getInterfaceAddrs(interfaceName string) ([]net.IP, error) {
	return []net.IP{brokerIP}, nil
}

// Fake pcap implementation that only closes the output channel when explicitly
// cancelled.
type forceCancelPcap []gopacket.Packet

func (f forceCancelPcap) capturePackets(done <-chan struct{}, interfaceName, bpfFilter string, targetNetworkNamespaceOpt optionals.Optional[string], stats *capturestats.Stats, telemetryCountReporter func(string, uint64)) (<-chan gopacket.Packet, error) {
	outChan := make(chan gopacket.Packet)
	go func() {
		defer close(outChan)
		for _, p := range f {
			select {
			case <-done:
				return
			case outChan <- p:
			}
		}
		// Wait for explicit cancellation
		<-done
	}()
	return outChan, nil
}

func (f forceCancelPcap) getInterfaceAddrs(interfaceName string) ([]net.IP, error) {
	return []net.IP{brokerIP}, nil
}

const (
	princeProtoHeader    = "prince|"
	pineappleProtoHeader = "pineapple^"
)

// Quick and dirty way to see if t1 < t2. For test only.
func netTrafficLess(t1, t2 akinet.ParsedNetworkTraffic) bool {
	return strings.Compare(fmt.Sprintf("%v", t1), fmt.Sprintf("%v", t2)) < 0
}

func princeLess(p1, p2 akinet.AkitaPrince) bool {
	return strings.Compare(string(p1), string(p2)) < 0
}

func byteSliceLess(b1, b2 []byte) bool {
	return bytes.Compare(b1, b2) < 0
}

func stringLess(s1, s2 string) bool {
	return strings.Compare(s1, s2) < 0
}

func compareDroppedBytes(db1, db2 akinet.DroppedBytes) bool {
	return db1 == db2
}

// Custom cmp.Diff function with common options for use in net_parse related
// tests.
func netParseCmp(e1, e2 interface{}) string {
	return cmp.Diff(e1, e2,
		cmpopts.SortSlices(netTrafficLess),
		cmpopts.SortSlices(princeLess),
		cmpopts.SortSlices(byteSliceLess),
		cmpopts.SortSlices(stringLess),
		cmp.Comparer(compareDroppedBytes),
	)
}

// Prince protocol: prince|<payload>|
type princeParserFactory struct{}

func (princeParserFactory) Name() string {
	return "PrinceParserFactory"
}

func (princeParserFactory) Accepts(input *akinet.ParseBuffer, isEnd bool) (decision akinet.AcceptDecision, df uint) {
	defer func() {
		if decision == akinet.NeedMoreData && isEnd {
			decision = akinet.Reject
			df = input.Remaining()
		}
	}()

	buf := input.Bytes()
	if len(buf) < len(princeProtoHeader) {
		return akinet.NeedMoreData, 0
	}

	i := bytes.Index(buf, []byte(princeProtoHeader))
	if i < 0 {
		// The proto header could have leading bytes in front of it.
		p := bytes.IndexByte(buf, princeProtoHeader[0])
		if p >= 0 {
			return akinet.NeedMoreData, uint(len(buf) - p)
		}
		return akinet.NeedMoreData, uint(len(buf))
	}
	return akinet.Accept, uint(i)
}

func (princeParserFactory) CreateParser(id akinet.TCPBidiID, seq, ack reassembly.Sequence) akinet.TCPParser {
	return &princeParser{}
}

// Copies and consumes all of its input until the message is complete.
type princeParser struct {
	all []byte
}

func (*princeParser) Name() string {
	return "prince!"
}

// Assumes input starts with the right header.
func (p *princeParser) Parse(input *akinet.ParseBuffer, isEnd bool) (akinet.ParsedNetworkContent, error) {
	prevLen := len(p.all)
	p.all = append(p.all, input.Bytes()...)

	barOne := len(princeProtoHeader) - 1
	if p.all[barOne] != '|' {
		input.Advance(input.Remaining())
		return nil, fmt.Errorf("prince parser got content that does start with prince proto header %s", strconv.Quote(string(p.all)))
	}

	barTwo := bytes.IndexByte(p.all[barOne+1:], '|')
	if barTwo < 0 {
		input.Advance(input.Remaining())
		if isEnd {
			return nil, fmt.Errorf("EOF before parse done")
		}
		// Not done yet.
		return nil, nil
	}
	barTwo += barOne + 1

	c := akinet.AkitaPrince(p.all[barOne+1 : barTwo])
	input.Advance(uint(barTwo + 1 - prevLen))
	return c, nil
}

// Prince protocol: pineapple^<payload>^
type pineappleParserFactory struct{}

func (pineappleParserFactory) Name() string {
	return "PineappleParserFactory"
}

func (pineappleParserFactory) Accepts(input *akinet.ParseBuffer, isEnd bool) (decision akinet.AcceptDecision, df uint) {
	defer func() {
		if decision == akinet.NeedMoreData && isEnd {
			decision = akinet.Reject
			df = input.Remaining()
		}
	}()

	buf := input.Bytes()
	if len(buf) < len(pineappleProtoHeader) {
		return akinet.NeedMoreData, 0
	}

	i := bytes.Index(buf, []byte(pineappleProtoHeader))
	if i < 0 {
		// The proto header could have leading bytes in front of it.
		p := bytes.IndexByte(buf, pineappleProtoHeader[0])
		if p >= 0 {
			return akinet.NeedMoreData, uint(len(buf) - p)
		}
		return akinet.NeedMoreData, uint(len(buf))
	}
	return akinet.Accept, uint(i)
}

func (pineappleParserFactory) CreateParser(id akinet.TCPBidiID, seq, ack reassembly.Sequence) akinet.TCPParser {
	return pineappleParser{}
}

type pineappleParser struct{}

func (pineappleParser) Name() string {
	return "pineapple!"
}

// Assumes input starts with the right header.
func (pineappleParser) Parse(input *akinet.ParseBuffer, isEnd bool) (akinet.ParsedNetworkContent, error) {
	input.Advance(input.Remaining())
	return nil, fmt.Errorf("should not get invoked")
}
