package pcap

import (
	"encoding/binary"
	"net"
	"time"

	"github.com/akitasoftware/akita-libs/akid"
	"github.com/akitasoftware/akita-libs/akinet"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/reassembly"
	"github.com/google/uuid"
	"github.com/postmanlabs/postman-insights-agent/capturestats"
	"github.com/postmanlabs/postman-insights-agent/printer"
	"github.com/postmanlabs/postman-insights-agent/telemetry"
)

// The mutable part of the flow
type tcpFlowState struct {
	// Non-nil if there is an active parser for this flow.
	currentParser akinet.TCPParser

	// Time associated with the first packet of the message being parsed
	parseStart time.Time

	// Time associated with the last packet of the message being parsed.
	// This value is updated as more packets are processed.
	parseEnd time.Time

	// Accept-time synthetic pair allocation for currentParser, if any. Rolled
	// back if the parse fails or is abandoned before a successful emit.
	currentPairSeq  reassembly.Sequence
	currentPairKind pairAllocKind

	// How much data we've seen before emitting a message.
	partialMsgByteCnt uint

	// How much data in the buffer (ScatterGather) that we didn't process yet
	unseenByteCnt uint
}

func (f *tcpFlowState) reset() {
	*f = tcpFlowState{}
}

func (f *tcpFlowState) inParse() bool {
	return f.currentParser != nil
}

// tcpFlow represents a uni-directional flow of TCP segments along with a
// bidirectional ID that identifies the tcpFlow in the opposite direction.
// Writes come from TCP assembler via tcpStream, while reads come from users
// of this struct.
type tcpFlow struct {
	stream *tcpStream

	netFlow gopacket.Flow // constant
	tcpFlow gopacket.Flow // constant

	// Netns-wide locals for Direction (shared across both flows).
	directionHint *DirectionHint

	state tcpFlowState
}

func newTCPFlow(stream *tcpStream, nf, tf gopacket.Flow, directionHint *DirectionHint) *tcpFlow {
	return &tcpFlow{
		stream:        stream,
		netFlow:       nf,
		tcpFlow:       tf,
		directionHint: directionHint,
	}
}

func (f *tcpFlow) handleUnparseable(t time.Time, size uint) {
	if size > 0 {
		f.stream.sink.Enqueue(f.toPNT(t, t, akinet.DroppedBytes(size)))
	}
}

// Handles reassmbled TCP flow data.
func (f *tcpFlow) reassembled(sg reassembly.ScatterGather) {
	_, _, isEnd, hole := sg.Info()

	available, _ := sg.Lengths()
	buf := akinet.NewParseBuffer(sg.Fetch(available))

	printer.V(6).Infof("reassembled with %d bytes, isEnd=%v\n", buf.Remaining(), isEnd)

	if hole > 0 {
		// The supplied data skips over a hole. Finish parsing whatever we were in the middle of.
		f.flushInProgress()
		f.stream.stats.AddTCPHoleSkipped(uint64(hole))
	}

	// Close terminated stream. Finish parsing whatever was in flight.
	if isEnd && buf.Remaining() == 0 && f.state.currentParser != nil {
		f.parseNext(&buf, true, sg)
		return
	}

	// One call can carry many messages, e.g. the backlog the assembler releases
	// all at once when it skips a gap left by a dropped packet. Parse every
	// complete message now: the next call only comes with this direction's next
	// packet, so parsing one per call would never catch up on the backlog.
	for buf.Remaining() > 0 {
		if !f.state.inParse() && !f.makeParser(sg, &buf) {
			sg.KeepFrom(int(buf.Pos()))
			f.state.unseenByteCnt = buf.Remaining()
			if buf.Remaining() > 0 {
				// Remember when the kept bytes were captured, in case they end up dropped.
				f.state.parseStart = timestampFromOffset(sg, int64(buf.Pos()))
				f.state.parseEnd = timestampFromOffset(sg, int64(buf.Pos()+buf.Remaining()-1))
			}
			return
		}

		needMoreData := f.parseNext(&buf, isEnd, sg)
		if needMoreData {
			// The parser left the rest unconsumed until more data arrives. Keep it
			// for the next reassembled call.
			sg.KeepFrom(int(buf.Pos()))
			f.state.unseenByteCnt = buf.Remaining()
			return
		}
	}

	f.state.unseenByteCnt = 0
}

// makeParser attempts to select/create a parser by looking at the data in the `buf`.
// Returns true if the parser was created.
// Returns false if the parser could not be created (needs more data).
// In this case, `buf` was advanced passed unrecognizable data and can be called again
// with more data.
func (f *tcpFlow) makeParser(sg reassembly.ScatterGather, buf *akinet.ParseBuffer) bool {
	// Try to create a new parser.
	consumedBefore := buf.Pos()
	fact := f.stream.factorySelector.Select(buf)
	discarded := buf.Pos() - consumedBefore

	if discarded > 0 {
		printer.V(6).Infof("discarding %d bytes discarded by all parsers\n", discarded)
		f.handleUnparseable(timestampFromOffset(sg, int64(consumedBefore)), discarded)
	}

	if fact == nil {
		return false
	}

	printer.V(6).Infof("Accept by %s\n", fact.Name())
	f.state.partialMsgByteCnt = 0

	ctx, _ := sg.AssemblerContext(int(buf.Pos())).(*assemblerCtxWithSeq)
	if ctx == nil {
		// Should never happen, logic bug
		printer.Errorf("makeParser: assembler context not found for offset %v\n", buf.Pos())
		f.handleUnparseable(time.Time{}, buf.Remaining())
		f.state.reset()
		return false
	}

	if f.stream.pairSeq != nil && isHTTPParserFactory(fact) {
		// Synthetic pairing: ignore real TCP seq/ack; use per-connection
		// FIFO ordinal (see pairing.go). Scoped to HTTP/1.x only.
		synthSeq, kind := f.stream.pairSeq.pairSeqForFactory(fact)
		f.state.currentParser = fact.CreateParser(f.stream.bidiID, synthSeq, synthSeq)
		f.state.currentPairSeq = synthSeq
		f.state.currentPairKind = kind
	} else {
		f.state.currentParser = fact.CreateParser(f.stream.bidiID, ctx.seq, ctx.ack)
		f.state.currentPairKind = pairAllocNone
	}
	f.state.parseStart = ctx.GetCaptureInfo().Timestamp
	f.state.parseEnd = f.state.parseStart
	return true
}

// Parses buf (starting at its current position) to produce the next message.
// If parse is successful, it enqueues the message to the consumer.
func (f *tcpFlow) parseNext(buf *akinet.ParseBuffer, isEnd bool, sg reassembly.ScatterGather) (needMoreData bool) {
	consumedBefore := buf.Pos()

	pnc, err := f.state.currentParser.Parse(buf, isEnd)
	consumed := buf.Pos() - consumedBefore
	if err != nil {
		// Parser failed, return all the bytes passed to the parser so at least we
		// can still perform leak detection on the raw bytes.
		unparsedByteCnt := f.state.partialMsgByteCnt + consumed
		f.handleUnparseable(f.state.parseStart, unparsedByteCnt)
		f.state.partialMsgByteCnt = 0

		f.rollbackCurrentPairSeq()
		f.state.reset()
		telemetry.RateLimitError("parser", err)
	} else if pnc != nil {
		// Parsing complete.
		if buf.Pos() > 0 {
			f.state.parseEnd = timestampFromOffset(sg, int64(buf.Pos()-1))
		}
		f.stream.sink.Enqueue(f.toPNT(f.state.parseStart, f.state.parseEnd, pnc))
		f.state.reset()
	} else {
		// More data needed to parse. Keep track of parseEnd timestamp of the last
		// byte parsed so far.
		if buf.Pos() > 0 {
			f.state.parseEnd = timestampFromOffset(sg, int64(buf.Pos()-1))
		}
		f.state.partialMsgByteCnt += consumed
		needMoreData = true
	}

	return needMoreData
}

func (f *tcpFlow) rollbackCurrentPairSeq() {
	if f.stream.pairSeq != nil && f.state.currentPairKind != pairAllocNone {
		f.stream.pairSeq.rollbackPairSeq(f.state.currentPairSeq, f.state.currentPairKind)
	}
	f.state.currentPairKind = pairAllocNone
}

// Sends any partial messages that can be sent and resets the parser
func (f *tcpFlow) flushInProgress() {
	if f.state.currentParser != nil {
		// We were in the middle of parsing something, give up.
		pnc := f.state.currentParser.Abort()
		if pnc != nil {
			printer.V(6).Infof("flushInProgress parsed additional network traffic with ts: %v", f.state.parseStart)
			f.stream.sink.Enqueue(f.toPNT(f.state.parseStart, f.state.parseEnd, pnc))
			f.state.currentPairKind = pairAllocNone
			f.handleUnparseable(f.state.parseStart, f.state.unseenByteCnt)
		} else {
			// Forced end with no complete message — undo Accept-time allocation.
			f.handleUnparseable(f.state.parseStart, f.state.partialMsgByteCnt+f.state.unseenByteCnt)
			f.rollbackCurrentPairSeq()
		}
	} else {
		if f.state.unseenByteCnt > 0 {
			// The flow terminated before a parser has been selected, flush any bytes
			// that were buffered waiting for more data to determine parse.
			f.handleUnparseable(f.state.parseStart, f.state.unseenByteCnt)
		}
	}

	f.state.reset()
}

func (f *tcpFlow) toPNT(firstPacketTime time.Time, lastPacketTime time.Time,
	c akinet.ParsedNetworkContent,
) akinet.ParsedNetworkTraffic {
	var pncType string
	var transportSecurity akinet.TransportSecurity

	switch c.(type) {
	case akinet.HTTPRequest:
		pncType = "request"
		transportSecurity = akinet.TransportSecurityPlaintext
	case akinet.HTTPResponse:
		pncType = "response"
		transportSecurity = akinet.TransportSecurityPlaintext
	case akinet.DroppedBytes:
		pncType = "dropped_bytes"
	default:
		pncType = "unknown"
	}

	if firstPacketTime.IsZero() || lastPacketTime.IsZero() {
		now := f.stream.clock.Now()
		printer.V(6).Infof("ParsedNetworkTraffic with zero value packet timestamps. type: %v first: %v last: %v now: %v", pncType, firstPacketTime, lastPacketTime, now)
		f.stream.stats.IncrZeroValuePacketTimestamp()

		if firstPacketTime.IsZero() {
			firstPacketTime = now
		}
		if lastPacketTime.IsZero() {
			lastPacketTime = now
		}
	}

	if lastPacketTime.Before(firstPacketTime) {
		printer.V(6).Infof("ParsedNetworkTraffic with last packet before first packet. type: %v first: %v last: %v", pncType, firstPacketTime, lastPacketTime)
		f.stream.stats.IncrLastPacketBeforeFirstPacket()

		lastPacketTime = firstPacketTime
	}

	// Endpoint interpretation logic from
	// https://github.com/google/gopacket/blob/0ad7f2610e344e58c1c95e2adda5c3258da8e97b/layers/endpoints.go#L30
	srcE, dstE := f.netFlow.Endpoints()
	srcP, dstP := f.tcpFlow.Endpoints()

	srcIP := net.IP(srcE.Raw())
	dstIP := net.IP(dstE.Raw())
	srcPort := int(binary.BigEndian.Uint16(srcP.Raw()))
	dstPort := int(binary.BigEndian.Uint16(dstP.Raw()))

	return akinet.ParsedNetworkTraffic{
		SrcIP:             srcIP,
		SrcPort:           srcPort,
		DstIP:             dstIP,
		DstPort:           dstPort,
		Content:           c,
		ObservationTime:   firstPacketTime,
		FinalPacketTime:   lastPacketTime,
		Direction:         classifyHTTPDirection(c, srcIP, dstIP, srcPort, dstPort, f.directionHint),
		Interface:         f.stream.interfaceName,
		TransportSecurity: transportSecurity,
	}
}

// tcpStream represents a pair of uni-directional tcpFlows. It implements
// reassembly.Stream interface to receive reassembled packets for BOTH flows,
// which it then directs to the correct tcpFlow.
type tcpStream struct {
	clock  clockWrapper     // constant
	bidiID akinet.TCPBidiID // constant

	// Network layer flow.
	netFlow gopacket.Flow

	// flows is populated upon seeing the first packet.
	flows []*tcpFlow

	factorySelector akinet.TCPParserFactorySelector
	sink            ParsedNetworkTrafficSink
	stats           *capturestats.Stats

	// Shared by both flows of this connection when synthetic TCP pairing is
	// enabled; nil otherwise. See pairing.go.
	pairSeq *pairSequencer

	directionHint *DirectionHint

	interfaceName string
}

func newTCPStream(clock clockWrapper, netFlow gopacket.Flow, sink ParsedNetworkTrafficSink, fs akinet.TCPParserFactorySelector, stats *capturestats.Stats, useSyntheticPairing bool, directionHint *DirectionHint, iface string) *tcpStream {
	var pairSeq *pairSequencer
	if useSyntheticPairing {
		pairSeq = newPairSequencer()
	}
	return &tcpStream{
		clock:           clock,
		bidiID:          akinet.TCPBidiID(uuid.New()),
		netFlow:         netFlow,
		factorySelector: fs,
		sink:            sink,
		stats:           stats,
		pairSeq:         pairSeq,
		directionHint:   directionHint,
		interfaceName:   iface,
	}
}

func (c *tcpStream) Accept(tcp *layers.TCP, ci gopacket.CaptureInfo, dir reassembly.TCPFlowDirection, _ reassembly.Sequence, start *bool, _ reassembly.AssemblerContext) bool {
	// We always force the TCP stream to start because we cannot guarantee that we
	// will ever observe the SYN packet. For example, we could be looking at an
	// existing connection that is actively reused by HTTP traffic. Without the
	// forced start, the stream will be held up by the assembler forever and we'll
	// never get a change to analyze its data.
	*start = true

	if c.flows == nil {
		// We are accepting the first packet for this connection.
		// Create the 2 flows now that we know the directionality.
		// We speculatively create a tcpFlow for the opposite direction. Reads
		// from from the speculative flow will block until it receives reassembled
		// data from this tcpStream or it is garbage collected by the assembler
		// after streamTimeout.
		tf, _ := gopacket.FlowFromEndpoints(layers.NewTCPPortEndpoint(tcp.SrcPort), layers.NewTCPPortEndpoint(tcp.DstPort))
		s1 := newTCPFlow(c, c.netFlow, tf, c.directionHint)
		s2 := newTCPFlow(c, c.netFlow.Reverse(), tf.Reverse(), c.directionHint)

		c.flows = make([]*tcpFlow, 2)
		c.flows[flowDirIndex(dir)] = s1
		c.flows[flowDirIndex(dir.Reverse())] = s2
	}

	// Accept everything, even if the packet might violate the TCP state machine
	// and get rejected by the client or server's TCP stack. We do this because we
	// are interested in detecting all dataflows, not just ones from valid TCP
	// connections.
	// We reassembly library does guarantee to deliver data in stream order, so we
	// don't need to worry about getting out-of-order or duplicate data.
	return true
}

func flowDirIndex(dir reassembly.TCPFlowDirection) int {
	if dir {
		return 1
	} else {
		return 0
	}
}

func (c *tcpStream) flow(dir reassembly.TCPFlowDirection) *tcpFlow {
	return c.flows[flowDirIndex(dir)]
}

// Handles reassmbled TCP stream data.
func (c *tcpStream) ReassembledSG(sg reassembly.ScatterGather, _ reassembly.AssemblerContext) {
	if c.flows == nil {
		printer.Errorf("received reassembled TCP stream data before accept, dropping packets\n")
		return
	}
	dir, _, _, _ := sg.Info()
	c.flow(dir).reassembled(sg)
}

func (c *tcpStream) ReassemblyComplete(_ reassembly.AssemblerContext) bool {
	for _, s := range c.flows {
		s.flushInProgress()
	}

	// Remove connection from the pool
	return true
}

type trackingTCPStream struct {
	*tcpStream

	// Summary of the connection, reported once in ReassemblyComplete. It starts
	// at the first packet that passes startsConnection, and the report's source
	// and destination are that packet's own, unless a later SYN or SYN-ACK
	// names the initiator.
	connStarted    bool
	summary        akinet.ParsedNetworkTraffic
	summaryContent akinet.TCPConnectionMetadata
}

func newTrackingTCPStream(stream *tcpStream) *trackingTCPStream {
	return &trackingTCPStream{tcpStream: stream}
}

func (c *trackingTCPStream) Accept(tcp *layers.TCP, ci gopacket.CaptureInfo, dir reassembly.TCPFlowDirection, seq reassembly.Sequence, start *bool, ctx reassembly.AssemblerContext) bool {
	if !c.tcpStream.Accept(tcp, ci, dir, seq, start, ctx) {
		return false
	}

	if !c.connStarted {
		if !startsConnection(tcp) {
			return true
		}

		c.connStarted = true
		c.summary = akinet.ParsedNetworkTraffic{
			ObservationTime: ci.Timestamp,
			FinalPacketTime: ci.Timestamp,
			Interface:       c.interfaceName,
		}

		fillConnTuple(&c.summary, &c.flow(dir).netFlow, tcp)

		c.summaryContent = akinet.TCPConnectionMetadata{
			ConnectionID: akid.NewConnectionID(uuid.UUID(c.bidiID)),
			Initiator:    akinet.UnknownTCPConnectionInitiator,
			EndState:     akinet.ConnectionOpen,
		}
	}

	if ci.Timestamp.Before(c.summary.ObservationTime) {
		c.summary.ObservationTime = ci.Timestamp
	}

	if ci.Timestamp.After(c.summary.FinalPacketTime) {
		c.summary.FinalPacketTime = ci.Timestamp
	}

	// Infer the initiator from the handshake, if not already inferred. A SYN
	// comes from the initiator and a SYN-ACK from the other side.
	if c.summaryContent.Initiator == akinet.UnknownTCPConnectionInitiator && tcp.SYN {
		fillConnTuple(&c.summary, &c.flow(dir).netFlow, tcp)
		if !tcp.ACK {
			c.summaryContent.Initiator = akinet.SourceInitiator
		} else {
			c.summaryContent.Initiator = akinet.DestInitiator
		}
	}

	// Don't let a FIN override a previously observed reset. A packet carrying
	// both FIN and RST marks the connection reset.
	if tcp.FIN && c.summaryContent.EndState == akinet.ConnectionOpen {
		c.summaryContent.EndState = akinet.ConnectionClosed
	}
	if tcp.RST {
		c.summaryContent.EndState = akinet.ConnectionReset
	}

	return true
}

func (c *trackingTCPStream) ReassemblyComplete(ctx reassembly.AssemblerContext) bool {
	if !c.tcpStream.ReassemblyComplete(ctx) {
		return false
	}

	if !c.connStarted {
		return true
	}

	c.summary.Content = c.summaryContent
	c.sink.Enqueue(c.summary)

	// Remove connection from the pool
	return true
}

func fillConnTuple(pnt *akinet.ParsedNetworkTraffic, netFlow *gopacket.Flow, tcp *layers.TCP) {
	srcE, dstE := netFlow.Endpoints()

	pnt.SrcIP = net.IP(srcE.Raw())
	pnt.SrcPort = int(tcp.SrcPort)
	pnt.DstIP = net.IP(dstE.Raw())
	pnt.DstPort = int(tcp.DstPort)
}

// Reports whether a packet can be the first one counted toward a connection.
//
// The assembler drops a connection once both sides have closed it, so the final
// ACK of the close arrives on what it thinks is a new connection. Spurious RSTs
// have also been observed after a connection has closed. Neither starts a
// connection, which trades a little accuracy in connection-observation times
// for greater accuracy in the set of connections observed.
func startsConnection(tcp *layers.TCP) bool {
	if tcp.RST {
		return false
	}
	pureACK := len(tcp.LayerPayload()) == 0 && tcp.ACK && !(tcp.FIN || tcp.SYN)
	return !pureACK
}

func timestampFromOffset(sg reassembly.ScatterGather, offset int64) time.Time {
	ac := sg.AssemblerContext(int(offset))
	if ac == nil {
		// Should not be possible, logic bug
		printer.Errorf("assembler context not found for offset %v\n", offset)
		return time.Time{}
	}
	return ac.GetCaptureInfo().Timestamp
}
