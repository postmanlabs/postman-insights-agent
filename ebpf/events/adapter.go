package events

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/akitasoftware/akita-libs/akinet"
	"github.com/google/gopacket/reassembly"
	"github.com/google/uuid"

	"github.com/postmanlabs/postman-insights-agent/ebpf/javatls"
	"github.com/postmanlabs/postman-insights-agent/printer"
)

// javaAgentAliveFor is how long after its last HEARTBEAT a Java agent counts
// as alive: two and a half heartbeat intervals, so one lost heartbeat does
// not count it out.
const javaAgentAliveFor = 2*javatls.HeartbeatInterval + javatls.HeartbeatInterval/2

// MaxPendingPerFlow caps the bytes the FactorySelector may discard on a single
// flow, since it last committed to a parser, before the flow is dropped. The
// selector never rejects a flow outright, so without this cap a stream that
// never produces a parseable HTTP message would be scanned forever. (The
// bytes actually buffered are capped by MaxPendingBufferSize.)
const MaxPendingPerFlow = 1 * 1024 * 1024

// Maximum size of HTTP Headers we support. Most stay below 64KB
const MaxHTTPHeaderSize = 64 * 1024

// Events are parsed straight out of their payload. Only the bytes the parser
// leaves unconsumed (an incomplete header block or chunk-size line, or bytes
// the selector cannot classify yet) are copied into a pending buffer, to which
// the next event is appended.
const MaxPendingBufferSize = MaxHTTPHeaderSize + MaxEventPayload

// Adapter feeds decrypted-byte events from a Reader into the existing akinet
// HTTP/HTTP2 parsers, producing akinet.ParsedNetworkTraffic records that are
// indistinguishable (downstream) from the pcap path's output.
//
// Per-flow state machine:
//
//	For each FlowKey (PID, SSLCtx, Direction):
//	  - Incoming bytes are parsed in place, or appended to the per-flow
//	    pending buffer when the previous event left bytes unconsumed.
//	  - With no current parser: consult the FactorySelector.
//	      Accept       → create parser, hand the bytes to Parse.
//	      NeedMoreData → keep the unconsumed bytes as pending, return.
//	  - With a current parser: call Parse(ev.Payload|st.pending, false). On a non-nil
//	    result, emit a ParsedNetworkTraffic on Out, clear the parser, and
//	    re-enter the "no parser" branch with any unused tail bytes (this
//	    handles HTTP keep-alive pipelining: one TCP/SSL flow carrying
//	    N back-to-back requests or responses).
//
// The flow is forgotten after a configurable idle timeout (default 30s), when
// the Java agent reports that its connection closed (KindJavaClose), or when
// OpenSSL returns its SSL* for a new connection (KindSSLNew). Each also
// completes a message delimited by the close. The last matters because
// servers such as nginx give a freed SSL*'s address to the next connection,
// which would otherwise inherit the last one's parser state.
//
// HEARTBEAT events (KindJavaHeartbeat) from Java agents carry no traffic;
// the adapter keeps each agent's last status, for Stats and a log line when
// an agent appears or changes state.
//
// IP/port synthesis: Java events carry their connection's addresses from the
// kernel (SSLEvent.Tuple) when it knows them. Otherwise, when a Resolver is
// set, SrcIP/DstIP/ports are filled from /proc/<pid>/net/tcp via the
// SSL*→fd map. When neither is available, IPs are left zero and
// "ebpf-pid-<N>" is stored in the Interface field for traceability.
// See "Pipeline" in docs/https-capture-design.md.
type Adapter struct {
	// FactorySelector picks the right parser for a new flow. Pass the same
	// selector the pcap path uses.
	FactorySelector akinet.TCPParserFactorySelector

	// Out receives one ParsedNetworkTraffic per parsed HTTP message.
	Out chan<- akinet.ParsedNetworkTraffic

	// Resolver, when non-nil, is consulted to fill SrcIP/DstIP/SrcPort/DstPort
	// on emitted ParsedNetworkTraffic from the (pid, fd) carried in each
	// SSLEvent. When nil, IPs are left zero.
	Resolver *Resolver

	mu    sync.Mutex
	flows map[FlowKey]*flowState

	// conns holds per-TLS-connection state shared by ingress and egress
	// FlowKeys with the same (PID, SSLCtx). Mirrors pcap's single bidiID per
	// TCP connection in tcpStream.
	conns map[connKey]*tlsConnState

	// resolved caches socket tuples by (pid, ssl_ctx, fd).
	resolved map[resolvedKey]SocketInfo

	// Counters exported for telemetry / tests.
	MessagesEmitted uint64
	FlowsDropped    uint64

	// H2FlowsDropped counts flows the HTTP/2 decoder gave up on: a budget
	// exceeded or a recovered panic. Also counted in FlowsDropped.
	H2FlowsDropped uint64

	// H2DecoderPanics counts recovered HTTP/2 decoder panics. Also counted in
	// FlowsDropped and H2FlowsDropped.
	H2DecoderPanics uint64

	// H2HPACKDesyncs counts HTTP/2 connections whose HPACK context went
	// irrecoverably desynced (mid-connection attach) and were therefore
	// dropped. Counted once per flow. Surfaced in ebpf-stats to quantify how
	// much H2 traffic we currently cannot decode.
	H2HPACKDesyncs uint64

	// H2BadPaths counts HTTP/2 requests dropped because their :path is not a
	// valid request-target (HTTP/1 drops such requests too).
	H2BadPaths uint64

	// ConnsReused counts the OpenSSL connections whose SSL* address SSL_new
	// returned for a new connection (KindSSLNew) before the idle timeout
	// forgot them.
	ConnsReused uint64

	// The data events fed to this adapter (OpenSSL: events and their
	// captured bytes; Java: events), whatever became of them. A NodeCollector
	// feeds each pod's adapter only that pod's events, so these are the pod's.
	eventsFed, bytesFed, javaEventsFed uint64

	// javaAgents holds the last HEARTBEAT of each Java agent, by PID.
	javaAgents map[uint32]*javaAgent

	// closed is set by Close: Feed drops events from then on.
	closed bool
}

type javaAgent struct {
	lastSeen time.Time
	status   javatls.Heartbeat
}

// Stats is a lock-protected snapshot of adapter counters for one target.
type Stats struct {
	MessagesEmitted uint64
	FlowsDropped    uint64
	H2HPACKDesyncs  uint64
	ConnsReused     uint64
	H2FlowsDropped  uint64
	H2DecoderPanics uint64
	H2BadPaths      uint64
	// EventsFed and BytesFed count the OpenSSL data events fed to the adapter
	// and their captured bytes, JavaEventsFed the Java data events.
	EventsFed     uint64
	BytesFed      uint64
	JavaEventsFed uint64
	// JavaAgentsAlive counts the Java agents heard from recently (see
	// javaAgentAliveFor), and JavaAgentsCapturing those of them capturing
	// (not dormant or switched off).
	JavaAgentsAlive     int
	JavaAgentsCapturing int
}

// connKey identifies a TLS connection (both directions).
type connKey struct {
	PID    uint32
	SSLCtx uint64
}

// tlsConnState is shared by all FlowKeys on the same TLS connection.
type tlsConnState struct {
	bidiID akinet.TCPBidiID

	// Synthetic pair indices substitute for TCP seq/ack in the akihttp
	// parser (request Seq = ack, response Seq = seq). Requests push their
	// index onto unmatchedRequests; responses pop FIFO so pipelined HTTP/1.1
	// still pairs correctly.
	nextPairIdx       int
	unmatchedRequests []int
	activeFlowCount   int

	// gotls reuses the same SSL* pointer (and therefore the same connKey and
	// this tlsConnState, including bidiID) across successive H2 connections,
	// and H2 stream IDs restart at 1 on each connection. Because an H2 witness
	// ID is (StreamID=bidiID, Seq=streamID), a reused bidiID makes every new
	// connection collide on stream 1, 3, 5... To avoid that, h2State.feed()
	// detects the client preface that begins each connection and, if this conn
	// has already carried H2 traffic (h2Seen), bumps h2Epoch and regenerates
	// bidiID so the new connection gets a fresh witness namespace.
	//
	// h2Seen:  false until the first H2 client preface on this conn (so the
	//          first connection keeps the id the conn was created with).
	// h2Epoch: increments once per subsequent connection. Each direction's
	//          h2State caches the epoch it reset at and, when it observes the
	//          shared epoch advance, resets its own per-connection HPACK/stream
	//          state. This keeps both directions on the same bidiID (so
	//          request/response still pair) and gives each connection a fresh
	//          HPACK context (the peer's dynamic table also resets per
	//          connection).
	h2Seen  bool
	h2Epoch uint64

	// Resolved 4-tuple shared by ingress and egress on this TLS connection.
	socketResolved bool
	localIP        net.IP
	localPort      int
	remoteIP       net.IP
	remotePort     int
}

func (c *tlsConnState) pairSeqForFactory(factory akinet.TCPParserFactory) reassembly.Sequence {
	if isHTTPRequestParserFactory(factory) {
		idx := c.nextPairIdx
		c.nextPairIdx++
		c.unmatchedRequests = append(c.unmatchedRequests, idx)
		return reassembly.Sequence(idx)
	}
	idx := c.nextPairIdx
	if len(c.unmatchedRequests) > 0 {
		idx = c.unmatchedRequests[0]
		c.unmatchedRequests = c.unmatchedRequests[1:]
	} else {
		c.nextPairIdx++
	}
	return reassembly.Sequence(idx)
}

func isHTTPRequestParserFactory(factory akinet.TCPParserFactory) bool {
	return factory.Name() == "HTTP/1.x Request Parser Factory"
}

type flowState struct {
	parser akinet.TCPParser
	// pending holds the bytes the last event left unconsumed, to be parsed
	// again with the next event's. nil when there are none.
	pending *bytes.Buffer
	conn    *tlsConnState
	// firstSeen is when this flow was first observed (connection-level; used as
	// a fallback and for GC). msgStart is when the CURRENT message's first byte
	// arrived — this is what a witness's ObservationTime must use, otherwise
	// every message on a keep-alive flow inherits the flow's first-ever
	// timestamp (causing negative processing latency and wrong witness times).
	firstSeen    time.Time
	msgStart     time.Time
	lastSeen     time.Time
	totalIn      int  // total bytes ever observed on this flow
	dropped      bool // permanent: malformed or oversized
	ifaceTag     string
	unrecognized uint // bytes seen so far w/o parser recognition

	// HTTP/2 path: if h2 != nil, all bytes for this flow are routed to
	// the stateful HTTP/2 decoder instead of the akinet single-use parser.
	// Detection happens on the first bytes via IsHTTP2Preface.
	h2 *h2State

	// h2DesyncCounted ensures the H2HPACKDesyncs counter is incremented at most
	// once per flow even though the decoder stays desynced for its lifetime.
	h2DesyncCounted bool

	pid uint32 // for Forget on flow close
}

// resolvedKey includes fd because nginx (and other servers) maintain SSL*
// connection pools — the same SSL* pointer is reused across distinct TCP
// connections, each with a different fd. Keying only by (pid, ssl_ctx) would
// return stale tuples from a previous connection.
type resolvedKey struct {
	PID    uint32
	SSLCtx uint64
	FD     int32
}

// NewAdapter constructs an adapter wired to an output channel.
func NewAdapter(fs akinet.TCPParserFactorySelector, out chan<- akinet.ParsedNetworkTraffic) *Adapter {
	return &Adapter{
		FactorySelector: fs,
		Out:             out,
		flows:           make(map[FlowKey]*flowState),
		conns:           make(map[connKey]*tlsConnState),
		resolved:        make(map[resolvedKey]SocketInfo),
		javaAgents:      make(map[uint32]*javaAgent),
	}
}

// Feed pushes one decrypted-bytes event into the adapter. Thread-safe.
//
// The event's payload slice is only valid for the duration of this call; we
// copy the bytes left unconsumed into the per-flow pending buffer before
// returning.
func (a *Adapter) Feed(ev *SSLEvent, monoEpoch time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return
	}

	switch ev.Kind {
	case KindData:
		if javatls.IsJavaSSLCtx(ev.SSLCtx) {
			a.javaEventsFed++
		} else {
			a.eventsFed++
			a.bytesFed += uint64(ev.LenCaptured)
		}
	case KindJavaHeartbeat:
		// Agent liveness is judged on the wall clock, like Stats and GC.
		a.javaHeartbeat(ev, time.Now())
		return
	case KindJavaClose:
		// The CLOSE carries the connection's addresses: the first to, when
		// they came after the connection's data (an ADDRESS frame dropped
		// until then), so the messages it completes have them.
		if conn := a.conns[connKey{PID: ev.PID, SSLCtx: ev.SSLCtx}]; conn != nil {
			a.tryResolveConn(conn, ev)
		}
		a.closeConn(ev.PID, ev.SSLCtx, ev.Time(monoEpoch))
		return
	case KindSSLNew:
		// A new connection on an address the adapter still has state for:
		// the old connection is over. It closed some time before SSL_new,
		// so it ends when it was last seen, not now.
		if a.conns[connKey{PID: ev.PID, SSLCtx: ev.SSLCtx}] != nil {
			a.ConnsReused++
		}
		a.closeConn(ev.PID, ev.SSLCtx, time.Time{})
		return
	default:
		// A kind this adapter does not know carries no traffic it can parse.
		return
	}

	key := ev.Key()
	ck := connKey{PID: ev.PID, SSLCtx: ev.SSLCtx}
	conn := a.conns[ck]
	if conn == nil {
		conn = &tlsConnState{bidiID: akinet.TCPBidiID(uuid.New())}
		a.conns[ck] = conn
	}

	st := a.flows[key]
	if st == nil {
		st = &flowState{
			firstSeen: ev.Time(monoEpoch),
			conn:      conn,
			ifaceTag:  fmt.Sprintf("ebpf-pid-%d", ev.PID),
			pid:       ev.PID,
		}
		a.flows[key] = st
		conn.activeFlowCount++
	}
	if st.dropped {
		return
	}

	// Lazily resolve the 4-tuple from (pid, fd) when available.
	a.tryResolveConn(conn, ev)
	st.lastSeen = ev.Time(monoEpoch)
	st.totalIn += int(ev.LenCaptured)

	// If we've already committed this flow to the HTTP/2 path, stay there.
	// Note: the HTTP/1 truncation recovery in drain() has no HTTP/2 equivalent —
	// a truncated event (ev.Truncated()) leaves a hole in the frame stream, so
	// feed() may wait indefinitely for 9+length bytes or misalign on the next
	// frame and corrupt the rest of the connection's decode.
	if st.h2 != nil {
		a.feedH2(key, st, ev, monoEpoch)
		return
	}

	// Detect HTTP/2 on the first bytes we see on this flow.
	// Two paths: full preface (when we attach before the connection opens)
	// or a recognisable frame header (when we attach mid-connection, which is
	// the common case for gotls because the TLS handshake + preface complete
	// before the uprobes catch their first non-handshake call).
	if st.parser == nil && st.pending == nil {
		if IsHTTP2Preface(ev.Bytes()) || IsHTTP2Frame(ev.Bytes()) {
			// New-connection detection and the per-connection witness-namespace
			// (bidiID) regeneration are handled inside h2State.feed() at the client-
			// preface boundary, because a reused SSL* keeps the same flowState/h2State
			// (this branch is only hit the first time, or after a GC reset) — see the
			// preface handling in feed().
			st.h2 = newH2State(st.conn)
			a.feedH2(key, st, ev, monoEpoch)
			return
		}
	}

	var parseBuf akinet.ParseBuffer
	if st.pending == nil {
		// Parse directly from the event's buffer, avoid a copy
		parseBuf = akinet.NewParseBuffer(ev.Bytes())
	} else {
		// Copy bytes — the underlying ringbuf record is reused once Feed returns.
		if !a.appendPending(st, ev.Bytes()) {
			return
		}
		parseBuf = akinet.NewParseBuffer(st.pending.Bytes())
	}

	if !a.drain(key, st, &parseBuf, ev.Time(monoEpoch), ev.Truncated()) {
		return
	}

	if st.pending != nil {
		// Whatever the parser consumed (by moving the cursor) can be consumed
		// in pending. Release the buffer once nothing is left in it.
		st.pending.Next(int(parseBuf.Pos()))
		if st.pending.Len() == 0 {
			st.pending = nil
		}
	} else if rest := parseBuf.Bytes(); len(rest) > 0 {
		// Parsed in place: copy just the unconsumed bytes, which are at most
		// one event's, for the next event to be appended to.
		st.pending = bytes.NewBuffer(nil)
		st.pending.Write(rest)
	}
}

// appendPending appends b to st.pending. When that would take the buffer past
// MaxPendingBufferSize, it resets the parser instead, discarding the pending
// bytes and b, and returns false. Caller holds a.mu.
func (a *Adapter) appendPending(st *flowState, b []byte) bool {
	if st.pending.Len()+len(b) > MaxPendingBufferSize {
		// The HTTP headers are bigger than what we support.
		a.resetParser(st)
		return false
	}
	st.pending.Write(b)
	return true
}

// drain runs the parser state machine over parseBuf until no progress can be
// made. Caller holds a.mu.
//
// truncated indicates the SSL call that produced the bytes just appended was
// truncated at the per-event capture cap (len_total > len_captured). The
// missing tail was dropped in-kernel and will NEVER arrive, so we must not let
// the incomplete message keep the parser open — otherwise it head-of-line
// blocks every later message on the same connection (the request/response
// drift bug). We finalize such a message best-effort (isEnd=true) and, if that
// fails, abandon just this message's parser while keeping the flow alive.
func (a *Adapter) drain(key FlowKey, st *flowState, parseBuf *akinet.ParseBuffer, now time.Time, truncated bool) bool {
	for parseBuf.Remaining() > 0 && !st.dropped {
		if st.parser == nil {
			consumedBefore := parseBuf.Pos()
			factory := a.FactorySelector.Select(parseBuf)
			if factory == nil {
				// Can't identify the protocol yet. If the bytes were truncated,
				// the identifying tail is gone — abandon this message but keep the
				// flow alive so the next SSL call parses cleanly.
				if truncated {
					a.resetParser(st)
					return false
				}

				st.unrecognized += parseBuf.Pos() - consumedBefore
				if st.unrecognized > MaxPendingPerFlow {
					a.dropFlow(key, st)
					return false
				}

				if parseBuf.Remaining() == 0 {
					// Everything was discarded; no message has started.
					st.msgStart = time.Time{}
				} else if st.msgStart.IsZero() {
					// The selector kept bytes that may start a message; they arrived now.
					// Any garbage the selector skips later may make this a little early.
					st.msgStart = now
				}
				return true
			}

			// Synthetic seq/ack mirror pcap: request PairKey uses ack,
			// response PairKey uses seq, both equal to the same pair index.
			pairSeq := st.conn.pairSeqForFactory(factory)
			st.parser = factory.CreateParser(st.conn.bidiID, pairSeq, pairSeq)
			st.unrecognized = 0
			if st.msgStart.IsZero() {
				st.msgStart = now
			}
		}

		// isEnd=truncated forces the parser to finalize best-effort when the
		// tail is unrecoverable (per the TCPParser contract it then returns a
		// non-nil result or an error), instead of parking in NeedMoreData and
		// head-of-line blocking every later message on the same connection.
		result, err := st.parser.Parse(parseBuf, truncated)
		if err != nil {
			if truncated {
				// Truncated + unparseable: drop only this message's parser, keep
				// the flow so subsequent messages still pair correctly.
				a.resetParser(st)
				return false
			}
			// Genuine parse error on a complete stream — flow is un-parseable.
			a.dropFlow(key, st)
			return false
		}

		if result == nil {
			// Only reachable when isEnd=false: parser does not have enough data
			// and awaits more.
			break
		}

		// Got a complete (or best-effort finalized) message. Emit and continue.
		a.Out <- a.toPNT(st, key, result, now)
		a.MessagesEmitted++
		st.parser = nil
		st.msgStart = time.Time{}
		if truncated {
			// The remainder after a truncated SSL call is not a clean message
			// boundary — don't try to reparse it as a new message.
			st.pending = nil
			return false
		}
	}

	return true
}

// resetParser abandons the current message's parser without marking the flow
// dropped, so subsequent messages on the same connection keep parsing and
// pairing. Contrast with dropFlow, which kills the flow permanently.
func (a *Adapter) resetParser(st *flowState) {
	st.parser = nil
	st.pending = nil
	st.msgStart = time.Time{}
}

// pendingBytes returns the bytes in st.pending, or nil when there is none.
func (st *flowState) pendingBytes() []byte {
	if st.pending == nil {
		return nil
	}
	return st.pending.Bytes()
}

func (a *Adapter) emitH2PNT(key FlowKey, st *flowState, pnt akinet.ParsedNetworkTraffic) {
	if st.conn.socketResolved {
		if key.Direction == DirEgress {
			pnt.SrcIP, pnt.SrcPort = st.conn.localIP, st.conn.localPort
			pnt.DstIP, pnt.DstPort = st.conn.remoteIP, st.conn.remotePort
		} else {
			pnt.SrcIP, pnt.SrcPort = st.conn.remoteIP, st.conn.remotePort
			pnt.DstIP, pnt.DstPort = st.conn.localIP, st.conn.localPort
		}
	}
	if req, ok := pnt.Content.(akinet.HTTPRequest); ok {
		enrichHTTPRequestURL(&req, key.Direction, st.conn.localIP, st.conn.localPort, st.conn.remoteIP, st.conn.remotePort)
		pnt.Content = req
	}
	pnt.Direction = directionForPair(pnt.Content, key.Direction)
	a.Out <- pnt
	a.MessagesEmitted++
}

// feedH2 feeds one event to the flow's HTTP/2 decoder and drops the flow if
// the decoder hit a budget or panicked. Caller holds a.mu.
func (a *Adapter) feedH2(key FlowKey, st *flowState, ev *SSLEvent, monoEpoch time.Time) {
	for _, pnt := range st.h2.feed(ev.Bytes(), ev.Time(monoEpoch), st.ifaceTag) {
		a.emitH2PNT(key, st, pnt)
	}
	if ids, epoch := st.h2.takeResets(); len(ids) > 0 {
		a.resetPeerH2Streams(key, ids, epoch)
	}
	a.accountH2Desync(st)
	a.H2BadPaths += st.h2.takeBadPaths()
	if err := st.h2.BudgetErr(); err != nil && !st.dropped {
		var panicErr h2DecoderPanic
		if errors.As(err, &panicErr) {
			a.H2DecoderPanics++
			// Only the first panic per adapter logs its stack, so a repeatable panic can't flood the customer's logs; the counter carries the rest.
			if a.H2DecoderPanics == 1 {
				printer.Stderr.Warningf("ebpf: HTTP/2 decoder panic in pid %d, SSL ctx %#x, direction %d: %v\n%s",
					key.PID, key.SSLCtx, key.Direction, err, panicErr.stack)
			}
		}
		a.dropFlow(key, st)
		a.H2FlowsDropped++
		st.h2 = nil
	}
}

// resetPeerH2Streams propagates RST_STREAM to the opposite direction's
// decoder: a reset ends the stream for both peers, so without this the peer's
// entry would linger until evicted. Caller holds a.mu.
func (a *Adapter) resetPeerH2Streams(key FlowKey, ids []uint32, epoch uint64) {
	dir := DirIngress
	if key.Direction == DirIngress {
		dir = DirEgress
	}
	peer := a.flows[FlowKey{PID: key.PID, SSLCtx: key.SSLCtx, Direction: dir}]
	if peer == nil || peer.dropped || peer.h2 == nil {
		return
	}
	peer.h2.resetStreams(ids, epoch)
}

// accountH2Desync increments the H2HPACKDesyncs telemetry counter the first
// time a flow's HTTP/2 decoder becomes HPACK-desynced. Caller holds a.mu.
func (a *Adapter) accountH2Desync(st *flowState) {
	if st.h2 != nil && !st.h2DesyncCounted && st.h2.Desynced() {
		st.h2DesyncCounted = true
		a.H2HPACKDesyncs++
	}
}

// dropFlow marks a flow as permanently un-parseable and releases its buffer.
// Caller holds a.mu.
func (a *Adapter) dropFlow(key FlowKey, st *flowState) {
	st.dropped = true
	st.pending = nil
	st.parser = nil
	a.FlowsDropped++
	_ = key // retained for future Out emission of a "DroppedBytes" record
}

// toPNT wraps a parser result in the ParsedNetworkTraffic envelope that the
// downstream pipeline expects. When the resolver has produced a 4-tuple,
// IPs/ports are filled; otherwise they fall back to zero with the PID stashed
// in the Interface field for traceability.
//
// Direction mapping: for HTTPRequest (egress=write, ingress=read on server),
// SrcIP=local, DstIP=remote when we wrote (egress) — what we sent goes from
// us to them. For ingress (we received bytes), SrcIP=remote, DstIP=local.
func (a *Adapter) toPNT(st *flowState, key FlowKey, c akinet.ParsedNetworkContent, now time.Time) akinet.ParsedNetworkTraffic {
	// ObservationTime is the start of THIS message (msgStart), not the flow's
	// first-ever message (firstSeen) — otherwise every message on a keep-alive
	// connection inherits the flow's creation time, producing negative
	// processing latency and incorrect witness timestamps. Fall back to
	// firstSeen if msgStart was never set.
	obsTime := st.msgStart
	if obsTime.IsZero() {
		obsTime = st.firstSeen
	}
	pnt := akinet.ParsedNetworkTraffic{
		Content:           c,
		Interface:         st.ifaceTag,
		TransportSecurity: akinet.TransportSecurityTLS,
		ObservationTime:   obsTime,
		FinalPacketTime:   now,
	}
	if st.conn.socketResolved {
		if key.Direction == DirEgress {
			pnt.SrcIP = st.conn.localIP
			pnt.SrcPort = st.conn.localPort
			pnt.DstIP = st.conn.remoteIP
			pnt.DstPort = st.conn.remotePort
		} else {
			pnt.SrcIP = st.conn.remoteIP
			pnt.SrcPort = st.conn.remotePort
			pnt.DstIP = st.conn.localIP
			pnt.DstPort = st.conn.localPort
		}
	} else {
		pnt.SrcIP = net.IPv4zero
		pnt.DstIP = net.IPv4zero
	}
	pnt.Direction = directionForPair(c, key.Direction)
	return pnt
}

// directionForPair maps the wire direction of an SSL call (ingress = SSL_read,
// egress = SSL_write) and the HTTP message kind to the service-relative
// direction of the whole request/response pair:
//
//	request received (ingress)  -> service is the server -> inbound
//	request sent     (egress)   -> service is the client -> outbound
//	response received (ingress) -> service is the client -> outbound
//	response sent     (egress)  -> service is the server -> inbound
//
// Both the request and the response of a pair therefore resolve to the same
// direction, so it does not matter which arrives first.
func directionForPair(content akinet.ParsedNetworkContent, wireDir uint8) akinet.NetTrafficDirection {
	ingress := wireDir == DirIngress
	switch content.(type) {
	case akinet.HTTPRequest:
		if ingress {
			return akinet.DirectionInbound
		}
		return akinet.DirectionOutbound
	case akinet.HTTPResponse:
		if ingress {
			return akinet.DirectionOutbound
		}
		return akinet.DirectionInbound
	default:
		return akinet.DirectionUnknown
	}
}

// GC removes flows idle for longer than `maxIdle`. Call periodically.
func (a *Adapter) GC(now time.Time, maxIdle time.Duration) int {
	a.mu.Lock()
	defer a.mu.Unlock()

	for pid, agent := range a.javaAgents {
		if now.Sub(agent.lastSeen) > javaAgentAliveFor {
			delete(a.javaAgents, pid)
		}
	}

	dropped := 0
	for k, st := range a.flows {
		if now.Sub(st.lastSeen) > maxIdle {
			a.finishMessage(k, st, st.lastSeen)
			a.forgetFlow(k, st)
			dropped++
		}
	}
	return dropped
}

func (a *Adapter) forgetFlow(key FlowKey, st *flowState) {
	delete(a.flows, key)
	st.conn.activeFlowCount--
	if st.conn.activeFlowCount == 0 {
		delete(a.conns, connKey{PID: key.PID, SSLCtx: key.SSLCtx})
	}
}

// closeConn ends a connection: it completes the message in progress in each
// direction (a response delimited by the close is complete now), then
// forgets the connection. closedAt is when the connection closed; when it is
// zero (the close itself was not seen), each direction ends when it was last
// seen, as in GC. Caller holds a.mu.
func (a *Adapter) closeConn(pid uint32, sslCtx uint64, closedAt time.Time) {
	for _, dir := range []uint8{DirIngress, DirEgress} {
		key := FlowKey{PID: pid, SSLCtx: sslCtx, Direction: dir}
		st := a.flows[key]
		if st == nil {
			continue
		}
		end := closedAt
		if end.IsZero() {
			end = st.lastSeen
		}
		a.finishMessage(key, st, end)
		a.forgetFlow(key, st)
	}
}

// finishMessage parses the message in progress on st as complete, and emits
// it when that yields one. Caller holds a.mu.
func (a *Adapter) finishMessage(key FlowKey, st *flowState, now time.Time) {
	if st.dropped || st.h2 != nil || st.parser == nil {
		return
	}
	parseBuf := akinet.NewParseBuffer(st.pendingBytes())
	result, err := st.parser.Parse(&parseBuf, true)
	st.parser = nil
	st.pending = nil
	if err != nil || result == nil {
		return
	}
	a.Out <- a.toPNT(st, key, result, now)
	a.MessagesEmitted++
}

// javaHeartbeat records a Java agent's status, and logs when the agent is
// first heard from or changes state. Caller holds a.mu.
func (a *Adapter) javaHeartbeat(ev *SSLEvent, now time.Time) {
	status := javatls.ParseHeartbeat(ev.Bytes())
	agent := a.javaAgents[ev.PID]
	if agent == nil || now.Sub(agent.lastSeen) > javaAgentAliveFor || agent.status.State != status.State {
		printer.Stderr.Infof("ebpf: Java agent %s in pid %d is %s (Java %s, %s; loaded by %s)\n",
			status.AgentVersion, ev.PID, status.State, status.JavaVersion, status.JavaVendor, status.Source)
	}
	if agent == nil {
		agent = &javaAgent{}
		a.javaAgents[ev.PID] = agent
	}
	agent.lastSeen = now
	agent.status = status
}

// Close stops the adapter sending on Out: it returns once a Feed in progress
// has finished, and later Feed calls drop their events. Out can be closed
// after it, also while other goroutines may still call Feed.
func (a *Adapter) Close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.closed = true
	// An unfinished HTTP/1 parser is holding its body chunks;
	// end it, but don't emit, since Out may be closed right after.
	for _, st := range a.flows {
		if st.parser == nil {
			continue
		}

		if result := st.parser.Abort(); result != nil {
			result.ReleaseBuffers()
		}
		a.resetParser(st)
	}
}

// CloseFlow forgets state for one flow.
func (a *Adapter) CloseFlow(key FlowKey) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if st, ok := a.flows[key]; ok {
		a.forgetFlow(key, st)
	}
}

// Snapshot returns counts for telemetry.
func (a *Adapter) Snapshot() (numFlows int, totalBytes int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	numFlows = len(a.flows)
	for _, st := range a.flows {
		totalBytes += st.totalIn
	}
	return
}

func (a *Adapter) Stats() Stats {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := Stats{
		MessagesEmitted: a.MessagesEmitted,
		FlowsDropped:    a.FlowsDropped,
		H2HPACKDesyncs:  a.H2HPACKDesyncs,
		ConnsReused:     a.ConnsReused,
		H2FlowsDropped:  a.H2FlowsDropped,
		H2DecoderPanics: a.H2DecoderPanics,
		H2BadPaths:      a.H2BadPaths,
		EventsFed:       a.eventsFed,
		BytesFed:        a.bytesFed,
		JavaEventsFed:   a.javaEventsFed,
	}
	now := time.Now()
	for _, agent := range a.javaAgents {
		if now.Sub(agent.lastSeen) > javaAgentAliveFor {
			continue
		}
		s.JavaAgentsAlive++
		if agent.status.State == javatls.HeartbeatStateActive {
			s.JavaAgentsCapturing++
		}
	}
	return s
}

// PreResolve caches a (pid, ssl_ctx, fd) → SocketInfo mapping. Called by
// the proactive resolver goroutine that scans the BPF ssl_ctx_to_fd map;
// lets late-arriving events whose socket has already closed still get IPs.
func (a *Adapter) PreResolve(pid uint32, sslCtx uint64, fd int32, info SocketInfo) {
	a.mu.Lock()
	a.resolved[resolvedKey{PID: pid, SSLCtx: sslCtx, FD: fd}] = info
	if conn, ok := a.conns[connKey{PID: pid, SSLCtx: sslCtx}]; ok {
		a.applySocketInfo(conn, info)
	}
	a.mu.Unlock()
}

func (a *Adapter) tryResolveConn(conn *tlsConnState, ev *SSLEvent) {
	if conn.socketResolved {
		return
	}
	// The kernel's own addresses for the connection (Java events), else the
	// fd's through /proc (libssl events).
	if info, ok := ev.Tuple.SocketInfo(); ok {
		a.applySocketInfo(conn, info)
		return
	}
	if a.Resolver == nil || ev.FD < 0 {
		return
	}
	rk := resolvedKey{PID: ev.PID, SSLCtx: ev.SSLCtx, FD: ev.FD}
	if info, ok := a.resolved[rk]; ok {
		a.applySocketInfo(conn, info)
		return
	}
	if info, err := a.Resolver.Resolve(ev.PID, ev.FD); err == nil {
		a.resolved[rk] = info
		a.applySocketInfo(conn, info)
	}
}

func (a *Adapter) applySocketInfo(conn *tlsConnState, info SocketInfo) {
	conn.localIP = info.LocalIP
	conn.localPort = info.LocalPort
	conn.remoteIP = info.RemoteIP
	conn.remotePort = info.RemotePort
	conn.socketResolved = true
}

// ForgetResolved drops cached resolutions for a PID (on PID exit).
func (a *Adapter) ForgetResolved(pid uint32) {
	a.mu.Lock()
	for k := range a.resolved {
		if k.PID == pid {
			delete(a.resolved, k)
		}
	}
	a.mu.Unlock()
}
