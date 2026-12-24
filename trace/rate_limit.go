package trace

import (
	"math/rand"
	"net/http"
	"sync"
	"time"

	"github.com/akitasoftware/akita-libs/akinet"
	"github.com/akitasoftware/akita-libs/client_telemetry"
	"github.com/postmanlabs/postman-insights-agent/capturestats"
	"github.com/postmanlabs/postman-insights-agent/printer"
	"github.com/spf13/viper"
)

const (
	// One sample is collected per epoch
	RateLimitEpochTime = "rate-limit-epoch-time"

	// Maximum time to remember a request which we selected, but haven't seen a reaponse.
	RateLimitMaxDuration = "rate-limit-max-duration"

	// Channel size for packets coming in to collector
	RateLimitQueueDepth = "rate-limit-queue-depth"

	// Parameter controlling exponential moving average
	RateLimitExponentialAlpha = "rate-limit-exponential-alpha"
)

// Cap on RateLimitedRequestKeys, the one rate-limit map whose size tracks
// *rejected* rather than admitted requests.
//
// Every other map here is bounded by the admit budget: RequestArrivalTimes and
// ActiveRequestStreams only ever hold admitted requests, ExpiredRequestKeys is
// populated from RequestArrivalTimes, and SeenRequestStreams holds the streams
// of admitted requests; held responses have caps of their own.
// RateLimitedRequestKeys is different -- it gets an entry per rejection,
// retained for RateLimitMaxDuration (10 minutes by default), so on a workload
// where rate limiting rejects most traffic its size is rejection-rate x 10
// minutes with no ceiling.
//
// That costs twice over. The obvious cost is memory, which for an agent under a
// DaemonSet memory limit ends in an OOM kill. The sharper one is that
// expireRequests ranges every one of these maps inline in Process, on the
// capture goroutine, once per epoch -- and stalling Process stalls the drain of
// parsedChan, which backs up into libpcap's buffer and shows up as
// pcap_packets_dropped. An unbounded map turns a diagnostic into a periodic
// source of the loss it is meant to explain.
//
// Matches connectionContextMaxEntries for consistency with the other bounded
// diagnostic index in this package.
const rateLimitedRequestKeysMaxEntries = 100_000

func init() {
	viper.SetDefault(RateLimitEpochTime, 5*time.Minute)
	viper.SetDefault(RateLimitMaxDuration, 10*time.Minute)
	viper.SetDefault(RateLimitQueueDepth, 1000)
	viper.SetDefault(RateLimitExponentialAlpha, 0.3)
}

type SharedRateLimit struct {
	// Current epoch: start time, sampling start time, count of witnesses captured
	CurrentEpochStart    time.Time
	SampleIntervalStart  time.Time
	SampleIntervalActive bool
	SampleIntervalCount  int

	// Time for epoch and interval
	epochTicker   *time.Ticker
	intervalTimer *time.Timer

	// Witnesses per minute (configured value) and per epoch (derived value)
	WitnessesPerMinute float64
	WitnessesPerEpoch  int

	// Current estimate of time taken to capture WitnessesPerEpoch
	EstimatedSampleInterval time.Duration
	FirstEstimate           bool

	// Channel for signaling goroutine to exit
	done chan struct{}

	// Child collectors
	children []*rateLimitCollector

	lock sync.Mutex

	// Capture-diagnostics counters for the apidump session that owns this
	// rate limit. One SharedRateLimit is created per apidump.Run() call, so
	// stats being a field here (rather than a package-level counter) is what
	// keeps a response we drop -- see the else branch in Process below --
	// attributed to the pod it actually belongs to.
	stats *capturestats.Stats
}

func (r *SharedRateLimit) startInterval(start time.Time) {
	// If we're in the current interval, just reset and keeping going.
	// We don't get an updated interval that way, but that's OK.
	printer.Debugln("New sample interval started:", start)

	r.lock.Lock()
	defer r.lock.Unlock()
	r.SampleIntervalStart = start
	r.SampleIntervalCount = 0
	r.SampleIntervalActive = true
}

func (r *SharedRateLimit) IntervalStarted() bool {
	r.lock.Lock()
	defer r.lock.Unlock()
	return r.SampleIntervalActive
}

// End the current interval and update the estimate; should be called with
// r.Lock already held.
func (r *SharedRateLimit) endInterval(end time.Time) {
	printer.Debugln("End of sample interval:", end)
	intervalLength := end.Sub(r.SampleIntervalStart)
	r.SampleIntervalActive = false
	r.SampleIntervalCount = 0

	if r.FirstEstimate {
		r.EstimatedSampleInterval = intervalLength
		r.FirstEstimate = false
	} else {
		alpha := viper.GetFloat64(RateLimitExponentialAlpha)
		exponentialMovingAverage := (1-alpha)*float64(r.EstimatedSampleInterval) + alpha*float64(intervalLength)
		printer.Debugln("New estimate:", exponentialMovingAverage)
		r.EstimatedSampleInterval = time.Duration(uint64(exponentialMovingAverage))
	}
}

// Run should immediately starts a measurement interval for the first epoch;
// without an estimate we should start capturing right away on the assumption we'll stay
// below the limit.
func (r *SharedRateLimit) run() {
	r.epochTicker = time.NewTicker(viper.GetDuration(RateLimitEpochTime))
	defer r.epochTicker.Stop()

	r.intervalTimer = time.NewTimer(0)
	defer r.intervalTimer.Stop()

	// Main loop: handle time events or shutdown
	for {
		select {
		case <-r.done:
			return
		case epochStart := <-r.epochTicker.C:
			r.startNewEpoch(epochStart)
		case intervalStart := <-r.intervalTimer.C:
			r.startInterval(intervalStart)
		}
	}
}

func (r *SharedRateLimit) Stop() {
	close(r.done)
}

func (r *SharedRateLimit) startNewEpoch(epochStart time.Time) {
	printer.Debugln("New collection epoch:", epochStart)

	r.lock.Lock()
	defer r.lock.Unlock()

	r.CurrentEpochStart = time.Now()

	// Ensure timer is stopped before reset
	// I *think* we don't need to drain the channel here (which would require
	// extra state to do reliably anyway.)
	r.intervalTimer.Stop()

	// Pick a time for the next sampling interval to start within this epoch.
	if r.FirstEstimate {
		// Didn't get a new estimate, just keep collecting everything.
		r.intervalTimer.Reset(0)
	} else {
		upperBound := viper.GetDuration(RateLimitEpochTime) - r.EstimatedSampleInterval
		randomOffset := time.Duration(rand.Int63n(int64(upperBound)))
		r.intervalTimer.Reset(randomOffset)
	}

	// Trigger request expiration for all collectors.
	// If they never have Process() called, then their channel will fill up,
	// so do this in a nonblocking fashion (with buffer size 1).
	threshold := epochStart.Add(-1 * viper.GetDuration(RateLimitMaxDuration))
	for _, child := range r.children {
		select {
		case child.epochCh <- threshold:
			continue
		default:
			printer.Debugf("child collector %p not accepting epoch start\n", child)
		}
	}
}

// Check if request should be sampled; increase the count by one.
func (r *SharedRateLimit) AllowHTTPRequest() bool {
	r.lock.Lock()
	defer r.lock.Unlock()
	if !r.SampleIntervalActive {
		return false
	}

	r.SampleIntervalCount += 1
	if r.SampleIntervalCount >= r.WitnessesPerEpoch {
		r.endInterval(time.Now())
	}
	return true
}

// Check if a non-HTTP packet should be sampled.
// All non-HTTP requests are passed through so they can
// be counted, if we're in an interval, but don't (yet) count
// against the witness budget.
// (For example, we might want to start counting source/dest pairs
// for HTTPS, or otherwise recording unparsable network traffic.)func (r *SharedRateLimit) AllowOther() bool {
func (r *SharedRateLimit) AllowOther() bool {
	r.lock.Lock()
	defer r.lock.Unlock()
	return r.SampleIntervalActive
}

type requestKey struct {
	StreamID       string
	SequenceNumber int
}

type rateLimitCollector struct {
	// Shared rate limit across all collectors
	// (typically one is created per interface, and for outgoing vs. incoming)
	RateLimit *SharedRateLimit

	// Next collector in stack
	NextCollector Collector

	// Map of unmatched request arrival times
	RequestArrivalTimes map[requestKey]time.Time

	// Responses still waiting for their request. A server that replies before
	// reading the whole request completes the response first.
	heldResponses *heldResponses

	// Recent rejected and expired request keys let us attribute an unmatched
	// response when its exact key is still known. Both maps are pruned on epoch
	// boundaries, so they cannot grow without bound.
	RateLimitedRequestKeys map[requestKey]time.Time
	ExpiredRequestKeys     map[requestKey]time.Time

	// Number of admitted requests still awaiting a response per TCP stream.
	// This is a factual diagnostic for an unmatched response with no exact
	// rejection record; it does not claim that the parser's request/response
	// keys are necessarily wrong.
	ActiveRequestStreams map[string]uint64

	// Last time a request was admitted on each TCP stream, retained after that
	// request leaves ActiveRequestStreams.
	//
	// ActiveRequestStreams alone cannot answer "did we ever see a request on
	// this stream", because removeActiveRequestStream deletes the entry as
	// soon as the request pairs or expires. A response whose key does not
	// match the request we admitted on its own stream therefore used to fall
	// through to the connection-context classifier and be reported as
	// response_first -- indistinguishable from a connection whose request we
	// genuinely never captured. This map keeps that distinction observable.
	//
	// Only admitted requests are recorded. A rate-limited request already has
	// an exact key in RateLimitedRequestKeys, and its response *should*
	// be dropped, so folding it in here would mix correct behaviour into a
	// counter that exists to surface key mismatches.
	//
	// Bounded the same way RequestArrivalTimes is: keys are a subset of the
	// streams of admitted requests, which the rate limit itself caps per
	// epoch, and stale entries are pruned in expireRequests.
	SeenRequestStreams map[string]time.Time

	// Channel from RateLimit for epoch starts
	epochCh chan time.Time

	// Packet counter
	packetCount PacketCountConsumer

	stats *capturestats.Stats

	connectionContext *ConnectionContextTracker
	collectorID       uint64
}

// NewCollector creates a collector that shares this rate limit but records its
// diagnostics against one capture source. Stats are per-source rather than
// taken from the SharedRateLimit, because one rate limit is shared by the pcap
// and eBPF chains while their counters must not be.
func (r *SharedRateLimit) NewCollector(next Collector, packetCounts PacketCountConsumer, stats *capturestats.Stats, connectionContext *ConnectionContextTracker) Collector {
	c := &rateLimitCollector{
		RateLimit:              r,
		NextCollector:          next,
		RequestArrivalTimes:    make(map[requestKey]time.Time),
		heldResponses:          newHeldResponses(),
		RateLimitedRequestKeys: make(map[requestKey]time.Time),
		ExpiredRequestKeys:     make(map[requestKey]time.Time),
		ActiveRequestStreams:   make(map[string]uint64),
		SeenRequestStreams:     make(map[string]time.Time),
		epochCh:                make(chan time.Time, 1),
		packetCount:            packetCounts,
		stats:                  stats,
		connectionContext:      connectionContext,
	}
	c.collectorID = connectionContext.registerCollector()
	r.lock.Lock()
	defer r.lock.Unlock()
	r.children = append(r.children, c)
	return c
}

func (r *SharedRateLimit) onCollectorClose(closed *rateLimitCollector) {
	r.lock.Lock()
	defer r.lock.Unlock()
	for i, c := range r.children {
		if c == closed {
			r.children = append(r.children[:i], r.children[i+1:]...)
			return
		}
	}
}

func (r *rateLimitCollector) Process(pnt akinet.ParsedNetworkTraffic) error {
	r.dropHeldResponses(time.Now().Add(-heldResponseTimeout))

	switch c := pnt.Content.(type) {
	case akinet.HTTPRequest:
		r.connectionContext.observeRequest(pnt, r.collectorID)
		if r.RateLimit.AllowHTTPRequest() {
			// Collect request and the matching response as well.
			r.NextCollector.Process(pnt)
			key := requestKey{c.StreamID.String(), c.Seq}
			// Wall clock, not pnt.ObservationTime, so a zero or skewed packet
			// timestamp (see capturestats.ZeroValuePacketTimestamp) cannot make
			// this entry instantly prunable and silently restore the
			// misattribution it exists to prevent.
			r.SeenRequestStreams[key.StreamID] = time.Now()
			if held, ok := r.heldResponses.take(key); ok {
				r.NextCollector.Process(afterRequest(held.pnt, pnt))
			} else {
				r.trackRequest(key, pnt.ObservationTime)
			}
		} else {
			key := requestKey{c.StreamID.String(), c.Seq}
			// Above the cap, drop the rejection record rather than the packet
			// budget.
			// The consequence is attribution, not correctness: without it, this
			// request's response later falls through to a weaker reason
			// (active_request_stream, request_seen_same_stream, or
			// response_first) instead of the exact rate_limited one, so
			// response_dropped_no_matching_request_rate_limited undercounts by
			// however much this counter reports. Over TLS, that response also
			// takes room among the held responses until it is dropped.
			if held, ok := r.heldResponses.take(key); ok {
				held.countReason = r.stats.IncrResponsesDroppedNoMatchingRequestRateLimited
				r.dropResponse(held)
			} else if len(r.RateLimitedRequestKeys) < rateLimitedRequestKeysMaxEntries {
				r.RateLimitedRequestKeys[key] = time.Now()
			} else {
				r.stats.IncrRateLimitedRequestKeysCapacityEvicted()
			}
			r.stats.IncrRequestsRateLimited()
			r.packetCount.Update(client_telemetry.PacketCounts{
				Interface:               pnt.Interface,
				DstHost:                 c.Host,
				SrcPort:                 pnt.SrcPort,
				DstPort:                 pnt.DstPort,
				HTTPRequestsRateLimited: 1,
			})
		}
	case akinet.HTTPResponse:
		// Collect iff the request is in our map. (This means responses to calls
		// before the sampling interval will not be captured.)
		key := requestKey{c.StreamID.String(), c.Seq}
		if _, ok := r.RequestArrivalTimes[key]; ok {
			delete(r.RequestArrivalTimes, key)
			r.removeActiveRequestStream(key.StreamID)
			r.NextCollector.Process(pnt)
		} else {
			r.handleUnmatchedResponse(pnt, key)
		}
	default:
		if r.RateLimit.AllowOther() {
			r.NextCollector.Process(pnt)
		}
	}

	// Check for new epoch, in a nonblocking way
	select {
	case epochStart := <-r.epochCh:
		r.expireRequests(epochStart)
	default:
		break
	}

	return nil
}

func (r *rateLimitCollector) Close() error {
	// Remove self from future epoch updates
	r.RateLimit.onCollectorClose(r)
	r.dropHeldResponses(time.Now())
	return r.NextCollector.Close()
}

func (r *rateLimitCollector) trackRequest(key requestKey, arrival time.Time) {
	if _, alreadyTracked := r.RequestArrivalTimes[key]; !alreadyTracked {
		r.ActiveRequestStreams[key.StreamID] += 1
	}
	r.RequestArrivalTimes[key] = arrival
}

// expire requests that came in before the threshold value
func (r *rateLimitCollector) expireRequests(threshold time.Time) {
	expired := 0
	for k, v := range r.RequestArrivalTimes {
		if v.Before(threshold) {
			delete(r.RequestArrivalTimes, k)
			r.removeActiveRequestStream(k.StreamID)
			// Retain from the expiration point, not the original arrival time;
			// otherwise the cleanup loop below removes the record immediately.
			r.ExpiredRequestKeys[k] = time.Now()
			expired += 1
		}
	}
	for k, v := range r.RateLimitedRequestKeys {
		if v.Before(threshold) {
			delete(r.RateLimitedRequestKeys, k)
		}
	}
	for k, v := range r.ExpiredRequestKeys {
		if v.Before(threshold) {
			delete(r.ExpiredRequestKeys, k)
		}
	}
	for k, v := range r.SeenRequestStreams {
		if v.Before(threshold) {
			delete(r.SeenRequestStreams, k)
		}
	}
	r.stats.AddRequestKeysExpired(uint64(expired))
	printer.Debugf("Expired %v old requests\n", expired)
}

// handleUnmatchedResponse drops a response whose request we know we rejected or
// gave up on. It holds any other final response captured by eBPF, in case its
// request is still to come.
func (r *rateLimitCollector) handleUnmatchedResponse(pnt akinet.ParsedNetworkTraffic, key requestKey) {
	h := heldResponse{key: key, pnt: pnt, heldAt: time.Now()}

	if _, ok := r.RateLimitedRequestKeys[key]; ok {
		delete(r.RateLimitedRequestKeys, key)
		h.countReason = r.stats.IncrResponsesDroppedNoMatchingRequestRateLimited
		r.dropResponse(h)
		return
	}
	if _, ok := r.ExpiredRequestKeys[key]; ok {
		delete(r.ExpiredRequestKeys, key)
		h.countReason = r.stats.IncrResponsesDroppedNoMatchingRequestExpired
		r.dropResponse(h)
		return
	}

	// Classified now, while the maps and the tracker describe the moment the
	// response arrived; counted only if it is eventually dropped.
	h.countReason = r.unmatchedResponseReason(pnt, key)

	// An interim response, such as 100 Continue, takes its request's key but is
	// not the answer to it.
	status := pnt.Content.(akinet.HTTPResponse).StatusCode
	if status >= 100 && status < 200 && status != http.StatusSwitchingProtocols {
		r.dropResponse(h)
		return
	}

	// Only eBPF, which captures the TLS traffic, pairs by order, so its keys go
	// wrong only when a message is lost. Pipelined requests in packet capture can
	// share a key, so a response held there could be passed on as the answer to
	// another request.
	if pnt.TransportSecurity != akinet.TransportSecurityTLS {
		r.dropResponse(h)
		return
	}

	replaced, crowdedOut := r.heldResponses.add(h)
	for _, old := range replaced {
		r.dropResponse(old)
	}
	for _, old := range crowdedOut {
		r.stats.IncrHeldResponsesCapacityEvicted()
		r.dropResponse(old)
	}
}

// dropResponse throws away a response that could not be matched to a request we
// admitted. If its request has already gone downstream, that becomes a witness
// with no response half, which the back end drops as missing_status_code.
func (r *rateLimitCollector) dropResponse(h heldResponse) {
	// Publish the drop against its stream. This is the companion evidence a
	// witness expiring unpaired later looks up (see
	// ConnectionContextTracker.classifyPairExpiries), and it is recorded for
	// every dropped response regardless of the reason counted below.
	r.connectionContext.observeUnmatchedResponse(h.pnt.Content.(akinet.HTTPResponse).StreamID)
	r.stats.IncrResponsesDroppedNoMatchingRequest()
	h.countReason()
}

// dropHeldResponses gives up on responses held since before the cutoff.
func (r *rateLimitCollector) dropHeldResponses(cutoff time.Time) {
	for {
		h, ok := r.heldResponses.takeOldestBefore(cutoff)
		if !ok {
			return
		}
		r.dropResponse(h)
	}
}

// unmatchedResponseReason returns the counter for why a response with no
// rejection or expiry record has no request.
func (r *rateLimitCollector) unmatchedResponseReason(pnt akinet.ParsedNetworkTraffic, key requestKey) func() {
	if r.ActiveRequestStreams[key.StreamID] > 0 {
		return r.stats.IncrResponsesDroppedNoMatchingRequestActiveRequestStream
	}
	// Checked before the connection-context classifier because it is the
	// stronger claim: a TCP stream identifies one connection, while the
	// classifier's key is a normalized address pair that a later connection
	// can reuse. Reaching here means we admitted a request on this very
	// stream and this response's key still did not match it -- so the request
	// was captured and the two keys disagree, which is what
	// response_first would otherwise have denied.
	if _, ok := r.SeenRequestStreams[key.StreamID]; ok {
		return r.stats.IncrResponsesDroppedNoMatchingRequestRequestSeenSameStream
	}
	switch r.connectionContext.classifyResponse(pnt, r.collectorID) {
	case unmatchedResponseContextResponseFirst:
		return r.stats.IncrResponsesDroppedNoMatchingRequestResponseFirst
	case unmatchedResponseContextRequestSeenLocalCollector:
		return r.stats.IncrResponsesDroppedNoMatchingRequestRequestSeenLocalCollector
	case unmatchedResponseContextRequestSeenOtherCollector:
		return r.stats.IncrResponsesDroppedNoMatchingRequestRequestSeenOtherCollector
	case unmatchedResponseContextKeyInvalid:
		return r.stats.IncrResponsesDroppedNoMatchingRequestContextKeyInvalid
	case unmatchedResponseContextTrackerUnavailable:
		return r.stats.IncrResponsesDroppedNoMatchingRequestContextUnavailable
	default:
		// Only unmatchedResponseContextUnknown reaches here, which
		// classifyResponse no longer returns. Kept as a backstop so a reason
		// added there without a case here is counted rather than dropped.
		return r.stats.IncrResponsesDroppedNoMatchingRequestUnknown
	}
}

func (r *rateLimitCollector) removeActiveRequestStream(streamID string) {
	if r.ActiveRequestStreams[streamID] <= 1 {
		delete(r.ActiveRequestStreams, streamID)
		return
	}
	r.ActiveRequestStreams[streamID] -= 1
}

func NewRateLimit(witnessesPerMinute float64, stats *capturestats.Stats) *SharedRateLimit {
	witnessLimit := witnessesPerMinute * viper.GetDuration(RateLimitEpochTime).Minutes()
	if witnessLimit < 1 {
		printer.Warningln("Witnesses per minute rate is too low; rounding up to 1 per 5 minutes.")
		witnessLimit = 1
	}
	r := &SharedRateLimit{
		WitnessesPerMinute: witnessesPerMinute,
		WitnessesPerEpoch:  int(witnessLimit),
		FirstEstimate:      true,
		done:               make(chan struct{}),
		stats:              stats,
	}

	// Start the first epoch.
	// run() will start an interval immediately.
	r.CurrentEpochStart = time.Now()
	go r.run()
	return r
}
