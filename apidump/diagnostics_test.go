package apidump

import (
	"bytes"
	"strings"
	"testing"

	"github.com/postmanlabs/postman-insights-agent/capturestats"
	"github.com/postmanlabs/postman-insights-agent/printer"
	"github.com/postmanlabs/postman-insights-agent/trace"
	"github.com/stretchr/testify/assert"
)

func TestLogCaptureDiagnostics_ReportsHTTPSCountersOnTheirOwnLine(t *testing.T) {
	t.Setenv(captureDiagnosticsEnvVar, "true")
	var logs bytes.Buffer
	prev := printer.Stderr
	printer.Stderr = printer.NewP(&logs)
	t.Cleanup(func() { printer.Stderr = prev })

	a := &apidump{
		Args:             &Args{},
		captureStats:     capturestats.New(),
		ebpfCaptureStats: capturestats.New(),
		dumpSummary: &Summary{
			PrefilterSummary:      trace.NewPacketCounter(),
			FilterSummary:         trace.NewPacketCounter(),
			HTTPSPrefilterSummary: trace.NewPacketCounter(),
			HTTPSSummary:          trace.NewPacketCounter(),
		},
	}
	a.ebpfCaptureStats.IncrHeldResponsesCapacityEvicted()
	a.ebpfCaptureStats.IncrWitnessesPaired()

	a.logCaptureDiagnostics()

	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	if assert.Len(t, lines, 2) {
		assert.Contains(t, lines[0], "Capture diagnostics:")
		assert.NotContains(t, lines[0], "held_resp")
		assert.Contains(t, lines[1], "HTTPS capture diagnostics:")
		assert.Contains(t, lines[1], "pair[ok=1 ")
		assert.Contains(t, lines[1], "held_resp[cap_evicted=1]")
	}
}
