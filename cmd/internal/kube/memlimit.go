package kube

import (
	"math"

	"github.com/KimMachineGun/automemlimit/memlimit"
	"github.com/postmanlabs/postman-insights-agent/printer"
)

// setGoMemoryLimit sets the Go runtime's memory limit to 90% of the limit that
// containerLimit reports, unless GOMEMLIMIT already sets one.
func setGoMemoryLimit(containerLimit memlimit.Provider) {
	limit, err := memlimit.Set(memlimit.WithProvider(containerLimit))
	switch {
	case err != nil:
		printer.Warningf("Go memory limit not set: %v\n", err)
	case limit != math.MaxInt64:
		printer.Infof("Go memory limit: %d MiB\n", limit>>20)
	}
}
