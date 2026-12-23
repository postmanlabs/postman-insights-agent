package apidump

import (
	"testing"

	"github.com/postmanlabs/postman-insights-agent/ebpf"
	"github.com/stretchr/testify/assert"
)

func TestSkipForHostNetwork(t *testing.T) {
	for _, tc := range []struct {
		name         string
		inKubernetes bool
		hostNetwork  ebpf.HostNetwork
		want         bool
	}{
		{"host-network pod", true, ebpf.OnHostNetwork, true},
		{"pod on its own network", true, ebpf.NotHostNetwork, false},
		{"pod that can't be classified", true, ebpf.HostNetworkUnknown, false},
		{"host outside Kubernetes", false, ebpf.OnHostNetwork, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, skipForHostNetwork(tc.inKubernetes, tc.hostNetwork))
		})
	}
}
