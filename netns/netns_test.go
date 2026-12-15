package netns

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPodHostNetwork_Detection(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   HostNetworkInput
		want HostNetwork
	}{
		{name: "differentIPs_ReturnsNotHostNetwork", in: HostNetworkInput{PodIP: "10.0.0.5", HostIP: "172.18.0.2", OwnNetns: 42, InitNetns: 42}, want: NotHostNetwork},
		{name: "matchingIPs_ReturnsOnHostNetwork", in: HostNetworkInput{PodIP: "172.18.0.2", HostIP: "172.18.0.2", OwnNetns: 42, InitNetns: 7}, want: OnHostNetwork},
		{name: "missingHostIP_ReturnsUnknown", in: HostNetworkInput{PodIP: "10.0.0.5", OwnNetns: 42, InitNetns: 42}, want: HostNetworkUnknown},
		{name: "differentNetns_ReturnsNotHostNetwork", in: HostNetworkInput{OwnNetns: 42, InitNetns: 7, RootPIDNamespace: true}, want: NotHostNetwork},
		{name: "nestedNodeDifferentNetns_ReturnsNotHostNetwork", in: HostNetworkInput{OwnNetns: 42, InitNetns: 7}, want: NotHostNetwork},
		{name: "rootPIDNamespaceMatchingNetns_ReturnsOnHostNetwork", in: HostNetworkInput{OwnNetns: 7, InitNetns: 7, RootPIDNamespace: true}, want: OnHostNetwork},
		{name: "nonRootPIDNamespaceMatchingNetns_ReturnsUnknown", in: HostNetworkInput{OwnNetns: 7, InitNetns: 7}, want: HostNetworkUnknown},
		{name: "unknownPodNetns_ReturnsUnknown", in: HostNetworkInput{InitNetns: 7, RootPIDNamespace: true}, want: HostNetworkUnknown},
		{name: "unknownInitNetns_ReturnsUnknown", in: HostNetworkInput{OwnNetns: 42, RootPIDNamespace: true}, want: HostNetworkUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, PodHostNetwork(tc.in))
		})
	}
}
