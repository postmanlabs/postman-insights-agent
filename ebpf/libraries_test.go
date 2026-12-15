package ebpf

import (
	"strings"
	"testing"

	"github.com/postmanlabs/postman-insights-agent/netns"
	"github.com/stretchr/testify/assert"
)

var all = Libraries{OpenSSL: true, Java: true}

func TestParseLibraries(t *testing.T) {
	for _, tc := range []struct {
		names   []string
		want    Libraries
		unknown []string
	}{
		{names: DefaultLibraries, want: all},
		{names: SupportedLibraries, want: all},
		{names: []string{"openssl"}, want: Libraries{OpenSSL: true}},
		{names: []string{"java"}, want: Libraries{Java: true}},
		{names: []string{" Java ", "OPENSSL"}, want: all},
		{names: []string{"openssl", "gotls"}, want: Libraries{OpenSSL: true}, unknown: []string{"gotls"}},
		{names: []string{"nodejs"}, unknown: []string{"nodejs"}},
		{names: []string{}},
		{names: nil},
	} {
		t.Run(strings.Join(tc.names, ","), func(t *testing.T) {
			got, unknown := ParseLibraries(tc.names)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, tc.unknown, unknown)
		})
	}
}

func TestLibrariesString(t *testing.T) {
	assert.Equal(t, "openssl,java", all.String())
	assert.Equal(t, "java", Libraries{Java: true}.String())
	assert.Equal(t, "none", Libraries{}.String())
	assert.True(t, Libraries{}.None())
	assert.False(t, Libraries{OpenSSL: true}.None())

	// String round-trips through ParseLibraries.
	for _, l := range []Libraries{all, {OpenSSL: true}, {Java: true}} {
		got, unknown := ParseLibraries(strings.Split(l.String(), ","))
		assert.Empty(t, unknown)
		assert.Equal(t, l, got)
	}
}

func TestPodNetnsSkipReason_Scope(t *testing.T) {
	const host = 100
	for _, tc := range []struct {
		name                string
		podNetns, hostNetns uint64
		reason              string
	}{
		{name: "privateNetns_AllowsCapture", podNetns: 42, hostNetns: host},
		{name: "unknownPodNetns_ReturnsUnknownReason", podNetns: 0, hostNetns: host, reason: "its network namespace is unknown"},
		{name: "hostNetnsMatch_ReturnsHostNetworkReason", podNetns: host, hostNetns: host, reason: "it is on the node's network (hostNetwork)"},
		{name: "unknownHostNetns_ReturnsUnknownReason", podNetns: 42, hostNetns: 0, reason: "the node's network namespace is unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.reason, PodNetnsSkipReason(tc.podNetns, tc.hostNetns))
		})
	}
}

func TestStandaloneScope_NetnsAndSkipReason(t *testing.T) {
	for _, tc := range []struct {
		name         string
		inKubernetes bool
		ownNetns     uint64
		hostNetwork  netns.HostNetwork
		want         uint64
		reason       string
	}{
		{name: "outsideKubernetes_ReturnsUnconfinedScope", ownNetns: 42, want: 0},
		{name: "outsideKubernetesUnknownNetns_ReturnsUnconfinedScope", ownNetns: 0, want: 0},
		{name: "privatePodNetns_ReturnsOwnNetns", inKubernetes: true, ownNetns: 42, hostNetwork: netns.NotHostNetwork, want: 42},
		{name: "unknownPodNetns_ReturnsUnknownReason", inKubernetes: true, ownNetns: 0, hostNetwork: netns.NotHostNetwork, reason: "its network namespace is unknown"},
		{name: "hostNetworkPod_ReturnsHostNetworkReason", inKubernetes: true, ownNetns: 42, hostNetwork: netns.OnHostNetwork, reason: "it is on the node's network (hostNetwork)"},
		{name: "unknownHostNetwork_ReturnsUnknownReason", inKubernetes: true, ownNetns: 42, hostNetwork: netns.HostNetworkUnknown,
			reason: "it is not known whether it is on the node's network (hostNetwork)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ns, reason := StandaloneScope(tc.inKubernetes, tc.ownNetns, tc.hostNetwork)
			assert.Equal(t, tc.want, ns)
			assert.Equal(t, tc.reason, reason)
		})
	}
}

// With no library to capture, HTTPS capture is off: decided once, at the
// flags.
func TestHTTPSCaptureFromFlags(t *testing.T) {
	for _, tc := range []struct {
		enabled bool
		names   []string
		want    bool
		libs    Libraries
	}{
		{enabled: true, names: DefaultLibraries, want: true, libs: all},
		{enabled: true, names: []string{"java"}, want: true, libs: Libraries{Java: true}},
		{enabled: true, names: []string{"gotls"}},
		{enabled: true, names: nil},
		{enabled: false, names: SupportedLibraries},
	} {
		on, libs := HTTPSCaptureFromFlags(tc.enabled, tc.names)
		assert.Equal(t, tc.want, on, "%v %v", tc.enabled, tc.names)
		assert.Equal(t, tc.libs, libs, "%v %v", tc.enabled, tc.names)
	}
}
