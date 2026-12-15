package netns

// HostNetwork is whether a pod is on the node's network. The zero value,
// HostNetworkUnknown, is treated as a pod that may be.
type HostNetwork int

const (
	HostNetworkUnknown HostNetwork = iota
	NotHostNetwork
	OnHostNetwork
)

// HostNetworkInput is the pod's observed network configuration. Zero IPs
// or netns inodes are unknown.
type HostNetworkInput struct {
	PodIP, HostIP       string
	OwnNetns, InitNetns uint64
	RootPIDNamespace    bool
}

// PodHostNetwork tells whether the agent's pod is on the node's network. The
// downward API's pod and host IPs decide when both are set. Otherwise, matching
// pod and init netns inodes indicate host networking only from the root PID
// namespace; otherwise the result is unknown.
func PodHostNetwork(in HostNetworkInput) HostNetwork {
	switch {
	case in.PodIP != "" && in.HostIP != "":
		if in.PodIP == in.HostIP {
			return OnHostNetwork
		}
		return NotHostNetwork
	case in.OwnNetns == 0 || in.InitNetns == 0:
		return HostNetworkUnknown
	case in.OwnNetns != in.InitNetns:
		return NotHostNetwork
	case in.RootPIDNamespace:
		return OnHostNetwork
	}
	return HostNetworkUnknown
}
