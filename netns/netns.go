// Package netns holds PodHostNetwork, the pure classification shared by pcap
// and HTTPS capture, separately from HTTPS-only capture policies in ebpf.
// Both capture paths already import ebpf for other HTTPS configuration.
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

// PodHostNetwork tells whether the agent's pod is on the host network, from
// what the agent sees in it. The generated sidecars set the pod's and node's
// IPs (POSTMAN_K8S_POD_IP and POSTMAN_K8S_HOST_IP, from the downward API),
// which are the same for a hostNetwork pod. Without them, it compares the
// pod's network namespace with that of PID 1 in the agent's /proc:
//   - Different: NotHostNetwork. PID 1 is outside the pod, so the agent sees
//     the node's processes (hostPID) and PID 1 is the node's init, on another
//     network.
//   - The same, and the agent sees kernel threads (root PID namespace), which
//     only the node's own PID namespace shows: OnHostNetwork, because PID 1 is
//     the node's init, on the pod's network.
//   - The same otherwise: HostNetworkUnknown. PID 1 is either the pod's own
//     first process (without hostPID), or the init of a node that is itself a
//     container (kind, k3d) with the pod on its network.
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
