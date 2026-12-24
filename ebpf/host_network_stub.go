//go:build !linux

package ebpf

import "os"

// CurrentHostNetworkInput returns what the agent sees of its pod's network:
// only the downward-API IPs, as there is no /proc to compare namespaces in.
func CurrentHostNetworkInput() HostNetworkInput {
	return HostNetworkInput{
		PodIP:  os.Getenv("POSTMAN_K8S_POD_IP"),
		HostIP: os.Getenv("POSTMAN_K8S_HOST_IP"),
	}
}
