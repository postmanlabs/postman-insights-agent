//go:build linux

package ebpf

import (
	"os"
	"strings"
	"syscall"
)

// CurrentHostNetworkInput returns what the agent sees of its pod's network.
func CurrentHostNetworkInput() HostNetworkInput {
	return hostNetworkInput(netnsInodeAt("/proc/self/ns/net"))
}

func hostNetworkInput(ownNetns uint64) HostNetworkInput {
	// Kernel threads are visible only in the root PID namespace; PID 2 is
	// kthreadd there.
	comm, err := os.ReadFile("/proc/2/comm")
	return HostNetworkInput{
		PodIP:            os.Getenv("POSTMAN_K8S_POD_IP"),
		HostIP:           os.Getenv("POSTMAN_K8S_HOST_IP"),
		OwnNetns:         ownNetns,
		InitNetns:        netnsInodeAt("/proc/1/ns/net"),
		RootPIDNamespace: err == nil && strings.TrimSpace(string(comm)) == "kthreadd",
	}
}

// netnsInodeAt returns the inode of the network namespace at path (a
// /proc/<pid>/ns/net), or 0.
func netnsInodeAt(path string) uint64 {
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return 0
	}
	return st.Ino
}
