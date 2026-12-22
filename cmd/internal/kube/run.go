package kube

import (
	"slices"

	"github.com/postmanlabs/postman-insights-agent/cmd/internal/kube/daemonset"
	"github.com/postmanlabs/postman-insights-agent/ebpf"
	"github.com/postmanlabs/postman-insights-agent/printer"
	"github.com/postmanlabs/postman-insights-agent/util"
	"github.com/spf13/cobra"
)

var (
	reproMode         bool
	rateLimit         float64
	discoveryMode     bool
	includeNamespaces []string
	excludeNamespaces []string
	includeLabels     map[string]string
	excludeLabels     map[string]string

	// HTTPS capture via eBPF uprobes on libssl.
	enableHTTPSCapture   bool
	httpsRateCapPerSec   uint32
	httpsBodySizeCap     uint32
	httpsCBPFExcludePort uint16
	httpsNoThermostat    bool
	httpsLibraries       []string
)

func StartDaemonsetAndHibernateOnError(_ *cobra.Command, args []string) error {
	// With no library to capture, HTTPS capture is off: decided here, once.
	httpsEnabled, libraries := ebpf.HTTPSCaptureFromFlags(enableHTTPSCapture, httpsLibraries)
	err := daemonset.StartDaemonset(daemonset.DaemonsetArgs{
		ReproMode:            reproMode,
		RateLimit:            rateLimit,
		DiscoveryMode:        discoveryMode,
		IncludeNamespaces:    includeNamespaces,
		ExcludeNamespaces:    excludeNamespaces,
		IncludeLabels:        includeLabels,
		ExcludeLabels:        excludeLabels,
		EnableHTTPSCapture:   httpsEnabled,
		HTTPSRateCapPerSec:   httpsRateCapPerSec,
		HTTPSBodySizeCap:     httpsBodySizeCap,
		HTTPSCBPFExcludePort: httpsCBPFExcludePort,
		HTTPSNoThermostat:    httpsNoThermostat,
		HTTPSLibraries:       libraries,
	})
	if err == nil {
		return nil
	}

	// Log the error and wait forever.
	printer.Errorf("Error while starting the process: %v\n", err)
	printer.Infof("This process will not exit, to avoid boot loops. Please correct the command line flags or environment and retry.\n")

	select {}
}

var runCmd = &cobra.Command{
	Use:   "run",
	Short: "Run the Postman Insights Agent in your Kubernetes cluster as a daemonSet. [Only supported for linux images]",
	Long:  "Run the Postman Insights Agent in your Kubernetes cluster as a daemonSet to collect and send data to Postman Insights. [Only supported for linux images]",
	RunE:  StartDaemonsetAndHibernateOnError,
}

func init() {
	runCmd.PersistentFlags().Float64Var(
		&rateLimit,
		"rate-limit",
		0.0,
		"Number of requests per minute to capture",
	)
	runCmd.PersistentFlags().BoolVar(
		&reproMode,
		"repro-mode",
		false,
		"Enable repro mode to send the request and response payloads of error (4xx and 5xx) responses to Postman, after redaction. See "+util.ReproModeDocsURL,
	)

	// Discovery mode flags
	runCmd.PersistentFlags().BoolVar(
		&discoveryMode,
		"discovery-mode",
		false,
		"Enable auto-discovery of K8s services without requiring a project ID. Requires POSTMAN_INSIGHTS_CLUSTER_NAME to be set.",
	)
	runCmd.PersistentFlags().StringSliceVar(
		&includeNamespaces,
		"include-namespaces",
		nil,
		"Comma-separated list of namespaces to include (empty = all except excluded).",
	)
	runCmd.PersistentFlags().StringSliceVar(
		&excludeNamespaces,
		"exclude-namespaces",
		nil,
		"Comma-separated list of namespaces to exclude (added to defaults).",
	)
	runCmd.PersistentFlags().StringToStringVar(
		&includeLabels,
		"include-labels",
		nil,
		"Labels that pods must have to be captured (key=value pairs).",
	)
	runCmd.PersistentFlags().StringToStringVar(
		&excludeLabels,
		"exclude-labels",
		nil,
		"Labels that exclude pods from capture (key=value pairs).",
	)
	// HTTPS capture flags - require the agent pod to have hostPID:true,
	// CAP_BPF + CAP_PERFMON (on top of the CAP_SYS_ADMIN and CAP_SYS_PTRACE
	// every DaemonSet needs), CAP_SETUID + CAP_SETGID for Java attach, and
	// read-only /host/proc and /sys/kernel/debug volume mounts.
	// See "Permissions" in docs/https-capture-design.md for the required pod spec.
	runCmd.PersistentFlags().BoolVar(
		&enableHTTPSCapture,
		"enable-https-capture",
		false,
		"Capture HTTPS traffic using eBPF: uprobes on libssl, and a Java agent in JVMs (requires hostPID:true, CAP_BPF + CAP_PERFMON on top of the CAP_SYS_ADMIN and CAP_SYS_PTRACE every DaemonSet needs, and read-only /host/proc and /sys/kernel/debug mounts; Java attach also CAP_SETUID + CAP_SETGID).",
	)
	runCmd.PersistentFlags().Uint32Var(
		&httpsRateCapPerSec,
		"https-rate-cap-per-sec",
		0,
		"Per-PID eBPF event rate cap (events/sec). 0 = unlimited.",
	)
	runCmd.PersistentFlags().Uint32Var(
		&httpsBodySizeCap,
		"https-body-size-cap",
		0,
		"Maximum plaintext bytes captured per TLS read or write, at most 16384 (0 = default 4096).",
	)
	runCmd.PersistentFlags().BoolVar(
		&httpsNoThermostat,
		"no-thermostat",
		false,
		"Disable the CPU thermostat that lowers max-capture-bytes under load.",
	)
	runCmd.PersistentFlags().StringSliceVar(
		&httpsLibraries,
		"https-libraries",
		slices.Clone(ebpf.DefaultLibraries),
		"TLS libraries to capture HTTPS traffic from: openssl, java. Without java, the Java agent "+
			"in running JVMs of monitored pods goes dormant.",
	)
	runCmd.PersistentFlags().Uint16Var(
		&httpsCBPFExcludePort,
		"https-cbpf-exclude-port",
		443,
		"TCP port whose packets are removed from the cBPF filter when --enable-https-capture is set. "+
			"Avoids double-counting TLS handshake bytes already captured via eBPF. 0 disables exclusion.",
	)

	Cmd.AddCommand(runCmd)
}
