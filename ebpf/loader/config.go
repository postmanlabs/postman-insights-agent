package loader

// Config holds load-time configuration for the BPF programs: the
// enforce_pid_allowlist constant in libssl.bpf.c, max_capture_bytes in
// common.h (set on every object), and whether the Java programs are loaded.
// rate_cap_per_sec, also in common.h, is set at run time (SetRateCapPerSec).
type Config struct {
	// EnforcePIDAllowlist, when true, restricts uprobes to PIDs explicitly
	// added to the target_pids map, which nothing fills today. When false,
	// every PID the uprobes are attached to is traced.
	EnforcePIDAllowlist bool

	// MaxCaptureBytes is the maximum number of plaintext bytes copied per
	// event; 0 means MAX_EVENT_PAYLOAD (16384). The BPF programs clamp it to
	// MAX_EVENT_PAYLOAD on every event.
	MaxCaptureBytes uint32

	// EnableJava also loads the Java TLS programs (java_tls.bpf.c), which
	// read the frames the Postman Insights Java agent writes. A failure to load or
	// attach them disables only Java capture: Load still succeeds and reports
	// the failure through Loader.JavaError.
	EnableJava bool

	// javaReadHookKprobe, for tests, attaches the tcp_recvmsg and
	// tcp_sendmsg hooks with kprobes even where fexit and fentry work, as on
	// kernels without BPF trampolines.
	javaReadHookKprobe bool

	// javaNoAppendRejected, for tests, skips pwritev2 calls with
	// RWF_NOAPPEND as on kernels before 6.9, which reject the flag.
	javaNoAppendRejected bool
}

// Default returns the default load config: no PID allowlist enforcement,
// 16 KiB capture per event.
func Default() Config {
	return Config{
		EnforcePIDAllowlist: false,
		MaxCaptureBytes:     16384,
	}
}

func (c Config) bpfEnforce() uint32 {
	if c.EnforcePIDAllowlist {
		return 1
	}
	return 0
}

func (c Config) bpfMaxCapture() uint32 {
	if c.MaxCaptureBytes == 0 {
		return 16384
	}
	return c.MaxCaptureBytes
}
