# HTTPS capture

How the Postman Insights Agent captures decrypted HTTPS traffic with eBPF, as built.
Users start from the "HTTPS capture" section of the [README](../README.md); developers build and test with [`ebpf/README.md`](../ebpf/README.md); the Java agent itself is described in [`java-agent/README.md`](../java-agent/README.md).

## 1. Overview

Classic BPF (libpcap) sees HTTPS only as TLS records, so the agent reads the plaintext where TLS libraries hold it: just before encryption and just after decryption.
HTTPS capture is opt-in (`--enable-https-capture`) and Linux-only; the macOS build captures HTTP only, and every eBPF path compiles to a no-op there.

| Runtime | How | Status |
|---|---|---|
| Processes using a shared `libssl` (C and C++, Python, Ruby, PHP, .NET, nginx, Node.js with the system OpenSSL) | uprobes on `SSL_read`, `SSL_write`, `SSL_read_ex`, `SSL_write_ex` | Supported |
| Node.js with OpenSSL linked into `node` (official images) | the same uprobes, on the executable's own `SSL_*` symbols | Supported; verified on a bare Node 20 and in kind (`deploy-node-service.sh --static`) |
| Java on HotSpot, JDK 8 to 25: the JDK's `SSLEngine` and `SSLSocket`, Netty's OpenSSL engine (Tomcat, Jetty, Undertow, Netty, the JDK `HttpClient`, `HttpsURLConnection`) | a Java agent hands plaintext to the kernel (section 4) | Supported, on by default with `--enable-https-capture` |
| Go (`crypto/tls`), Rust (rustls), other JSSE providers' sockets (BouncyCastle, Conscrypt), OpenJ9 without `-javaagent` | - | Not supported |

## 2. Pipeline

```
libssl uprobes (libssl.bpf.c) ─┐
                               ├─► ring buffer ─► NodeCollector ─► events.Adapter ─► trace.Collector chain ─► backend
Java frames (java_tls.bpf.c) ──┘                  (routes by pod)   (akinet parsers)  (data_masks, rate limit)
```

- The eBPF events become the same `akinet.HTTPRequest` and `akinet.HTTPResponse` values that libpcap capture produces, and go through the same collector chain, redaction included.
- `events.Adapter` feeds each connection's bytes to the akinet HTTP/1.1 parsers, and HTTP/2 (for example gRPC over libssl) to its own stateful decoder (`ebpf/events/http2.go`), since HPACK state spans the connection.
- When HTTPS capture runs, libpcap leaves out TCP port 443 (`--https-cbpf-exclude-port`, 0 keeps it), so handshakes are not counted twice.
- Connection addresses: for OpenSSL, the agent maps each `SSL*` to its socket fd in the kernel and resolves the fd to its addresses from `/proc/<pid>/net/tcp{,6}`, ahead of time too, so connections that close quickly still resolve (`ebpf/events/resolver.go`, `ebpf/preresolve_linux.go`).
  Java connections get their addresses from the kernel (section 4).
  An event without either keeps zero addresses and names its PID in the interface field.

## 3. Deployment and scoping

- **DaemonSet (`kube run`):** one `NodeCollector` per node loads the programs once, owns the ring buffer, and fans events out to one subscription per monitored pod (`ebpf/node_collector_linux.go`).
  Events are routed by the pod's network-namespace inode, which the agent gets from the container runtime (CRI), because the PIDs the kernel reports do not match the agent's view on nested nodes (kind, k3d).
  Pods are chosen as for HTTP capture (namespaces, labels, the `postman.com/insights-disabled` annotation); see "Namespace opt-in: three independent layers" in [`discovery-mode.md`](discovery-mode.md).
  Every 30 s the agent logs an `ebpf-stats: pod=<name>` line per monitored pod with the pod's own counters (`probes`, the processes with libssl probes for it; `events` and `bytes`, the OpenSSL data events routed to it; `java_events`; `msgs`, `flows_active` and the drops of its flows; its Java agents), and one `ebpf-stats: node` line with what the pods share (the kernel's counters, ring buffer drops, the payload cap and CPU, the Java frame counters and the JVM attaches).
  A standalone `apidump` logs one line with both.
- **Sidecar (`apidump` in a pod):** with `hostPID`, which HTTPS capture needs, the agent sees every process on the node, but captures only its own pod's: OpenSSL discovery and Java frames are confined to the agent's network namespace, which the pod's containers share (`ebpf.StandaloneScope`, `ebpf/collect_linux.go`).
  A pod on the node's network (its `POSTMAN_K8S_POD_IP` is its `POSTMAN_K8S_HOST_IP`, both set by the generated sidecars), or whose network namespace is unknown, gets no HTTPS capture.
  Without those two variables the agent compares its network namespace with that of PID 1, and when that cannot tell (a pod without `hostPID`, or one on the network of a node that is itself a container, such as kind) it captures nothing either, and says to set them (`ebpf.PodHostNetwork`).
  Java needs JVMs started with `-javaagent` there (section 4).
- **Single host (`apidump` outside Kubernetes):** OpenSSL capture attaches to every process on the host; Java to the JVMs in the agent's network namespace.

## 4. Java capture

The JVM implements TLS in Java, so there is no native symbol to probe.
A Java agent ([`java-agent/`](../java-agent/README.md)) hooks the TLS engines and sockets and writes each plaintext chunk as a frame with a positional write to `/dev/null`, at the magic offset `0x504D494E53494748` ("PMINSIGH").
The kernel program `ebpf/programs/java_tls.bpf.c`, on the `pwrite64`, `pwritev2` and `pwritev` syscall tracepoints, copies out writes at that offset, validates them and puts them into the same ring buffer as the libssl events.
`/dev/null` then discards the bytes, so the bridge needs no JNI or native code; the frame format is shared by the kernel, Go and Java copies described in the Java agent's README.

### Who may send frames

Any process can write at the magic offset, so the kernel accepts frames only from the network namespaces of monitored pods (the `java_netns` map), or the agent's own one for a sidecar, and validates every header.
A pod on the host network, or whose network namespace is unknown, gets no HTTPS capture at all, neither OpenSSL nor Java, since its namespace does not identify one pod (`ebpf.PodNetnsSkipReason`): its traffic cannot be distinguished from other **hostNetwork** pods' traffic or the node's own.

### Control file

The Java agent captures only while `/tmp/.postman-insights/control` in its container is fresh, says `enabled=1` and has a version it knows; otherwise it is dormant.
The Insights agent writes that file into the container of every JVM in the pods it monitors and refreshes it every 10 s, so capture stops by itself when a pod stops being monitored or the Insights agent goes away.
Without `java` in `--https-libraries` (`--https-libraries=openssl`), the files say disabled, and agents already loaded go dormant at the next refresh.
Writing the file for a JVM of another user needs `SYS_PTRACE` (the agent writes through `/proc/<pid>/root`).

### Loading the agent into running JVMs (DaemonSet)

As a DaemonSet, the Insights agent loads the Java agent into running HotSpot JVMs of monitored pods through the HotSpot attach mechanism, so no workload changes.
It runs the separate `postman-insights-jvm-attach` helper (`cmd/postman-insights-jvm-attach`, protocol in `ebpf/jvm/attach`) as each JVM's own user and group, which needs `SETUID` and `SETGID`.

1. The helper probes the JVM: is an agent loaded already (attached earlier, or started with `-javaagent`)?
2. Only if not, the Insights agent copies the jar into the JVM's container, as `/tmp/.postman-insights/agent-<checksum>/postman-insights-java-agent.jar`, and the helper loads it.
   Every staging, a new copy or a reuse of the one there, sets the jar's modification time.
   If the load fails as a missing copy would make it fail (the JVM could not load the jar, or the agent could not open it and changed nothing), the jar is staged again and the load retried once, without a signal.
3. Once an attempt is over (the JVM runs the agent, or the attach failed for good), the copies other Insights agent versions left in the container are removed.
   When the Insights agent stops tracking a JVM that still runs (its pod is no longer monitored), its own copy goes too.
   Kept are the copies that a process sharing that directory still has mapped or open (a JVM keeps the jar it loaded mapped for as long as it runs; a process whose mappings cannot be read in full counts as holding every copy), and the copies staged or reused less than 10 minutes ago, which are looked at again once they are older.
   The 10 minutes keep an attach in progress from losing its copy, also another Insights agent's on the same node, such as the old one during a DaemonSet rollout with `maxSurge` above 0.

Known limits of the cleanup: copies stay when the Insights agent is uninstalled, in a container that outlives its JVMs (nothing left to reach it through), and while a JVM of a pod no longer monitored still runs the agent from its copy.
Preview builds (v0.42.0-rc2 and rc3) remove other versions' copies however young, so during a rollout with `maxSurge` above 0 from such a build, an attach of the new Insights agent can lose its copy; it then stages it again and retries once.

A loaded agent cannot be replaced, so a JVM runs the version it loaded until it restarts; when that is not the Insights agent's own version, the log names both and the node's `ebpf-stats` line counts the JVM in `jvms_agent_other_version`.
JVMs that disable attach (`-XX:+DisableAttachMechanism`, `-XX:-EnableDynamicAgentLoading`) and OpenJ9 JVMs are skipped with the reason logged; they can still start with `-javaagent`.
On JDK 21 and newer, the JVM prints four `WARNING: A Java agent has been loaded dynamically ...` lines to its stderr when the agent attaches; they are harmless.
As a sidecar (`apidump`), the Insights agent loads nothing; the JVMs need `-javaagent`.
What happens to each JVM (attached, already running, skipped or failed, with the reason) is logged once and counted in the pod's telemetry as `java_jvm_*` events.

### Connection addresses

The kernel gives every event of a Java connection its addresses and ports, keyed by the agent's connection id (the `java_conns` map), in one of two ways.

- **Blocking `SSLSocket`:** the Java agent has the socket, so it sends the socket's addresses in an ADDRESS frame before the connection's first data frame.
  These frames are marked `SOCKET`, and the kernel never ties them by the thread's reads, since a read can return plaintext an earlier read already decrypted.
- **`SSLEngine`:** the Java agent sees engines, not sockets.
  The captured servers and clients unwrap a connection's handshake on the thread that read it, so the connection's first RECV frame is tied to the socket that thread last read bytes from (`tcp_recvmsg`, by fexit, or by kprobe and kretprobe on kernels without BPF trampolines) within 50 ms.
  The Java agent sends an empty RECV frame at the first unwrap that consumed TLS bytes, so the tie exists before the first request or response.
  A connection is tied once: Tomcat unwraps later records on another worker thread than the one that read them, and the connection keeps its addresses.
  Clients that read on one thread and unwrap on another (the JDK's `HttpClient`) write on the thread that wrapped, so a wrap whose bytes are yet to be written leaves the connection waiting for that thread's next `tcp_sendmsg`, within 10 ms.

Known limits: a connection unwrapped on another thread than the one that read it stays without addresses, unless that thread read another TCP socket within 50 ms, which it is then tied to; likewise an untied connection whose wrap is followed, within 10 ms and with no other connection's wrap in between, by the thread's write of another socket.
The node's `ebpf-stats` line counts data frames without addresses (`java_conn_unbound`) and RECV frames of a tied connection on a thread whose last read was another socket's (`java_conn_handoffs`): mostly Tomcat's hand-offs between threads, so it shows how often a server unwraps on another thread, not how many ties are wrong.

## 5. Limits and sampling

| Layer | Where | Flag (default) |
|---|---|---|
| 1. Payload truncation | kernel | `--https-body-size-cap` (bytes per read or write: 16384) |
| 2. Per-PID rate cap | kernel token bucket, refilled every second | `--https-rate-cap-per-sec` (0, off) |
| 5. CPU thermostat: halves the payload cap while the agent's own CPU is high, and raises it back when it falls | userspace (`ebpf/thermostat_linux.go`) | `--no-thermostat` (false: the thermostat runs) |

The node's `ebpf-stats` line counts the events the rate cap dropped (`rate_capped`, and `java_rate_capped` for Java).
Layer 4 is the witness rate limit of the HTTP path (`trace/rate_limit.go`), which HTTPS capture goes through unchanged; layer 3, a reservoir per route, was planned and is not built.
The Java agents read the kernel's current payload cap from the control file, so they copy no more than the kernel keeps.
`kube run` sets the Go memory limit to 90% of its container's memory limit, so that garbage collection runs more often as the agent nears that limit; `GOMEMLIMIT` overrides it.

### HTTP/2 decoder limits

The decoder in `ebpf/events/http2.go` applies these limits per flow direction, in addition to the caps above.

| Limit | Value (per flow direction) | When reached |
|---|---|---|
| `h2MaxStreamBytes` | 1 MiB (1,048,576 bytes) kept per stream: a plain body, or gRPC messages plus the one being reassembled. Each gRPC message's slice header also counts toward this limit. | The stream is truncated. A plain body keeps its prefix, with no marker; gRPC keeps only complete messages and gets `X-Pi-Grpc-Truncated: true`. |
| `h2MaxGRPCMsgLen` | `h2MaxStreamBytes` minus the 5-byte gRPC prefix and the retained slice header (1,048,547 bytes on 64-bit platforms), so the whole message and its bookkeeping fit in `h2MaxStreamBytes` | The stream is truncated as above; messages already complete are kept. |
| `h2MaxStreams` | 1,000 concurrently open streams | The least recently active stream is evicted to make room for a new one. |
| `h2MaxPendingBytes` | 1 MiB of raw bytes buffered while waiting for a complete frame | A larger frame other than HEADERS, CONTINUATION or PUSH_PROMISE is skipped as its bytes arrive; for DATA, its stream is truncated (gRPC is marked as above). HEADERS, CONTINUATION and PUSH_PROMISE are not skipped: if the buffer passes the cap while one is incomplete, the flow is dropped and counted in `h2_dropped_flows` / `ebpf_h2_flow_dropped`. |
| `h2MaxHeaderBlockBytes` | 64 KiB (65,536 bytes) of HEADERS and CONTINUATION payload in one header block | The flow is dropped and counted in `h2_dropped_flows` / `ebpf_h2_flow_dropped`. |
| `h2MaxContinuationFrames` | 32 CONTINUATION frames in one header block | More than 32 drops the flow, counted in `h2_dropped_flows` / `ebpf_h2_flow_dropped`. |
| `h2MaxStreamHeaderBytes` | 256 KiB (262,144 bytes) of decoded headers kept per stream, counted as name length + value length + 32 bytes per field | Extra header fields are still decoded, so HPACK state stays in sync, but are not kept. |
| `h2MaxFlowBytes` | 16 MiB (16,777,216 bytes) retained across all stored streams, including bodies, gRPC message bookkeeping, and decoded headers | Least recently active streams are evicted; the flow is not dropped. |

Only the cases that make further decoding unsafe drop the flow: skipping a HEADERS or CONTINUATION frame would desync HPACK's connection-wide dynamic table, and a recovered panic leaves the decoder state untrustworthy.
A recovered panic also drops the flow and is counted in `h2_dropped_flows` / `ebpf_h2_flow_dropped` and in `h2_decoder_panics` / `ebpf_h2_decoder_panic`; the first one per pod is logged with its stack.

## 6. Permissions

| Requirement | Why |
|---|---|
| Linux 5.10 or newer (tested on 5.10, 5.15, 6.1 and 6.12; older distribution kernels with eBPF backports, such as RHEL 8, may work but are not tested) | CO-RE programs, BPF ring buffer (5.8); the rate buckets avoid fetching atomics, which need 5.12 on x86_64 and about 5.18 on arm64; on an older kernel the agent logs that HTTPS capture needs 5.10 and keeps capturing HTTP |
| `BPF` and `PERFMON` | load programs, attach uprobes and tracepoints; `SYS_ADMIN` also allows this, so a DaemonSet, which has it, captures HTTPS without them |
| `SYS_ADMIN` (DaemonSet) | enter each pod's network namespace, to open pcap on its interfaces and list its IP addresses, as for plain HTTP; on containerd the listening ports are read from `/proc/<pid>/net/tcp` without entering it |
| `hostPID` and the host's `/proc` at `/host/proc` | see the node's processes; for Java, write into each JVM's container under `/tmp`, through `/proc/<pid>/root`, which the mount being read-only does not prevent: the control file, and on a DaemonSet a copy of the jar; the attach helper, running as the JVM's user, creates its attach trigger in `/tmp` too |
| `/sys/kernel/debug` (read-only; Java) | the Java programs' tracepoint ids; the agent pins no BPF objects, so it needs no `/sys/fs/bpf` |
| the CRI socket (DaemonSet) | map containers to their network namespaces |
| `/var/run/netns` at `/host/var/run/netns` (read-only; DaemonSet) | open a pod's network namespace when the runtime gives it as a named namespace there instead of `/proc/<pid>/ns/net` |
| `SYS_PTRACE` (DaemonSet; in a sidecar, Java, and OpenSSL when the app runs as another user) | open other processes' `/proc/<pid>/ns/net`; find the TLS libraries of processes of another user (their `/proc/<pid>/maps`, `exe` and `root`); write the control file of a JVM running as another user; read JVMs' `/proc/<pid>/maps` |
| `SETUID` and `SETGID` (Java, DaemonSet) | run the attach helper as each JVM's user and group |

Without `SYS_ADMIN` or `SYS_PTRACE`, a DaemonSet on containerd, which gives each pod's network namespace as `/proc/<pid>/ns/net`, captures nothing, plain HTTP included; without `SETUID` and `SETGID`, it does not load the Java agent into running JVMs, and still captures JVMs started with `-javaagent`.
Kubernetes makes a `readOnly` hostPath mount read-only only at its top: mounts below it keep their own mode, so on nodes that mount `binfmt_misc` under `/proc`, it stays writable at `/host/proc/sys/fs/binfmt_misc`; `recursiveReadOnly: Enabled` on the mount, where the cluster supports it, makes them read-only too.
`kube inject`, `kube helm-fragment` and `kube tf-fragment` with `--enable-https-capture` generate the sidecar container with its read-only mounts and `BPF`, `PERFMON` and, with `java`, `SYS_PTRACE` (`SidecarOpts` in `cmd/internal/kube/util.go`).
`kube inject` also sets `hostPID: true` and adds the hostPath volumes the mounts name (`sys-kernel-debug`, `host-proc`; `httpsCaptureHostPaths` in the same file) to the pod.
The Helm and Terraform fragments carry only the container, so they print what to add to the pod spec.
The sidecar, in all three, runs under the runtime's default seccomp profile, which allows `bpf` and `perf_event_open` with `BPF` and `PERFMON` from containerd 1.6.9.
The generated sidecar has no `SYS_ADMIN`, and today its libssl uprobes do not attach without it (`perf_event_open` for the uprobe is denied), so OpenSSL capture in a sidecar needs `SYS_ADMIN` added to the container.
Without `java` the generated sidecar has no `SYS_PTRACE` either, and it then finds no TLS library in an app that runs as another user than the agent (root by default; a pod-level `runAsUser` applies to the sidecar too): it cannot read the app's `/proc/<pid>/maps`, and logs nothing about it.
The programs only observe: they never change syscalls or packets, and the kernel verifier checks them before they load.

## 7. Privacy

HTTPS capture lets the agent see east-west traffic between services, which tends to carry service tokens and internal payloads that never crossed the edge as HTTP.
Captured messages go through the same witness and redaction path as HTTP capture: `Authorization` values are obfuscated, and `data_masks` redacts its sensitive keys and value patterns (`data_masks/redaction_config.yaml`) before anything leaves the host.
HTTP/2 `:path` is split into path and query as an HTTP/1 request line is (`url.ParseRequestURI`), so query values are redacted like any query; a request whose `:path` does not parse is dropped and counted as `h2_bad_paths` in `ebpf-stats`.
Path segments themselves are uploaded as captured, over both protocols: a token in the path (`/reset/<token>`) is not obfuscated, unless it matches a `data_masks` value pattern.
Payloads are capped per read and write (section 5), and plaintext stays on the node until redacted.
The agent pins no BPF objects, but the ring buffer is not private to it: any process on the node with `CAP_SYS_ADMIN`, which can open a BPF map by its id, can read it.
There is no headers-only mode and no dry run yet: with HTTPS capture on, payloads up to the cap are captured.

## 8. Prior art

The libssl path follows OpenTelemetry eBPF Instrumentation (OBI, Apache-2.0, formerly Grafana Beyla): `ebpf/programs/libssl.bpf.c` mirrors the design of OBI's `bpf/generictracer/libssl.c`.
OBI hands Java plaintext to the kernel through `ioctl` with a magic command; this agent uses a positional write to `/dev/null` instead, and gets Java connections' addresses from the kernel.
The namespace bridge (containers to network namespaces through the CRI) is the pattern OBI, Datadog's system-probe and Falco use, because cgroup paths read across cgroup namespaces do not name the pod.
