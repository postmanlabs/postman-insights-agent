# Welcome! 👋

Postman Insights is designed to let you optimize your API performance in real
time. Using the drop-in Postman Insights Agent, you can bring your API
endpoints into Postman and assess your API traffic. Postman Insights allows you
to create collections based on the endpoints you're interested in the most, so
you can visually inspect your API productivity and fix any errors that may
occur.

The Postman Insights Agent runs on Kubernetes (as a DaemonSet or a sidecar),
Amazon Elastic Container Service (ECS) and Amazon EC2 or other Linux hosts.
Within 15 minutes of installing it in staging or production, you'll start to
see endpoints. The agent keeps these endpoints up to date based on new observed
traffic and its errors, latency, and volume.

We're excited for you to try out the new features and give us your feedback so
we can continue tailoring the product to your needs.

  [About this repo](#about-this-repo)
| [Running this repo](#running-this-repo)

## About this repo
This is the open-source repository for the community version of the Postman
Insights Agent, and is intended for use with Postman. This community version of
the Postman Insights Agent does not include functionality for inferring types
and data formats. This functionality is available only in the
`postman-insights-agent` binary that we distribute.

## Running this repo

### How to build
1. Install [Go](https://golang.org/doc/install), at the version in `go.mod` (1.25).
2. Install `libpcap`
    - For Homebrew on mac: `brew install libpcap`
    - For Ubuntu/Debian: `apt-get install libpcap-dev`
3. `make`, which writes `bin/postman-insights-agent`

On Linux with `clang` and `bpftool` installed, `make` builds with HTTPS capture (eBPF); otherwise it builds without it.
See [`ebpf/README.md`](ebpf/README.md) for the eBPF build, including on macOS.

### How to test

1. Install [mockgen](https://github.com/golang/mock): `go install github.com/golang/mock/mockgen@v1.5.0`
2. `make test`

## HTTPS capture (eBPF)

Besides plaintext HTTP (libpcap), the agent can capture decrypted HTTPS traffic with eBPF.
It is opt-in and Linux-only.

- `--enable-https-capture` on `kube run` (DaemonSet) or `apidump` turns it on.
- It captures OpenSSL (`libssl`, shared or linked into Node.js) and Java: as a DaemonSet the agent loads a Java agent into running JVMs; elsewhere the JVMs need `-javaagent`.
  `--https-libraries=openssl` turns Java capture off.
- Requirements: Linux 5.10 or newer (tested on 5.10, 5.15, 6.1 and 6.12; older distribution kernels with eBPF backports, such as RHEL 8, may work but are not tested), `CAP_BPF` and `CAP_PERFMON` (`CAP_SYS_ADMIN` also allows loading and attaching the programs), `hostPID`, read-only access to the host's `/proc`, and, for Java, read-only access to `/sys/kernel/debug`.
  The read-only `/proc` does not stop writes into containers: for Java the agent writes each JVM's control file under `/tmp` through `/proc/<pid>/root`, and as a DaemonSet also a copy of the Java agent jar; the attach helper, running as the JVM's user, creates its attach trigger in `/tmp` too.
- As a DaemonSet, the agent also needs `CAP_SYS_ADMIN` and `CAP_SYS_PTRACE`, as it does for plain HTTP: they let it open and enter each pod's network namespace, which containerd gives as `/proc/<pid>/ns/net`, and without one of them it captures nothing.
  Loading the Java agent into running JVMs also needs `CAP_SETUID` and `CAP_SETGID`, to run the `postman-insights-jvm-attach` helper as each JVM's user; without them, JVMs started with `-javaagent` are still captured.
- The sidecar (`kube inject`, in preview) needs `CAP_SYS_PTRACE` for Java, and for OpenSSL when the app runs as another user than the agent, which runs as root by default (a pod-level `runAsUser` applies to the sidecar too): without it the agent cannot read the app's `/proc/<pid>/maps`, so it finds no TLS library and captures nothing, without logging why.
  `kube inject` adds `CAP_SYS_PTRACE` only with `java`.
  Today OpenSSL capture in a sidecar also needs `CAP_SYS_ADMIN`, which `kube inject` does not add: without it the libssl uprobes do not attach.

How it works, its limits and why each permission is needed: [`docs/https-capture-design.md`](docs/https-capture-design.md).

## Memory limit (`kube run`)

`kube run` sets the Go runtime's memory limit to 90% of its container's memory limit, so the agent collects garbage more often as it nears that limit.
It is a soft limit: the agent can still be OOM killed when it needs more memory than the container has.
`GOMEMLIMIT` sets the limit yourself, or turns it off with `off`.
`AUTOMEMLIMIT` changes the fraction, for example `0.8`, or `off`.

## License

Copyright 2021-present Postman, Inc.
Licensed under the Apache License 2.0; see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
