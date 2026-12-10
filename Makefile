.PHONY: clean build test mock dev-shell dev-build dev-down docker-build docker-build-ebpf generate-ebpf check-license-headers third-party-notices

.DEFAULT_GOAL := build

export GO111MODULE = on

# Detect whether the eBPF toolchain is available on this host.
# On Linux with clang + bpftool installed, the binary is built with the
# insights_bpf tag so HTTPS capture via eBPF is included.
# On macOS or Linux without the toolchain the plain binary is built — all
# eBPF paths compile to no-ops via their stub files, preserving the
# existing behaviour on non-Linux platforms.
UNAME_S := $(shell uname -s)
HAS_CLANG := $(shell command -v clang > /dev/null 2>&1 && echo yes)
HAS_BPFTOOL := $(shell command -v bpftool > /dev/null 2>&1 && echo yes)

ifeq ($(UNAME_S),Linux)
  ifeq ($(HAS_CLANG)$(HAS_BPFTOOL),yesyes)
    BUILD_TAGS := insights_bpf
  endif
endif

build: clean
ifeq ($(BUILD_TAGS),insights_bpf)
	@echo "==> eBPF toolchain detected — building with insights_bpf tag"
	@if [ ! -f ebpf/programs/vmlinux.h ]; then \
		if [ ! -r /sys/kernel/btf/vmlinux ]; then \
			echo "ERROR: ebpf/programs/vmlinux.h missing and /sys/kernel/btf/vmlinux is unreadable — cannot generate it." >&2; \
			echo "Build on a Linux host with kernel BTF, or drop a pre-generated vmlinux.h into ebpf/programs/." >&2; \
			exit 1; \
		fi; \
		echo "==> generating ebpf/programs/vmlinux.h from host BTF"; \
		bpftool btf dump file /sys/kernel/btf/vmlinux format c > ebpf/programs/vmlinux.h.tmp \
			&& mv ebpf/programs/vmlinux.h.tmp ebpf/programs/vmlinux.h \
			|| { rm -f ebpf/programs/vmlinux.h.tmp; echo "ERROR: failed to generate vmlinux.h from host BTF" >&2; exit 1; }; \
	fi
	cd ebpf/loader && go generate -tags insights_bpf ./...
else
	@echo "==> No eBPF toolchain (or non-Linux) — building without insights_bpf tag"
endif
	go build -tags "$(BUILD_TAGS)" -o bin/postman-insights-agent .

docker-build:
	docker build --target bin --output type=local,dest=bin --provenance false -f build-scripts/Dockerfile .

docker-build-ebpf:
	docker build --target bin --output type=local,dest=bin --provenance false -f build-scripts/Dockerfile.ebpf-bin .

# --- Dev-container shortcuts for HTTPS-via-eBPF work on macOS. ---
dev-build:
	./build-scripts/dev-container.sh build

dev-shell:
	./build-scripts/dev-container.sh shell

dev-down:
	./build-scripts/dev-container.sh down

# macOS-only: generate bpf2go bindings via Docker (not used in CI — CI has
# native bpftool/clang and runs go generate inside the build target above).
generate-ebpf:
	./build-scripts/dev-container.sh run 'set -eu; \
		if [ ! -r /sys/kernel/btf/vmlinux ]; then \
			echo "ERROR: /sys/kernel/btf/vmlinux is unreadable — cannot generate vmlinux.h." >&2; \
			exit 1; \
		fi; \
		bpftool btf dump file /sys/kernel/btf/vmlinux format c > ebpf/programs/vmlinux.h.tmp \
			&& mv ebpf/programs/vmlinux.h.tmp ebpf/programs/vmlinux.h \
			|| { rm -f ebpf/programs/vmlinux.h.tmp; echo "ERROR: failed to generate vmlinux.h from host BTF" >&2; exit 1; }; \
		cd ebpf/loader && go generate -tags insights_bpf ./...'

clean:
	go clean

mock:
	go generate ./rest

test: mock
	go test ./...

# Only the BPF programs carry an SPDX line, and they declare "GPL"; see the script.
check-license-headers:
	build-scripts/check-license-headers.sh

# Third-party licence notices for the eBPF agent and the attach helper, in
# bin/licenses. Fails on a dependency whose licence is unknown or not allowed;
# see the script. Needs go-licenses (go install github.com/google/go-licenses/v2@v2.0.1).
third-party-notices:
	GOOS=linux build-scripts/third-party-notices.sh --tags insights_bpf --bpf bin/licenses . ./cmd/postman-insights-jvm-attach

# eBPF code sits behind the insights_bpf tag, so `make test` never compiles it.
# Run the tagged tests explicitly. Requires a Linux host with the eBPF toolchain
# and generated bpf2go bindings (run `make build` first).
#
# NOTE: some tests in ./ebpf/... load real BPF programs and need CAP_BPF, so this
# target is not expected to pass in an unprivileged container.
#
# -p 1: the Java TLS tests in different packages attach syscall tracepoints that
# see every positional write on the host, so running those packages at the same
# time makes each see the other's frames.
test-ebpf:
	go test -tags insights_bpf -p 1 ./ebpf/...
