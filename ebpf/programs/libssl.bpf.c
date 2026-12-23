// SPDX-License-Identifier: Apache-2.0
// Copyright The OpenTelemetry Authors
//
// Derived from bpf/generictracer/libssl.c of OpenTelemetry eBPF
// Instrumentation (https://github.com/open-telemetry/opentelemetry-ebpf-instrumentation),
// licensed under the Apache License, Version 2.0. Modified by Postman, Inc.:
// simplified as described below, with its own SSL-to-fd tracking
// (SSL_set_fd), a per-process rate cap and a pid filter. See the NOTICE file
// at the root of this repository.
//
// libssl uprobes - Phase 1 of HTTPS capture for the Postman Insights Agent.
//
// Architecture (mirrors OBI bpf/generictracer/libssl.c, simplified):
//
//   uprobe  SSL_read(SSL*, void* buf, int num)
//     └─► stash (buf, ssl) in active_ssl_read_args[pid_tid]
//
//   uretprobe SSL_read(int ret)              ret = bytes decrypted (or <0)
//     └─► look up args, read min(ret, max_capture_bytes) bytes from buf,
//         emit ssl_event{direction=INGRESS} into ringbuf
//
//   Symmetric for SSL_write / SSL_read_ex / SSL_write_ex.
//
// We intentionally do NOT replicate OBI's full connection-tracking machinery
// (ssl_to_conn, pid_tid_to_conn, etc.) at this phase. Correlation of bytes
// into HTTP requests/responses happens in userspace via the existing
// akinet.HTTPRequestParser / akinet.HTTPResponseParser fed with the raw
// byte streams keyed by (pid, ssl_ctx, direction).
//
// Compilation:
//   clang -O2 -g -target bpf -D__TARGET_ARCH_x86 \
//         -I$(LIBBPF_HDRS) -c libssl.bpf.c -o libssl.bpf.o
//
// In our build we use cilium/ebpf's bpf2go to do this and generate Go
// bindings. See ebpf/loader/loader.go.

//go:build ignore

#include "vmlinux.h"                      // BTF-generated kernel types
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#include "event.h"
#include "common.h"

// libbpf < 1.3 (Debian bookworm ships 1.1) lacks BPF_UPROBE / BPF_URETPROBE.
// They are documented aliases for BPF_KPROBE / BPF_KRETPROBE — uprobes use the
// same struct pt_regs * context. Define the aliases if absent so the source
// compiles on older libbpf and is still readable.
#ifndef BPF_UPROBE
#define BPF_UPROBE(name, args...)    BPF_KPROBE(name, ##args)
#endif
#ifndef BPF_URETPROBE
#define BPF_URETPROBE(name, args...) BPF_KRETPROBE(name, ##args)
#endif

char LICENSE[] SEC("license") = "GPL";    // required for some BPF helpers

// -----------------------------------------------------------------------------
// Maps
// -----------------------------------------------------------------------------

// Per-thread args stash: entry uprobe writes, exit uretprobe reads.
// Key:  pid_tgid (kernel-style 64-bit thread identifier)
// Value: pointer to plaintext buffer + SSL* + length pointer (for *_ex variants)
struct ssl_args_t {
    __u64 buf;                            // user-space pointer to plaintext
    __u64 ssl;                            // SSL* — opaque connection id
    __u64 len_ptr;                        // for SSL_{read,write}_ex: pointer
                                          // to size_t output param
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);                   // pid_tgid
    __type(value, struct ssl_args_t);
} active_ssl_read_args SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);
    __type(value, struct ssl_args_t);
} active_ssl_write_args SEC(".maps");

// PID allowlist, consulted only when enforce_pid_allowlist is 1. Nothing
// fills it today and every caller loads with enforce_pid_allowlist 0: the
// uprobes are attached per PID, which decides what is traced.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);                   // tgid
    __type(value, __u8);                  // sentinel
} target_pids SEC(".maps");

// ssl_ctx → fd mapping. Populated by the SSL_set_fd uprobe (and the BIO_set_fd
// uprobe for OpenSSL programs that use BIOs directly). Looked up at
// emit_event time so the userspace adapter has the fd needed to resolve
// the 4-tuple via /proc/<pid>/net/tcp.
//
// Keyed by a (pid_tgid_lo32, ssl_ctx) compound — SSL* pointers can collide
// across processes. We pack as a 16-byte key.
struct ssl_fd_key {
    __u32 tgid;
    __u32 _pad;
    __u64 ssl;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32768);
    __type(key, struct ssl_fd_key);
    __type(value, __s32);                 // fd
} ssl_ctx_to_fd SEC(".maps");

static __always_inline __s32 lookup_fd(__u32 tgid, __u64 ssl_ctx) {
    struct ssl_fd_key k = { .tgid = tgid, .ssl = ssl_ctx };
    __s32 *fd = bpf_map_lookup_elem(&ssl_ctx_to_fd, &k);
    if (fd) return *fd;
    return -1;
}

// Telemetry counters. Single-element per-CPU arrays so increments are
// lock-free; userspace sums across CPUs when reading. Indices:
//   0 = events emitted (ringbuf submits)
//   1 = events dropped due to ringbuf-reserve failure (ringbuf full)
//   2 = events dropped due to probe_read_user failure
//   3 = bytes captured (sum of len_captured across submitted events)
//   4 = events dropped by per-PID rate cap (sampling layer 2)
//   5 = SSL_set_fd uprobe firings (diagnostic)
//   6 = events emitted with fd != -1 (i.e. fd resolution worked)
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 7);
    __type(key, __u32);
    __type(value, __u64);
} counters SEC(".maps");

static __always_inline void counter_inc(__u32 idx, __u64 by) {
    __u64 *v = bpf_map_lookup_elem(&counters, &idx);
    if (v) {
        *v += by;  // per-CPU array; no atomic needed
    }
}

// Per-PID rate-cap token bucket (sampling layer 2; "Limits and sampling" in
// docs/https-capture-design.md).
// Userspace refills tokens periodically; the BPF probe decrements one token
// per event and drops the event when the bucket is empty.
//
//   Key:   tgid (__u32)
//   Value: bucket { tokens, _pad }
//
// The take is a plain read of the count, then an atomic decrement whose
// result is unused (see rate_take). If a PID isn't in the map (e.g. wasn't
// refilled yet), default to "unlimited" - favours availability over
// strictness.
struct rate_bucket {
    __s64 tokens;                         // signed, see rate_take
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);                   // tgid
    __type(value, struct rate_bucket);
} pid_rate_buckets SEC(".maps");

static __always_inline int rate_take(__u32 tgid) {
    if (rate_cap_per_sec == 0) {
        return 1;  // disabled — always allow
    }
    struct rate_bucket *b = bpf_map_lookup_elem(&pid_rate_buckets, &tgid);
    if (!b) {
        return 1;  // unknown PID — don't drop; let userspace catch up
    }
    // At zero or less the bucket is empty: reject. Otherwise take a token
    // with an atomic add whose result is unused. That compiles to the plain
    // atomic add every kernel and JIT supports; a fetching atomic (one that
    // returns the old value) needs 5.12 on x86_64 and about 5.18 on arm64.
    // CPUs racing on the last token can each take one, so the cap is
    // approximate by at most the number of CPUs per refill. tokens is
    // signed, so the count then dips below zero and never wraps around to
    // "full".
    if (*(volatile __s64 *)&b->tokens <= 0) {
        return 0;
    }
    __sync_fetch_and_add(&b->tokens, -1);
    return 1;
}

// Set from userspace at load time. Lives in .rodata (read-only after load).
// 0 = trace every PID the uprobes are attached to; 1 = only PIDs in target_pids.
volatile const __u32 enforce_pid_allowlist = 0;

// -----------------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------------

static __always_inline int pid_allowed(__u32 tgid) {
    if (!enforce_pid_allowlist) {
        return 1;
    }
    return bpf_map_lookup_elem(&target_pids, &tgid) != NULL;
}

// Copy up to `len` bytes from `user_buf` into a freshly-reserved ringbuf
// event and submit it. Returns 0 on success, -1 on failure.
//
// NOTE on the verifier: `to_copy` derives from the uretprobe return value,
// whose upper 32 bits are undefined, so the verifier initially tracks it as
// smin=INT64_MIN. We (1) zero-extend with `& 0xffffffff` to force smin=0, then
// (2) clamp to the compile-time array bound so the bounded read verifies.
// This is NOT the old truncating `& (MAX_EVENT_PAYLOAD-1)` mask (4096 & 4095 -> 0
// at the boundary); `& 0xffffffff` never alters the value.
static __always_inline int emit_event(
        __u64 pid_tgid,
        __u64 ssl_ctx,
        const void *user_buf,
        __u32 reported_len,
        __u8 direction) {
    if (!user_buf || reported_len == 0) {
        return -1;
    }

    // Sampling layer 2: per-PID rate cap. Checked AFTER cheaper rejections
    // (zero-length, nil buf) so the common refusal path stays free.
    if (!rate_take(pid_tgid >> 32)) {
        counter_inc(4, 1);
        return -1;
    }

    struct ssl_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        counter_inc(1, 1);  // ringbuf full — dropped
        return -1;
    }

    // Zero-extend: the uretprobe return (int ret) has undefined upper 32 bits,
    // so the verifier tracks smin=INT64_MIN. Using __u64 with & 0xffffffffULL
    // forces the compiler to emit the AND instruction (it's not a no-op on a
    // 64-bit value), so the verifier sees var_off=(0x0; 0xffffffff) -> smin=0.
    // A plain __u32 cast + `& 0xffffffff` is a no-op and gets optimized away.
    __u64 to_copy = (__u64)reported_len & 0xffffffffULL;
    if (to_copy > max_capture_bytes) {
        to_copy = max_capture_bytes;
    }
    // Clamp to the compile-time array bound (verifier proof via conditional).
    if (to_copy > MAX_EVENT_PAYLOAD) {
        to_copy = MAX_EVENT_PAYLOAD;
    }

    e->ts_ns        = bpf_ktime_get_ns();
    e->pid          = pid_tgid >> 32;
    e->tid          = (__u32)pid_tgid;
    e->ssl_ctx      = ssl_ctx;
    e->len_total    = reported_len;
    e->len_captured = to_copy;
    e->fd           = lookup_fd(pid_tgid >> 32, ssl_ctx);
    if (e->fd >= 0) counter_inc(6, 1);
    e->direction    = direction;
    e->kind         = EVENT_KIND_DATA;
    __builtin_memset(e->_pad, 0, sizeof(e->_pad));

    // Routing key for the NodeCollector (see current_netns in common.h).
    e->netns = current_netns();
    // Resolved from fd in userspace instead.
    __builtin_memset(&e->tuple, 0, sizeof(e->tuple));

    if (bpf_probe_read_user(e->payload, to_copy, user_buf) != 0) {
        bpf_ringbuf_discard(e, 0);
        counter_inc(2, 1);  // probe_read_user failed (target VMA gone, etc.)
        return -1;
    }

    bpf_ringbuf_submit(e, 0);
    counter_inc(0, 1);          // emitted
    counter_inc(3, to_copy);    // bytes
    return 0;
}

// -----------------------------------------------------------------------------
// SSL_set_fd — binds an SSL* to a socket fd. Populates ssl_ctx_to_fd.
// -----------------------------------------------------------------------------
// int SSL_set_fd(SSL *s, int fd);
//
SEC("uprobe/SSL_set_fd")
int BPF_UPROBE(uprobe_ssl_set_fd, void *ssl, int fd) {
    __u64 id = bpf_get_current_pid_tgid();
    __u32 tgid = id >> 32;
    if (!pid_allowed(tgid)) return 0;

    counter_inc(5, 1);
    struct ssl_fd_key k = { .tgid = tgid, .ssl = (__u64)ssl };
    __s32 v = fd;
    bpf_map_update_elem(&ssl_ctx_to_fd, &k, &v, BPF_ANY);
    return 0;
}

// SSL_free — connection torn down; drop the fd mapping.
SEC("uprobe/SSL_free")
int BPF_UPROBE(uprobe_ssl_free, void *ssl) {
    __u64 id = bpf_get_current_pid_tgid();
    __u32 tgid = id >> 32;
    struct ssl_fd_key k = { .tgid = tgid, .ssl = (__u64)ssl };
    bpf_map_delete_elem(&ssl_ctx_to_fd, &k);
    return 0;
}

// SSL_new — a new connection's SSL*. Userspace keys a connection's parser
// state by (pid, SSL*), and servers such as nginx get a freed SSL*'s address
// back for the next connection, which must not inherit the last one's state
// (an HTTP/1.1 connection fed to the previous connection's HTTP/2 decoder is
// lost whole). SSL_new, not SSL_free, marks the boundary: SSL_free only
// destroys the object when its last reference goes (SSL_up_ref), while an
// address can only come back from SSL_new. Not rate-capped: it is one small
// event per connection, and a dropped one leaves the old state behind until
// the adapter's idle timeout.
// SSL *SSL_new(SSL_CTX *ctx);
SEC("uretprobe/SSL_new")
int BPF_URETPROBE(uretprobe_ssl_new, void *ssl) {
    __u64 id = bpf_get_current_pid_tgid();
    __u32 tgid = id >> 32;
    if (!ssl || !pid_allowed(tgid)) return 0;

    struct control_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        counter_inc(1, 1);  // ringbuf full — dropped
        return 0;
    }
    e->ts_ns        = bpf_ktime_get_ns();
    e->pid          = tgid;
    e->tid          = (__u32)id;
    e->ssl_ctx      = (__u64)ssl;
    e->len_total    = 0;
    e->len_captured = 0;
    e->fd           = -1;
    e->direction    = DIR_EGRESS;         // unused for control events
    e->kind         = EVENT_KIND_SSL_NEW;
    __builtin_memset(e->_pad, 0, sizeof(e->_pad));
    e->netns        = current_netns();
    __builtin_memset(&e->tuple, 0, sizeof(e->tuple));
    bpf_ringbuf_submit(e, 0);
    return 0;
}

// -----------------------------------------------------------------------------
// SSL_read
// -----------------------------------------------------------------------------
// int SSL_read(SSL *ssl, void *buf, int num);
//
SEC("uprobe/SSL_read")
int BPF_UPROBE(uprobe_ssl_read, void *ssl, const void *buf, int num) {
    (void)num;
    __u64 id = bpf_get_current_pid_tgid();
    __u32 tgid = id >> 32;
    if (!pid_allowed(tgid)) return 0;

    struct ssl_args_t args = {
        .buf     = (__u64)buf,
        .ssl     = (__u64)ssl,
        .len_ptr = 0,
    };
    bpf_map_update_elem(&active_ssl_read_args, &id, &args, BPF_ANY);
    return 0;
}

SEC("uretprobe/SSL_read")
int BPF_URETPROBE(uretprobe_ssl_read, int ret) {
    __u64 id = bpf_get_current_pid_tgid();
    if (!pid_allowed(id >> 32)) return 0;

    struct ssl_args_t *args = bpf_map_lookup_elem(&active_ssl_read_args, &id);
    if (!args || ret <= 0) {
        bpf_map_delete_elem(&active_ssl_read_args, &id);
        return 0;
    }

    emit_event(id, args->ssl, (const void *)args->buf, (__u32)(ret & 0xffffffffU), DIR_INGRESS);
    bpf_map_delete_elem(&active_ssl_read_args, &id);
    return 0;
}

// -----------------------------------------------------------------------------
// SSL_read_ex
// -----------------------------------------------------------------------------
// int SSL_read_ex(SSL *ssl, void *buf, size_t num, size_t *readbytes);
//
SEC("uprobe/SSL_read_ex")
int BPF_UPROBE(uprobe_ssl_read_ex,
               void *ssl,
               const void *buf,
               size_t num,
               size_t *readbytes) {
    (void)num;
    __u64 id = bpf_get_current_pid_tgid();
    if (!pid_allowed(id >> 32)) return 0;

    struct ssl_args_t args = {
        .buf     = (__u64)buf,
        .ssl     = (__u64)ssl,
        .len_ptr = (__u64)readbytes,
    };
    bpf_map_update_elem(&active_ssl_read_args, &id, &args, BPF_ANY);
    return 0;
}

SEC("uretprobe/SSL_read_ex")
int BPF_URETPROBE(uretprobe_ssl_read_ex, int ret) {
    __u64 id = bpf_get_current_pid_tgid();
    if (!pid_allowed(id >> 32)) return 0;

    struct ssl_args_t *args = bpf_map_lookup_elem(&active_ssl_read_args, &id);
    if (!args || ret != 1) {                      // SSL_read_ex returns 1 on success
        bpf_map_delete_elem(&active_ssl_read_args, &id);
        return 0;
    }

    size_t read_len = 0;
    bpf_probe_read_user(&read_len, sizeof(read_len), (void *)args->len_ptr);

    emit_event(id, args->ssl, (const void *)args->buf, (__u32)read_len, DIR_INGRESS);
    bpf_map_delete_elem(&active_ssl_read_args, &id);
    return 0;
}

// -----------------------------------------------------------------------------
// SSL_write
// -----------------------------------------------------------------------------
// int SSL_write(SSL *ssl, const void *buf, int num);
//
// Note: for write we capture the buffer on entry (before encryption); the
// return value confirms how many bytes were actually consumed.
//
SEC("uprobe/SSL_write")
int BPF_UPROBE(uprobe_ssl_write, void *ssl, const void *buf, int num) {
    __u64 id = bpf_get_current_pid_tgid();
    if (!pid_allowed(id >> 32)) return 0;

    struct ssl_args_t args = {
        .buf     = (__u64)buf,
        .ssl     = (__u64)ssl,
        .len_ptr = (__u64)num,                     // stash num (not a pointer)
    };
    bpf_map_update_elem(&active_ssl_write_args, &id, &args, BPF_ANY);
    return 0;
}

SEC("uretprobe/SSL_write")
int BPF_URETPROBE(uretprobe_ssl_write, int ret) {
    __u64 id = bpf_get_current_pid_tgid();
    if (!pid_allowed(id >> 32)) return 0;

    struct ssl_args_t *args = bpf_map_lookup_elem(&active_ssl_write_args, &id);
    if (!args || ret <= 0) {
        bpf_map_delete_elem(&active_ssl_write_args, &id);
        return 0;
    }

    emit_event(id, args->ssl, (const void *)args->buf, (__u32)(ret & 0xffffffffU), DIR_EGRESS);
    bpf_map_delete_elem(&active_ssl_write_args, &id);
    return 0;
}

// -----------------------------------------------------------------------------
// SSL_write_ex
// -----------------------------------------------------------------------------
// int SSL_write_ex(SSL *ssl, const void *buf, size_t num, size_t *written);
//
SEC("uprobe/SSL_write_ex")
int BPF_UPROBE(uprobe_ssl_write_ex,
               void *ssl,
               const void *buf,
               size_t num,
               size_t *written) {
    (void)num;
    __u64 id = bpf_get_current_pid_tgid();
    if (!pid_allowed(id >> 32)) return 0;

    struct ssl_args_t args = {
        .buf     = (__u64)buf,
        .ssl     = (__u64)ssl,
        .len_ptr = (__u64)written,
    };
    bpf_map_update_elem(&active_ssl_write_args, &id, &args, BPF_ANY);
    return 0;
}

SEC("uretprobe/SSL_write_ex")
int BPF_URETPROBE(uretprobe_ssl_write_ex, int ret) {
    __u64 id = bpf_get_current_pid_tgid();
    if (!pid_allowed(id >> 32)) return 0;

    struct ssl_args_t *args = bpf_map_lookup_elem(&active_ssl_write_args, &id);
    if (!args || ret != 1) {
        bpf_map_delete_elem(&active_ssl_write_args, &id);
        return 0;
    }

    size_t written = 0;
    bpf_probe_read_user(&written, sizeof(written), (void *)args->len_ptr);

    emit_event(id, args->ssl, (const void *)args->buf, (__u32)written, DIR_EGRESS);
    bpf_map_delete_elem(&active_ssl_write_args, &id);
    return 0;
}
