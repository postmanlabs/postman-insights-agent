# Third-party licence texts

Used by `build-scripts/third-party-notices.sh` for components it cannot read from the Go module cache.

- `overrides.tsv`: Go modules whose licence go-licenses cannot identify, as module, licence and licence file relative to the module.
  Both entries carry the short Apache-2.0 notice rather than the full licence text.
- `musl.COPYRIGHT`: musl's `COPYRIGHT` file, from https://git.musl-libc.org/cgit/musl/plain/COPYRIGHT.
- `libpcap.LICENSE`: libpcap's `LICENSE` file, from https://github.com/the-tcpdump-group/libpcap/blob/master/LICENSE, after the copyright lines of its sources (for example `pcap.c`).
- `libbpf.LICENSE.BSD-2-Clause`: libbpf's `LICENSE.BSD-2-Clause`, from https://github.com/libbpf/libbpf/blob/master/LICENSE.BSD-2-Clause.
  libbpf is `LGPL-2.1 OR BSD-2-Clause`; the BPF programs use its headers under BSD-2-Clause.

Check these against upstream when the build moves to a new major version of a library.
