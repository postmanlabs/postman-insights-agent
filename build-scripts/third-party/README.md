# Third-party licence texts

Used by `build-scripts/third-party-notices.sh` for components it cannot read from the Go module cache.

- `overrides.tsv`: Go modules whose licence go-licenses cannot identify, as module, licence and licence file relative to the module.
  Both entries carry the short Apache-2.0 notice rather than the full licence text.
- `musl.COPYRIGHT`: musl's `COPYRIGHT` file, from https://git.musl-libc.org/cgit/musl/plain/COPYRIGHT.
- `libpcap.LICENSE`: for libpcap 1.10.7, the version Alpine 3.24 ships and the static release build links.
  It holds libpcap's `LICENSE`, every distinct copyright notice at the top of its source files (`*.c`, `*.h`, `*.y`, `*.l`), and the terms of `ppp.h`, which `gencode.c` includes.
  The Haiku port (MIT) and `missing/strlcpy.c` and `strlcat.c` (ISC) are not built on Linux with musl, so their terms are not included; their copyright lines are.
- `libbpf.LICENSE.BSD-2-Clause`: libbpf's `LICENSE.BSD-2-Clause`, from https://github.com/libbpf/libbpf/blob/master/LICENSE.BSD-2-Clause.
  libbpf is `LGPL-2.1 OR BSD-2-Clause`; the BPF programs use its headers under BSD-2-Clause.

Check these against upstream when the build moves to a new major version of a library.
