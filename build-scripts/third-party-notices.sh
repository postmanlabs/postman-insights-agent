#!/usr/bin/env bash
#
# Writes the third-party licence notices for a build of the Insights agent:
#   OUTDIR/THIRD_PARTY_NOTICES       each component's licence text and the
#                                    text of its NOTICE files
#   OUTDIR/third-party-licenses.csv  component, version, licence, source
# MIT and BSD licences ask for their notice in every binary copy, and
# Apache-2.0 for the NOTICE text, so these files ship with the binary.
#
# Usage: build-scripts/third-party-notices.sh [options] OUTDIR PACKAGE...
#   PACKAGE           Go main packages of the binaries, as for go build, run
#                     from the main module's directory. GOOS, GOARCH and
#                     CGO_ENABLED come from the environment, as for go build.
#   --tags TAGS       build tags, as for go build -tags
#   --first-party M   a module of ours, covered by our LICENSE and NOTICE
#                     (repeatable); this repository's module always is
#   --static-c LIBS   C libraries linked statically into the binary, comma
#                     separated, from: musl, libpcap
#   --bpf             the binary embeds BPF programs built with libbpf's headers
#   --jar JAR         the Java agent jar, whose bundled licences are added
#
# Needs go-licenses (go install github.com/google/go-licenses/v2@v2.0.1) on
# PATH, and unzip for --jar. Fails, listing them, on a Go module whose licence
# go-licenses cannot identify and build-scripts/third-party/overrides.tsv does
# not name, and on a licence not in ALLOWED below.
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
static_dir="$repo/build-scripts/third-party"

# Licences we ship today. A new one needs a look (and possibly legal's)
# before it is added here.
ALLOWED="Apache-2.0 MIT BSD-2-Clause BSD-3-Clause ISC MPL-2.0 Unlicense Unicode-DFS-2016"

usage() {
    awk '/^# Usage/ { p = 1 } /^# Needs/ { exit } p' "$0" >&2
    exit 2
}

tags=""
first_party=("github.com/postmanlabs/postman-insights-agent")
static_c=""
bpf=0
jar=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --tags) tags=$2; shift 2 ;;
        --first-party) first_party+=("$2"); shift 2 ;;
        --static-c) static_c=$2; shift 2 ;;
        --bpf) bpf=1; shift ;;
        --jar) jar=$2; shift 2 ;;
        -*) usage ;;
        *) break ;;
    esac
done
[[ $# -ge 2 ]] || usage
mkdir -p "$1"
out=$(cd "$1" && pwd)
shift
packages=("$@")

fail() {
    echo "ERROR: third-party-notices: $*" >&2
    exit 1
}

command -v go-licenses > /dev/null || fail "go-licenses is not on PATH; see the usage in $0"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# The main module is ours too.
first_party+=("$(go list -m)")

# The lists below have one line per licence: name, version, licence, URL,
# files, separated by "|" (a tab would make read merge empty fields).
cat > "$tmp/report.tmpl" <<'EOF'
{{range .}}{{.Name}}|{{.Version}}|{{.LicenseName}}|{{.LicenseURL}}|{{.LicensePath}}
{{end}}
EOF
ignore=()
for m in "${first_party[@]}"; do ignore+=(--ignore "$m"); done
GOFLAGS="${GOFLAGS:-}${tags:+ -tags=$tags}" \
    go-licenses report --template "$tmp/report.tmpl" "${ignore[@]}" "${packages[@]}" \
    2> "$tmp/report.err" > "$tmp/report.list" \
    || { cat "$tmp/report.err" >&2; fail "go-licenses failed"; }

# Modules go-licenses cannot identify: take the licence from overrides.tsv.
# Each line there is: module, licence, licence file relative to the module.
: > "$tmp/go.list"
bad=()
while IFS='|' read -r name version licence url path; do
    [[ -z "$name" ]] && continue
    if [[ "$licence" == Unknown || -z "$path" ]]; then
        override=$(awk -F '\t' -v n="$name" '$1 == n' "$static_dir/overrides.tsv")
        [[ -n "$override" ]] || { bad+=("$name $version: licence not identified; add it to build-scripts/third-party/overrides.tsv"); continue; }
        licence=$(cut -f 2 <<< "$override")
        dir=$(go list -m -f '{{.Dir}}' "$name")
        path="$dir/$(cut -f 3 <<< "$override")"
        url="https://pkg.go.dev/$name@$version"
        [[ -f "$path" ]] || { bad+=("$name: overrides.tsv names $path, which does not exist"); continue; }
    fi
    for l in ${licence//,/ }; do
        [[ " $ALLOWED " == *" $l "* ]] || bad+=("$name $version: licence $l is not allowed; see ALLOWED in $0")
    done
    printf '%s|%s|%s|%s|%s\n' "$name" "$version" "$licence" "$url" "$path" >> "$tmp/go.list"
done < "$tmp/report.list"
if [[ ${#bad[@]} -gt 0 ]]; then
    printf '%s\n' "${bad[@]}" >&2
    fail "${#bad[@]} Go module(s) need a look"
fi

# go-licenses gives a licence file that holds two licences (sigs.k8s.io/yaml:
# MIT and BSD-3-Clause) as two lines; make them one entry.
awk -F '|' '{
    k = $1 "|" $2 "|" $4 "|" $5
    if (!(k in lic)) { order[n++] = k; lic[k] = $3 } else { lic[k] = lic[k] ", " $3 }
} END {
    for (i = 0; i < n; i++) { split(order[i], f, "|"); print f[1] "|" f[2] "|" lic[order[i]] "|" f[3] "|" f[4] }
}' "$tmp/go.list" > "$tmp/go.merged" && mv "$tmp/go.merged" "$tmp/go.list"

# Components that are not Go modules. add_other NAME VERSION LICENCE URL
# FILE...; the files are joined with the unit separator (US), which no path
# holds, so a path with spaces stays one file.
US=$'\x1f'
: > "$tmp/other.list"
add_other() {
    local name=$1 version=$2 licence=$3 url=$4 f files=""
    shift 4
    for f in "$@"; do
        [[ -f "$f" ]] || fail "$name: missing $f"
        files+="${files:+$US}$f"
    done
    printf '%s|%s|%s|%s|%s\n' "$name" "$version" "$licence" "$url" "$files" >> "$tmp/other.list"
}

# Some Go packagings (Homebrew) keep the licence next to GOROOT, not in it.
goroot=$(go env GOROOT)
go_license=""
for f in "$goroot/LICENSE" "$goroot/../LICENSE"; do
    [[ -f "$f" ]] && { go_license=$f; break; }
done
[[ -n "$go_license" ]] || fail "no LICENSE in or next to GOROOT $goroot"
add_other "Go standard library" "$(go env GOVERSION)" BSD-3-Clause "https://go.dev/LICENSE" "$go_license"

for lib in ${static_c//,/ }; do
    case "$lib" in
        musl) add_other musl "" MIT "https://musl.libc.org" "$static_dir/musl.COPYRIGHT" ;;
        libpcap) add_other libpcap "" BSD-3-Clause "https://www.tcpdump.org" "$static_dir/libpcap.LICENSE" ;;
        *) fail "--static-c: unknown library $lib" ;;
    esac
done

if [[ "$bpf" -eq 1 ]]; then
    add_other "libbpf (BPF headers)" "" "LGPL-2.1-only OR BSD-2-Clause, used under BSD-2-Clause" \
        "https://github.com/libbpf/libbpf" "$static_dir/libbpf.LICENSE.BSD-2-Clause"
fi

if [[ -n "$jar" ]]; then
    command -v unzip > /dev/null || fail "--jar needs unzip"
    mkdir -p "$tmp/jar"
    unzip -q "$jar" 'META-INF/licenses/byte-buddy/*' -d "$tmp/jar"
    bb="$tmp/jar/META-INF/licenses/byte-buddy"
    bb_version=$(sed -n 's/.*"net\.bytebuddy:byte-buddy:\([^"]*\)".*/\1/p' "$repo/java-agent/build.gradle.kts")
    [[ -f "$bb/LICENSE" && -n "$bb_version" ]] || fail "$jar has no Byte Buddy licence, or its version is not in java-agent/build.gradle.kts"
    add_other "Byte Buddy (in the Java agent jar)" "$bb_version" Apache-2.0 \
        "https://github.com/raphw/byte-buddy" "$bb/LICENSE" "$bb/NOTICE"
    asm=$(find "$bb" -type f -iname '*asm*' | head -n 1)
    [[ -n "$asm" ]] || fail "$jar has no ASM licence under META-INF/licenses/byte-buddy/"
    add_other "ASM (bundled by Byte Buddy)" "" BSD-3-Clause "https://asm.ow2.io" "$asm"
fi

# The CSV: Go modules sorted by name, then the others in the order above.
{
    echo "component,version,license,source"
    sort -f -t '|' -k 1,1 "$tmp/go.list" | cat - "$tmp/other.list" |
        awk -F '|' '{ for (i = 1; i <= 4; i++) { gsub(/"/, "\"\"", $i); printf "%s\"%s\"", (i > 1 ? "," : ""), $i } print "" }'
} > "$out/third-party-licenses.csv"

# The notices: a header per component, its licence file, then any NOTICE
# file next to the licence file. A text already given in full (many modules
# carry the same Apache-2.0 text) is given once, and referred to after that.
rule=$(printf '%.0s-' {1..79})
: > "$tmp/seen"
{
    cat <<EOF
Third-party software in the Postman Insights Agent

The Postman Insights Agent includes the third-party software below. Each
entry gives the component, its version, its licence and where to get its
source, then the licence text and any NOTICE text the component carries.
third-party-licenses.csv lists the same components. A licence or notice
text that is identical to one given in full above is not repeated; the entry
names the component whose entry has it.

The Postman Insights Agent's own licence and notices are in LICENSE and NOTICE.
EOF
    entry() {
        local name=$1 version=$2 licence=$3 url=$4 f sum first
        shift 4
        printf '\n%s\n%s%s\nLicense: %s\nSource: %s\n%s\n' \
            "$rule" "$name" "${version:+ $version}" "$licence" "$url" "$rule"
        for f in "$@"; do
            printf '\n'
            sum=$(cksum < "$f")
            first=$(awk -v s="$sum" -F '|' '$1 == s { print $2; exit }' "$tmp/seen")
            if [[ -n "$first" ]]; then
                printf '[Same text as %s, under %s above.]\n' "$(basename "$f")" "$first"
            else
                printf '%s|%s\n' "$sum" "$name" >> "$tmp/seen"
                cat "$f"
            fi
        done
    }
    # A Go module: its licence file, then the NOTICE files next to it.
    sort -f -t '|' -k 1,1 "$tmp/go.list" |
        while IFS='|' read -r name version licence url path; do
            notices=()
            for n in "$(dirname "$path")"/NOTICE*; do
                [[ -f "$n" ]] && notices+=("$n")
            done
            entry "$name" "$version" "$licence" "$url" "$path" ${notices[@]+"${notices[@]}"}
        done
    # The others: their files, in order.
    while IFS='|' read -r name version licence url files; do
        IFS=$US read -r -a paths <<< "$files"
        entry "$name" "$version" "$licence" "$url" "${paths[@]}"
    done < "$tmp/other.list"
} > "$out/THIRD_PARTY_NOTICES"

echo "third-party-notices: $(($(wc -l < "$out/third-party-licenses.csv") - 1)) components in $out"
