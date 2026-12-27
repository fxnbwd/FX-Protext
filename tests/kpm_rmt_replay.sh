#!/bin/sh
# Exercise the same ARM64 userspace mock with different BTF field layouts.
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
probe="$root/.scratch/kpm-btf-probe"
mock="$root/.scratch/FX-Protext-rmt.kpm.smoke"
if [ ! -x "$probe" ] || [ ! -f "$mock" ] || [ $(( $# % 2 )) -ne 0 ]; then
    echo 'Build with make -C kpm_v73 check-replay, then run: sh tests/kpm_rmt_replay.sh [gki-6.1 BTF] [gki-6.6 BTF]' >&2
    exit 2
fi
tmp=$(mktemp -d "$root/.scratch/rmt-replay.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT

replay() {
    printf 'Checking %s against %s\n' "$2" "$1"
    # A complete layout alone is insufficient: require the function checks too.
    "$probe" "$2" >"$tmp/report" || { cat "$tmp/report" >&2; return 1; }
    grep -Fxq 'layout=match functions=match' "$tmp/report" || return 1
    set -- "$1"
    while read -r field definitions offset extra; do
        case "$field" in field=*) ;; *) continue ;; esac
        case "$definitions:$offset:$extra" in definitions=*:offset=*:) ;; *) return 1 ;; esac
        set -- "$@" "${field#field=}" "${offset#offset=}"
    done <"$tmp/report"
    qemu-aarch64 "$mock" "$@"
}

if [ "$#" -eq 0 ]; then
    for variant in BASE SHIFTED BAD_PROTO; do
        "${BTF_FIXTURE_CC:-gcc}" -O0 -gbtf -funsigned-char -c "-D$variant" \
            "$root/tests/kpm_btf_fixture.c" -o "$tmp/$variant.o"
    done
    replay base "$tmp/BASE.o"
    replay shifted "$tmp/SHIFTED.o"
    rc=0
    replay base "$tmp/SHIFTED.o" >"$tmp/mismatch" || rc=$?
    [ "$rc" = 2 ] && grep -q '^fixture mismatch:' "$tmp/mismatch" || exit 1
    rc=0
    replay base "$tmp/BAD_PROTO.o" >"$tmp/rejected" 2>&1 || rc=$?
    [ "$rc" = 1 ] && grep -Fxq 'layout=match functions=mismatch' "$tmp/rejected" || exit 1
    echo 'PASS replay controls: wrong fixture and incompatible function rejected'
fi

while [ "$#" -gt 0 ]; do
    case "$1" in gki-6.1|gki-6.6) ;; *) echo "Unknown fixture: $1" >&2; exit 2 ;; esac
    replay "$1" "$2"
    shift 2
done
