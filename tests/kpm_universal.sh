#!/bin/sh
# Raw BTF to the linked ARM64 KPM; no offset translation or device access.
set -eu
mock=$1
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d "$root/.scratch/universal-test.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
for test in BASE SHIFTED BAD_PROTO BAD_ARITY BAD_RETURN BAD_SIGN BAD_FIELD BAD_ARRAY BAD_BITFIELD BAD_POINTEE MISSING_FIELD MISSING_FUNC; do
    "${BTF_FIXTURE_CC:-gcc}" -O0 -gbtf -funsigned-char -c "-D$test" "$root/tests/kpm_btf_fixture.c" -o "$tmp/sample.o"
    objcopy --dump-section ".BTF=$tmp/sample.btf" "$tmp/sample.o"
    case "$test" in BASE) mode=base ;; SHIFTED) mode=shifted ;; *) mode=reject ;; esac
    printf '%s: ' "$test"
    qemu-aarch64 "$mock" "$mode" <"$tmp/sample.btf"
done
