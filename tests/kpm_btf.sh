#!/bin/sh
# Only compile objects containing synthetic type information. Never load them.
set -eu
probe=$(realpath -- "$1")
merge=$(realpath -- "$2")
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d "$root/.scratch/kpm-btf.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
cd "$tmp"

run_probe() {
    rc=0
    "$probe" "$1" >report 2>&1 || rc=$?
    if [ "$rc" -ne "$2" ] || ! grep -Fxq "$3" report; then
        printf 'FAIL %s: exit=%s expected=%s, expected line: %s\n' "$1" "$rc" "$2" "$3" >&2
        cat report >&2
        exit 1
    fi
}

fixture() {
    TMPDIR="$tmp" "${BTF_FIXTURE_CC:-gcc}" -O0 -gbtf -funsigned-char -c \
        "-D$1" "$root/tests/kpm_btf_fixture.c" -o "$1.o"
    run_probe "$1.o" "$2" "$3"
    grep -Fxq 'radio_policy=unverified runtime=unverified embedded_boot=unverified' report
}

fixture BASE 0 'layout=match functions=match'
grep -Fxq 'field=file.f_mapping definitions=1 offset=16' report
fixture SHIFTED 0 'layout=match functions=match'
grep -Fxq 'field=file.f_mapping definitions=1 offset=24' report
grep -Fxq 'field=block_device.bd_partno definitions=1 offset=8' report
fixture NO_CANDIDATES 0 'candidate=lookup_bdev definitions=0 result=missing'
fixture BAD_FIELD 1 'field=inode.i_rdev definitions=1 error=member-type'
fixture BAD_SIGN 1 'field=file.f_flags definitions=1 error=member-type'
fixture BAD_POINTEE 1 'field=file.f_inode definitions=1 error=member-type'
fixture BAD_ARRAY 1 'field=partition_meta_info.volname definitions=1 error=member-type'
fixture BAD_BITFIELD 1 'field=block_device.bd_partno definitions=1 error=bitfield-or-unaligned'
fixture MISSING_FIELD 1 'field=block_device.bd_partno definitions=1 error=missing-member'
grep -Fxq 'layout=mismatch functions=match' report
fixture BAD_PROTO 1 'function=security_secid_to_secctx definitions=1 result=argument-type'
fixture BAD_ARITY 1 'function=blkdev_get_no_open definitions=1 result=argument-count'
fixture BAD_RETURN 1 'function=blkdev_write_iter definitions=1 result=return-type'
fixture MISSING_FUNC 1 'function=blkdev_open definitions=0 result=missing'
grep -Fxq 'layout=match functions=mismatch' report

"$merge" BASE.o BASE.o >sample.btf
run_probe sample.btf 0 'field=inode.i_rdev definitions=2 offset=0'
"$merge" BASE.o SHIFTED.o >offset.btf
run_probe offset.btf 1 'field=inode.i_rdev definitions=2 error=conflicting-offset'
"$merge" BASE.o MISSING_FIELD.o >missing.btf
run_probe missing.btf 1 'field=block_device.bd_partno definitions=2 error=missing-member'
"$merge" BASE.o BAD_PROTO.o >proto.btf
run_probe proto.btf 1 'function=security_secid_to_secctx definitions=2 result=argument-type'
head -c 32 sample.btf >short.btf
run_probe short.btf 2 'error=cannot-parse-btf file=short.btf'
run_probe absent.btf 2 'error=cannot-parse-btf file=absent.btf'
echo 'PASS BTF: shifted and duplicate layouts, field and prototype mismatches, ELF and raw input'
