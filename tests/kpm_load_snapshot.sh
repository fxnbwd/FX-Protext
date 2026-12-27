#!/bin/sh
# Run the Android collector against plain files and simulated log buffers.
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d /tmp/fx-load.XXXXXX)
trap 'cd "$root" && rm -rf -- "$tmp"' EXIT
cd "$tmp"
if [ -n "${TEST_TOYBOX:-}" ]; then
    for applet in grep sed cut tail; do
        ln -s "$TEST_TOYBOX" "$applet"
    done
    PATH="$tmp:$PATH"
fi
sed -E 's#([ "])/(sys|proc|product|odm|vendor|system)/#\1./\2/#g' "$root/kpm_v73/check-load.sh" >collector.sh
mkdir -p proc product/etc sys/kernel/btf
touch sys/kernel/btf/vmlinux
printf 'ro.product.product.model=PJZ110\nro.serialno=SECRET\n' >product/etc/build.prop
printf 'androidboot.slot_suffix = "_b"\nandroidboot.serialno = "SECRET"\n' >proc/bootconfig
printf 'quiet androidboot.slot=b androidboot.serialno=SECRET\n' >proc/cmdline
uid=0
id() { echo "$uid"; }
uname() { echo 6.6.163-test; }
getenforce() { echo Enforcing; }
getprop() { case "$1" in ro.boot.slot_suffix) echo _b ;; ro.product.model) echo PJZ110 ;; esac; }
dmesg() { printf '%s\n' "$kernel_log"; }
logcat() { printf '%s\n' "$other_log"; }
capture() {
    rc=0
    (set +eu; . ./collector.sh) >report || rc=$?
    if grep -q SECRET report; then echo 'unexpected private data' >&2; exit 1; fi
    return "$rc"
}
expect() {
    grep -Fq "$1" report || { printf 'missing: %s\n' "$1" >&2; exit 1; }
}
other_log=''
kernel_log='[1] [+] KP D load_module_path: /data/SECRET/FX-Protext-v1.0.4-hybrid.kpm
[2] FX-Protext: profile=oneplus13-b selection=auto
[3] FX-Protext: OP13 preflight failed, refusing standard fallback
[4] [+] KP I load_module: [FX-Protext] failed with [SECRET] error: -95, try exit ...
[5] [+] KP I load_module: [SECRET] succeed with [SECRET]
[6] [-] KP E unknown symbol: test_symbol
[7] FX-Protext: unloaded'
capture
expect 'load_log=dmesg'
expect 'loader=FX-Protext step=load_module_path:'
expect 'OP13 preflight failed'
expect 'loader=FX-Protext error=-95'
expect 'loader=unscoped missing_symbol=test_symbol'
expect 'ro.product.product.model=PJZ110'
expect 'androidboot.slot_suffix = "_b"'
expect 'androidboot.slot=b'
expect 'btf_file=readable'
kernel_log='[8] [+] KP D load_module: FX-Protext exist
[9] FX-Protext: metadata read failed: /proc/bootconfig (-22)
[10] FX-Protext: OP13 requires active B slot, detected=a
[11] FX-Protext: conflicting or incomplete device metadata
[12] FX-Protext: built-in BTF missing or incompatible
[13] FX-Protext: incomplete RMT hooks (0x3ffa); rolling back
[14] [+] KP I load_module: [FX-Protext] succeed with [SECRET]'
capture
expect 'result=duplicate'
expect 'metadata read failed: /proc/bootconfig (-22)'
expect 'detected=a'
expect 'conflicting or incomplete'
expect 'built-in BTF missing'
expect 'incomplete RMT hooks'
expect 'result=success'
kernel_log='[15] FX-Protext: invalid load parameters: leave arguments empty for 1.0.5
[16] FX-Protext: paging-init precedes supported initialization
[17] FX-Protext: profile=paths reason=early; enforcing write-intent paths only
[18] FX-Protext: openat2 skipped: no checked user copy
[19] FX-Protext: optional compat hook open unavailable: 1
[20] FX-Protext: loaded version=1.0.5 mode=enforce scope=paths ioctl=off profile=paths hooks=0x2 event=pre-kernel-init'
capture
expect 'leave arguments empty for 1.0.5'
expect 'paging-init precedes'
expect 'profile=paths reason=early'
expect 'openat2 skipped'
expect 'optional compat hook open unavailable'
expect 'loaded version=1.0.5 mode=enforce scope=paths ioctl=off profile=paths hooks=0x2 event=pre-kernel-init'
kernel_log='[21] FX-Protext: loaded version=1.0.6 mode=enforce scope=paths ioctl=off profile=paths hooks=0x2 event=pre-kernel-init rm=exact rm_hooks=0x7
[22] FX-Protext: optional hook rm[221] unavailable: 1
[23] FX-Protext: loaded version=1.0.6 mode=enforce scope=all-block ioctl=on profile=oplus-b hooks=0x7fea event=load-file rm=partial rm_hooks=0xfe
[24] [+] KP I load_module: [FX-Protext] succeed with [SECRET]'
capture
expect 'loaded version=1.0.6 mode=enforce'
expect 'event=pre-kernel-init rm=exact rm_hooks=0x7'
expect 'optional hook rm[221] unavailable'
expect 'event=load-file rm=partial rm_hooks=0xfe'
expect 'result=success'
kernel_log='[9] [-] KP E unknown symbol: other_symbol'
other_log='FX-Protext: hybrid test build requires manual load-file'
capture
expect 'load_log=kernel_logcat'
expect 'requires manual load-file'
other_log=''
capture
expect 'load_log=no_matching_record'
uid=2000
if capture; then exit 1; fi
expect 'error=run_as_root'
echo 'PASS load diagnostics: filtered errors, fallback, model, slot, missing records, non-root'
