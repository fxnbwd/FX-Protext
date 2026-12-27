#!/bin/sh
# Optional regression on real, locally supplied BTF. Never download or load it.
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
probe="$root/.scratch/kpm-btf-probe"
if [ "$#" -eq 0 ] || [ ! -x "$probe" ]; then
    echo 'Build with make -C kpm_v73 btf-probe, then run: sh tests/kpm_btf_matrix.sh BTF [BTF ...]' >&2
    exit 2
fi

check_sample() {
    sample=$1
    rc=0
    report=$("$probe" "$sample") || rc=$?
    case "$rc" in 0|1) ;; *) return 2 ;; esac
    digest=$(sha256sum < "$sample") || return 2
    # Hashes select test expectations only; the probe has already run.
    case "${digest%% *}" in
        5d1b64bae8886c0a038b034327eb9dfb4c06cadf14db321e969ba8af76609bd7)
            set -- phone-6.6.163 match match 3 88 49 ;;
        aea32a95ab5cc453543949e379cc03eba9129b76afd2eabf8d77071a5e815f54)
            set -- gki-5.15 match mismatch 1 64 1000 ;;
        f0970b57d19b8e2317c0828b2281db63f8c8846ade992a89f620876e08b2d5cf)
            set -- gki-6.1 match match 1 64 1008 ;;
        8208279d710aeba474d201a39015163d54cfb0c4b938cd707c64cd1ffee3c313)
            set -- gki-6.6 match match 2 88 49 ;;
        8ee98167c284d0674d859ab7733067e3138cf5824f135082a43510825273edb4)
            set -- gki-6.12 mismatch match 1 48 missing ;;
        b7699f9e49a1a780b790e54ef454e69b8e97e7e1c8950881880e90c2f5ad9a11)
            set -- wsl-6.18 mismatch mismatch 1 40 missing ;;
        *)
            printf 'UNBASELINED %s\n%s\n' "$sample" "$report"
            return "$rc" ;;
    esac
    expected_rc=1
    if [ "$2:$3" = match:match ]; then expected_rc=0; fi
    part="offset=$6"
    if [ "$6" = missing ]; then part=error=missing-member; fi
    [ "$rc" -eq "$expected_rc" ] || return 1
    for line in "layout=$2 functions=$3" \
                "field=file.f_flags definitions=$4 offset=$5" \
                "field=block_device.bd_partno definitions=$4 $part" \
                'radio_policy=unverified runtime=unverified embedded_boot=unverified'; do
        if ! printf '%s\n' "$report" | grep -Fxq "$line"; then
            printf 'Expected: %s\nGot:\n%s\n' "$line" "$report" >&2
            return 1
        fi
    done
    printf 'PASS regression: %s layout=%s functions=%s\n' "$1" "$2" "$3"
}

status=0
for file in "$@"; do
    if check_sample "$file"; then continue; else error=$?; fi
    printf 'FAILED %s (code %s)\n' "$file" "$error" >&2
    if [ "$error" -gt "$status" ]; then status=$error; fi
done
exit "$status"
