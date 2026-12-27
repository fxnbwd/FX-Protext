#!/bin/sh
# Exercise the Android snapshot against regular files only. No root or device.
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d /tmp/fx-rmt-snapshot.XXXXXX)
trap 'cd "$root" && rm -rf -- "$tmp"' EXIT
cd "$tmp"
sed -E -e 's#([ "])/(sys|proc|dev)/#\1./\2/#g' \
    -e 's/\[ -b /[ -f /g' "$root/kpm_v73/check-rmt.sh" >snapshot.sh
mkdir -p dev/block/by-name dev/block/bootdevice/by-name sys/kernel/btf \
    proc/17/attr proc/17/fd proc/17/fdinfo
touch sys/kernel/btf/vmlinux
efs=u:object_r:vendor_modem_efs_partition_device:s0
custom=u:object_r:vendor_custom_ab_block_device:s0
service=u:r:vendor_rmt_storage:s0
suffix=_b
slot=b
visible=yes

id() { echo 0; }
getenforce() { echo Enforcing; }
uname() { echo 6.6.163-test; }
pidof() { [ "$1" = rmt_storage ] && [ "$visible" = yes ] && echo 17; }
getprop() {
    case "$1" in
        ro.boot.slot_suffix) echo "$suffix" ;;
        ro.boot.slot) echo "$slot" ;;
    esac
}
stat() {
    [ "$1" = -L ] && [ "$2" = -c ] || return 1
    target=$(readlink -f "$4") || return 1
    case "$target" in "$tmp"/dev/block/*) ;; *) return 1 ;; esac
    read -r hexdev ino context < "$target" || return 1
    case "$3" in
        '%t:%T') echo "$hexdev" ;;
        '%d:%i') echo "1:$ino" ;;
        '%d:%i %C') echo "1:$ino $context" ;;
        *) return 1 ;;
    esac
}
device() {
    printf '8:%x %d %s\n' "$2" "$2" "$3" >"dev/block/n$2"
    ln -s "../n$2" "dev/block/by-name/$1"
    mkdir -p "sys/dev/block/8:$2"
    printf 'PARTNAME=%s\n' "$1" >"sys/dev/block/8:$2/uevent"
    echo 10 >"sys/dev/block/8:$2/partition"
}
snapshot() {
    (set +eu; . ./snapshot.sh) >report
    expect 'reference_slot=_b radio_policy=unverified embedded_boot=unverified'
}
expect() {
    grep -Fq "$1" report || { printf 'missing: %s\n' "$1" >&2; cat report >&2; exit 1; }
}
review() {
    rc=0
    python3 "$root/kpm_v73/review_rmt.py" >summary || rc=$?
    if [ "$rc" != "$1" ] || ! grep -Fq "$2" summary; then
        printf 'review exit=%s, expected %s: %s\n' "$rc" "$1" "$2" >&2
        cat summary >&2
        exit 1
    fi
    grep -Fxq 'radio_policy=unverified runtime=unverified embedded_boot=unverified' summary
}

device modemst1 90 "$efs"
device oplusstanvbk_a 88 "$custom"
device oplusstanvbk_b 89 "$custom"
ln -s ../../n90 dev/block/bootdevice/by-name/modemst1
printf '%s\000' "$service" >proc/17/attr/current
printf 'Uid:\t1000\t9999\t1000\t1000\n' >proc/17/status
ln -s ../../../dev/block/n90 proc/17/fd/5
printf 'flags:\t04410002\n' >proc/17/fdinfo/5
snapshot
expect 'kernel=6.6.163 selinux=Enforcing slot=_b'
expect 'btf=readable'
expect "domain=$service euid=9999 domain_match=yes"
expect "candidate=modemst1 dev=8:90 partname_match=yes partition=10 slot_match=na context=$efs context_match=yes"
[ "$(grep -c '^candidate=modemst1 ' report)" = 1 ]
expect "rmt_storage dev=8:90 access=read-write partition_name=modemst1 context=$efs context_match=yes"
expect "slot_match=no context=$custom context_match=not-listed"
expect "slot_match=yes context=$custom context_match=yes"
expect 'unmatched_block_fds=0'
review 1 'issue=missing_fd:modemst2' <report

# Same device number, different inode. Never inherit the alias's label.
printf '8:5a 200 %s\n' "$custom" >dev/block/other
ln -s ../../../dev/block/other proc/17/fd/6
printf 'flags:\t01\n' >proc/17/fdinfo/6
suffix=_a
slot=a
printf 'u:r:other:s0\000' >proc/17/attr/current
snapshot
expect 'slot=_a'
expect "slot_match=yes context=$custom context_match=not-listed"
expect "slot_match=no context=$custom context_match=yes"
expect 'domain_match=no'
expect "rmt_storage dev=8:90 access=write partition_name=modemst1 context=$custom context_match=no"
review 1 'issue=domain' <report
grep -Fxq 'issue=slot' summary
grep -Fxq 'issue=fd_label:modemst1' summary

slot=b
: >proc/17/attr/current
echo '8:5a 200 ?' >dev/block/other
echo 'flags: invalid' >proc/17/fdinfo/6
snapshot
expect 'slot=conflict'
expect 'slot_match=unknown'
expect 'domain=unknown euid=9999 domain_match=unknown'
expect 'access=unknown partition_name=modemst1 context=unknown context_match=unknown'
review 1 'issue=fd_flags:modemst1' <report

suffix=''
slot=''
echo 'PARTNAME=other' >sys/dev/block/8:90/uevent
snapshot
expect 'selinux=Enforcing slot=unknown'
expect 'candidate=modemst1 dev=8:90 partname_match=no'
expect 'candidate_fd=not_observed'
expect 'unmatched_block_fds=2'
review 1 'issue=partition:modemst1' <report
grep -Fxq 'issue=unmatched_fds' summary
echo 'PARTNAME=modemst1' >sys/dev/block/8:90/uevent
echo 0 >sys/dev/block/8:90/partition
snapshot
expect 'partname_match=yes partition=unknown'
expect 'unmatched_block_fds=2'
visible=no
snapshot
expect 'rmt_storage=not_visible'
review 1 'issue=service_not_visible' <report
echo 'PASS RMT snapshot: slot, partition, domain, fd access, independent labels, unavailable metadata'

# Populate all six observed devices for a single B-slot service.
suffix=_b
slot=b
visible=yes
printf '%s\000' "$service" >proc/17/attr/current
echo 10 >sys/dev/block/8:90/partition
device modemst2 91 "$efs"
device fsg 92 "$efs"
device fsc 93 "$efs"
device oplusdycnvbk 87 "$efs"
ln -sf ../../../dev/block/n91 proc/17/fd/6
printf 'flags:\t04410002\n' >proc/17/fdinfo/6
for num in 92 93 87 89; do
    ln -s "../../../dev/block/n$num" "proc/17/fd/$num"
    printf 'flags:\t04410002\n' >"proc/17/fdinfo/$num"
done
snapshot
review 0 'snapshot=consistent' <report
sed 's/slot=_b$/slot=_a/' report | review 1 'issue=slot'
sed 's/selinux=Enforcing/selinux=Permissive/' report | review 1 'issue=selinux'
sed 's/flags=04410002/flags=04412002/' report | review 1 'issue=fd_flags:modemst1'
sed 's/ flags=.*//' report | review 1 'issue=fd_flags:modemst1'
sed '/^candidate=fsc /s/partition=10/partition=0/' report | review 1 'issue=partition:fsc'
sed '/^candidate=fsg /s/efs_partition/other/' report | review 1 'issue=node_label:fsg'
sed '/^rmt_storage dev=8:92 /s/efs_partition/other/' report | review 1 'issue=fd_label:fsg'
sed '/^rmt_storage dev=8:92 /s/dev=8:92/dev=8:93/' report | review 1 'issue=unexpected_device'
sed '/^rmt_storage domain=/p' report | review 2 'snapshot=invalid'
sed '/^candidate=fsg /p' report | review 2 'snapshot=invalid'
sed '/^candidate=fsc /s/dev=8:93/dev=8:92/' report | review 2 'snapshot=invalid'
sed '$d' report | review 1 'issue=incomplete_snapshot'
echo 'PASS RMT review: complete B-slot fixture, metadata conflicts, flags, multiple services, truncated input'
