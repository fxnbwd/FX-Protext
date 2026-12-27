#!/system/bin/sh
# Read-only Android snapshot. Never open a block device or a process's data fd.
# Only inspect known radio storage names, their metadata and rmt_storage fdinfo.

if [ "$(id -u)" != 0 ]; then
    echo 'error=run_as_root'
    exit 1
fi

boot_slot() {
    suffix=$(getprop ro.boot.slot_suffix 2>/dev/null)
    slot=$(getprop ro.boot.slot 2>/dev/null)
    case "$suffix:$slot" in
        _a:a|_a:|:a) echo _a ;;
        _b:b|_b:|:b) echo _b ;;
        _a:b|_b:a) echo conflict ;;
        *) echo unknown ;;
    esac
}

device_id() {
    [ -b "$1" ] || return 1
    hex=$(stat -L -c '%t:%T' "$1" 2>/dev/null) || return 1
    case "$hex" in
        ''|:*|*:|*:*:*|*[!0-9a-fA-F:]*) return 1 ;;
        *:*) printf '%d:%d' "0x${hex%:*}" "0x${hex#*:}" ;;
        *) return 1 ;;
    esac
}

# Some stat implementations report the label of a by-name or /proc link.
# Resolve the node and check that it is still the same filesystem inode.
node_context() {
    real=$(readlink -f "$1" 2>/dev/null) || return
    [ -b "$real" ] || return
    key=$(stat -L -c '%d:%i' "$1" 2>/dev/null) || return
    info=$(stat -L -c '%d:%i %C' "$real" 2>/dev/null) || return
    case "$info" in
        "$key u:object_r:"*) printf '%s' "${info#* }" ;;
    esac
}

context_match() {
    case "$1" in
        modemst1|modemst2|fsg|fsc|oplusdycnvbk) expected=vendor_modem_efs_partition_device ;;
        oplusstanvbk_b) expected=vendor_custom_ab_block_device ;;
        *) echo not-listed; return ;;
    esac
    case "$2" in
        '') echo unknown ;;
        "u:object_r:$expected:s0") echo yes ;;
        *) echo no ;;
    esac
}

proc_field() {
    while read -r key first second rest; do
        [ "$key" = "$2:" ] || continue
        case "$key" in
            Uid:) printf '%s' "$second"; return ;;
            flags:) printf '%s' "$first"; return ;;
        esac
    done 2>/dev/null < "$1"
}

active=$(boot_slot)
printf 'kernel=%s selinux=%s slot=%s\n' "$(uname -r | cut -d- -f1)" "$(getenforce 2>/dev/null || echo unknown)" "$active"
echo 'reference=1.0.2-rmt reference_slot=_b radio_policy=unverified embedded_boot=unverified'
if [ -r /sys/kernel/btf/vmlinux ]; then echo 'btf=readable'; else echo 'btf=unknown'; fi

devices=''
for part in modemst1 modemst2 fsg fsc oplusdycnvbk oplusstanvbk_a oplusstanvbk_b; do
    seen=''
    case "$part:$active" in
        *_a:_a|*_b:_b) slot_match=yes ;;
        *_a:_b|*_b:_a) slot_match=no ;;
        *_a:*|*_b:*) slot_match=unknown ;;
        *) slot_match=na ;;
    esac
    for node in /dev/block/by-name/"$part" /dev/block/bootdevice/by-name/"$part" \
                /dev/block/platform/*/by-name/"$part" /dev/block/platform/*/*/by-name/"$part"; do
        dev=$(device_id "$node") || continue
        case " $seen " in *" $dev "*) continue ;; esac
        seen="$seen $dev"
        sys="/sys/dev/block/$dev"
        name=$(sed -n 's/^PARTNAME=//p' "$sys/uevent" 2>/dev/null)
        case "$name" in
            '') match=unknown ;;
            "$part") match=yes ;;
            *) match=no ;;
        esac
        number=$(cat "$sys/partition" 2>/dev/null)
        case "$number" in
            ''|0*|*[!0-9]*) number=unknown ;;
        esac
        ctx=$(node_context "$node")
        printf 'candidate=%s dev=%s partname_match=%s partition=%s slot_match=%s context=%s context_match=%s\n' \
            "$part" "$dev" "$match" "$number" "$slot_match" "${ctx:-unknown}" "$(context_match "$part" "$ctx")"
        if [ "$match" = yes ] && [ "$number" != unknown ]; then
            devices="$devices $dev=$part"
        fi
    done
    [ -n "$seen" ] || printf 'candidate=%s dev=unavailable\n' "$part"
done

pids=$(pidof rmt_storage 2>/dev/null)
if [ -z "$pids" ]; then
    echo 'rmt_storage=not_visible'
    exit 0
fi

for pid in $pids; do
    case "$pid" in ''|*[!0-9]*) continue ;; esac
    proc="/proc/$pid"
    domain=$(tr -d '\000' 2>/dev/null < "$proc/attr/current")
    uid=$(proc_field "$proc/status" Uid)
    case "$domain" in
        '') identity=unknown ;;
        u:r:vendor_rmt_storage:s0) identity=yes ;;
        *) identity=no ;;
    esac
    printf 'rmt_storage domain=%s euid=%s domain_match=%s\n' "${domain:-unknown}" "${uid:-unknown}" "$identity"
    if [ ! -r "$proc/fd" ] || [ ! -x "$proc/fd" ]; then
        echo 'rmt_storage candidate_fd=unavailable'
        continue
    fi
    found=0
    other=0
    for fd in "$proc"/fd/*; do
        dev=$(device_id "$fd") || continue
        case "$devices" in
            *" $dev="*) part=${devices#*" $dev="}; part=${part%% *} ;;
            *) other=$((other + 1)); continue ;;
        esac
        flags=$(proc_field "$proc/fdinfo/${fd##*/}" flags)
        case "$flags" in
            ''|*[!0-7]*) access=unknown; flags=unknown ;;
            *[04]) access=read ;;
            *[15]) access=write ;;
            *[26]) access=read-write ;;
            *) access=unknown ;;
        esac
        ctx=$(node_context "$fd")
        if [ "$(device_id "$fd")" != "$dev" ]; then
            echo 'rmt_storage candidate_fd=changed'
            continue
        fi
        printf 'rmt_storage dev=%s access=%s partition_name=%s context=%s context_match=%s flags=%s\n' \
            "$dev" "$access" "$part" "${ctx:-unknown}" "$(context_match "$part" "$ctx")" "$flags"
        found=1
    done
    [ "$found" = 1 ] || echo 'rmt_storage candidate_fd=not_observed'
    printf 'rmt_storage unmatched_block_fds=%s\n' "$other"
done
