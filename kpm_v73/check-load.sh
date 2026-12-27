#!/system/bin/sh
# Read-only. Print only module load diagnostics, never raw boot arguments,
# paths from the manager, security contexts, or user-supplied KPM arguments.
if [ "$(id -u)" != 0 ]; then
    echo 'error=run_as_root'
    exit 1
fi

load_lines() {
    # Filter before retaining any log data. The old runtime also prints
    # "unknown symbol" without a module name, so mark those as unscoped.
    sed -nE \
        -e 's/^.*(FX-Protext: (hybrid test build|universal test build|invalid load parameters|paging-init precedes|metadata read failed|conflicting or incomplete|requested profile|OP13 |model unavailable|profile=|built-in BTF|missing |unsupported RMT|mandatory openat|optional (function|hook|compat hook)|openat2 skipped|incomplete RMT|loaded version=|unloaded).*)$/\1/p' \
        -e 's/^.*KP [A-Z] .*\[FX-Protext\] failed with .* error: (-?[0-9]+).*$/loader=FX-Protext error=\1/p' \
        -e 's/^.*KP [A-Z] .*\[FX-Protext\] succeed with .*$/loader=FX-Protext result=success/p' \
        -e 's/^.*KP [A-Z] .*FX-Protext exist.*$/loader=FX-Protext result=duplicate/p' \
        -e 's/^.*KP [A-Z] .*unknown symbol: ([a-zA-Z0-9_.$]+).*$/loader=unscoped missing_symbol=\1/p' \
        -e 's/^.*KP [A-Z] .*([Ll]oad KPM:|load_module_path:|open module:|read module:) .*FX-Protext[^/ ]*\.kpm( error)?.*$/loader=FX-Protext step=\1\2/p' \
        -e 's/^.*KP [A-Z] .*(no \.kpm\.init or \.kpm\.exit section|no \.kpm\.info section|module has no symbols|rewrite section error|apply relocations failed).*$/loader=unscoped issue=\1/p' |
        tail -n 48
}

report_load() {
    lines=$(dmesg 2>/dev/null | load_lines)
    source=dmesg
    case "$lines" in
        *FX-Protext*) ;;
        *)
            other=$(logcat -d -b kernel -v raw 2>/dev/null | load_lines)
            case "$other" in
                *FX-Protext*) lines=$other; source=kernel_logcat ;;
                *) echo 'load_log=no_matching_record'; return ;;
            esac
            ;;
    esac
    printf 'load_log=%s\n%s\n' "$source" "$lines"
}

report_load
printf 'kernel=%s selinux=%s\n' "$(uname -r | cut -d- -f1)" "$(getenforce 2>/dev/null || echo unknown)"
for prop in ro.product.model ro.boot.slot_suffix ro.boot.slot sys.boot_completed; do
    value=$(getprop "$prop" 2>/dev/null)
    printf '%s=%s\n' "$prop" "${value:-unknown}"
done
for path in /product/etc/build.prop /product/build.prop /odm/etc/build.prop /odm/build.prop \
            /vendor/build.prop /vendor/etc/build.prop /system/build.prop; do
    [ -r "$path" ] || continue
    grep -E '^[[:space:]]*ro\.product\.((product|odm|vendor)\.)?model[[:space:]]*=' "$path" 2>/dev/null |
        while IFS= read -r line; do printf '%s: %s\n' "$path" "$line"; done
done
for path in /proc/bootconfig /proc/cmdline; do
    slots=$(grep -Eo '(^|[[:space:]])androidboot\.slot(_suffix)?[[:space:]]*=[[:space:]]*"?_?[ab]"?([[:space:]]|$)' "$path" 2>/dev/null)
    printf '%s: %s\n' "$path" "${slots:-no_readable_slot}"
done
if [ -r /sys/kernel/btf/vmlinux ]; then echo 'btf_file=readable'; else echo 'btf_file=unknown'; fi
