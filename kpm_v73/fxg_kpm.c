/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * FX-Protext: optional KernelPatch Module (KPM) layer.
 *
 * This module hooks write-intent opens before the original syscall. It is
 * deliberately separate from the regular kill_dd ZIP: a KPM is loaded by a
 * KernelPatch-enabled runtime, not by ordinary KernelSU module discovery.
 *
 * FXG_DIRECT has a single, unconditional deny policy and no load parameters.
 * FXG_EXACT_RM adds a separate, exact directory removal guard to that policy.
 * The legacy 1.0.0 build protects all recognized block-device writes. Its
 * `scope=targets` switch opts down to the explicit boot-chain basename list.
 * The separate boot-targets build never installs whole-device hooks.
 * The block-layer hooks cover write_iter, fallocate and destructive block
 * ioctls even when a caller opened the device through a relative or vendor
 * alias path. Recovery, fastboot and bootloader traffic remain outside KPM.
 *
 * 1.0.7 drops every hook on syscall 45. On ARM64 that number is both
 * __NR_truncate and __NR_supercall, so a pathname read there is observable by
 * a supercall probe as an "unexpected" user-page fault. Truncate protection
 * moved to vfs_truncate(); the open hooks now replicate the kernel's
 * pre-getname rejections and never touch a pathname the kernel would not read.
 *
 * clang lays the KPM_* info globals out in the reverse of the gcc order used by
 * 1.0.0 .. 1.0.6, which makes managers show the module name with an empty
 * version. The link step re-normalizes .kpm.info to the shipped order
 * (tests/kpm_info_normalize.py); that is build hygiene only, the hooks above
 * are unchanged.
 */

#include <compiler.h>
#include <common.h>
#include <hook.h>
#include <ksyms.h>
#include <kpmodule.h>
#include <kputils.h>
#include <linux/errno.h>
#include <linux/printk.h>
#include <syscall.h>
#include <uapi/asm-generic/fcntl.h>
#include <uapi/asm-generic/unistd.h>

/* Some managers extract name= with an ASCII-only strings scan. */
#define FXG_NAME "FX-Protext"
#if defined(FXG_EXACT_RM) && !defined(FXG_DIRECT)
#error "The directory guard requires the direct policy"
#endif
#if (defined(FXG_UNIVERSAL) + defined(FXG_HYBRID) + defined(FXG_DIRECT)) > 1
#error "Select exactly one dynamic KPM profile"
#endif
#if defined(FXG_UNIVERSAL) || defined(FXG_HYBRID) || defined(FXG_DIRECT)
#define FXG_DYNAMIC_BTF 1
#define FXG_RMT_PROFILE 1
#endif
#if defined(FXG_RMT_PROFILE) && defined(FXG_BOOT_TARGETS)
#error "Select exactly one KPM profile"
#endif
#ifdef FXG_RMT_PROFILE
#define FXG_TARGETS_ONLY 0
#ifdef FXG_DYNAMIC_BTF
static int g_oplus_b;
#endif
#ifdef FXG_DIRECT
#ifdef FXG_EXACT_RM
#define FXG_VERSION "1.0.7"
#else
#define FXG_VERSION "1.0.7"
#endif
#define FXG_DESCRIPTION "内核层危险格机指令防护KPM"
#elif defined(FXG_HYBRID)
#define FXG_RMT_ONLY 0
#define FXG_VERSION "1.0.4-hybrid"
#define FXG_DESCRIPTION "内核层危险格机指令防护KPM（原版防护与一加13兼容测试）"
#elif defined(FXG_UNIVERSAL)
#define FXG_RMT_ONLY 1
#define FXG_VERSION "1.0.3-universal"
#define FXG_DESCRIPTION "内核层危险格机指令防护KPM（动态适配测试版，默认仅观察）"
#else
#define FXG_RMT_ONLY 1
#define FXG_VERSION "1.0.2-rmt"
#define FXG_DESCRIPTION "内核层危险格机指令防护KPM（基带存储专用）"
#endif
#else
#define FXG_RMT_ONLY 0
#ifdef FXG_BOOT_TARGETS
#define FXG_TARGETS_ONLY 1
#define FXG_VERSION "1.0.1-targets"
#define FXG_DESCRIPTION "内核层危险格机指令防护KPM（仅启动分区路径）"
#else
#define FXG_TARGETS_ONLY 0
#define FXG_VERSION "1.0.0"
#define FXG_DESCRIPTION "内核层危险格机指令防护KPM"
#endif
#endif
KPM_NAME(FXG_NAME);
KPM_VERSION(FXG_VERSION);
KPM_LICENSE("GPL v2");
KPM_AUTHOR("枫绪");
KPM_DESCRIPTION(FXG_DESCRIPTION);

#define FXG_MAX_TARGETS 16
#define FXG_TARGET_LEN 32
#define FXG_PATH_LEN 512
#define FXG_ARGS_LEN 1024

#define FXG_HOOK_OPEN 0x01u
#define FXG_HOOK_OPENAT 0x02u
#define FXG_HOOK_CREAT 0x04u
/* 0x08 / 0x100 retired in 1.0.7: they marked the syscall-45 truncate hooks.
 * The bits are kept so existing status parsers keep their numbering, but they
 * are never set again. See FXG_NR_SUPERCALL below. */
#define FXG_HOOK_TRUNCATE_RETIRED 0x08u
#define FXG_HOOK_OPENAT2 0x10u
#define FXG_HOOK_COMPAT_OPEN 0x20u
#define FXG_HOOK_COMPAT_OPENAT 0x40u
#define FXG_HOOK_COMPAT_CREAT 0x80u
#define FXG_HOOK_COMPAT_TRUNCATE_RETIRED 0x100u
#define FXG_HOOK_COMPAT_OPENAT2 0x200u
#define FXG_HOOK_BLK_WRITE_ITER 0x400u
#define FXG_HOOK_BLK_IOCTL 0x800u
#define FXG_HOOK_BLK_COMPAT_IOCTL 0x1000u
#define FXG_HOOK_BLK_FALLOCATE 0x2000u
#define FXG_HOOK_BLK_OPEN 0x4000u

/* openat2 is present on modern Android kernels but older UAPI trees omit it.
 * The fallback keeps the source buildable; installation below still checks
 * the runtime symbol before touching a syscall table, because older kernels
 * may have fewer than 438 entries. */
#ifndef __NR_openat2
#define __NR_openat2 437
#endif

/* ARM32/compat syscall numbers. These are the generic Linux values used by
 * Android's compat ABI; a KernelPatch build may reject an unavailable entry,
 * which is handled as an optional hook at load time. */
#ifndef __NR_compat_open
#define __NR_compat_open 5
#endif
#ifndef __NR_compat_creat
#define __NR_compat_creat 8
#endif
#ifndef __NR_compat_openat
#define __NR_compat_openat 322
#endif
#ifndef __NR_compat_openat2
#define __NR_compat_openat2 437
#endif
/* `creat` is not a native AArch64 syscall; it is provided by the compat ABI.
 * Do not invent a native number here (85 is timerfd_create on AArch64). */

/* Retired on purpose. On ARM64, __NR_truncate is 45 and so is __NR_supercall:
 * KernelPatch/APatch authenticate the SuperKey through the very same slot.
 * Any hook on 45 that reads arg0 (the key pointer, or the pathname of a real
 * truncate) makes a probe distinguishable, because the kernel itself rejects a
 * supercall probe before getname(). 1.0.7 therefore registers nothing on 45 or
 * on the ARM32 truncate slot 92; truncate protection lives in vfs_truncate(),
 * which only ever reads kernel memory. Do not reintroduce a hook here. */
#define FXG_NR_SUPERCALL 45
#define FXG_NR_COMPAT_TRUNCATE 92

static char g_targets[FXG_MAX_TARGETS][FXG_TARGET_LEN];
static int g_target_count;
#ifdef FXG_DIRECT
enum { g_enforce = 1 };
#else
static volatile int g_enforce = 1;
#endif
static unsigned long long g_matched;
static unsigned long long g_denied;
static unsigned int g_hooks;
static volatile int g_all_block;
static volatile int g_ioctl_deny;
static unsigned long g_blk_write_iter_addr;
static unsigned long g_blk_ioctl_addr;
static unsigned long g_blk_compat_ioctl_addr;
static unsigned long g_blk_fallocate_addr;

typedef unsigned long (*fxg_copy_from_user_fn)(void *to, const void __user *from,
                                               unsigned long n);
static fxg_copy_from_user_fn g_copy_from_user;

/* SDK string wrappers introduce kf_* imports even on paths never executed.
 * These helpers only handle local strings, never user pointers. */
static size_t bounded_length(const char *s, size_t limit)
{
    size_t n = 0;

    while (n < limit && s[n])
        ++n;
    return n;
}

static int fxg_strcmp(const char *a, const char *b)
{
    while (*a && *a == *b) {
        ++a;
        ++b;
    }
    return (unsigned char)*a - (unsigned char)*b;
}

static int starts_with(const char *s, const char *prefix)
{
    while (*prefix)
        if (*s++ != *prefix++)
            return 0;
    return 1;
}

static char *next_field(char *field, char separator)
{
    while (*field && *field != separator)
        ++field;
    if (!*field)
        return NULL;
    *field = '\0';
    return field + 1;
}

/* Safe path copying must reject truncation. A truncated path could otherwise
 * be mistaken for a protected basename. */
static int copy_user_path(char *path, const char __user *filename)
{
    long n;

    if (!path || !filename)
        return 0;
    n = compat_strncpy_from_user(path, filename, FXG_PATH_LEN);
    if (n <= 0 || n >= FXG_PATH_LEN)
        return 0;
    path[n] = '\0';
    return 1;
}

static int is_token_char(char ch)
{
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
           (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.';
}

static int add_target(const char *name)
{
    size_t len;
    int i;

    if (!name || !name[0] || g_target_count >= FXG_MAX_TARGETS)
        return -EINVAL;
    len = bounded_length(name, FXG_TARGET_LEN);
    if (len >= FXG_TARGET_LEN)
        return -EINVAL;
    for (i = 0; i < (int)len; ++i)
        if (!is_token_char(name[i]))
            return -EINVAL;
    for (i = 0; i < g_target_count; ++i)
        if (!fxg_strcmp(g_targets[i], name))
            return 0;
    for (i = 0; i <= (int)len; ++i)
        g_targets[g_target_count][i] = name[i];
    ++g_target_count;
    return 0;
}

static void default_targets(void)
{
    g_target_count = 0;
    add_target("boot");
    add_target("boot_a");
    add_target("boot_b");
    add_target("init_boot");
    add_target("init_boot_a");
    add_target("init_boot_b");
    add_target("vendor_boot");
    add_target("vendor_boot_a");
    add_target("vendor_boot_b");
    add_target("dtbo");
    add_target("dtbo_a");
    add_target("dtbo_b");
    add_target("vbmeta");
    add_target("vbmeta_a");
    add_target("vbmeta_b");
}

#if defined(FXG_DIRECT) || defined(FXG_HYBRID)
#include "fxg_hybrid.h"
#endif

#ifdef FXG_DIRECT
static int parse_args(const char *args)
{
    /* Never silently enforce when an old manager still requests observe. */
    if (args && args[0]) return -EINVAL;
    default_targets();
    return 0;
}
#else
#ifndef FXG_UNIVERSAL
static int parse_target_csv(char *csv)
{
    char *p = csv;

    while (p && *p) {
        char *next = next_field(p, ',');
        if (add_target(p))
            return -EINVAL;
        p = next;
    }
    return 0;
}
#endif

static int parse_args(const char *args)
{
    char input[FXG_ARGS_LEN];
    char *p;
    size_t i, len;
    default_targets();
#ifdef FXG_HYBRID
    requested_profile = PROFILE_AUTO;
    custom_targets = false;
    int mode_seen = 0, scope_seen = 0, ioctl_seen = 0;
#endif
#ifdef FXG_UNIVERSAL
    int mode_seen = 0, scope_seen = 0;
    g_oplus_b = 0;
    g_enforce = 0;
#else
    int has_targets = 0;
    g_enforce = 1;
#endif
    g_all_block = !FXG_TARGETS_ONLY;
    g_ioctl_deny = !FXG_TARGETS_ONLY;
    if (!args || !args[0])
        return 0;

    len = bounded_length(args, sizeof(input));
    if (len == sizeof(input))
        return -E2BIG;
    for (i = 0; i <= len; ++i)
        input[i] = args[i];
    p = input;
    while (p && *p) {
        char *next = next_field(p, ';');
        if (starts_with(p, "mode=")) {
#ifdef FXG_DYNAMIC_BTF
            if (mode_seen++) return -EINVAL;
#endif
            if (!fxg_strcmp(p + 5, "enforce"))
                g_enforce = 1;
            else if (!fxg_strcmp(p + 5, "observe"))
                g_enforce = 0;
            else
                return -EINVAL;
#ifdef FXG_UNIVERSAL
        } else if (!fxg_strcmp(p, "scope=targets") || !fxg_strcmp(p, "scope=all-block")) {
            if (scope_seen++) return -EINVAL;
            g_all_block = g_ioctl_deny = !fxg_strcmp(p, "scope=all-block");
        } else if (!fxg_strcmp(p, "profile=oplus-b")) {
            if (g_oplus_b) return -EINVAL;
            g_oplus_b = 1;
#else
#ifdef FXG_HYBRID
        } else if (starts_with(p, "profile=")) {
            if (parse_profile(p + 8)) return -EINVAL;
        } else if (starts_with(p, "scope=") && scope_seen++) {
            return -EINVAL;
        } else if (starts_with(p, "ioctl=") && ioctl_seen++) {
            return -EINVAL;
#endif
        } else if (FXG_RMT_ONLY) {
            if (p[0] && fxg_strcmp(p, "scope=all-block") && fxg_strcmp(p, "ioctl=on"))
                return -EINVAL;
        } else if (FXG_TARGETS_ONLY) {
            /* Reject stale manager arguments rather than re-enabling a global
             * deny or selecting a vendor service's storage partition. */
            if (p[0] && fxg_strcmp(p, "scope=targets") && fxg_strcmp(p, "ioctl=off"))
                return -EINVAL;
        } else if (starts_with(p, "targets=")) {
#ifdef FXG_HYBRID
            if (custom_targets) return -EINVAL;
            custom_targets = true;
#endif
            g_target_count = 0;
            if (parse_target_csv(p + 8))
                return -EINVAL;
            has_targets = 1;
        } else if (!fxg_strcmp(p, "scope=all-block")) {
            g_all_block = 1;
        } else if (!fxg_strcmp(p, "scope=targets")) {
            g_all_block = 0;
        } else if (!fxg_strcmp(p, "ioctl=on")) {
            g_ioctl_deny = 1;
        } else if (!fxg_strcmp(p, "ioctl=off")) {
            g_ioctl_deny = 0;
#endif
        } else if (p[0]) {
            return -EINVAL;
        }
        p = next;
    }
#ifdef FXG_UNIVERSAL
    if ((!g_all_block && g_oplus_b) || (g_all_block && g_enforce && !g_oplus_b))
        return -EINVAL;
#else
    if (has_targets && g_target_count == 0)
        return -EINVAL;
#endif
    return 0;
}
#endif /* !FXG_DIRECT */

static int is_device_path(const char *path)
{
    if (!path || !path[0])
        return 0;
    /* Keep matching absolute device paths only. A path such as
     * /data/tmp/dev/block/boot must not become a protected-device hit merely
     * because it contains the marker substring. */
    return starts_with(path, "/dev/block/");
}

/* Match device-node path families rather than command names. This is a
 * pathname fallback; the block-layer hooks below still validate the actual
 * file operation when the node was reached through an alias. */
static int is_block_family_path(const char *path)
{
    const char *p;

    if (!path || !starts_with(path, "/dev/"))
        return 0;
    p = path + 5;
    if (starts_with(p, "block/") || starts_with(p, "mmcblk") ||
        starts_with(p, "sd") || starts_with(p, "nvme") ||
        starts_with(p, "dm-") || starts_with(p, "mapper/") ||
        starts_with(p, "mtd") || starts_with(p, "ubi") ||
        starts_with(p, "loop") || starts_with(p, "ram"))
        return 1;

    /* Some vendor trees expose a by-name node through /dev/ instead of
     * /dev/block. Keep this deliberately narrow to avoid matching arbitrary
     * character devices. */
    for (; *p; ++p)
        if (starts_with(p, "/by-name/"))
            return 1;
    return 0;
}

static int target_matches(const char *path)
{
    const char *base;
    int i;

    if (g_all_block)
        return is_block_family_path(path);
    if (!is_device_path(path))
        return 0;
    base = path;
    for (; *path; ++path)
        if (*path == '/')
            base = path + 1;
    for (i = 0; i < g_target_count; ++i)
        if (!fxg_strcmp(base, g_targets[i]))
            return 1;
    return 0;
}

static int write_flags(unsigned long flags)
{
    unsigned long access = flags & O_ACCMODE;
    return access == O_WRONLY || access == O_RDWR ||
           (flags & (O_CREAT | O_TRUNC | O_APPEND)) != 0;
}

#ifndef O_PATH
#define O_PATH 010000000UL
#endif
#ifndef O_TMPFILE
#define O_TMPFILE (020000000UL | O_DIRECTORY)
#endif
/* __O_TMPFILE on its own, without the O_DIRECTORY it is normally or-ed with. */
#define FXG___O_TMPFILE (O_TMPFILE & ~(unsigned long)O_DIRECTORY)

/* Mirror the open(2) rejections that happen *before* getname().
 *
 * This is not an optimization. A probe page is only populated when somebody
 * reads it, so a call the kernel answers with -EINVAL before touching the
 * pathname must not reach copy_user_path() either: openat(dfd, page, O_PATH)
 * and openat(dfd, page, 3) both fail without a read on a stock kernel, and a
 * single copy here turns them into "Target call: 0 -> 1, unexpected read".
 *
 * Returning 1 means "this call cannot produce a block-device write, do not read
 * the user pointer". Every remaining case still goes through the full check,
 * so nothing that could open a device for writing is skipped. */
static int open_is_harmless(unsigned long flags)
{
    unsigned long access = flags & O_ACCMODE;

    /* An O_PATH descriptor can never be written through, and the kernel
     * rejects O_PATH combined with any of the flags below. */
    if (flags & O_PATH)
        return 1;
    if (access == O_RDONLY)
        return (flags & (O_CREAT | O_TRUNC | O_APPEND)) == 0;
    /* Access mode 3 is invalid: build_open_flags() fails before getname(). */
    if (access == 3)
        return 1;
    /* __O_TMPFILE without O_DIRECTORY is -EINVAL before getname(), and an
     * unnamed temporary file is never a block device. */
    if ((flags & FXG___O_TMPFILE) && !(flags & O_DIRECTORY))
        return 1;
    return 0;
}

#ifdef FXG_RMT_PROFILE
static long fxg_exit(void *reserved);
static void deny_match(void *fargs);
#include "fxg_rmt.h"

static int open_matches(const char *path, unsigned long flags)
{
#ifdef FXG_DIRECT
    if (!__atomic_load_n(&g_rmt_ready, __ATOMIC_ACQUIRE)) return 0;
    if (!g_all_block) {
        /* An ordinary read/write open can be required by vendor storage.
         * Even at early boot, deny explicit overwrites and boot targets. */
        if ((flags & O_ACCMODE) == O_WRONLY || (flags & (O_CREAT | O_TRUNC | O_APPEND)))
            return is_block_family_path(path);
        return target_matches(path);
    }
#endif
#if defined(FXG_DIRECT) || defined(FXG_HYBRID)
    if (!g_oplus_b) return target_matches(path);
#elif defined(FXG_UNIVERSAL)
    if (!g_all_block) return target_matches(path);
#endif
    return target_matches(path) && !rmt_defer(path, flags);
}
#else
#define open_matches(path, flags) target_matches(path)
#endif

#ifdef FXG_DIRECT
#define overwrite_matches(path) is_block_family_path(path)
#else
#define overwrite_matches(path) target_matches(path)
#endif

static void deny_match(void *fargs)
{
    hook_fargs4_t *args = (hook_fargs4_t *)fargs;
#ifdef FXG_RMT_PROFILE
    if (!__atomic_load_n(&g_rmt_ready, __ATOMIC_ACQUIRE))
        return;
#endif
    __atomic_fetch_add(&g_matched, 1, __ATOMIC_RELAXED);
    if (g_enforce) {
        __atomic_fetch_add(&g_denied, 1, __ATOMIC_RELAXED);
        args->skip_origin = 1;
        args->ret = (unsigned long long)-EACCES;
    }
}

static void deny_open(void *fargs)
{
    deny_match(fargs);
}

/* Truncate protection used to be a syscall-45 hook. That slot is the supercall
 * entry, so it is now wrapped at the VFS layer instead. */
#include "fxg_vfs_trunc.h"

#ifdef __NR_open
static void before_open(hook_fargs3_t *args, void *udata)
{
    const char __user *filename = (typeof(filename))syscall_argn(args, 0);
    unsigned long flags = syscall_argn(args, 1);
    char path[FXG_PATH_LEN];

    (void)udata;

    /* open_is_harmless() runs before the copy so a call the kernel refuses
     * without reading the pathname never touches the caller's page. */
    if (!write_flags(flags) || open_is_harmless(flags) ||
        !copy_user_path(path, filename))
        return;
    if (open_matches(path, flags))
        deny_match(args);
}
#endif

static void before_openat(hook_fargs4_t *args, void *udata)
{
    const char __user *filename = (typeof(filename))syscall_argn(args, 1);
    unsigned long flags = syscall_argn(args, 2);
    char path[FXG_PATH_LEN];

    (void)udata;

    /* open_is_harmless() runs before the copy so a call the kernel refuses
     * without reading the pathname never touches the caller's page. */
    if (!write_flags(flags) || open_is_harmless(flags) ||
        !copy_user_path(path, filename))
        return;
    if (open_matches(path, flags))
        deny_open(args);
}

struct fxg_open_how {
    unsigned long long flags;
    unsigned long long mode;
    unsigned long long resolve;
};

static void before_openat2(hook_fargs4_t *args, void *udata)
{
    const char __user *filename = (typeof(filename))syscall_argn(args, 1);
    const struct fxg_open_how __user *how =
        (typeof(how))syscall_argn(args, 2);
    unsigned long long flags;
    unsigned long size = syscall_argn(args, 3);
    char path[FXG_PATH_LEN];

    (void)udata;

    if (!how || size < sizeof(*how) || !g_copy_from_user)
        return;
    /* -E2BIG is decided before the pathname is looked at. Copying "how" or the
     * name in this case would populate a page the kernel never touches. */
    if (size > 4096)
        return;
    /* Only the first u64 is needed. It can contain embedded NULs. */
    if (g_copy_from_user(&flags, how, sizeof(flags)) != 0 ||
        !write_flags((unsigned long)flags) ||
        open_is_harmless((unsigned long)flags))
        return;
    if (copy_user_path(path, filename) && open_matches(path, flags))
        deny_open(args);
}

#ifdef __NR_creat
static void before_creat(hook_fargs2_t *args, void *udata)
{
    const char __user *filename = (typeof(filename))syscall_argn(args, 0);
    char path[FXG_PATH_LEN];

    (void)udata;

    if (!copy_user_path(path, filename))
        return;
    if (overwrite_matches(path))
        deny_open(args);
}
#endif

static void before_compat_open(hook_fargs3_t *args, void *udata)
{
    const char __user *filename = (typeof(filename))syscall_argn(args, 0);
    unsigned long flags = syscall_argn(args, 1);
    char path[FXG_PATH_LEN];

    (void)udata;

    /* open_is_harmless() runs before the copy so a call the kernel refuses
     * without reading the pathname never touches the caller's page. */
    if (!write_flags(flags) || open_is_harmless(flags) ||
        !copy_user_path(path, filename))
        return;
    if (open_matches(path, flags))
        deny_open(args);
}

static void before_compat_openat(hook_fargs4_t *args, void *udata)
{
    const char __user *filename = (typeof(filename))syscall_argn(args, 1);
    unsigned long flags = syscall_argn(args, 2);
    char path[FXG_PATH_LEN];

    (void)udata;

    /* open_is_harmless() runs before the copy so a call the kernel refuses
     * without reading the pathname never touches the caller's page. */
    if (!write_flags(flags) || open_is_harmless(flags) ||
        !copy_user_path(path, filename))
        return;
    if (open_matches(path, flags))
        deny_open(args);
}

static void before_compat_creat(hook_fargs2_t *args, void *udata)
{
    const char __user *filename = (typeof(filename))syscall_argn(args, 0);
    char path[FXG_PATH_LEN];

    (void)udata;

    if (!copy_user_path(path, filename))
        return;
    if (overwrite_matches(path))
        deny_open(args);
}

/* These callbacks run below pathname resolution, at the block-device file
 * operation layer. They therefore cover a writable fd that was obtained via a
 * relative path, a vendor alias, or an already-open descriptor. The symbol
 * signatures are intentionally represented through hook_fargsN_t only; the
 * original function is never called when enforcement is active. */
static void before_blkdev_write_iter(hook_fargs2_t *args, void *udata)
{
    (void)udata;
#ifdef FXG_RMT_PROFILE
    if (rmt_service()) {
        if (rmt_allow_write((void *)args->arg0)) {
            __atomic_fetch_add(&g_rmt_write, 1, __ATOMIC_RELAXED);
            return;
        }
        rmt_miss();
    }
#endif
    if (g_all_block)
        deny_match(args);
}

static void before_blkdev_fallocate(hook_fargs4_t *args, void *udata)
{
    (void)udata;
    if (g_all_block)
        deny_match(args);
}

static int ioctl_is_destructive(unsigned int cmd)
{
    /* The SDK's uapi/linux/fs.h carries the names but not the _IO helper.
     * These are _IO(0x12, nr) values, kept local so the KPM does not depend on
     * a particular kernel UAPI macro set. */
    return cmd == 0x125dU || /* BLKROSET */
           cmd == 0x125fU || /* BLKRRPART */
           cmd == 0x1277U || /* BLKDISCARD */
           cmd == 0x127dU || /* BLKSECDISCARD */
           cmd == 0x127fU || /* BLKZEROOUT */
           cmd == 0x1269U;   /* BLKPG */
}

/* Only attach to file operations with (struct file *, cmd, arg). */
static void before_blkdev_ioctl(hook_fargs3_t *args, void *udata)
{
    unsigned int cmd = (unsigned int)args->arg1;

    (void)udata;
    if (g_all_block && g_ioctl_deny && ioctl_is_destructive(cmd))
        deny_match(args);
}

static void install_function_optional(const char *name, int narg, void *before,
                                      unsigned int bit, unsigned long *addr)
{
    hook_err_t err;

    *addr = kallsyms_lookup_name ? kallsyms_lookup_name(name) : 0;
    if (!*addr) {
        pr_warn(FXG_NAME ": optional function %s not found\n", name);
        return;
    }
    err = hook_wrap((void *)*addr, narg, before, NULL, NULL);
    if (err == HOOK_NO_ERR) {
        g_hooks |= bit;
        pr_info(FXG_NAME ": hooked %s\n", name);
    } else {
        pr_warn(FXG_NAME ": optional function %s hook unavailable: %d\n",
                name, err);
        *addr = 0;
    }
}

static void install_optional(int nr, int narg, void *before, unsigned int bit,
                             const char *name)
{
    hook_err_t err = hook_syscalln(nr, narg, before, NULL, NULL);
    if (err == HOOK_NO_ERR) {
        g_hooks |= bit;
        pr_info(FXG_NAME ": hooked %s\n", name);
    } else {
        pr_warn(FXG_NAME ": optional hook %s unavailable: %d\n", name, err);
    }
}

static void install_compat_optional(int nr, int narg, void *before,
                                    unsigned int bit, const char *name)
{
    hook_err_t err = hook_compat_syscalln(nr, narg, before, NULL, NULL);

    if (err == HOOK_NO_ERR) {
        g_hooks |= bit;
        pr_info(FXG_NAME ": hooked compat %s\n", name);
    } else {
        pr_warn(FXG_NAME ": optional compat hook %s unavailable: %d\n",
                name, err);
    }
}

static void install_openat2(int compat)
{
    /* Some runtimes implement syscalln_name_addr by indexing the table.
     * Check the named kernel implementation before passing 437 to any API. */
    if (!kallsyms_lookup_name ||
        (!kallsyms_lookup_name("__arm64_sys_openat2") &&
         !kallsyms_lookup_name("sys_openat2"))) {
        pr_warn(FXG_NAME ": openat2 skipped: syscall not found\n");
        return;
    }
    /* copy_from_user is normally inline. Only use checked user-copy APIs. */
    g_copy_from_user = (fxg_copy_from_user_fn)kallsyms_lookup_name("_copy_from_user");
    if (!g_copy_from_user)
        g_copy_from_user = (fxg_copy_from_user_fn)kallsyms_lookup_name("copy_from_user");
    if (!g_copy_from_user) {
        pr_warn(FXG_NAME ": openat2 skipped: no checked user copy\n");
        return;
    }
    install_optional(__NR_openat2, 4, before_openat2, FXG_HOOK_OPENAT2, "openat2");
    if (compat)
        install_compat_optional(__NR_compat_openat2, 4, before_openat2,
                                FXG_HOOK_COMPAT_OPENAT2, "openat2");
}

#ifdef FXG_EXACT_RM
#include "fxg_exact_rm.h"
#endif

#ifdef FXG_RMT_PROFILE
static inline void remove_block_open(void)
{
    if (g_hooks & FXG_HOOK_BLK_OPEN)
        hook_unwrap((void *)g_blk_open_addr, before_blkdev_open, NULL);
}
#endif

static inline void remove_block_io(void)
{
    if (g_hooks & FXG_HOOK_BLK_WRITE_ITER)
        hook_unwrap((void *)g_blk_write_iter_addr, before_blkdev_write_iter, NULL);
    if (g_hooks & FXG_HOOK_BLK_FALLOCATE)
        hook_unwrap((void *)g_blk_fallocate_addr, before_blkdev_fallocate, NULL);
    if (g_hooks & FXG_HOOK_BLK_IOCTL)
        hook_unwrap((void *)g_blk_ioctl_addr, before_blkdev_ioctl, NULL);
    if (g_hooks & FXG_HOOK_BLK_COMPAT_IOCTL)
        hook_unwrap((void *)g_blk_compat_ioctl_addr, before_blkdev_ioctl, NULL);
}

#ifdef FXG_DIRECT
static const char *direct_scope(void)
{
    if (!g_all_block) return "paths";
    return (g_hooks & FXG_HOOK_BLK_WRITE_ITER) ? "all-block" : "block-paths";
}

static const char *direct_ioctl(void)
{
    if (g_hooks & FXG_HOOK_BLK_IOCTL) return "on";
    return (g_hooks & FXG_HOOK_BLK_COMPAT_IOCTL) ? "compat-only" : "off";
}
#endif

static long fxg_init(const char *args, const char *event, void *reserved)
{
    hook_err_t err;
    int parsed = parse_args(args);
    int compat;

    (void)reserved;

#ifdef FXG_DIRECT
    if (event && !fxg_strcmp(event, "paging-init")) {
        pr_err(FXG_NAME ": paging-init precedes supported initialization\n");
        return -EOPNOTSUPP;
    }
#elif defined(FXG_DYNAMIC_BTF)
    if (!event || fxg_strcmp(event, "load-file")) {
#ifdef FXG_HYBRID
        pr_err(FXG_NAME ": hybrid test build requires manual load-file\n");
#else
        pr_err(FXG_NAME ": universal test build requires manual load-file\n");
#endif
        return -EOPNOTSUPP;
    }
#endif
    if (parsed) {
#ifdef FXG_DIRECT
        pr_err(FXG_NAME ": invalid load parameters: leave arguments empty for " FXG_VERSION "\n");
#else
        pr_err(FXG_NAME ": invalid load parameters: %d\n", parsed);
#endif
        return parsed;
    }
    g_hooks = 0;
    g_matched = g_denied = 0;
#ifdef FXG_DIRECT
    select_direct(event);
#elif defined(FXG_HYBRID)
    int selection = select_device();
    if (selection) return selection;
#endif
#ifdef FXG_RMT_PROFILE
    g_rmt_open = g_rmt_write = g_rmt_miss = 0;
#ifdef FXG_DIRECT
    g_sid_unknown = 0;
    if (g_oplus_b) {
        if (rmt_bind()) protect_paths("layout");
        else if (!rmt_preflight()) protect_paths("radio");
    }
#else
#ifdef FXG_HYBRID
    g_sid_unknown = 0;
    if (g_oplus_b && (rmt_bind() || !rmt_preflight())) {
        pr_err(FXG_NAME ": OP13 preflight failed, refusing standard fallback\n");
#elif defined(FXG_UNIVERSAL)
    g_sid_unknown = 0;
    if (g_all_block && (rmt_bind() || (g_oplus_b && !rmt_preflight()))) {
#else
    if (rmt_bind()) {
#endif
        pr_err(FXG_NAME ": unsupported RMT kernel, BTF or helpers; no hooks installed\n");
        return -EOPNOTSUPP;
    }
#endif
#endif

    err = hook_syscalln(__NR_openat, 4, before_openat, NULL, NULL);
    if (err != HOOK_NO_ERR) {
        pr_err(FXG_NAME ": mandatory openat hook failed: %d\n", err);
        return -EOPNOTSUPP;
    }
    g_hooks |= FXG_HOOK_OPENAT;
#ifdef __NR_creat
    install_optional(__NR_creat, 2, before_creat, FXG_HOOK_CREAT, "creat");
#endif
    /* Never a syscall hook on FXG_NR_SUPERCALL (45): that is the KernelPatch
     * authentication slot, and reading its arg0 is what the detector saw. */
    install_vfs_truncate();
#ifdef __NR_open
    install_optional(__NR_open, 3, before_open, FXG_HOOK_OPEN, "open");
#endif
    /* Without a separate table, the SDK may resolve a compat syscall to
     * the already registered native implementation. */
    compat = kallsyms_lookup_name && kallsyms_lookup_name("compat_sys_call_table");
    install_openat2(compat);
    if (compat) {
        install_compat_optional(__NR_compat_open, 3, before_compat_open,
                                FXG_HOOK_COMPAT_OPEN, "open");
        install_compat_optional(__NR_compat_creat, 2, before_compat_creat,
                                FXG_HOOK_COMPAT_CREAT, "creat");
        install_compat_optional(__NR_compat_openat, 4, before_compat_openat,
                                FXG_HOOK_COMPAT_OPENAT, "openat");
    } else {
        pr_info(FXG_NAME ": compat syscalls skipped: no separate table\n");
    }

    if (!FXG_TARGETS_ONLY && g_all_block) {
        install_function_optional("blkdev_write_iter", 2,
                                  before_blkdev_write_iter,
                                  FXG_HOOK_BLK_WRITE_ITER,
                                  &g_blk_write_iter_addr);
        install_function_optional("blkdev_fallocate", 4,
                                  before_blkdev_fallocate,
                                  FXG_HOOK_BLK_FALLOCATE,
                                  &g_blk_fallocate_addr);
        if (g_ioctl_deny) {
            /* Prior to 5.16 blkdev_ioctl is a four-argument helper, not
             * the three-argument file operation. Never guess its ABI. */
            const char *ioctl_name = kver < VERSION(5, 16, 0) ? "block_ioctl" : "blkdev_ioctl";
            install_function_optional(ioctl_name, 3,
                                      before_blkdev_ioctl,
                                      FXG_HOOK_BLK_IOCTL,
                                      &g_blk_ioctl_addr);
            install_function_optional("compat_blkdev_ioctl", 3,
                                      before_blkdev_ioctl,
                                      FXG_HOOK_BLK_COMPAT_IOCTL,
                                      &g_blk_compat_ioctl_addr);
        }
    }
#ifdef FXG_RMT_PROFILE
#if defined(FXG_HYBRID) || defined(FXG_DIRECT)
    if (g_oplus_b) {
#elif defined(FXG_UNIVERSAL)
    if (g_all_block) {
#endif
    install_function_optional("blkdev_open", 2, before_blkdev_open,
                              FXG_HOOK_BLK_OPEN, &g_blk_open_addr);
    unsigned int required = FXG_HOOK_BLK_OPEN | FXG_HOOK_BLK_WRITE_ITER |
                            FXG_HOOK_BLK_IOCTL | FXG_HOOK_BLK_FALLOCATE;
#ifdef FXG_DYNAMIC_BTF
    required |= FXG_HOOK_BLK_COMPAT_IOCTL;
#else
    if (compat)
        required |= FXG_HOOK_BLK_COMPAT_IOCTL;
#endif
    if ((g_hooks & required) != required) {
        pr_err(FXG_NAME ": incomplete RMT hooks (0x%x); rolling back\n", g_hooks);
#ifdef FXG_DIRECT
        /* Still inactive. Keep the verified syscall entries in place. */
        remove_block_open();
        remove_block_io();
        g_hooks &= ~required;
        protect_paths("hooks");
#else
        fxg_exit(NULL);
        return -EOPNOTSUPP;
#endif
    }
#ifdef FXG_DYNAMIC_BTF
    }
#endif
#ifdef FXG_EXACT_RM
    install_rm_guard(compat);
#endif
    __atomic_store_n(&g_rmt_ready, 1, __ATOMIC_RELEASE);
#endif
#ifdef FXG_DIRECT
#ifdef FXG_EXACT_RM
    pr_info(FXG_NAME ": loaded version=" FXG_VERSION " mode=enforce scope=%s "
            "ioctl=%s profile=%s hooks=0x%x event=%s rm=%s rm_hooks=0x%x\n",
            direct_scope(), direct_ioctl(), selected_profile, g_hooks, event ? event : "unknown",
            rm_coverage(), rm_hooks);
#else
    pr_info(FXG_NAME ": loaded version=" FXG_VERSION " mode=enforce scope=%s "
            "ioctl=%s profile=%s hooks=0x%x event=%s\n",
            direct_scope(), direct_ioctl(), selected_profile, g_hooks, event ? event : "unknown");
#endif
#else
    pr_info(FXG_NAME ": loaded version=" FXG_VERSION " mode=%s scope=%s "
            "ioctl=%s targets=%d hooks=0x%x event=%s\n",
            g_enforce ? "enforce" : "observe", g_all_block ? "all-block" : "targets",
            g_ioctl_deny ? "on" : "off", g_target_count, g_hooks,
            event ? event : "unknown");
#endif
    return 0;
}

/* Avoid SDK printf imports and never report an incomplete status as valid. */
struct status_line {
#ifdef FXG_EXACT_RM
    char data[512];
#elif defined(FXG_DYNAMIC_BTF)
    char data[384];
#elif defined(FXG_RMT_PROFILE)
    char data[288];
#else
    char data[224];
#endif
    int len;
};

static void status_text(struct status_line *line, const char *text)
{
    while (*text && line->len < (int)sizeof(line->data))
        line->data[line->len++] = *text++;
}

static void status_number(struct status_line *line, unsigned long long value,
                          unsigned int base)
{
    char digits[21];
    char *p = digits + sizeof(digits);

    *--p = '\0';
    do {
        *--p = "0123456789abcdef"[value % base];
        value /= base;
    } while (value);
    status_text(line, p);
}

static long fxg_ctl0(const char *ctl_args, char __user *out_msg, int outlen)
{
    struct status_line out;

    if (!ctl_args || !out_msg || outlen <= 0 || fxg_strcmp(ctl_args, "status"))
        return -EINVAL;
    out.len = 0;
#ifdef FXG_DIRECT
    status_text(&out, "mode=enforce scope=");
    status_text(&out, direct_scope());
    status_text(&out, " ioctl=");
    status_text(&out, direct_ioctl());
#ifdef FXG_EXACT_RM
    status_text(&out, " rm=");
    status_text(&out, rm_coverage());
    status_text(&out, " rm_hooks=0x");
    status_number(&out, rm_hooks, 16);
    status_text(&out, " rm_denied=");
    status_number(&out, __atomic_load_n(&rm_denied, __ATOMIC_RELAXED), 10);
#endif
#else
    status_text(&out, g_enforce ? "mode=enforce" : "mode=observe");
    status_text(&out, g_all_block ? " scope=all-block" : " scope=targets");
    status_text(&out, g_ioctl_deny ? " ioctl=on" : " ioctl=off");
#endif
    status_text(&out, " targets=");
    status_number(&out, g_target_count, 10);
    status_text(&out, " hooks=0x");
    status_number(&out, g_hooks, 16);
    status_text(&out, " matched=");
    status_number(&out, __atomic_load_n(&g_matched, __ATOMIC_RELAXED), 10);
    status_text(&out, " denied=");
    status_number(&out, __atomic_load_n(&g_denied, __ATOMIC_RELAXED), 10);
    /* trunc=vfs means vfs_truncate() is wrapped and syscall 45 was left alone;
     * trunc=off means neither, so truncate(2) relies on the open and block
     * hooks only. */
    status_text(&out, " trunc=");
    status_text(&out, trunc_coverage());
    status_text(&out, " trunc_denied=");
    status_number(&out, __atomic_load_n(&g_trunc_denied, __ATOMIC_RELAXED), 10);
    status_text(&out, " trunc_miss=");
    status_number(&out, __atomic_load_n(&g_trunc_miss, __ATOMIC_RELAXED), 10);
#if defined(FXG_HYBRID) || defined(FXG_DIRECT)
    status_text(&out, g_oplus_b ? " btf=dynamic profile=" : " btf=unused profile=");
    status_text(&out, selected_profile);
#ifdef FXG_DIRECT
    if (path_reason) {
        status_text(&out, " reason=");
        status_text(&out, path_reason);
    }
#else
    status_text(&out, requested_profile == PROFILE_AUTO ? " selection=auto" : " selection=manual");
#endif
    if (g_oplus_b) {
        status_text(&out, " sid_unknown=");
        status_number(&out, __atomic_load_n(&g_sid_unknown, __ATOMIC_RELAXED), 10);
#elif defined(FXG_UNIVERSAL)
    status_text(&out, g_all_block ? " btf=dynamic" : " btf=unused");
    status_text(&out, g_oplus_b ? " profile=oplus-b" : " profile=none");
    status_text(&out, " sid_unknown=");
    status_number(&out, __atomic_load_n(&g_sid_unknown, __ATOMIC_RELAXED), 10);
#endif
#ifdef FXG_RMT_PROFILE
    status_text(&out, " rmt_open=");
    status_number(&out, __atomic_load_n(&g_rmt_open, __ATOMIC_RELAXED), 10);
    status_text(&out, " rmt_write=");
    status_number(&out, __atomic_load_n(&g_rmt_write, __ATOMIC_RELAXED), 10);
    status_text(&out, " rmt_miss=");
    status_number(&out, __atomic_load_n(&g_rmt_miss, __ATOMIC_RELAXED), 10);
#if defined(FXG_HYBRID) || defined(FXG_DIRECT)
    }
#endif
#endif
    status_text(&out, "\n");
    if (out.len >= (int)sizeof(out.data) || out.len >= outlen)
        return -ENOSPC;
    out.data[out.len++] = '\0';
    return compat_copy_to_user(out_msg, out.data, out.len) == out.len ? 0 : -EFAULT;
}

static long fxg_exit(void *reserved)
{
    (void)reserved;
#ifdef FXG_RMT_PROFILE
    __atomic_store_n(&g_rmt_ready, 0, __ATOMIC_RELEASE);
#ifdef FXG_EXACT_RM
    remove_rm_guard();
#endif
    remove_block_open();
#endif
    if (g_hooks & FXG_HOOK_OPENAT)
        unhook_syscalln(__NR_openat, before_openat, NULL);
#ifdef __NR_creat
    if (g_hooks & FXG_HOOK_CREAT)
        unhook_syscalln(__NR_creat, before_creat, NULL);
#endif
    /* Nothing to unwind on syscall 45: this build never hooked it. */
    remove_vfs_truncate();
#ifdef __NR_open
    if (g_hooks & FXG_HOOK_OPEN)
        unhook_syscalln(__NR_open, before_open, NULL);
#endif
    if (g_hooks & FXG_HOOK_OPENAT2)
        unhook_syscalln(__NR_openat2, before_openat2, NULL);
    if (g_hooks & FXG_HOOK_COMPAT_OPENAT)
        unhook_compat_syscalln(__NR_compat_openat, before_compat_openat, NULL);
    if (g_hooks & FXG_HOOK_COMPAT_OPEN)
        unhook_compat_syscalln(__NR_compat_open, before_compat_open, NULL);
    if (g_hooks & FXG_HOOK_COMPAT_CREAT)
        unhook_compat_syscalln(__NR_compat_creat, before_compat_creat, NULL);
    if (g_hooks & FXG_HOOK_COMPAT_OPENAT2)
        unhook_compat_syscalln(__NR_compat_openat2, before_openat2, NULL);
    remove_block_io();
    g_copy_from_user = NULL;
    g_hooks = 0;
    pr_info(FXG_NAME ": unloaded\n");
    return 0;
}

KPM_INIT(fxg_init);
KPM_CTL0(fxg_ctl0);
KPM_EXIT(fxg_exit);
