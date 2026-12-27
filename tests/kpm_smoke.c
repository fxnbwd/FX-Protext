/* SPDX-License-Identifier: GPL-2.0-or-later */
/* ARM64 userspace only. Paths below are strings, never opened. */
#include <compiler.h>
#include <common.h>
#include <kpmodule.h>
#include <kputils.h>
#include <syscall.h>
#include <uapi/asm-generic/fcntl.h>

extern mod_initcall_t module_init;
extern mod_ctl0call_t module_ctl;
extern mod_exitcall_t module_exit;
extern int printf(const char *, ...);
extern int strcmp(const char *, const char *);
extern char *strstr(const char *, const char *);
extern void *memcpy(void *, const void *, size_t);

#define CHECK(test) do { if (!(test)) { \
    printf("FAIL line %d: %s\n", __LINE__, #test); return 1; \
} } while (0)

int has_syscall_wrapper;
uint32_t kver;
static int have_openat2, have_copy, fail_copy, copy_result, fail_openat;
static int active, openat2_attempts, have_compat, compat_attempts, minimal_runtime;
static int block_attempts;
static hook_chain4_callback openat_cb, openat2_cb, write_cb, ioctl_cb, compat_ioctl_cb;

#if defined(TEST_DIRECT) || defined(TEST_HYBRID)
#include "kpm_identity_mock.h"
#define TEST_EVENT "load-file"
#ifdef TEST_DIRECT
#define STANDARD_STATUS " btf=unused profile=standard"
static hook_chain4_callback truncate_cb, compat_creat_cb, compat_open_cb, compat_at_cb, compat_truncate_cb;
static int full_compat;
#else
#define STANDARD_STATUS " btf=unused profile=standard selection=auto"
#endif
#else
#define TEST_EVENT NULL
#define STANDARD_STATUS ""
#endif

#ifdef TEST_EXACT_RM
/* This mock supports the three native entries but no compat rm or VFS helpers. */
#define RM_STATUS " rm=partial rm_hooks=0x7 rm_denied=0"
#define RM_OFF_STATUS " rm=off rm_hooks=0x0 rm_denied=0"
#define EARLY_ACTIVE 11
#else
#define RM_STATUS ""
#define RM_OFF_STATUS ""
#define EARLY_ACTIVE 8
#endif

static void no_log(const char *fmt, ...) { (void)fmt; }
void (*printk)(const char *, ...) = no_log;

long compat_strncpy_from_user(char *dst, const char *src, long count)
{
    for (long i = 0; i < count; ++i)
        if (!(dst[i] = src[i]))
            return i + 1;
    return count;
}

int compat_copy_to_user(void *dst, const void *src, int n)
{
    if (copy_result != 1)
        return copy_result;
    memcpy(dst, src, n);
    return n;
}

static unsigned long copy_flags(void *dst, const void *src, unsigned long n)
{
    if (fail_copy)
        return n;
    memcpy(dst, src, n);
    return 0;
}

/* The fake addresses are only tokens passed back to hook_wrap. */
static unsigned long lookup(const char *name)
{
#if defined(TEST_DIRECT) || defined(TEST_HYBRID)
    unsigned long symbol = identity_lookup(name);
    if (symbol) return symbol;
#endif
    if (minimal_runtime) return 0;
    if (!strcmp(name, "compat_sys_call_table")) return have_compat;
    if (!strcmp(name, "__arm64_sys_openat2")) return have_openat2;
    if (!strcmp(name, "_copy_from_user")) return have_copy ? (unsigned long)copy_flags : 0;
    if (!strcmp(name, "blkdev_write_iter")) return 10;
    if (!strcmp(name, "block_ioctl")) return 12;
    if (!strcmp(name, "blkdev_ioctl")) return 11;
    if (!strcmp(name, "compat_blkdev_ioctl")) return have_compat ? 13 : 0;
    return 0;
}
unsigned long (*kallsyms_lookup_name)(const char *) = lookup;

hook_err_t hook_wrap(void *addr, int argc, void *before, void *after, void *data)
{
    (void)after;
    (void)data;
    ++block_attempts;
    if ((uintptr_t)addr == 10 && argc == 2) write_cb = before;
    else if ((uintptr_t)addr == 11 && argc == 3 && kver >= VERSION(5, 16, 0)) ioctl_cb = before;
    else if ((uintptr_t)addr == 12 && argc == 3 && kver < VERSION(5, 16, 0)) ioctl_cb = before;
    else if ((uintptr_t)addr == 13 && argc == 3) compat_ioctl_cb = before;
    else return HOOK_BAD_ADDRESS;
    ++active;
    return HOOK_NO_ERR;
}

void hook_unwrap_remove(void *addr, void *before, void *after, int remove)
{
    (void)addr;
    (void)before;
    (void)after;
    active -= remove;
}

hook_err_t hook_syscalln(int nr, int argc, void *before, void *after, void *data)
{
    (void)argc;
    (void)after;
    (void)data;
    if (minimal_runtime && nr != __NR_openat) return HOOK_BAD_ADDRESS;
    if (nr == __NR_openat) {
        if (fail_openat) return HOOK_BAD_ADDRESS;
        openat_cb = before;
#ifdef TEST_DIRECT
    } else if (nr == 45) {
        truncate_cb = before;
#endif
    } else if (nr == 437) {
        ++openat2_attempts;
        openat2_cb = before;
#ifdef TEST_EXACT_RM
    } else if (nr != __NR_execve && nr != __NR_execveat && nr != __NR_unlinkat) {
        return HOOK_BAD_ADDRESS;
#endif
    }
    ++active;
    return HOOK_NO_ERR;
}

hook_err_t hook_compat_syscalln(int nr, int argc, void *before, void *after, void *data)
{
    ++compat_attempts;
    if (nr == 437)
        return hook_syscalln(nr, argc, before, after, data);
#ifdef TEST_DIRECT
    if (full_compat) {
        if (nr == 5 && argc == 3) compat_open_cb = before;
        else if (nr == 8 && argc == 2) compat_creat_cb = before;
        else if (nr == 92 && argc == 2) compat_truncate_cb = before;
        else if (nr == 322 && argc == 4) compat_at_cb = before;
        else return HOOK_BAD_ADDRESS;
        ++active;
        return HOOK_NO_ERR;
    }
#endif
    return HOOK_BAD_ADDRESS;
}

void unhook_syscalln(int nr, void *before, void *after)
{
    (void)nr;
    (void)before;
    (void)after;
    --active;
}

void unhook_compat_syscalln(int nr, void *before, void *after)
{
    unhook_syscalln(nr, before, after);
}

#ifdef TEST_DIRECT
static int test_direct_early(void)
{
    const int files = file_attempts, blocks = block_attempts;
    const char *node = "/dev/block/by-name/userdata";
    unsigned long long how[3] = { O_RDWR | O_TRUNC, 0, 0 };
    char status[192];
    has_syscall_wrapper = minimal_runtime = 0;
    have_compat = have_openat2 = have_copy = full_compat = 1;
    truncate_cb = openat_cb = openat2_cb = NULL;
    CHECK(!module_init(NULL, "pre-kernel-init", NULL));
    CHECK(openat_cb && openat2_cb && truncate_cb && active == EARLY_ACTIVE);
    CHECK(compat_open_cb && compat_creat_cb && compat_at_cb && compat_truncate_cb);
    CHECK(files == file_attempts && blocks == block_attempts && !btf_queries);
    hook_fargs4_t args = { .arg1 = (uintptr_t)node, .arg2 = (uintptr_t)how, .arg3 = sizeof(how) };
    openat2_cb(&args, NULL);
    CHECK(args.skip_origin && (long)args.ret == -EACCES);
    args.skip_origin = 0;
    how[0] = O_RDWR;
    args.arg1 = (uintptr_t)"/dev/block/by-name/modemst1";
    openat2_cb(&args, NULL);
    CHECK(!args.skip_origin);
    args.arg1 = (uintptr_t)node;
    args.arg2 = O_WRONLY;
    compat_at_cb(&args, NULL);
    CHECK(args.skip_origin && (long)args.ret == -EACCES);
    hook_chain4_callback first_path[] = { truncate_cb, compat_creat_cb, compat_open_cb, compat_truncate_cb };
    for (size_t i = 0; i < sizeof(first_path) / sizeof(first_path[0]); ++i) {
        hook_fargs4_t op = { .arg0 = (uintptr_t)node, .arg1 = O_WRONLY };
        first_path[i](&op, NULL);
        CHECK(op.skip_origin && (long)op.ret == -EACCES);
        op.skip_origin = 0;
        op.arg0 = (uintptr_t)"/data/user/0/test/file";
        first_path[i](&op, NULL);
        CHECK(!op.skip_origin);
    }
    CHECK(!module_ctl("status", status, sizeof(status)));
    CHECK(strstr(status, "scope=paths ioctl=off" RM_STATUS) && strstr(status, "profile=paths reason=early"));
    CHECK(strstr(status, "matched=6 denied=6"));
    CHECK(!module_exit(NULL) && !active);
    printf("PASS embedded paths: native and compat, openat2, truncate, creat, ordinary files, radio access\n");
    return 0;
}

static int test_direct_standard(void)
{
    const char *const models[] = { "ro.product.product.model=Pixel 9", "ro.product.product.model=OnePlus 13R" };
    const char *const events[] = { "load-file", "boot-completed" };
    const char *const invalid[] = { "mode=observe", "mode=enforce", "scope=targets", "scope=all-block",
        "profile=oneplus13-b", "profile=standard", "ioctl=off", "ioctl=on", "targets=boot", ";", " " };
    const char *original = contents[PRODUCT];
    char status[192];
    CHECK(module_init(NULL, "paging-init", NULL) == -EOPNOTSUPP && !active && !file_attempts);
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        CHECK(module_init(invalid[i], "load-file", NULL) == -EINVAL && !active);
        CHECK(module_init(invalid[i], "pre-kernel-init", NULL) == -EINVAL && !active);
    }
    for (size_t i = 0; i < sizeof(models) / sizeof(models[0]); ++i) {
        contents[PRODUCT] = models[i];
        for (size_t j = 0; j < sizeof(events) / sizeof(events[0]); ++j) {
            hook_fargs4_t args = { .arg1 = (uintptr_t)"/dev/block/by-name/modemst1", .arg2 = O_RDWR };
            openat_cb = write_cb = ioctl_cb = NULL;
            CHECK(!module_init(j ? "" : NULL, events[j], NULL));
            CHECK(openat_cb && write_cb && ioctl_cb && !btf_queries);
            CHECK(module_ctl("mode=observe", status, sizeof(status)) == -EINVAL);
            openat_cb(&args, NULL);
            CHECK(args.skip_origin && (long)args.ret == -EACCES);
            args.skip_origin = 0;
            write_cb(&args, NULL);
            CHECK(args.skip_origin && (long)args.ret == -EACCES);
            CHECK(!module_ctl("status", status, sizeof(status)));
            CHECK(strstr(status, "mode=enforce scope=all-block ioctl=on"));
            CHECK(strstr(status, "matched=2 denied=2" STANDARD_STATUS "\n"));
            CHECK(!module_exit(NULL) && !active && !open_files && !bad_file);
        }
    }
    contents[PRODUCT] = original;
    return 0;
}
#else
static int test_boot_targets(void)
{
    const char *service_paths[] = {
        "/dev/block/by-name/modemst1", "/dev/block/by-name/modemst2",
        "/dev/block/bootdevice/by-name/fsg", "/dev/block/by-name/fsc",
        "/boot/modem_fs2", "/dev/block/sdd1", "/dev/block/by-name/bootloader"
    };
    const char *boot_paths[] = {
        "/dev/block/by-name/boot_a", "/dev/block/by-name/init_boot",
        "/dev/block/bootdevice/by-name/vendor_boot_b", "/dev/block/by-name/dtbo",
        "/dev/block/by-name/vbmeta_a"
    };
    const char *events[] = { "pre-kernel-init", "load-file" };
    char status[192];
    kver = VERSION(6, 6, 163);
    have_compat = have_openat2 = have_copy = copy_result = 1;
    CHECK(module_init("scope=all-block", events[0], NULL) == -EINVAL && !active);
    CHECK(module_init("ioctl=on", events[0], NULL) == -EINVAL && !active);
    CHECK(module_init("targets=modemst2", events[0], NULL) == -EINVAL && !active);
    for (size_t i = 0; i < sizeof(events) / sizeof(events[0]); ++i) {
        hook_fargs4_t args = { .arg2 = O_RDWR };
        unsigned long long how[3] = { O_RDWR, 0, 0 };
        openat_cb = openat2_cb = NULL;
        CHECK(!module_init(i ? "" : NULL, events[i], NULL));
        CHECK(openat_cb && openat2_cb && !block_attempts);
        for (size_t j = 0; j < sizeof(service_paths) / sizeof(service_paths[0]); ++j) {
            args.arg1 = (uintptr_t)service_paths[j];
            args.arg2 = O_RDWR;
            openat_cb(&args, NULL);
            CHECK(!args.skip_origin);
            args.arg2 = (uintptr_t)how;
            args.arg3 = sizeof(how);
            openat2_cb(&args, NULL);
            CHECK(!args.skip_origin);
        }
        for (size_t j = 0; j < sizeof(boot_paths) / sizeof(boot_paths[0]); ++j) {
            args.arg1 = (uintptr_t)boot_paths[j];
            args.arg2 = O_RDONLY;
            openat_cb(&args, NULL);
            CHECK(!args.skip_origin);
            args.arg2 = O_WRONLY;
            openat_cb(&args, NULL);
            CHECK(args.skip_origin && (long)args.ret == -EACCES);
            args.skip_origin = 0;
        }
        CHECK(!module_ctl("status", status, sizeof(status)));
        CHECK(!strcmp(status, "mode=enforce scope=targets ioctl=off targets=15 hooks=0x21a matched=5 denied=5\n"));
        CHECK(!module_exit(NULL) && !active);
    }
    CHECK(!module_init("mode=observe;scope=targets;ioctl=off", events[0], NULL));
    hook_fargs4_t observe = { .arg1 = (uintptr_t)boot_paths[0], .arg2 = O_RDWR };
    openat_cb(&observe, NULL);
    CHECK(!observe.skip_origin && !block_attempts);
    CHECK(!module_ctl("status", status, sizeof(status)));
    CHECK(strstr(status, "matched=1 denied=0\n"));
    CHECK(!module_exit(NULL) && !active);
    printf("PASS boot targets: no global block hooks, modem I/O paths, boot writes, reload, observe\n");
    return 0;
}
#endif

int main(int argc, char **argv)
{
    char status[192];
    const char path[] = "/dev/block/by-name/boot";
    unsigned long long how[3] = { O_TRUNC, 0, 0 };
    hook_fargs4_t args = { .arg1 = (uintptr_t)path, .arg2 = O_WRONLY };
    struct pt_regs regs = { .regs = { 0, (uintptr_t)path, (uintptr_t)how, sizeof(how) } };

#ifdef TEST_DIRECT
    (void)argv;
    kver = VERSION(6, 6, 1);
    copy_result = 1;
    CHECK(!test_direct_standard());
#else
    if (argc == 2 && !strcmp(argv[1], "boot-targets"))
        return test_boot_targets();
#endif
    CHECK(argc == 1);
    CHECK(module_init("mode=bad", TEST_EVENT, NULL) == -EINVAL && !active);
    kver = VERSION(5, 15, 1);
    fail_openat = 1;
    CHECK(module_init(NULL, TEST_EVENT, NULL) == -EOPNOTSUPP && !active);
    fail_openat = 0;
    copy_result = 1;
    const uint32_t versions[] = { VERSION(4, 19, 157), VERSION(5, 4, 0), VERSION(5, 10, 42),
        VERSION(5, 15, 1), VERSION(5, 16, 0), VERSION(6, 1, 99), VERSION(6, 6, 163), VERSION(6, 12, 4) };
    for (size_t i = 0; i < sizeof(versions) / sizeof(versions[0]); ++i) {
        kver = versions[i];
        openat_cb = write_cb = NULL;
        have_openat2 = kver >= VERSION(5, 6, 0);
        have_copy = !have_openat2;
        CHECK(!module_init(NULL, TEST_EVENT, NULL) && !openat2_attempts);
        CHECK(openat_cb && write_cb);
        CHECK(!module_ctl("status", status, sizeof(status)));
        CHECK(strstr(status, "hooks=0xc0a matched=0 denied=0" STANDARD_STATUS "\n"));
        /* Reproduce the original policy's potential conflict with modem storage. */
        hook_fargs4_t service = { .arg1 = (uintptr_t)"/dev/block/by-name/modemst2",
                                  .arg2 = O_RDWR };
        openat_cb(&service, NULL);
        CHECK(service.skip_origin && (long)service.ret == -EACCES);
        CHECK(write_cb);
        service.skip_origin = 0;
        write_cb(&service, NULL);
        CHECK(service.skip_origin && (long)service.ret == -EACCES);
        CHECK(!module_exit(NULL) && !active);
    }

    have_copy = 1;
    CHECK(!module_init(NULL, TEST_EVENT, NULL) && openat2_attempts == 1);
    CHECK(!compat_attempts && !module_ctl("status", status, sizeof(status)));
    CHECK(strstr(status, "hooks=0xc1a "));
    CHECK(!module_exit(NULL) && !active);
    openat2_attempts = 0;
    have_compat = 1;
    CHECK(!module_init(NULL, TEST_EVENT, NULL) && openat2_attempts == 2);
    CHECK(openat_cb && openat2_cb && write_cb && ioctl_cb && compat_ioctl_cb);
    args.arg1 = (uintptr_t)"/dev/mmcbl-test";
    openat_cb(&args, NULL);
    CHECK(!args.skip_origin);
    args.arg1 = (uintptr_t)"/data/tmp/dev/block/boot";
    openat_cb(&args, NULL);
    CHECK(!args.skip_origin);
    args.arg1 = (uintptr_t)"/dev/mmcblk0p1";
    openat_cb(&args, NULL);
    CHECK(args.skip_origin);
    args.skip_origin = 0;
    args.arg1 = (uintptr_t)path;
    openat_cb(&args, NULL);
    CHECK(args.skip_origin && (long)args.ret == -EACCES);
    args.skip_origin = 0;
    args.arg2 = O_RDONLY;
    openat_cb(&args, NULL);
    CHECK(!args.skip_origin);
    has_syscall_wrapper = 1;
    args.arg0 = (uintptr_t)&regs;
    regs.regs[3] = 8;
    openat2_cb(&args, NULL);
    CHECK(!args.skip_origin);
    regs.regs[3] = sizeof(how);
    fail_copy = 1;
    openat2_cb(&args, NULL);
    CHECK(!args.skip_origin);
    fail_copy = 0;
    openat2_cb(&args, NULL);
    CHECK(args.skip_origin);
    args.skip_origin = 0;
    write_cb(&args, NULL);
    CHECK(args.skip_origin);
    args.skip_origin = 0;
    args.arg1 = 0x1277;
    ioctl_cb(&args, NULL);
    CHECK(args.skip_origin);
    args.skip_origin = 0;
    args.arg1 = 0x125e; /* BLKROGET */
    compat_ioctl_cb(&args, NULL);
    CHECK(!args.skip_origin);
    CHECK(!module_ctl("status", status, sizeof(status)));
    CHECK(!strcmp(status, "mode=enforce scope=all-block ioctl=on" RM_STATUS " targets=15 hooks=0x1e1a matched=5 denied=5" STANDARD_STATUS "\n"));
    CHECK(module_ctl("status", status, 1) == -ENOSPC);
    for (copy_result = -1; copy_result <= 2; ++copy_result)
        if (copy_result != 1)
            CHECK(module_ctl("status", status, sizeof(status)) == -EFAULT);
    CHECK(!module_exit(NULL) && !active);

    copy_result = 1;
#ifndef TEST_DIRECT
    CHECK(!module_init("scope=targets;targets=dtbo,boot;mode=observe;ioctl=off", TEST_EVENT, NULL));
    args.skip_origin = 0;
    openat2_cb(&args, NULL);
    CHECK(!args.skip_origin && !module_ctl("status", status, sizeof(status)));
    CHECK(!strcmp(status, "mode=observe scope=targets ioctl=off targets=2 hooks=0x21a matched=1 denied=0" STANDARD_STATUS "\n"));
    CHECK(!module_exit(NULL) && !active);
#endif

    /* Reload with empty parameters and only the mandatory entry available. */
    minimal_runtime = 1;
    openat_cb = NULL;
    CHECK(!module_init("", TEST_EVENT, NULL) && active == 1 && openat_cb);
    regs.regs[1] = (uintptr_t)"/dev/block/by-name/userdata";
    regs.regs[2] = O_WRONLY;
    openat_cb(&args, NULL);
    CHECK(args.skip_origin && (long)args.ret == -EACCES);
    CHECK(!module_ctl("status", status, sizeof(status)));
#ifdef TEST_DIRECT
    CHECK(!strcmp(status, "mode=enforce scope=block-paths ioctl=off" RM_OFF_STATUS " targets=15 hooks=0x2 matched=1 denied=1" STANDARD_STATUS "\n"));
#else
    CHECK(!strcmp(status, "mode=enforce scope=all-block ioctl=on targets=15 hooks=0x2 matched=1 denied=1" STANDARD_STATUS "\n"));
#endif
    CHECK(!module_exit(NULL) && !active);
#ifdef TEST_DIRECT
    CHECK(!btf_queries && !open_files && !bad_file);
    CHECK(!test_direct_early());
    printf("PASS direct standard: 8 kernel versions, load-file/boot-completed, no parameters, no BTF, enforcement and unload\n");
#else
#ifdef TEST_HYBRID
    CHECK(!btf_queries && !open_files && !bad_file);
    printf("PASS hybrid standard: 8 simulated kernel versions, zero BTF lookups\n");
#endif
    printf("PASS KPM: init, optional hooks, enforce/observe, status, unload\n");
#endif
    return 0;
}
