/* SPDX-License-Identifier: GPL-2.0-or-later */
/* ARM64 userspace mocks only: no real syscalls on the paths below. */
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
extern size_t strlen(const char *);
extern char *strstr(const char *, const char *);
extern void *memcpy(void *, const void *, size_t);

#define CHECK(test) do { if (!(test)) { \
    printf("FAIL line %d: %s\n", __LINE__, #test); return 1; \
} } while (0)
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

int has_syscall_wrapper;
uint32_t kver = VERSION(6, 6, 163);
static void no_log(const char *fmt, ...) { (void)fmt; }
void (*printk)(const char *, ...) = no_log;

long compat_strncpy_from_user(char *dst, const char *src, long count)
{
    for (long i = 0; i < count; ++i)
        if (!(dst[i] = src[i])) return i + 1;
    return count;
}

int compat_copy_to_user(void *dst, const void *src, int n)
{
    memcpy(dst, src, n);
    return n;
}

static int bad_read, refs, contexts;
static int fail_get, fail_held_read;
static const char *missing;

#ifdef TEST_UNIVERSAL
static unsigned char btf[16 * 1024 * 1024] __attribute__((aligned(8)));
static size_t btf_size;
extern ssize_t read(int, void *, size_t);
#if defined(TEST_DIRECT) || defined(TEST_HYBRID)
#include "kpm_identity_mock.h"
#ifdef TEST_DIRECT
#define FULL_ARGS NULL
#else
#define FULL_ARGS "mode=enforce;profile=oneplus13-b"
#endif
#else
#define FULL_ARGS "mode=enforce;profile=oplus-b"
#endif
#else
static unsigned char btf[6211772];
static int bad_digest;
static void mock_sha256(const unsigned char *src, unsigned int n, unsigned char *out)
{
    static const unsigned char digest[32] = {
        0x5d,0x1b,0x64,0xba,0xe8,0x88,0x6c,0x0a,0x03,0x8b,0x03,0x43,0x27,0xeb,0x9d,0xfb,
        0x4c,0x06,0xca,0xdf,0x14,0xdb,0x32,0x1e,0x96,0x9b,0xa8,0xaf,0x76,0x60,0x9b,0xd7
    };
    memcpy(out, digest, sizeof(digest));
    if (bad_digest || src != btf || n != sizeof(btf)) out[31] ^= 1;
}
#endif

#include "kpm_rmt_layout.h"

static uint32_t dev;
static void put32(unsigned char *p, uint32_t v) { memcpy(p, &v, sizeof(v)); }
static void putptr(unsigned char *p, void *v) { memcpy(p, &v, sizeof(v)); }

enum { RMT = 1, SHELL, ROOT, EFS, CUSTOM, UNMAPPED };
static const struct { const char *name; unsigned int minor, label; } parts[] = {
    { "modemst1", 90, EFS }, { "modemst2", 91, EFS },
    { "fsg", 92, EFS }, { "fsc", 93, EFS },
    { "oplusdycnvbk", 87, EFS }, { "oplusstanvbk_b", 89, CUSTOM }
};
static uint32_t subject = RMT, object = EFS;
static void current_sid(uint32_t *sid) { *sid = subject; }
static void inode_sid(void *node, uint32_t *sid) { *sid = node == inode ? object : 0; }
static int to_ctx(uint32_t sid, char **ctx, uint32_t *len)
{
    static char *const names[] = {
        NULL, "u:r:vendor_rmt_storage:s0", "u:r:shell:s0", "u:r:su:s0",
        "u:object_r:vendor_modem_efs_partition_device:s0",
        "u:object_r:vendor_custom_ab_block_device:s0"
    };
    if (!sid || sid >= COUNT(names)) return -EINVAL;
    *ctx = names[sid];
    *len = strlen(*ctx) + 1;
    ++contexts;
    return 0;
}
static void release_ctx(char *ctx, uint32_t len)
{
    if (ctx && len == strlen(ctx) + 1) --contexts;
}
#ifdef TEST_UNIVERSAL
enum { VALID, WRONG_SID, NO_ALIAS, DUP_DEV, WRONG_NAME, DISK };
static int preflight_fault;
static int to_sid(const char *label, unsigned int n, unsigned int *sid)
{
    for (unsigned int i = RMT; i < UNMAPPED; ++i) {
        char *ctx;
        unsigned int len;
        if (to_ctx(i, &ctx, &len)) return -EINVAL;
        int match = n + 1 == len && !strcmp(label, ctx);
        release_ctx(ctx, len);
        if (match) {
            *sid = preflight_fault == WRONG_SID ? SHELL : i;
            return 0;
        }
    }
    return -EINVAL;
}

static int lookup_dev(const char *path, unsigned int *nr)
{
    static const char prefix[] = "/dev/block/by-name/";
    for (size_t i = 0; i < sizeof(prefix) - 1; ++i)
        if (path[i] != prefix[i]) return -EINVAL;
    for (size_t i = 0; i < COUNT(parts); ++i) {
        if (strcmp(path + sizeof(prefix) - 1, parts[i].name)) continue;
        if (preflight_fault == NO_ALIAS && i == 5) return -EINVAL;
        const char *name = preflight_fault == WRONG_NAME ? "boot_a" : parts[i].name;
        dev = (8u << 20) + parts[preflight_fault == DUP_DEV ? 0 : i].minor;
        put32(fixture_at(DEV), dev);
        *fixture_at(PARTNO) = preflight_fault == DISK ? 0 : parts[i].minor - 80;
        putptr(fixture_at(META), meta);
        memcpy(fixture_at(VOLNAME), name, strlen(name) + 1);
        *nr = dev;
        return 0;
    }
    return -EINVAL;
}
#endif
static void *get_dev(uint32_t nr)
{
    if (nr != dev) return NULL;
    if (fail_get) {
        fail_get = 0;
        return NULL;
    }
    ++refs;
    return bdev;
}
static void put_dev(void *p) { if (p == bdev) --refs; }
static void *from_host(void *p) { return p == host ? bdev : NULL; }
static long read_field(void *dst, const void *src, size_t n)
{
    if (!src || bad_read) return -EFAULT;
    if (refs && fail_held_read) {
        fail_held_read = 0;
        return -EFAULT;
    }
    src = mock_source(src, n);
    if (!src) return -EFAULT;
    memcpy(dst, src, n);
    return 0;
}

enum { AT, OPEN, WRITE_ITER, IOCTL, COMPAT_IOCTL, ALLOC, N_HOOKS };
static const char *const hooks[] = { "openat", "blkdev_open", "blkdev_write_iter",
                                    "blkdev_ioctl", "compat_blkdev_ioctl", "blkdev_fallocate" };
static hook_chain4_callback callbacks[N_HOOKS];
static int fail_hook = -1, active, bad_unhook;

#ifdef TEST_EXACT_RM
/* Deliberately expose just one rm entry alongside the block callbacks. */
static hook_chain4_callback exec_cb;
static void *exec_data;
static long copy_slot(void *dst, const void *src, size_t n)
{
    memcpy(dst, src, n);
    return 0;
}

static int check_rm_with_radio(void)
{
    const char *args[] = { "rm", "-rf", "/sdcard/Download/", NULL };
    hook_fargs4_t f = { .arg0 = (uintptr_t)"rm", .arg1 = (uintptr_t)args };
    CHECK(exec_cb && exec_data);
    exec_cb(&f, exec_data);
    CHECK(!f.skip_origin);
    args[2] = "/sdcard/";
    exec_cb(&f, exec_data);
    CHECK(f.skip_origin && (long)f.ret == -EACCES);
    return 0;
}
#endif

static unsigned long lookup(const char *name)
{
    if (missing && !strcmp(missing, name)) return 0;
#if defined(TEST_DIRECT) || defined(TEST_HYBRID)
    unsigned long symbol = identity_lookup(name);
    if (symbol) return symbol;
#endif
    if (!strcmp(name, "compat_sys_call_table")) return 1;
    for (int i = OPEN; i < N_HOOKS; ++i)
        if (!strcmp(name, hooks[i])) return (unsigned long)&callbacks[i];
#define SYM(key, value) if (!strcmp(name, key)) return (unsigned long)(value)
#ifdef TEST_EXACT_RM
    SYM("copy_from_user_nofault", copy_slot);
#endif
    SYM("__start_BTF", btf);
#ifdef TEST_UNIVERSAL
    SYM("__stop_BTF", btf + btf_size);
    SYM("lookup_bdev", lookup_dev);
    SYM("security_secctx_to_secid", to_sid);
#else
    SYM("__stop_BTF", btf + sizeof(btf));
    SYM("sha256", mock_sha256);
#endif
    SYM("security_current_getsecid_subj", current_sid);
    SYM("security_inode_getsecid", inode_sid);
    SYM("security_secid_to_secctx", to_ctx);
    SYM("security_release_secctx", release_ctx);
    SYM("blkdev_get_no_open", get_dev);
    SYM("blkdev_put_no_open", put_dev);
    SYM("I_BDEV", from_host);
    SYM("copy_from_kernel_nofault", read_field);
#undef SYM
    return 0;
}
unsigned long (*kallsyms_lookup_name)(const char *) = lookup;

hook_err_t hook_wrap(void *addr, int argc, void *before, void *after, void *data)
{
    static const int narg[] = { 4, 2, 2, 3, 3, 4 };
    (void)data;
    for (int i = AT; i < N_HOOKS; ++i) {
        if (addr != &callbacks[i]) continue;
        if (fail_hook == i || callbacks[i] || !before || after || narg[i] != argc)
            return HOOK_BAD_ADDRESS;
        callbacks[i] = before;
        ++active;
        return HOOK_NO_ERR;
    }
    return HOOK_BAD_ADDRESS;
}

void hook_unwrap_remove(void *addr, void *before, void *after, int remove)
{
    for (int i = AT; i < N_HOOKS; ++i) {
        if (addr != &callbacks[i] || callbacks[i] != before || !remove || after) continue;
        callbacks[i] = NULL;
        --active;
        return;
    }
    bad_unhook = 1;
}

hook_err_t hook_syscalln(int nr, int argc, void *before, void *after, void *data)
{
#ifdef TEST_EXACT_RM
    if (nr == __NR_execve && argc == 3 && before && !after && data && !exec_cb) {
        exec_cb = before;
        exec_data = data;
        return HOOK_NO_ERR;
    }
#endif
    if (nr != __NR_openat) return HOOK_BAD_ADDRESS;
    return hook_wrap(&callbacks[AT], argc, before, after, data);
}
void unhook_syscalln(int nr, void *before, void *after)
{
#ifdef TEST_EXACT_RM
    if (nr == __NR_execve && before == exec_cb && !after) {
        exec_cb = NULL;
        exec_data = NULL;
        return;
    }
#endif
    if (nr != __NR_openat) bad_unhook = 1;
    else hook_unwrap_remove(&callbacks[AT], before, after, 1);
}
hook_err_t hook_compat_syscalln(int nr, int argc, void *before, void *after, void *data)
{
    (void)nr; (void)argc; (void)before; (void)after; (void)data;
    return HOOK_BAD_ADDRESS;
}
void unhook_compat_syscalln(int nr, void *before, void *after)
{
    (void)nr; (void)before; (void)after;
    bad_unhook = 1;
}

#ifndef TEST_DIRECT
static int rejected(const char *args)
{
    int rc = module_init(args, "load-file", NULL);
#ifdef TEST_HYBRID
    if (open_files || bad_file) return 0;
#endif
    return rc < 0 && !active && !bad_unhook && !refs && !contexts;
}

static int test_init(void)
{
    const char *invalid[] = { "ioctl=off", "targets=boot", "mode=bad",
#ifdef TEST_HYBRID
        "profile=standard", "profile=oplus-b", "profile=oneplus13-a", "scope=targets",
        "profile=oneplus13-b;profile=oneplus13-b", "mode=observe;mode=enforce",
        "ioctl=on;ioctl=on", "scope=all-block;scope=all-block", "targets=boot;targets=fsg"
#elif defined(TEST_UNIVERSAL)
        "mode=enforce", "profile=oplus-a", "scope=targets;profile=oplus-b",
        "mode=observe;mode=enforce;profile=oplus-b", "scope=targets;scope=all-block"
#else
        "scope=targets"
#endif
    };
    const char *required[] = { "__start_BTF", "__stop_BTF", "copy_from_kernel_nofault",
#ifndef TEST_UNIVERSAL
        "sha256",
#endif
        "security_current_getsecid_subj", "security_inode_getsecid", "security_secid_to_secctx",
        "security_release_secctx", "blkdev_get_no_open", "blkdev_put_no_open", "I_BDEV" };
    for (size_t i = 0; i < COUNT(invalid); ++i) CHECK(rejected(invalid[i]));
#ifdef TEST_UNIVERSAL
    CHECK(module_init(FULL_ARGS, "pre-kernel-init", NULL) < 0 && !active);
    CHECK(module_init(NULL, NULL, NULL) < 0 && !active);
    btf[0] ^= 1;
    CHECK(rejected(NULL));
    btf[0] ^= 1;
    --btf_size;
    CHECK(rejected(NULL));
    ++btf_size;
    for (preflight_fault = WRONG_SID; preflight_fault <= DISK; ++preflight_fault)
        CHECK(rejected(FULL_ARGS));
    preflight_fault = VALID;
    fail_held_read = 1;
    CHECK(rejected(FULL_ARGS) && !fail_held_read);
    missing = "lookup_bdev";
    CHECK(rejected(FULL_ARGS));
    missing = "security_secctx_to_secid";
    CHECK(rejected(FULL_ARGS));
#else
    kver = VERSION(6, 6, 162);
    CHECK(rejected(NULL));
    kver = VERSION(6, 6, 163);
    bad_digest = 1;
    CHECK(rejected(NULL));
    bad_digest = 0;
#endif
    for (size_t i = 0; i < COUNT(required); ++i) {
        missing = required[i];
        CHECK(rejected(NULL));
    }
    missing = NULL;
    for (int i = AT; i < N_HOOKS; ++i) {
        fail_hook = i;
        CHECK(rejected(NULL));
    }
    fail_hook = -1;
    return 0;
}
#endif

static long result(int i, const void *a, uintptr_t b, unsigned int flags)
{
    hook_fargs4_t args = { .arg0 = (uintptr_t)a, .arg1 = b, .arg2 = flags };
    callbacks[i](&args, NULL);
    if (refs || contexts) return -1;
    return args.skip_origin ? ((long)args.ret < 0 ? (long)args.ret : -1) : 0;
}

#define PATH_RESULT(path, flags) result(AT, NULL, (uintptr_t)(path), flags)
#define OPEN_RESULT() result(OPEN, inode, (uintptr_t)file, 0)
#define WRITE_RESULT() result(WRITE_ITER, iocb, 0, 0)
#define DENY_BOTH() do { CHECK(OPEN_RESULT() == -EACCES); CHECK(WRITE_RESULT() == -EACCES); } while (0)

#ifdef TEST_DIRECT
#include "kpm_direct_checks.h"
#elif defined(TEST_HYBRID)
static int check_routing(void)
{
    char status[352];
    const char *const models[] = { "ro.product.product.model = \"OnePlus 13\"\r\n",
        "ro.product.model=CPH2649", "ro.product.odm.model=OnePlus CPH2653",
        "ro.product.vendor.model=cph2655", "ro.product.product.model=PJZ110" };
    const char *const slot = "androidboot.slot_suffix = \"_b\"\n";
    const uint32_t version = kver;
    int initial = btf_queries;
    contents[PRODUCT] = "ro.product.product.model=OnePlus 13R";
    contents[BOOTCONFIG] = slot;
    CHECK(rejected(FULL_ARGS));
    contents[SYSTEM] = "ro.product.model=OnePlus 13";
    CHECK(rejected(NULL) && rejected("profile=standard"));
    contents[SYSTEM] = NULL;
    CHECK(!module_init(NULL, "load-file", NULL) && !callbacks[OPEN]);
    CHECK(PATH_RESULT("/dev/block/by-name/modemst1", O_RDWR) == -EACCES);
    CHECK(WRITE_RESULT() == -EACCES);
    CHECK(!module_ctl("status", status, sizeof(status)) && strstr(status, "btf=unused profile=standard selection=auto"));
    CHECK(!module_exit(NULL) && !active);
    contents[PRODUCT] = "ro.product.product.model=qssi\nro.product.vendor.model=SM8750";
    CHECK(rejected(NULL));
    CHECK(!module_init("mode=observe", "load-file", NULL));
    CHECK(!module_ctl("status", status, sizeof(status)) && strstr(status, "profile=unresolved"));
    CHECK(!WRITE_RESULT() && !module_exit(NULL) && !active);
    missing = "kernel_read";
    CHECK(rejected(NULL) && rejected(FULL_ARGS));
    CHECK(!module_init("profile=standard", "load-file", NULL));
    CHECK(!module_ctl("status", status, sizeof(status)) && strstr(status, "profile=standard selection=manual"));
    CHECK(!module_exit(NULL) && !active);
    missing = NULL;
    contents[ODM] = "ro.product.odm.model=OnePlus 13";
    contents[VENDOR] = "ro.product.vendor.model=Pixel 9";
    CHECK(rejected(NULL) && rejected(FULL_ARGS) && rejected("profile=standard"));
    contents[VENDOR] = NULL;
    fail_read = 1;
    CHECK(rejected(NULL));
    fail_read = 0;
    fail_close = 1;
    CHECK(rejected(NULL));
    fail_close = 0;
    contents[CMDLINE] = "foo=bar androidboot.slot=a";
    CHECK(rejected(NULL) && rejected(FULL_ARGS));
    contents[BOOTCONFIG] = NULL;
    CHECK(rejected(NULL) && rejected(FULL_ARGS));
    contents[CMDLINE] = NULL;
    CHECK(rejected(NULL) && rejected(FULL_ARGS));
    contents[BOOTCONFIG] = "androidboot.slot_suffix = \"invalid\"";
    CHECK(rejected(NULL));
    contents[BOOTCONFIG] = NULL;
    contents[CMDLINE] = "quiet androidboot.slot=b\tfoo=bar";
    kver = VERSION(5, 15, 42);
    CHECK(rejected(NULL));
    kver = version;
    CHECK(btf_queries == initial);
    contents[ODM] = NULL;
    CHECK(!module_init(FULL_ARGS, "load-file", NULL) && active == N_HOOKS);
    CHECK(!module_ctl("status", status, sizeof(status)) && strstr(status, "profile=oneplus13-b selection=manual"));
    CHECK(!module_exit(NULL) && !active);
    contents[BOOTCONFIG] = slot;
    contents[VENDOR] = "ro.product.vendor.model=Qualcomm Reference";
    const int sources[] = { LEGACY_PRODUCT, SYSTEM, LEGACY_ODM, VENDOR_ETC, PRODUCT };
    for (size_t i = 0; i < COUNT(models); ++i) {
        contents[sources[i]] = models[i];
        CHECK(!module_init(NULL, "load-file", NULL) && active == N_HOOKS);
        CHECK(!module_ctl("status", status, sizeof(status)) && strstr(status, "profile=oneplus13-b selection=auto"));
        CHECK(!module_exit(NULL) && !active && !bad_unhook && !open_files && !bad_file);
        contents[sources[i]] = NULL;
    }
    contents[PRODUCT] = models[COUNT(models) - 1];
    CHECK(btf_queries > initial && !refs && !contexts);
    printf("PASS hybrid routing: model, slot, conflicting/incomplete input, reload, no leaked files\n");
    return 0;
}
#endif

static int test_early_identity(const char *alias)
{
    const uint32_t unavailable[] = { 0, UNMAPPED };
    char status[320];

    /* Before the subject can be identified, a denial is not an RMT miss. */
    for (size_t i = 0; i < COUNT(unavailable); ++i) {
        subject = unavailable[i];
        CHECK(PATH_RESULT(alias, O_RDWR) == -EACCES);
        CHECK(WRITE_RESULT() == -EACCES);
    }
    CHECK(!module_ctl("status", status, sizeof(status)));
    CHECK(strstr(status, "rmt_open=0 rmt_write=0 rmt_miss=0\n"));
#ifdef TEST_UNIVERSAL
    CHECK(strstr(status, "sid_unknown=4 "));
#endif
    subject = RMT;
    CHECK(!PATH_RESULT(alias, O_RDWR));
    return 0;
}

static int test_read_failures(void)
{
    /* Every failed read of a valid request must be observed, release any
     * acquired resources, and leave the next successful request unaffected. */
    const size_t on_open[] = { FLAGS, RDEV, DEV, PARTNO, META, VOLNAME };
    for (size_t i = 0; i < COUNT(on_open); ++i) {
        fail_field = on_open[i];
        CHECK(OPEN_RESULT() == -EACCES && fail_field == COUNT(fields));
    }
    for (size_t i = 0; i < COUNT(fields); ++i) {
        fail_field = i;
        CHECK(WRITE_RESULT() == -EACCES && fail_field == COUNT(fields));
    }
    CHECK(!OPEN_RESULT() && !WRITE_RESULT());
    return 0;
}

int main(int argc, char **argv)
{
    const unsigned int invalid_flags[] = { O_WRONLY, O_RDWR | O_CREAT, O_RDWR | O_TRUNC,
                                            O_RDWR | O_APPEND, O_RDWR | O_PATH };
    const unsigned int destructive[] = { 0x125d, 0x125f, 0x1269, 0x1277, 0x127d, 0x127f };
    const char *node = "/dev/block/sdf10", *alias = "/dev/block/by-name/modemst1";
    char status[320];
#ifdef TEST_UNIVERSAL
    CHECK(argc == 2);
#if defined(TEST_DIRECT) || defined(TEST_HYBRID)
    contents[PRODUCT] = "ro.product.product.model=PJZ110";
    contents[BOOTCONFIG] = "androidboot.slot_suffix = \"_b\"";
#else
    CHECK(!module_init("scope=targets;mode=enforce", "load-file", NULL) && active == 1);
    CHECK(PATH_RESULT("/dev/block/by-name/boot_a", O_RDWR) == -EACCES);
    CHECK(!PATH_RESULT(alias, O_RDWR));
    CHECK(!module_ctl("status", status, sizeof(status)) && strstr(status, "scope=targets ioctl=off"));
    CHECK(!module_exit(NULL) && !active);
#endif
    while (btf_size < sizeof(btf)) {
        ssize_t n = read(0, btf + btf_size, sizeof(btf) - btf_size);
        CHECK(n >= 0);
        if (!n) break;
        btf_size += n;
    }
    CHECK(btf_size > 0);
    if (!strcmp(argv[1], "reject")) {
#ifdef TEST_DIRECT
        CHECK(!check_paths(NULL, "load-file"));
        CHECK(btf_queries);
#else
        CHECK(rejected(NULL) && rejected(FULL_ARGS));
#endif
#if defined(TEST_DIRECT) || defined(TEST_HYBRID)
        int queries = btf_queries;
        contents[PRODUCT] = "ro.product.product.model=Pixel 9";
        CHECK(!module_init(NULL, "load-file", NULL) && btf_queries == queries && !callbacks[OPEN]);
        CHECK(WRITE_RESULT() == -EACCES && !module_exit(NULL) && !active);
#ifdef TEST_DIRECT
        printf("PASS direct: incompatible BTF retains path enforcement; standard unaffected\n");
#else
        printf("PASS hybrid: OP13 rejected; standard policy independent of BTF\n");
#endif
#else
        printf("PASS universal: incompatible BTF rejected before activation\n");
#endif
        return 0;
    }
    if (!strcmp(argv[1], "gki-6.1")) { fixture = GKI61; kver = VERSION(6, 1, 99); }
    else if (!strcmp(argv[1], "gki-6.6")) { fixture = GKI66; kver = VERSION(6, 6, 1); }
    else if (!strcmp(argv[1], "phone")) fixture = GKI66;
    else if (!strcmp(argv[1], "base")) fixture = BASE;
    else if (!strcmp(argv[1], "shifted")) fixture = SHIFTED;
    else return 2;
    replay = 1;
#ifdef TEST_HYBRID
    CHECK(!check_routing());
    CHECK(!test_init());
    CHECK(!module_init(NULL, "load-file", NULL) && active == N_HOOKS);
    CHECK(!module_ctl("status", status, sizeof(status)));
    CHECK(strstr(status, "mode=enforce scope=all-block ioctl=on") && strstr(status, "btf=dynamic profile=oneplus13-b selection=auto"));
#else
    CHECK(!test_init());
    CHECK(!module_init(FULL_ARGS, "load-file", NULL) && active == N_HOOKS);
    CHECK(!module_ctl("status", status, sizeof(status)));
    CHECK(strstr(status, "mode=enforce scope=all-block ioctl=on") && strstr(status, "btf=dynamic profile=oplus-b"));
#ifdef TEST_DIRECT
    CHECK(strstr(status, "profile=oplus-b sid_unknown=0 ") && !strstr(status, "selection="));
#ifdef TEST_EXACT_RM
    CHECK(strstr(status, "rm=partial rm_hooks=0x1 rm_denied=0 "));
    CHECK(!check_rm_with_radio());
    CHECK(!module_ctl("status", status, sizeof(status)) && strstr(status, "rm_denied=1 "));
#endif
#endif
#endif
#else
    if (select_layout(argc, argv)) return 2;
    CHECK(!test_init());
    CHECK(!module_init(NULL, "load-file", NULL) && active == N_HOOKS);
#endif
    putptr(fixture_at(FILP), file);
    putptr(fixture_at(NODE), inode);
    putptr(fixture_at(MAPPING), mapping);
    putptr(fixture_at(HOST), host);
    putptr(fixture_at(META), meta);
    put32(fixture_at(FLAGS), 04410002);
    CHECK(!PATH_RESULT(node, 04410002) && !PATH_RESULT(alias, O_RDWR));
    CHECK(PATH_RESULT("/dev/block/sdf", O_RDWR) == -EACCES);
    CHECK(PATH_RESULT("/dev/block/by-name/modem_a", O_RDWR) == -EACCES);
    CHECK(PATH_RESULT("/dev/block/by-name/boot", O_RDWR) == -EACCES);
    CHECK(PATH_RESULT("/dev/block/by-name/oplusstanvbk_a", O_RDWR) == -EACCES);
    CHECK(PATH_RESULT("/dev/block/by-name/modemst10", O_RDWR) == -EACCES);
    put32(fixture_at(FLAGS), O_RDONLY);
    CHECK(!OPEN_RESULT());
    put32(fixture_at(FLAGS), 04410002);
    for (size_t i = 0; i < COUNT(parts); ++i) {
        dev = (8u << 20) + parts[i].minor;
        put32(fixture_at(RDEV), dev);
        put32(fixture_at(DEV), dev);
        *fixture_at(PARTNO) = parts[i].minor - 80;
        memcpy(fixture_at(VOLNAME), parts[i].name, strlen(parts[i].name) + 1);
        object = parts[i].label;
        if (!i) CHECK(!test_early_identity(alias));
        CHECK(!OPEN_RESULT() && !WRITE_RESULT());
        object = object == CUSTOM ? EFS : CUSTOM;
        DENY_BOTH();
    }
    CHECK(!module_ctl("status", status, sizeof(status)));
    CHECK(strstr(status, "rmt_open=6 rmt_write=6 rmt_miss=12\n"));
    object = CUSTOM;
    memcpy(fixture_at(VOLNAME), "oplusstanvbk_a", sizeof("oplusstanvbk_a"));
    DENY_BOTH();
    /* Device numbers alone are not authority; a held fd must still match. */
    memcpy(fixture_at(VOLNAME), "modemst1", sizeof("modemst1"));
#ifdef TEST_UNIVERSAL
    object = EFS;
    DENY_BOTH();
    dev = (8u << 20) + parts[0].minor;
    put32(fixture_at(RDEV), dev);
    put32(fixture_at(DEV), dev);
    *fixture_at(PARTNO) = 10;
#endif
    object = 0;
    DENY_BOTH();
    object = UNMAPPED;
    DENY_BOTH();
    object = EFS;
    fail_get = 1;
    CHECK(OPEN_RESULT() == -EACCES && !fail_get);
    fail_held_read = 1;
    CHECK(OPEN_RESULT() == -EACCES && !fail_held_read);
    CHECK(!OPEN_RESULT() && !WRITE_RESULT());
    if (replay) CHECK(!test_read_failures());
    for (subject = SHELL; subject <= ROOT; ++subject) {
        CHECK(PATH_RESULT(node, O_RDWR) == -EACCES);
        CHECK(PATH_RESULT(alias, O_RDWR) == -EACCES);
        /* No new global denial on read/write opens via unrecognized paths. */
        CHECK(!OPEN_RESULT() && WRITE_RESULT() == -EACCES);
    }
    subject = RMT;
    for (int entry = IOCTL; entry <= COMPAT_IOCTL; ++entry) {
        for (size_t i = 0; i < COUNT(destructive); ++i)
            CHECK(result(entry, file, destructive[i], 0) == -EACCES);
        CHECK(!result(entry, file, 0x125e, 0)); /* BLKROGET */
    }
    CHECK(result(ALLOC, file, 0, 0) == -EACCES);
    for (size_t i = 0; i < COUNT(invalid_flags); ++i) {
        CHECK(PATH_RESULT(alias, invalid_flags[i]) == -EACCES);
        put32(fixture_at(FLAGS), invalid_flags[i]);
        DENY_BOTH();
    }
    put32(fixture_at(FLAGS), O_RDWR);
    putptr(fixture_at(HOST), NULL);
    CHECK(WRITE_RESULT() == -EACCES);
    putptr(fixture_at(HOST), inode);
    CHECK(WRITE_RESULT() == -EACCES);
    putptr(fixture_at(HOST), host);
    putptr(fixture_at(META), NULL);
    DENY_BOTH();
    putptr(fixture_at(META), meta);
    bad_read = 1;
    DENY_BOTH();
    bad_read = 0;
    put32(fixture_at(DEV), dev + 1);
    DENY_BOTH();
    put32(fixture_at(DEV), dev);
    *fixture_at(PARTNO) = 0;
    DENY_BOTH();
    *fixture_at(PARTNO) = 10;
    memcpy(fixture_at(VOLNAME), "modemst10", sizeof("modemst10"));
    DENY_BOTH();
    memcpy(fixture_at(VOLNAME), "boot_a", sizeof("boot_a"));
    DENY_BOTH();
    CHECK(!module_ctl("status", status, sizeof(status)));
    CHECK(strstr(status, "rmt_open=") && strstr(status, "rmt_write="));
    CHECK(!module_exit(NULL) && !active && !bad_unhook);
#ifdef TEST_DIRECT
    CHECK(!check_paths("", "pre-kernel-init"));
    CHECK(!open_files && !bad_file);
#else
#ifdef TEST_HYBRID
    CHECK(!module_init("mode=observe", "load-file", NULL));
#elif defined(TEST_UNIVERSAL)
    CHECK(!module_init(NULL, "load-file", NULL));
#else
    CHECK(!module_init("mode=observe;scope=all-block;ioctl=on", "pre-kernel-init", NULL));
#endif
    CHECK(!OPEN_RESULT() && !WRITE_RESULT() && !result(ALLOC, file, 0, 0));
    CHECK(!module_ctl("status", status, sizeof(status)));
    CHECK(strstr(status, "denied=0 ") && strstr(status, "rmt_open=0 rmt_write=0 rmt_miss=2\n"));
#ifdef TEST_HYBRID
    CHECK(strstr(status, "mode=observe ") && strstr(status, "btf=dynamic profile=oneplus13-b"));
    CHECK(!open_files && !bad_file);
#elif defined(TEST_UNIVERSAL)
    CHECK(strstr(status, "mode=observe ") && strstr(status, "btf=dynamic profile=none"));
#endif
    CHECK(!module_exit(NULL) && !active && !bad_unhook);
#endif
#if defined(TEST_DIRECT) || defined(TEST_HYBRID)
    /* Reload the same binary with no radio profile after a full OP13 run. */
    contents[PRODUCT] = "ro.product.product.model=Pixel 9";
    contents[VENDOR] = NULL;
    int queries = btf_queries;
    CHECK(!module_init(NULL, "load-file", NULL) && !callbacks[OPEN] && callbacks[WRITE_ITER]);
    CHECK(btf_queries == queries);
    CHECK(PATH_RESULT(alias, O_RDWR) == -EACCES && WRITE_RESULT() == -EACCES);
    CHECK(!module_ctl("status", status, sizeof(status)) && !strstr(status, "rmt_open="));
    CHECK(!module_exit(NULL) && !active && !bad_unhook && !bad_file && !open_files);
#ifdef TEST_EXACT_RM
    CHECK(!exec_cb && !exec_data);
#endif
#endif
    if (replay) {
        CHECK(!unexpected_read);
        for (size_t i = 0; i < COUNT(fields); ++i) CHECK(reads[i]);
        printf("PASS mock replay: layout=%s fields=%zu partitions=%zu ioctl_pairs=%zu refs=%d contexts=%d\n",
               argv[1], COUNT(fields), COUNT(parts), COUNT(destructive), refs, contexts);
        return 0;
    }
    printf("PASS RMT: pinned ABI, hook rollback, SELinux readiness, device refs, partition, fd recheck, observe\n");
    return 0;
}
