/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Call the linked KPM's registered callbacks. No process or filesystem I/O. */
#include <compiler.h>
#include <common.h>
#include <kpmodule.h>
#include <kputils.h>
#include <syscall.h>

extern mod_initcall_t module_init;
extern mod_ctl0call_t module_ctl;
extern mod_exitcall_t module_exit;
extern int printf(const char *, ...);
extern int strcmp(const char *, const char *);
extern size_t strlen(const char *);
extern char *strstr(const char *, const char *);
extern void *memcpy(void *, const void *, size_t);

#define CHECK(test) do { if (!(test)) { \
    printf("FAIL rm line %d: %s\n", __LINE__, #test); return 1; \
} } while (0)
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

int has_syscall_wrapper;
uint32_t kver = VERSION(6, 6, 163);
static void no_log(const char *fmt, ...) { (void)fmt; }
void (*printk)(const char *, ...) = no_log;

enum { EXEC, EXECAT, CEXEC, CEXECAT, UNLINKAT, CUNLINKAT, CUNLINK, CRMDIR, OPENAT, SLOTS };
static const struct { int compat, nr, argc; } spec[SLOTS] = {
    {0, 221, 3}, {0, 281, 5}, {1, 11, 3}, {1, 387, 5},
    {0, 35, 3}, {1, 328, 3}, {1, 10, 1}, {1, 40, 1}, {0, 56, 4}
};
static struct { void *fn, *data; } hooks[SLOTS];
static int bad_hook, fail_slot = -1;

static int slot(int compat, int nr)
{
    for (int i = 0; i < SLOTS; ++i)
        if (compat == spec[i].compat && nr == spec[i].nr) return i;
    return -1;
}

static hook_err_t install(int i, int n, void *before, void *after, void *data)
{
    if (i < 0 || i == fail_slot) return HOOK_BAD_ADDRESS;
    if (spec[i].argc != n || !before || after || hooks[i].fn) {
        bad_hook = 1;
        return HOOK_BAD_ADDRESS;
    }
    hooks[i].fn = before;
    hooks[i].data = data;
    return HOOK_NO_ERR;
}

static void uninstall(int i, void *before, void *after)
{
    if (i < 0 || !before || hooks[i].fn != before || after) bad_hook = 1;
    else hooks[i].fn = hooks[i].data = NULL;
}

hook_err_t hook_syscalln(int nr, int n, void *b, void *a, void *data)
{ return install(slot(0, nr), n, b, a, data); }
hook_err_t hook_compat_syscalln(int nr, int n, void *b, void *a, void *data)
{ return install(slot(1, nr), n, b, a, data); }
void unhook_syscalln(int nr, void *b, void *a) { uninstall(slot(0, nr), b, a); }
void unhook_compat_syscalln(int nr, void *b, void *a) { uninstall(slot(1, nr), b, a); }
hook_err_t hook_wrap(void *addr, int n, void *b, void *a, void *data)
{
    (void)addr; (void)n; (void)b; (void)a; (void)data;
    return HOOK_BAD_ADDRESS;
}
void hook_unwrap_remove(void *addr, void *b, void *a, int remove)
{
    (void)addr; (void)b; (void)a; (void)remove;
    bad_hook = 1;
}

/* ARM32 tokens above INT32_MAX check zero extension. The vector itself is
 * in the low-address static image, never on the ARM64 userspace stack. */
#define TOKEN 0xa0001000u
static const char *strings[16];
static uint32_t vector32[16];
static int copy_error, path_error, refs;
static const char *missing;
enum { NORMAL, NOFAULT, NO_COPY };
static int copy_kind;

long compat_strncpy_from_user(char *dst, const char *src, long n)
{
    uintptr_t p = (uintptr_t)src;
    if (p >= TOKEN && p - TOKEN < COUNT(strings)) src = strings[p - TOKEN];
    if (!src || (uintptr_t)src == 1 || (uintptr_t)src > (uintptr_t)-4096) return -EFAULT;
    for (long i = 0; i < n; ++i)
        if (!(dst[i] = src[i])) return i + 1;
    dst[n - 1] = 0;
    return n;
}

int compat_copy_to_user(void *dst, const void *src, int n)
{
    memcpy(dst, src, n);
    return n;
}

static unsigned long copy_user(void *dst, const void *src, unsigned long n)
{
    if (copy_error) return n;
    memcpy(dst, src, n);
    return 0;
}

static long copy_nofault(void *dst, const void *src, size_t n)
{ return copy_user(dst, src, n) ? -EFAULT : 0; }

static int resolve(const char *name, unsigned int flags, const char **out)
{
    if (flags) return -EINVAL;
    if (!strcmp(name, "0") || !strcmp(name, "/storage/emulated/0/Download/.."))
        *out = "/storage/emulated/0";
    else if (!strcmp(name, "0/dwonload")) *out = "/storage/emulated/0/dwonload";
    else if (!strcmp(name, "storage/emulated/0")) *out = "/data/tmp/storage/emulated/0";
    else return -ENOENT;
    ++refs;
    return 0;
}

static char *render(const char **path, char *buf, int len)
{
    size_t n = strlen(*path) + 1;
    if (path_error || n > (size_t)len) return (char *)(long)-ENAMETOOLONG;
    return memcpy(buf + len - n, *path, n);
}
static void release(const char **path) { (void)path; --refs; }

static unsigned long lookup(const char *name)
{
    if (missing && !strcmp(name, missing)) return 0;
    if (!strcmp(name, "compat_sys_call_table") || !strcmp(name, "__arm64_sys_execveat") ||
        !strcmp(name, "__arm64_compat_sys_execveat")) return 1;
    if (copy_kind == NORMAL && !strcmp(name, "_copy_from_user")) return (unsigned long)copy_user;
    if (copy_kind == NOFAULT && !strcmp(name, "copy_from_user_nofault")) return (unsigned long)copy_nofault;
    if (!strcmp(name, "kern_path")) return (unsigned long)resolve;
    if (!strcmp(name, "d_path")) return (unsigned long)render;
    if (!strcmp(name, "path_put")) return (unsigned long)release;
    return 0;
}
unsigned long (*kallsyms_lookup_name)(const char *) = lookup;

static long invoke(int i, uintptr_t a, uintptr_t b, uintptr_t c)
{
    struct pt_regs regs = { .regs = { a, b, c } };
    if (!hooks[i].fn) return 1;
    if (has_syscall_wrapper) { a = (uintptr_t)&regs; b = c = 0; }
    if (spec[i].argc == 5) {
        hook_fargs5_t f = { .arg0 = a, .arg1 = b, .arg2 = c };
        ((hook_chain5_callback)hooks[i].fn)(&f, hooks[i].data);
        return refs ? 1 : f.skip_origin ? (long)f.ret : 0;
    }
    hook_fargs4_t f = { .arg0 = a, .arg1 = b, .arg2 = c };
    ((hook_chain4_callback)hooks[i].fn)(&f, hooks[i].data);
    return refs ? 1 : f.skip_origin ? (long)f.ret : 0;
}

static long command(int i, const char *name, const char *const *argv)
{
    uintptr_t file = (uintptr_t)name, vector = (uintptr_t)argv;
    if (spec[i].compat) {
        strings[0] = name;
        file = TOKEN;
        vector = (uintptr_t)vector32;
        if (vector != (uint32_t)vector) return 1;
        size_t j = 0;
        for (; argv[j]; ++j) {
            if (j + 1 >= COUNT(strings)) return 1;
            strings[j + 1] = argv[j];
            vector32[j] = TOKEN + j + 1;
        }
        vector32[j] = 0;
    }
    return spec[i].argc == 5 ? invoke(i, -100, file, vector) : invoke(i, file, vector, 0);
}

#define CMD(i, exe, ...) command(i, exe, (const char *const[]){ __VA_ARGS__, NULL })
#define RM(i, ...) CMD(i, "/system/bin/rm", "rm", "-rf", __VA_ARGS__)
static int check_commands(int i)
{
    static const char *const deny[] = {
        "/storage/emulated/0/", "/sdcard", "/sdcard/", "/dev/input/", "//dev//./input//",
        "/storage/./emulated//0", "/sdcard/.", "0", "/storage/emulated/0/Download/.."
    };
    static const char *const allow[] = {
        "/storage/emulated/0/dwonload/", "storage/emulated/0/dwonload/", "0/dwonload",
        "/storage/emulated/0/Download", "/sdcard//Download/", "/dev/input/event0",
        "/sdcard/.hidden", "/sdcard-copy", "/dev/input2", "/storage/emulated/00",
        "/storage/emulated/10", "/data/tmp/sdcard", "/SDCARD", "storage/emulated/0",
        "/sdcard/Download/0", "/dev/input/input", "/storage/emulated/0/sdcard",
        "/sdcard//./Download/.", "/sdcard/*", "/dev/input.backup"
    };
    for (size_t j = 0; j < COUNT(deny); ++j) CHECK(RM(i, deny[j]) == -EACCES);
    for (size_t j = 0; j < COUNT(allow); ++j) CHECK(!RM(i, allow[j]));
    CHECK(CMD(i, "rm", "rm", "/sdcard") == -EACCES);
    CHECK(CMD(i, "/system/bin/toybox", "toybox", "rm", "-R", "--", "/dev/input") == -EACCES);
    CHECK(CMD(i, "/system/bin/toybox", "/system/bin/rm", "-rf", "/sdcard") == -EACCES);
    CHECK(CMD(i, "busybox", "busybox", "rm", "-f", "-r", "/sdcard") == -EACCES);
    CHECK(!CMD(i, "busybox", "busybox", "rm", "-f", "-r", "/sdcard/Download"));
    CHECK(CMD(i, "toolbox", "toolbox", "rm", "/storage/emulated/0") == -EACCES);
    CHECK(RM(i, "/sdcard/Download", "/dev/input", "/tmp/test") == -EACCES);
    CHECK(!CMD(i, "/system/bin/ls", "ls", "/sdcard"));
    CHECK(!CMD(i, "toybox", "toybox", "echo", "rm", "-rf", "/sdcard"));
    CHECK(!CMD(i, "sh", "sh", "-c", "echo rm -rf /dev/input"));
    CHECK(!CMD(i, "/data/bin/notrm", "notrm", "-rf", "/storage/emulated/0"));
    CHECK(!CMD(i, "", "rm", "-rf", "/dev/input"));
    CHECK(!CMD(i, "rm", NULL));
    static char long_arg[540] = "/sdcard";
    for (size_t j = 7; j < sizeof(long_arg) - 1; ++j) long_arg[j] = '/';
    long_arg[511] = 'x';
    CHECK(!RM(i, long_arg));
    CHECK(RM(i, long_arg, "/sdcard") == -EACCES);
    CHECK(!RM(i, (const char *)1));
    copy_error = 1;
    CHECK(!RM(i, "/sdcard"));
    copy_error = 0;
    path_error = 1;
    CHECK(!RM(i, "0"));
    path_error = 0;
    return 0;
}

static int check_arg_bounds(void)
{
    const char *args[258] = { "rm" };
    for (size_t j = 1; j < 255; ++j) args[j] = "/sdcard/Download";
    args[255] = "/dev/input/";
    CHECK(command(EXEC, "rm", args) == -EACCES);
    args[255] = "/sdcard/Download";
    args[256] = "/dev/input/";
    CHECK(!command(EXEC, "rm", args));
    args[0] = NULL;
    args[1] = "/dev/input/";
    CHECK(!command(EXEC, "rm", args));
    CHECK(!invoke(EXEC, (uintptr_t)"rm", (uintptr_t)-2, 0));
    strings[0] = "rm";
    CHECK(!invoke(CEXEC, TOKEN, 0xfffffffeu, 0));
    return 0;
}

static int check_entries(void)
{
    for (int i = UNLINKAT; i <= CUNLINKAT; ++i) {
        CHECK(invoke(i, -100, (uintptr_t)"/storage/emulated/0/", 0x200) == -EACCES);
        CHECK(invoke(i, 77, (uintptr_t)"/sdcard", 0) == -EACCES);
        CHECK(!invoke(i, 77, (uintptr_t)"0", 0x200));
        CHECK(!invoke(i, -100, (uintptr_t)"/dev/input/event0", 0));
    }
    CHECK(invoke(CUNLINK, (uintptr_t)"/sdcard", 0, 0) == -EACCES);
    CHECK(invoke(CRMDIR, (uintptr_t)"/dev/input", 0, 0) == -EACCES);
    CHECK(!invoke(CRMDIR, (uintptr_t)"/sdcard/Download", 0, 0));
    return 0;
}

static int unload(void)
{
    CHECK(!module_exit(NULL) && !bad_hook && !refs);
    for (int i = 0; i < SLOTS; ++i) CHECK(!hooks[i].fn);
    return 0;
}

int main(void)
{
    char status[512];
    for (copy_kind = NORMAL; copy_kind <= NOFAULT; ++copy_kind) {
        CHECK(!module_init(NULL, copy_kind == NORMAL ? "pre-kernel-init" : "load-file", NULL));
        CHECK(!module_ctl("status", status, sizeof(status)));
        CHECK(strstr(status, "rm=exact") && strstr(status, "rm_hooks=0xff") && strstr(status, "rm_denied=0"));
        CHECK(RM(EXEC, "/sdcard", "/dev/input") == -EACCES);
        CHECK(!module_ctl("status", status, sizeof(status)) && strstr(status, "rm_denied=1"));
        for (has_syscall_wrapper = 0; has_syscall_wrapper <= 1; ++has_syscall_wrapper) {
            for (int i = EXEC; i <= CEXECAT; ++i) CHECK(!check_commands(i));
            CHECK(!check_arg_bounds());
            CHECK(!check_entries());
        }
        has_syscall_wrapper = 0;
        CHECK(!unload());
    }
    kallsyms_lookup_name = NULL;
    CHECK(!module_init(NULL, "pre-kernel-init", NULL));
    CHECK(!module_ctl("status", status, sizeof(status)) && strstr(status, "rm=entry-only rm_hooks=0x4 "));
    CHECK(!hooks[EXEC].fn && !invoke(UNLINKAT, -100, (uintptr_t)"0", 0x200));
    CHECK(invoke(UNLINKAT, -100, (uintptr_t)"/dev/input/", 0x200) == -EACCES);
    CHECK(!unload());
    kallsyms_lookup_name = lookup;
    copy_kind = NO_COPY;
    CHECK(!module_init("", "pre-kernel-init", NULL));
    CHECK(!module_ctl("status", status, sizeof(status)) && strstr(status, "rm=entry-only"));
    CHECK(!check_entries() && !unload());
    copy_kind = NORMAL;
    static const char *const vfs[] = { "kern_path", "d_path", "path_put" };
    for (size_t i = 0; i < COUNT(vfs); ++i) {
        missing = vfs[i];
        CHECK(!module_init(NULL, "load-file", NULL));
        CHECK(!module_ctl("status", status, sizeof(status)) && strstr(status, "rm=partial"));
        CHECK(!RM(EXEC, "0") && RM(EXEC, "/storage/emulated/0") == -EACCES);
        CHECK(!unload());
    }
    missing = "compat_sys_call_table";
    CHECK(!module_init(NULL, "pre-kernel-init", NULL));
    CHECK(!module_ctl("status", status, sizeof(status)) && strstr(status, "rm=exact rm_hooks=0x7 "));
    CHECK(!hooks[CEXEC].fn && !hooks[CUNLINKAT].fn && !check_commands(EXEC) && !unload());
    missing = NULL;
    for (fail_slot = EXEC; fail_slot <= CRMDIR; ++fail_slot) {
        CHECK(!module_init(NULL, "load-file", NULL) && !hooks[fail_slot].fn);
        CHECK(!module_ctl("status", status, sizeof(status)) && strstr(status, "rm=partial"));
        CHECK(!unload());
    }
    printf("PASS exact rm: roots, children, applets, argv, relative paths, native/compat, fallback and unload\n");
    return 0;
}
