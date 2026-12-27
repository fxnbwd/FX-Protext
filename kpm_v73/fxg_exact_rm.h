/* SPDX-License-Identifier: GPL-2.0-or-later */
/* A recursive remover visits the children before removing the directory.
 * Check its operands before execution; never treat a child as a root hit. */
#ifndef FXG_EXACT_RM_H
#define FXG_EXACT_RM_H

enum { RM_ARG_LIMIT = 256, RM_AT_FDCWD = -100 };
static unsigned long long rm_denied;
static unsigned int rm_hooks, rm_expected;

/* The SDK only forward-declares struct path. Its two pointer slots are
 * owned by the VFS; do not inspect either field or cache a reference. */
struct rm_path { void *opaque[2]; };
static struct {
    int (*lookup)(const char *, unsigned int, struct rm_path *);
    char *(*render)(const struct rm_path *, char *, int);
    void (*put)(const struct rm_path *);
    fxg_copy_from_user_fn copy_slot;
    long (*copy_nofault)(void *, const void __user *, size_t);
} rm_api;

static bool rm_root(const char *path)
{
    return !fxg_strcmp(path, "/storage/emulated/0") ||
           !fxg_strcmp(path, "/sdcard") || !fxg_strcmp(path, "/dev/input");
}

static const char *rm_basename(const char *path)
{
    const char *base = path;
    for (; *path; ++path)
        if (*path == '/') base = path + 1;
    return base;
}

static bool rm_can_resolve(void)
{
    return rm_api.lookup && rm_api.render && rm_api.put;
}

static bool rm_resolved_root(const char *path)
{
    struct rm_path held;
    char buf[64];
    if (!rm_can_resolve() || rm_api.lookup(path, 0, &held)) return false;
    char *name = rm_api.render(&held, buf, sizeof(buf));
    rm_api.put(&held);
    if ((uintptr_t)name - (uintptr_t)buf >= sizeof(buf)) return false;
    buf[sizeof(buf) - 1] = 0;
    return rm_root(name);
}

static bool rm_target(char *path, int dirfd)
{
    bool absolute = *path == '/', parent = false;
    if (!absolute && dirfd != RM_AT_FDCWD) return false;

    /* Collapse separators and "." in the private copy only. Resolving ".."
     * lexically would give a wrong answer across a symlink or mount point. */
    char *src = path, *dst = path;
    while (*src) {
        while (*src == '/') ++src;
        if (!*src) break;
        if (src[0] == '.' && (!src[1] || src[1] == '/')) {
            ++src;
            continue;
        }
        if (src[0] == '.' && src[1] == '.' && (!src[2] || src[2] == '/'))
            parent = true;
        if (absolute || dst != path) *dst++ = '/';
        while (*src && *src != '/') *dst++ = *src++;
    }
    *dst = 0;
    if (absolute && !parent) return rm_root(path);

    /* Most unlinkat calls need no VFS lookup, including ordinary files. */
    const char *base = rm_basename(path);
    if (fxg_strcmp(base, "0") && fxg_strcmp(base, "input") &&
        fxg_strcmp(base, "sdcard") && fxg_strcmp(base, "..")) return false;
    return rm_resolved_root(path);
}

static const char __user *rm_arg(uintptr_t argv, unsigned int index, bool compat)
{
    uintptr_t ptr = 0;
    size_t width = compat ? sizeof(uint32_t) : sizeof(ptr);
    uintptr_t off = width * index;
    uintptr_t limit = compat ? 0xffffffffu : (uintptr_t)-1;
    if (!argv || argv > limit - off - (width - 1)) return NULL;
    const void __user *slot = (const void __user *)(argv + off);
    /* On little-endian ARM64 a four-byte copy leaves the high word zero. */
    if (rm_api.copy_slot) {
        if (rm_api.copy_slot(&ptr, slot, width)) return NULL;
    } else if (!rm_api.copy_nofault || rm_api.copy_nofault(&ptr, slot, width)) {
        return NULL;
    }
    return (const char __user *)ptr;
}

static bool rm_multicall(const char *name)
{
    return !fxg_strcmp(name, "toybox") || !fxg_strcmp(name, "busybox") ||
           !fxg_strcmp(name, "toolbox");
}

static bool rm_command(char *buf, uintptr_t argv, bool compat)
{
    unsigned int first = 1;
    const char *program = rm_basename(buf);
    bool direct = !fxg_strcmp(program, "rm");
    if (!direct && !rm_multicall(program)) return false;
    const char __user *arg0 = rm_arg(argv, 0, compat);
    if (!arg0) return false;
    if (!direct) {
        if (!copy_user_path(buf, arg0)) return false;
        const char *applet = rm_basename(buf);
        if (fxg_strcmp(applet, "rm")) {
            if (!rm_multicall(applet) || !copy_user_path(buf, rm_arg(argv, 1, compat)) ||
                fxg_strcmp(buf, "rm")) return false;
            first = 2;
        }
    }
    /* Do not tokenize shell text or inspect an unrelated program's argv.
     * A match rejects the entire invocation, including earlier operands. */
    for (unsigned int i = first; i < RM_ARG_LIMIT; ++i) {
        const char __user *arg = rm_arg(argv, i, compat);
        if (!arg) break;
        if (!copy_user_path(buf, arg) || buf[0] == '-') continue;
        if (rm_target(buf, RM_AT_FDCWD)) return true;
    }
    return false;
}

enum rm_op { RM_EXEC, RM_EXECAT, RM_UNLINKAT, RM_UNLINK };
struct rm_call {
    int nr, argc;
    enum rm_op op;
    bool compat;
};

/* Index is the corresponding bit in rm_hooks. ARM32 numbers are from
 * the ARM64 compat syscall table, not the native AArch64 ABI. */
static const struct rm_call rm_calls[] = {
    { __NR_execve,   3, RM_EXEC,     false },
    { __NR_execveat, 5, RM_EXECAT,   false },
    { __NR_unlinkat, 3, RM_UNLINKAT, false },
    {  11, 3, RM_EXEC,     true },
    { 387, 5, RM_EXECAT,   true },
    { 328, 3, RM_UNLINKAT, true },
    {  10, 1, RM_UNLINK,   true },
    {  40, 1, RM_UNLINK,   true }, /* rmdir */
};
#define RM_CALL_COUNT (sizeof(rm_calls) / sizeof(rm_calls[0]))

static void before_rm(void *args, void *data)
{
    if (!data || !__atomic_load_n(&g_rmt_ready, __ATOMIC_ACQUIRE)) return;
    const struct rm_call *call = data;
    int index = call->op == RM_EXECAT || call->op == RM_UNLINKAT;
    uintptr_t filename = syscall_argn(args, index);
    if (call->compat) filename = (uint32_t)filename;
    char buf[FXG_PATH_LEN];
    if (!copy_user_path(buf, (const char __user *)filename)) return;
    if (call->op == RM_EXEC || call->op == RM_EXECAT) {
        uintptr_t argv = syscall_argn(args, index + 1);
        if (call->compat) argv = (uint32_t)argv;
        if (!rm_command(buf, argv, call->compat)) return;
    } else {
        int dirfd = call->op == RM_UNLINKAT ? (int)syscall_argn(args, 0) : RM_AT_FDCWD;
        if (!rm_target(buf, dirfd)) return;
    }
    deny_match(args);
    __atomic_fetch_add(&rm_denied, 1, __ATOMIC_RELAXED);
}

static const char *rm_coverage(void)
{
    if (!rm_hooks) return "off";
    if (rm_hooks == rm_expected && rm_can_resolve()) return "exact";
    if (!(rm_hooks & 0x1bU)) return "entry-only"; /* no execve or execveat */
    return "partial";
}

static void install_rm_guard(int compat)
{
    rm_denied = rm_hooks = rm_expected = 0;
    rm_api = (typeof(rm_api)){ .copy_slot = g_copy_from_user };
    if (kallsyms_lookup_name) {
        /* Older kernels can have checked user copies but no openat2. */
        if (!rm_api.copy_slot)
            rm_api.copy_slot = (fxg_copy_from_user_fn)(kallsyms_lookup_name("_copy_from_user") ?:
                                                       kallsyms_lookup_name("copy_from_user"));
        if (!rm_api.copy_slot)
            rm_api.copy_nofault = (typeof(rm_api.copy_nofault))kallsyms_lookup_name("copy_from_user_nofault");
        rm_api.lookup = (typeof(rm_api.lookup))kallsyms_lookup_name("kern_path");
        rm_api.render = (typeof(rm_api.render))kallsyms_lookup_name("d_path");
        rm_api.put = (typeof(rm_api.put))kallsyms_lookup_name("path_put");
    }
    for (size_t i = 0; i < RM_CALL_COUNT; ++i) {
        const struct rm_call *c = &rm_calls[i];
        if (c->compat && !compat) continue;
        rm_expected |= 1u << i;
        if ((c->op == RM_EXEC || c->op == RM_EXECAT) &&
            !rm_api.copy_slot && !rm_api.copy_nofault) continue;
        if (c->op == RM_EXECAT && kver < VERSION(3, 19, 0)) continue;
        hook_err_t err = c->compat
            ? hook_compat_syscalln(c->nr, c->argc, before_rm, NULL, (void *)c)
            : hook_syscalln(c->nr, c->argc, before_rm, NULL, (void *)c);
        if (err == HOOK_NO_ERR) rm_hooks |= 1u << i;
        else pr_warn(FXG_NAME ": optional hook rm[%d] unavailable: %d\n", c->nr, err);
    }
}

static void remove_rm_guard(void)
{
    for (size_t i = 0; i < RM_CALL_COUNT; ++i) {
        if (!(rm_hooks & (1u << i))) continue;
        const struct rm_call *c = &rm_calls[i];
        if (c->compat) unhook_compat_syscalln(c->nr, before_rm, NULL);
        else unhook_syscalln(c->nr, before_rm, NULL);
    }
    rm_hooks = 0;
}
#endif
