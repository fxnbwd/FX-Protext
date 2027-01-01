/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * VFS-level truncate guard (1.0.7).
 *
 * 1.0.6 hooked syscall 45 with hook_syscalln() and copied arg0 as a pathname.
 * On ARM64 that number is __NR_truncate *and* __NR_supercall: KernelPatch and
 * APatch own the same slot for SuperKey authentication. A supercall probe is a
 * call the kernel refuses before getname() (for example truncate(page, -1)
 * returns -EINVAL from the length check), so a stock kernel never touches the
 * probe page. Our old hook did, and that single 512-byte copy faulted the page
 * in: "Target call: 0 -> 1, unexpected read".
 *
 * This guard never registers anything on a syscall table entry. It wraps
 * vfs_truncate(), whose first argument is an already resolved struct path.
 * Everything inspected here is kernel memory, so a caller's page is left
 * exactly as the kernel left it, and the supercall slot stays untouched.
 */
#ifndef FXG_VFS_TRUNC_H
#define FXG_VFS_TRUNC_H

/* struct path is { struct vfsmount *, struct dentry * }. The guard never
 * dereferences either field; it only hands the pair to d_path(). */
struct fxg_vfs_path {
    void *mnt;
    void *dentry;
};

enum { FXG_TRUNC_NAME = FXG_PATH_LEN };

static unsigned long g_vfs_trunc_addr;
static unsigned long long g_trunc_denied;
static unsigned long long g_trunc_miss;
static int g_trunc_ready;
static char *(*g_d_path)(const struct fxg_vfs_path *, char *, int);

/* d_path() returns a pointer inside buf, or an ERR_PTR. Reject anything that is
 * not inside our own buffer instead of trusting the return value.
 *
 * The guard only runs when vfs_truncate() was found by name at init and the
 * hook installed. Its prototype has been `int (const struct path *, loff_t)`
 * since 4.9 and is unchanged through 6.x, which is what the ABI assumption
 * rests on; there is no runtime way to validate a struct path pointer without
 * dereferencing it. */
static int fxg_render_path(const struct fxg_vfs_path *path, char *buf)
{
    char *name;

    if (!path || !g_d_path)
        return 0;
    name = g_d_path(path, buf, FXG_TRUNC_NAME);
    if (!name || (uintptr_t)name - (uintptr_t)buf >= FXG_TRUNC_NAME)
        return 0;
    buf[FXG_TRUNC_NAME - 1] = '\0';
    return 1;
}

/* Runs before the filesystem changes the size, after pathname resolution. A
 * denial produces -EACCES, the same error a read-only mount would give. */
static void before_vfs_truncate(hook_fargs2_t *args, void *udata)
{
    struct fxg_vfs_path *path = (struct fxg_vfs_path *)args->arg0;
    char name[FXG_TRUNC_NAME];

    (void)udata;

    if (!__atomic_load_n(&g_trunc_ready, __ATOMIC_ACQUIRE))
        return;
    if (!fxg_render_path(path, name)) {
        __atomic_fetch_add(&g_trunc_miss, 1, __ATOMIC_RELAXED);
        return;
    }
    /* Keep the same predicate as the retired syscall hook: the whole block
     * family under FXG_DIRECT, the configured target list otherwise. */
    if (!overwrite_matches(name))
        return;
    deny_match(args);
    __atomic_fetch_add(&g_trunc_denied, 1, __ATOMIC_RELAXED);
}

static void install_vfs_truncate(void)
{
    hook_err_t err;

    __atomic_store_n(&g_trunc_ready, 0, __ATOMIC_RELEASE);
    if (!kallsyms_lookup_name)
        return;
    g_vfs_trunc_addr = kallsyms_lookup_name("vfs_truncate");
    g_d_path = (typeof(g_d_path))kallsyms_lookup_name("d_path");
    if (!g_vfs_trunc_addr || !g_d_path) {
        pr_warn(FXG_NAME ": vfs_truncate unavailable, truncate() is covered only by "
                "the open and block-device hooks\n");
        g_vfs_trunc_addr = 0;
        g_d_path = NULL;
        return;
    }
    err = hook_wrap((void *)g_vfs_trunc_addr, 2, before_vfs_truncate, NULL, NULL);
    if (err != HOOK_NO_ERR) {
        pr_warn(FXG_NAME ": vfs_truncate hook failed: %d\n", err);
        g_vfs_trunc_addr = 0;
        return;
    }
    __atomic_store_n(&g_trunc_ready, 1, __ATOMIC_RELEASE);
    pr_info(FXG_NAME ": hooked vfs_truncate, syscall 45 left untouched\n");
}

static void remove_vfs_truncate(void)
{
    __atomic_store_n(&g_trunc_ready, 0, __ATOMIC_RELEASE);
    if (g_vfs_trunc_addr)
        hook_unwrap((void *)g_vfs_trunc_addr, before_vfs_truncate, NULL);
    g_vfs_trunc_addr = 0;
}

static const char *trunc_coverage(void)
{
    return g_vfs_trunc_addr ? "vfs" : "off";
}
#endif
