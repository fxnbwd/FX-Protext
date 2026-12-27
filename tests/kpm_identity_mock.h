/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Only in-memory property files. Short reads split keys and quoted values. */
#ifndef KPM_IDENTITY_MOCK_H
#define KPM_IDENTITY_MOCK_H
extern size_t strlen(const char *);
enum { PRODUCT, ODM, VENDOR, SYSTEM, LEGACY_PRODUCT, LEGACY_ODM, VENDOR_ETC, BOOTCONFIG, CMDLINE, N_FILES };
static const char *const paths[N_FILES] = {
    "/product/etc/build.prop", "/odm/etc/build.prop", "/vendor/build.prop",
    "/system/build.prop", "/product/build.prop", "/odm/build.prop", "/vendor/etc/build.prop",
    "/proc/bootconfig", "/proc/cmdline"
};
static const char *contents[N_FILES] = { [PRODUCT] = "ro.product.product.model=Pixel 9" };
static int open_files, file_attempts, bad_file, fail_read, fail_close, btf_queries;
struct file;

static struct file *mock_open(const char *path, int flags, unsigned short mode)
{
    ++file_attempts;
    if (flags != (O_RDONLY | O_NOFOLLOW | O_NONBLOCK) || mode) bad_file = 1;
    for (int i = 0; i < N_FILES; ++i) {
        if (strcmp(path, paths[i])) continue;
        if (!contents[i]) return (struct file *)(uintptr_t)-ENOENT;
        ++open_files;
        return (struct file *)&contents[i];
    }
    bad_file = 1;
    return NULL;
}

static ssize_t mock_read(struct file *fp, void *dst, size_t n, long long *pos)
{
    if (fail_read && *pos) return -EIO;
    const char *s = *(const char **)fp + *pos;
    if (n > 13) n = 13;
    if (n > strlen(s)) n = strlen(s);
    memcpy(dst, s, n);
    *pos += n;
    return n;
}

static int mock_close(struct file *fp, void *owner)
{
    if (!fp || owner || --open_files) bad_file = 1;
    return fail_close ? -EIO : 0;
}

static unsigned long identity_lookup(const char *name)
{
    if (!strcmp(name, "filp_open")) return (unsigned long)mock_open;
    if (!strcmp(name, "kernel_read")) return (unsigned long)mock_read;
    if (!strcmp(name, "filp_close")) return (unsigned long)mock_close;
    if (!strcmp(name, "__start_BTF") || !strcmp(name, "__stop_BTF")) ++btf_queries;
    return 0;
}
#endif
