/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Shared radio-storage checks; only 1.0.2-rmt uses the pinned layout. */
#ifndef FXG_RMT_H
#define FXG_RMT_H

#ifdef FXG_DYNAMIC_BTF
#include "fxg_btf.h"
#define RMT_KIOCB_FILE   bt_offsets[F_FILP]
#define RMT_FILE_FLAGS   bt_offsets[F_FLAGS]
#define RMT_FILE_INODE   bt_offsets[F_INODE]
#define RMT_FILE_MAPPING bt_offsets[F_MAPPING]
#define RMT_MAPPING_HOST bt_offsets[F_HOST]
#define RMT_INODE_RDEV   bt_offsets[F_RDEV]
#define RMT_BDEV_PARTNO  bt_offsets[F_PARTNO]
#define RMT_BDEV_DEV     bt_offsets[F_DEV]
#define RMT_BDEV_META    bt_offsets[F_META]
#define RMT_META_VOLNAME bt_offsets[F_VOLNAME]
static unsigned long long g_sid_unknown;
#else
/* Byte offsets verified against this device's /sys/kernel/btf/vmlinux.
 * Never use them on the strength of a kernel version string alone. */
enum {
    RMT_BTF_SIZE = 6211772,
    RMT_KIOCB_FILE = 0,
    RMT_FILE_FLAGS = 88,
    RMT_FILE_INODE = 184,
    RMT_FILE_MAPPING = 232,
    RMT_MAPPING_HOST = 0,
    RMT_INODE_RDEV = 76,
    RMT_BDEV_PARTNO = 49,
    RMT_BDEV_DEV = 52,
    RMT_BDEV_META = 216,
    RMT_META_VOLNAME = 37,
};

static const unsigned char rmt_btf_sha256[32] = {
    0x5d, 0x1b, 0x64, 0xba, 0xe8, 0x88, 0x6c, 0x0a,
    0x03, 0x8b, 0x03, 0x43, 0x27, 0xeb, 0x9d, 0xfb,
    0x4c, 0x06, 0xca, 0xdf, 0x14, 0xdb, 0x32, 0x1e,
    0x96, 0x9b, 0xa8, 0xaf, 0x76, 0x60, 0x9b, 0xd7,
};
#endif

static struct {
    long (*read)(void *, const void *, size_t);
    void (*current_sid)(unsigned int *);
    void (*inode_sid)(void *, unsigned int *);
    int (*context)(unsigned int, char **, unsigned int *);
    void (*release)(char *, unsigned int);
    void *(*get)(unsigned int);
    void (*put)(void *);
    void *(*from_host)(void *);
} rmt_api;
static unsigned long g_blk_open_addr;
static unsigned long long g_rmt_open, g_rmt_write, g_rmt_miss;
static int g_rmt_ready;

static int rmt_bind(void)
{
#ifdef FXG_DYNAMIC_BTF
    if (!kallsyms_lookup_name || kver < VERSION(6, 1, 0)) return -EOPNOTSUPP;
    unsigned long start = kallsyms_lookup_name("__start_BTF");
    unsigned long end = kallsyms_lookup_name("__stop_BTF");
    if (!start || end <= start || !bt_check((const void *)start, end - start)) {
        pr_err(FXG_NAME ": built-in BTF missing or incompatible\n");
        return -EOPNOTSUPP;
    }
#else
    void (*digest)(const unsigned char *, unsigned int, unsigned char *);
    unsigned long start, end;
    unsigned char hash[32] = { 0 };

    if (kver != VERSION(6, 6, 163) || !kallsyms_lookup_name)
        return -EOPNOTSUPP;
    start = kallsyms_lookup_name("__start_BTF");
    end = kallsyms_lookup_name("__stop_BTF");
    digest = (typeof(digest))kallsyms_lookup_name("sha256");
    if (!start || end <= start || end - start != RMT_BTF_SIZE || !digest)
        return -EOPNOTSUPP;
    digest((const unsigned char *)start, RMT_BTF_SIZE, hash);
    for (size_t i = 0; i < sizeof(hash); ++i)
        if (hash[i] != rmt_btf_sha256[i])
            return -EOPNOTSUPP;
#endif

#define RMT_BIND(member, symbol) do { \
    rmt_api.member = (typeof(rmt_api.member))kallsyms_lookup_name(symbol); \
    if (!rmt_api.member) { \
        pr_err(FXG_NAME ": missing " symbol "\n"); \
        return -EOPNOTSUPP; \
    } \
} while (0)
    RMT_BIND(read, "copy_from_kernel_nofault");
    RMT_BIND(current_sid, "security_current_getsecid_subj");
    RMT_BIND(inode_sid, "security_inode_getsecid");
    RMT_BIND(context, "security_secid_to_secctx");
    RMT_BIND(release, "security_release_secctx");
    RMT_BIND(get, "blkdev_get_no_open");
    RMT_BIND(put, "blkdev_put_no_open");
    RMT_BIND(from_host, "I_BDEV");
#undef RMT_BIND
    return 0;
}

/* Resolve the actual labels at the time of access. The SELinux policy may
 * not exist yet when an embedded KPM initializes. Never trust a comm or UID. */
static int rmt_label(unsigned int sid, const char *expected)
{
    char *ctx = NULL;
    unsigned int n = 0;
    size_t len = bounded_length(expected, 64);
    int ok;

    if (!sid || rmt_api.context(sid, &ctx, &n) || !ctx) {
#ifdef FXG_DYNAMIC_BTF
        __atomic_fetch_add(&g_sid_unknown, 1, __ATOMIC_RELAXED);
#endif
        return 0;
    }
    ok = n == len || (n == len + 1 && !ctx[len]);
    for (size_t i = 0; ok && i < len; ++i)
        ok = ctx[i] == expected[i];
    rmt_api.release(ctx, n);
    return ok;
}

static int rmt_service(void)
{
    unsigned int sid = 0;

#ifdef FXG_HYBRID
    if (!g_oplus_b) return 0;
#endif
    if (!__atomic_load_n(&g_rmt_ready, __ATOMIC_ACQUIRE))
        return 0;
#ifdef FXG_DIRECT
    if (!g_oplus_b) return 0;
#endif
    rmt_api.current_sid(&sid);
    return rmt_label(sid, "u:r:vendor_rmt_storage:s0");
}

static int rmt_normal_io(unsigned long flags)
{
    return (flags & O_ACCMODE) == O_RDWR &&
           !(flags & (O_CREAT | O_TRUNC | O_APPEND | O_PATH));
}

static const char *rmt_device_label(const char *name)
{
    if (!fxg_strcmp(name, "modemst1") || !fxg_strcmp(name, "modemst2") ||
        !fxg_strcmp(name, "fsg") || !fxg_strcmp(name, "fsc") ||
        !fxg_strcmp(name, "oplusdycnvbk"))
        return "u:object_r:vendor_modem_efs_partition_device:s0";
    if (!fxg_strcmp(name, "oplusstanvbk_b"))
        return "u:object_r:vendor_custom_ab_block_device:s0";
    return NULL;
}

/* This only defers a decision. blkdev_open must validate the resolved device
 * before the kernel can grant a writable descriptor. */
static int rmt_defer(const char *path, unsigned long flags)
{
    const char *base = path;

    if (!is_device_path(path) || !rmt_normal_io(flags))
        return 0;
    for (const char *p = path; *p; ++p)
        if (*p == '/')
            base = p + 1;
    if (!rmt_device_label(base)) {
        /* The UFS node letter can change. A raw partition node is only a
         * candidate, never evidence of what partition it names. */
        if (!starts_with(base, "sd") || base[2] < 'a' || base[2] > 'z' || !base[3])
            return 0;
        for (const char *p = base + 3; *p; ++p)
            if (*p < '0' || *p > '9')
                return 0;
    }
    return rmt_service();
}

#define RMT_READ(base, field, out) \
    ((base) && !rmt_api.read(&(out), (const char *)(base) + (field), sizeof(out)))

#ifdef FXG_DYNAMIC_BTF
static const char *const radio_paths[] = {
    "/dev/block/by-name/modemst1", "/dev/block/by-name/modemst2",
    "/dev/block/by-name/fsg", "/dev/block/by-name/fsc",
    "/dev/block/by-name/oplusdycnvbk", "/dev/block/by-name/oplusstanvbk_b",
};
#define RADIO_COUNT (sizeof(radio_paths) / sizeof(radio_paths[0]))
static unsigned int radio_dev[RADIO_COUNT];

static const char *radio_name(size_t i)
{
    return radio_paths[i] + sizeof("/dev/block/by-name/") - 1;
}

static int rmt_partition(void *bdev, unsigned int rdev, char *name)
{
    unsigned int actual;
    unsigned char part;
    void *meta;
    return rdev && (uintptr_t)bdev < (uintptr_t)-4095 &&
           RMT_READ(bdev, RMT_BDEV_DEV, actual) && actual == rdev &&
           RMT_READ(bdev, RMT_BDEV_PARTNO, part) && part &&
           RMT_READ(bdev, RMT_BDEV_META, meta) && meta &&
           !rmt_api.read(name, (const char *)meta + RMT_META_VOLNAME, 64) &&
           bounded_length(name, 64) < 64;
}

/* The caller must have selected the verified slot. Both slot nodes may
 * exist simultaneously; finding the B node alone cannot identify boot slot. */
static int rmt_preflight(void)
{
    int (*to_sid)(const char *, unsigned int, unsigned int *);
    int (*lookup_dev)(const char *, unsigned int *);
    const char *labels[] = { "u:r:vendor_rmt_storage:s0", rmt_device_label("modemst1"),
                             rmt_device_label("oplusstanvbk_b") };
    if (!bt_profile_api) return 0;
    to_sid = (typeof(to_sid))kallsyms_lookup_name("security_secctx_to_secid");
    lookup_dev = (typeof(lookup_dev))kallsyms_lookup_name("lookup_bdev");
    if (!to_sid || !lookup_dev) return 0;
    for (size_t i = 0; i < sizeof(labels) / sizeof(labels[0]); ++i) {
        unsigned int sid = 0;
        if (!labels[i] || to_sid(labels[i], bounded_length(labels[i], 64), &sid) ||
            !rmt_label(sid, labels[i])) return 0;
    }
    for (size_t i = 0; i < RADIO_COUNT; ++i) {
        unsigned int dev = 0;
        char name[64];
        if (lookup_dev(radio_paths[i], &dev) || !dev) return 0;
        for (size_t j = 0; j < i; ++j)
            if (dev == radio_dev[j]) return 0;
        void *bdev = rmt_api.get(dev);
        if (!bdev || (uintptr_t)bdev >= (uintptr_t)-4095) return 0;
        int match = rmt_partition(bdev, dev, name) && !fxg_strcmp(name, radio_name(i));
        rmt_api.put(bdev);
        if (!match) return 0;
        radio_dev[i] = dev;
    }
    return 1;
}
#endif

static int rmt_device(void *node, unsigned int rdev, void *bdev)
{
#ifdef FXG_DYNAMIC_BTF
    unsigned int sid = 0;
    char name[64];
    const char *label;
    if (!rmt_partition(bdev, rdev, name)) return 0;
    if (g_oplus_b) {
        size_t i = 0;
        while (i < RADIO_COUNT && radio_dev[i] != rdev) ++i;
        if (i == RADIO_COUNT || fxg_strcmp(name, radio_name(i))) return 0;
    }
#else
    unsigned int actual, sid = 0;
    unsigned char part;
    void *meta;
    char name[64];
    const char *label;

    if (!rdev || !RMT_READ(bdev, RMT_BDEV_DEV, actual) || actual != rdev ||
        !RMT_READ(bdev, RMT_BDEV_PARTNO, part) || !part ||
        !RMT_READ(bdev, RMT_BDEV_META, meta) ||
        !RMT_READ(meta, RMT_META_VOLNAME, name) ||
        bounded_length(name, sizeof(name)) == sizeof(name))
        return 0;
#endif
    label = rmt_device_label(name);
    if (!label)
        return 0;
    rmt_api.inode_sid(node, &sid);
    return rmt_label(sid, label);
}

static int rmt_allow_open(void *node, unsigned int flags)
{
    unsigned int rdev;
    void *bdev;
    int allowed;

    if (!rmt_normal_io(flags) ||
        !RMT_READ(node, RMT_INODE_RDEV, rdev) || !rdev)
        return 0;
    bdev = rmt_api.get(rdev);
#ifdef FXG_DYNAMIC_BTF
    if ((uintptr_t)bdev >= (uintptr_t)-4095) return 0;
#endif
    if (!bdev)
        return 0;
    allowed = rmt_device(node, rdev, bdev);
    rmt_api.put(bdev);
    return allowed;
}

static void rmt_miss(void)
{
    if (!__atomic_fetch_add(&g_rmt_miss, 1, __ATOMIC_RELAXED))
        pr_warn(FXG_NAME ": RMT access outside verified profile, mode=%s\n",
                g_enforce ? "enforce" : "observe");
}

static void before_blkdev_open(hook_fargs2_t *args, void *udata)
{
#ifdef FXG_DIRECT
    if (!__atomic_load_n(&g_rmt_ready, __ATOMIC_ACQUIRE)) return;
#endif
    unsigned int flags = 0;
    void *file = (void *)args->arg1;
    int readable = RMT_READ(file, RMT_FILE_FLAGS, flags);

    (void)udata;
    /* Other services retain the original path checks and write_iter guard.
     * Do not add a global deny on previously unmatched open aliases. */
    if ((readable && !write_flags(flags)) || !rmt_service())
        return;
    if (!readable || !rmt_allow_open((void *)args->arg0, flags)) {
        rmt_miss();
        deny_match(args);
    } else {
        __atomic_fetch_add(&g_rmt_open, 1, __ATOMIC_RELAXED);
    }
}

/* A writable fd can be older than the KPM or passed to a different process.
 * Use the live file's held bdev, not a fresh lookup by reusable device number.
 * I_BDEV takes the block mapping host, not the /dev node's inode. */
static int rmt_allow_write(void *iocb)
{
    void *file, *node, *mapping, *host;
    unsigned int flags, rdev;

    if (!RMT_READ(iocb, RMT_KIOCB_FILE, file) ||
        !RMT_READ(file, RMT_FILE_FLAGS, flags) || !rmt_normal_io(flags) ||
        !RMT_READ(file, RMT_FILE_INODE, node) ||
        !RMT_READ(node, RMT_INODE_RDEV, rdev) || !rdev ||
        !RMT_READ(file, RMT_FILE_MAPPING, mapping) ||
        !RMT_READ(mapping, RMT_MAPPING_HOST, host) || !host)
        return 0;
    return rmt_device(node, rdev, rmt_api.from_host(host));
}
#undef RMT_READ
#endif
