/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Load-time routing only. Device identity is not authority to write a block
 * device: the OP13 branch must still pass the complete RMT preflight. */
#ifndef FXG_HYBRID_H
#define FXG_HYBRID_H

static const char *selected_profile;
#ifndef FXG_DIRECT
enum device_profile { PROFILE_AUTO, PROFILE_STANDARD, PROFILE_OP13_B };
static enum device_profile requested_profile;
static bool custom_targets;
#endif

enum { MODEL_OTHER = 1, MODEL_OP13 = 2, SLOT_A = 4, SLOT_B = 8, BAD_INFO = 16, MODEL_OSSI = 32 };
enum identity_source { PRODUCT_PROPS, BOOT_CONFIG, CMD_LINE };
struct file;
struct identity_io {
    struct file *(*open)(const char *, int, unsigned short);
    ssize_t (*read)(struct file *, void *, size_t, long long *);
    int (*close)(struct file *, void *);
};

#ifndef FXG_DIRECT
static int parse_profile(const char *name)
{
    if (requested_profile != PROFILE_AUTO) return -EINVAL;
    if (!fxg_strcmp(name, "standard")) requested_profile = PROFILE_STANDARD;
    else if (!fxg_strcmp(name, "oneplus13-b")) requested_profile = PROFILE_OP13_B;
    else return -EINVAL;
    return 0;
}
#endif

static char *trim_value(char *p)
{
    while (*p == ' ' || *p == '\t') ++p;
    size_t n = bounded_length(p, 192);
    while (n && (p[n - 1] == ' ' || p[n - 1] == '\t' || p[n - 1] == '\r')) --n;
    p[n] = 0;
    if (n >= 2 && p[0] == '"' && p[n - 1] == '"') {
        p[n - 1] = 0;
        ++p;
    }
    return p;
}

static unsigned int classify_model(char *value)
{
    /* Stock images can also contain generic chipset or GSI properties.
     * These must not select the standard policy or contradict a retail ID. */
    for (char *p = value; *p; ++p)
        if (*p >= 'A' && *p <= 'Z') *p += 'a' - 'A';
    if (!fxg_strcmp(value, "oneplus13")) return MODEL_OP13;
    if (starts_with(value, "oneplus ")) {
        value = trim_value(value + sizeof("oneplus ") - 1);
        if (!fxg_strcmp(value, "13")) return MODEL_OP13;
    }
#ifdef FXG_DIRECT
    /* Stock PJZ110 images may only expose this shared platform string.
     * It is a hint to run preflight, never proof of model or identity. */
    if (!fxg_strcmp(value, "ossi")) return MODEL_OSSI;
#endif
    if (!*value || !fxg_strcmp(value, "unknown") || !fxg_strcmp(value, "ossi") ||
        !fxg_strcmp(value, "sun") || !fxg_strcmp(value, "oneplus") ||
        starts_with(value, "qssi") || starts_with(value, "sm8750") ||
        starts_with(value, "qualcomm ") || starts_with(value, "generic") ||
        starts_with(value, "aosp_") || starts_with(value, "sdk_gphone")) return 0;
    if (*value == '"' || *value == '\'') return BAD_INFO;
    static const char *const models[] = { "pjz110", "cph2649", "cph2653", "cph2655" };
    for (size_t i = 0; i < sizeof(models) / sizeof(models[0]); ++i)
        if (!fxg_strcmp(value, models[i])) return MODEL_OP13;
    return MODEL_OTHER;
}

static unsigned int identity_row(char *row, enum identity_source source)
{
    char *value = next_field(row, '=');
    if (!value) return 0;
    const char *key = trim_value(row);
    value = trim_value(value);
    if (source != PRODUCT_PROPS) {
        if (fxg_strcmp(key, "androidboot.slot_suffix") && fxg_strcmp(key, "androidboot.slot"))
            return 0;
        if (!fxg_strcmp(value, "_b") || !fxg_strcmp(value, "b")) return SLOT_B;
        if (!fxg_strcmp(value, "_a") || !fxg_strcmp(value, "a")) return SLOT_A;
        return BAD_INFO;
    }
    if (fxg_strcmp(key, "ro.product.product.model") && fxg_strcmp(key, "ro.product.odm.model") &&
        fxg_strcmp(key, "ro.product.vendor.model") && fxg_strcmp(key, "ro.product.model"))
        return 0;
    return classify_model(value);
}

/* Bound time and stack usage even for long system property files. Discard
 * oversized lines as a unit, never re-interpret a suffix as a new key. */
static __attribute__((__noinline__)) unsigned int identity_scan(const struct identity_io *io,
                                                              const char *path,
                                                              enum identity_source source)
{
    struct file *fp = io->open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK, 0);
    if (!fp || (uintptr_t)fp >= (uintptr_t)-4095) return 0;
    char chunk[512], row[192];
    unsigned int facts = 0;
    size_t len = 0;
    long long pos = 0;
    bool skip = false, complete = false;
    for (unsigned int i = 0; i < 256; ++i) {
        ssize_t n = io->read(fp, chunk, sizeof(chunk), &pos);
        if (n < 0 || n > (ssize_t)sizeof(chunk)) {
            pr_err(FXG_NAME ": metadata read failed: %s (%ld)\n", path, (long)n);
            break;
        }
        if (!n) { complete = true; break; }
        for (ssize_t j = 0; j < n; ++j) {
            char c = chunk[j];
            if (c == '\n' || (source == CMD_LINE && (c == ' ' || c == '\t'))) {
                if (!skip && len) {
                    row[len] = 0;
                    facts |= identity_row(row, source);
                }
                len = 0;
                skip = false;
            } else if (!c || len == sizeof(row) - 1) {
                if (!c) facts |= BAD_INFO;
                if (!skip) {
                    row[len] = 0;
                    if (identity_row(row, source)) facts |= BAD_INFO;
                }
                skip = true;
            } else if (!skip) {
                row[len++] = c;
            }
        }
    }
    if (io->close(fp, NULL) || !complete) return BAD_INFO;
    if (len && !skip) {
        row[len] = 0;
        facts |= identity_row(row, source);
    }
    return facts;
}

static unsigned int device_facts(void)
{
    /* Linux <4.14 has a different kernel_read ABI. */
    if (!kallsyms_lookup_name || kver < VERSION(4, 14, 0)) return 0;
    struct identity_io io;
    io.open = (typeof(io.open))kallsyms_lookup_name("filp_open");
    io.read = (typeof(io.read))kallsyms_lookup_name("kernel_read");
    io.close = (typeof(io.close))kallsyms_lookup_name("filp_close");
    if (!io.open || !io.read || !io.close) return 0;
    /* Older Android releases put some of these directly at the partition
     * root. Check all readable sources for a conflicting retail model. */
    static const char *const properties[] = {
        "/product/etc/build.prop", "/product/build.prop",
        "/odm/etc/build.prop", "/odm/build.prop",
        "/vendor/build.prop", "/vendor/etc/build.prop", "/system/build.prop",
    };
    unsigned int facts = 0;
    for (size_t i = 0; i < sizeof(properties) / sizeof(properties[0]); ++i)
        facts |= identity_scan(&io, properties[i], PRODUCT_PROPS);
#ifdef FXG_DIRECT
    if ((facts & (MODEL_OP13 | MODEL_OSSI)) && !(facts & (MODEL_OTHER | BAD_INFO))) {
#else
    if ((facts & MODEL_OP13) || requested_profile == PROFILE_OP13_B) {
#endif
        facts |= identity_scan(&io, "/proc/bootconfig", BOOT_CONFIG);
        facts |= identity_scan(&io, "/proc/cmdline", CMD_LINE);
    }
    return facts;
}

#ifdef FXG_DIRECT
static const char *path_reason;

static void protect_paths(const char *reason)
{
    g_oplus_b = g_all_block = g_ioctl_deny = 0;
    selected_profile = "paths";
    path_reason = reason;
    pr_warn(FXG_NAME ": profile=paths reason=%s; enforcing write-intent paths only\n", reason);
}

static void select_direct(const char *event)
{
    path_reason = NULL;
    g_oplus_b = 0;
    /* Initializing before the Android filesystem exists must not do VFS I/O
     * or deny the radio service's normal O_RDWR access during startup. */
    if (!event || (fxg_strcmp(event, "load-file") && fxg_strcmp(event, "boot-completed"))) {
        protect_paths("early");
        return;
    }
    unsigned int facts = device_facts();
    if ((facts & BAD_INFO) || ((facts & (MODEL_OP13 | MODEL_OSSI)) && (facts & MODEL_OTHER))) {
        protect_paths("metadata");
        return;
    }
    if (facts & MODEL_OTHER) {
        selected_profile = "standard";
    } else if (!(facts & (MODEL_OP13 | MODEL_OSSI))) {
        protect_paths("identity");
        return;
    } else if ((facts & (SLOT_A | SLOT_B)) != SLOT_B) {
        protect_paths("slot");
        return;
    } else {
        selected_profile = "oplus-b";
        g_oplus_b = 1;
    }
    g_all_block = g_ioctl_deny = 1;
}
#else
static int select_device(void)
{
    unsigned int facts = device_facts();
    g_oplus_b = 0;
    if ((facts & BAD_INFO) || ((facts & MODEL_OTHER) && (facts & MODEL_OP13))) {
        pr_err(FXG_NAME ": conflicting or incomplete device metadata\n");
        return -EINVAL;
    }
    if (requested_profile == PROFILE_OP13_B || (facts & MODEL_OP13)) {
        if (requested_profile == PROFILE_STANDARD || (facts & MODEL_OTHER)) {
            pr_err(FXG_NAME ": requested profile conflicts with model\n");
            return -EINVAL;
        }
        if ((facts & (SLOT_A | SLOT_B)) != SLOT_B) {
            pr_err(FXG_NAME ": OP13 requires active B slot, detected=%s\n",
                   (facts & SLOT_A) ? ((facts & SLOT_B) ? "conflict" : "a") : "unknown");
            return -EINVAL;
        }
        if (!g_all_block || !g_ioctl_deny || custom_targets) {
            pr_err(FXG_NAME ": OP13 requires all-block and ioctl=on, no custom targets\n");
            return -EINVAL;
        }
        selected_profile = "oneplus13-b";
        g_oplus_b = 1;
    } else if ((facts & MODEL_OTHER) || requested_profile == PROFILE_STANDARD) {
        selected_profile = "standard";
    } else {
        if (g_enforce) {
            pr_err(FXG_NAME ": model unavailable; confirm device profile before enforcing\n");
            return -EINVAL;
        }
        selected_profile = "unresolved";
    }
    pr_info(FXG_NAME ": profile=%s selection=%s\n", selected_profile,
            requested_profile == PROFILE_AUTO ? "auto" : "manual");
    return 0;
}
#endif
#endif
