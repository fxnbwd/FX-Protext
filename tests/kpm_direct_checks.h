/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Direct policy: every successful load must actually reject writes. */
#ifndef KPM_DIRECT_CHECKS_H
#define KPM_DIRECT_CHECKS_H

static int check_paths(const char *args, const char *event)
{
#define BOOT_SET(name) "/dev/block/by-name/" name, "/dev/block/by-name/" name "_a", \
                       "/dev/block/bootdevice/by-name/" name "_b"
    static const char *const boot[] = {
        BOOT_SET("boot"), BOOT_SET("init_boot"), BOOT_SET("vendor_boot"),
        BOOT_SET("dtbo"), BOOT_SET("vbmeta")
    };
#undef BOOT_SET
    static const char *const nodes[] = {
        "/dev/block/by-name/modemst1", "/dev/block/sdf10", "/dev/mmcblk0p1",
        "/dev/block/by-name/userdata", "/dev/block/by-name/boot_a", "/dev/mapper/test"
    };
    static const unsigned int flags[] = { O_WRONLY, O_RDWR | O_CREAT, O_RDWR | O_APPEND, O_RDWR | O_TRUNC };
    char status[352];
    int opens = file_attempts, queries = btf_queries;
    CHECK(!module_init(args, event, NULL));
    if (!event || !strcmp(event, "pre-kernel-init") || !strcmp(event, "post-fs-data"))
        CHECK(file_attempts == opens && btf_queries == queries);
    CHECK(active == 1 && callbacks[AT] && !bad_unhook && !open_files && !bad_file && !refs && !contexts);
    for (int i = OPEN; i < N_HOOKS; ++i) CHECK(!callbacks[i]);
    CHECK(!module_ctl("status", status, sizeof(status)));
    CHECK(strstr(status, "mode=enforce scope=paths ioctl=off") && strstr(status, "matched=0 denied=0"));
    CHECK(strstr(status, "hooks=0x2 ") && strstr(status, "profile=paths reason="));
    CHECK(!strstr(status, "rmt_open=") && !strstr(status, "selection="));
    for (size_t i = 0; i < COUNT(boot); ++i) {
        CHECK(!PATH_RESULT(boot[i], O_RDONLY));
        CHECK(PATH_RESULT(boot[i], O_RDWR) == -EACCES);
    }
    CHECK(!PATH_RESULT("/dev/block/by-name/modemst1", O_RDWR));
    CHECK(!PATH_RESULT("/dev/block/sdf10", 04410002));
    CHECK(!PATH_RESULT("/data/tmp/dev/block/boot_a", O_WRONLY | O_TRUNC));
    CHECK(!module_ctl("status", status, sizeof(status)));
    CHECK(strstr(status, "matched=15 denied=15"));
    for (size_t i = 0; i < COUNT(nodes); ++i) {
        CHECK(!PATH_RESULT(nodes[i], O_RDONLY));
        for (size_t j = 0; j < COUNT(flags); ++j)
            CHECK(PATH_RESULT(nodes[i], flags[j]) == -EACCES);
    }
    CHECK(!module_exit(NULL) && !active && !callbacks[AT] && !bad_unhook);
    return 0;
}

static int check_preflight_failures(void)
{
    static const char *const required[] = {
        "__start_BTF", "__stop_BTF", "copy_from_kernel_nofault", "security_current_getsecid_subj",
        "security_inode_getsecid", "security_secid_to_secctx", "security_release_secctx",
        "blkdev_get_no_open", "blkdev_put_no_open", "I_BDEV", "lookup_bdev", "security_secctx_to_secid"
    };
    btf[0] ^= 1;
    CHECK(!check_paths(NULL, "load-file"));
    btf[0] ^= 1;
    --btf_size;
    CHECK(!check_paths(NULL, "load-file"));
    ++btf_size;
    for (size_t i = 0; i < COUNT(required); ++i) {
        missing = required[i];
        CHECK(!check_paths(NULL, "load-file"));
    }
    missing = NULL;
    for (preflight_fault = WRONG_SID; preflight_fault <= DISK; ++preflight_fault)
        CHECK(!check_paths(NULL, "load-file"));
    preflight_fault = VALID;
    fail_held_read = 1;
    CHECK(!check_paths(NULL, "load-file") && !fail_held_read);
    for (fail_hook = OPEN; fail_hook < N_HOOKS; ++fail_hook)
        CHECK(!check_paths(NULL, "load-file"));
    fail_hook = AT;
    CHECK(module_init(NULL, "load-file", NULL) < 0 && !active);
    CHECK(!module_exit(NULL) && !bad_unhook);
    CHECK(module_init("", "pre-kernel-init", NULL) < 0 && !active);
    CHECK(!module_exit(NULL) && !bad_unhook);
    fail_hook = -1;
    return 0;
}

static int test_init(void)
{
    const char *const slot_b = "androidboot.slot_suffix = \"_b\"\n";
    const char *const model = "ro.product.product.model=PJZ110";
    char status[352];
    CHECK(!check_paths(NULL, NULL));
    CHECK(!check_paths(NULL, "pre-kernel-init"));
    CHECK(!check_paths("", "post-fs-data"));
    contents[PRODUCT] = NULL;
    CHECK(!check_paths(NULL, "load-file"));
    contents[PRODUCT] = model;
    missing = "kernel_read";
    CHECK(!check_paths(NULL, "load-file"));
    missing = NULL;
    contents[VENDOR] = "ro.product.vendor.model=Pixel 9";
    CHECK(!check_paths(NULL, "load-file"));
    contents[VENDOR] = NULL;
    fail_read = 1;
    CHECK(!check_paths(NULL, "load-file"));
    fail_read = 0;
    fail_close = 1;
    CHECK(!check_paths(NULL, "load-file"));
    fail_close = 0;
    contents[CMDLINE] = "quiet androidboot.slot=a";
    CHECK(!check_paths(NULL, "load-file"));
    contents[BOOTCONFIG] = NULL;
    CHECK(!check_paths(NULL, "load-file"));
    contents[CMDLINE] = "quiet";
    CHECK(!check_paths(NULL, "load-file"));
    contents[BOOTCONFIG] = slot_b;
    CHECK(!check_preflight_failures());

    CHECK(!module_init("", "boot-completed", NULL) && active == N_HOOKS);
    CHECK(!module_ctl("status", status, sizeof(status)));
    CHECK(strstr(status, "btf=dynamic profile=oplus-b sid_unknown=0 "));
    CHECK(PATH_RESULT("/dev/block/by-name/boot_a", O_RDWR) == -EACCES);
    CHECK(!PATH_RESULT("/dev/block/by-name/modemst1", O_RDWR));
    CHECK(!module_exit(NULL) && !active && !bad_unhook && !refs && !contexts);

    /* Mirror the failing phone's static metadata. The caller runs the full
     * six-partition tests with these inputs, not the getprop retail model. */
    contents[PRODUCT] = "ro.product.product.model=ossi\n";
    contents[VENDOR] = "ro.product.vendor.model=Pixel 9\n";
    CHECK(!check_paths(NULL, "load-file"));
    contents[VENDOR] = "ro.product.vendor.model=ossi\n";
    CHECK(!check_paths(NULL, "post-fs-data"));
    preflight_fault = WRONG_SID;
    CHECK(!check_paths(NULL, "load-file"));
    preflight_fault = VALID;
    CHECK(!open_files && !bad_file && !refs && !contexts);
    printf("PASS direct routing: early, missing/conflicting identity, BTF, preflight, rollback, PJZ110, ossi\n");
    return 0;
}
#endif
