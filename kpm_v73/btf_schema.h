/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef FXG_BTF_SCHEMA_H
#define FXG_BTF_SCHEMA_H
enum shape {
    END, VOID, U8, U32, S32, U64, S64, VOLNAME,
    VOID_P, CONST_VOID_P, U32_P, CHAR_P, CHAR_PP, CONST_CHAR_P,
    FILE_P, INODE_P, MAPPING_P, BDEV_P, META_P, KIOCB_P, ITER_P,
};
static const char *const owners[] = {
    [FILE_P] = "file", [INODE_P] = "inode", [MAPPING_P] = "address_space",
    [BDEV_P] = "block_device", [META_P] = "partition_meta_info",
    [KIOCB_P] = "kiocb", [ITER_P] = "iov_iter",
};

enum fxg_member {
    F_FILP, F_FLAGS, F_INODE, F_MAPPING, F_HOST, F_RDEV, F_PARTNO, F_DEV,
    F_META, F_VOLNAME, FXG_MEMBERS
};
static const struct field {
    const char *owner, *name;
    enum shape type;
} fields[FXG_MEMBERS] = {
    [F_FILP]    = {"kiocb", "ki_filp", FILE_P},
    [F_FLAGS]   = {"file", "f_flags", U32},
    [F_INODE]   = {"file", "f_inode", INODE_P},
    [F_MAPPING] = {"file", "f_mapping", MAPPING_P},
    [F_HOST]    = {"address_space", "host", INODE_P},
    [F_RDEV]    = {"inode", "i_rdev", U32},
    [F_PARTNO]  = {"block_device", "bd_partno", U8},
    [F_DEV]     = {"block_device", "bd_dev", U32},
    [F_META]    = {"block_device", "bd_meta_info", META_P},
    [F_VOLNAME] = {"partition_meta_info", "volname", VOLNAME},
};

static const struct prototype {
    const char *name;
    enum shape result, args[5];
    bool exploratory;
} functions[] = {
    {"copy_from_kernel_nofault", S64, {VOID_P, CONST_VOID_P, U64}, false},
    {"security_current_getsecid_subj", VOID, {U32_P}, false},
    {"security_inode_getsecid", VOID, {INODE_P, U32_P}, false},
    {"security_secid_to_secctx", S32, {U32, CHAR_PP, U32_P}, false},
    {"security_release_secctx", VOID, {CHAR_P, U32}, false},
    {"blkdev_get_no_open", BDEV_P, {U32}, false},
    {"blkdev_put_no_open", VOID, {BDEV_P}, false},
    {"I_BDEV", BDEV_P, {INODE_P}, false},
    {"blkdev_open", S32, {INODE_P, FILE_P}, false},
    {"blkdev_write_iter", S64, {KIOCB_P, ITER_P}, false},
    {"blkdev_fallocate", S64, {FILE_P, S32, S64, S64}, false},
    {"blkdev_ioctl", S64, {FILE_P, U32, U64}, false},
    {"compat_blkdev_ioctl", S64, {FILE_P, U32, U64}, false},
    /* Optional for observation, mandatory for the universal enforcement check. */
    {"security_secctx_to_secid", S32, {CONST_CHAR_P, U32, U32_P}, true},
    {"lookup_bdev", S32, {CONST_CHAR_P, U32_P}, true},
};
#endif
