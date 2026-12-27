/* Offline only, never load. Match arm64's plain char on x86 hosts with
 * gcc -O0 -gbtf -funsigned-char -c. */
typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned int dev_t;
typedef unsigned long size_t;
typedef long ssize_t;
typedef long long loff_t;

#ifdef SHIFTED
# define PREFIX unsigned long padding;
#else
# define PREFIX
#endif

struct inode {
    PREFIX
#ifdef BAD_FIELD
    unsigned long i_rdev;
#else
    dev_t i_rdev;
#endif
};
struct address_space {
    PREFIX
    struct inode *host;
};
struct file {
    PREFIX
#ifdef BAD_SIGN
    int f_flags;
#else
    unsigned int f_flags;
#endif
#ifdef BAD_POINTEE
    struct file *f_inode;
#else
    struct inode *f_inode;
#endif
    struct address_space *f_mapping;
};
struct kiocb {
    PREFIX
    struct file *ki_filp;
};
struct partition_meta_info {
    PREFIX
#ifdef BAD_ARRAY
    u8 volname[63];
#else
    u8 volname[64];
#endif
};
struct block_device {
    PREFIX
#ifdef BAD_BITFIELD
    u8 bd_partno : 7;
#elif !defined(MISSING_FIELD)
    u8 bd_partno;
#endif
    dev_t bd_dev;
    struct partition_meta_info *bd_meta_info;
};
struct iov_iter { int sample; };

long copy_from_kernel_nofault(void *, const void *, size_t) { return 0; }
void security_current_getsecid_subj(u32 *) {}
void security_inode_getsecid(struct inode *, u32 *) {}
#ifdef BAD_PROTO
int security_secid_to_secctx(u32, char *, u32 *) { return 0; }
#else
int security_secid_to_secctx(u32, char **, u32 *) { return 0; }
#endif
void security_release_secctx(char *, u32) {}
#ifdef BAD_ARITY
struct block_device *blkdev_get_no_open(dev_t, _Bool) { return 0; }
#else
struct block_device *blkdev_get_no_open(dev_t) { return 0; }
#endif
void blkdev_put_no_open(struct block_device *) {}
struct block_device *I_BDEV(struct inode *) { return 0; }
#ifndef MISSING_FUNC
int blkdev_open(struct inode *, struct file *) { return 0; }
#endif
#ifdef BAD_RETURN
size_t blkdev_write_iter(struct kiocb *, struct iov_iter *) { return 0; }
#else
ssize_t blkdev_write_iter(struct kiocb *, struct iov_iter *) { return 0; }
#endif
long blkdev_fallocate(struct file *, int, loff_t, loff_t) { return 0; }
long blkdev_ioctl(struct file *, unsigned int, unsigned long) { return 0; }
long compat_blkdev_ioctl(struct file *, unsigned int, unsigned long) { return 0; }
#ifndef NO_CANDIDATES
int security_secctx_to_secid(const char *, u32, u32 *) { return 0; }
int lookup_bdev(const char *, dev_t *) { return 0; }
#endif
