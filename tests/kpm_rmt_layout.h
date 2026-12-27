/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Userspace fixtures. Only the old pinned replay translates offsets. */
#ifndef KPM_RMT_LAYOUT_H
#define KPM_RMT_LAYOUT_H

static unsigned char inode[704], host[704], file[264], mapping[240], iocb[48];
static unsigned char bdev[1168], meta[101];

enum { GKI66, GKI61, BASE, SHIFTED };
enum { FILP, FLAGS, NODE, MAPPING, HOST, RDEV, PARTNO, DEV, META, VOLNAME };

/* GKI offsets independently transcribed from bpftool raw dumps (bits / 8).
 * BASE and SHIFTED are the two small structs in kpm_btf_fixture.c. */
#define FIELD(name, obj, width, gki66, gki61, base) \
    { name, obj, sizeof(obj), width, { gki66, gki61, base, base + 8 } }
static const struct mock_field {
    const char *name;
    unsigned char *object;
    size_t capacity, size;
    unsigned int offset[4];
} fields[] = {
    [FILP]    = FIELD("kiocb.ki_filp",               iocb,    8,   0,    0,  0),
    [FLAGS]   = FIELD("file.f_flags",                file,    4,  88,   64,  0),
    [NODE]    = FIELD("file.f_inode",                file,    8, 184,   32,  8),
    [MAPPING] = FIELD("file.f_mapping",              file,    8, 232,  232, 16),
    [HOST]    = FIELD("address_space.host",          mapping, 8,   0,    0,  0),
    [RDEV]    = FIELD("inode.i_rdev",                inode,   4,  76,   76,  0),
    [PARTNO]  = FIELD("block_device.bd_partno",      bdev,    1,  49, 1008,  0),
    [DEV]     = FIELD("block_device.bd_dev",         bdev,    4,  52,   36,  4),
    [META]    = FIELD("block_device.bd_meta_info",   bdev,    8, 216, 1096,  8),
    [VOLNAME] = FIELD("partition_meta_info.volname", meta,   64,  37,   37,  0),
};
#undef FIELD

static unsigned int fixture, reads[COUNT(fields)];
static size_t fail_field = COUNT(fields);
static int replay, unexpected_read;

static unsigned char *fixture_at(unsigned int id)
{
    return fields[id].object + fields[id].offset[fixture];
}

#ifndef TEST_UNIVERSAL
static unsigned int detected[COUNT(fields)];
/* The writer uses only the table above; the reader uses named probe results.
 * Reject incorrect pairs before interpreting any simulated pointer. */
static int select_layout(int argc, char **argv)
{
    static const char *const names[] = { "gki-6.6", "gki-6.1", "base", "shifted" };
    int seen[COUNT(fields)] = { 0 };
    if (argc == 1) return 0;
    if (argc != 2 + 2 * (int)COUNT(fields)) return -1;
    for (fixture = 0; fixture < COUNT(names); ++fixture)
        if (!strcmp(argv[1], names[fixture])) break;
    if (fixture == COUNT(names)) return -1;
    for (int arg = 2; arg < argc; arg += 2) {
        size_t i = 0;
        while (i < COUNT(fields) && strcmp(argv[arg], fields[i].name)) ++i;
        if (i == COUNT(fields) || seen[i]++) return -1;
        const char *s = argv[arg + 1];
        if (!*s) return -1;
        for (; *s; ++s) {
            if (*s < '0' || *s > '9') return -1;
            detected[i] = detected[i] * 10 + (*s - '0');
            if (detected[i] > fields[i].capacity - fields[i].size) return -1;
        }
        if (detected[i] != fields[i].offset[fixture]) {
            printf("fixture mismatch: %s expected=%u probe=%u\n", fields[i].name,
                   fields[i].offset[fixture], detected[i]);
            return -1;
        }
    }
    replay = 1;
    return 0;
}
#endif

static const void *mock_source(const void *src, size_t size)
{
    if (!replay) return src;
    for (size_t i = 0; i < COUNT(fields); ++i) {
        const struct mock_field *f = &fields[i];
#ifdef TEST_UNIVERSAL
        if (src != fixture_at(i) || size != f->size) continue;
#else
        if (src != f->object + f->offset[GKI66] || size != f->size) continue;
#endif
        ++reads[i];
        if (fail_field == i) {
            fail_field = COUNT(fields);
            return NULL;
        }
#ifdef TEST_UNIVERSAL
        return src;
#else
        return f->object + detected[i];
#endif
    }
    unexpected_read = 1;
    return NULL;
}
#endif
