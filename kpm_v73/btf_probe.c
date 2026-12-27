/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Host-side only. Inspect type metadata, never load a program or open a device. */
#include <bpf/btf.h>
#include <bpf/libbpf.h>
#include <stdio.h>
#include <string.h>

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

#include "btf_schema.h"

static bool named(const struct btf *btf, __u32 off, const char *want)
{
    const char *s = btf__name_by_offset(btf, off);
    return s && !strcmp(s, want);
}

/* Preserve pointer depth and const-qualified pointees, including const void. */
static const struct btf_type *unalias(const struct btf *btf, __u32 id)
{
    for (int i = 0; i < 32; ++i) {
        const struct btf_type *t = btf__type_by_id(btf, id);
        if (!t || !btf_is_typedef(t))
            return t;
        id = t->type;
    }
    return NULL;
}

static bool integer(const struct btf_type *t, unsigned int bytes, bool sign)
{
    return btf_is_int(t) && t->size == bytes && btf_int_bits(t) == 8 * bytes &&
           !btf_int_offset(t) && btf_int_encoding(t) == (sign ? BTF_INT_SIGNED : 0);
}

static bool matches(const struct btf *btf, __u32 id, enum shape want)
{
    const struct btf_type *t = unalias(btf, id);
    if (!t)
        return false;
    switch (want) {
    case VOID: return btf_is_void(t);
    case U8: return integer(t, 1, false);
    case U32: return integer(t, 4, false);
    case S32: return integer(t, 4, true);
    case U64: return integer(t, 8, false);
    case S64: return integer(t, 8, true);
    case VOLNAME:
        return btf_is_array(t) && btf_array(t)->nelems == 64 &&
               matches(btf, btf_array(t)->type, U8);
    default: break;
    }
    if (!btf_is_ptr(t) || !(t = unalias(btf, t->type)))
        return false;
    if (want == CONST_VOID_P || want == CONST_CHAR_P) {
        if (!btf_is_const(t) || !(t = unalias(btf, t->type)))
            return false;
    }
    switch (want) {
    case VOID_P: case CONST_VOID_P: return btf_is_void(t);
    case U32_P: return integer(t, 4, false);
    case CHAR_PP:
        if (!btf_is_ptr(t) || !(t = unalias(btf, t->type)))
            return false;
        /* fall through */
    case CHAR_P: case CONST_CHAR_P:
        return named(btf, t->name_off, "char") &&
               (integer(t, 1, false) || integer(t, 1, true));
    default:
        return owners[want] && btf_is_struct(t) && named(btf, t->name_off, owners[want]);
    }
}

struct result {
    unsigned int count, offset;
    const char *error;
};

static const char *check_member(const struct btf *btf, const struct btf_type *t,
                                const struct field *field, struct result *r)
{
    int index = -1;
    for (int i = 0; i < btf_vlen(t); ++i) {
        if (!named(btf, btf_members(t)[i].name_off, field->name))
            continue;
        if (index >= 0)
            return "duplicate-member";
        index = i;
    }
    if (index < 0)
        return "missing-member";
    __u32 id = btf_members(t)[index].type;
    __u32 bits = btf_member_bit_offset(t, index);
    if (btf_member_bitfield_size(t, index) || bits % 8)
        return "bitfield-or-unaligned";
    if (!matches(btf, id, field->type))
        return "member-type";
    __s64 size = btf__resolve_size(btf, id);
    if (size <= 0 || bits / 8 > t->size || size > t->size - bits / 8)
        return "out-of-bounds";
    if (r->count && r->offset != bits / 8)
        return "conflicting-offset";
    r->offset = bits / 8;
    return NULL;
}

static const char *check_function(const struct btf *btf, const struct btf_type *fn,
                                  const struct prototype *want)
{
    const struct btf_type *t = btf__type_by_id(btf, fn->type);
    if (!t || !btf_is_func_proto(t) || btf_vlen(fn) == BTF_FUNC_EXTERN)
        return "no-definition";
    if (!matches(btf, t->type, want->result))
        return "return-type";
    unsigned int n = 0;
    while (want->args[n] != END)
        ++n;
    if (btf_vlen(t) != n)
        return "argument-count";
    for (unsigned int i = 0; i < n; ++i)
        if (!matches(btf, btf_params(t)[i].type, want->args[i]))
            return "argument-type";
    return NULL;
}

static int probe(const struct btf *btf)
{
    struct result members[COUNT(fields)] = {0}, protos[COUNT(functions)] = {0};
    size_t width = btf__pointer_size(btf);
    bool little = btf__endianness(btf) == BTF_LITTLE_ENDIAN;
    bool layout = width == 8 && little, api = true;
    printf("pointer_bytes=%zu endian=%s\n", width, little ? "little" : "big");

    /* A name may have several definitions in one vmlinux. A good first hit
     * cannot override a conflicting or incomplete definition later on. */
    for (__u32 id = 1; id < btf__type_cnt(btf); ++id) {
        const struct btf_type *t = btf__type_by_id(btf, id);
        if (btf_is_struct(t)) {
            for (size_t i = 0; i < COUNT(fields); ++i) {
                struct result *r = &members[i];
                if (!named(btf, t->name_off, fields[i].owner))
                    continue;
                if (!r->error)
                    r->error = check_member(btf, t, &fields[i], r);
                ++r->count;
            }
        } else if (btf_is_func(t)) {
            for (size_t i = 0; i < COUNT(functions); ++i) {
                struct result *r = &protos[i];
                if (!named(btf, t->name_off, functions[i].name))
                    continue;
                if (!r->error)
                    r->error = check_function(btf, t, &functions[i]);
                ++r->count;
            }
        }
    }
    for (size_t i = 0; i < COUNT(fields); ++i) {
        const struct result *r = &members[i];
        printf("field=%s.%s definitions=%u ", fields[i].owner, fields[i].name, r->count);
        if (r->count && !r->error)
            printf("offset=%u\n", r->offset);
        else {
            printf("error=%s\n", r->error ? r->error : "missing-struct");
            layout = false;
        }
    }
    for (size_t i = 0; i < COUNT(functions); ++i) {
        const struct result *r = &protos[i];
        bool ok = r->count && !r->error;
        bool extra = functions[i].exploratory;
        printf("%s=%s definitions=%u result=%s\n", extra ? "candidate" : "function",
               functions[i].name, r->count, ok ? "match" : (r->error ? r->error : "missing"));
        if (!extra && !ok)
            api = false;
    }
    printf("layout=%s functions=%s\n", layout ? "match" : "mismatch", api ? "match" : "mismatch");
    puts("radio_policy=unverified runtime=unverified embedded_boot=unverified");
    return layout && api ? 0 : 1;
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: %s <raw-BTF-or-ELF>\n", argv[0]);
        return 2;
    }
    struct btf *btf = btf__parse(argv[1], NULL);
    if (!btf || libbpf_get_error(btf)) {
        fprintf(stderr, "error=cannot-parse-btf file=%s\n", argv[1]);
        return 2;
    }
    int rc = probe(btf);
    btf__free(btf);
    return rc;
}
