/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Only the immutable, built-in, little-endian vmlinux BTF is accepted. */
#ifndef FXG_BTF_H
#define FXG_BTF_H
#include "btf_schema.h"

enum {
    BT_INT = 1, BT_PTR, BT_ARRAY, BT_STRUCT, BT_UNION, BT_ENUM, BT_FWD,
    BT_TYPEDEF, BT_VOLATILE, BT_CONST, BT_RESTRICT, BT_FUNC, BT_PROTO,
    BT_VAR, BT_DATASEC, BT_FLOAT, BT_DECL_TAG, BT_TYPE_TAG, BT_ENUM64,
};
enum { BT_STEP = 256, BT_SLOTS = 2048, BT_LIMIT = 16 * 1024 * 1024 };
struct bt_view {
    const uint32_t *types;
    const char *strings;
    uint32_t words, bytes, count;
};
/* Sparse type index, used only at init. No allocator or kernel BTF API. */
static uint32_t bt_index[BT_SLOTS];
static uint32_t bt_offsets[FXG_MEMBERS];
static bool bt_profile_api;

static unsigned int bt_kind(const uint32_t *t) { return (t[1] >> 24) & 31; }
static unsigned int bt_len(const uint32_t *t) { return t[1] & 65535; }

static unsigned int bt_words(const uint32_t *t)
{
    unsigned int n = bt_len(t);
    switch (bt_kind(t)) {
    case BT_INT: case BT_VAR: case BT_DECL_TAG: return n ? 0 : 4;
    case BT_ARRAY: return n ? 0 : 6;
    case BT_STRUCT: case BT_UNION: case BT_DATASEC: case BT_ENUM64: return 3 + 3 * n;
    case BT_ENUM: case BT_PROTO: return 3 + 2 * n;
    case BT_FUNC: return n <= 2 ? 3 : 0;
    case BT_PTR: case BT_FWD: case BT_TYPEDEF: case BT_VOLATILE: case BT_CONST:
    case BT_RESTRICT: case BT_FLOAT: case BT_TYPE_TAG: return n ? 0 : 3;
    default: return 0;
    }
}

static bool bt_init(struct bt_view *v, const uint32_t *h, size_t size)
{
    if (!h || ((uintptr_t)h & 3) || size < 25 || size > BT_LIMIT ||
        h[0] != 0x0001eb9f || h[1] != 24 || h[2] || (h[3] & 3) ||
        h[3] > size - 25 || h[4] != h[3] || h[5] != size - 24 - h[3])
        return false;
    v->types = h + 6;
    v->words = h[3] / 4;
    v->strings = (const char *)(v->types + v->words);
    v->bytes = h[5];
    if (v->strings[0] || v->strings[v->bytes - 1]) return false;
    v->count = 0;
    for (uint32_t pos = 0; pos < v->words;) {
        const uint32_t *t = v->types + pos;
        if (v->words - pos < 3 || t[0] >= v->bytes || (t[1] & 0x60ff0000u) ||
            v->count >= BT_STEP * BT_SLOTS) return false;
        unsigned int n = bt_words(t);
        if (!n || n > v->words - pos) return false;
        if (!(v->count % BT_STEP)) bt_index[v->count / BT_STEP] = pos;
        ++v->count;
        pos += n;
    }
    return true;
}

static bool bt_name(const struct bt_view *v, unsigned int off, const char *s)
{
    if (off >= v->bytes) return false;
    const char *p = v->strings + off;
    while (*s && *s == *p) { ++s; ++p; }
    return *s == *p;
}

static const uint32_t *bt_type(const struct bt_view *v, uint32_t id)
{
    /* BTF id zero represents void, not an invalid lookup. */
    static const uint32_t void_type[3] = {0};
    for (unsigned int depth = 0; depth < 32; ++depth) {
        if (!id) return void_type;
        if (id > v->count) return NULL;
        --id;
        const uint32_t *t = v->types + bt_index[id / BT_STEP];
        for (unsigned int n = id % BT_STEP; n; --n) t += bt_words(t);
        if (bt_kind(t) != BT_TYPEDEF) return t;
        id = t[2];
    }
    return NULL;
}

static bool bt_int(const uint32_t *t, unsigned int width, bool sign)
{
    return bt_kind(t) == BT_INT && t[2] == width && t[3] == (width * 8 | ((unsigned int)sign << 24));
}

static bool bt_shape(const struct bt_view *v, uint32_t id, enum shape want)
{
    const uint32_t *t = bt_type(v, id);
    if (!t) return false;
    switch (want) {
    case VOID: return !bt_kind(t);
    case U8: return bt_int(t, 1, false);
    case U32: case S32: return bt_int(t, 4, want == S32);
    case U64: case S64: return bt_int(t, 8, want == S64);
    case VOLNAME:
        return bt_kind(t) == BT_ARRAY && t[5] == 64 &&
               (t = bt_type(v, t[3])) && bt_int(t, 1, false);
    default: break;
    }
    if (bt_kind(t) != BT_PTR || !(t = bt_type(v, t[2]))) return false;
    if (want == CONST_VOID_P || want == CONST_CHAR_P) {
        if (bt_kind(t) != BT_CONST || !(t = bt_type(v, t[2]))) return false;
    }
    if (want == CHAR_PP) {
        if (bt_kind(t) != BT_PTR || !(t = bt_type(v, t[2]))) return false;
        want = CHAR_P;
    }
    switch (want) {
    case VOID_P: case CONST_VOID_P: return !bt_kind(t);
    case U32_P: return bt_int(t, 4, false);
    case CHAR_P: case CONST_CHAR_P:
        return bt_name(v, t[0], "char") && (bt_int(t, 1, false) || bt_int(t, 1, true));
    default:
        return want >= FILE_P && want <= ITER_P && bt_kind(t) == BT_STRUCT &&
               bt_name(v, t[0], owners[want]);
    }
}

static unsigned int bt_width(enum shape type)
{
    return type == U8 ? 1 : type == U32 ? 4 : type == VOLNAME ? 64 : 8;
}

static bool bt_member(const struct bt_view *v, const uint32_t *t, unsigned int i, bool seen)
{
    const struct field *f = fields + i;
    const uint32_t *found = NULL;
    for (unsigned int j = 0; j < bt_len(t); ++j) {
        const uint32_t *m = t + 3 + j * 3;
        if (m[0] >= v->bytes) return false;
        if (!bt_name(v, m[0], f->name)) continue;
        if (found) return false;
        found = m;
    }
    if (!found || (found[2] & 7) || ((t[1] >> 31) && (found[2] >> 24)) ||
        !bt_shape(v, found[1], f->type)) return false;
    unsigned int off = found[2] / 8, width = bt_width(f->type);
    if (off > 65535 || off > t[2] || width > t[2] - off ||
        (width != 64 && off % width) || (seen && bt_offsets[i] != off)) return false;
    bt_offsets[i] = off;
    return true;
}

static bool bt_function(const struct bt_view *v, const uint32_t *fn, const struct prototype *p)
{
    const uint32_t *t = bt_type(v, fn[2]);
    if (bt_len(fn) == 2 || !t || bt_kind(t) != BT_PROTO || bt_len(t) > 4 ||
        !bt_shape(v, t[2], p->result)) return false;
    for (unsigned int i = 0; i < bt_len(t); ++i)
        if (!p->args[i] || !bt_shape(v, t[4 + 2 * i], p->args[i])) return false;
    return p->args[bt_len(t)] == END;
}

static bool bt_check(const void *base, size_t size)
{
    struct bt_view v;
    unsigned int seen = 0, valid = 0, invalid = 0;
    const unsigned int nfunc = sizeof(functions) / sizeof(functions[0]);
    if (!bt_init(&v, base, size)) return false;
    for (uint32_t pos = 0; pos < v.words;) {
        const uint32_t *t = v.types + pos;
        pos += bt_words(t);
        if (bt_kind(t) == BT_STRUCT) {
            for (unsigned int i = 0; i < FXG_MEMBERS; ++i) {
                if (!bt_name(&v, t[0], fields[i].owner)) continue;
                if (!bt_member(&v, t, i, seen & (1u << i))) return false;
                seen |= 1u << i;
            }
        } else if (bt_kind(t) == BT_FUNC) {
            for (unsigned int i = 0; i < nfunc; ++i) {
                if (!bt_name(&v, t[0], functions[i].name)) continue;
                if (bt_function(&v, t, functions + i)) valid |= 1u << i;
                else invalid |= 1u << i;
            }
        }
    }
    if (seen != (1u << FXG_MEMBERS) - 1) return false;
    for (unsigned int i = 0; i < FXG_MEMBERS; ++i) {
        for (unsigned int j = 0; j < i; ++j) {
            if (fxg_strcmp(fields[i].owner, fields[j].owner)) continue;
            if (bt_offsets[i] < bt_offsets[j] + bt_width(fields[j].type) &&
                bt_offsets[j] < bt_offsets[i] + bt_width(fields[i].type)) return false;
        }
    }
    bt_profile_api = true;
    for (unsigned int i = 0; i < nfunc; ++i) {
        if ((valid & ~invalid) & (1u << i)) continue;
        if (!functions[i].exploratory) return false;
        bt_profile_api = false;
    }
    return true;
}
#endif
