/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Combine independent translation units, deliberately without deduplication. */
#include <bpf/btf.h>
#include <bpf/libbpf.h>
#include <stdio.h>

int main(int argc, char **argv)
{
    if (argc != 3)
        return 2;
    struct btf *first = btf__parse(argv[1], NULL);
    if (!first || libbpf_get_error(first))
        return 1;
    struct btf *second = btf__parse(argv[2], NULL);
    if (!second || libbpf_get_error(second)) {
        btf__free(first);
        return 1;
    }
    int rc = 1;
    if (btf__add_btf(first, second) > 0) {
        __u32 size;
        const void *raw = btf__raw_data(first, &size);
        if (raw && fwrite(raw, 1, size, stdout) == size && !fflush(stdout))
            rc = 0;
    }
    btf__free(second);
    btf__free(first);
    return rc;
}
