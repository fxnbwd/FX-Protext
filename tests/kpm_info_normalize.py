#!/usr/bin/env python3
"""Rewrite .kpm.info into the field order the official builds ship.

KernelPatch itself is order independent: kernel/patch/module/module.c walks the
section one NUL terminated string at a time (get_next_modinfo + next_string).
Real KPM managers are not: they resolve `version=`, `author=` and friends with
a scan that only lands on the right entry when the section is laid out the way
every official FX-Protext release is laid out, i.e.

    description=... \\0 author=... \\0 license=... \\0 version=... \\0 name=... \\0

clang emits the same five globals in the opposite order, which loads fine and
then shows up in the manager with the name but an empty version/author. gcc,
which produced 1.0.0 .. 1.0.6, emits the shipped order; this script restores
that layout after the link.

The section is a NUL separated byte blob, so reordering is a pure permutation
of the existing bytes: the section size never changes and no other ELF field
(offsets, relocations, symbols) is touched.

Usage: kpm_info_normalize.py FILE.kpm [FILE2.kpm ...]
Exit status: 0 = shipped order (rewritten if needed), 1 = unusable, 2 = no section.
"""

import struct
import sys

# Order produced by the official aarch64-none-elf-gcc builds of 1.0.0 .. 1.0.6.
SHIPPED_ORDER = ("description", "author", "license", "version", "name")
REQUIRED = ("name", "version")
SHT_PROGBITS = 1


def _sections(data):
    if data[:4] != b"\x7fELF":
        raise ValueError("not an ELF file")
    if data[4] != 2:
        raise ValueError("not ELF64")
    if data[5] != 1:
        raise ValueError("not little endian")
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize = struct.unpack_from("<H", data, 0x3A)[0]
    e_shnum = struct.unpack_from("<H", data, 0x3C)[0]
    e_shstrndx = struct.unpack_from("<H", data, 0x3E)[0]
    if not e_shoff or not e_shnum or e_shstrndx >= e_shnum:
        raise ValueError("no usable section table")

    def raw(index):
        base = e_shoff + index * e_shentsize
        (name, stype, flags, addr, off, size, link,
         info, align, entsize) = struct.unpack_from("<IIQQQQIIQQ", data, base)
        return {
            "name": name, "type": stype, "flags": flags, "offset": off,
            "size": size, "entsize": entsize,
        }

    strhdr = raw(e_shstrndx)
    strtab = data[strhdr["offset"]:strhdr["offset"] + strhdr["size"]]
    out = []
    for i in range(e_shnum):
        sec = raw(i)
        end = strtab.find(b"\0", sec["name"])
        sec["sname"] = strtab[sec["name"]:end].decode("latin-1")
        out.append(sec)
    return out


def normalize(path):
    with open(path, "rb") as fh:
        data = bytearray(fh.read())

    hits = [s for s in _sections(bytes(data))
            if s["sname"] == ".kpm.info" and s["type"] == SHT_PROGBITS]
    if not hits:
        raise LookupError("no .kpm.info section")
    if len(hits) > 1:
        raise LookupError("multiple .kpm.info sections")
    sec = hits[0]

    off, size = sec["offset"], sec["size"]
    blob = bytes(data[off:off + size])
    fields = [f for f in blob.split(b"\0") if f]
    if not fields:
        raise ValueError(".kpm.info is empty")

    keys = []
    for field in fields:
        if b"=" not in field:
            raise ValueError("malformed .kpm.info entry: %r" % field)
        keys.append(field.split(b"=", 1)[0].decode("latin-1"))
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate keys in .kpm.info")
    missing = [k for k in REQUIRED if k not in keys]
    if missing:
        raise ValueError("missing required key(s): %s" % ",".join(missing))

    by_key = dict(zip(keys, fields))
    order = [k for k in SHIPPED_ORDER if k in by_key]
    order += [k for k in keys if k not in SHIPPED_ORDER]

    rebuilt = b"".join(by_key[k] + b"\0" for k in order)
    if len(rebuilt) != len(blob):
        raise ValueError("reorder changed the section size (%d -> %d)"
                         % (len(blob), len(rebuilt)))

    changed = rebuilt != blob
    if changed:
        with open(path, "r+b") as fh:
            fh.seek(off)
            fh.write(rebuilt)
            fh.flush()
            fh.truncate(len(data))
    return changed, keys, order


def main(argv):
    if len(argv) < 2:
        sys.stderr.write("usage: kpm_info_normalize.py FILE.kpm ...\n")
        return 1
    status = 0
    for path in argv[1:]:
        try:
            changed, was, now = normalize(path)
        except LookupError as exc:
            sys.stderr.write("%s: %s\n" % (path, exc))
            status = status or 2
            continue
        except (OSError, ValueError, struct.error) as exc:
            sys.stderr.write("%s: %s\n" % (path, exc))
            status = 1
            continue
        sys.stdout.write("%s: .kpm.info %s -> %s (%s)\n"
                         % (path, ",".join(was), ",".join(now),
                            "reordered" if changed else "already shipped order"))
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv))
