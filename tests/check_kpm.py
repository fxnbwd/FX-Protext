#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Static audit of a FX-Protext .kpm (no device, no root, no toolchain).

Checks the two things that matter for the "发现APatch 的鉴权密钥" detector:

  * which syscall numbers the module registers, decoded from the
    install_optional / install_compat_optional call sites in fxg_init;
  * whether the local symbol table still carries before_truncate (1.0.6 and
    older) or before_vfs_truncate (1.0.7).

Exit status: 0 = clean 1.0.7 image, 1 = leak markers found, 2 = unusable file.
"""

import struct
import sys

# Order the official gcc builds of 1.0.0 .. 1.0.6 ship. clang reverses it, and
# managers that resolve version= with a layout dependent scan then show no
# version at all. tests/kpm_info_normalize.py restores this order after linking.
SHIPPED_INFO_ORDER = ("description", "author", "license", "version", "name")

WHITELIST = {
    "compat_copy_to_user", "compat_strncpy_from_user", "has_syscall_wrapper",
    "hook_compat_syscalln", "hook_syscalln", "hook_unwrap_remove", "hook_wrap",
    "kallsyms_lookup_name", "kver", "printk", "unhook_compat_syscalln",
    "unhook_syscalln",
}
SUPERCALL = 45
COMPAT_TRUNCATE = 92


def load(path):
    data = open(path, "rb").read()
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise SystemExit(f"{path}: not a 64-bit little-endian ELF")
    machine = struct.unpack_from("<H", data, 0x12)[0]
    etype = struct.unpack_from("<H", data, 0x10)[0]
    shoff = struct.unpack_from("<Q", data, 0x28)[0]
    shent = struct.unpack_from("<H", data, 0x3A)[0]
    shnum = struct.unpack_from("<H", data, 0x3C)[0]
    shstrndx = struct.unpack_from("<H", data, 0x3E)[0]
    secs = []
    for i in range(shnum):
        o = shoff + i * shent
        name, typ, _flags, _addr, off, size, link, info, _al, entsize = \
            struct.unpack_from("<IIQQQQIIQQ", data, o)
        secs.append(dict(nam=name, typ=typ, off=off, size=size,
                         link=link, info=info, entsize=entsize))
    base = secs[shstrndx]["off"]
    for s in secs:
        p = base + s["nam"]
        s["name"] = data[p:data.index(b"\0", p)].decode("utf-8", "replace")
    syms, index = [], {}
    for s in secs:
        if s["typ"] != 2:          # SHT_SYMTAB
            continue
        strt = secs[s["link"]]["off"]
        for i in range(s["size"] // 24):
            o = s["off"] + i * 24
            stn, sti, _sto, shn, val, sz = struct.unpack_from("<IBBHQQ", data, o)
            p = strt + stn
            nm = data[p:data.index(b"\0", p)].decode("utf-8", "replace")
            syms.append(dict(name=nm, shn=shn, val=val, size=sz, info=sti))
            index[i] = syms[-1]
        break
    return dict(data=data, secs=secs, syms=syms, index=index,
                machine=machine, etype=etype)


def section(elf, name):
    for s in elf["secs"]:
        if s["name"] == name:
            return s
    return None


def movimm(w):
    """mov wN,#imm16 / mov xN,#imm16 (MOVZ only; enough for syscall numbers)."""
    if (w & 0xFF800000) == 0x52800000:
        return (w & 31, (w >> 5) & 0xFFFF, "w")
    if (w & 0xFF800000) == 0xD2800000:
        return (w & 31, (w >> 5) & 0xFFFF, "x")
    return None


def bl_target(w, pc):
    if (w & 0xFC000000) != 0x94000000:
        return None
    imm = w & 0x03FFFFFF
    if imm & 0x02000000:
        imm -= 0x04000000
    return (pc + imm * 4) & 0xFFFFFFFF


def call_sites(elf):
    """BL sites that call an imported symbol, decoded from .rela.text.

    Needed because -O2 inlines install_optional()/install_vfs_truncate() away
    when the build uses clang; the direct hook_syscalln() call then carries the
    syscall number as an immediate.
    """
    text = section(elf, ".text")
    if not text:
        return []
    blob = elf["data"][text["off"]:text["off"] + text["size"]]
    out = []
    for s in elf["secs"]:
        if s["typ"] != 4 or s["info"] >= len(elf["secs"]):
            continue
        if elf["secs"][s["info"]]["name"] != ".text":
            continue
        for i in range(s["size"] // 24):
            o = s["off"] + i * 24
            r_off, r_info, _add = struct.unpack_from("<QQq", elf["data"], o)
            if (r_info & 0xFFFFFFFF) != 283:      # R_AARCH64_CALL26
                continue
            si = r_info >> 32
            sym = elf["index"].get(si)
            if not sym or sym["name"] not in ("hook_syscalln", "hook_compat_syscalln"):
                continue
            nr = None
            for back in range(4, 64, 4):
                j = r_off - back
                if j < 0:
                    break
                mi = movimm(struct.unpack_from("<I", blob, j)[0])
                if mi and mi[0] == 0:
                    nr = mi[1]
                    break
            out.append((sym["name"], nr))
    return out


def install_sites(elf):
    text = section(elf, ".text")
    if not text:
        raise SystemExit("no .text section")
    blob = elf["data"][text["off"]:text["off"] + text["size"]]
    funcs = {s["val"]: s["name"] for s in elf["syms"]
             if s["shn"] != 0 and (s["info"] & 0xF) == 2}
    targets = {a: n for a, n in funcs.items()
               if n in ("install_optional", "install_compat_optional")}
    sites = []
    for off in range(0, len(blob) - 4, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        tgt = bl_target(w, off)
        if tgt not in targets:
            continue
        nr = None
        for back in range(4, 64, 4):
            j = off - back
            if j < 0:
                break
            wj = struct.unpack_from("<I", blob, j)[0]
            mi = movimm(wj)
            if mi and mi[0] == 0:
                nr = mi[1]
                break
        sites.append((targets[tgt], nr))
    return sites


def metadata(elf):
    s = section(elf, ".kpm.info")
    if not s:
        return {}
    raw = elf["data"][s["off"]:s["off"] + s["size"]]
    out = {}
    for item in raw.split(b"\0"):
        txt = item.decode("utf-8", "replace")
        if "=" in txt:
            k, v = txt.split("=", 1)
            out[k] = v
    return out


def info_order(elf):
    s = section(elf, ".kpm.info")
    if not s:
        return []
    raw = elf["data"][s["off"]:s["off"] + s["size"]]
    return [item.split(b"=", 1)[0].decode("utf-8", "replace")
            for item in raw.split(b"\0") if b"=" in item]


def has_string(elf, needle):
    pat = needle.encode() + b"\0"
    return elf["data"].find(pat) >= 0


def main(path):
    elf = load(path)
    meta = metadata(elf)
    names = {s["name"] for s in elf["syms"] if s["shn"] != 0}
    imports = sorted({s["name"] for s in elf["syms"]
                      if s["shn"] == 0 and s["name"]})
    sites = install_sites(elf) + call_sites(elf)

    print(f"file      : {path}")
    print(f"elf       : type={elf['etype']} machine=0x{elf['machine']:x} "
          f"({'aarch64' if elf['machine'] == 0xB7 else 'unexpected'})")
    print(f"module    : name={meta.get('name','?')} version={meta.get('version','?')}")
    order = info_order(elf)
    print(f"info      : {','.join(order) or '-'}")
    print(f"imports   : {len(imports)} -> {', '.join(imports) if imports else '-'}")
    uniq = []
    for item in sites:
        if item not in uniq:
            uniq.append(item)
    print("installs  : " + (", ".join(
        f"{fn}(nr={nr})" for fn, nr in uniq) or "none"))

    problems = []
    extra = [i for i in imports if i not in WHITELIST]
    if extra:
        problems.append(f"non-whitelisted imports: {', '.join(extra)}")
    for fn, nr in sites:
        if nr == SUPERCALL:
            problems.append("registers a hook on syscall 45 (__NR_supercall)")
        if nr == COMPAT_TRUNCATE:
            problems.append("registers a hook on syscall 92 (compat truncate)")

    if "before_truncate" in names:
        problems.append("local symbol before_truncate still present")
    if "before_vfs_truncate" not in names:
        problems.append("local symbol before_vfs_truncate missing")
    if "g_trunc_denied" not in names:
        problems.append("local symbol g_trunc_denied missing (no VFS truncate guard)")
    known = [k for k in order if k in SHIPPED_INFO_ORDER]
    if known != [k for k in SHIPPED_INFO_ORDER if k in known]:
        problems.append(".kpm.info is not in the shipped order "
                        f"({'/'.join(SHIPPED_INFO_ORDER)})")
    if not has_string(elf, "vfs_truncate"):
        problems.append('string "vfs_truncate" missing (guard never logs/finds it)')

    if problems:
        print("verdict   : LEAK / NOT 1.0.7")
        for p in problems:
            print(f"  - {p}")
        return 1
    print("verdict   : clean 1.0.7 (syscall 45 untouched, truncate via VFS, "
          "info order shipped)")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <file.kpm>", file=sys.stderr)
        raise SystemExit(2)
    raise SystemExit(main(sys.argv[1]))
