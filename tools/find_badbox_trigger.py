#!/usr/bin/env python3
"""Locate the BADBOX loader trigger in a copied libandroid_runtime.so (ARM32 / Thumb).

OFFLINE ONLY. This script never talks to a device; it reads a file you copied off
your own box (e.g. `adb exec-out cat /system/lib/libandroid_runtime.so > lar.so`).
Use it only on hardware you own. No warranty: a wrong patch on a real device can
crash zygote and boot-loop the box. Back up all partitions before touching anything
on the device (see README, section 7).

What it does
------------
1. Parses the ELF (pure Python, no third-party modules).
2. Looks for the exported data symbol `dexData` -- the XOR-0x2f encrypted DEX payload
   that infected builds carry. If it is missing, the library does not look infected.
3. Resolves the PLT stubs of `__android_log_buf_read` (a fake "liblog" export that is
   really the loader entry point, defined inside this very library) and of the real
   `__android_log_buf_write` (imported from liblog), via `.rel.plt` + `.dynsym` and by
   decoding the ARM PLT entries.
4. Scans the executable code for a Thumb-2 `BLX <plt __android_log_buf_read>` that is
   followed within a few bytes by `BLX <plt __android_log_buf_write>` -- the pattern
   injected into `android_util_Log_println_native`.
5. Prints the file offset and original bytes of that 4-byte call. With
   `--write-patched OUT` it writes a copy where those 4 bytes become `00 bf 00 bf`
   (two Thumb NOPs) and prints the SHA-256 of the original and the patched copy.

It does NOT touch `dexData` itself: corrupting the payload makes the loader's JNI code
throw inside zygote, which can boot-loop the device. Skipping the call is the clean fix.

Exit codes: 0 = trigger found (or library looks clean), 1 = infected-looking but the
trigger was not found / ambiguous, 2 = usage or parse error.
"""

import argparse
import hashlib
import struct
import sys

PAYLOAD_SYMBOL = "dexData"
TRIGGER_SYMBOL = "__android_log_buf_read"
REAL_WRITE_SYMBOL = "__android_log_buf_write"
DEX_XOR_KEY = 0x2F
NOP_PATCH = bytes.fromhex("00bf00bf")  # Thumb: nop; nop
DEFAULT_WINDOW = 64  # max bytes between the trigger BLX and the real write BLX

SHT_DYNSYM = 11
SHT_REL = 9
PT_LOAD = 1
PF_X = 1
R_ARM_JUMP_SLOT = 22
EM_ARM = 40


class ElfError(Exception):
    pass


class Elf32:
    """Minimal little-endian ELF32 reader: sections, dynsym, rel.plt, segments."""

    def __init__(self, data):
        self.data = data
        if data[:4] != b"\x7fELF":
            raise ElfError("not an ELF file")
        if data[4] != 1:
            raise ElfError("not ELF32 (this tool handles 32-bit ARM only)")
        if data[5] != 1:
            raise ElfError("not little-endian")
        (self.e_type, self.e_machine, _ver, _entry, self.e_phoff, self.e_shoff,
         _flags, _ehsize, self.e_phentsize, self.e_phnum, self.e_shentsize,
         self.e_shnum, self.e_shstrndx) = struct.unpack_from("<HHIIIIIHHHHHH", data, 16)
        if self.e_machine != EM_ARM:
            raise ElfError("e_machine=%d, expected ARM (40)" % self.e_machine)
        self.sections = self._read_sections()
        self.segments = self._read_segments()

    def _read_sections(self):
        out = []
        if not self.e_shoff or not self.e_shnum:
            raise ElfError("no section headers (stripped?) -- not supported")
        for i in range(self.e_shnum):
            f = struct.unpack_from("<IIIIIIIIII", self.data, self.e_shoff + i * self.e_shentsize)
            out.append(dict(name_off=f[0], type=f[1], flags=f[2], addr=f[3], offset=f[4],
                            size=f[5], link=f[6], info=f[7], align=f[8], entsize=f[9]))
        shstr = out[self.e_shstrndx]
        for s in out:
            s["name"] = self._cstr(shstr["offset"] + s["name_off"])
        return out

    def _read_segments(self):
        out = []
        for i in range(self.e_phnum):
            f = struct.unpack_from("<IIIIIIII", self.data, self.e_phoff + i * self.e_phentsize)
            out.append(dict(type=f[0], offset=f[1], vaddr=f[2], filesz=f[4], memsz=f[5], flags=f[6]))
        return out

    def _cstr(self, off):
        end = self.data.index(b"\0", off)
        return self.data[off:end].decode("ascii", "replace")

    def section(self, name):
        for s in self.sections:
            if s["name"] == name:
                return s
        return None

    def dynsyms(self):
        """Return list of (name, value, size, shndx) for .dynsym."""
        dynsym = next((s for s in self.sections if s["type"] == SHT_DYNSYM), None)
        if dynsym is None:
            raise ElfError("no .dynsym")
        strtab = self.sections[dynsym["link"]]
        out = []
        for i in range(dynsym["size"] // 16):
            name_off, value, size, _info, _other, shndx = struct.unpack_from(
                "<IIIBBH", self.data, dynsym["offset"] + i * 16)
            out.append((self._cstr(strtab["offset"] + name_off), value, size, shndx))
        return out

    def jump_slots(self):
        """Return {symbol_name: got_address} from .rel.plt R_ARM_JUMP_SLOT entries."""
        syms = self.dynsyms()
        relplt = self.section(".rel.plt")
        if relplt is None or relplt["type"] != SHT_REL:
            raise ElfError("no REL .rel.plt section")
        out = {}
        for i in range(relplt["size"] // 8):
            r_offset, r_info = struct.unpack_from("<II", self.data, relplt["offset"] + i * 8)
            if r_info & 0xFF == R_ARM_JUMP_SLOT:
                out[syms[r_info >> 8][0]] = r_offset
        return out

    def vaddr_to_offset(self, vaddr):
        for seg in self.segments:
            if seg["type"] == PT_LOAD and seg["vaddr"] <= vaddr < seg["vaddr"] + seg["filesz"]:
                return vaddr - seg["vaddr"] + seg["offset"]
        raise ElfError("vaddr 0x%x not in any file-backed PT_LOAD" % vaddr)


def ror32(value, rot):
    rot &= 31
    return ((value >> rot) | (value << (32 - rot))) & 0xFFFFFFFF if rot else value


def arm_add_imm(insn):
    """Decode ARM `ADD Rd, Rn, #imm` (A1). Returns (rd, rn, imm) or None."""
    if (insn & 0x0FE00000) != 0x02800000:
        return None
    rot = ((insn >> 8) & 0xF) * 2
    return (insn >> 12) & 0xF, (insn >> 16) & 0xF, ror32(insn & 0xFF, rot)


def decode_plt_entry(words, entry_addr):
    """Decode an lld/bfd short ARM PLT entry and return the GOT slot it jumps through.

    add ip, pc, #A ; add ip, ip, #B ; ldr pc, [ip, #C]!
    """
    if len(words) < 3:
        return None
    a = arm_add_imm(words[0])
    b = arm_add_imm(words[1])
    ldr = words[2]
    if not a or not b or a[0] != 12 or a[1] != 15 or b[0] != 12 or b[1] != 12:
        return None
    if (ldr & 0x0F7FF000) != 0x053CF000:  # LDR pc, [ip, #+/-imm12]! (P=1, W=1)
        return None
    imm12 = ldr & 0xFFF
    if not (ldr & (1 << 23)):
        imm12 = -imm12
    return (entry_addr + 8 + a[2] + b[2] + imm12) & 0xFFFFFFFF


def plt_map(elf):
    """Return {got_slot_address: plt_entry_address} by decoding .plt."""
    plt = elf.section(".plt")
    if plt is None:
        raise ElfError("no .plt section")
    data = elf.data
    out = {}
    for pos in range(0, plt["size"] - 11, 4):
        words = struct.unpack_from("<III", data, plt["offset"] + pos)
        got = decode_plt_entry(words, plt["addr"] + pos)
        if got is not None:
            out.setdefault(got, plt["addr"] + pos)
    return out


def decode_thumb_blx(hw1, hw2, insn_addr):
    """Decode Thumb-2 `BLX <imm>` (T2, switches to ARM). Returns target vaddr or None."""
    if (hw1 & 0xF800) != 0xF000 or (hw2 & 0xD001) != 0xC000:
        return None
    s = (hw1 >> 10) & 1
    imm10h = hw1 & 0x3FF
    j1 = (hw2 >> 13) & 1
    j2 = (hw2 >> 11) & 1
    imm10l = (hw2 >> 1) & 0x3FF
    i1 = 1 - (j1 ^ s)
    i2 = 1 - (j2 ^ s)
    imm = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10h << 12) | (imm10l << 2)
    if s:
        imm -= 1 << 25
    return (((insn_addr + 4) & ~3) + imm) & 0xFFFFFFFF


def find_blx_sites(elf, targets):
    """Yield (vaddr, file_offset, target) for every Thumb BLX to one of `targets`."""
    for seg in elf.segments:
        if seg["type"] != PT_LOAD or not (seg["flags"] & PF_X):
            continue
        base_off, base_va = seg["offset"], seg["vaddr"]
        chunk = elf.data[base_off:base_off + seg["filesz"]]
        for pos in range(0, len(chunk) - 3, 2):
            hw1, hw2 = struct.unpack_from("<HH", chunk, pos)
            if (hw1 & 0xF800) != 0xF000:
                continue
            tgt = decode_thumb_blx(hw1, hw2, base_va + pos)
            if tgt in targets:
                yield base_va + pos, base_off + pos, tgt


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def analyse(data, window=DEFAULT_WINDOW):
    """Return a result dict; raises ElfError on unparsable input."""
    elf = Elf32(data)
    res = {"sha256": sha256(data), "size": len(data), "infected": False, "sites": []}
    syms = {name: (value, size) for name, value, size, shndx in elf.dynsyms() if name}
    if PAYLOAD_SYMBOL not in syms or syms[PAYLOAD_SYMBOL][0] == 0:
        return res
    res["infected"] = True
    dvaddr, dsize = syms[PAYLOAD_SYMBOL]
    doff = elf.vaddr_to_offset(dvaddr)
    enc = data[doff:doff + dsize]
    dec = bytes(b ^ DEX_XOR_KEY for b in enc)
    res["dexdata"] = {"vaddr": dvaddr, "size": dsize, "offset": doff,
                      "is_dex": dec[:4] == b"dex\n", "dex_version": dec[4:7].decode("ascii", "replace"),
                      "dex_sha256": sha256(dec)}
    if TRIGGER_SYMBOL in syms:
        res["trigger_impl_vaddr"] = syms[TRIGGER_SYMBOL][0]

    slots = elf.jump_slots()
    plts = plt_map(elf)
    read_plt = plts.get(slots.get(TRIGGER_SYMBOL))
    write_plt = plts.get(slots.get(REAL_WRITE_SYMBOL))
    res["plt"] = {TRIGGER_SYMBOL: read_plt, REAL_WRITE_SYMBOL: write_plt}
    if read_plt is None or write_plt is None:
        return res

    calls = sorted(find_blx_sites(elf, {read_plt, write_plt}))
    writes = [c for c in calls if c[2] == write_plt]
    for va, off, tgt in calls:
        if tgt != read_plt:
            continue
        nxt = [w for w in writes if 0 < w[0] - va <= window]
        if nxt:
            res["sites"].append({"vaddr": va, "offset": off, "orig": data[off:off + 4].hex(),
                                 "write_call_vaddr": nxt[0][0]})
    if not res["sites"]:
        # Already patched? Look for our NOPs shortly before a real write call.
        for wva, woff, _tgt in writes:
            for back in range(2, window + 1, 2):
                if data[woff - back:woff - back + 4] == NOP_PATCH:
                    res.setdefault("patched_candidates", []).append(
                        {"vaddr": wva - back, "offset": woff - back})
                    break
    return res


def fmt_hex(value):
    return "-" if value is None else "0x%x" % value


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("lib", help="copied libandroid_runtime.so (32-bit ARM)")
    ap.add_argument("--write-patched", metavar="OUT",
                    help="write a copy with the trigger BLX replaced by 00 bf 00 bf")
    ap.add_argument("--window", type=int, default=DEFAULT_WINDOW,
                    help="max distance in bytes from trigger BLX to the real write BLX (default %(default)s)")
    args = ap.parse_args(argv)

    try:
        with open(args.lib, "rb") as fh:
            data = fh.read()
        res = analyse(data, args.window)
    except (OSError, ElfError, ValueError, struct.error) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2

    print("file:            %s" % args.lib)
    print("size:            %d" % res["size"])
    print("sha256:          %s" % res["sha256"])
    if not res["infected"]:
        print("result:          no exported '%s' symbol -> library does NOT look infected "
              "by this BADBOX loader variant" % PAYLOAD_SYMBOL)
        if args.write_patched:
            print("nothing to patch; no file written")
        return 0

    d = res["dexdata"]
    print("dexData:         vaddr 0x%x, size %d (0x%x), file offset 0x%x"
          % (d["vaddr"], d["size"], d["size"], d["offset"]))
    if d["is_dex"]:
        print("dexData ^ 0x2f:  DEX v%s, sha256 %s" % (d["dex_version"], d["dex_sha256"]))
    else:
        print("dexData ^ 0x2f:  not a DEX header (different key or variant)")
    print("loader entry:    %s = %s (defined in this library)"
          % (TRIGGER_SYMBOL, fmt_hex(res.get("trigger_impl_vaddr"))))
    print("PLT stubs:       %s @ %s, %s @ %s"
          % (TRIGGER_SYMBOL, fmt_hex(res["plt"][TRIGGER_SYMBOL]),
             REAL_WRITE_SYMBOL, fmt_hex(res["plt"][REAL_WRITE_SYMBOL])))

    sites = res["sites"]
    if len(sites) != 1:
        if not sites:
            print("result:          infected-looking, but no `blx %s` followed by `blx %s` found "
                  "(already patched, or a different build/compiler layout)"
                  % (TRIGGER_SYMBOL, REAL_WRITE_SYMBOL))
            for c in res.get("patched_candidates", []):
                print("  hint: '00 bf 00 bf' at file offset 0x%x (vaddr 0x%x) just before a real "
                      "write call -- probably an already patched copy" % (c["offset"], c["vaddr"]))
        else:
            print("result:          %d candidate sites -- ambiguous, refusing to patch:" % len(sites))
            for s in sites:
                print("  file offset 0x%x (vaddr 0x%x) bytes %s" % (s["offset"], s["vaddr"], s["orig"]))
        return 1

    s = sites[0]
    print("trigger:         vaddr 0x%x  blx %s  (real write follows at 0x%x)"
          % (s["vaddr"], TRIGGER_SYMBOL, s["write_call_vaddr"]))
    print("file offset:     0x%x" % s["offset"])
    print("original bytes:  %s" % " ".join(s["orig"][i:i + 2] for i in range(0, 8, 2)))
    print("patch bytes:     00 bf 00 bf  (Thumb nop; nop)")

    if args.write_patched:
        patched = bytearray(data)
        patched[s["offset"]:s["offset"] + 4] = NOP_PATCH
        try:
            with open(args.write_patched, "wb") as fh:
                fh.write(patched)
        except OSError as exc:
            print("error: %s" % exc, file=sys.stderr)
            return 2
        print("written:         %s" % args.write_patched)
        print("ORIG_SHA=%s" % res["sha256"])
        print("PATCH_SHA=%s" % sha256(bytes(patched)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
