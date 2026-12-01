#!/usr/bin/env python3
"""Offline check of a downloaded firmware / system image for the BADBOX loader.

No device, no network. Nothing from the image is ever executed: libraries are only
read as bytes. Pure Python 3 standard library (yara-x is optional, see --yara-rules).

Input (PATH):
  a) a libandroid_runtime.so file,
  b) a directory with an unpacked system (searched recursively for libandroid_runtime.so),
  c) a system.img / super.img (ext4, Android sparse or dynamic-partitions super). This needs
     the host tools simg2img / lpunpack / debugfs (Debian: `apt install android-sdk-libsparse-utils
     e2fsprogs`; lpunpack comes from the `lpunpack` / android-platform-tools packages). Only those
     three are ever run, and only to unpack or read the image. If one is missing the script
     says so and prints the manual steps instead.

Per library it prints one verdict line:
  INFECTED-KNOWN     sha256 matches a verified infected build
  INFECTED-VARIANT   structure matches, hash unknown -> report as a NEW build
  NEUTRALISED        known repaired hash, or the payload is there but the call is NOPed
  NOT DETECTED       no BADBOX loader structure

Structure checked without yara: exported data symbol `dexData` in .data, its bytes start with
the XOR-0x2f DEX magic 4B 4A 57 25 1F 1C 1A 2F and decode to a valid DEX header whose file
size fits the symbol, and `__android_log_buf_read` defined inside the same library (a
masqueraded liblog export).

Exit codes (as tools/detect.sh): 0 NOT DETECTED, 10 NEUTRALISED, 11 infected (loader present;
runtime activity cannot be observed offline, so 12 is never returned here), 3 unknown
(nothing scannable, unreadable input, not an ELF, missing tools). Worst result wins.
"""

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import find_badbox_trigger as fbt  # noqa: E402

LIB_NAME = "libandroid_runtime.so"
DEX_MAGIC_XOR = bytes.fromhex("4B4A5725" "1F1C1A2F")
NEUTRAL_PATTERN = bytes.fromhex("82462046" "00BF00BF" "30463946" "2A465346")
KNOWN = {
    "fc60d539907e0e41bcb0ec9ddd3b09e93357f0807c61405d3ff17c0d7d2bd259": ("INFECTED-KNOWN", "infected build 1"),
    "bb52d2278dcee4cb5a0ffc096ea5bdb6290a0c427b9760f402ba61c873ed6e21": ("INFECTED-KNOWN", "infected build 2"),
    "b452176e4d8bb42398d5538c7c65ea5fee959e956bd6030e5f838ecdbff1d83d": ("NEUTRALISED", "repaired build 2"),
    "ef0839ec57b2e0fb87bbc7268b7f22157f67fa40c3a067205cbd736d3b9b1d44": ("NEUTRALISED", "repaired build 1"),
}
EXIT = {"NOT DETECTED": 0, "NEUTRALISED": 10, "INFECTED-KNOWN": 11, "INFECTED-VARIANT": 11, "UNKNOWN": 3}
SEVERITY = ["NOT DETECTED", "NEUTRALISED", "INFECTED-VARIANT", "INFECTED-KNOWN"]
SPARSE_MAGIC = bytes.fromhex("3aff26ed")
EXT4_MAGIC_OFF = 1080
IMAGE_LIB_PATHS = ["/lib/" + LIB_NAME, "/system/lib/" + LIB_NAME]


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def structure(data):
    """Structural checks. Returns dict; never raises."""
    st = {"elf_arm32": False, "dexdata_symbol": False, "dexdata_section": None, "xor_magic": False,
          "dex_valid": False, "dex_size_matches": False, "logread_defined": False,
          "neutral_pattern": NEUTRAL_PATTERN in data, "raw_xor_magic": DEX_MAGIC_XOR in data,
          "note": None}
    try:
        elf = fbt.Elf32(data)
        syms = {}
        for name, value, size, shndx in elf.dynsyms():
            if name and name not in syms:
                syms[name] = (value, size, shndx)
    except (fbt.ElfError, struct.error, ValueError, IndexError) as exc:
        st["note"] = "not parseable as ARM32 ELF with section headers (%s)" % exc
        return st
    st["elf_arm32"] = True
    lr = syms.get(fbt.TRIGGER_SYMBOL)
    st["logread_defined"] = bool(lr and lr[0] and lr[2] != 0)
    dd = syms.get(fbt.PAYLOAD_SYMBOL)
    if not dd or not dd[0] or dd[2] == 0:
        return st
    st["dexdata_symbol"] = True
    value, size, shndx = dd
    sec = elf.sections[shndx] if shndx < len(elf.sections) else None
    if sec is None or not (sec["addr"] <= value < sec["addr"] + max(sec["size"], 1)):
        st["note"] = "dexData symbol does not point into its section"
        return st
    st["dexdata_section"] = sec["name"]
    off = sec["offset"] + (value - sec["addr"])
    enc = data[off:off + size]
    st["xor_magic"] = enc[:8] == DEX_MAGIC_XOR
    head = bytes(b ^ fbt.DEX_XOR_KEY for b in enc[:0x70])
    if len(head) == 0x70 and head[:4] == b"dex\n" and head[7:8] == b"\0" and head[4:7].isdigit():
        fsize, hsize = struct.unpack_from("<II", head, 32)
        st["dex_valid"] = hsize == 0x70
        st["dex_size_matches"] = st["dex_valid"] and 0x70 < fsize <= size
        st["dex_file_size"] = fsize
        st["dexdata_size"] = size
    return st


def classify(data):
    """Return (verdict, reason, structure)."""
    digest = sha256(data)
    st = structure(data)
    infected_struct = st["dexdata_symbol"] and st["dex_valid"] and st["dex_size_matches"] and st["xor_magic"]
    if digest in KNOWN:
        v, label = KNOWN[digest]
        return v, "sha256 matches %s" % label, st
    if infected_struct:
        if st["neutral_pattern"]:
            return "NEUTRALISED", "payload present but injected call is overwritten with NOPs (unknown hash)", st
        reason = "dexData + XOR-0x2f DEX + valid header; hash unknown, report as a new build"
        if not st["logread_defined"]:
            reason += " (note: __android_log_buf_read not defined in this lib)"
        return "INFECTED-VARIANT", reason, st
    if not st["elf_arm32"] and st["raw_xor_magic"]:
        return "INFECTED-VARIANT", "XOR-0x2f DEX magic in a non-ARM32/unparseable file; inspect manually", st
    if st["dexdata_symbol"]:
        return "INFECTED-VARIANT", "dexData symbol present but payload header does not validate (variant key/layout)", st
    if not st["elf_arm32"]:
        if data[:4] != b"\x7fELF":
            return "UNKNOWN", "not an ELF file", st
        return "NOT DETECTED", "ELF is not ARM32 (loader is only known for armeabi-v7a)", st
    return "NOT DETECTED", "no dexData symbol", st


def scan_file(path, yara_scan=None):
    rec = {"path": path}
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        rec.update(verdict="UNKNOWN", reason="unreadable: %s" % exc)
        return rec
    verdict, reason, st = classify(data)
    rec.update(sha256=sha256(data), size=len(data), verdict=verdict, reason=reason, structure=st)
    if yara_scan:
        rec["yara_rules_matched"] = yara_scan(data)
    return rec


def find_libs(root):
    out = []
    for dp, dns, fns in os.walk(root, followlinks=False):
        for fn in fns:
            p = os.path.join(dp, fn)
            if fn == LIB_NAME and os.path.isfile(p) and not os.path.islink(p):
                out.append(p)
    return sorted(out)


def make_yara(rules_path):
    """Return a scan(data)->list function or None (with a message on stderr)."""
    py = os.path.expanduser("~/.cache/tools/yara-venv/lib")
    if os.path.isdir(py):
        for d in sorted(os.listdir(py)):
            sp = os.path.join(py, d, "site-packages")
            if os.path.isdir(sp) and sp not in sys.path:
                sys.path.append(sp)
    try:
        import yara_x  # noqa: PLC0415
        with open(rules_path, "r", encoding="utf-8") as fh:
            rules = yara_x.compile(fh.read())
    except Exception as exc:  # optional extra, never fatal
        print("note: yara-x not used (%s)" % exc, file=sys.stderr)
        return None

    def scan(data):
        return [m.identifier for m in rules.scan(data).matching_rules]
    return scan


# ---- image support (only simg2img / lpunpack / debugfs are ever run) ----

def image_kind(path):
    try:
        with open(path, "rb") as fh:
            head = fh.read(4)
            fh.seek(EXT4_MAGIC_OFF)
            ext = fh.read(2) == b"\x53\xef"
            fh.seek(4096)
            lp = fh.read(4)
    except OSError:
        return None
    if head == SPARSE_MAGIC:
        return "sparse"
    if lp == bytes.fromhex("67446c61"):  # LP_METADATA_GEOMETRY_MAGIC 0x616c4467
        return "super"
    if ext:
        return "ext4"
    return None


def manual_steps(kind, missing):
    steps = {
        "sparse": "simg2img system.img system.raw.img   # then rerun on system.raw.img",
        "super": "lpunpack super.img outdir/   # then rerun on outdir/system*.img",
        "ext4": "debugfs -R 'dump /lib/%s out.so' system.img   # or mount read-only on a Linux host" % LIB_NAME,
    }
    return ("cannot unpack %s image: missing tool(s): %s. Install them (e2fsprogs, "
            "android-sdk-libsparse-utils, lpunpack) or do manually: %s. Then scan the result."
            % (kind, ", ".join(missing), steps[kind]))


def run(cmd):
    return subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=1800, check=False)


def libs_from_image(path, work, notes, depth=0):
    """Yield extracted library paths (inside `work`) from an image; append problems to notes."""
    kind = image_kind(path)
    if kind is None:
        notes.append("%s: not a recognised ext4 / sparse / super image" % path)
        return []
    tool = {"sparse": "simg2img", "super": "lpunpack", "ext4": "debugfs"}[kind]
    if not shutil.which(tool):
        notes.append(manual_steps(kind, [tool]))
        return []
    if depth > 3:
        return []
    sub = tempfile.mkdtemp(dir=work)
    if kind == "sparse":
        raw = os.path.join(sub, "raw.img")
        r = run(["simg2img", path, raw])
        if r.returncode != 0:
            notes.append("simg2img failed on %s" % path)
            return []
        return libs_from_image(raw, work, notes, depth + 1)
    if kind == "super":
        r = run(["lpunpack", path, sub])
        if r.returncode != 0:
            notes.append("lpunpack failed on %s" % path)
            return []
        out = []
        for fn in sorted(os.listdir(sub)):
            if fn.startswith("system") and fn.endswith(".img"):
                out += libs_from_image(os.path.join(sub, fn), work, notes, depth + 1)
        if not out:
            notes.append("no system*.img found in %s" % path)
        return out
    out = []
    for i, p in enumerate(IMAGE_LIB_PATHS):
        dst = os.path.join(sub, "lib%d.so" % i)
        run(["debugfs", "-R", "dump %s %s" % (p, dst), path])  # read-only, no -w
        if os.path.isfile(dst) and os.path.getsize(dst) > 0:
            out.append(dst)
    if not out:
        notes.append("%s not found at %s in %s" % (LIB_NAME, " or ".join(IMAGE_LIB_PATHS), path))
    return out


def scan_path(path, yara_scan=None):
    notes, results = [], []
    if os.path.isdir(path):
        libs = find_libs(path)
        if not libs:
            notes.append("no %s found under %s" % (LIB_NAME, path))
        results = [scan_file(p, yara_scan) for p in libs]
    elif os.path.isfile(path):
        if image_kind(path) and not open(path, "rb").read(4) == b"\x7fELF":
            work = tempfile.mkdtemp(prefix="scanfw-")
            try:
                for p in libs_from_image(path, work, notes):
                    rec = scan_file(p, yara_scan)
                    rec["path"] = "%s!%s" % (path, os.path.relpath(p, work))
                    results.append(rec)
            finally:
                shutil.rmtree(work, ignore_errors=True)
        else:
            results = [scan_file(path, yara_scan)]
    else:
        notes.append("no such file or directory: %s" % path)
    return results, notes


def overall(results):
    if not results:
        return "UNKNOWN"
    verdicts = [r["verdict"] for r in results]
    for v in reversed(SEVERITY):
        if v in verdicts:
            return v
    return "UNKNOWN"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("path", help="libandroid_runtime.so, unpacked system directory, or system/super image")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--yara-rules", metavar="FILE", help="also run these YARA rules via yara-x, if importable")
    args = ap.parse_args(argv)

    yara_scan = make_yara(args.yara_rules) if args.yara_rules else None
    results, notes = scan_path(args.path, yara_scan)
    final = overall(results)
    code = EXIT[final]
    if args.json:
        print(json.dumps({"verdict": final, "exit_code": code, "results": results, "notes": notes}, indent=2))
    else:
        for r in results:
            print("%s  %s  sha256=%s  (%s)" % (r["verdict"], r["path"], r.get("sha256", "-"), r["reason"]))
            if "yara_rules_matched" in r:
                print("  yara: %s" % (", ".join(r["yara_rules_matched"]) or "no match"))
        for n in notes:
            print("note: %s" % n, file=sys.stderr)
        print("VERDICT: %s" % final)
    return code


if __name__ == "__main__":
    sys.exit(main())
