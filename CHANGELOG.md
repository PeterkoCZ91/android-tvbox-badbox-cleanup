# Changelog

## 2026-11 — BADBOX loader located and neutralised
- New §7: the BADBOX loader in `libandroid_runtime.so` (encrypted `dexData` export, single injected call in
  `println_native`), a 4-byte NOP fix, a safe watchdog test, and persistence on a locked bootloader via the
  vendor `factoryreset` hook on the `tee` partition. Verified on two firmware builds of the A95X F3 Air II (S905W2).
- §7.10: the same `tee` hook as a reset-surviving persistence point for attackers, and how to audit it.
- `tools/`: `find_badbox_trigger.py`, `detect.sh` (read-only), `factoryreset.sh.template`, `test_patch_watchdog.sh`.
- `IOC.md`, extended `SOURCES.md`.

## 2026-10 — Initial field guide
- Detection, quarantine, read-only forensics and attribution (Katana, CECbot, CoreJava/Arron droppers),
  Amlogic S905W2 to Debian.
