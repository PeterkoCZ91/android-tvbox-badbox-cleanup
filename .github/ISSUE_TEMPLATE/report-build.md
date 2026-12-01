---
name: Report a build
about: Add a ROM build fingerprint to KNOWN-BUILDS.md
labels: known-build
---

Send only the items below. Do NOT include MAC addresses, uuid, IMEI, serial numbers,
Wi-Fi names or passwords, or IP addresses, and do not attach the library file.

- [ ] `getprop ro.build.fingerprint`:
- [ ] SHA-256 of `/system/lib/libandroid_runtime.so`:
- [ ] File size in bytes:
- [ ] Trigger offset and original bytes from `tools/find_badbox_trigger.py` (or "reported as not infected"):
- [ ] Device model as sold (optional):
- [ ] I checked that this text contains no personal or network identifiers.
