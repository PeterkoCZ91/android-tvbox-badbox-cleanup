# Security policy

## Reporting a problem in this repository

If you find a bug in the tools (for example a patch script that could brick a box, or a wrong
indicator), or a sensitive finding such as a new variant, use GitHub private vulnerability
reporting: go to the repository's **Security** tab and choose **Report a vulnerability**. No
e-mail address is published on purpose.

Non-sensitive problems (typos, a new build fingerprint) can go in a normal issue; see
[`KNOWN-BUILDS.md`](KNOWN-BUILDS.md).

## What to include and what to leave out

Include: the output of `getprop ro.build.fingerprint`, the SHA-256 and size of the affected file,
tool version or commit, and the exact command and its output.

Leave out, even in a private report, anything that identifies you or your network: MAC addresses,
`uuid` values, IMEI and serial numbers, Wi-Fi names and passwords, IP addresses, account names,
location. Redact them before pasting logs. Do not attach firmware images or partition dumps;
describe them by hash instead.

## Scope

The tools in this repository are for your own devices, come without warranty, and make no
network requests. Indicator lists are defensive and not a guarantee that a device is clean.
