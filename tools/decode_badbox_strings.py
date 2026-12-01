#!/usr/bin/env python3
"""Decode obfuscated strings of the BADBOX payload DEX (offline, pure computation).

This tool performs arithmetic on strings you already extracted (smali text or the
constants embedded below). It opens no network connection and never runs, loads or
installs any sample. Domains are printed defanged (`example[.]com`) unless you pass
`--raw`; do not paste raw output into anything that auto-links.

Layers (all constants are embedded in the malware itself; nothing here is a secret
of ours, they are listed so that the decoding can be reproduced):

1. Strings: Base64 (standard alphabet, padding optional) followed by a cyclic XOR
   with a 15-byte ASCII key. Used for almost every string constant in the payload.
2. C2 URLs: the decoded string is itself Base64 of AES-128/ECB/PKCS#7 ciphertext;
   the AES key is a 16-byte value that is itself stored as a layer-1 string.
3. Request bodies: JSON encrypted with DES/CBC/PKCS#5 (key == IV, 8 bytes), then
   Base64, URL-encoded and sent as `data=...`. Implemented through 3DES with
   K1=K2=K3, which is equivalent to single DES.
4. Responses: Discuz-style `authcode` (MD5-derived key, RC4 stream, 10-digit expiry
   plus 16-hex-char MD5 check) wrapped in Base64, keyed by the channel string.

Usage:
    decode_badbox_strings.py strings <smali-dir>   # decode literals fed to the decoder
    decode_badbox_strings.py urls [--raw]          # decode the 5 embedded C2 URL blobs
    decode_badbox_strings.py selftest              # internal consistency checks

Layers 2 and 3 need the third-party `cryptography` package (>= 43).
"""

import argparse
import base64
import hashlib
import os
import re
import sys
import urllib.parse

# Constants embedded in the malware (see module docstring).
XOR_KEY = b"sijifniwu9nwnfl"                  # layer 1
AES_KEY_HEX = "797292445CD83E009F85DB1F3242922D"  # layer 2
DES_KEY = b"XSiOrq6+"                          # layer 3, key == IV
RESP_KEY = "T10201"                            # layer 4, channel string

# Five encoded C2 URLs from the payload's static initializer.
URL_BLOBS = {
    "eventinfo (requestUserLogStatus)": "HC5ZK1QnMRktUFYBBgUKCl8OEDBeLicXfD5YLC4tAhxfMA8FWRA/bjdcCD9ZASc6Ajw+A0IwdCQcHTwLHAovJQ==",
    "eventReport": "HC5ZK1QnMRktUFYBBgUKCl8OEDBeLicXfD5YLC4tAhxfMA8FWRA/bjdcCFMNKlEaDzEIGiIdex4hKh9fAAMsLQ==",
    "register (requestRegisterDevice)": "HC5ZK1QnMRktUFYBBgUKCl8OEDBeLicXfD5YLC4tAhxfMA8FWRA/bjdcCDBVKS4EOioUWC5GcR1PWQA8HRsZBA==",
    "apiInfo (plugin tasks)": "HC5ZK1QnMRktUFYBBgUKCl8OEDBeLicXfD5YLC4tAhxfMA8FWRA/bjdcDVQOIiE5JgcaGyQ9QyJEWk1eEiw8Lw==",
    "plugreport (unused in code)": "HC5ZK1QnMRktUFYBBgUKCl8OEDBeLicXfD5YLC4tAhxfMA8FWRA/bjdcCE1aG0YiI1MpPBE8Dl0dXFRaJzBZWQ==",
}

# smali: a string constant passed straight to the layer-1 decoder (com/jar/e/n;->a).
SMALI_RX = re.compile(
    r'const-string(?:/jumbo)? ([vp]\d+), "([^"]*)"\s*\n\s*(?:\.line \d+\s*\n\s*)?'
    r'invoke-static(?:/range)? \{\1(?: \.\. \1)?\}, Lcom/jar/e/n;->a'
)


def defang(text: str) -> str:
    """Make hostnames non-clickable: `http://host.tld/x` -> `http://host[.]tld/x`."""
    return re.sub(r"(?<=://)([^/\s]+)", lambda m: m.group(1).replace(".", "[.]"), text)


def decode_xor(b64: str) -> bytes:
    """Layer 1: Base64 then cyclic XOR."""
    raw = base64.b64decode(b64 + "=" * (-len(b64) % 4))
    return bytes(c ^ XOR_KEY[i % len(XOR_KEY)] for i, c in enumerate(raw))


def encode_xor(data: bytes) -> str:
    """Inverse of decode_xor (used by tests)."""
    x = bytes(c ^ XOR_KEY[i % len(XOR_KEY)] for i, c in enumerate(data))
    return base64.b64encode(x).decode()


def is_text(b: bytes) -> bool:
    try:
        s = b.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return len(s) > 0 and all(32 <= ord(c) < 127 or c in "\n\t" for c in s)


def decode_aes_url(inner_b64: str) -> str:
    """Layer 2: Base64 -> AES-128/ECB -> PKCS#7 unpad."""
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    d = Cipher(algorithms.AES(bytes.fromhex(AES_KEY_HEX)), modes.ECB()).decryptor()
    p = d.update(base64.b64decode(inner_b64)) + d.finalize()
    u = padding.PKCS7(128).unpadder()
    return (u.update(p) + u.finalize()).decode()


def encode_aes_url(url: str) -> str:
    """Inverse of decode_aes_url (used by tests)."""
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    pd = padding.PKCS7(128).padder()
    e = Cipher(algorithms.AES(bytes.fromhex(AES_KEY_HEX)), modes.ECB()).encryptor()
    return base64.b64encode(e.update(pd.update(url.encode()) + pd.finalize()) + e.finalize()).decode()


def _des_cipher():
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
    from cryptography.hazmat.primitives.ciphers import Cipher, modes
    return lambda: Cipher(TripleDES(DES_KEY * 3), modes.CBC(DES_KEY))  # K1=K2=K3 == DES


def encode_des_body(json_text: str) -> str:
    """Layer 3: DES/CBC/PKCS#5, Base64, URL-encode, prefix `data=`."""
    from cryptography.hazmat.primitives import padding
    pd = padding.PKCS7(64).padder()
    e = _des_cipher()().encryptor()
    ct = e.update(pd.update(json_text.encode()) + pd.finalize()) + e.finalize()
    return "data=" + urllib.parse.quote_plus(base64.b64encode(ct).decode())


def decode_des_body(b64: str) -> str:
    """Inverse of encode_des_body for a bare Base64 body (no `data=`, no URL-encoding)."""
    from cryptography.hazmat.primitives import padding
    d = _des_cipher()().decryptor()
    p = d.update(base64.b64decode(b64)) + d.finalize()
    u = padding.PKCS7(64).unpadder()
    return (u.update(p) + u.finalize()).decode()


def _md5(s) -> str:
    return hashlib.md5(s if isinstance(s, bytes) else s.encode()).hexdigest()


def _rc4(data: bytes, key: str) -> bytes:
    k = key.encode()
    box = list(range(256))
    j = 0
    for i in range(256):
        j = (box[i] + j + k[i % len(k)]) % 256
        box[i], box[j] = box[j], box[i]
    out = bytearray()
    i = j = 0
    for c in data:
        i = (i + 1) % 256
        j = (box[i] + j) % 256
        box[i], box[j] = box[j], box[i]
        out.append(c ^ box[(box[i] + box[j]) % 256])
    return bytes(out)


def authcode_decode(source: str, key: str = RESP_KEY) -> str:
    """Layer 4: Discuz authcode DECODE. Returns "" if the check fails."""
    key = _md5(key)
    keya, keyb = _md5(key[:16]), _md5(key[16:32])
    keyc = source[:4]
    cryptkey = keya + _md5(keya + keyc)
    for pad in ("", "=", "=="):
        try:
            tmp = base64.b64decode(source[4:] + pad)
        except Exception:
            continue
        res = _rc4(tmp, cryptkey).decode("latin-1")
        if res[10:26] == _md5(res[26:] + keyb)[:16]:
            return res[26:]
    return ""


def authcode_encode(plain: str, key: str = RESP_KEY, keyc: str = "abcd") -> str:
    """Discuz authcode ENCODE with no expiry (used by tests)."""
    key = _md5(key)
    keya, keyb = _md5(key[:16]), _md5(key[16:32])
    cryptkey = keya + _md5(keya + keyc)
    body = "0000000000" + _md5(plain + keyb)[:16] + plain
    return keyc + base64.b64encode(_rc4(body.encode("latin-1"), cryptkey)).decode()


def cmd_urls(raw: bool = False) -> None:
    for name, blob in URL_BLOBS.items():
        url = decode_aes_url(decode_xor(blob).decode())
        print(f"{name}\t{url if raw else defang(url)}")


def cmd_strings(root: str) -> None:
    seen = {}
    for d, _, fs in os.walk(root):
        for f in sorted(fs):
            p = os.path.join(d, f)
            with open(p, encoding="utf-8", errors="replace") as fh:
                txt = fh.read()
            for m in SMALI_RX.finditer(txt):
                s = m.group(2)
                try:
                    r = decode_xor(s)
                except Exception:
                    continue
                seen.setdefault((os.path.relpath(p, root), s), r)
    for (p, s), r in sorted(seen.items()):
        out = r.decode("utf-8", "replace") if is_text(r) else repr(r)
        print(f"{p}\t{s}\t{out}")


def cmd_selftest() -> None:
    assert decode_xor("EgtPWFRd") == b"ab%123"
    assert decode_xor("Jj0sRF4=") == b"UTF-8"
    assert decode_xor("RFBdW19cXUNAeipPXSNcQ1AsUVMqK0YzClxDXF9eQS0=").decode() == AES_KEY_HEX
    for blob in URL_BLOBS.values():
        assert defang(decode_aes_url(decode_xor(blob).decode())).startswith("http://cbphe[.]com/terminal/client/")
    t = '{"vcode":"1"}'
    body = urllib.parse.unquote_plus(encode_des_body(t)[5:])
    assert decode_des_body(body) == t
    assert authcode_decode(authcode_encode("hello")) == "hello"
    print("self-test OK")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("strings", help="decode string literals found in a smali directory")
    sp.add_argument("smali_dir")
    up = sub.add_parser("urls", help="decode the 5 embedded C2 URL blobs (defanged)")
    up.add_argument("--raw", action="store_true", help="print real, clickable URLs")
    sub.add_parser("selftest", help="run internal checks")
    a = ap.parse_args(argv)
    if a.cmd == "strings":
        cmd_strings(a.smali_dir)
    elif a.cmd == "urls":
        cmd_urls(a.raw)
    else:
        cmd_selftest()
    return 0


if __name__ == "__main__":
    sys.exit(main())
