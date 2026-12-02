#!/usr/bin/env python3
"""Identify an Android malware sample: hash, magic, packer, entropy."""
import sys, os, hashlib, math, collections

def entropy(b):
    if not b: return 0.0
    c = collections.Counter(b); n = len(b)
    return -sum((v/n)*math.log2(v/n) for v in c.values())

def main():
    if len(sys.argv) < 2:
        print("usage: identify.py <file>"); sys.exit(1)
    p = sys.argv[1]; b = open(p, "rb").read()
    print("file:", os.path.basename(p))
    print("size:", len(b))
    print("sha256:", hashlib.sha256(b).hexdigest())
    print("md5:", hashlib.md5(b).hexdigest())
    print("magic:", b[:16].hex())
    if b[:4] == b"PK\x03\x04":
        print("type: APK/ZIP (use apk_analyze.py)")
        import zipfile, io
        try:
            z = zipfile.ZipFile(io.BytesIO(b))
            names = z.namelist()
            print("zip entries:", len(names), "has dex:", any(x.endswith(".dex") for x in names))
            print("manifest:", "AndroidManifest.xml" in names)
        except Exception as e: print("zip error:", e)
    elif b[:4] == b"\x7fELF":
        import struct
        print("type:", "ELF64" if b[4]==2 else "ELF32", "machine:", struct.unpack_from("<H", b, 18)[0])
        print("kind: bare ELF")
    elif b.startswith(b"#!"):
        print("kind: shell script")
        if b"__ARCHIVE_BELOW__" in b: print("packer: makeself-style archive")
        import re
        m = re.search(rb"skip=(\d+)", b)
        if m: print("gzip skip:", m.group(1).decode())
    gz = [m.start() for m in __import__("re").finditer(rb"\x1f\x8b\x08", b)]
    print("gzip magic offsets:", [hex(x) for x in gz[:10]])
    print("entropy (sampled):", round(entropy(b[::16]), 3))
    markers = [b"lnp:anchor", b"4ia.cn", b"linuxnhe", b"qyapi", b"dingtalk", b"p_world", b"zaka.live",
               "ocdt".encode(), "setenforce".encode(), b"2026", b"TracerPid", b"BLKGETSIZE64"]
    print("markers:", [m.decode() for m in markers if m in b])

if __name__ == "__main__": main()