#!/usr/bin/env python3
"""Basic APK triage: manifest presence, dex count, native libs, suspicious strings."""
import sys, zipfile, io, re, hashlib

def analyze(path):
    b = open(path, "rb").read()
    print("file:", path, "size:", len(b), "sha256:", hashlib.sha256(b).hexdigest())
    z = zipfile.ZipFile(io.BytesIO(b))
    names = z.namelist()
    print("entries:", len(names))
    dex = [n for n in names if n.endswith(".dex")]
    so = [n for n in names if n.endswith(".so")]
    print("dex:", dex)
    print("native libs:", so[:20], "(total %d)" % len(so))
    print("has manifest:", "AndroidManifest.xml" in names)
    # scan all files for suspicious markers
    markers = [b"ocdt", b"su ", b"root", b"setenforce", b"http", b"dingtalk", b"qyapi",
               b"zeus", b"bank", b"SMS", b"contact", "擦除".encode()]
    for n in names:
        if n.endswith((".xml", ".dex", ".so", ".arsc")):
            try: d = z.read(n)
            except: continue
            hits = [m.decode(errors="replace") for m in markers if m in d]
            if hits: print("  [%s] markers: %s" % (n, ",".join(hits)))

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: apk_analyze.py <apk>"); sys.exit(1)
    analyze(sys.argv[1])