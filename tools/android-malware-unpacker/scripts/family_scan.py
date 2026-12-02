#!/usr/bin/env python3
"""Batch-triage malware samples by family markers (static, no execution)."""
import sys, os, hashlib, collections, math

MARKERS = [b"lnp:anchor", b"4ia.cn", b"linuxnhe", b"qyapi", b"dingtalk",
           b"p_world", b"zaka.live", "ocdt".encode(), b"setenforce",
           b"2026", b"TracerPid", b"BLKGETSIZE64", b"__ARCHIVE_BELOW__",
           "擦除".encode(), "白名单".encode()]

def scan_dir(d):
    files = sorted(f for f in os.listdir(d) if f.endswith((".sh", ".bin", ".elf")))
    print("file\t size\t sha256[:12]\t head\t entropy\t markers")
    for f in files:
        p = os.path.join(d, f); b = open(p, "rb").read()
        head = "ELF" if b[:4] == b"\x7fELF" else ("SH" if b.startswith(b"#!") else "?")
        hits = [m.decode("utf-8", "replace") for m in MARKERS if m in b]
        s = b[::16]; c = collections.Counter(s)
        ent = -sum((v/len(s))*math.log2(v/len(s)) for v in c.values())
        print("%s\t%d\t%s\t%s\t%.2f\t%s" % (f, len(b), hashlib.sha256(b).hexdigest()[:12], head, ent, ",".join(hits)))

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: family_scan.py <dir>"); sys.exit(1)
    scan_dir(sys.argv[1])