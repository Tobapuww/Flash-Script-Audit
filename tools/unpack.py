#!/usr/bin/env python3
"""Unpack Android self-extracting samples, RECURSIVELY.
Handles: gzip (skip=N / __ARCHIVE_BELOW__), nested shell layers, bare ELF.
Stops when payload is ELF or no further gzip layer.
"""
import sys, os, gzip, io, re, hashlib, struct

def unpack_once(b):
    """Return (data, info) after one gzip layer, or None."""
    offsets = []
    if b.startswith(b"#!"):
        m = re.search(rb"skip=(\d+)", b)
        if m:
            off = int(m.group(1)) - 1
            if b[off:off+3] == b"\x1f\x8b\x08": offsets.append(off)
        marker = b.find(b"__ARCHIVE_BELOW__")
        if marker >= 0:
            for m in re.finditer(rb"\x1f\x8b\x08", b[marker:]):
                offsets.append(marker + m.start()); break
    for m in re.finditer(rb"\x1f\x8b\x08", b):
        if m.start() not in offsets: offsets.append(m.start())
    if not offsets: return None, None
    off = offsets[0]
    try:
        data = gzip.GzipFile(fileobj=io.BytesIO(b[off:])).read()
    except Exception as e:
        return None, "gzip failed at %#x: %s" % (off, e)
    return data, "gzip@%#x" % off

def describe(data):
    if data[:4] == b"\x7fELF":
        return "ELF64 m=%d" % struct.unpack_from("<H", data, 18)[0]
    if data.startswith(b"#!"): return "shell script"
    if b"PK\x03\x04" == data[:4]: return "ZIP/APK"
    return "binary"

def unpack(path, outdir, max_layers=8):
    b = open(path, "rb").read()
    os.makedirs(outdir, exist_ok=True)
    layer = 0
    while layer < max_layers:
        kind = describe(b)
        print("layer %d: %s size=%d sha256=%s" % (layer, kind, len(b), hashlib.sha256(b).hexdigest()[:16]))
        if kind.startswith("ELF") or kind.startswith("ZIP"):
            p = os.path.join(outdir, "final_%d.bin" % layer)
            open(p, "wb").write(b); print("saved:", p); return b
        data, info = unpack_once(b)
        if data is None:
            print("stop:", info or "no gzip layer")
            p = os.path.join(outdir, "final_%d.bin" % layer)
            open(p, "wb").write(b); print("saved:", p); return b
        print("  unpacked via", info, "->", describe(data))
        b = data; layer += 1
    print("max layers reached")

if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("usage: unpack.py <sample> <outdir>"); sys.exit(1)
    unpack(sys.argv[1], sys.argv[2])