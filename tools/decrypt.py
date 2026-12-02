#!/usr/bin/env python3
"""Decrypt rolling-XOR packed ELF. Auto key-table scan + known-plaintext fallback.
Algorithm: out[i] = in[i] ^ (i & 0xff) ^ K[i & 0x1f]
"""
import sys, os, hashlib, struct, re

def find_key_and_decrypt(b):
    # Strategy 1: key table embedded 32 bytes, ciphertext starts with ELF after XOR.
    # Scan every 32-byte window as key, check if any 32-byte-aligned ciphertext block decrypts to ELF header.
    elf_head = bytes([0x7f,0x45,0x4c,0x46,0x02,0x01,0x01,0x00] + [0]*8)
    cands = []
    for ko in range(0, len(b)-32):
        K = b[ko:ko+32]
        # quick reject: key should have some entropy
        # scan likely ciphertext positions (page-aligned)
        for co in range(0, len(b)-64, 0x1000):
            out = bytes(b[co+i] ^ (i & 0xff) ^ K[i & 0x1f] for i in range(20))
            if out == elf_head:
                cands.append((ko, co))
                break
        if len(cands) >= 3: break
    return cands

def known_plaintext_key(b, off):
    known = {0:0x7f,1:0x45,2:0x4c,3:0x46,4:2,5:1,6:1,7:0,
             8:0,9:0,10:0,11:0,12:0,13:0,14:0,15:0,
             16:3,17:0,18:0xb7,19:0,20:1,21:0,22:0,23:0,
             32:0x40,33:0,34:0,35:0,36:0,37:0,38:0,39:0}
    K = [None]*32
    for pos, val in known.items():
        K[pos & 0x1f] = b[off+pos] ^ val ^ (pos & 0xff)
    return K

def main():
    if len(sys.argv) < 3:
        print("usage: decrypt.py <packed_binary> <outdir>"); sys.exit(1)
    b = open(sys.argv[1], "rb").read()
    outdir = sys.argv[2]; os.makedirs(outdir, exist_ok=True)
    cands = find_key_and_decrypt(b)
    if not cands:
        print("auto key scan failed; try known-plaintext with explicit offset via --known <offset>")
        if len(sys.argv) >= 5 and sys.argv[3] == "--known":
            off = int(sys.argv[4], 0)
            K = known_plaintext_key(b, off)
            print("derived K:", bytes(x if x is not None else 0 for x in K).hex())
        return
    for ko, co in cands:
        print("key@0x%x ct@0x%x" % (ko, co))
        K = b[ko:ko+32]
        ct = b[co:]
        out = bytes(ct[i] ^ (i & 0xff) ^ K[i & 0x1f] for i in range(len(ct)))
        print("  out magic:", out[:8].hex(), "sha256:", hashlib.sha256(out).hexdigest())
        p = os.path.join(outdir, "decrypted_%x.elf" % co)
        open(p, "wb").write(out); print("  saved:", p)

if __name__ == "__main__": main()