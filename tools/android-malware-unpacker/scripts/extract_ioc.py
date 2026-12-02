#!/usr/bin/env python3
"""Extract IOC from decrypted ELF: URLs, webhook keys/tokens, Telegram, CJK strings, whitelist serials."""
import sys, re, hashlib

def extract(path):
    b = open(path, "rb").read()
    print("file:", path, "size:", len(b), "sha256:", hashlib.sha256(b).hexdigest())
    print("\n=== URLs ===")
    seen = set()
    for m in re.finditer(rb"https?://[^\s\x27\x22\x5c\x00<>]{6,180}", b):
        s = m.group().decode("latin1")
        if s not in seen and "googlesource" not in s and "curl.se" not in s and "github.com/ocornut" not in s:
            seen.add(s); print("  0x%x: %s" % (m.start(), s))
    print("\n=== Webhook keys / tokens ===")
    for pat, label in [(rb"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "WeCom key"),
                       (rb"access_token=([0-9a-f]{64})", "DingTalk token"),
                       (rb"SEC[0-9a-f]{64}", "SEC sign")]:
        for m in re.finditer(pat, b):
            print("  0x%x [%s]: %s" % (m.start(), label, m.group().decode()))
    print("\n=== QQ groups ===")
    for pat in [rb"qm\.qq\.com[^\s\x00]{0,80}", rb"group_code=(\d+)", rb"qq\.com[^\s\x00]{0,60}"]:
        for m in re.finditer(pat, b):
            print("  0x%x: %s" % (m.start(), m.group().decode()))
    print("\n=== Telegram ===")
    for m in re.finditer(rb"t\.me/[A-Za-z0-9_]+", b):
        print("  0x%x: %s" % (m.start(), m.group().decode()))
    print("\n=== CJK UTF-8 strings ===")
    pat = re.compile(rb"(?:[\x20-\x7e]|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf4][\x80-\xbf]{3}|\x00){6,}")
    keys = ["勒索", "购买", "白名单", "擦除", "采集", "上报", "上传", "ocdt", "恢复", "频道", "机器人"]
    count = 0
    for m in pat.finditer(b):
        raw = m.group().replace(b"\x00", b"")
        try: s = raw.decode("utf-8")
        except UnicodeDecodeError: continue
        if re.search(r"[\u4e00-\u9fff]", s) and len(s) >= 4:
            count += 1
            if any(k in s for k in keys) and count < 300:
                print("  0x%x: %s" % (m.start(), s[:140]))
    print("  (total CJK candidates: %d)" % count)
    print("\n=== Embedded key32 candidates ===")
    for m in re.finditer(rb"[0-9a-f]{32}", b):
        s = m.group().decode()
        if s not in ("0"*32, "f"*32):
            print("  0x%x: %s" % (m.start(), s))

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: extract_ioc.py <binary>"); sys.exit(1)
    extract(sys.argv[1])