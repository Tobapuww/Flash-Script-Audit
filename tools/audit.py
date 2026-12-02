#!/usr/bin/env python3
"""Audit a sample (or its unpacked ELF) and return an EXECUTABILITY VERDICT.
This is the decision layer: turns reverse-engineering evidence into
RED (never execute) / YELLOW (sandbox only) / GREEN (safe).
Never executes the sample - static byte analysis only.
"""
import sys, os, re, hashlib, collections

# (label, pattern, severity, category)
RULES = [
    # Partition destruction - FATAL
    ("partition-write",     rb"by-name/[a-z0-9_]+[^\x00]{0,40}O_WRONLY", 3, "partition_wipe"),
    ("dd-of-partition",     rb"dd[^\x00]{0,80}of=/dev/block", 3, "partition_wipe"),
    ("whole-disk",          rb"/dev/block/mmcblk0(?!p)", 3, "partition_wipe"),
    ("format-wipe",         rb"\xe6\x93\xa6\xe9\x99\xa4|\xe6\x93\xa6\xe9\x99\xa4", 3, "partition_wipe"),
    ("BLKGETSIZE64",        rb"BLKGETSIZE64|0x80081272", 2, "partition_wipe"),
    # Privilege escalation
    ("su-exec",             rb"\bsu\s|exec su|su -c", 3, "privilege"),
    ("setenforce",          rb"setenforce\s+0", 3, "privilege"),
    ("magisk",              rb"magisk", 2, "privilege"),
    # Data theft
    ("contacts",            rb"content://com\.android\.contacts|contacts/data", 3, "theft"),
    ("sms-read",            rb"content://sms|telephony/sms", 3, "theft"),
    ("alipay",              rb"AlipayGphone|alipay", 3, "theft"),
    ("wechat",              rb"com\.tencent\.mm|wechat", 3, "theft"),
    ("bank",                rb"bank", 3, "theft"),
    ("shared-prefs",        rb"shared_prefs", 2, "theft"),
    ("screenshot",          rb"screencap|ScreenshotClient|captureDisplay", 2, "theft"),
    ("selfie",              rb"fj_selfie|selfie", 3, "theft"),
    # Exfiltration
    ("wecom-webhook",       rb"qyapi\.weixin\.qq\.com", 3, "exfil"),
    ("dingtalk-webhook",    rb"oapi\.dingtalk\.com", 3, "exfil"),
    ("telegram",            rb"t\.me/[A-Za-z0-9_]+", 2, "exfil"),
    ("pocketbase",          rb"/api/collections/[a-z_]+/records", 3, "exfil"),
    ("curl-post",           rb"curl[^\x00]{0,60}-X POST", 2, "exfil"),
    # Anti-analysis
    ("tracerpid",           rb"TracerPid", 2, "anti_analysis"),
    ("anti-debug",          rb"poll.*5A", 1, "anti_analysis"),
    ("packer-gzip",         rb"__ARCHIVE_BELOW__|skip=\d+", 1, "packing"),
    ("encrypted-stage",     rb"lnp:anchor|expand 32-byte k", 1, "packing"),
    # Ransom / lock
    ("ransom",              rb"\xe8\x8b\xa5\xe6\x81\xa2\xe5\xa4\x8d\xe8\xb4\xad\xe4\xb9\xb0|\xe8\xb4\xad\xe4\xb9\xb0ocdt|\xe5\xb7\xb2\xe7\xbb\x8f\xe8\xa2\xab\xe6\x88\x91\xe4\xbb\xac\xe8\x8e\xb7\xe5\x8f\x96", 3, "ransom"),
    ("reboot-poweroff",     rb"reboot\s+-p|shutdown", 2, "ransom"),
    ("whitelist-self",      rb"\xe7\x99\xbd\xe5\x90\x8d\xe5\x8d\x95\xe7\x94\xa8\xe6\x88\xb7", 2, "ransom"),
]

# FlashClean family whitelist serials (author's "protected devices").
# Presence of a serial AND the exit message = family fingerprint.
FAMILY_WHITELIST = [
    "1443601378", "IFEUW8PZ5P8LWOMR", "3B658900ZM000000", "3262026302",
    "1894477256", "1346531955", "onmzbuxonfugjrm", "pv4ppve67pbqem85",
    "224996593", "2952010757",
]
WL_EXIT_MSG = "白名单用户".encode("utf-8")  # 白名单用户 (UTF-8 bytes)
FAMILY_NAME = "FlashClean / 闪存清理 family"

SEV_NAME = {3:"FATAL", 2:"HIGH", 1:"MEDIUM"}
CAT_NAME = {"partition_wipe":"partition_wipe", "privilege":"privilege_escalation",
            "theft":"data_theft", "exfil":"exfiltration", "anti_analysis":"anti_analysis",
            "packing":"packing", "ransom":"ransom_lock"}
FATAL_CATS = {"partition_wipe","privilege","theft","exfil","ransom"}

def audit(path):
    b = open(path, "rb").read()
    print("AUDIT:", path)
    print("size:", len(b), "sha256:", hashlib.sha256(b).hexdigest()[:16])
    print("-" * 60)
    findings = collections.defaultdict(list)
    for label, pat, sev, cat in RULES:
        n = len(re.findall(pat, b, re.I))
        if n:
            findings[cat].append((label, n, sev))
    total = 0
    for cat in ["partition_wipe","privilege","theft","exfil","anti_analysis","packing","ransom"]:
        if cat in findings:
            print(" [%s]" % CAT_NAME[cat])
            for label, n, sev in findings[cat]:
                print("   %-20s x%-4d %s" % (label, n, SEV_NAME[sev]))
                total += sev * min(n, 5)
    # Family fingerprint: whitelist serial + exit message => known malicious family
    matched = [s for s in FAMILY_WHITELIST if s.encode() in b]
    has_exit = WL_EXIT_MSG in b
    family = None
    if has_exit and matched:
        family = FAMILY_NAME
        print(" [family_marker]")
        print("   exit_msg            present")
        print("   whitelist_serials   %d matched: %s" % (len(matched), ", ".join(matched)))
    print("-" * 60)
    cats = set(findings.keys())
    fatal = FATAL_CATS & cats
    if fatal:
        print("VERDICT: RED - NEVER EXECUTE")
        print("reason: destructive/theft/exfil behavior:", ", ".join(sorted(fatal)))
        if family: print("family: %s (whitelist fingerprint)" % family)
        print("score:", total)
        return "RED"
    elif "anti_analysis" in cats or "packing" in cats:
        print("VERDICT: YELLOW - SANDBOX ONLY")
        print("reason: obfuscation/anti-analysis, no direct destructive evidence")
        if family: print("family: %s (whitelist fingerprint)" % family)
        print("score:", total)
        return "YELLOW"
    elif family:
        print("VERDICT: YELLOW - KNOWN MALICIOUS FAMILY (whitelist fingerprint)")
        print("reason: whitelist serials + exit message matched: %s" % family)
        print("score:", total)
        return "YELLOW"
    else:
        print("VERDICT: GREEN - no malicious behavior detected")
        print("score:", total)
        return "GREEN"

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: audit.py <sample-or-unpacked-elf>"); sys.exit(1)
    audit(sys.argv[1])
