#!/usr/bin/env python3
"""Export machine-readable IOC feeds from the authoritative Markdown IOC list.

Reads ioc/C2-IOC.txt (text only), de-duplicates indicators and emits
JSON / CSV / YARA / plain domain list. No network access, no sample execution.

Usage:
    python tools/ioc_export.py --format json
    python tools/ioc_export.py --format yara --output flashclean_c2.yar
    python tools/ioc_export.py --format domains
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import parse_qs, urlparse

SKIP_HEADINGS = ("假 C2", "澄清")
URL_RE = re.compile(r"https?://[^\s`<>\"'）)，,;]+", re.I)
UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I
)
BACKTICK_RE = re.compile(r"`([^`]+)`")
BARE_DOMAIN_RE = re.compile(
    r"(?<![\w@./-])([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?![\w./-])", re.I
)
IPV4_RE = re.compile(r"\d+(?:\.\d+){3}\Z")
OFFSET_RE = re.compile(r"\s*@0x[0-9a-f]+\s*$", re.I)
FILE_EXT_RE = re.compile(
    r"\.(?:txt|md|sh|elf|bin|apk|json|py|c|h|js|png|jpg|zip|gz)$", re.I
)


@dataclass(frozen=True)
class Indicator:
    type: str
    value: str
    context: str = ""


def default_ioc_path() -> Path:
    """Find ioc/C2-IOC.txt by walking up from this script (tools/ or Skill scripts/)."""
    here = Path(__file__).resolve().parent
    for base in (here, *here.parents):
        candidate = base / "ioc" / "C2-IOC.txt"
        if candidate.is_file():
            return candidate
    return here.parent.parent / "ioc" / "C2-IOC.txt"


def clean_url(url: str) -> str:
    url = OFFSET_RE.sub("", url.strip())
    url = url.rstrip("`.,;:!?)]}>'\"")
    # Table entries use `...?bot=<机器人ID>`; the angle bracket truncates the URL.
    return re.sub(r"\?bot=$", "", url)


def classify(url: str) -> tuple[str, str]:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    path = parsed.path.lower()
    if "qyapi.weixin.qq.com" in host:
        return "wecom_webhook", host
    if "oapi.dingtalk.com" in host:
        return "dingtalk_webhook", host
    if "/api/collections/" in path:
        return "pocketbase_endpoint", host
    if host == "t.me" or host.endswith(".t.me"):
        return "telegram", host
    if "qm.qq.com" in host or "group_code" in parsed.query:
        return "qq_group", host
    if "4ia.cn" in host or "linuxnhe.top" in host:
        return "ransom_domain", host
    return "url", host


def parse_ioc(text: str) -> list[Indicator]:
    indicators: list[Indicator] = []
    seen: set[tuple[str, str]] = set()

    def add(kind: str, value: str, context: str = "") -> None:
        value = value.strip()
        key = (kind, value)
        if value and key not in seen:
            seen.add(key)
            indicators.append(Indicator(kind, value, context))

    heading = ""
    in_fence = False
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("## "):
            heading = line[3:].strip()
            continue
        if any(word in heading for word in SKIP_HEADINGS):
            continue
        if line.startswith("```"):
            in_fence = not in_fence
            continue

        candidates: list[str] = []
        if in_fence:
            if line:
                candidates.append(line)
        else:
            candidates.extend(BACKTICK_RE.findall(raw))
            if line.startswith("- ") and not candidates:
                candidates.append(line[2:])

        for candidate in candidates:
            for url in URL_RE.findall(candidate):
                url = clean_url(url)
                # Template URLs are command placeholders, not live indicators.
                if "%s" in url or "%3C" in url or "机器人ID" in url:
                    continue
                kind, host = classify(url)
                add(kind, url, host)
                if host:
                    add("domain", host, kind)
                query = parse_qs(urlparse(url).query)
                key = query.get("key", [None])[0]
                token = query.get("access_token", [None])[0]
                group_code = query.get("group_code", [None])[0]
                if key:
                    add("webhook_key", key, kind)
                if token:
                    add("webhook_token", token, kind)
                if group_code:
                    add("qq_group_id", group_code, kind)

            # Standalone UUIDs (variants list keys without a full URL).
            for key in UUID_RE.findall(candidate):
                add("webhook_key", key, "standalone")

            # Explicit bare domains (4ia.cn, linuxnhe.top, t.me, ...).
            for domain in BARE_DOMAIN_RE.findall(candidate):
                domain = domain.lower()
                tld = domain.rsplit(".", 1)[-1]
                if IPV4_RE.fullmatch(domain) or FILE_EXT_RE.search(domain):
                    continue
                if not re.fullmatch(r"[a-z]{2,}", tld):
                    continue
                add("domain", domain, "explicit")

    return sorted(indicators, key=lambda i: (i.type, i.value))


def to_json(items: list[Indicator], source: Path) -> str:
    payload = {
        "source": source.name,
        "note": "Static reverse-engineering IOC. Defensive use only; verified false C2 entries excluded.",
        "count": len(items),
        "indicators": [asdict(i) for i in items],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"


def to_csv(items: list[Indicator]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["type", "value", "context"])
    for item in items:
        writer.writerow([item.type, item.value, item.context])
    return buf.getvalue()


def to_yara(items: list[Indicator], source: Path) -> str:
    lines = [
        "rule FlashClean_C2_IOC",
        "{",
        "    meta:",
        '        description = "FlashClean / related Android malware C2 indicators"',
        f'        source = "{source.name}"',
        "    strings:",
    ]
    for idx, item in enumerate(items, 1):
        escaped = item.value.replace("\\", "\\\\").replace('"', '\\"')
        lines.append(f'        $ioc_{idx} = "{escaped}"  // {item.type}')
    lines += [
        "    condition:",
        "        any of them",
        "}",
        "",
    ]
    return "\n".join(lines)


def to_domains(items: list[Indicator]) -> str:
    domains = sorted({i.value for i in items if i.type == "domain"})
    return "\n".join(domains) + "\n" if domains else ""


FORMATTERS = {
    "json": to_json,
    "csv": lambda items, source: to_csv(items),
    "yara": to_yara,
    "domains": lambda items, source: to_domains(items),
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=default_ioc_path(), help="IOC markdown file")
    parser.add_argument("--format", choices=sorted(FORMATTERS), default="json")
    parser.add_argument("--output", type=Path, help="write to file instead of stdout")
    args = parser.parse_args(argv)

    if not args.input.is_file():
        print(f"error: IOC file not found: {args.input}", file=sys.stderr)
        return 1

    items = parse_ioc(args.input.read_text(encoding="utf-8"))
    rendered = FORMATTERS[args.format](items, args.input)
    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
        print(f"wrote {len(items)} indicators to {args.output} ({args.format})")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
