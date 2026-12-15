"""Offline analysis for attacker-uploaded files (never executed)."""
from __future__ import annotations

import hashlib
import math
import re
from collections import Counter

MAX_FULL = 8 * 1024 * 1024

MAGIC = [
    (b"MZ", "PE/Windows executable"),
    (b"\x7fELF", "ELF executable"),
    (b"PK\x03\x04", "ZIP/Office/JAR archive"),
    (b"%PDF", "PDF document"),
    (b"\x1f\x8b", "gzip archive"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"7z\xbc\xaf\x27\x1c", "7z archive"),
    (b"\xca\xfe\xba\xbe", "Mach-O/Java class"),
    (b"\xcf\xfa\xed\xfe", "Mach-O binary"),
    (b"SQLite format 3", "SQLite database"),
    (b"\xd0\xcf\x11\xe0", "OLE/Office document"),
]

INDICATORS = [
    (rb"powershell\s+(-enc|-encodedcommand)", "powershell_encoded", "PowerShell encoded command"),
    (rb"frombase64string", "base64_dotnet", ".NET Base64 decoding"),
    (rb"virtualalloc|createremotethread|writeprocessmemory", "process_injection", "Process injection APIs"),
    (rb"mimikatz|sekurlsa", "credential_dumping", "Mimikatz/credential dumping strings"),
    (rb"cmd\.exe\s*/c", "cmd_exec", "cmd.exe execution"),
    (rb"wscript\.shell|powershell\.exe", "script_host", "Windows script host"),
    (rb"/bin/(ba)?sh", "shell", "Unix shell reference"),
    (rb"nc\s+-e|ncat\s+-e|/dev/tcp/", "reverse_shell", "Reverse shell pattern"),
    (rb"vssadmin\s+delete|bcdedit|wbadmin\s+delete", "ransomware", "Shadow copy deletion"),
    (rb"add-mppreference|set-mppreference", "defense_evasion", "Defender tampering"),
    (rb"http://|https://", "network_url", "Embedded URL"),
    (rb"base64\s+-d", "base64_decode", "Base64 decoding command"),
    (rb"curl\s+http|wget\s+http", "download", "Payload download command"),
]


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _hashes(data: bytes) -> dict:
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def _magic(data: bytes) -> str:
    for sig, name in MAGIC:
        if data.startswith(sig):
            return name
    return "unknown/binary"


def _is_text(data: bytes) -> bool:
    if not data:
        return False
    sample = data[:65536]
    if b"\x00" in sample:
        return False
    printable = sum(1 for b in sample if 9 <= b <= 13 or 32 <= b < 127 or b >= 0x80)
    return printable / len(sample) > 0.85


def _password_from_line(line: str) -> tuple[str | None, str]:
    line = line.strip()
    if not line or line.startswith("#"):
        return None, "comment"
    for sep in (":", "|"):
        if sep in line:
            left, right = line.split(sep, 1)
            left = left.strip()
            right = right.strip()
            if right:
                fmt = "email:pass" if "@" in left else "user:pass"
                return right, fmt
    parts = line.split()
    if len(parts) >= 2:
        return parts[-1], "user pass"
    return line, "plain"


def _wordlist_analysis(text: str) -> dict:
    entries = []
    formats = Counter()
    for line in text.splitlines():
        pw, fmt = _password_from_line(line)
        if pw is None:
            continue
        entries.append(pw)
        formats[fmt] += 1
    if not entries:
        return {}
    lengths = [len(p) for p in entries]
    unique = set(entries)
    lower = sum(1 for p in entries if re.search(r"[a-z]", p))
    upper = sum(1 for p in entries if re.search(r"[A-Z]", p))
    digits = sum(1 for p in entries if re.search(r"[0-9]", p))
    special = sum(1 for p in entries if re.search(r"[^A-Za-z0-9]", p))
    complex_high = sum(1 for p in entries
                       if re.search(r"[a-z]", p) and re.search(r"[A-Z]", p)
                       and re.search(r"[0-9]", p) and re.search(r"[^A-Za-z0-9]", p))
    complex_med = sum(1 for p in entries
                      if len({bool(re.search(r"[a-z]", p)), bool(re.search(r"[A-Z]", p)),
                              bool(re.search(r"[0-9]", p)), bool(re.search(r"[^A-Za-z0-9]", p))}) >= 3)
    hist = Counter(lengths)
    top_lengths = [{"length": k, "count": v} for k, v in hist.most_common(10)]
    n = len(entries)
    entropy = _entropy(("".join(entries)).encode("utf-8", "ignore")[:2_000_000])
    return {
        "entries": n,
        "unique": len(unique),
        "duplicates": n - len(unique),
        "duplicate_rate": round((n - len(unique)) / n, 4),
        "length_min": min(lengths),
        "length_max": max(lengths),
        "length_avg": round(sum(lengths) / n, 2),
        "length_top": top_lengths,
        "charset": {
            "lowercase": round(lower / n, 3),
            "uppercase": round(upper / n, 3),
            "digits": round(digits / n, 3),
            "special": round(special / n, 3),
        },
        "complexity": {
            "low": n - complex_med,
            "medium": complex_med - complex_high,
            "high": complex_high,
        },
        "formats": dict(formats),
        "entropy": round(entropy, 3),
    }


def analyze_upload(data: bytes, filename: str, meta: dict | None = None) -> dict:
    meta = meta or {}
    full = data[:MAX_FULL]
    result = {
        "filename": filename,
        "size": len(data),
        "truncated": len(data) > MAX_FULL,
        "hashes": _hashes(full),
        "entropy": round(_entropy(full[:1_000_000]), 3),
        "magic": _magic(full),
        "kind": "binary",
        "indicators": [],
        "risk": 0,
        "risk_level": "low",
        "source": meta.get("via", ""),
    }
    if not full:
        result["kind"] = "empty"
        return result
    text = None
    if _is_text(full):
        try:
            text = full.decode("utf-8")
        except UnicodeDecodeError:
            text = full.decode("latin-1", "replace")
    if text is not None:
        wl = _wordlist_analysis(text)
        lines = [l for l in text.splitlines() if l.strip()]
        result["text"] = {
            "lines": len(lines),
            "words": len(text.split()),
            "preview": text[:200].replace("\r", " ").replace("\n", " "),
        }
        if wl and wl["entries"] >= 10 and wl["entries"] / max(1, len(lines)) >= 0.6:
            result["kind"] = "wordlist"
            result["wordlist"] = wl
            result["risk"] += 30
        else:
            result["kind"] = "text"
    else:
        result["magic"] = _magic(full)
        try:
            strings = re.findall(rb"[\x20-\x7e]{5,}", full[:2_000_000])
        except Exception:
            strings = []
        result["strings_count"] = len(strings)
        blob = b"\n".join(strings[:20000]).lower()
        for pattern, key, desc in INDICATORS:
            if re.search(pattern, blob, re.I):
                result["indicators"].append({"id": key, "description": desc})
        if result["magic"] in ("PE/Windows executable", "ELF executable"):
            result["risk"] += 40
        if result["entropy"] > 7.2:
            result["risk"] += 20
        for ind in result["indicators"]:
            if ind["id"] in ("ransomware", "credential_dumping", "process_injection",
                             "reverse_shell", "powershell_encoded"):
                result["risk"] += 20
    if filename.lower().endswith((".exe", ".dll", ".scr", ".ps1", ".bat", ".sh", ".elf")):
        result["risk"] += 15
    result["risk"] = min(100, result["risk"])
    result["risk_level"] = ("critical" if result["risk"] >= 80 else
                            "high" if result["risk"] >= 50 else
                            "medium" if result["risk"] >= 25 else "low")
    return result
