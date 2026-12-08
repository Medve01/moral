"""Finding fingerprint algorithm (spec §6.1)."""

from __future__ import annotations

import hashlib
import re
import unicodedata


_PLACEHOLDER_SYMBOLS = frozenset({"", "n/a", "na", "unknown", "(none)", "none", "-"})
_CWE_RE = re.compile(r"^CWE-(\d+)$", re.IGNORECASE)


def normalize_cwe(cwe: str | None) -> str:
    if not cwe:
        return "CWE-0"
    text = cwe.strip()
    m = _CWE_RE.match(text)
    if not m:
        return "CWE-0"
    return f"CWE-{m.group(1)}"


def normalize_file_path(path: str | None) -> str:
    if path is None:
        return ""
    p = unicodedata.normalize("NFC", path.strip())
    p = p.replace("\\", "/")
    while "//" in p:
        p = p.replace("//", "/")
    if p.startswith("./"):
        p = p[2:]
    # Lowercase drive letter (Windows-style paths)
    if len(p) >= 2 and p[1] == ":" and p[0].isalpha():
        p = p[0].lower() + p[1:]
    return p


def normalize_symbol(symbol: str | None) -> str:
    if symbol is None:
        return ""
    s = symbol.strip()
    if s.lower() in _PLACEHOLDER_SYMBOLS:
        return ""
    return s


def compute_fingerprint(
    category: str,
    cwe: str | None,
    file_path: str | None,
    symbol_name: str | None = None,
) -> str:
    """
    fingerprint = hex(sha256(category + \\n + cwe + \\n + file_path_norm + \\n + symbol_norm))
    """
    cat = (category or "").strip()
    if not cat:
        raise ValueError("category is required for fingerprint")
    path_norm = normalize_file_path(file_path)
    if not path_norm:
        raise ValueError("file_path is required for fingerprint (empty path rejected)")
    cwe_norm = normalize_cwe(cwe)
    symbol_norm = normalize_symbol(symbol_name)
    canonical = f"{cat}\n{cwe_norm}\n{path_norm}\n{symbol_norm}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def parse_line_range(line_range: str | None) -> tuple[int, int] | None:
    """Parse '42-58' or '42' into inclusive (start, end). Returns None if unparseable."""
    if not line_range:
        return None
    text = line_range.strip()
    if not text:
        return None
    if "-" in text:
        left, _, right = text.partition("-")
        try:
            start = int(left.strip())
            end = int(right.strip())
        except ValueError:
            return None
        if start > end:
            start, end = end, start
        return start, end
    try:
        n = int(text)
        return n, n
    except ValueError:
        return None


def line_ranges_overlap(a: str | None, b: str | None) -> bool:
    """Inclusive ranges share at least one line."""
    ra = parse_line_range(a)
    rb = parse_line_range(b)
    if ra is None or rb is None:
        return False
    return ra[0] <= rb[1] and rb[0] <= ra[1]
