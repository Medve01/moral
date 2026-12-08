"""Context packing: walk repo, strip secrets/binaries, estimate tokens."""

from __future__ import annotations

import fnmatch
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from moral.config import MoralConfig

# Always-exclude patterns (spec §3.3) — even if include globs match
ALWAYS_EXCLUDE = [
    "**/.env*",
    "**/*secret*",
    "**/*credential*",
    "**/id_rsa*",
    "**/*.pem",
    "**/*.p12",
    "**/*.keystore",
    "**/credentials.json",
]

MAX_FILE_BYTES = 512 * 1024

TEXT_EXTENSIONS = frozenset(
    {
        ".py",
        ".pyi",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".mjs",
        ".cjs",
        ".go",
        ".rs",
        ".java",
        ".kt",
        ".scala",
        ".rb",
        ".php",
        ".c",
        ".h",
        ".cpp",
        ".cc",
        ".hpp",
        ".cs",
        ".swift",
        ".m",
        ".mm",
        ".sh",
        ".bash",
        ".zsh",
        ".ps1",
        ".yaml",
        ".yml",
        ".toml",
        ".json",
        ".md",
        ".rst",
        ".txt",
        ".sql",
        ".html",
        ".htm",
        ".css",
        ".scss",
        ".less",
        ".xml",
        ".graphql",
        ".gql",
        ".tf",
        ".hcl",
        ".dockerfile",
        ".env.example",
        ".gitignore",
        ".editorconfig",
        ".ini",
        ".cfg",
        ".conf",
    }
)

REDACTION_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)(AKIA[0-9A-Z]{16})"), "***REDACTED***"),
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.DOTALL), "***REDACTED***"),
    (re.compile(r"(?i)(api[_-]?key\s*[=:]\s*)(['\"]?)[^\s'\"]+\2"), r"\1\2***REDACTED***\2"),
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*"), r"\1***REDACTED***"),
]


@dataclass
class PackedFile:
    path: str
    content: str
    redacted: bool = False


@dataclass
class PackResult:
    files: list[PackedFile] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    token_estimate: int = 0
    token_source: str = "estimate"  # estimate | count_tokens
    packed_text: str = ""


def _match_any(path: str, patterns: Iterable[str]) -> bool:
    # Normalize to forward slashes; also try basename matches
    path = path.replace("\\", "/")
    name = Path(path).name
    for pat in patterns:
        if fnmatch.fnmatch(path, pat) or fnmatch.fnmatch(name, pat):
            return True
        # Also match **/prefix patterns against relative segments
        if pat.startswith("**/") and fnmatch.fnmatch(path, pat[3:]):
            return True
        if "/" not in pat.rstrip("*") and fnmatch.fnmatch(name, pat):
            return True
    return False


def _git_tracked_files(root: Path) -> list[str] | None:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z"],
            capture_output=True,
            check=True,
            timeout=60,
        )
    except (subprocess.CalledProcessError, FileNotFoundError, subprocess.TimeoutExpired):
        return None
    if not proc.stdout:
        return []
    return [p for p in proc.stdout.decode("utf-8", errors="replace").split("\0") if p]


def _filesystem_walk(root: Path) -> list[str]:
    out: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        # Skip .git
        dirnames[:] = [d for d in dirnames if d != ".git"]
        for name in filenames:
            full = Path(dirpath) / name
            rel = full.relative_to(root).as_posix()
            out.append(rel)
    return out


def _is_probably_binary(data: bytes) -> bool:
    if b"\x00" in data[:8192]:
        return True
    try:
        data.decode("utf-8")
        return False
    except UnicodeDecodeError:
        return True


def redact_content(text: str) -> tuple[str, bool]:
    redacted = False
    out = text
    for pattern, repl in REDACTION_PATTERNS:
        new_out, n = pattern.subn(repl, out)
        if n:
            redacted = True
            out = new_out
    return out, redacted


def _load_gitignore_patterns(root: Path) -> list[str]:
    gi = root / ".gitignore"
    if not gi.exists():
        return []
    patterns: list[str] = []
    for line in gi.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        patterns.append(line)
    return patterns


def select_paths(root: Path, config: MoralConfig) -> list[str]:
    tracked = _git_tracked_files(root)
    if tracked is None:
        candidates = _filesystem_walk(root)
        gitignore = _load_gitignore_patterns(root)
    else:
        candidates = tracked
        gitignore = []

    include = config.context.include
    exclude = list(config.context.exclude) + ALWAYS_EXCLUDE + gitignore

    selected: list[str] = []
    for rel in candidates:
        if include and not _match_any(rel, include):
            continue
        if _match_any(rel, exclude):
            continue
        selected.append(rel)
    return sorted(set(selected))


def pack_repository(root: Path | str, config: MoralConfig) -> PackResult:
    root = Path(root).resolve()
    if config.context.packer == "repomix":
        raise NotImplementedError(
            "packer: repomix is optional and not implemented in MVP; use packer: builtin"
        )

    paths = select_paths(root, config)
    result = PackResult()
    parts: list[str] = []

    for rel in paths:
        full = root / rel
        if not full.is_file():
            result.skipped.append(f"{rel} (missing)")
            continue
        try:
            size = full.stat().st_size
        except OSError:
            result.skipped.append(f"{rel} (stat failed)")
            continue
        if size > MAX_FILE_BYTES:
            # Allowlist not implemented beyond config; skip large files
            result.skipped.append(f"{rel} (>{MAX_FILE_BYTES} bytes)")
            continue
        try:
            raw = full.read_bytes()
        except OSError:
            result.skipped.append(f"{rel} (read failed)")
            continue
        if _is_probably_binary(raw):
            result.skipped.append(f"{rel} (binary)")
            continue
        # Extension heuristic for ambiguous UTF-8 binaries is soft; allow text-looking files
        text = raw.decode("utf-8")
        text, was_redacted = redact_content(text)
        pf = PackedFile(path=rel, content=text, redacted=was_redacted)
        result.files.append(pf)
        parts.append(f"===== FILE: {rel} =====\n{text}\n")

    result.packed_text = "\n".join(parts)
    result.token_estimate = max(1, len(result.packed_text) // 4) if result.packed_text else 0
    result.token_source = "estimate"
    return result


def refine_token_count(pack: PackResult, api_key: str | None, model: str, base_url: str | None = None) -> PackResult:
    """Prefer Anthropic count_tokens when key present; else keep heuristic."""
    if not api_key or not pack.packed_text:
        return pack
    try:
        import anthropic

        kwargs: dict = {"api_key": api_key}
        if base_url:
            kwargs["base_url"] = base_url
        client = anthropic.Anthropic(**kwargs)
        # count_tokens on a messages-shaped request
        resp = client.messages.count_tokens(
            model=model,
            messages=[{"role": "user", "content": pack.packed_text}],
        )
        pack.token_estimate = int(getattr(resp, "input_tokens", None) or resp.model_dump().get("input_tokens", pack.token_estimate))
        pack.token_source = "count_tokens"
    except Exception:
        # Keep estimate; do not fail pack for API issues
        pass
    return pack
