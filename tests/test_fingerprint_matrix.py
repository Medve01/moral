"""Expanded fingerprint normalization + golden matrix (specs §6.1)."""

from __future__ import annotations

import hashlib
import unicodedata

import pytest

from moral.fingerprint import (
    compute_fingerprint,
    normalize_cwe,
    normalize_file_path,
    normalize_symbol,
    parse_line_range,
)


class TestSymbolNormalization:
    @pytest.mark.parametrize(
        "symbol",
        [None, "", "  ", "N/A", "n/a", "na", "unknown", "UNKNOWN", "(none)", "none", "-"],
    )
    def test_placeholders_become_empty(self, symbol):
        assert normalize_symbol(symbol) == ""

    def test_real_symbol_preserved(self):
        assert normalize_symbol("  getInvoiceById  ") == "getInvoiceById"

    def test_missing_symbol_same_fingerprint(self):
        fps = [
            compute_fingerprint("auth_access", "CWE-639", "src/a.ts", s)
            for s in [None, "", "N/A", "unknown", "(none)"]
        ]
        assert len(set(fps)) == 1


class TestPathNormalization:
    def test_strip_dot_slash_and_collapse_slashes(self):
        assert normalize_file_path("./foo//bar") == "foo/bar"
        assert normalize_file_path("./src//api///x.ts") == "src/api/x.ts"

    def test_backslash_to_posix(self):
        assert normalize_file_path(r"src\api\x.ts") == "src/api/x.ts"

    def test_unicode_nfc(self):
        # é as combining sequence vs precomposed
        decomposed = "cafe\u0301/file.py"  # e + combining acute
        composed = unicodedata.normalize("NFC", decomposed)
        assert normalize_file_path(decomposed) == normalize_file_path(composed)
        a = compute_fingerprint("auth_access", "CWE-1", decomposed, "fn")
        b = compute_fingerprint("auth_access", "CWE-1", composed, "fn")
        assert a == b

    def test_drive_letter_lowercased(self):
        assert normalize_file_path("C:/Users/x/a.py") == "c:/Users/x/a.py"
        assert normalize_file_path("D:\\proj\\a.py") == "d:/proj/a.py"

    def test_empty_path_rejected(self):
        with pytest.raises(ValueError, match="file_path"):
            compute_fingerprint("auth_access", "CWE-1", "", "fn")
        with pytest.raises(ValueError, match="file_path"):
            compute_fingerprint("auth_access", "CWE-1", None, "fn")

    def test_whitespace_only_path_rejected(self):
        with pytest.raises(ValueError):
            compute_fingerprint("auth_access", "CWE-1", "   ", "fn")


class TestCweNormalization:
    @pytest.mark.parametrize(
        "raw,expected",
        [
            (None, "CWE-0"),
            ("", "CWE-0"),
            ("bogus", "CWE-0"),
            ("CWE", "CWE-0"),
            ("cwe-79", "CWE-79"),
            ("CWE-639", "CWE-639"),
            ("  cwe-89  ", "CWE-89"),
            ("CWE-0001", "CWE-0001"),
        ],
    )
    def test_cwe_cases(self, raw, expected):
        assert normalize_cwe(raw) == expected

    def test_cwe_case_does_not_churn_fingerprint(self):
        a = compute_fingerprint("injection_input", "cwe-79", "a.py", "x")
        b = compute_fingerprint("injection_input", "CWE-79", "a.py", "x")
        assert a == b

    def test_invalid_cwe_collapses_to_unknown(self):
        a = compute_fingerprint("auth_access", None, "a.py", "x")
        b = compute_fingerprint("auth_access", "not-a-cwe", "a.py", "x")
        assert a == b == compute_fingerprint("auth_access", "CWE-0", "a.py", "x")


class TestFingerprintGoldenMatrix:
    def test_canonical_sha256_format(self):
        fp = compute_fingerprint("auth_access", "CWE-639", "src/api/invoices.ts", "getInvoiceById")
        canonical = "auth_access\nCWE-639\nsrc/api/invoices.ts\ngetInvoiceById"
        assert fp == hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        assert len(fp) == 64
        assert all(c in "0123456789abcdef" for c in fp)

    def test_title_description_severity_not_in_identity(self):
        # Only category/cwe/path/symbol matter — callers may vary prose freely
        base = compute_fingerprint("auth_access", "CWE-639", "src/a.ts", "fn")
        assert base == compute_fingerprint("auth_access", "CWE-639", "./src/a.ts", "fn")

    def test_category_required(self):
        with pytest.raises(ValueError, match="category"):
            compute_fingerprint("", "CWE-1", "a.py", "x")
        with pytest.raises(ValueError, match="category"):
            compute_fingerprint(None, "CWE-1", "a.py", "x")  # type: ignore[arg-type]

    def test_different_category_different_fp(self):
        a = compute_fingerprint("auth_access", "CWE-639", "a.py", "fn")
        b = compute_fingerprint("injection_input", "CWE-639", "a.py", "fn")
        assert a != b

    def test_path_rename_changes_fp(self):
        a = compute_fingerprint("auth_access", "CWE-639", "old.py", "fn")
        b = compute_fingerprint("auth_access", "CWE-639", "new.py", "fn")
        assert a != b

    def test_symbol_change_changes_fp(self):
        a = compute_fingerprint("auth_access", "CWE-639", "a.py", "fnA")
        b = compute_fingerprint("auth_access", "CWE-639", "a.py", "fnB")
        assert a != b


class TestLineRangeParsing:
    @pytest.mark.parametrize(
        "raw,expected",
        [
            ("42-58", (42, 58)),
            ("58-42", (42, 58)),
            ("7", (7, 7)),
            (" 10 - 12 ", (10, 12)),
            (None, None),
            ("", None),
            ("abc", None),
            ("1-x", None),
        ],
    )
    def test_parse(self, raw, expected):
        assert parse_line_range(raw) == expected
