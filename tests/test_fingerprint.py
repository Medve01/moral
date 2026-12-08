"""Golden tests for fingerprint algorithm (specs §6.1)."""

from moral.fingerprint import (
    compute_fingerprint,
    line_ranges_overlap,
    normalize_cwe,
    normalize_file_path,
    normalize_symbol,
)


def test_same_identity_different_title_lines():
    a = compute_fingerprint("auth_access", "CWE-639", "src/api/invoices.ts", "getInvoiceById")
    b = compute_fingerprint("auth_access", "CWE-639", "src/api/invoices.ts", "getInvoiceById")
    # Different title/lines are not part of fingerprint — same inputs → same fp
    assert a == b
    assert len(a) == 64


def test_line_only_shift_same_fingerprint():
    # line_range is not in fingerprint; identity unchanged when only lines drift
    base = compute_fingerprint("auth_access", "CWE-639", "src/api/invoices.ts", "getInvoiceById")
    assert base == compute_fingerprint(
        "auth_access", "CWE-639", "./src/api/invoices.ts", "getInvoiceById"
    )


def test_path_rename_different_fingerprint():
    a = compute_fingerprint("auth_access", "CWE-639", "src/api/invoices.ts", "getInvoiceById")
    b = compute_fingerprint("auth_access", "CWE-639", "src/api/bills.ts", "getInvoiceById")
    assert a != b


def test_missing_symbol_twice_same():
    a = compute_fingerprint("auth_access", "CWE-639", "src/api/invoices.ts", None)
    b = compute_fingerprint("auth_access", "CWE-639", "src/api/invoices.ts", "N/A")
    c = compute_fingerprint("auth_access", "CWE-639", "src/api/invoices.ts", "unknown")
    d = compute_fingerprint("auth_access", "CWE-639", "src/api/invoices.ts", "(none)")
    assert a == b == c == d


def test_different_cwe_different_fingerprint():
    a = compute_fingerprint("auth_access", "CWE-639", "src/api/invoices.ts", "getInvoiceById")
    b = compute_fingerprint("auth_access", "CWE-284", "src/api/invoices.ts", "getInvoiceById")
    assert a != b


def test_rephrase_only_same_after_normalize():
    # Same category/cwe/path/symbol → same fp regardless of prose elsewhere
    a = compute_fingerprint("injection_input", "cwe-79", "./app/XSS.tsx", " render ")
    b = compute_fingerprint("injection_input", "CWE-79", "app/XSS.tsx", "render")
    assert a == b


def test_normalize_helpers():
    assert normalize_cwe(None) == "CWE-0"
    assert normalize_cwe("bogus") == "CWE-0"
    assert normalize_cwe("cwe-89") == "CWE-89"
    assert normalize_file_path("./foo//bar") == "foo/bar"
    assert normalize_symbol("  ") == ""
    assert normalize_symbol("N/A") == ""


def test_empty_path_rejected():
    import pytest

    with pytest.raises(ValueError):
        compute_fingerprint("auth_access", "CWE-639", "", "x")


def test_line_range_overlap():
    assert line_ranges_overlap("42-58", "50-60")
    assert line_ranges_overlap("10-20", "20-30")
    assert not line_ranges_overlap("1-5", "6-10")
    assert line_ranges_overlap("7", "7-9")
    assert not line_ranges_overlap(None, "1-2")
