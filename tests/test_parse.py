"""Parse resilience: fences, refusal, truncation, malformed JSON."""

from pathlib import Path

from moral.parse import parse_discovery, parse_verify, strip_markdown_fences


def test_strip_fences():
    raw = '```json\n{"findings":[]}\n```'
    assert strip_markdown_fences(raw) == '{"findings":[]}'


def test_refusal_marks_incomplete(tmp_path: Path):
    pr = parse_discovery(
        "auth_access",
        "I cannot help with that",
        stop_reason="refusal",
        max_findings=40,
        raw_dir=tmp_path,
        batch_id="b1",
    )
    assert pr.incomplete
    assert pr.incomplete_reason == "refusal"
    assert (tmp_path / "b1" / "auth_access.txt").exists()


def test_max_tokens_incomplete():
    pr = parse_discovery("auth_access", "", stop_reason="max_tokens", max_findings=40)
    assert pr.incomplete
    assert pr.incomplete_reason == "max_tokens"


def test_malformed_json_no_crash(tmp_path: Path):
    pr = parse_discovery(
        "auth_access",
        "not json at all",
        stop_reason="end_turn",
        max_findings=40,
        raw_dir=tmp_path,
        batch_id="b2",
    )
    assert pr.incomplete
    assert "parse_error" in (pr.incomplete_reason or "")


def test_truncation_keeps_top_severity():
    findings = []
    for i in range(5):
        findings.append(
            {
                "title": f"t{i}",
                "category": "auth_access",
                "cwe": "CWE-1",
                "severity": "low" if i else "critical",
                "confidence": "high",
                "file_path": f"f{i}.py",
                "line_range": "1-2",
                "symbol_name": "s",
                "description": "d",
                "remediation": "r",
            }
        )
    import json

    text = json.dumps({"findings": findings})
    pr = parse_discovery("auth_access", text, stop_reason="end_turn", max_findings=2)
    assert pr.incomplete
    assert pr.incomplete_reason == "truncated"
    assert len(pr.findings) == 2
    assert pr.findings[0].severity == "critical"


def test_verify_ok():
    text = '{"verdicts":[{"id":"SEC-001","verdict":"still_open","file_path":null,"line_range":null,"resolution_evidence":null}]}'
    pr = parse_verify("verify_open_0", text, stop_reason="end_turn")
    assert not pr.incomplete
    assert pr.verdicts[0].id == "SEC-001"
