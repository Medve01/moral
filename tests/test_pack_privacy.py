"""Packer excludes secrets; privacy gate on submit."""

from pathlib import Path

import pytest

from moral.commands import CommandError, cmd_submit
from moral.config import MoralConfig
from moral.pack import pack_repository, redact_content


def test_redact_aws_key():
    text, flagged = redact_content('key = "AKIAIOSFODNN7EXAMPLE"')
    assert flagged
    assert "AKIA" not in text
    assert "***REDACTED***" in text


def test_pack_skips_env(tmp_path: Path):
    (tmp_path / "app.py").write_text("print(1)\n", encoding="utf-8")
    (tmp_path / ".env").write_text("SECRET=1\n", encoding="utf-8")
    (tmp_path / "secret_token.txt").write_text("nope\n", encoding="utf-8")
    cfg = MoralConfig()
    pack = pack_repository(tmp_path, cfg)
    paths = {f.path for f in pack.files}
    assert "app.py" in paths
    assert ".env" not in paths
    assert "secret_token.txt" not in paths


def test_submit_privacy_gate(tmp_path: Path):
    (tmp_path / "app.py").write_text("print(1)\n", encoding="utf-8")
    cfg = MoralConfig()
    cfg.privacy.acknowledge_anthropic_upload = False
    with pytest.raises(CommandError, match="Privacy gate"):
        cmd_submit(tmp_path, cfg, i_understand=False, dry_run=True)
