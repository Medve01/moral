"""Packer: include/exclude, secrets, binary skip, size/token guards."""

from __future__ import annotations

from pathlib import Path

import pytest

from moral.commands import cmd_pack
from moral.config import MoralConfig
from moral.pack import MAX_FILE_BYTES, pack_repository, redact_content, select_paths


def _write(root: Path, rel: str, content: str | bytes) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    root = tmp_path / "tree"
    root.mkdir()
    _write(root, "src/main.py", "print('hi')\n")
    _write(root, "src/main.test.py", "assert True\n")
    _write(root, "src/util.spec.ts", "export {}\n")
    _write(root, "node_modules/pkg/index.js", "module.exports=1\n")
    _write(root, "dist/bundle.js", "/* built */\n")
    _write(root, ".env", "SECRET=1\n")
    _write(root, ".env.local", "SECRET=2\n")
    _write(root, "secrets/token.txt", "nope\n")
    _write(root, "config/credentials.json", '{"k":1}\n')
    _write(root, "keys/id_rsa", "PRIVATE\n")
    _write(root, "certs/site.pem", "PEM\n")
    _write(root, "ok.txt", "hello\n")
    return root


class TestIncludeExclude:
    def test_default_excludes(self, tree: Path):
        cfg = MoralConfig()
        paths = select_paths(tree, cfg)
        joined = "\n".join(paths)
        assert "src/main.py" in paths or any(p.endswith("src/main.py") for p in paths)
        assert "ok.txt" in paths
        assert "src/main.test.py" not in paths
        assert "node_modules/pkg/index.js" not in paths
        assert "dist/bundle.js" not in paths
        assert ".env" not in paths
        assert "secrets/token.txt" not in paths
        assert "config/credentials.json" not in paths
        assert "keys/id_rsa" not in paths
        assert "certs/site.pem" not in paths
        assert ".env" not in joined

    def test_include_narrows(self, tree: Path):
        cfg = MoralConfig()
        cfg.context.include = ["src/**"]
        paths = select_paths(tree, cfg)
        assert all(p.startswith("src/") for p in paths)
        assert "ok.txt" not in paths
        # test files still excluded
        assert "src/main.test.py" not in paths

    def test_custom_exclude(self, tree: Path):
        cfg = MoralConfig()
        cfg.context.exclude = ["**/ok.txt", "**/.moral/**"]
        paths = select_paths(tree, cfg)
        assert "ok.txt" not in paths


class TestSecretsAndBinary:
    def test_redact_patterns(self):
        samples = [
            'aws = "AKIAIOSFODNN7EXAMPLE"',
            "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----",
            "api_key = 'sk-live-abcdef'",
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.xx.yy",
        ]
        for s in samples:
            out, flagged = redact_content(s)
            assert flagged
            assert "***REDACTED***" in out

    def test_pack_redacts_inline_secrets(self, tmp_path: Path):
        root = tmp_path / "r"
        root.mkdir()
        _write(root, "app.py", 'TOKEN = "AKIAIOSFODNN7EXAMPLE"\n')
        pack = pack_repository(root, MoralConfig())
        assert len(pack.files) == 1
        assert pack.files[0].redacted
        assert "AKIA" not in pack.files[0].content

    def test_skip_null_byte_binary(self, tmp_path: Path):
        root = tmp_path / "r"
        root.mkdir()
        _write(root, "good.py", "x=1\n")
        _write(root, "blob.bin", b"hello\x00world")
        pack = pack_repository(root, MoralConfig())
        paths = {f.path for f in pack.files}
        assert "good.py" in paths
        assert "blob.bin" not in paths
        assert any("binary" in s for s in pack.skipped)

    def test_skip_non_utf8(self, tmp_path: Path):
        root = tmp_path / "r"
        root.mkdir()
        _write(root, "weird.dat", b"\xff\xfe\x00\x01binary")
        pack = pack_repository(root, MoralConfig())
        assert pack.files == []

    def test_skip_oversized_file(self, tmp_path: Path):
        root = tmp_path / "r"
        root.mkdir()
        big = root / "big.py"
        big.write_bytes(b"a" * (MAX_FILE_BYTES + 1))
        pack = pack_repository(root, MoralConfig())
        assert pack.files == []
        assert any("bytes" in s for s in pack.skipped)


class TestTokenBudget:
    def test_cmd_pack_exits_2_when_over_budget(self, tmp_path: Path, capsys):
        root = tmp_path / "r"
        root.mkdir()
        _write(root, "huge.py", "x" * 4000)
        cfg = MoralConfig()
        cfg.context.max_input_tokens = 10  # tiny
        code = cmd_pack(root, cfg)
        assert code == 2
        err = capsys.readouterr().err
        assert "max_input_tokens" in err

    def test_cmd_pack_ok_under_budget(self, tmp_path: Path):
        root = tmp_path / "r"
        root.mkdir()
        _write(root, "small.py", "print(1)\n")
        cfg = MoralConfig()
        cfg.context.max_input_tokens = 300_000
        assert cmd_pack(root, cfg) == 0

    def test_repomix_not_implemented(self, tmp_path: Path):
        root = tmp_path / "r"
        root.mkdir()
        _write(root, "a.py", "1\n")
        cfg = MoralConfig()
        cfg.context.packer = "repomix"
        with pytest.raises(NotImplementedError):
            pack_repository(root, cfg)

    def test_token_estimate_heuristic(self, tmp_path: Path):
        root = tmp_path / "r"
        root.mkdir()
        text = "abcd" * 100
        _write(root, "a.py", text)
        pack = pack_repository(root, MoralConfig())
        assert pack.token_source == "estimate"
        assert pack.token_estimate == max(1, len(pack.packed_text) // 4)
