"""Agentic mode: repo tools, mocked Messages loop, CLI/config wiring."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
import yaml

from moral.agentic import (
    RepoExplorer,
    build_agentic_request_kwargs,
    create_message,
    run_agentic_review,
    run_tool_loop,
)
from moral.cli import build_parser, main
from moral.commands import CommandError, cmd_agentic, cmd_pack, cmd_run, cmd_submit
from moral.config import MoralConfig, load_config
from moral.prompts import SYSTEM_PROMPT
from moral.state import load_state
from tests.conftest import make_finding


def _agentic_cfg() -> MoralConfig:
    cfg = MoralConfig()
    cfg.mode = "agentic"
    cfg.privacy.acknowledge_anthropic_upload = True
    cfg.results.destination = "local_only"
    cfg.results.public_repo = False
    cfg.reporting.fail_on_incomplete = False
    cfg.reporting.fail_on_new_severity = "none"
    cfg.agentic.max_turns = 8
    cfg.agentic.max_files_read = 20
    # Copy before mutating — never touch shared DEFAULT_PASSES instances.
    cfg.passes = [p.model_copy() for p in cfg.passes]
    for p in cfg.passes:
        p.enabled = p.id == "auth_access"
    return cfg


class _ScriptedStream:
    """Context manager mimicking ``client.messages.stream(...)``."""

    def __init__(self, message):
        self._message = message

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def get_final_message(self):
        return self._message


class ScriptedMessagesClient:
    """Anthropic Messages client stand-in driven by a queue of responses."""

    def __init__(self, responses: list):
        self._responses = list(responses)
        self.calls: list[dict] = []
        self.create_calls: list[dict] = []
        self.stream_calls: list[dict] = []
        self.messages = SimpleNamespace(create=self.create, stream=self.stream)

    def _next(self, **kwargs):
        self.calls.append(kwargs)
        if not self._responses:
            raise AssertionError("ScriptedMessagesClient: no more responses")
        return self._responses.pop(0)

    def create(self, **kwargs):
        self.create_calls.append(kwargs)
        return self._next(**kwargs)

    def stream(self, **kwargs):
        self.stream_calls.append(kwargs)
        return _ScriptedStream(self._next(**kwargs))


def _tool_use_msg(tool_name: str, tool_input: dict, tool_id: str = "tool_1", usage=None):
    return SimpleNamespace(
        stop_reason="tool_use",
        content=[
            {
                "type": "tool_use",
                "id": tool_id,
                "name": tool_name,
                "input": tool_input,
            }
        ],
        usage=usage
        or {
            "input_tokens": 10,
            "output_tokens": 5,
            "cache_creation_input_tokens": 0,
            "cache_read_input_tokens": 0,
        },
    )


def _text_msg(text: str, stop_reason: str = "end_turn", usage=None):
    return SimpleNamespace(
        stop_reason=stop_reason,
        content=[{"type": "text", "text": text}],
        usage=usage
        or {
            "input_tokens": 10,
            "output_tokens": 5,
            "cache_creation_input_tokens": 0,
            "cache_read_input_tokens": 0,
        },
    )


def _tool_use_blocks_name(message) -> str | None:
    content = getattr(message, "content", None) or []
    for block in content:
        btype = block.get("type") if isinstance(block, dict) else getattr(block, "type", None)
        if btype == "tool_use":
            return block.get("name") if isinstance(block, dict) else getattr(block, "name", None)
    return None


class TestRepoExplorer:
    def test_list_and_read_respect_allowlist(self, repo: Path):
        cfg = _agentic_cfg()
        # Exclude auth.py via config
        cfg.context.exclude.append("**/auth.py")
        explorer = RepoExplorer(root=repo, config=cfg)
        listed = json.loads(explorer.list_files().content)
        assert "src/app.py" in listed["paths"]
        assert "src/auth.py" not in listed["paths"]

        ok = explorer.read_file("src/app.py")
        assert not ok.is_error
        assert "get_user" in ok.content

        denied = explorer.read_file("src/auth.py")
        assert denied.is_error

    def test_rejects_path_traversal(self, repo: Path):
        explorer = RepoExplorer(root=repo, config=_agentic_cfg())
        assert explorer.read_file("../outside.py").is_error
        assert explorer.read_file("/etc/passwd").is_error

    def test_skips_secrets_named_files(self, repo: Path):
        (repo / "src" / "my_secret_token.py").write_text("x=1\n", encoding="utf-8")
        import subprocess

        subprocess.run(["git", "add", "-A"], cwd=repo, check=True, capture_output=True)
        subprocess.run(
            ["git", "commit", "-m", "secret-named"],
            cwd=repo,
            check=True,
            capture_output=True,
        )
        explorer = RepoExplorer(root=repo, config=_agentic_cfg())
        assert "src/my_secret_token.py" not in explorer.allowed

    def test_max_files_read_cap(self, repo: Path):
        cfg = _agentic_cfg()
        cfg.agentic.max_files_read = 1
        explorer = RepoExplorer(root=repo, config=cfg)
        assert not explorer.read_file("src/app.py").is_error
        second = explorer.read_file("README.md")
        assert second.is_error
        assert "max_files_read" in second.content

    def test_redacts_on_read(self, repo: Path):
        (repo / "src" / "keys.py").write_text(
            'api_key = "sk-live-abcdefghijklmnopqrstuvwxyz"\n',
            encoding="utf-8",
        )
        import subprocess

        subprocess.run(["git", "add", "-A"], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "keys"], cwd=repo, check=True, capture_output=True)
        explorer = RepoExplorer(root=repo, config=_agentic_cfg())
        out = explorer.read_file("src/keys.py")
        assert not out.is_error
        assert "***REDACTED***" in out.content
        assert "sk-live-" not in out.content


class TestAgenticLoopMocked:
    def test_tool_loop_submits_findings(self, repo: Path):
        cfg = _agentic_cfg()
        finding = make_finding().model_dump(mode="json")
        client = ScriptedMessagesClient(
            [
                _tool_use_msg("list_files", {}, "t1"),
                _tool_use_msg("read_file", {"path": "src/app.py"}, "t2"),
                _tool_use_msg("submit_findings", {"findings": [finding]}, "t3"),
            ]
        )
        explorer = RepoExplorer(root=repo, config=cfg)
        from moral.agentic import _discovery_tools

        submitted, stop, _text, usage = run_tool_loop(
            client=client,
            config=cfg,
            explorer=explorer,
            kind="discovery",
            user_prompt="audit",
            tools=_discovery_tools(),
        )
        assert submitted is not None
        assert len(submitted["findings"]) == 1
        assert usage.input_tokens >= 30
        assert len(client.calls) == 3
        assert "tools" in client.calls[0]
        # Prefer stream path (SDK long-request requirement for high max_tokens).
        assert len(client.stream_calls) == 3
        assert client.create_calls == []

    def test_tool_loop_request_bodies_include_cache_control(self, repo: Path):
        cfg = _agentic_cfg()
        cfg.cache.enabled = True
        cfg.cache.ttl = "1h"
        finding = make_finding().model_dump(mode="json")
        client = ScriptedMessagesClient(
            [
                _tool_use_msg("list_files", {}, "t1"),
                _tool_use_msg("submit_findings", {"findings": [finding]}, "t2"),
            ]
        )
        explorer = RepoExplorer(root=repo, config=cfg)
        from moral.agentic import _discovery_tools

        submitted, _stop, _text, _usage = run_tool_loop(
            client=client,
            config=cfg,
            explorer=explorer,
            kind="discovery",
            user_prompt="audit",
            tools=_discovery_tools(),
        )
        assert submitted is not None
        expected = {"type": "ephemeral", "ttl": "1h"}
        assert len(client.calls) == 2
        for call in client.calls:
            assert call["cache_control"] == expected
            assert call["tools"][-1]["cache_control"] == expected
            system = call["system"]
            assert isinstance(system, list)
            assert system[-1]["cache_control"] == expected
            assert "Allowlisted repository paths" in system[-1]["text"]
            # Stable prefix identical across turns (allowlist + tools + system).
            assert call["tools"] == client.calls[0]["tools"]
            assert call["system"] == client.calls[0]["system"]

    def test_tool_loop_omits_cache_control_when_disabled(self, repo: Path):
        cfg = _agentic_cfg()
        cfg.cache.enabled = False
        finding = make_finding().model_dump(mode="json")
        client = ScriptedMessagesClient(
            [_tool_use_msg("submit_findings", {"findings": [finding]}, "t1")]
        )
        explorer = RepoExplorer(root=repo, config=cfg)
        from moral.agentic import _discovery_tools

        run_tool_loop(
            client=client,
            config=cfg,
            explorer=explorer,
            kind="discovery",
            user_prompt="audit",
            tools=_discovery_tools(),
        )
        call = client.calls[0]
        assert "cache_control" not in call
        assert all("cache_control" not in t for t in call["tools"])
        assert call["system"] == SYSTEM_PROMPT

    def test_build_agentic_request_kwargs_helpers(self):
        cfg = MoralConfig()
        cfg.cache.enabled = True
        cfg.cache.ttl = "1h"
        tools = [{"name": "a", "input_schema": {}}, {"name": "b", "input_schema": {}}]
        kwargs = build_agentic_request_kwargs(
            config=cfg,
            tools=tools,
            messages=[{"role": "user", "content": "x"}],
            allowlist={"src/a.py", "src/b.py"},
        )
        expected = {"type": "ephemeral", "ttl": "1h"}
        assert kwargs["cache_control"] == expected
        assert kwargs["tools"][-1]["cache_control"] == expected
        assert "cache_control" not in kwargs["tools"][0]
        assert kwargs["system"][-1]["cache_control"] == expected
        assert "src/a.py" in kwargs["system"][-1]["text"]

    def test_create_message_streams_when_nonstreaming_would_fail(self, repo: Path):
        """Regression: anthropic SDK raises ValueError on non-streaming high max_tokens."""
        cfg = _agentic_cfg()
        assert cfg.max_tokens >= 32000
        finding = make_finding().model_dump(mode="json")
        streaming_error = ValueError(
            "Streaming is required for operations that may take longer than 10 minutes. "
            "See https://platform.claude.com/docs/en/cli-sdks-libraries/sdks/python#long-requests"
        )

        class StreamingOnlyClient:
            def __init__(self) -> None:
                self.create_calls = 0
                self.stream_calls = 0
                self.messages = SimpleNamespace(create=self.create, stream=self.stream)

            def create(self, **kwargs):
                self.create_calls += 1
                raise streaming_error

            def stream(self, **kwargs):
                self.stream_calls += 1
                assert kwargs.get("max_tokens") == cfg.max_tokens
                assert "tools" in kwargs
                return _ScriptedStream(
                    _tool_use_msg("submit_findings", {"findings": [finding]}, "t1")
                )

        client = StreamingOnlyClient()
        # Direct helper: must use stream, never hit create's ValueError.
        msg = create_message(
            client,
            model=cfg.model,
            max_tokens=cfg.max_tokens,
            messages=[{"role": "user", "content": "audit"}],
            tools=[],
        )
        assert client.stream_calls == 1
        assert client.create_calls == 0
        assert _tool_use_blocks_name(msg) == "submit_findings"

        explorer = RepoExplorer(root=repo, config=cfg)
        from moral.agentic import _discovery_tools

        submitted, _stop, _text, usage = run_tool_loop(
            client=client,
            config=cfg,
            explorer=explorer,
            kind="discovery",
            user_prompt="audit",
            tools=_discovery_tools(),
        )
        assert submitted is not None
        assert submitted["findings"][0]["title"] == finding["title"]
        assert client.stream_calls == 2
        assert client.create_calls == 0
        assert usage.input_tokens >= 10

    def test_create_message_falls_back_to_create_without_stream(self):
        """Test doubles that only stub create() still work."""
        response = _text_msg("ok")
        client = SimpleNamespace(
            messages=SimpleNamespace(create=lambda **kwargs: response)
        )
        assert create_message(client, model="x", max_tokens=100, messages=[]) is response

    def test_run_agentic_review_end_to_end(self, repo: Path, api_key):
        cfg = _agentic_cfg()
        finding = make_finding(
            title="IDOR agentic",
            file_path="src/app.py",
            symbol_name="get_user",
        ).model_dump(mode="json")
        client = ScriptedMessagesClient(
            [
                _tool_use_msg("submit_findings", {"findings": [finding]}, "d1"),
            ]
        )
        state = load_state(repo / cfg.state.path)
        results, usage = run_agentic_review(
            root=repo,
            config=cfg,
            state=state,
            client=client,
        )
        assert len(results) == 1
        assert results[0].kind == "discovery"
        assert not results[0].incomplete
        assert results[0].findings[0].title == "IDOR agentic"
        assert usage.estimated_cost_usd >= 0

    def test_cmd_agentic_reconciles(self, repo: Path, api_key):
        cfg = _agentic_cfg()
        from moral.schemas import PassResult, RunUsage

        with patch(
            "moral.agentic.run_agentic_review",
            return_value=(
                [
                    PassResult(
                        pass_id="auth_access",
                        kind="discovery",
                        findings=[make_finding(title="Agentic finding")],
                    )
                ],
                RunUsage(input_tokens=100, output_tokens=50, estimated_cost_usd=0.01),
            ),
        ):
            rc = cmd_agentic(repo, cfg, i_understand=True)
        assert rc == 0
        state = load_state(repo / cfg.state.path)
        assert state.pending_batch is None
        assert len(state.findings) == 1
        fid = next(iter(state.findings))
        assert state.findings[fid].data.title == "Agentic finding"
        assert state.runs and state.runs[-1].batch_id is None
        latest = (repo / cfg.reporting.output_dir / "LATEST.md").read_text(encoding="utf-8")
        assert "Agentic finding" in latest

    def test_privacy_gate_agentic(self, repo: Path):
        cfg = _agentic_cfg()
        cfg.privacy.acknowledge_anthropic_upload = False
        with pytest.raises(CommandError, match="Privacy gate"):
            cmd_agentic(repo, cfg, i_understand=False)

    def test_dry_run_lists_allowlist(self, repo: Path, no_api_key, capsys):
        cfg = _agentic_cfg()
        assert cmd_agentic(repo, cfg, dry_run=True, i_understand=True) == 0
        out = capsys.readouterr().out
        assert "dry-run" in out
        assert "src/app.py" in out


class TestModeWiring:
    def test_config_mode_agentic(self, tmp_path: Path):
        path = tmp_path / "moral.yaml"
        path.write_text(
            yaml.safe_dump({"mode": "agentic", "agentic": {"max_turns": 12}}),
            encoding="utf-8",
        )
        cfg = load_config(path)
        assert cfg.mode == "agentic"
        assert cfg.agentic.max_turns == 12

    def test_default_mode_is_batch(self):
        assert MoralConfig().mode == "batch"

    def test_cli_agentic_flag_on_run_and_submit(self):
        parser = build_parser()
        args = parser.parse_args(
            ["run", "--agentic", "--i-understand-code-leaves-this-machine"]
        )
        assert args.agentic is True
        args2 = parser.parse_args(["submit", "--agentic", "--dry-run"])
        assert args2.agentic is True

    def test_submit_routes_to_agentic(self, repo: Path, api_key):
        cfg = _agentic_cfg()
        cfg.mode = "batch"  # CLI flag should override
        with patch("moral.commands.cmd_agentic", return_value=0) as ag:
            rc = cmd_submit(repo, cfg, agentic=True, i_understand=True)
        assert rc == 0
        ag.assert_called_once()

    def test_run_routes_to_agentic_via_config(self, repo: Path, api_key):
        cfg = _agentic_cfg()
        with patch("moral.commands.cmd_agentic", return_value=0) as ag:
            rc = cmd_run(repo, cfg, i_understand=True)
        assert rc == 0
        ag.assert_called_once()

    def test_batch_path_unchanged_still_checks_token_budget(self, repo: Path, api_key):
        cfg = MoralConfig()
        cfg.mode = "batch"
        cfg.privacy.acknowledge_anthropic_upload = True
        cfg.context.max_input_tokens = 1
        with pytest.raises(CommandError, match="max_input_tokens") as ei:
            cmd_submit(repo, cfg, dry_run=True, agentic=False)
        assert ei.value.exit_code == 2
        assert "agentic" in str(ei.value).lower()

    def test_pack_still_enforces_budget(self, repo: Path, no_api_key):
        cfg = MoralConfig()
        cfg.context.max_input_tokens = 1
        assert cmd_pack(repo, cfg) == 2

    def test_cli_main_agentic_dry_run(self, repo: Path, no_api_key, capsys):
        cfg = _agentic_cfg()
        (repo / "moral.yaml").write_text(
            yaml.safe_dump(cfg.model_dump(mode="json"), sort_keys=False),
            encoding="utf-8",
        )
        with pytest.raises(SystemExit) as ei:
            main(
                [
                    "submit",
                    "--root",
                    str(repo),
                    "--config",
                    str(repo / "moral.yaml"),
                    "--agentic",
                    "--dry-run",
                    "--i-understand-code-leaves-this-machine",
                ]
            )
        assert ei.value.code == 0
        out = capsys.readouterr().out
        assert "dry-run" in out
        assert "src/app.py" in out