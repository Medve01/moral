"""moral CLI entrypoint."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from moral import __version__
from moral.commands import (
    CommandError,
    cmd_accept,
    cmd_collect,
    cmd_list,
    cmd_pack,
    cmd_reopen,
    cmd_run,
    cmd_show,
    cmd_submit,
    cmd_unaccept,
)
from moral.config import load_config


def resolve_paths(
    *,
    root_arg: str,
    config_arg: str | None,
    cwd: Path | None = None,
) -> tuple[Path, Path]:
    """Resolve ``--root`` and ``--config`` for same-repo or cross-repo use.

    - ``--root`` is the repository to pack/scan; state and reports live under it.
    - Default config (omitted ``--config``): ``<root>/moral.yaml``.
    - Explicit relative ``--config``: resolved against the process cwd, so a moral
      checkout can point its own ``moral.yaml`` at another ``--root``.
    - Absolute ``--config``: used as-is.
    """
    cwd = (cwd or Path.cwd()).resolve()
    root = Path(root_arg).expanduser()
    if not root.is_absolute():
        root = cwd / root
    root = root.resolve()

    if config_arg is None:
        config_path = root / "moral.yaml"
    else:
        config_path = Path(config_arg).expanduser()
        if not config_path.is_absolute():
            config_path = cwd / config_path
        config_path = config_path.resolve()
    return root, config_path


def _common_parent() -> argparse.ArgumentParser:
    """Shared --config/--root for every subcommand (spec: flags after the verb)."""
    parent = argparse.ArgumentParser(add_help=False)
    parent.add_argument(
        "--config",
        default=None,
        help=(
            "Path to moral.yaml. Default: <root>/moral.yaml. "
            "Relative paths are resolved from the current working directory."
        ),
    )
    parent.add_argument(
        "--root",
        default=".",
        help="Repository root to scan (pack/state/reports); default: cwd",
    )
    return parent


def build_parser() -> argparse.ArgumentParser:
    common = _common_parent()
    p = argparse.ArgumentParser(
        prog="moral",
        description="Periodic whole-repository security reviews via Anthropic Message Batches",
    )
    p.add_argument("--version", action="version", version=f"moral {__version__}")

    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("pack", help="Pack repo and print token estimate", parents=[common])

    sp_submit = sub.add_parser(
        "submit",
        help="Pack and submit Message Batch (or run agentic review with --agentic)",
        parents=[common],
    )
    sp_submit.add_argument("--force", action="store_true", help="Abandon existing pending_batch in state")
    sp_submit.add_argument(
        "--i-understand-code-leaves-this-machine",
        action="store_true",
        dest="i_understand",
        help="Privacy acknowledgement override",
    )
    sp_submit.add_argument(
        "--dry-run",
        action="store_true",
        help="Build batch JSONL (or list agentic allowlist) without calling Anthropic",
    )
    sp_submit.add_argument(
        "--agentic",
        action="store_true",
        help="Use live Messages API tool loop instead of Message Batches (higher cost)",
    )

    sp_collect = sub.add_parser(
        "collect",
        help="Collect pending batch results (cron-friendly without --wait)",
        parents=[common],
    )
    sp_collect.add_argument(
        "--wait",
        action="store_true",
        help="Poll until ended, timeout, or max pending age",
    )
    sp_collect.add_argument(
        "--timeout",
        type=int,
        default=None,
        help="Seconds to wait with --wait (default: collect.timeout_seconds)",
    )

    sp_run = sub.add_parser(
        "run",
        help="Submit a batch and wait, or run agentic review with --agentic",
        parents=[common],
    )
    sp_run.add_argument(
        "--timeout",
        type=int,
        default=None,
        help="Seconds to wait after submit (default: collect.timeout_seconds; batch mode only)",
    )
    sp_run.add_argument("--force", action="store_true", help="Abandon existing pending_batch in state")
    sp_run.add_argument(
        "--i-understand-code-leaves-this-machine",
        action="store_true",
        dest="i_understand",
        help="Privacy acknowledgement override",
    )
    sp_run.add_argument(
        "--agentic",
        action="store_true",
        help="Use live Messages API tool loop instead of Message Batches (higher cost)",
    )

    sp_list = sub.add_parser("list", help="List findings", parents=[common])
    sp_list.add_argument(
        "--status",
        default="open",
        choices=["open", "resolved", "accepted_risk", "all"],
    )

    sp_show = sub.add_parser("show", help="Show one finding", parents=[common])
    sp_show.add_argument("finding_id")

    sp_accept = sub.add_parser("accept", help="Mark finding accepted_risk", parents=[common])
    sp_accept.add_argument("finding_id")
    sp_accept.add_argument("--reason", required=True)

    sp_unaccept = sub.add_parser("unaccept", help="Move accepted_risk back to open", parents=[common])
    sp_unaccept.add_argument("finding_id")

    sp_reopen = sub.add_parser("reopen", help="Reopen a resolved finding", parents=[common])
    sp_reopen.add_argument("finding_id")

    return p


def main(argv: list[str] | None = None) -> None:
    argv = argv if argv is not None else sys.argv[1:]
    parser = build_parser()
    args = parser.parse_args(argv)
    root, config_path = resolve_paths(root_arg=args.root, config_arg=args.config)
    if not root.is_dir():
        print(f"ERROR: --root is not a directory: {root}", file=sys.stderr)
        raise SystemExit(2)
    if not config_path.exists():
        print(
            f"NOTE: no config at {config_path}; using built-in defaults",
            file=sys.stderr,
        )
    else:
        print(f"config: {config_path}", file=sys.stderr)
    if root != Path.cwd().resolve():
        print(f"root: {root}", file=sys.stderr)
    config = load_config(config_path)

    try:
        if args.command == "pack":
            code = cmd_pack(root, config)
        elif args.command == "submit":
            code = cmd_submit(
                root,
                config,
                force=args.force,
                i_understand=args.i_understand,
                dry_run=args.dry_run,
                agentic=args.agentic,
            )
        elif args.command == "collect":
            code = cmd_collect(root, config, wait=args.wait, timeout=args.timeout)
        elif args.command == "run":
            code = cmd_run(
                root,
                config,
                timeout=args.timeout,
                force=args.force,
                i_understand=args.i_understand,
                agentic=args.agentic,
            )
        elif args.command == "list":
            code = cmd_list(root, config, status=args.status)
        elif args.command == "show":
            code = cmd_show(root, config, args.finding_id)
        elif args.command == "accept":
            code = cmd_accept(root, config, args.finding_id, args.reason)
        elif args.command == "unaccept":
            code = cmd_unaccept(root, config, args.finding_id)
        elif args.command == "reopen":
            code = cmd_reopen(root, config, args.finding_id)
        else:
            parser.error(f"unknown command {args.command}")
            return
    except CommandError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        raise SystemExit(e.exit_code) from e

    raise SystemExit(code)


if __name__ == "__main__":
    main()
