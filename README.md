# moral

Lightweight CLI for periodic, whole-repository security reviews using Anthropic (`claude-fable-5-2`). Default path: pack the repo and submit multi-pass discovery + verify via the **Message Batches API**. Opt-in **agentic** mode uses a live Messages API tool loop (list/read files) when the packed context is too large for one-shot upload. Both paths reconcile findings by fingerprint and write Markdown reports under `.moral/`.

See [`specs.md`](./specs.md) for the locked v1 design.

## Install (from source)

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Registry publish (PyPI vs git-only) is deferred; personal/local install is enough for now.

## Quick start

1. Copy or edit [`moral.yaml`](./moral.yaml). For public repos, default destinations are `git_orphan_branch` + `ci_artifacts` (never commit findings to the default branch).
2. Set privacy acknowledgement (`privacy.acknowledge_anthropic_upload: true` or pass `--i-understand-code-leaves-this-machine`).
3. Export `ANTHROPIC_API_KEY` (optional for `moral pack` heuristic estimates).

### Wait for results (primary)

Submit a batch, poll until it ends (or hits `collect.max_pending_age_hours` / `--timeout`), then reconcile and write the report:

```bash
moral run --i-understand-code-leaves-this-machine
```

Poll interval and default timeout come from `collect` in `moral.yaml` (`poll_interval_seconds`, `timeout_seconds`). Override the wait ceiling with `--timeout`.

### Scan another repo (`--root`)

Install moral once (e.g. from `~/git/moral`); point `--root` at the repository to pack and review. State and reports are written under that root’s `.moral/`.

**Config in the target repo** (default: `<root>/moral.yaml`):

```bash
moral run --root ~/git/repo-to-scan --i-understand-code-leaves-this-machine
```

**Config from the moral checkout / cwd** (relative `--config` is resolved from the current working directory):

```bash
cd ~/git/moral
moral run --root ~/git/repo-to-scan --config ./moral.yaml --i-understand-code-leaves-this-machine
```

Absolute `--config` paths work from anywhere. The same `--root` / `--config` flags apply to `pack`, `submit`, `collect`, and triage commands.

### Async submit / collect (cron)

Keep these for scheduled runners that should not block:

```bash
moral pack
moral submit --i-understand-code-leaves-this-machine
# later / on cron (idempotent; exits 0 while still pending):
moral collect
```

`moral collect --wait` is the same blocking poll used by `moral run` after submit. Add `--root` / `--config` when the target is not cwd.

### Agentic mode (large repos)

**When to use batch (default):** Repo packs under `context.max_input_tokens`. Cheaper (Batches discount + shared prompt cache). Prefer for scheduled weekly reviews.

**When to use agentic:** `moral pack` / `submit` fails with `packed context exceeds max_input_tokens`, or the tree is too large to pack safely. The model explores with `list_files` / `read_file` under the same include/exclude and secret-redaction bounds — no full-repo pack.

**Cost warning:** Agentic uses the **live Messages API** (no Message Batches discount). Expect higher token spend and longer wall-clock time than batch mode. Privacy acknowledgement is still required for live runs.

### Prompt caching

Anthropic [prompt caching](https://platform.claude.com/docs/en/build-with-claude/prompt-caching) is **on by default** (`cache.enabled: true`, `cache.ttl: "1h"`):

| Path | What is cached |
| --- | --- |
| **Batch** | Identical packed-codebase block on every batch item (`cache_control: ephemeral` + TTL). Cross-item hits are best-effort. |
| **Agentic** | Stable tools + system + allowlist prefix across tool-loop turns, plus top-level automatic caching as the conversation grows. |

Runs log `cache_creation` / `cache_read` token counts in usage (report + stdout). Set `cache.enabled: false` to omit breakpoints; use `ttl: "5m"` only when you intentionally want the shorter lifetime.

Config (`moral.yaml`):

```yaml
mode: agentic   # or keep mode: batch and pass --agentic on the CLI
cache:
  enabled: true
  ttl: "1h"     # 5m | 1h
agentic:
  max_turns: 40
  max_files_read: 100
```

Example against another repo:

```bash
moral run --agentic --root /path/to/large-repo \
  --config ./moral.yaml \
  --i-understand-code-leaves-this-machine
```

`submit --agentic` runs the same blocking review (there is no async batch to `collect`). Dry-run lists the allowlisted paths without calling Anthropic:

```bash
moral submit --agentic --dry-run --root /path/to/large-repo --i-understand-code-leaves-this-machine
```

### Triage

```bash
moral list --status open
moral show SEC-001
moral accept SEC-001 --reason "Mitigated by WAF"
moral unaccept SEC-001
moral reopen SEC-001
```

## Results destinations

Configured under `results` in `moral.yaml`:

| Destination | MVP status |
| --- | --- |
| `local_only` | Implemented |
| `git_orphan_branch` | Implemented |
| `git_default_branch` | Implemented (refused on public unless override) |
| `ci_artifacts` | Implemented (stages `.moral/ci-artifact`) |
| `s3` / `gcs` / `r2` / `encrypted_remote` | Stubbed — configure later |

## GitHub Actions

Sample workflow: [`.github/workflows/moral.yml`](./.github/workflows/moral.yml) — weekly submit, collect every 2 hours, `concurrency: moral`.

## Development

```bash
pytest
```
