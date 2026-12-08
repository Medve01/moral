# moral

Lightweight CLI for periodic, whole-repository security reviews using the **Anthropic Message Batches API** (`claude-fable-5-2`). Packs the repo, submits multi-pass discovery + verify batches, reconciles findings by fingerprint, and writes Markdown reports under `.moral/`.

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

```bash
moral pack
moral submit --i-understand-code-leaves-this-machine
# later / on cron:
moral collect
# or blocking:
moral run --i-understand-code-leaves-this-machine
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
