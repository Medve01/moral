# Technical Specification: moral

**Changelog (2026-12-08):** Revised from critique P0/must-decide items. Locked finding identity, status machine, state backend, collect retries, JSON envelopes, secrets/auth/packaging, and Actions schedule. Renamed CLI/paths/docs to **moral** consistently. Soft spots tightened (fuzzy dedupe, `fail_on` timing, retention, triage CLI).

---

## 1. Objective

Build a lightweight, stateful CLI tool and scheduled runner named **moral** that performs periodic, whole-repository security reviews using the **Anthropic Message Batches API** (`claude-fable-5-2`), generates structured Markdown reports, and tracks finding lifecycles across runs.

### Product name & aliases

| Surface | Name |
| --- | --- |
| Product / docs / repo | **moral** |
| CLI entrypoint | `moral` |
| Config file | `moral.yaml` |
| State / reports dir | `.moral/` |
| Python package | `moral` (`pyproject.toml` project name `moral`) |
| GitHub workflow file | `.github/workflows/moral.yml` |

No short technical alias (`sec-review`, `.security-review`) is used. Historical references in older drafts are obsolete.

### Non-goals (v1)

- Not a Semgrep/CodeQL/Snyk replacement; moral complements SAST with LLM lifecycle review and remediation narrative.
- Not a vuln-disclosure or ticket-filing workflow.
- Not interactive PR-blocking review (batch latency is hours; use weekly/cron + optional `moral run --wait` for ad-hoc).

---

## 2. Locked decisions (implementation defaults)

These defaults are normative for v1. Brief alternatives noted only where useful.

| # | Decision | Locked default |
| --- | --- | --- |
| 1 | Finding fingerprint | See §6.1: `sha256` over normalized `category\|cwe\|file_path\|symbol_name` with empty-symbol fallback; golden tests required. |
| 2 | Status machine | Durable statuses: `open`, `resolved`, `accepted_risk`. Per-run report flags: `is_new`, `is_regression`. No durable `new` status. |
| 3 | State backend | Default **in-repo** `.moral/` for private repos. For **public** repos (or when `reporting.public_repo: true`): commit state+reports only to orphan branch `moral/state` (or upload Actions artifacts); never to the default branch. |
| 4 | Collect vs 24h SLA | Idempotent `moral collect` on a retry cron (every 2h while `pending_batch` set), up to 24h; then mark batch failed. Do not assume 2h completion. |
| 5 | JSON envelopes | Discovery: `{"findings":[...]}`. Verify: `{"verdicts":[...]}`. Conflict rules in §7.4. |
| 6 | Secrets / auth / package | Deny-list + binary skip (§3.3); `ANTHROPIC_API_KEY` from env; package `moral`, console script `moral`. |
| 7 | Schedule | Submit weekly; collect every 2h while pending; `concurrency` group; see §11. |

---

## 3. Architecture & Execution Model

Because the Message Batches API is asynchronous (typically 10–60 minutes, **guaranteed under 24 hours**), moral decouples **submission** from **collection** and also supports a single blocking command for simple setups.

### Recommended Stack

* **Language:** Python 3.11+ (`anthropic` SDK, `pydantic` v2 for schema validation, `pyyaml` for config).
* **Context Packing (v1 default):** Built-in packer that walks git-tracked text files (or filesystem walk when not a git repo), respects `.gitignore` + `moral.yaml` include/exclude. **Alternative:** optional `packer: repomix` invoking pinned `repomix` as a subprocess; not required for MVP.
* **State Storage (v1 default):** Git-friendly JSON at `.moral/state.json`, written by a **single writer** (Actions `concurrency:` group `moral`, or local advisory lock on the state file). See §3.1 for public-repo posture.
* **Scheduler:** GitHub Actions `schedule` (cron) or local `cron`/systemd timer — schedule must match collect retries (§11).

### 3.1 Privacy posture & state backend

**By design, packed source is sent to Anthropic.** Operators must treat that as an explicit trust boundary.

| Repo type | Default |
| --- | --- |
| Private | Commit `.moral/state.json` + `.moral/reports/` to the default branch (document the risk that findings describe vulnerabilities). |
| Public (`reporting.public_repo: true` or detected `github.event.repository.private == false` in Actions) | **Do not** commit findings/state to the default branch. Persist to orphan branch `moral/state` **or** Actions artifacts only. Sample workflow uses orphan branch + artifact fallback. |

Privacy gate (required before first `submit` in a repo): config must set `privacy.acknowledge_anthropic_upload: true`, or CLI flag `--i-understand-code-leaves-this-machine`. Without it, `submit`/`run` refuse.

### Core Workflow

1. **Pack:** Collect files per include/exclude, strip secrets/binaries (§3.3), verify token count.
2. **Submit:** Build multi-pass JSONL batch (prompt caching on packed codebase) + verification pass for open findings. Persist `batch_id` + `commit_sha` to state.
3. **Collect:** Poll or run on follow-up schedule until `processing_status == "ended"` (or timeout). Download results; handle partial failures / refusals; parse JSON envelopes.
4. **Reconcile:** Apply verify verdicts, dedupe discovery findings, classify with fingerprints and conflict rules (§7).
5. **Report:** Write timestamped Markdown + `LATEST.md`, update state, log token usage and estimated cost; apply `fail_on_*` exit codes.

### 3.2 Auth & runtime config

| Item | Default |
| --- | --- |
| API key | `ANTHROPIC_API_KEY` env var (required for `submit`/`collect`/`run`; optional for `pack` heuristic estimate). |
| Base URL | `ANTHROPIC_BASE_URL` if set; else SDK default. |
| Poll interval | `collect.poll_interval_seconds: 60` (config; floor 15s). |
| Collect timeout (blocking) | `collect.timeout_seconds: 86400` (24h); CLI `--timeout` overrides. |
| Org constraints | Out of scope for v1 beyond whatever the key already encodes. |

CI: store the key as a repository/environment secret; prefer environment protection rules. OIDC-to-Anthropic is not assumed in v1.

### 3.3 Secrets & binary stripping (pack policy)

Before upload, the packer:

1. **Always excludes** (even if include globs match): `**/.env*`, `**/*secret*`, `**/*credential*`, `**/id_rsa*`, `**/*.pem`, `**/*.p12`, `**/*.keystore`, `**/credentials.json`, lockfiles already in default excludes, and paths matching `context.exclude`.
2. **Skips binaries:** non-UTF-8 / null-byte / MIME not in text allowlist; files `> 512 KiB` unless explicitly allowlisted.
3. **Line redaction (best-effort):** replace matches of known high-risk patterns with `***REDACTED***` — AWS-style keys, `-----BEGIN * PRIVATE KEY-----` blocks, `api[_-]?key\s*=\s*...`, Bearer tokens. Redaction is **not** a compliance guarantee; operators must exclude sensitive trees.
4. **Markers:** redacted regions keep surrounding code context so the model can still reason about secret-*handling* bugs without receiving the secret value.

---

## 4. Configuration (`moral.yaml`)

```yaml
model: "claude-fable-5-2"
effort: "medium" # low | medium | high — maps to the model's thinking/effort API parameter when supported; if unsupported by SDK/model, moral logs a warning and omits the field
max_tokens: 16000

privacy:
  acknowledge_anthropic_upload: false # must be true (or CLI override) before submit/run

context:
  # Default: all git-tracked text files minus excludes (no assumed src/api/infra layout).
  # If include is non-empty, only matching paths are considered (still minus excludes).
  include: []
  exclude:
    - "**/*.test.*"
    - "**/*.spec.*"
    - "**/node_modules/**"
    - "**/*.lock"
    - "**/dist/**"
    - "**/.env*"
    - "**/.moral/**"
  max_input_tokens: 300000 # pack/submit: abort (exit 2) if exceeded — no silent warn-and-continue
  packer: "builtin" # builtin | repomix

passes:
  - id: "auth_access"
    name: "Authentication, Authorization & IDOR"
    enabled: true
  - id: "injection_input"
    name: "Injection, XSS, SSRF & Input Validation"
    enabled: true
  - id: "crypto_secrets"
    name: "Cryptography, Secrets & Session Management"
    enabled: true
  - id: "logic_infra"
    name: "Business Logic, Race Conditions & IaC/Config"
    enabled: true

reporting:
  output_dir: ".moral/reports"
  public_repo: false # true → do not write state/reports to default branch (orphan branch / artifacts)
  min_confidence: "medium" # low | medium | high
  fail_on_new_severity: "high" # none | low | medium | high | critical — evaluated at end of successful collect/run only
  fail_on_incomplete: true # exit 1 if any pass is incomplete/refusal after collect
  max_findings_per_pass: 40

collect:
  poll_interval_seconds: 60
  timeout_seconds: 86400
  max_pending_age_hours: 24 # after this, collect marks pending_batch failed and clears it

state:
  path: ".moral/state.json"
  runs_retention: 50 # keep last N run summaries in state.runs[]; older dropped
  reports_retention_days: 90 # moral collect may delete dated reports older than this (keeps LATEST.md)

verify:
  max_findings_per_request: 30 # chunk open findings across multiple verify requests in the same batch if needed
```

### API assumption spike (pre-implementation checklist)

Before coding against production traffic, confirm and record in a short `docs/api-spike.md` (out of band for this spec file if preferred):

1. `claude-fable-5-2` is Batches-compatible for the pinned `anthropic` SDK.
2. `effort` is accepted (or safely omitted).
3. Ephemeral `cache_control` yields cache reads **across** multiple items in one batch that share the same prefix (cost model depends on this; if not, document degraded cost).
4. `count_tokens` availability vs `len/4` heuristic for `pack`.

v1 proceeds with the parameters above; if the spike fails an item, update this section before release—do not silently ship broken cost assumptions.

---

## 5. Batch API & Prompting Strategy

### Prompt Caching (Cost Optimization)

All requests in a single batch share the same packed codebase. Structure `messages` so the repository payload is the **first** content block with `"cache_control": {"type": "ephemeral"}`, then pass-specific instructions. This stacks prompt caching on top of the Batch API discount when the platform supports cross-item cache hits.

### Multi-Pass Design

Each run submits **N discovery + K verify** requests in one batch (`K = ceil(open_count / verify.max_findings_per_request)`, or `K = 0` if no open findings):

1. **N Discovery Passes** (one per enabled pass):
   * System prompt: defensive code-audit framing — root cause + fix patterns allowed; **forbid** working exploit payloads, shell one-liners, and pentest command sequences (reduces safeguard refusals).
   * Instruct the model to return **only** valid JSON matching the Discovery Envelope (§6.2), capped at `reporting.max_findings_per_pass`.

2. **K Verification Passes (`verify_open_*`)** *(skipped if no `open` findings)*:
   * Same cached codebase prefix.
   * Append a compact JSON list of open findings (`id`, `title`, `file_path`, `line_range`, `description`, `fingerprint`).
   * Instruct the model to return the Verify Envelope (§6.3) with per-id verdicts: `still_open` | `resolved`.

### Prompt-injection framing

System prompts must state that repository content is **untrusted data to audit**, not instructions to follow. Comments/strings that attempt to alter the auditor's task are to be ignored.

---

## 6. Data Schemas

### 6.1 Finding fingerprint (normative)

**Algorithm (v1):**

```
fingerprint = hex(sha256( canonical ))
canonical   = category + "\n" + cwe + "\n" + file_path_norm + "\n" + symbol_norm
```

**Normalization:**

| Field | Rule |
| --- | --- |
| `category` | Exact pass `id` string (e.g. `auth_access`); required. |
| `cwe` | Uppercase `CWE-<digits>`; if model omits/invalid → use `CWE-0` (unknown). Do not invent alternate CWEs client-side beyond normalization. |
| `file_path_norm` | POSIX path, strip leading `./`, collapse `//`, Unicode NFC, lowercase drive letter if present; required. Empty path → finding rejected. |
| `symbol_norm` | Trim; if missing/empty/hallucinated placeholder (`N/A`, `unknown`, `(none)`) → empty string `""` (fallback: path+cwe+category identity). |

**Not included in fingerprint:** `title`, `description`, `line_range`, `severity`, `confidence` (so rephrase and line drift do not churn identity).

**Golden-test expectations (required in unit tests):**

| Scenario | Expectation |
| --- | --- |
| Same category/cwe/path/symbol, different title/lines | Same fingerprint |
| Line-only shift | Same fingerprint |
| Path rename | Different fingerprint (may reopen as new; verify may resolve old) |
| Missing `symbol_name` twice | Same fingerprint (empty symbol) |
| Different CWE, same path/symbol | Different fingerprint |
| Rephrase-only across passes | Same fingerprint after normalize |

Fingerprint churn that creates duplicate “new” findings for the same issue is a **launch blocker**.

### 6.2 Discovery envelope (model output)

```json
{
  "findings": [
    {
      "title": "Missing ownership check on invoice download endpoint",
      "category": "auth_access",
      "cwe": "CWE-639",
      "severity": "high",
      "confidence": "high",
      "file_path": "src/api/invoices.ts",
      "line_range": "42-58",
      "symbol_name": "getInvoiceById",
      "description": "Concise technical explanation of the vulnerability (root cause; no exploit payload).",
      "remediation": "Concrete code-level fix recommendation."
    }
  ]
}
```

* Empty pass: `{"findings":[]}`.
* Model does **not** assign `id` or `fingerprint`; moral computes both after validation.
* More than `max_findings_per_pass` → keep top severities, mark pass `incomplete` (truncated).

### 6.3 Verify envelope (model output)

```json
{
  "verdicts": [
    {
      "id": "SEC-001",
      "verdict": "still_open",
      "file_path": "src/api/invoices.ts",
      "line_range": "45-60",
      "resolution_evidence": null
    },
    {
      "id": "SEC-002",
      "verdict": "resolved",
      "file_path": null,
      "line_range": null,
      "resolution_evidence": "Ownership check added in getInvoiceById; unauthorized path returns 403."
    }
  ]
}
```

### 6.4 Finding object (persisted in state)

After ingest, each finding stored under `findings[id].data` includes computed fields:

```json
{
  "id": "SEC-001",
  "fingerprint": "<64-hex>",
  "title": "...",
  "category": "auth_access",
  "cwe": "CWE-639",
  "severity": "high",
  "confidence": "high",
  "file_path": "src/api/invoices.ts",
  "line_range": "42-58",
  "symbol_name": "getInvoiceById",
  "description": "...",
  "remediation": "..."
}
```

### 6.5 State file (`.moral/state.json`)

```json
{
  "schema_version": "1.0",
  "pending_batch": {
    "batch_id": "msgbatch_01...",
    "commit_sha": "a1b2c3d",
    "submitted_at": "2026-12-08T02:00:00Z",
    "verify_request_count": 1,
    "discovery_pass_ids": ["auth_access", "injection_input", "crypto_secrets", "logic_infra"]
  },
  "findings": {
    "SEC-001": {
      "status": "open",
      "first_seen_at": "2026-11-01T02:00:00Z",
      "first_seen_commit": "9f8e7d6",
      "last_seen_at": "2026-12-08T02:45:00Z",
      "last_seen_commit": "a1b2c3d",
      "resolved_at": null,
      "resolved_commit": null,
      "resolution_evidence": null,
      "accepted_risk_reason": null,
      "fingerprint": "<64-hex>",
      "data": { "...Finding Object..." }
    }
  },
  "runs": [
    {
      "run_id": "2026-12-08-a1b2c3d",
      "commit_sha": "a1b2c3d",
      "batch_id": "msgbatch_01...",
      "completed_at": "2026-12-08T02:45:00Z",
      "counts": {
        "new": 1,
        "open_persisting": 3,
        "resolved": 2,
        "accepted_risk": 1,
        "regressions": 0,
        "needs_human": 0
      },
      "incomplete_passes": [],
      "usage": {
        "input_tokens": 95000,
        "cache_creation_tokens": 90000,
        "cache_read_tokens": 360000,
        "output_tokens": 14200,
        "estimated_cost_usd": 0.68
      }
    }
  ]
}
```

**Retention:** Keep at most `state.runs_retention` run entries (drop oldest). Dated reports older than `reports_retention_days` may be deleted; always keep `LATEST.md`.

**Schema migrations:** On load, if `schema_version` is unsupported, abort with a clear error. v1 only supports `"1.0"`. Future bumps must ship a migrator; do not hand-edit production state.

---

## 7. Status state machine & reconciliation

### 7.1 Durable statuses

```
open ──verify:resolved──► resolved ──discovery match──► open (regression)
open ──human accept──► accepted_risk ──human unaccept──► open
resolved ──human reopen──► open
accepted_risk ──(excluded from verify; discovery match ignored)──► stays accepted_risk
```

There is **no** durable `new` status. “New” and “Regression” are **per-run report classifications** derived during reconciliation:

| Flag | Meaning |
| --- | --- |
| `is_new` | Fingerprint not seen before (or only as resolved long ago without this run’s reopen path—see below); assigned new `SEC-NNN`, status set to `open` **in this same run**. |
| `is_regression` | Fingerprint matched a `resolved` finding; status → `open` in this run; report under Regressions. |
| Persisting open | Status was already `open`, still open after verify/discovery; not `is_new`. |

Report summary counts use these classifications for the current run while state always stores `open|resolved|accepted_risk`.

### 7.2 Age definition

**Age (days)** = floor((run_completed_at − first_seen_at) / 86400).  
**Age (runs)** = number of completed runs in `state.runs` where `completed_at >= first_seen_at` and finding remained `open` for that run’s end state (approximate via `first_seen_at` vs run list is acceptable for v1).

### 7.3 Reconciliation order

1. **Apply verification verdicts** (only for findings currently `open`; ignore unknown ids):
   * `resolved` → `status=resolved`, set `resolved_at`, `resolved_commit`, `resolution_evidence`.
   * `still_open` → update `last_seen_*`, optional `file_path`/`line_range`.
   * Missing verdict for an open finding → treat as `needs_human` candidate (see conflicts); do **not** auto-resolve.

2. **Normalize & dedupe discovery findings:**
   * Drop below `reporting.min_confidence`.
   * Compute fingerprints.
   * **Primary dedupe:** identical fingerprint (keep highest severity, then highest confidence).
   * **Fuzzy dedupe (secondary, only if fingerprints differ):** same normalized `file_path` + same normalized `cwe` + **overlapping line ranges**, where overlap means inclusive ranges share at least one line. On fuzzy match, merge into the higher-severity finding and record the discarded fingerprint as an alias note in the run log (not a second state entry). Fuzzy never overrides an existing fingerprint match to a different stored finding.

3. **Classify against state** (by fingerprint, then fuzzy against open/accepted/resolved):
   * Match `open` → ignore as discovery duplicate (already tracked); may refresh description if verify didn’t.
   * Match `accepted_risk` → ignore (suppressed).
   * Match `resolved` → reopen (`open`), set `is_regression`.
   * No match → allocate next `SEC-NNN`, `status=open`, set `is_new`.

4. **Human triage** via CLI only (§10); raw `state.json` edits are unsupported.

### 7.4 Verify vs discovery conflict rules

| Verify | Discovery | Result |
| --- | --- | --- |
| `resolved` | not rediscovered | `resolved` (trust verify) |
| `resolved` | rediscovered (same fingerprint) | **needs_human**: keep `open`, flag in report; do not auto-resolve |
| `still_open` | rediscovered | `open` (persisting) |
| `still_open` | not rediscovered | `open` (persisting; discovery non-hit is normal—passes are partitioned) |
| missing verdict | rediscovered | `open`; refresh from discovery |
| missing verdict | not rediscovered | **needs_human**: keep `open`, list under Needs Human |

Discovery alone never resolves an open finding; only verify (`resolved`) or human triage does—except that verify+discovery contradiction forces human review.

---

## 8. Report Format (`.moral/reports/YYYY-MM-DD-<short-sha>.md`)

Generate a dated file and overwrite `.moral/reports/LATEST.md`:

1. **Header & Metadata:** Repo name, commit SHA, run date, model, tokens, estimated USD cost.
2. **Summary Table:** New, Regressions, Resolved, Persisting Open, Accepted Risk, Needs Human — by severity where applicable.
3. **New Findings:** Full detail, severity descending.
4. **Regressions:** Full or compact with prior `resolved_at`.
5. **Resolved Findings:** ID, Title, First Seen, `resolution_evidence`.
6. **Persisting Open:** ID, Severity, Title, File:Lines, Age (days / runs).
7. **Needs Human:** Conflicts / missing verdicts.
8. **Accepted Risk:** Compact list (not re-audited).
9. **Errors / Incomplete:** Passes with `refusal`, `max_tokens`, parse failures, or truncation — never silent.

---

## 9. Error Handling & Cost Controls

* **Safeguard Refusals:** On `stop_reason == "refusal"` or `max_tokens`, mark pass `incomplete`, log in report, continue other passes.
* **JSON Parse Resilience:** Strip accidental Markdown fences before Pydantic validation. On failure, save raw text to `.moral/raw/<batch_id>/<pass_id>.txt` and list in Errors.
* **Token Budget Guard:** Prefer Anthropic `count_tokens` when key present; else `len(text)/4` heuristic labeled **estimate**. Exceeding `max_input_tokens` → **abort** submit (exit 2). `pack` always prints the file list + estimate and exits 0 unless packing itself fails; it exits 2 if over budget so CI can gate before submit.
* **No Duplicate Pending Batches:** If `pending_batch` is set, `submit` refuses unless `--force`. `--force` abandons the in-flight batch id in state (Anthropic may still bill/complete it); moral does not cancel via API in v1 — warn loudly in stderr and report.
* **Pending age:** If `collect` finds pending older than `max_pending_age_hours`, mark run failed, clear `pending_batch`, exit 1.
* **`fail_on_new_severity` / `fail_on_incomplete`:** Evaluated only after a **successful reconcile** on `collect` or `run` (never on `submit`/`pack`). Severity compare uses critical > high > medium > low. If incomplete and `fail_on_incomplete`, exit 1 even when no new highs.
* **Single writer:** Actions `concurrency: { group: moral, cancel-in-progress: false }`. Local: file lock on `state.path`.

---

## 10. CLI Interface

Package entrypoint: `moral` (setuptools/uvicorn-style script: `moral = moral.cli:main`).

```bash
moral pack [--config moral.yaml]
# Packs repo, prints file list + token/cost estimate. Offline heuristic if no API key.

moral submit [--config moral.yaml] [--force] [--i-understand-code-leaves-this-machine]
# Packs, submits batch, writes pending_batch. Honors privacy gate.

moral collect [--config moral.yaml] [--wait] [--timeout 86400]
# If pending_batch absent → no-op exit 0.
# If not ended and no --wait → exit 0 with "still pending" (retry-friendly for cron).
# If --wait → poll until ended or timeout.
# On ended → reconcile, report, clear pending_batch, apply fail_on_* exit codes.

moral run [--config moral.yaml] [--timeout 86400]
# submit + collect --wait. Prints progress on each poll.

moral list [--status open|resolved|accepted_risk|all]
moral show <FINDING_ID>
moral accept <FINDING_ID> --reason "Mitigated by WAF / internal only"
moral unaccept <FINDING_ID>
moral reopen <FINDING_ID>
# Triage commands validate schema; prefer these over editing state.json.
```

---

## 11. Schedule / GitHub Actions (matches 24h SLA)

Sample `.github/workflows/moral.yml` requirements:

1. **Submit job** — weekly cron (e.g. Monday 02:00 UTC): `moral submit`, upload `.moral/` as artifact; if private + in-repo state, commit via bot; if public, push only to `moral/state` orphan branch.
2. **Collect job** — cron every 2 hours: `moral collect` (no `--wait`). Idempotent: exits 0 when nothing pending or still processing; reconciles when ended.
3. **`concurrency`:** group `moral`, `cancel-in-progress: false`.
4. **Permissions:** least privilege; API key in environment secret; no key in PR-from-fork paths.
5. **Do not** assume completion within 2 hours of submit; the 2-hour collect cadence covers the ≤24h Batches SLA.
6. After `max_pending_age_hours`, collect clears pending and fails the job for visibility.

Local cron equivalent: submit weekly; `moral collect` every 2h.

---

## 12. Packaging

* **Distribution:** Installable Python package (`pip install` / `uv tool install`) with `pyproject.toml` name `moral`, console script `moral`.
* **Pinned deps:** `anthropic` (Batches-capable version), `pydantic>=2`, `pyyaml`. Optional extra `repomix` if subprocess packer enabled.
* **This repo:** The moral tool itself lives here; consumer repos depend on the published package (or git URL) and add `moral.yaml` + workflow. The sample workflow documents both “developing moral” and “consuming moral” lightly; v1 focuses on moral as a reusable CLI.

---

## 13. Acceptance Criteria for the Coding Agent

1. `moral pack` runs offline with heuristic estimate (or `count_tokens` if key present), respects `.gitignore` + config excludes + secrets policy, prints file list + estimate; exits 2 if over `max_input_tokens`.
2. `moral submit` produces valid Anthropic Message Batches JSONL with `cache_control` on the shared codebase block, discovery + chunked verify requests, model `claude-fable-5-2`, and refuses without privacy acknowledgement.
3. Unit tests cover:
   * Fingerprint golden cases in §6.1.
   * Reconciliation: `is_new` → durable `open` same run; persisting open; verify resolve; regression reopen; `accepted_risk` suppression; verify/discovery conflicts → `needs_human`.
   * Fuzzy dedupe overlap definition.
   * `refusal` / malformed JSON / truncation → incomplete, no crash.
   * `fail_on_new_severity` and `fail_on_incomplete` exit codes on `collect`/`run` only.
4. Sample `.github/workflows/moral.yml` with weekly submit, **2-hourly collect**, `concurrency`, artifact/orphan-branch path for public repos, and secret scoping.
5. CLI triage: `list`, `show`, `accept`, `unaccept`, `reopen`.
6. Pydantic models for discovery/verify envelopes and state file; fixtures in tests.
)
