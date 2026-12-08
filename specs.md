# Technical Specification: Scheduled Batch Security Review Harness

## 1. Objective

Build a lightweight, stateful CLI tool and scheduled runner that performs periodic, whole-repository security reviews using the **Anthropic Message Batches API** (`claude-fable-5-2`), generates structured Markdown reports, and tracks finding lifecycles across runs (**New**, **Open/Persisting**, **Resolved**, and **Accepted Risk**).

---

## 2. Architecture & Execution Model

Because the Message Batches API is asynchronous (typically completing in 10–60 minutes, guaranteed under 24 hours), the tool must decouple **submission** from **collection** while also supporting a single blocking command for simple setups.

### Recommended Stack

* **Language:** Python 3.11+ (using official `anthropic` SDK, `pydantic` for strict schema validation, `pyyaml` for config).
* **Context Packing:** `repomix` (invoked as a subprocess) or a built-in Python file packer respecting `.gitignore`.
* **State Storage:** Git-friendly JSON file (`.security-review/state.json`) stored in the repo, a dedicated orphan branch, or a persistent CI cache/volume.
* **Scheduler:** GitHub Actions `schedule` (cron) or local `cron`/systemd timer.

### Core Workflow

1. **Pack:** Collect repository source files according to include/exclude rules, strip secrets/binaries, and verify token count.
2. **Submit:** Build a multi-pass JSONL batch request (with prompt caching enabled on the packed codebase) + a verification pass for previously open findings. Submit to Anthropic Batches API and persist the `batch_id` and `commit_sha` to state.
3. **Collect:** Poll (or run on a follow-up schedule) until `processing_status == "ended"`. Download results, handle any partial failures or safeguard refusals, and parse structured JSON findings.
4. **Reconcile:** Diff new results against `state.json` to classify findings as `new`, `open`, `resolved`, or `accepted_risk`.
5. **Report:** Write a timestamped Markdown report + `LATEST.md`, update `state.json`, and log token usage and estimated cost.

---

## 3. Configuration (`security-review.yaml`)

```yaml
model: "claude-fable-5-2"
effort: "medium" # low | medium | high (controls thinking token budget)
max_tokens: 16000

context:
  include:
    - "src/**"
    - "api/**"
    - "infra/**"
  exclude:
    - "**/*.test.*"
    - "**/*.spec.*"
    - "**/node_modules/**"
    - "**/*.lock"
    - "**/dist/**"
    - "**/.env*"
  max_input_tokens: 300000 # Abort or warn if exceeded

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
  output_dir: ".security-review/reports"
  min_confidence: "medium" # low | medium | high (filters noise)
  fail_on_new_severity: "high" # Exit code 1 if new findings >= this level (none | low | medium | high | critical)

```

---

## 4. Batch API & Prompting Strategy

### Prompt Caching (Cost Optimization)

All passes in a single batch share the exact same packed codebase. Structure the `messages` array so the repository payload is placed in the **first** content block with `"cache_control": {"type": "ephemeral"}`, followed by the pass-specific instructions. This stacks prompt caching on top of the 50% Batch API discount.

### Multi-Pass Design

Each run submits **N + 1** requests in a single batch:

1. **N Discovery Passes** (one per enabled pass in `security-review.yaml`):
* System prompt: Defensive code-audit framing (explicitly request defensive analysis and remediation only—avoid asking for working exploit payloads or pentest commands to prevent safeguard refusals).
* Instruct the model to return **only** valid JSON matching the Finding Schema.


2. **1 Verification Pass (`verify_open`)** *(skipped if no open findings exist in `state.json`)*:
* Shares the same cached codebase prefix.
* Appends a compact JSON list of all currently `open` findings from `state.json` (`id`, `title`, `file_path`, `line_range`, `description`).
* Instructs the model to inspect the current codebase and return a verdict for each `id`:
* `still_open` (with updated `file_path` / `line_range` if code shifted)
* `resolved` (with brief `resolution_evidence` citing the fix or removed code)





---

## 5. Data Schemas

### Finding Object (Model Output & State)

```json
{
  "id": "SEC-001",
  "fingerprint": "sha256(category + file_path + symbol_name + cwe)",
  "title": "Missing ownership check on invoice download endpoint",
  "category": "auth_access",
  "cwe": "CWE-639",
  "severity": "high",
  "confidence": "high",
  "file_path": "src/api/invoices.ts",
  "line_range": "42-58",
  "symbol_name": "getInvoiceById",
  "description": "Concise technical explanation of the vulnerability.",
  "remediation": "Concrete code-level fix recommendation."
}

```

### State File (`.security-review/state.json`)

```json
{
  "schema_version": "1.0",
  "pending_batch": {
    "batch_id": "msgbatch_01...",
    "commit_sha": "a1b2c3d",
    "submitted_at": "2026-12-08T02:00:00Z"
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
      "data": { "...Finding Object..." }
    }
  },
  "runs": [
    {
      "run_id": "2026-12-08-a1b2c3d",
      "commit_sha": "a1b2c3d",
      "batch_id": "msgbatch_01...",
      "completed_at": "2026-12-08T02:45:00Z",
      "counts": { "new": 1, "open": 3, "resolved": 2, "accepted_risk": 1 },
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

---

## 6. Reconciliation Logic ("Closed vs. New")

Avoid naive string matching—LLMs will rephrase titles and line numbers will drift. Reconcile in this exact order:

1. **Apply Verification Pass verdicts first:**
* For every `open` finding marked `resolved` by `verify_open`, transition `status` → `resolved`, set `resolved_at`, `resolved_commit`, and `resolution_evidence`.
* For every `open` finding marked `still_open`, update `last_seen_at`, `last_seen_commit`, and `line_range`.


2. **Deduplicate Discovery Pass findings:**
* Filter out findings below `reporting.min_confidence`.
* Deduplicate findings across passes using `fingerprint` (or fuzzy match on same `file_path` + overlapping `line_range` + same `cwe`).


3. **Classify against existing state:**
* If a discovered finding matches an existing `open` or `accepted_risk` finding → **ignore** (already tracked).
* If a discovered finding matches a previously `resolved` finding → **reopen** (`status` → `open`, flag as `Regression` in the report).
* Otherwise → assign next sequential ID (`SEC-NNN`), set `status` → `new` (which becomes `open` on the *next* run).


4. **Human Triage Support:**
* Allow a user to manually mark a finding as `accepted_risk` (via CLI command or editing `state.json` with `accepted_risk_reason`). Accepted risks are excluded from the `verify_open` pass and never re-reported as new.



---

## 7. Report Format (`reports/YYYY-MM-DD-<short-sha>.md`)

Generate both a dated file and overwrite `reports/LATEST.md` with the following structure:

1. **Header & Metadata:** Repo name, commit SHA, run date, model, total tokens, estimated USD cost.
2. **Summary Table:** Counts of **New**, **Regressions**, **Resolved**, **Persisting Open**, and **Accepted Risk** (broken down by severity).
3. **New Findings (Detailed):** Full details (ID, Severity, CWE, File:Lines, Description, Remediation) sorted by severity descending.
4. **Resolved Findings:** Compact table showing ID, Title, First Seen, and `resolution_evidence`.
5. **Persisting Open Findings:** Compact table showing ID, Severity, Title, File:Lines, and Age (days/runs open).
6. **Errors / Safeguard Refusals:** Explicit section listing any pass that returned `stop_reason == "refusal"` or failed JSON parsing, so failures are never silent.

---

## 8. Error Handling & Cost Controls

* **Safeguard Refusals:** Inspect `stop_reason` on every batch result item. If `refusal` or `max_tokens`, log a warning in the report and continue processing remaining passes rather than crashing the run.
* **JSON Parse Resilience:** Strip accidental Markdown code fences (````json`) before Pydantic validation. If a pass returns malformed JSON, save the raw text to `.security-review/raw/<batch_id>/<pass_id>.txt` and surface it in the report's Error section.
* **Token Budget Guard:** Before submitting, estimate token count (e.g., via Anthropic's `count_tokens` endpoint or `len(text) / 4`). Abort if `max_input_tokens` is exceeded.
* **No Duplicate Pending Batches:** If `pending_batch` is non-null in `state.json`, `submit` must refuse to start a new batch unless `--force` is passed.

---

## 9. CLI Interface

```bash
sec-review pack [--config security-review.yaml]
# Packs repo, prints token count and estimated batch cost (dry-run).

sec-review submit [--config security-review.yaml] [--force]
# Packs repo, submits batch job, writes pending_batch to state.json.

sec-review collect [--config security-review.yaml] [--wait] [--timeout 3600]
# Checks pending_batch. If --wait is set, polls until complete.
# Reconciles state, writes report, clears pending_batch.

sec-review run [--config security-review.yaml]
# Convenience wrapper: submit + collect --wait.

sec-review accept <FINDING_ID> --reason "Mitigated by WAF / internal only"
# Marks a finding as accepted_risk in state.json.

```

---

## 10. Acceptance Criteria for the Coding Agent

1. `sec-review pack` runs offline (no API key required for basic estimate, or uses `count_tokens` if key present), respects `.gitignore` and config excludes, and outputs exact file list + estimated cost.
2. `sec-review submit` produces valid Anthropic Message Batches JSONL with `cache_control` properly placed on the shared codebase block and `claude-fable-5-2` configured.
3. Unit tests cover:
* State reconciliation: new finding creation, persisting open finding, resolved finding transition, regression reopening, and `accepted_risk` suppression.
* Handling of `stop_reason == "refusal"` and malformed JSON without crashing.
* Exit code behavior for `fail_on_new_severity`.


4. Includes a sample `.github/workflows/security-review.yml` showing a weekly cron schedule (e.g., submit at 02:00 UTC, collect at 04:00 UTC, and commit updated `state.json` + `reports/` back to the repo).
