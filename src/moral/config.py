"""Load and validate moral.yaml configuration."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator


Effort = Literal["low", "medium", "high", "xhigh", "max"]
Confidence = Literal["low", "medium", "high"]
SeverityOrNone = Literal["none", "low", "medium", "high", "critical"]
ReviewMode = Literal["batch", "agentic"]
Destination = Literal[
    "git_default_branch",
    "git_orphan_branch",
    "ci_artifacts",
    "local_only",
    "s3",
    "gcs",
    "r2",
    "encrypted_remote",
]
PackerKind = Literal["builtin", "repomix"]
CacheTtl = Literal["5m", "1h"]


class PrivacyConfig(BaseModel):
    acknowledge_anthropic_upload: bool = False


class ContextConfig(BaseModel):
    include: list[str] = Field(default_factory=list)
    exclude: list[str] = Field(
        default_factory=lambda: [
            "**/*.test.*",
            "**/*.spec.*",
            "**/node_modules/**",
            "**/*.lock",
            "**/dist/**",
            "**/.env*",
            "**/.moral/**",
        ]
    )
    max_input_tokens: int = 300_000
    packer: PackerKind = "builtin"


class PassConfig(BaseModel):
    id: str
    name: str
    enabled: bool = True


DEFAULT_PASSES = [
    PassConfig(id="auth_access", name="Authentication, Authorization & IDOR", enabled=True),
    PassConfig(id="injection_input", name="Injection, XSS, SSRF & Input Validation", enabled=True),
    PassConfig(id="crypto_secrets", name="Cryptography, Secrets & Session Management", enabled=True),
    PassConfig(id="logic_infra", name="Business Logic, Race Conditions & IaC/Config", enabled=True),
]


class ReportingConfig(BaseModel):
    output_dir: str = ".moral/reports"
    min_confidence: Confidence = "medium"
    fail_on_new_severity: SeverityOrNone = "high"
    fail_on_incomplete: bool = True
    max_findings_per_pass: int = 40


class ResultsGitConfig(BaseModel):
    orphan_branch: str = "moral/state"


class ResultsRemoteConfig(BaseModel):
    bucket: str = ""
    prefix: str = "moral/"
    encrypt: bool = False
    encryption: Literal["age", "kms"] = "age"


class ResultsConfig(BaseModel):
    public_repo: bool = False
    allow_default_branch_on_public: bool = False
    destination: Destination = "local_only"
    destinations: list[Destination] | None = None
    git: ResultsGitConfig = Field(default_factory=ResultsGitConfig)
    remote: ResultsRemoteConfig = Field(default_factory=ResultsRemoteConfig)

    def resolved_destinations(self) -> list[Destination]:
        if self.destinations:
            return list(self.destinations)
        return [self.destination]


class CollectConfig(BaseModel):
    poll_interval_seconds: int = 60
    timeout_seconds: int = 86400
    max_pending_age_hours: int = 24

    @field_validator("poll_interval_seconds")
    @classmethod
    def _floor_poll(cls, v: int) -> int:
        return max(15, v)


class StateConfig(BaseModel):
    path: str = ".moral/state.json"
    runs_retention: int = 50
    reports_retention_days: int = 90


class VerifyConfig(BaseModel):
    max_findings_per_request: int = 30


class CacheConfig(BaseModel):
    """Anthropic prompt-cache settings (Messages + Message Batches).

    Defaults on: shared prefixes get ``cache_control: {type: ephemeral, ttl}``.
    Set ``enabled: false`` to omit breakpoints (useful for debugging).
    """

    enabled: bool = True
    ttl: CacheTtl = "1h"

    def control(self) -> dict[str, str] | None:
        """Return a ``cache_control`` object, or ``None`` when caching is off."""
        if not self.enabled:
            return None
        return {"type": "ephemeral", "ttl": self.ttl}


class AgenticConfig(BaseModel):
    """Live Messages API tool loop (no Batches). Used when mode is agentic."""

    max_turns: int = 40
    max_files_read: int = 100

    @field_validator("max_turns")
    @classmethod
    def _floor_turns(cls, v: int) -> int:
        return max(1, v)

    @field_validator("max_files_read")
    @classmethod
    def _floor_files(cls, v: int) -> int:
        return max(1, v)


class MoralConfig(BaseModel):
    model: str = "claude-fable-5-2"
    effort: Effort = "medium"
    max_tokens: int = 32000
    # batch = one-shot pack + Message Batches (default). agentic = live tool loop.
    mode: ReviewMode = "batch"
    privacy: PrivacyConfig = Field(default_factory=PrivacyConfig)
    context: ContextConfig = Field(default_factory=ContextConfig)
    passes: list[PassConfig] = Field(
        default_factory=lambda: [p.model_copy() for p in DEFAULT_PASSES]
    )
    reporting: ReportingConfig = Field(default_factory=ReportingConfig)
    results: ResultsConfig = Field(default_factory=ResultsConfig)
    collect: CollectConfig = Field(default_factory=CollectConfig)
    state: StateConfig = Field(default_factory=StateConfig)
    verify: VerifyConfig = Field(default_factory=VerifyConfig)
    cache: CacheConfig = Field(default_factory=CacheConfig)
    agentic: AgenticConfig = Field(default_factory=AgenticConfig)

    @model_validator(mode="after")
    def _validate_encrypted_remote(self) -> MoralConfig:
        for dest in self.results.resolved_destinations():
            if dest == "encrypted_remote" and not self.results.remote.encrypt:
                # Spec: encrypted_remote requires encryption
                self.results.remote.encrypt = True
        return self

    def enabled_passes(self) -> list[PassConfig]:
        return [p for p in self.passes if p.enabled]


def load_config(path: str | Path | None = None) -> MoralConfig:
    config_path = Path(path or "moral.yaml")
    if not config_path.exists():
        return MoralConfig()
    raw: dict[str, Any] = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
    return MoralConfig.model_validate(raw)


def write_example_config(path: str | Path = "moral.yaml") -> None:
    """Write a starter moral.yaml (not used by CLI by default)."""
    cfg = MoralConfig()
    data = cfg.model_dump(mode="json")
    Path(path).write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
