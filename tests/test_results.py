"""Results shipping destination rules."""

import pytest

from moral.config import MoralConfig
from moral.results import ResultsShippingError, is_public_repo, validate_destinations


def test_public_refuses_git_default_branch():
    cfg = MoralConfig()
    cfg.results.public_repo = True
    cfg.results.destination = "git_default_branch"
    cfg.results.allow_default_branch_on_public = False
    with pytest.raises(ResultsShippingError, match="git_default_branch"):
        validate_destinations(cfg)


def test_public_override_warns(capsys):
    cfg = MoralConfig()
    cfg.results.public_repo = True
    cfg.results.destination = "git_default_branch"
    cfg.results.allow_default_branch_on_public = True
    dests = validate_destinations(cfg)
    assert dests == ["git_default_branch"]
    err = capsys.readouterr().err
    assert "WARNING" in err


def test_destinations_list_wins():
    cfg = MoralConfig()
    cfg.results.destination = "local_only"
    cfg.results.destinations = ["git_orphan_branch", "ci_artifacts"]
    assert cfg.results.resolved_destinations() == ["git_orphan_branch", "ci_artifacts"]


def test_is_public_from_env():
    cfg = MoralConfig()
    cfg.results.public_repo = False
    assert is_public_repo(cfg, {"MORAL_REPO_PRIVATE": "false"})
    assert not is_public_repo(cfg, {"MORAL_REPO_PRIVATE": "true"})


def test_orphan_allowed_on_public():
    cfg = MoralConfig()
    cfg.results.public_repo = True
    cfg.results.destinations = ["git_orphan_branch", "ci_artifacts"]
    assert validate_destinations(cfg) == ["git_orphan_branch", "ci_artifacts"]
