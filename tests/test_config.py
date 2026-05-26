from pathlib import Path

from jafanda_cli.config import REDACTED, ensure_state_dirs, redact_secret, state_paths


def test_state_paths_uses_explicit_base(tmp_path: Path) -> None:
    paths = state_paths(tmp_path / "state")

    assert paths.root == tmp_path / "state"
    assert paths.captures == tmp_path / "state" / "captures"
    assert paths.reports == tmp_path / "state" / "reports"


def test_ensure_state_dirs(tmp_path: Path) -> None:
    paths = ensure_state_dirs(tmp_path / "state")

    assert paths.captures.is_dir()
    assert paths.reports.is_dir()


def test_redact_secret_keeps_only_edges() -> None:
    assert redact_secret("abcdefghijklmnop") == f"ab{REDACTED}op"
    assert redact_secret("abc") == REDACTED
