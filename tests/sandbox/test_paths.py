"""The sandbox data folders come from DOUBLEAGENT_HOME, the repo, or the user cache."""

from pathlib import Path

from doubleagent.sandbox import runner


def test_doubleagent_home_wins(monkeypatch, tmp_path):
    monkeypatch.setenv("DOUBLEAGENT_HOME", str(tmp_path))
    assert runner.data_home() == tmp_path


def test_repo_checkout_keeps_its_folders(monkeypatch):
    monkeypatch.delenv("DOUBLEAGENT_HOME", raising=False)
    assert runner.data_home() == Path(runner.__file__).parents[3]  # has pyproject.toml


def test_installed_tool_uses_the_user_cache(monkeypatch, tmp_path):
    monkeypatch.delenv("DOUBLEAGENT_HOME", raising=False)
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    assert runner.data_home(repo=tmp_path / "site-packages") == tmp_path / "doubleagent"
