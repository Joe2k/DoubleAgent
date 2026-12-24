import pytest

from doubleagent import cli


@pytest.fixture(autouse=True)
def no_user_config(monkeypatch):
    """cli.main loads the repo .env and the user config; tests must not see either."""
    monkeypatch.setattr(cli, "load_env_files", lambda: None)
