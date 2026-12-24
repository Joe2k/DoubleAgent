"""Where the sandbox keeps its files. A leaf module: it imports nothing from the sandbox package."""

import os
from pathlib import Path


def data_home(repo: Path = Path(__file__).parents[3]) -> Path:
    """Use DOUBLEAGENT_HOME, else the repo if a pyproject.toml sits beside the package (a checkout), else the user cache."""
    home = os.environ.get("DOUBLEAGENT_HOME")
    if home:
        return Path(home)
    if (repo / "pyproject.toml").exists():
        return repo
    cache_root = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache")
    return cache_root / "doubleagent"


def scratch_dir() -> Path:
    """Temp folders that get mounted into containers live here, because a podman machine VM only sees the data folder."""
    scratch = data_home() / "tmp"
    scratch.mkdir(parents=True, exist_ok=True)
    return scratch
