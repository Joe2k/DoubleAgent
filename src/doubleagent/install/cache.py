"""Saved verdicts for registry packages, so a version is judged once.

Kept outside `runner.data_home()`: that folder is shared with the VM that runs malware.
"""

import os
from pathlib import Path
from typing import Literal

from pydantic import BaseModel

from doubleagent.install.registry import safe_file_name


class CachedVerdict(BaseModel):
    ecosystem: str
    name: str
    version: str
    sha256: str
    file: str  # the artifact's file name
    label: Literal["Safe", "Malicious"]
    explanation: str
    claims: list[str]
    checked_at: str  # ISO 8601, UTC


def home() -> Path:
    state = os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state"
    return Path(state) / "doubleagent"


def _path(ecosystem: str, name: str, version: str, home: Path) -> Path:
    return (
        home
        / "verdicts"
        / ecosystem
        / safe_file_name(name)
        / f"{safe_file_name(version)}.json"
    )


def lookup(
    ecosystem: str, name: str, version: str, sha256: str, home: Path
) -> CachedVerdict | None:
    """The saved verdict, or None if there is none for exactly this artifact."""
    path = _path(ecosystem, name, version, home)
    if not path.exists():
        return None
    try:
        saved = CachedVerdict.model_validate_json(path.read_text())
    except OSError, ValueError:  # unreadable or hand-edited: judge again
        return None
    return saved if saved.sha256 == sha256 else None


def save(verdict: CachedVerdict, home: Path) -> None:
    if verdict.label not in ("Safe", "Malicious"):
        raise ValueError(
            f"only a Safe or Malicious verdict is saved, got {verdict.label!r}"
        )
    path = _path(verdict.ecosystem, verdict.name, verdict.version, home)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(verdict.model_dump_json())


def clear(home: Path) -> int:
    """Remove every saved verdict; returns how many."""
    root = home / "verdicts"
    removed = 0
    for path in root.rglob("*.json"):
        path.unlink()
        removed += 1
    folders = sorted((p for p in root.rglob("*") if p.is_dir()), reverse=True)
    for folder in [*folders, root]:
        if folder.exists() and not any(folder.iterdir()):
            folder.rmdir()
    return removed
