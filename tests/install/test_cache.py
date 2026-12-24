from pathlib import Path

import pytest

from doubleagent.install import cache
from doubleagent.sandbox import runner


def _verdict(**changes) -> cache.CachedVerdict:
    fields = {
        "ecosystem": "npm", "name": "@scope/pkg", "version": "1.0.0",
        "sha256": "a" * 64, "file": "pkg-1.0.0.tgz", "label": "Malicious",
        "explanation": "It posts ~/.aws/credentials.", "claims": ["reads secrets"],
        "checked_at": "2026-12-23T10:00:00+00:00",
    }  # fmt: skip
    return cache.CachedVerdict.model_validate(fields | changes)


def test_cache_round_trip_and_clear(tmp_path):
    saved = _verdict()
    cache.save(saved, tmp_path)
    cache.save(_verdict(name="other", label="Safe"), tmp_path)
    assert cache.lookup("npm", "@scope/pkg", "1.0.0", "a" * 64, tmp_path) == saved
    assert cache.lookup("npm", "@scope/pkg", "2.0.0", "a" * 64, tmp_path) is None
    assert cache.clear(tmp_path) == 2
    assert cache.lookup("npm", "@scope/pkg", "1.0.0", "a" * 64, tmp_path) is None
    assert cache.clear(tmp_path) == 0


def test_a_republished_artifact_is_a_miss(tmp_path):
    cache.save(_verdict(), tmp_path)
    assert cache.lookup("npm", "@scope/pkg", "1.0.0", "b" * 64, tmp_path) is None


def test_cache_never_saves_an_error(tmp_path):
    with pytest.raises(ValueError, match="Safe or Malicious"):
        cache.save(_verdict().model_copy(update={"label": None}), tmp_path)
    assert cache.clear(tmp_path) == 0


def test_odd_names_stay_inside_the_cache(tmp_path):
    cache.save(_verdict(name="../../evil", version="../1"), tmp_path)
    assert all(p.is_relative_to(tmp_path) for p in tmp_path.rglob("*.json"))


def test_cache_home_follows_xdg_state_home(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    assert cache.home() == tmp_path / "doubleagent"
    monkeypatch.delenv("XDG_STATE_HOME")
    assert cache.home() == Path.home() / ".local" / "state" / "doubleagent"


def test_cache_home_is_outside_the_shared_folder(monkeypatch):
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    assert not cache.home().is_relative_to(runner.data_home())


def test_a_corrupt_saved_verdict_is_a_miss(tmp_path):
    cache.save(_verdict(), tmp_path)
    (entry,) = tmp_path.rglob("*.json")
    entry.write_text("{")
    assert cache.lookup("npm", "@scope/pkg", "1.0.0", "a" * 64, tmp_path) is None
    entry.write_bytes(b"\xff\xfe")
    assert cache.lookup("npm", "@scope/pkg", "1.0.0", "a" * 64, tmp_path) is None


def test_clear_leaves_no_empty_folders(tmp_path):
    cache.save(_verdict(), tmp_path)
    cache.clear(tmp_path)
    assert list(tmp_path.rglob("*")) == []
