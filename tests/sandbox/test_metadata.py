"""The no-network metadata step lists every declared dependency with its spec."""

import importlib.util
import json
import sys
from pathlib import Path

import pytest

from doubleagent.sandbox import runner

DRIVER = Path(runner.__file__).with_name("image") / "driver"


@pytest.fixture
def metadata(monkeypatch):
    monkeypatch.syspath_prepend(str(DRIVER))
    spec = importlib.util.spec_from_file_location("da_metadata", DRIVER / "metadata.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    yield module
    sys.modules.pop("da_metadata", None)


def test_npm_ranges_and_optional_deps_are_listed(metadata, tmp_path):
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "dependencies": {"debug": "^4.3.0", "@scope/x": "1.2.3"},
                "optionalDependencies": {"fsevents": "~2.3"},
                "devDependencies": {"jest": "^29"},
            }
        )
    )
    assert metadata.declared(tmp_path, "js") == [
        {"ecosystem": "npm", "name": "@scope/x", "spec": "1.2.3", "optional": False},
        {"ecosystem": "npm", "name": "debug", "spec": "^4.3.0", "optional": False},
        {"ecosystem": "npm", "name": "fsevents", "spec": "~2.3", "optional": True},
    ]


def test_python_requirements_keep_specifiers_and_markers(metadata, tmp_path):
    (tmp_path / "requirements.txt").write_text(
        "# comment\n-r other.txt\nrequests>=2.28  # inline\nrich~=13.0\n"
    )
    (tmp_path / "pyproject.toml").write_text(
        '[project]\ndependencies = ["colorama; sys_platform == \'win32\'", "rich~=13.0"]\n'
    )
    assert metadata.declared(tmp_path, "python") == [
        {"ecosystem": "pypi", "name": "colorama", "spec": "; sys_platform == 'win32'"},
        {"ecosystem": "pypi", "name": "requests", "spec": ">=2.28"},
        {"ecosystem": "pypi", "name": "rich", "spec": "~=13.0"},
    ]


def test_npm_peer_dependencies_are_installed_like_a_user_would(metadata, tmp_path):
    """npm installs required peers (a plugin's host package); optional ones it skips."""
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "dependencies": {"debug": "^4.3.0"},
                "peerDependencies": {"@host/core": "^1.0.0", "react": ">=18"},
                "peerDependenciesMeta": {"react": {"optional": True}},
            }
        )
    )
    assert metadata.declared(tmp_path, "js") == [
        {"ecosystem": "npm", "name": "@host/core", "spec": "^1.0.0", "optional": False},
        {"ecosystem": "npm", "name": "debug", "spec": "^4.3.0", "optional": False},
    ]


def test_sdist_requirements_come_from_its_egg_info_and_pkg_info(metadata, tmp_path):
    """Old sdists declare their deps in setup.py; the sdist ships them as metadata."""
    info = tmp_path / "demo.egg-info"
    info.mkdir()
    (info / "requires.txt").write_text("requests>=2\n\n[socks]\nPySocks\n")
    (tmp_path / "PKG-INFO").write_text(
        "Metadata-Version: 2.1\nName: demo\nRequires-Dist: rich~=13.0\n"
    )
    assert metadata.declared(tmp_path, "python") == [
        {"ecosystem": "pypi", "name": "requests", "spec": ">=2"},
        {"ecosystem": "pypi", "name": "rich", "spec": "~=13.0"},
    ]


def test_sdist_marker_sections_apply_to_every_install(metadata, tmp_path):
    """`[:marker]` sections in requires.txt are base deps with a marker, not extras."""
    info = tmp_path / "demo.egg-info"
    info.mkdir()
    (info / "requires.txt").write_text(
        'requests\n\n[:sys_platform == "linux"]\ndistro\n\n[socks]\nPySocks\n'
    )
    assert metadata.declared(tmp_path, "python") == [
        {"ecosystem": "pypi", "name": "distro", "spec": '; sys_platform == "linux"'},
        {"ecosystem": "pypi", "name": "requests", "spec": ""},
    ]


def test_tab_comments_and_respaced_duplicates_are_cleaned(metadata, tmp_path):
    (tmp_path / "requirements.txt").write_text("requests >= 2.28\t# pinned\n")
    (tmp_path / "pyproject.toml").write_text(
        '[project]\ndependencies = ["requests>=2.28"]\n'
    )
    assert metadata.declared(tmp_path, "python") == [
        {"ecosystem": "pypi", "name": "requests", "spec": ">=2.28"},
    ]
