"""The driver finds the package inside an artifact, however it is wrapped."""

import importlib.util
import zipfile
from pathlib import Path

import pytest

DRIVER = Path(__file__).parents[2] / "src/doubleagent/sandbox/image/driver"
spec = importlib.util.spec_from_file_location("archive", DRIVER / "archive.py")
assert spec is not None and spec.loader is not None
archive = importlib.util.module_from_spec(spec)
spec.loader.exec_module(archive)


def zipped(tmp_path: Path, files: dict[str, str]) -> Path:
    path = tmp_path / "artifact.zip"
    with zipfile.ZipFile(path, "w") as out:
        for name, text in files.items():
            out.writestr(name, text)
    return path


@pytest.mark.parametrize(
    ("files", "package"),
    [
        # Registry tarball layout: one folder.
        ({"package/package.json": "{}", "package/index.js": ""}, "package"),
        # DataDog npm: tmp/tmpXXXX/<name>/ holds package/ and a package_info file.
        (
            {
                "tmp/tmpab12/left-pad/package_info-left-pad-1.0.0.json": "{}",
                "tmp/tmpab12/left-pad/package/package.json": "{}",
                "tmp/tmpab12/left-pad/package/index.js": "",
            },
            "tmp/tmpab12/left-pad/package",
        ),
        # DataDog PyPI: <date>-<name>-v<version>/ holds the sdist folder.
        (
            {
                "2024-05-22-demo-v0.2/package_info-demo-0.2.json": "{}",
                "2024-05-22-demo-v0.2/demo-0.2/PKG-INFO": "",
                "2024-05-22-demo-v0.2/demo-0.2/setup.py": "",
            },
            "2024-05-22-demo-v0.2/demo-0.2",
        ),
        # A package whose only folder is its code stays at the top.
        ({"setup.py": "", "demo/__init__.py": ""}, ""),
        ({"SKILL.md": "", "scripts/run.py": ""}, ""),
    ],
)
def test_package_root_is_found_inside_wrapper_folders(tmp_path, files, package):
    root = archive.prepare(zipped(tmp_path, files), tmp_path / "out")
    assert root == (tmp_path / "out" / "0" / package).resolve()


def test_a_folder_without_any_package_marker_is_left_as_is(tmp_path):
    files = {"stuff/a/notes.txt": "", "stuff/a/b/c.txt": ""}
    root = archive.prepare(zipped(tmp_path, files), tmp_path / "out")
    assert root.is_relative_to((tmp_path / "out" / "0").resolve())
    assert root.is_dir()
