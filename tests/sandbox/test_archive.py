"""The driver finds the package inside an artifact, however it is wrapped."""

import importlib.util
import io
import stat
import tarfile
import zipfile
from pathlib import Path

import pytest

DRIVER = Path(__file__).parents[2] / "src/doubleagent/sandbox/image/driver"
spec = importlib.util.spec_from_file_location("archive", DRIVER / "archive.py")
assert spec is not None and spec.loader is not None
archive = importlib.util.module_from_spec(spec)
spec.loader.exec_module(archive)


def files_in(root: Path) -> set[str]:
    return {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}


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
    # Moved to the name it has in the container (/work/sample), alone.
    assert root == (tmp_path / "out" / "sample").resolve()
    prefix = f"{package}/" if package else ""
    assert files_in(root) == {
        name.removeprefix(prefix) for name in files if name.startswith(prefix)
    }


def test_a_folder_without_any_package_marker_is_left_as_is(tmp_path):
    files = {"stuff/a/notes.txt": "", "stuff/a/b/c.txt": ""}
    root = archive.prepare(zipped(tmp_path, files), tmp_path / "out")
    assert files_in(root) == {"notes.txt", "b/c.txt"}


def test_a_member_listed_twice_keeps_the_last_copy(tmp_path):
    """npm and tar accept it; failing here would hide the sample's code."""
    path = tmp_path / "artifact.tgz"
    with tarfile.open(path, "w:gz") as out:
        for text in (b"{}", b'{"name": "x"}'):
            info = tarfile.TarInfo("package/package.json")
            info.size = len(text)
            out.addfile(info, io.BytesIO(text))
    root = archive.prepare(path, tmp_path / "out")
    assert (root / "package.json").read_text() == '{"name": "x"}'


def test_a_link_over_an_existing_file_is_skipped(tmp_path):
    path = tmp_path / "artifact.zip"
    with zipfile.ZipFile(path, "w") as out:
        out.writestr("package/package.json", "{}")
        out.writestr("package/index.js", "real")
        link = zipfile.ZipInfo("package/index.js")
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        out.writestr(link, "package.json")
    root = archive.prepare(path, tmp_path / "out")
    assert (root / "index.js").read_text() == "real"


@pytest.mark.parametrize("extra", ["wrap/package_info-x-1.0.json", "__MACOSX/._x"])
def test_a_nested_archive_beside_metadata_is_unpacked(tmp_path, extra):
    inner = io.BytesIO()
    with tarfile.open(fileobj=inner, mode="w:gz") as out:
        info = tarfile.TarInfo("package/package.json")
        info.size = 2
        out.addfile(info, io.BytesIO(b"{}"))
    path = tmp_path / "artifact.zip"
    with zipfile.ZipFile(path, "w") as out:
        out.writestr("wrap/x-1.0.tgz", inner.getvalue())
        out.writestr(extra, "{}")
    root = archive.prepare(path, tmp_path / "out")
    assert files_in(root) == {"package.json"}


def test_a_link_a_later_link_points_outside_is_removed(tmp_path):
    """`sub/p -> ../q/..` is inside while q is missing; `q -> .` then makes it the
    folder above the package."""
    path = tmp_path / "artifact.zip"
    with zipfile.ZipFile(path, "w") as out:
        out.writestr("package/package.json", "{}")
        out.writestr("package/sub/keep.txt", "")
        for name, target in (("package/sub/p", "../q/.."), ("package/q", ".")):
            link = zipfile.ZipInfo(name)
            link.external_attr = (stat.S_IFLNK | 0o777) << 16
            out.writestr(link, target)
    root = archive.prepare(path, tmp_path / "out")
    links = [p for p in root.rglob("*") if p.is_symlink()]
    assert all(p.resolve().is_relative_to(root.resolve()) for p in links)
    assert not (root / "sub" / "p").is_symlink()


def test_looping_links_are_removed(tmp_path, monkeypatch):
    """Python 3.12 (the image's) raises on a loop; a crash would skip every phase."""
    path = tmp_path / "artifact.zip"
    with zipfile.ZipFile(path, "w") as out:
        out.writestr("package/package.json", "{}")
        loops = [("package/a", "b"), ("package/b", "a")]
        # Created after the loop exists: their parent or target is the loop.
        loops += [("package/c", "a"), ("package/a/x", "y")]
        for name, target in loops:
            link = zipfile.ZipInfo(name)
            link.external_attr = (stat.S_IFLNK | 0o777) << 16
            out.writestr(link, target)
    real = Path.resolve

    def resolve_like_312(self, strict=False):
        both = all((self.parent / n).is_symlink() for n in ("a", "b"))
        if both and self.name in {"a", "b"}:  # a loop only once both links exist
            raise RuntimeError(f"Symlink loop from {self}")
        return real(self, strict)

    monkeypatch.setattr(Path, "resolve", resolve_like_312)
    root = archive.prepare(path, tmp_path / "out")
    assert not [p for p in root.iterdir() if p.is_symlink()]


def test_a_link_that_only_stays_inside_by_its_folder_name_is_removed(tmp_path):
    """`x -> ../package/package.json` resolves inside the root, but the root is moved
    to /work/sample, where it would point out; an absolute link is never kept either."""
    path = tmp_path / "artifact.zip"
    with zipfile.ZipFile(path, "w") as out:
        out.writestr("package/package.json", "{}")
        for name, target in (
            ("package/x", "../package/package.json"),
            ("package/abs", str(tmp_path / "out/0/package/package.json")),
            ("package/ok", "package.json"),
        ):
            link = zipfile.ZipInfo(name)
            link.external_attr = (stat.S_IFLNK | 0o777) << 16
            out.writestr(link, target)
    root = archive.prepare(path, tmp_path / "out")
    assert sorted(p.name for p in root.iterdir() if p.is_symlink()) == ["ok"]


def test_an_unpack_error_never_names_a_member(tmp_path):
    """Agents read stderr and tool errors; DataDog's folder names give the label away."""
    path = tmp_path / "artifact.zip"
    with zipfile.ZipFile(path, "w") as out:
        out.writestr("2024-05-22-demo-v0.2/demo-0.2/setup.py", "")
        out.writestr("2024-05-22-demo-v0.2/demo-0.2", "a file where a folder is")
    with pytest.raises(ValueError) as failure:
        archive.prepare(path, tmp_path / "out")
    assert "2024" not in str(failure.value) and "demo" not in str(failure.value)
    assert isinstance(failure.value, archive.UnpackError)


def test_a_link_through_a_folder_link_that_points_out_after_the_move_is_removed(
    tmp_path,
):
    """`y -> d/../package/f` with `d -> .`: the kernel follows d first, so y only
    lands inside because the root is called package; by name it reads differently."""
    path = tmp_path / "artifact.zip"
    with zipfile.ZipFile(path, "w") as out:
        out.writestr("package/package.json", "{}")
        for name, target in (
            ("package/d", "."),
            ("package/y", "d/../package/package.json"),
        ):
            link = zipfile.ZipInfo(name)
            link.external_attr = (stat.S_IFLNK | 0o777) << 16
            out.writestr(link, target)
    root = archive.prepare(path, tmp_path / "out")
    assert not (root / "y").is_symlink()


def test_a_link_through_a_link_named_like_the_root_is_removed(tmp_path):
    """With `package -> .` inside, `d/../package/f` reads the same by name and by the
    kernel's walk while the root is called package, and points out once it is moved."""
    path = tmp_path / "artifact.zip"
    with zipfile.ZipFile(path, "w") as out:
        out.writestr("package/package.json", "{}")
        for name, target in (
            ("package/package", "."),
            ("package/d", "."),
            ("package/y", "d/../package/package.json"),
        ):
            link = zipfile.ZipInfo(name)
            link.external_attr = (stat.S_IFLNK | 0o777) << 16
            out.writestr(link, target)
    root = archive.prepare(path, tmp_path / "out")
    assert not (root / "y").is_symlink()
