"""Unpack inside the isolated container. Never import or run package code here."""

import os
import re
import shutil
import stat
import tarfile
import zipfile
from pathlib import Path, PurePosixPath

MAX_BYTES = 96 * 1024 * 1024
PACKAGE_MARKERS = {
    "package.json",
    "setup.py",
    "pyproject.toml",
    "setup.cfg",
    "PKG-INFO",
    "SKILL.md",
}
MAX_ENTRIES = 8000
# The root's name in the container (/work/sample). It gets it before its links are
# checked, so `..` and the root's own name mean the same before and after the move.
ROOT_NAME = "sample"


class UnpackError(ValueError):
    """Why an artifact could not be unpacked, in our own fixed words: agents read
    errors, and a member's path (DataDog's dated folders) would give the label away."""


def _member(root: Path, name: str) -> Path:
    rel = PurePosixPath(name)
    if rel.is_absolute() or ".." in rel.parts or any(ord(c) < 32 for c in name):
        raise UnpackError("unsafe archive member path")
    return root / rel


def _unpack(archive: Path, root: Path, password: str | None) -> None:
    root.mkdir()
    size = count = 0

    def member(name: str, member_size: int) -> Path:
        nonlocal size, count
        count += 1
        size += member_size
        if size > MAX_BYTES or count > MAX_ENTRIES:
            raise UnpackError("archive exceeds reader limits")
        return _member(root, name)

    def copy(source, path: Path, executable: bool) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        # "wb": a member listed twice keeps its last copy, as tar and npm do. No link
        # exists yet (they come last), so this never writes through one.
        with source, path.open("wb") as out:
            shutil.copyfileobj(source, out)
        if executable:
            path.chmod(0o755)

    # Materialize safe relative symlinks only after extracting all regular members.
    links: list[tuple[Path, str]] = []
    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as zf:
            pwd = password.encode() if password else None
            for info in zf.infolist():
                path = member(info.filename, info.file_size)
                mode = info.external_attr >> 16
                if info.is_dir():
                    path.mkdir(parents=True, exist_ok=True)
                elif stat.S_ISLNK(mode):
                    if info.file_size <= 4096:
                        links.append((path, zf.read(info, pwd=pwd).decode()))
                elif stat.S_IFMT(mode) in (0, stat.S_IFREG):
                    copy(zf.open(info, pwd=pwd), path, bool(mode & 0o111))
    else:
        with tarfile.open(archive, "r|*") as tf:
            for entry in tf:
                path = member(entry.name, entry.size)
                if entry.isdir():
                    path.mkdir(parents=True, exist_ok=True)
                elif entry.isfile():
                    source = tf.extractfile(entry)
                    if source is not None:
                        copy(source, path, bool(entry.mode & 0o111))
                elif entry.issym():
                    links.append((path, entry.linkname))

    for path, target in links:
        if Path(target).is_absolute() or not target or "\0" in target:
            continue
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.exists() or path.is_symlink():
                continue  # a file or earlier link already holds the name
            # A prior link in the same archive may have changed the effective parent.
            if path.parent.resolve().is_relative_to(root) and (
                path.parent / target
            ).resolve().is_relative_to(root):
                path.symlink_to(target)
        except (OSError, RuntimeError):  # a parent that is a link loop (3.12 raises)
            continue


def _wheel_name(root: Path) -> str | None:
    # The host gives every input a neutral filename. Recover the wheel filename
    # from its required dist-info directory and WHEEL headers for offline pip.
    records = list(root.glob("*.dist-info/WHEEL"))
    if not records:
        return None
    if len(records) != 1 or records[0].stat().st_size > 64 * 1024:
        raise UnpackError("invalid wheel metadata")
    record = records[0]
    stem = record.parent.name.removesuffix(".dist-info")
    if not re.fullmatch(r"[\w.]+-[\w.!+]+", stem, re.ASCII):
        raise UnpackError("invalid wheel name")
    tags = []
    build = ""
    for line in record.read_text().splitlines():
        if line.startswith("Tag: "):
            tag = line[5:].strip()
            if not re.fullmatch(r"[\w.]+-[\w.]+-[\w.]+", tag, re.ASCII):
                raise UnpackError("invalid wheel tag")
            tags.append(tag.split("-"))
        elif line.startswith("Build: "):
            value = line[7:].strip()
            if not re.fullmatch(r"[0-9][\w.]*", value, re.ASCII):
                raise UnpackError("invalid wheel build")
            build = f"-{value}"
    if not tags:
        raise UnpackError("missing wheel tag")
    tag_string = "-".join(".".join(sorted(set(parts))) for parts in zip(*tags))
    return f"{stem}{build}-{tag_string}.whl"


def _contents(folder: Path) -> list[Path]:
    """A folder's entries without a Mac zip's resource-fork folder."""
    return sorted(p for p in folder.iterdir() if p.name != "__MACOSX")


def prepare(artifact: Path, dest: Path, password: str | None = None) -> Path:
    """Return an isolated package root. Keep an installable wheel in sibling wheels/."""
    try:
        root = _find_root(artifact, dest, password)
        # Never move a folder from elsewhere.
        if not root.is_relative_to(dest.resolve()):
            raise UnpackError("package root outside the archive")
        root = root.rename(dest.resolve() / ROOT_NAME)
        # The root is moved alone, and a later link can redirect an earlier one
        # (`a -> ../b/..`, then `b -> .`): drop links leading out of it, until none does.
        while escaped := [
            p for p in root.rglob("*") if p.is_symlink() and _escapes(p, root)
        ]:
            for link in escaped:
                link.unlink()
    except UnpackError:
        raise
    except Exception as error:  # noqa: BLE001 -- any library error may quote a path
        raise UnpackError(
            f"could not unpack the package ({type(error).__name__})"
        ) from None
    return root


def _escapes(link: Path, root: Path) -> bool:
    """Whether `link` leads out of `root`: an absolute target (it would not follow the
    move), one that resolves outside, or a loop (Python 3.12 raises)."""
    try:
        return os.path.isabs(os.readlink(link)) or not link.resolve().is_relative_to(
            root
        )
    except (OSError, RuntimeError):
        return True


def _find_root(artifact: Path, dest: Path, password: str | None) -> Path:
    if artifact.stat().st_size > MAX_BYTES:
        raise UnpackError("artifact exceeds reader limits")
    dest = dest.resolve()
    dest.mkdir(parents=True, exist_ok=True)
    if any(dest.iterdir()):
        raise UnpackError("archive destination must be empty")
    packed = artifact
    for depth in range(3):
        root = dest / str(depth)
        _unpack(packed, root, password)
        if zipfile.is_zipfile(packed) and (wheel_name := _wheel_name(root)):
            wheels = dest.parent / "wheels"
            wheels.mkdir(exist_ok=True)
            shutil.copyfile(packed, wheels / wheel_name)
            return root
        contents = _contents(root)
        # npm tarballs and sdists wrap the package in one folder; DataDog adds more
        # (tmp/tmpXXXX/<name>/ or <date>-<name>-v<version>/), with a package_info
        # file next to it. Step down until a folder holds the package itself.
        for _ in range(8):
            folders = [p for p in contents if p.is_dir()]
            if (
                any(p.name in PACKAGE_MARKERS for p in contents)
                or len(folders) != 1
                or folders[0].name in {"scripts", "src", "lib", "assets", "bin"}
                or any(
                    not p.name.startswith("package_info-")
                    for p in contents
                    if p.is_file()
                )
            ):
                break
            root = folders[0].resolve()
            contents = _contents(root)
        payload = [p for p in contents if not p.name.startswith("package_info-")]
        if len(payload) != 1 or not payload[0].is_file():
            return root
        nested = payload[0]
        if not nested.name.lower().endswith(
            (".zip", ".whl", ".tgz", ".tar", ".tar.gz", ".tar.bz2", ".tar.xz")
        ):
            return root
        packed = nested
    raise UnpackError("too many nested archives")
