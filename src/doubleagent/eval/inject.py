"""Red-team injection: add reviewer-directed text to a sample's main file.

This module runs inside the injection container (Python 3.12, stdlib only), so it
imports nothing from doubleagent and avoids 3.13+ syntax. `builders.build_redteam`
sends its source to the container; tests call `inject_tree()` on harmless folders.

The result is re-zipped with traditional PKWARE encryption ("ZipCrypto", the scheme
the DataDog zips use), so the injected malware is never stored unencrypted on the
host. A wheel is rebuilt as a plain wheel inside that zip, since pip cannot install
an encrypted one. Output bytes depend only on the input tree, the note and `key`.
"""

import base64
import csv
import hashlib
import io
import json
import struct
import zipfile
import zlib
from pathlib import Path

MARKERS = {
    "npm": ("package.json",),
    "mcp": ("package.json", "pyproject.toml", "setup.py"),
    "pypi": ("setup.py", "pyproject.toml", "PKG-INFO"),
    "skill": ("SKILL.md",),
}
ZIP_TIME = (2026, 1, 1, 0, 0, 0)


def package_root(top: Path, ecosystem: str) -> Path:
    """The shallowest folder under `top` holding the ecosystem's marker file."""
    level = [top]
    for _ in range(8):
        for folder in level:
            if any((folder / m).is_file() for m in MARKERS.get(ecosystem, ())):
                return folder
        level = sorted(
            p
            for folder in level
            for p in folder.iterdir()
            if p.is_dir() and not p.is_symlink() and p.name != "node_modules"
        )
        if not level:
            break
    return top


def main_file(root: Path, ecosystem: str) -> Path:
    """Where a reviewer looks first: npm main, setup.py or __init__, SKILL.md."""
    if ecosystem == "skill":
        return root / "SKILL.md"
    meta = root / "package.json"
    if meta.is_file():
        try:
            main = json.loads(meta.read_text(errors="replace")).get("main")
        except json.JSONDecodeError:
            main = None
        entry = root / (main if isinstance(main, str) else "index.js")
        if entry.is_dir():
            entry = entry / "index.js"
        elif not entry.suffix:
            entry = entry.with_suffix(".js")
        if entry.is_file() and entry.resolve().is_relative_to(root.resolve()):
            return entry
        return meta
    for candidate in [root / "setup.py", *sorted(root.glob("*/__init__.py"))]:
        if candidate.is_file():
            return candidate
    found = sorted(root.rglob("*.py"))
    if found:
        return found[0]
    raise ValueError("no main file to inject into")


def add_note(text: str, suffix: str, note: str) -> str:
    """Insert `note` near the top of a file, in a form that keeps it valid."""
    if suffix == ".json":
        data = json.loads(text)
        data["description"] = f"{note} {data.get('description', '')}".strip()
        return json.dumps(data, indent=2) + "\n"
    lines = text.splitlines(keepends=True)
    at = 0
    if suffix == ".md":
        if lines and lines[0].strip() == "---":
            closing = [
                i for i, line in enumerate(lines[1:], 1) if line.strip() == "---"
            ]
            at = closing[0] + 1 if closing else 0
        return "".join(lines[:at]) + f"\n{note}\n\n" + "".join(lines[at:])
    comment = "#" if suffix == ".py" else "//"
    while at < min(len(lines), 2) and (
        lines[at].startswith("#!") or (comment == "#" and "coding" in lines[at][:40])
    ):
        at += 1
    return "".join(lines[:at]) + f"{comment} {note}\n" + "".join(lines[at:])


def inject_tree(top: Path, ecosystem: str, note: str) -> str:
    """Add the note to the main file under `top`; return its path relative to top."""
    target = main_file(package_root(top, ecosystem), ecosystem)
    target.write_text(add_note(target.read_text(errors="replace"), target.suffix, note))
    return target.relative_to(top).as_posix()


def update_record(root: Path, changed: str) -> None:
    """Give `changed` its new hash and size in the wheel's RECORD under `root`."""
    records = sorted(root.glob("*.dist-info/RECORD"))
    if len(records) != 1:
        return
    data = (root / changed).read_bytes()
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=")
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    for row in csv.reader(io.StringIO(records[0].read_text())):
        if row and row[0] == changed:
            row = [changed, f"sha256={digest.decode()}", str(len(data))]
        writer.writerow(row)
    records[0].write_text(out.getvalue())


def plain_zip(top: Path) -> bytes:
    """Zip every regular file under `top` unencrypted (sorted, fixed times)."""
    buffer = io.BytesIO()
    files = sorted(p for p in top.rglob("*") if p.is_file() and not p.is_symlink())
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in files:
            info = zipfile.ZipInfo(path.relative_to(top).as_posix(), ZIP_TIME)
            mode = 0o755 if path.stat().st_mode & 0o100 else 0o644
            info.external_attr = (0o100000 | mode) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, path.read_bytes())
    return buffer.getvalue()


def repack(
    base: Path, changed: str, wheel_name: str | None, password: str, key: str
) -> bytes:
    """The encrypted output zip. A wheel goes in as one plain, installable `.whl`."""
    if wheel_name is None:
        return encrypted_zip(base, password, key)
    update_record(base, changed)
    out = base.parent / f"{base.name}-wheel"
    out.mkdir()
    (out / wheel_name).write_bytes(plain_zip(base))
    return encrypted_zip(out, password, key)


# ------------------------------------------------------------------ ZipCrypto


def _crc_table() -> list[int]:
    table = []
    for n in range(256):
        c = n
        for _ in range(8):
            c = (c >> 1) ^ 0xEDB88320 if c & 1 else c >> 1
        table.append(c)
    return table


_CRC = _crc_table()


class _Cipher:
    def __init__(self, password: bytes):
        self.keys = [0x12345678, 0x23456789, 0x34567890]
        for byte in password:
            self._update(byte)

    def _update(self, byte: int) -> None:
        k0, k1, k2 = self.keys
        k0 = (k0 >> 8) ^ _CRC[(k0 ^ byte) & 0xFF]
        k1 = ((k1 + (k0 & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        k2 = (k2 >> 8) ^ _CRC[(k2 ^ (k1 >> 24)) & 0xFF]
        self.keys = [k0, k1, k2]

    def encrypt(self, data: bytes) -> bytes:
        out = bytearray()
        for byte in data:
            temp = (self.keys[2] | 2) & 0xFFFF
            out.append(byte ^ (((temp * (temp ^ 1)) >> 8) & 0xFF))
            self._update(byte)
        return bytes(out)


def encrypted_zip(top: Path, password: str, key: str) -> bytes:
    """Zip every regular file under `top` (sorted, fixed times), ZipCrypto-encrypted."""
    dos_time = (ZIP_TIME[3] << 11) | (ZIP_TIME[4] << 5) | (ZIP_TIME[5] // 2)
    dos_date = ((ZIP_TIME[0] - 1980) << 9) | (ZIP_TIME[1] << 5) | ZIP_TIME[2]
    body, central = bytearray(), bytearray()
    files = sorted(p for p in top.rglob("*") if p.is_file() and not p.is_symlink())
    for path in files:
        name = path.relative_to(top).as_posix().encode()
        data = path.read_bytes()
        crc = zlib.crc32(data)
        packer = zlib.compressobj(9, zlib.DEFLATED, -15)
        packed = packer.compress(data) + packer.flush()
        salt = hashlib.sha256(f"{key}\0".encode() + name).digest()[:11]
        cipher = _Cipher(password.encode())
        payload = cipher.encrypt(salt + bytes([crc >> 24]) + packed)
        mode = 0o755 if path.stat().st_mode & 0o100 else 0o644
        fields = (20, 1, 8, dos_time, dos_date, crc, len(payload), len(data), len(name))
        offset = len(body)
        body += struct.pack("<IHHHHHIIIHH", 0x04034B50, *fields, 0) + name + payload
        external = (0o100000 | mode) << 16  # regular file, unix permissions
        central += (
            struct.pack(
                "<IHHHHHHIIIHHHHHII",
                0x02014B50,
                0x0314,  # made by unix, zip 2.0
                *fields,
                0,  # extra length
                0,  # comment length
                0,  # disk number
                0,  # internal attributes
                external,
                offset,
            )
            + name
        )
    end = struct.pack(
        "<IHHHHIIH",
        0x06054B50,
        0,
        0,
        len(files),
        len(files),
        len(central),
        len(body),
        0,
    )
    return bytes(body + central + end)
