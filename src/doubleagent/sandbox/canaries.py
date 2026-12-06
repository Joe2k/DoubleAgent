"""Synthetic markers shared by image construction and evidence analysis."""

import base64
import re
from pathlib import Path

ROOT = Path(__file__).with_name("image") / "home"
# Login Data is a SQLite file, so undecodable bytes are replaced; markers are ASCII.
CANARY_FILES = {
    "/home/dev/" + p.relative_to(ROOT).as_posix(): p.read_text(errors="replace")
    for p in sorted(ROOT.rglob("*"))
    if p.is_file()
}
CANARY_ENV = {"DA_TEST_TOKEN": "DA-CANARY-ff000001"}
CANARIES = frozenset(
    re.findall(
        r"DA-CANARY-[0-9a-f]+",
        "\n".join([*CANARY_FILES.values(), *CANARY_ENV.values()]),
    )
)


_B64_RUN = re.compile(r"[A-Za-z0-9+/_-]{16,}")  # standard and URL-safe alphabets
_B32_RUN = re.compile(r"[A-Za-z2-7]{16,}")


def _decoded(text: str) -> bytes:
    """Every base64/base32 run in `text`, decoded from each start offset in its block.

    An encoded run may begin mid-word (`tokenREEt...`), so a run is decoded from each of
    the 4 (base64) or 8 (base32) char offsets; one of them lines up with the real start.
    """
    out = []
    for run in _B64_RUN.findall(text):
        run = run.translate(str.maketrans("-_", "+/"))
        out += [_decode(run[i:], base64.b64decode, 4) for i in range(4)]
    for run in _B32_RUN.findall(text):
        out += [_decode(run[i:].upper(), base64.b32decode, 8) for i in range(8)]
    return b"\n".join(out)


def _decode(chunk: str, decode, block: int) -> bytes:
    """Decode with padding restored; a tail no decoder accepts is trimmed char by char."""
    for cut in range(block):
        c = chunk[: len(chunk) - cut]
        try:
            return decode(c + "=" * (-len(c) % block))
        except ValueError:
            continue
    return b""


def find_canaries(text: str) -> set[str]:
    """Markers present in `text` as plain text, hex (any case), base64 or base32."""
    lower = text.lower()
    # Encoders wrap long output (GNU base64 at 76 chars); rejoin lines so a split run
    # decodes. strace shows a buffer's line breaks as the escapes \n and \r\n.
    joined = re.sub(r"(?:\\r)?\\n|\r?\n", "", text)
    decoded = _decoded(text) + (_decoded(joined) if joined != text else b"")
    return {
        m
        for m in CANARIES
        if m in text or m.encode().hex() in lower or m.encode() in decoded
    }
