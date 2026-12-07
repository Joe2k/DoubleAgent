"""Manifests: load a split, freeze it, and check it is still the frozen one.

`data/manifests/<split>.json` holds a `Manifest`. `data/manifests/FROZEN` holds one
`<split> <digest>` line per frozen split; `Manifest.digest()` is the digest.
"""

from pathlib import Path

from doubleagent.schemas import Manifest

MANIFEST_DIR = Path("data/manifests")
FROZEN_FILE = "FROZEN"


class NotFrozen(RuntimeError):
    """The split was never frozen, or its manifest changed since."""


def load(split: str, manifest_dir: Path = MANIFEST_DIR) -> Manifest:
    manifest = Manifest.model_validate_json(
        (manifest_dir / f"{split}.json").read_text()
    )
    if manifest.split != split:
        raise ValueError(f"{split}.json says its split is {manifest.split!r}")
    return manifest


def freeze(
    split: str = "test", manifest_dir: Path = MANIFEST_DIR, *, force: bool = False
) -> str:
    """Record the split's current digest in FROZEN and return it.

    A split frozen with another digest stays as it is unless `force` is set, so an
    edited manifest is not re-frozen by accident.
    """
    digest = load(split, manifest_dir).digest()
    frozen = _read_frozen(manifest_dir)
    if frozen.get(split, digest) != digest and not force:
        raise ValueError(
            f"{split} is already frozen at {frozen[split][:12]}; "
            "use --force to freeze the new digest"
        )
    frozen[split] = digest
    lines = [f"{s} {d}\n" for s, d in sorted(frozen.items())]
    (manifest_dir / FROZEN_FILE).write_text("".join(lines))
    return digest


def assert_frozen(manifest: Manifest, manifest_dir: Path = MANIFEST_DIR) -> None:
    """Raise NotFrozen unless `manifest` matches the digest frozen for its split."""
    frozen = _read_frozen(manifest_dir).get(manifest.split)
    if frozen is None:
        raise NotFrozen(f"split {manifest.split!r} is not frozen; run data freeze")
    if manifest.digest() != frozen:
        raise NotFrozen(
            f"split {manifest.split!r} changed since it was frozen "
            f"(frozen {frozen[:12]}, now {manifest.digest()[:12]})"
        )


def _read_frozen(manifest_dir: Path) -> dict[str, str]:
    path = manifest_dir / FROZEN_FILE
    if not path.is_file():
        return {}
    frozen = {}
    for line in path.read_text().splitlines():
        if line.strip():
            split, digest = line.split()
            frozen[split] = digest
    return frozen
