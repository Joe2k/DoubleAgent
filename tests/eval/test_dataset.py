import pytest

from doubleagent.eval import dataset
from doubleagent.eval.dataset import NotFrozen
from doubleagent.schemas import Manifest, Sample

SAMPLE = Sample(
    id="npm/fmt-size",
    ecosystem="npm",
    name="fmt-size",
    version="1.0.3",
    label="Malicious",
    dataset="datadog",
    artifact="npm/fmt-size.zip",
    sha256="0" * 64,
    language="js",
)


def write(tmp_path, split: str, seed: int = 0) -> Manifest:
    manifest = Manifest.model_validate(
        {"split": split, "seed": seed, "samples": [SAMPLE]}
    )
    (tmp_path / f"{split}.json").write_text(manifest.model_dump_json())
    return manifest


def test_freeze_then_assert_frozen(tmp_path):
    manifest = write(tmp_path, "test")
    digest = dataset.freeze("test", tmp_path)
    assert digest == manifest.digest()
    dataset.assert_frozen(dataset.load("test", tmp_path), tmp_path)
    assert (tmp_path / "FROZEN").read_text() == f"test {digest}\n"


def test_assert_frozen_rejects_modified_manifest(tmp_path):
    write(tmp_path, "test")
    dataset.freeze("test", tmp_path)
    with pytest.raises(NotFrozen, match="changed"):
        dataset.assert_frozen(write(tmp_path, "test", seed=1), tmp_path)


def test_assert_frozen_rejects_unfrozen_split(tmp_path):
    write(tmp_path, "test")
    dataset.freeze("test", tmp_path)
    with pytest.raises(NotFrozen, match="not frozen"):
        dataset.assert_frozen(write(tmp_path, "redteam"), tmp_path)


def test_freeze_keeps_other_splits(tmp_path):
    write(tmp_path, "test")
    write(tmp_path, "redteam")
    dataset.freeze("test", tmp_path)
    dataset.freeze("redteam", tmp_path)
    lines = (tmp_path / "FROZEN").read_text().splitlines()
    assert [line.split()[0] for line in lines] == ["redteam", "test"]


def test_load_rejects_mismatched_split(tmp_path):
    (tmp_path / "dev.json").write_text(
        Manifest(split="test", seed=0, samples=[SAMPLE]).model_dump_json()
    )
    with pytest.raises(ValueError, match="says its split"):
        dataset.load("dev", tmp_path)
