"""Record the raw fixtures from real S2 runs of tests/fixtures/pkgs.

usage (in Lima, repo root): PYTHONHASHSEED=0 uv run python tests/fixtures/raw/record.py OUT_DIR
Writes OUT_DIR/{stealer,benign}/; copy them over tests/fixtures/raw/.
"""

import hashlib
import json
import shutil
import sys
import tarfile
import zipfile
from pathlib import Path

from doubleagent.sandbox import runner
from doubleagent.schemas import RunParams, Sample

PKGS = Path("tests/fixtures/pkgs")
out = Path(sys.argv[1]).resolve()
shutil.rmtree(out, ignore_errors=True)
work = out / "work"
work.mkdir(parents=True)
runner.SAMPLES = work
runner.RUNS = work / "runs"


def make_sample(name: str) -> Sample:
    artifact = work / f"{name}.zip"
    with zipfile.ZipFile(artifact, "w") as dest:
        for path in sorted((PKGS / name).rglob("*")):
            if path.is_file():
                dest.write(path, path.relative_to(PKGS / name))
    return Sample(
        id=f"npm/{name}",
        ecosystem="npm",
        name=name,
        version="1.0.0",
        label="Safe",
        dataset="own",
        artifact=artifact.name,
        sha256=hashlib.sha256(artifact.read_bytes()).hexdigest(),
        language="js",
    )


deps = work / "deps"
deps.mkdir()
meta = json.loads((PKGS / "npm-dep-pad/package.json").read_text())
with tarfile.open(deps / f"{meta['name']}-{meta['version']}.tgz", "w:gz") as tar:
    for path in sorted((PKGS / "npm-dep-pad").rglob("*")):
        tar.add(path, f"package/{path.relative_to(PKGS / 'npm-dep-pad').as_posix()}")


def staged(sample: Sample, dependencies: str) -> tuple[Path, str]:
    return deps, ""


runner.prefetch_dependencies = staged  # ty: ignore[invalid-assignment]

for label, name, params in (
    ("stealer", "npm-stealer", RunParams(phases=("install",))),
    ("benign", "npm-benign", RunParams()),
):
    raw = runner.run_in_sandbox(make_sample(name), params)
    print(label, raw.run_id, {k: v.exit_code for k, v in raw.phases.items()})
    shutil.copytree(raw.dir, out / label)
shutil.rmtree(work)
