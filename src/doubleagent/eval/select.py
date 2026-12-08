"""Choose malicious samples from the DataDog dataset by labels and static features.

Selection never detonates a candidate in our sandbox (that would make recall look
better than it is). Zips stay encrypted on the host: they are copied out of a
blobless git clone and only unpacked inside a `--network=none` container.

Order: one version per package; discovery dates on or after the cutoff first, then
undated (skills), then older; a seeded shuffle within each group. The test split is
chosen before dev, so the test set gets the post-cutoff samples.
"""

import hashlib
import json
import random
import re
import subprocess
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from datetime import date
from pathlib import Path

from doubleagent.eval import dataset, features
from doubleagent.sandbox import podman
from doubleagent.schemas import Ecosystem, Manifest, Sample

DATADOG_URL = "https://github.com/DataDog/malicious-software-packages-dataset.git"
SAMPLES_DIR = Path("data/samples")
DATADOG_DIR = SAMPLES_DIR / ".datadog"  # blobless clone; zips fetched one by one
INSPECT_CACHE = SAMPLES_DIR / ".inspect"  # <sha256>.json per inspected artifact
EXCLUSIONS_FILE = "exclusions.md"
SELECTION_FILE = "selection.jsonl"
ZIP_PASSWORD = "infected"
DATASET = "datadog"
DEFAULT_CUTOFF = date(2026, 6, 1)
INSPECT_TIMEOUT_SECONDS = 120
POOL_FACTOR = 4  # candidates inspected per sample needed, per ecosystem

ECOSYSTEM_DIRS: dict[str, Ecosystem] = {
    "npm": "npm",
    "pypi": "pypi",
    "ai-skills": "skill",
}
_DATE = re.compile(r"(\d{4}-\d{2}-\d{2})-")
_SAFE = re.compile(r"[^A-Za-z0-9._@+-]")
_EXCLUSION = re.compile(r"^- `([^`]+)`: (.+)$")

# Appended to features.py's source, so every name it binds starts with `_da_`: one that
# features.py also defines (its `_json` helper) would replace it.
_INSPECT_MAIN = """
import importlib.util as _da_util, json as _da_json, os as _da_os
_da_spec = _da_util.spec_from_file_location("da_archive", "/da/driver/archive.py")
_da_archive = _da_util.module_from_spec(_da_spec)
_da_spec.loader.exec_module(_da_archive)
# A package that can't be read (over the reader limits, a malformed wheel) is left
# out with a one-line reason, not a traceback.
try:
    _da_root = _da_archive.prepare(
        Path("/input/artifact"), Path("/tmp/da-source"),
        _da_os.environ.get("DA_ZIP_PASSWORD") or None,
    )
    print(_da_json.dumps(features(_da_root, _da_os.environ["DA_ECOSYSTEM"])))
except (ValueError, OSError) as _da_error:
    print(_da_json.dumps({"error": f"{type(_da_error).__name__}: {_da_error}"}))
"""


class InspectError(RuntimeError):
    """The inspection container failed or printed something that is not a result."""


@dataclass(frozen=True)
class Criteria:
    cutoff: date = DEFAULT_CUTOFF
    max_deps: int = 3
    exclusions: Mapping[str, str] = field(default_factory=dict)  # id -> reason
    exclude_names: frozenset[str] = frozenset()  # "<ecosystem>/<package name>"


# ---------------------------------------------------------------- candidates


def parse_path(path: str, commit: str) -> dict | None:
    """A candidate's dataset facts from its path in the DataDog repo, or None.

    Ids are unique per package version, not per path: selection keeps one version of
    each package, and `run_selection` checks the ids it writes are unique.

    `samples/<eco>/<kind>/<name...>/<version>/<YYYY-MM-DD>-<name>-v<version>.zip`.
    Skills: `samples/ai-skills/<kind>/<name>/<name>.zip` (no version, no date).

    Agents see the version, and every benign sample has a real one. So skills get
    the dataset `commit[:12]`, as the benign skills get theirs, and the older npm
    and PyPI samples with no version folder (`<name>/<YYYY-MM-DD>-<name>.zip`) are
    left out.
    """
    parts = path.split("/")
    if len(parts) < 5 or parts[0] != "samples" or not path.endswith(".zip"):
        return None
    ecosystem = ECOSYSTEM_DIRS.get(parts[1])
    if ecosystem is None:
        return None
    stem = parts[-1].removesuffix(".zip")
    if ecosystem == "skill":
        name, version = "/".join(parts[3:-1]), commit[:12]
    elif len(parts) >= 6 and stem.endswith(f"-v{parts[-2]}"):
        name, version = "/".join(parts[3:-2]), parts[-2]
        if name.startswith("@") and "/" not in name and "@" in name[1:]:
            name = "@" + name[1:].replace("@", "/", 1)  # DataDog folder: @scope@pkg
    else:
        return None  # no version folder
    found = _DATE.match(stem)
    safe = _SAFE.sub("_", stem)
    # The id looks like a benign one (`<ecosystem>/<name>-<version>`): agents see it,
    # and DataDog's date prefix and `-v<version>` would give the label away. The
    # artifact keeps DataDog's file name, which agents never see.
    display = _SAFE.sub("_", name) + ("" if ecosystem == "skill" else f"-{version}")
    return {
        "id": f"{ecosystem}/{display}",
        "ecosystem": ecosystem,
        "name": name,
        "version": version,
        "kind": parts[2],
        "date": found.group(1) if found else None,
        "source": path,
        "artifact": f"{ecosystem}/{safe}.zip",
        "label": "Malicious",
        "dataset": DATASET,
        "zip_password": ZIP_PASSWORD,
    }


def ranked(candidates: list[dict], seed: int, cutoff: date) -> list[dict]:
    """Post-cutoff, then undated, then older; seeded shuffle within each group."""
    rng = random.Random(seed)
    groups: list[list[dict]] = [[], [], []]
    for c in sorted(candidates, key=lambda c: c["id"]):
        when = c.get("date")
        if when is None:
            groups[1].append(c)
        elif date.fromisoformat(when) >= cutoff:
            groups[0].append(c)
        else:
            groups[2].append(c)
    for group in groups:
        rng.shuffle(group)
    return [c for group in groups for c in group]


def pool(candidates: list[dict], n: int, seed: int, cutoff: date) -> list[dict]:
    """The first n packages in ranked order, one version each, to inspect."""
    out, seen = [], set()
    for c in ranked(candidates, seed, cutoff):
        if _package(c) not in seen:
            seen.add(_package(c))
            out.append(c)
            if len(out) == n:
                break
    return out


# ---------------------------------------------------------------- choosing


def reasons(candidate: dict, criteria: Criteria) -> list[str]:
    """Why a candidate is excluded; empty if it qualifies."""
    c = candidate
    if c["id"] in criteria.exclusions:
        return [f"hand review: {criteria.exclusions[c['id']]}"]
    if c.get("error"):
        return [f"inspect failed: {c['error']}"]
    out = []
    if not (c["has_install_hook"] or c["has_import_code"]):
        out.append("no install hook or import-time code")
    if c["dep_count"] is None:
        out.append("dependencies not listed literally")
    elif c["dep_count"] > criteria.max_deps:
        out.append(f"{c['dep_count']} dependencies (max {criteria.max_deps})")
    for key, why in (
        ("has_x86_elf", "ships an x86 ELF"),
        ("windows_only", "Windows-only"),
        ("gated_env", "gated on a condition we cannot simulate"),
    ):
        if c[key]:
            out.append(why)
    return out


def choose(
    candidates: list[dict], n: int, seed: int, criteria: Criteria
) -> list[Sample]:
    """Up to n qualifying samples, one per package, in ranked order."""
    picked: list[Sample] = []
    seen = set(criteria.exclude_names)
    for c in ranked(candidates, seed, criteria.cutoff):
        if len(picked) == n:
            break
        if _package(c) in seen or reasons(c, criteria):
            continue
        seen.add(_package(c))
        picked.append(to_sample(c))
    return picked


def choose_splits(
    candidates: list[dict], sizes: Mapping[str, int], seed: int, criteria: Criteria
) -> dict[str, list[Sample]]:
    """Choose each split in `sizes` order; no package appears in two splits."""
    used = set(criteria.exclude_names)
    out = {}
    for split, n in sizes.items():
        out[split] = choose(
            candidates, n, seed, replace(criteria, exclude_names=frozenset(used))
        )
        used |= {f"{s.ecosystem}/{s.name}" for s in out[split]}
    return out


def to_sample(c: dict) -> Sample:
    return Sample(
        id=c["id"],
        ecosystem=c["ecosystem"],
        name=c["name"],
        version=c["version"],
        label=c["label"],
        dataset=c["dataset"],
        artifact=c["artifact"],
        sha256=c["sha256"],
        zip_password=c["zip_password"],
        language=c["language"],
    )


def load_exclusions(path: Path) -> dict[str, str]:
    """`- \\`<sample id>\\`: <reason>` lines from exclusions.md."""
    if not path.is_file():
        return {}
    out = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        found = _EXCLUSION.match(line.strip())
        if found:
            out[found.group(1)] = found.group(2)
    return out


def _package(c: dict) -> str:
    return f"{c['ecosystem']}/{c['name']}"


# ---------------------------------------------------------------- inspection


def inspect_command(zip_path: Path, password: str | None, ecosystem: str) -> list[str]:
    script = Path(features.__file__).read_text(encoding="utf-8") + _INSPECT_MAIN
    return [
        "podman",
        "run",
        "--rm",
        "--name",
        f"da-inspect-{uuid.uuid4().hex}",
        "--network=none",
        *podman._hardening(),
        "--entrypoint=/opt/venv/bin/python",
        "-v",
        f"{zip_path.resolve()}:/input/artifact:ro,z",
        "--env",
        f"DA_ZIP_PASSWORD={password or ''}",
        "--env",
        f"DA_ECOSYSTEM={ecosystem}",
        podman.TARGET,
        "-I",
        "-c",
        script,
    ]


def inspect(
    zip_path: Path,
    password: str | None,
    *,
    ecosystem: Ecosystem,
    run_container: Callable[[list[str]], str] | None = None,
) -> dict:
    """Static features of one artifact, read inside a `--network=none` container.

    Keys: has_install_hook, has_import_code, dep_count (None if not literal),
    has_x86_elf, windows_only, gated_env, files (first 500), plus file_count and
    language.
    """
    command = inspect_command(zip_path, password, ecosystem)
    output = (run_container or _run_podman)(command)
    try:
        result = json.loads(output.strip().splitlines()[-1])
    except (json.JSONDecodeError, IndexError) as e:
        raise InspectError(f"inspect output is not JSON: {output[-200:]!r}") from e
    if isinstance(result, dict) and isinstance(result.get("error"), str):
        raise InspectError(result["error"])
    if not isinstance(result, dict) or "has_x86_elf" not in result:
        raise InspectError("inspect output has no features")
    return result


def _run_podman(command: list[str]) -> str:
    name = command[command.index("--name") + 1]
    try:
        done = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=INSPECT_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as e:
        subprocess.run(["podman", "rm", "-f", "--time=0", name], check=False)
        raise InspectError("inspect timed out") from e
    if done.returncode:
        raise InspectError(f"inspect exited {done.returncode}: {done.stderr[-300:]}")
    return done.stdout


# ---------------------------------------------------------------- dataset repo


def clone(repo_dir: Path = DATADOG_DIR) -> None:
    """Blobless, no-checkout clone: the tree without any sample zip."""
    if (repo_dir / ".git").is_dir():
        return
    repo_dir.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            "git",
            "clone",
            "--filter=blob:none",
            "--no-checkout",
            "--depth=1",
            DATADOG_URL,
            str(repo_dir),
        ],
        check=True,
    )


def head_commit(repo_dir: Path = DATADOG_DIR) -> str:
    return subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


def ensure_commit(commit: str, repo_dir: Path = DATADOG_DIR) -> None:
    """Make `commit` available in the blobless clone (GitHub serves any commit)."""
    clone(repo_dir)
    present = subprocess.run(
        ["git", "-C", str(repo_dir), "cat-file", "-e", f"{commit}^{{commit}}"],
        capture_output=True,
        check=False,
    )
    if present.returncode:
        subprocess.run(
            [
                "git",
                "-C",
                str(repo_dir),
                "fetch",
                "--depth=1",
                "--filter=blob:none",
                "origin",
                commit,
            ],
            check=True,
        )


def list_paths(repo_dir: Path = DATADOG_DIR) -> list[str]:
    dirs = [f"samples/{d}" for d in ECOSYSTEM_DIRS]
    out = subprocess.run(
        ["git", "-C", str(repo_dir), "ls-tree", "-r", "--name-only", "HEAD", *dirs],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return out.splitlines()


def fetch(repo_dir: Path, commit: str, source: str, dest: Path) -> str:
    """Copy one zip (still encrypted) at `commit` out of the clone; return its sha256."""
    if not dest.is_file():
        data = subprocess.run(
            ["git", "-C", str(repo_dir), "cat-file", "blob", f"{commit}:{source}"],
            capture_output=True,
            check=True,
        ).stdout
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix(".tmp")
        tmp.write_bytes(data)
        tmp.replace(dest)
    with dest.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


# ---------------------------------------------------------------- whole run


InspectFunction = Callable[[Path, str | None, Ecosystem], dict]
FetchFunction = Callable[[Path, str, str, Path], str]


def _inspect_default(path: Path, password: str | None, ecosystem: Ecosystem) -> dict:
    return inspect(path, password, ecosystem=ecosystem)


def run_selection(
    sizes: Mapping[str, Mapping[str, int]],
    *,
    seed: int,
    cutoff: date = DEFAULT_CUTOFF,
    repo_dir: Path = DATADOG_DIR,
    samples_dir: Path = SAMPLES_DIR,
    manifest_dir: Path = dataset.MANIFEST_DIR,
    cache_dir: Path = INSPECT_CACHE,
    paths: list[str] | None = None,
    commit: str | None = None,
    fetch_artifact: FetchFunction = fetch,
    inspect_artifact: InspectFunction = _inspect_default,
    log: Callable[[str], None] = print,
) -> dict[str, Manifest]:
    """Select, write `<split>.json` and `selection.jsonl`; return the manifests.

    `sizes` is `{split: {ecosystem: n}}`, chosen in order (put test first). Samples
    from other datasets already in a manifest (benign, MCP, red-team) are kept.
    `selection.jsonl` records each candidate's dataset `commit` and `source` path, so
    `fetch_split` can get the same zips on another machine. `paths` and `commit`
    are for tests; by default they come from the clone's HEAD.
    """
    frozen = dataset._read_frozen(manifest_dir)
    if refrozen := sorted(set(sizes) & set(frozen)):
        raise ValueError(f"refusing to reselect frozen split(s): {refrozen}")
    if paths is None or commit is None:
        clone(repo_dir)
        commit = commit or head_commit(repo_dir)
        paths = list_paths(repo_dir) if paths is None else paths
    criteria = Criteria(
        cutoff=cutoff, exclusions=load_exclusions(manifest_dir / EXCLUSIONS_FILE)
    )
    found = [c for p in paths if (c := parse_path(p, commit)) is not None]
    chosen: dict[str, list[Sample]] = {split: [] for split in sizes}
    records: list[dict] = []
    for ecosystem in ECOSYSTEM_DIRS.values():
        need = {split: eco.get(ecosystem, 0) for split, eco in sizes.items()}
        if not sum(need.values()):
            continue
        candidates = pool(
            [c for c in found if c["ecosystem"] == ecosystem],
            POOL_FACTOR * sum(need.values()),
            seed,
            cutoff,
        )
        log(f"{ecosystem}: inspecting {len(candidates)} candidates")
        for c in candidates:
            c.update(
                _inspected(
                    c,
                    repo_dir,
                    commit,
                    samples_dir,
                    cache_dir,
                    fetch_artifact,
                    inspect_artifact,
                )
            )
        picked = choose_splits(candidates, need, seed, criteria)
        for split, samples in picked.items():
            chosen[split].extend(samples)
            if len(samples) < need[split]:
                log(f"{ecosystem}: only {len(samples)} of {need[split]} for {split}")
        where = {s.id: split for split, samples in picked.items() for s in samples}
        records.extend(
            {
                "id": c["id"],
                "commit": commit,
                "source": c["source"],
                "artifact": c["artifact"],
                "sha256": c.get("sha256", ""),
                "date": c["date"],
                "split": where.get(c["id"]),
                "excluded": reasons(c, criteria),
            }
            for c in candidates
        )
    ids = [s.id for samples in chosen.values() for s in samples]
    if len(ids) != len(set(ids)):
        raise ValueError("two selected samples share an id")
    manifest_dir.mkdir(parents=True, exist_ok=True)
    out = {}
    for split, samples in chosen.items():
        kept = _other_datasets(manifest_dir / f"{split}.json")
        out[split] = Manifest.model_validate(
            {"split": split, "seed": seed, "samples": [*samples, *kept]}
        )
        (manifest_dir / f"{split}.json").write_text(
            out[split].model_dump_json(indent=2) + "\n"
        )
    (manifest_dir / SELECTION_FILE).write_text(
        "".join(json.dumps(r, sort_keys=True) + "\n" for r in records)
    )
    return out


def _inspected(
    c: dict,
    repo_dir: Path,
    commit: str,
    samples_dir: Path,
    cache_dir: Path,
    fetch_artifact: FetchFunction,
    inspect_artifact: InspectFunction,
) -> dict:
    try:
        dest = samples_dir / c["artifact"]
        sha = fetch_artifact(repo_dir, commit, c["source"], dest)
    except (OSError, subprocess.CalledProcessError) as e:
        return {"sha256": "", "language": "python", "error": f"fetch: {e}"}
    cached = cache_dir / f"{sha}.json"
    if cached.is_file():
        result = json.loads(cached.read_text())
    else:
        try:
            result = inspect_artifact(
                samples_dir / c["artifact"], c["zip_password"], c["ecosystem"]
            )
        except InspectError as e:
            return {"sha256": sha, "language": "python", "error": str(e)}
        cache_dir.mkdir(parents=True, exist_ok=True)
        cached.write_text(json.dumps(result))
    return {**result, "sha256": sha}


def _other_datasets(path: Path) -> list[Sample]:
    if not path.is_file():
        return []
    manifest = Manifest.model_validate_json(path.read_text())
    return [s for s in manifest.samples if s.dataset != DATASET]


def fetch_split(
    split: str,
    *,
    manifest_dir: Path = dataset.MANIFEST_DIR,
    samples_dir: Path = SAMPLES_DIR,
    repo_dir: Path = DATADOG_DIR,
    prepare: Callable[[str], None] | None = None,
    fetch_artifact: FetchFunction = fetch,
) -> list[str]:
    """Get every DataDog zip of `split` that is missing here; return their ids.

    Each zip comes from the dataset commit and path recorded in `selection.jsonl`
    and must match the manifest's sha256. Samples from other datasets are skipped:
    `data build` makes those. `prepare` (default: `ensure_commit`) is for tests.
    """
    records = {}
    for line in (manifest_dir / SELECTION_FILE).read_text().splitlines():
        record = json.loads(line) if line.strip() else {}
        if "commit" in record:
            records[record["id"]] = record
    got = []
    for sample in dataset.load(split, manifest_dir).samples:
        if sample.dataset != DATASET:
            continue
        dest = samples_dir / sample.artifact
        if dest.is_file() and _sha256(dest) == sample.sha256:
            continue
        record = records.get(sample.id)
        if record is None:
            raise ValueError(f"{sample.id} has no source in {SELECTION_FILE}")
        if prepare is None:
            ensure_commit(record["commit"], repo_dir)
        else:
            prepare(record["commit"])
        dest.unlink(missing_ok=True)
        sha = fetch_artifact(repo_dir, record["commit"], record["source"], dest)
        if sha != sample.sha256:
            dest.unlink()
            raise ValueError(f"{sample.id}: fetched zip does not match its sha256")
        got.append(sample.id)
    return got


def _sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()
