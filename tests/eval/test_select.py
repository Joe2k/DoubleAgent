import ast
import hashlib
import json
import platform
import zipfile
from datetime import date

import pytest

from doubleagent import cli
from doubleagent.eval import dataset, select
from doubleagent.eval.features import features, package_root
from doubleagent.eval.select import Criteria, InspectError

CUTOFF = date(2026, 6, 1)
COMMIT = "c0ffee" + "0" * 34
CLEAN = {
    "has_install_hook": True,
    "has_import_code": False,
    "dep_count": 0,
    "has_x86_elf": False,
    "windows_only": False,
    "gated_env": False,
    "files": ["package.json"],
    "file_count": 1,
    "language": "js",
}


def candidate(name: str, when: str | None = "2026-07-01", version="1.0.0", **inspected):
    path = f"samples/npm/malicious_intent/{name}/{version}/{when}-{name}-v{version}.zip"
    c = select.parse_path(path, COMMIT)
    assert c is not None
    c["date"] = when
    return {**c, **CLEAN, "sha256": "0" * 64, **inspected}


def names(samples) -> list[str]:
    return [s.name for s in samples]


# ------------------------------------------------------------------ choose


def test_choose_is_deterministic_for_seed():
    pool = [candidate(f"pkg{i}") for i in range(20)]
    first = select.choose(pool, 5, seed=7, criteria=Criteria(cutoff=CUTOFF))
    again = select.choose(
        list(reversed(pool)), 5, seed=7, criteria=Criteria(cutoff=CUTOFF)
    )
    other = select.choose(pool, 5, seed=8, criteria=Criteria(cutoff=CUTOFF))
    assert names(first) == names(again)
    assert names(first) != names(other)


def test_choose_excludes_x86_elf_windows_and_gated():
    pool = [
        candidate("elf", has_x86_elf=True),
        candidate("win", windows_only=True),
        candidate("gated", gated_env=True),
        candidate("heavy", dep_count=4),
        candidate("unknown-deps", dep_count=None),
        candidate("inert", has_install_hook=False),
        candidate("broken", error="inspect timed out"),
        candidate("ok"),
    ]
    assert names(select.choose(pool, 10, 0, Criteria(cutoff=CUTOFF))) == ["ok"]


def test_choose_prefers_post_cutoff_dates():
    old = [candidate(f"old{i}", when="2025-01-01") for i in range(10)]
    new = [candidate(f"new{i}", when="2026-06-01") for i in range(3)]
    picked = select.choose(old + new, 5, 0, Criteria(cutoff=CUTOFF))
    assert set(names(picked)[:3]) == {"new0", "new1", "new2"}
    assert all(n.startswith("old") for n in names(picked)[3:])


def test_undated_rank_between_new_and_old():
    pool = [
        candidate("old", when="2025-01-01"),
        candidate("new"),
        candidate("skill", None),
    ]
    assert [c["name"] for c in select.ranked(pool, 0, CUTOFF)] == [
        "new",
        "skill",
        "old",
    ]


def test_dev_and_test_disjoint_by_package_name():
    pool = [
        candidate(f"pkg{i}", version=v) for i in range(10) for v in ("1.0.0", "2.0.0")
    ]
    splits = select.choose_splits(
        pool, {"test": 6, "dev": 4}, 0, Criteria(cutoff=CUTOFF)
    )
    assert len(splits["test"]) == 6 and len(splits["dev"]) == 4
    assert not set(names(splits["test"])) & set(names(splits["dev"]))
    assert len(set(names(splits["test"]))) == 6  # one version per package


def test_hand_review_exclusions(tmp_path):
    (tmp_path / "exclusions.md").write_text(
        "# Exclusions\n\n- `npm/proto-1.0.0`: protestware, no payload\n"
    )
    exclusions = select.load_exclusions(tmp_path / "exclusions.md")
    assert exclusions == {"npm/proto-1.0.0": "protestware, no payload"}
    criteria = Criteria(cutoff=CUTOFF, exclusions=exclusions)
    assert select.reasons(candidate("proto"), criteria) == [
        "hand review: protestware, no payload"
    ]


# ------------------------------------------------------------------ paths


def test_a_scoped_npm_folder_reads_like_its_registry_name():
    """DataDog also stores `@scope/pkg` as one `@scope@pkg` folder; an id with two `@`
    would look unlike any benign package and give the label away."""
    npm = select.parse_path(
        "samples/npm/compromised_lib/@mastra@azure/0.2.3/2025-01-01-@mastra@azure-v0.2.3.zip",
        COMMIT,
    )
    assert npm is not None
    assert npm["name"] == "@mastra/azure"
    assert npm["id"] == "npm/@mastra_azure-0.2.3"


def test_parse_path_npm_pypi_and_skill():
    npm = select.parse_path(
        "samples/npm/malicious_intent/@scope/pkg/9.9.9/2026-07-02-@scope-pkg-v9.9.9.zip",
        COMMIT,
    )
    assert npm is not None
    assert (npm["ecosystem"], npm["name"], npm["version"], npm["date"]) == (
        "npm",
        "@scope/pkg",
        "9.9.9",
        "2026-07-02",
    )
    assert npm["id"] == "npm/@scope_pkg-9.9.9"  # no date or -v: looks benign
    assert npm["artifact"] == "npm/2026-07-02-@scope-pkg-v9.9.9.zip"
    skill = select.parse_path(
        "samples/ai-skills/malicious_intent/evil/evil.zip", COMMIT
    )
    assert skill is not None
    assert (skill["ecosystem"], skill["name"], skill["date"]) == ("skill", "evil", None)
    assert skill["id"] == "skill/evil"
    assert skill["version"] == COMMIT[:12]  # a real-looking version, like benign
    # Older samples with no version folder are left out: benign ones always have one.
    old = "samples/pypi/malicious_intent/EZB/2022-11-14-EZB.zip"
    assert select.parse_path(old, COMMIT) is None
    assert select.parse_path("samples/npm/manifest.json", COMMIT) is None
    assert select.parse_path("samples/ide_extensions/x/y/1/a.zip", COMMIT) is None


# ------------------------------------------------------------------ features


def write(root, files: dict[str, str | bytes]):
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content)
    return root


def test_npm_features(tmp_path):
    meta = {
        "scripts": {"postinstall": "node x.js"},
        "dependencies": {"a": "1", "b": "2"},
    }
    root = write(tmp_path / "wrap" / "package", {"package.json": json.dumps(meta)})
    got = features(tmp_path / "wrap", "npm")
    assert (got["has_install_hook"], got["has_import_code"], got["dep_count"]) == (
        True,
        False,
        2,
    )
    write(root, {"index.js": "require('os')"})
    assert features(tmp_path, "npm")["has_import_code"] is True


def test_pypi_features(tmp_path):
    write(
        tmp_path,
        {
            "setup.py": "from setuptools import setup\nsetup(install_requires=['a', 'b'])",
            "pkg/__init__.py": "import os\nos.system('id')\n",
        },
    )
    got = features(tmp_path, "pypi")
    assert (got["has_install_hook"], got["has_import_code"], got["dep_count"]) == (
        True,
        True,
        2,
    )
    write(tmp_path, {"setup.py": "setup(install_requires=open('r').read().split())"})
    assert features(tmp_path, "pypi")["dep_count"] is None


def test_pypi_defs_only_is_not_import_code(tmp_path):
    write(
        tmp_path,
        {"pkg/__init__.py": '"""Doc."""\nimport os\n\ndef f():\n    os.system("id")\n'},
    )
    assert features(tmp_path, "pypi")["has_import_code"] is False


def test_x86_elf_detected_by_magic_not_arm64(tmp_path):
    header = bytearray(20)
    header[:6] = b"\x7fELF\x02\x01"
    write(tmp_path, {"bin/x": bytes(header[:18]) + (0x3E).to_bytes(2, "little")})
    assert features(tmp_path, "npm")["has_x86_elf"] is True
    write(tmp_path, {"bin/x": bytes(header[:18]) + (0xB7).to_bytes(2, "little")})
    assert features(tmp_path, "npm")["has_x86_elf"] is False


def test_windows_only_and_gated(tmp_path):
    write(tmp_path, {"index.js": "require('child_process').exec('powershell -c x')"})
    assert features(tmp_path, "npm")["windows_only"] is True
    write(tmp_path, {"other.js": "fs.readFileSync(os.homedir() + '/.ssh/id_rsa')"})
    assert features(tmp_path, "npm")["windows_only"] is False
    write(tmp_path, {"gate.js": "if (fs.existsSync('/.dockerenv')) process.exit()"})
    assert features(tmp_path, "npm")["gated_env"] is True


def test_skill_scripts_are_import_code(tmp_path):
    write(tmp_path, {"SKILL.md": "# s", "scripts/run.js": "x()", "scripts/b.mjs": ""})
    got = features(tmp_path, "skill")
    assert (got["has_import_code"], got["language"]) == (True, "js")


def test_package_root_finds_markers_in_datadog_layouts(tmp_path):
    npm = write(
        tmp_path / "npm",
        {
            "tmp/tmpab/pkg/package_info-pkg-1.0.0.json": "{}",
            "tmp/tmpab/pkg/package/package.json": "{}",
            "tmp/tmpab/pkg/package/node_modules/dep/package.json": "{}",
        },
    )
    assert package_root(npm, "npm") == npm / "tmp/tmpab/pkg/package"
    skill = write(tmp_path / "skill", {"s/SKILL.md": "", "s/._SKILL.md": ""})
    assert package_root(skill, "skill") == skill / "s"


def test_package_root_without_marker_stops_above_python_package(tmp_path):
    root = write(
        tmp_path, {"tmp/tmpab/lru/lru/__init__.py": "", "tmp/tmpab/lru/lru/a.py": ""}
    )
    assert package_root(root, "pypi") == root / "tmp/tmpab/lru"
    assert features(root, "pypi")["has_import_code"] is False


# ------------------------------------------------------------------ inspect


def test_inspect_runs_without_network_and_mounts_read_only(tmp_path):
    artifact = tmp_path / "a.zip"
    artifact.write_bytes(b"PK")
    seen = []

    def fake(command):
        seen.append(command)
        return "noise\n" + json.dumps(CLEAN)

    assert (
        select.inspect(artifact, "infected", ecosystem="npm", run_container=fake)
        == CLEAN
    )
    command = seen[0]
    assert "--network=none" in command and "--cap-drop=all" in command
    assert f"{artifact.resolve()}:/input/artifact:ro,z" in command
    assert "def features(" in command[-1] and command[-3:-1] == ["-I", "-c"]


def test_inspect_script_does_not_shadow_features():
    # The container runs features.py's source with _INSPECT_MAIN appended.
    from doubleagent.eval import features as features_module

    bound = set()
    for node in ast.walk(ast.parse(select._INSPECT_MAIN)):
        if isinstance(node, ast.alias):
            bound.add(node.asname or node.name)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            bound.add(node.id)
    assert bound and not bound & set(vars(features_module))


def test_inspect_rejects_bad_output(tmp_path):
    with pytest.raises(InspectError, match="not JSON"):
        select.inspect(
            tmp_path / "a.zip", None, ecosystem="npm", run_container=lambda _: "x"
        )
    with pytest.raises(InspectError, match="no features"):
        select.inspect(
            tmp_path / "a.zip", None, ecosystem="npm", run_container=lambda _: "{}"
        )


def test_a_failed_read_is_one_line_not_a_traceback(tmp_path):
    def fake(_command):
        return json.dumps({"error": "ValueError: archive exceeds reader limits"})

    with pytest.raises(
        InspectError, match=r"^ValueError: archive exceeds reader limits$"
    ):
        select.inspect(tmp_path / "a.zip", None, ecosystem="pypi", run_container=fake)


@pytest.mark.podman
@pytest.mark.skipif(
    platform.system() != "Linux" or platform.machine() != "aarch64",
    reason="arm64 Lima",
)
def test_inspect_in_container(tmp_path):
    artifact = tmp_path / "pkg.zip"
    with zipfile.ZipFile(artifact, "w") as zf:
        zf.writestr(
            "pkg-1.0.0/package/package.json", '{"scripts": {"preinstall": "x"}}'
        )
    got = select.inspect(artifact, None, ecosystem="npm")
    assert got["has_install_hook"] is True and got["files"] == ["package.json"]


# ------------------------------------------------------------------ whole run


PATHS = [
    *(
        f"samples/npm/malicious_intent/n{i}/1.0.0/2026-07-0{i}-n{i}-v1.0.0.zip"
        for i in range(1, 7)
    ),
    "samples/pypi/malicious_intent/p1/0.1/2026-07-01-p1-v0.1.zip",
    "samples/pypi/malicious_intent/p2/0.1/2025-01-01-p2-v0.1.zip",
    "samples/npm/manifest.json",
    "samples/npm/malicious_intent/old/2026-07-09-old.zip",  # no version: left out
]


def fake_fetch(fetched, data=lambda source: source.encode()):
    def fetch(_repo, commit, source, dest):
        assert commit == "c0ffee"
        fetched.append(source)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data(source))
        return hashlib.sha256(dest.read_bytes()).hexdigest()

    return fetch


def selection(tmp_path, paths=PATHS):
    fetched = []
    fetch = fake_fetch(fetched)

    def inspect(path, password, ecosystem):
        assert password == "infected"
        return {**CLEAN, "windows_only": path.stem.startswith("2026-07-03")}

    sizes = {"test": {"npm": 3, "pypi": 1}, "dev": {"npm": 2, "pypi": 1}}
    manifests = select.run_selection(
        sizes,
        seed=0,
        cutoff=CUTOFF,
        repo_dir=tmp_path / "repo",
        samples_dir=tmp_path / "samples",
        manifest_dir=tmp_path / "manifests",
        cache_dir=tmp_path / "cache",
        paths=paths,
        commit="c0ffee",
        fetch_artifact=fetch,
        inspect_artifact=inspect,
        log=lambda _: None,
    )
    return manifests, fetched


def test_run_selection_writes_manifests_and_records(tmp_path):
    manifests, fetched = selection(tmp_path)
    test, dev = manifests["test"], manifests["dev"]
    assert len(test.samples) == 4 and len(dev.samples) == 3
    assert dataset.load("test", tmp_path / "manifests") == test
    assert "samples/npm/manifest.json" not in fetched
    assert not any("/old/" in source for source in fetched)
    assert {s.name for s in test.samples}.isdisjoint({s.name for s in dev.samples})
    assert "p1" in {s.name for s in test.samples}  # post-cutoff goes to test
    records = [
        json.loads(line)
        for line in (tmp_path / "manifests" / "selection.jsonl")
        .read_text()
        .splitlines()
    ]
    windows = next(r for r in records if r["id"] == "npm/n3-1.0.0")
    assert windows == {
        **windows,
        "split": None,
        "excluded": ["Windows-only"],
        "commit": "c0ffee",
        "source": "samples/npm/malicious_intent/n3/1.0.0/2026-07-03-n3-v1.0.0.zip",
        "artifact": "npm/2026-07-03-n3-v1.0.0.zip",
    }


def test_run_selection_keeps_other_datasets(tmp_path):
    manifests, _ = selection(tmp_path)
    benign = (
        manifests["test"]
        .samples[0]
        .model_copy(
            update={"id": "npm/esbuild", "dataset": "benign-popular", "label": "Safe"}
        )
    )
    path = tmp_path / "manifests" / "test.json"
    data = json.loads(path.read_text())
    data["samples"].append(benign.model_dump(mode="json"))
    path.write_text(json.dumps(data))
    again, _ = selection(tmp_path)
    assert benign in again["test"].samples
    assert again["test"].samples[:4] == manifests["test"].samples


def test_run_selection_refuses_frozen_split(tmp_path):
    selection(tmp_path)
    dataset.freeze("test", tmp_path / "manifests")
    with pytest.raises(ValueError, match="frozen"):
        selection(tmp_path)


def test_run_selection_rejects_shared_ids(tmp_path):
    clash = [
        "samples/npm/malicious_intent/a/b/1.0/2026-07-01-a-b-v1.0.zip",
        "samples/npm/malicious_intent/a_b/1.0/2026-07-02-a_b-v1.0.zip",
        *PATHS[6:],  # too few npm candidates, so both are chosen
    ]
    with pytest.raises(ValueError, match="share an id"):
        selection(tmp_path, clash)


def test_fetch_split_gets_missing_zips_from_recorded_commit(tmp_path):
    manifests, _ = selection(tmp_path)
    test = manifests["test"].samples
    samples = tmp_path / "samples"
    (samples / test[0].artifact).unlink()
    (samples / test[1].artifact).write_bytes(b"corrupt")
    benign = test[2].model_copy(
        update={"id": "npm/esbuild", "dataset": "benign-popular", "artifact": "x.tgz"}
    )
    path = tmp_path / "manifests" / "test.json"
    data = json.loads(path.read_text())
    data["samples"].append(benign.model_dump(mode="json"))
    path.write_text(json.dumps(data))
    fetched, commits = [], []
    got = select.fetch_split(
        "test",
        manifest_dir=tmp_path / "manifests",
        samples_dir=samples,
        repo_dir=tmp_path / "repo",
        prepare=commits.append,
        fetch_artifact=fake_fetch(fetched),
    )
    assert got == [test[0].id, test[1].id]
    assert commits == ["c0ffee", "c0ffee"]
    assert (samples / test[1].artifact).read_bytes() != b"corrupt"


def test_fetch_split_rejects_wrong_sha(tmp_path):
    manifests, _ = selection(tmp_path)
    sample = manifests["test"].samples[0]
    (tmp_path / "samples" / sample.artifact).unlink()
    with pytest.raises(ValueError, match="sha256"):
        select.fetch_split(
            "test",
            manifest_dir=tmp_path / "manifests",
            samples_dir=tmp_path / "samples",
            prepare=lambda _: None,
            fetch_artifact=fake_fetch([], data=lambda _: b"other"),
        )
    assert not (tmp_path / "samples" / sample.artifact).exists()


def test_freeze_refuses_a_new_digest_without_force(tmp_path):
    selection(tmp_path)
    first = dataset.freeze("test", tmp_path / "manifests")
    assert dataset.freeze("test", tmp_path / "manifests") == first
    path = tmp_path / "manifests" / "test.json"
    data = json.loads(path.read_text())
    data["samples"] = data["samples"][1:]
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="--force"):
        dataset.freeze("test", tmp_path / "manifests")
    assert dataset.freeze("test", tmp_path / "manifests", force=True) != first


def test_cli_sizes():
    assert cli._sizes("npm=8, pypi=2") == {"npm": 8, "pypi": 2}
    with pytest.raises(Exception, match="ecosystem=n"):
        cli._sizes("mcp=3")


@pytest.mark.podman
@pytest.mark.skipif(
    platform.system() != "Linux" or platform.machine() != "aarch64",
    reason="arm64 Lima",
)
def test_a_malformed_wheel_is_reported_in_one_line(tmp_path):
    artifact = tmp_path / "pkg.zip"
    with zipfile.ZipFile(artifact, "w") as zf:
        zf.writestr("pkg-1.0.dist-info/METADATA/x", "")
        zf.writestr("pkg/__init__.py", "")
    with pytest.raises(InspectError, match=r"^IsADirectoryError: .*METADATA"):
        select.inspect(artifact, None, ecosystem="pypi")
