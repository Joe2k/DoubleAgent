import base64
import hashlib
import json
import tempfile
import urllib.error
import urllib.parse
from pathlib import Path

import pytest

from doubleagent.eval.builders import NPM_REGISTRY, PYPI, BuildError
from doubleagent.install.registry import (
    NotFound,
    PackageSpec,
    Unsupported,
    fetch,
    parse_spec,
)
from doubleagent.sandbox.arch import PIP_PLATFORM, arch

TARBALL = b"tarball bytes"


def fake_get(pages: dict[str, bytes | dict]):
    def get(url: str) -> bytes:
        if url not in pages:
            raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)  # ty: ignore[invalid-argument-type]
        page = pages[url]
        return page if isinstance(page, bytes) else json.dumps(page).encode()

    return get


def integrity(data: bytes) -> str:
    return "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()


def npm_meta(versions: list[str], latest: str, tags: dict | None = None) -> dict:
    return {
        "dist-tags": {"latest": latest, **(tags or {})},
        "versions": {
            v: {
                "dist": {
                    "tarball": f"https://tarballs.test/{v}.tgz",
                    "integrity": integrity(TARBALL),
                }
            }
            for v in versions
        },
    }


def npm_pages(meta: dict, name: str = "axios") -> dict:
    pages: dict = {f"{NPM_REGISTRY}/{name}": meta}
    for version in meta["versions"]:
        pages[f"https://tarballs.test/{version}.tgz"] = TARBALL
    return pages


def pypi_file(filename: str, data: bytes) -> dict:
    return {
        "filename": filename,
        "url": f"https://files.test/{filename}",
        "digests": {"sha256": hashlib.sha256(data).hexdigest()},
    }


def pypi_pages(releases: dict[str, list[str]], name: str = "requests") -> dict:
    pages: dict = {
        f"{PYPI}/{name}/json": {
            "info": {"version": max(releases)},
            "releases": {
                v: [pypi_file(f, f.encode()) for f in files]
                for v, files in releases.items()
            },
        }
    }
    for files in releases.values():
        for filename in files:
            pages[f"https://files.test/{filename}"] = filename.encode()
    return pages


def test_parse_spec_shapes():
    assert parse_spec("npm:@scope/x@1.2.3") == PackageSpec("npm", "@scope/x", "1.2.3")
    assert parse_spec("npm:axios") == PackageSpec("npm", "axios", None)
    assert parse_spec("npm:axios@^1.6.0") == PackageSpec("npm", "axios", "^1.6.0")
    assert parse_spec("pypi:requests[socks]==2.32.3") == PackageSpec(
        "pypi", "requests", "2.32.3"
    )
    assert parse_spec("pypi:requests") == PackageSpec("pypi", "requests", None)
    assert parse_spec("pypi:requests>=1,<2") == PackageSpec(
        "pypi", "requests", ">=1,<2"
    )


@pytest.mark.parametrize("text", ["gem:rails", "npm:", "pypi:[socks]==1", "axios"])
def test_parse_spec_rejects_bad_text(text):
    with pytest.raises(ValueError, match="npm:|pypi:"):
        parse_spec(text)


def test_npm_latest_is_resolved_and_integrity_checked(tmp_path: Path):
    pages = npm_pages(npm_meta(["1.7.8", "1.7.9"], latest="1.7.9"))
    sample = fetch(PackageSpec("npm", "axios", None), tmp_path, fake_get(pages))
    assert (sample.id, sample.version, sample.language) == (
        "npm/axios-1.7.9",
        "1.7.9",
        "js",
    )
    assert (sample.dataset, sample.label) == ("registry", "Safe")
    assert sample.artifact == "npm/axios-1.7.9.tgz"
    assert (tmp_path / sample.artifact).read_bytes() == TARBALL
    assert sample.sha256 == hashlib.sha256(TARBALL).hexdigest()

    pages["https://tarballs.test/1.7.9.tgz"] = b"tampered"
    with pytest.raises(BuildError, match="integrity"):
        fetch(PackageSpec("npm", "axios", None), tmp_path, fake_get(pages))


def test_npm_exact_pin_and_scoped_name(tmp_path: Path):
    meta = npm_meta(["1.0.0", "2.0.0"], latest="2.0.0")
    pages = {
        f"{NPM_REGISTRY}/@scope/x": meta,
        "https://tarballs.test/1.0.0.tgz": TARBALL,
    }
    sample = fetch(PackageSpec("npm", "@scope/x", "1.0.0"), tmp_path, fake_get(pages))
    assert sample.version == "1.0.0"
    assert sample.artifact == "npm/@scope_x-1.0.0.tgz"


def test_npm_simple_range_takes_the_highest_match(tmp_path: Path):
    pages = npm_pages(
        npm_meta(["1.6.2", "1.7.9", "1.8.0-beta.1", "2.0.0"], latest="2.0.0")
    )
    sample = fetch(PackageSpec("npm", "axios", "^1.6.0"), tmp_path, fake_get(pages))
    assert sample.version == "1.7.9"
    sample = fetch(PackageSpec("npm", "axios", "~1.6.0"), tmp_path, fake_get(pages))
    assert sample.version == "1.6.2"


def test_npm_caret_zero_fixes_the_minor(tmp_path: Path):
    pages = npm_pages(npm_meta(["0.2.3", "0.2.9", "0.3.0"], latest="0.3.0"))
    sample = fetch(PackageSpec("npm", "axios", "^0.2.3"), tmp_path, fake_get(pages))
    assert sample.version == "0.2.9"


def test_npm_dist_tag(tmp_path: Path):
    pages = npm_pages(
        npm_meta(["1.0.0", "2.0.0-rc.1"], latest="1.0.0", tags={"next": "2.0.0-rc.1"})
    )
    sample = fetch(PackageSpec("npm", "axios", "next"), tmp_path, fake_get(pages))
    assert sample.version == "2.0.0-rc.1"


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("1", "1.9.1"),
        ("1.x", "1.9.1"),
        ("1.*", "1.9.1"),
        ("1.2", "1.2.5"),
        ("1.2.x", "1.2.5"),
        (">=1.2.3", "2.0.1"),
        (">=2.0.0", "2.0.1"),
    ],
)
def test_npm_partial_versions_and_at_least_take_the_highest_match(
    tmp_path: Path, version: str, expected: str
):
    versions = ["1.2.0", "1.2.5", "1.9.1", "2.0.1", "3.0.0-rc.1"]
    pages = npm_pages(npm_meta(versions, latest="2.0.1"))
    sample = fetch(PackageSpec("npm", "axios", version), tmp_path, fake_get(pages))
    assert sample.version == expected


@pytest.mark.parametrize(
    "version", ["^1 || ^2", "1.0.0 - 2.0.0", ">=1.0.0 <2.0.0", "1.x.5", "nope"]
)
def test_npm_complex_range_asks_for_a_pin(tmp_path: Path, version: str):
    pages = npm_pages(npm_meta(["1.0.0"], latest="1.0.0"))
    with pytest.raises(Unsupported, match="pin a version"):
        fetch(PackageSpec("npm", "axios", version), tmp_path, fake_get(pages))


def test_npm_range_with_no_match(tmp_path: Path):
    pages = npm_pages(npm_meta(["1.0.0"], latest="1.0.0"))
    with pytest.raises(Unsupported, match="no published version"):
        fetch(PackageSpec("npm", "axios", "^3.0.0"), tmp_path, fake_get(pages))


def test_pypi_prefers_pure_wheel_then_linux_wheel_then_sdist(tmp_path: Path):
    linux = f"x-1.0-cp312-cp312-manylinux_2_17_{PIP_PLATFORM[arch()]}.whl"
    pure = "x-1.0-py3-none-any.whl"
    sdist = "x-1.0.tar.gz"
    macos = "x-1.0-cp312-cp312-macosx_11_0_arm64.whl"
    cases = [
        ([sdist, linux, pure, macos], pure),
        ([sdist, macos, linux], linux),
        ([macos, sdist], sdist),
    ]
    for files, expected in cases:
        pages = pypi_pages({"1.0": files}, name="x")
        sample = fetch(PackageSpec("pypi", "x", None), tmp_path, fake_get(pages))
        assert (
            sample.artifact == f"pypi/x-1.0{'.tar.gz' if expected == sdist else '.whl'}"
        )
        assert (tmp_path / sample.artifact).read_bytes() == expected.encode()
        assert (sample.id, sample.language, sample.dataset) == (
            "pypi/x-1.0",
            "python",
            "registry",
        )


def test_pypi_accepts_abi3_linux_wheel(tmp_path: Path):
    wheel = f"x-1.0-cp39-abi3-musllinux_1_2_{PIP_PLATFORM[arch()]}.whl"
    pages = pypi_pages({"1.0": [wheel]}, name="x")
    sample = fetch(PackageSpec("pypi", "x", None), tmp_path, fake_get(pages))
    assert (tmp_path / sample.artifact).read_bytes() == wheel.encode()


def test_pypi_digest_mismatch(tmp_path: Path):
    pages = pypi_pages({"1.0": ["x-1.0-py3-none-any.whl"]}, name="x")
    pages["https://files.test/x-1.0-py3-none-any.whl"] = b"tampered"
    with pytest.raises(BuildError, match="sha256"):
        fetch(PackageSpec("pypi", "x", None), tmp_path, fake_get(pages))


def test_pypi_macos_only_raises_unsupported(tmp_path: Path):
    pages = pypi_pages(
        {"2.32.3": ["requests-2.32.3-cp312-cp312-macosx_11_0_arm64.whl"]}
    )
    with pytest.raises(
        Unsupported, match="requests 2.32.3 has no Linux wheel or source package"
    ):
        fetch(PackageSpec("pypi", "requests", None), tmp_path, fake_get(pages))


def test_pypi_specifier_picks_highest_non_prerelease(tmp_path: Path):
    pages = pypi_pages(
        {v: [f"requests-{v}-py3-none-any.whl"] for v in ["1.0", "1.5", "1.9rc1", "2.0"]}
    )
    sample = fetch(PackageSpec("pypi", "requests", ">=1,<2"), tmp_path, fake_get(pages))
    assert sample.version == "1.5"


def test_pypi_pin_and_unsatisfiable_specifier(tmp_path: Path):
    pages = pypi_pages({v: [f"requests-{v}-py3-none-any.whl"] for v in ["1.0", "2.0"]})
    sample = fetch(PackageSpec("pypi", "requests", "1.0"), tmp_path, fake_get(pages))
    assert sample.version == "1.0"
    with pytest.raises(Unsupported, match="no release"):
        fetch(PackageSpec("pypi", "requests", ">=3"), tmp_path, fake_get(pages))
    with pytest.raises(NotFound, match="1.1"):
        fetch(PackageSpec("pypi", "requests", "1.1"), tmp_path, fake_get(pages))


def test_missing_package_raises_not_found(tmp_path: Path):
    with pytest.raises(NotFound, match="nope not found on npm"):
        fetch(PackageSpec("npm", "nope", None), tmp_path, fake_get({}))
    with pytest.raises(NotFound, match="nope not found on PyPI"):
        fetch(PackageSpec("pypi", "nope", None), tmp_path, fake_get({}))


def test_hostile_registry_version_is_refused(tmp_path: Path):
    samples = tmp_path / "samples"
    meta = npm_meta(["1.0.0"], latest="../../x")
    meta["versions"]["../../x"] = meta["versions"]["1.0.0"]
    pages = npm_pages(meta)
    pages["https://tarballs.test/../../x.tgz"] = TARBALL
    with pytest.raises(Unsupported, match="unusable version"):
        fetch(PackageSpec("npm", "axios", None), samples, fake_get(pages))

    pypi = pypi_pages({"1.0": ["x-1.0-py3-none-any.whl"]}, name="x")
    pypi[f"{PYPI}/x/json"]["info"]["version"] = "../../x"
    with pytest.raises(Unsupported, match="unusable version"):
        fetch(PackageSpec("pypi", "x", None), samples, fake_get(pypi))
    assert not list(tmp_path.rglob("x*"))


def test_hostile_name_stays_inside_samples_dir(tmp_path: Path):
    samples = tmp_path / "samples"
    name = "../../evil"
    pages = {
        f"{NPM_REGISTRY}/{urllib.parse.quote(name, safe='@/')}": npm_meta(
            ["1.0.0"], latest="1.0.0"
        ),
        "https://tarballs.test/1.0.0.tgz": TARBALL,
    }
    sample = fetch(PackageSpec("npm", name, None), samples, fake_get(pages))
    stored = (samples / sample.artifact).resolve()
    assert stored.is_relative_to(samples.resolve())


def test_npm_version_without_integrity_is_unsupported(tmp_path: Path):
    meta = npm_meta(["1.0.0"], latest="1.0.0")
    del meta["versions"]["1.0.0"]["dist"]["integrity"]
    with pytest.raises(Unsupported, match="axios@1.0.0 has no sha512 integrity"):
        fetch(PackageSpec("npm", "axios", None), tmp_path, fake_get(npm_pages(meta)))


def test_npm_without_latest_tag_is_unsupported(tmp_path: Path):
    meta = npm_meta(["1.0.0"], latest="1.0.0")
    meta["dist-tags"] = {}
    with pytest.raises(Unsupported, match="no latest version"):
        fetch(PackageSpec("npm", "axios", None), tmp_path, fake_get(npm_pages(meta)))


def test_pypi_pin_matches_an_equivalent_version(tmp_path: Path):
    pages = pypi_pages({"1.0": ["x-1.0-py3-none-any.whl"]}, name="x")
    sample = fetch(PackageSpec("pypi", "x", "1.0.0"), tmp_path, fake_get(pages))
    assert sample.version == "1.0"


def test_pypi_skips_yanked_files(tmp_path: Path):
    pages = pypi_pages({"1.0": ["x-1.0-py3-none-any.whl", "x-1.0.tar.gz"]}, name="x")
    pages[f"{PYPI}/x/json"]["releases"]["1.0"][0]["yanked"] = True
    sample = fetch(PackageSpec("pypi", "x", None), tmp_path, fake_get(pages))
    assert sample.artifact == "pypi/x-1.0.tar.gz"


def test_pypi_pure_wheel_must_support_python_3(tmp_path: Path):
    pages = pypi_pages({"1.0": ["x-1.0-py2-none-any.whl", "x-1.0.tar.gz"]}, name="x")
    sample = fetch(PackageSpec("pypi", "x", None), tmp_path, fake_get(pages))
    assert sample.artifact == "pypi/x-1.0.tar.gz"
    pages = pypi_pages({"1.0": ["x-1.0-py2.py3-none-any.whl"]}, name="x")
    sample = fetch(PackageSpec("pypi", "x", None), tmp_path, fake_get(pages))
    assert sample.artifact == "pypi/x-1.0.whl"


def test_store_leaves_no_temp_files(tmp_path: Path):
    pages = pypi_pages({"1.0": ["x-1.0-py3-none-any.whl"]}, name="x")
    fetch(PackageSpec("pypi", "x", None), tmp_path, fake_get(pages))
    assert [p.name for p in (tmp_path / "pypi").iterdir()] == ["x-1.0.whl"]


def test_failed_write_removes_the_temp_file(tmp_path: Path, monkeypatch):
    real = tempfile.NamedTemporaryFile

    def failing_write(*args, **kwargs):
        file = real(*args, **kwargs)

        def write(_data):
            raise OSError("disk full")

        file.write = write
        return file

    monkeypatch.setattr(tempfile, "NamedTemporaryFile", failing_write)
    pages = pypi_pages({"1.0": ["x-1.0-py3-none-any.whl"]}, name="x")
    with pytest.raises(OSError, match="disk full"):
        fetch(PackageSpec("pypi", "x", None), tmp_path, fake_get(pages))
    assert list((tmp_path / "pypi").iterdir()) == []


@pytest.mark.parametrize("missing", ["dist-tags", "versions"])
def test_an_unpublished_npm_package_is_not_found(tmp_path: Path, missing: str):
    meta = npm_meta(["1.0.0"], latest="1.0.0")
    del meta[missing]
    pages: dict = {f"{NPM_REGISTRY}/axios": meta}
    with pytest.raises(NotFound, match="axios"):
        fetch(PackageSpec("npm", "axios", None), tmp_path, fake_get(pages))
