"""Registry staging accepts only pinned packages and verified artifacts."""

import base64
import hashlib
import http.client
import io
import json
from typing import ClassVar

import pytest

from doubleagent.sandbox import staging


def test_pypi_download_is_digest_checked_and_cached(tmp_path, monkeypatch):
    wheel = b"benign pinned wheel"
    response = {
        "info": {"version": "0.4.6", "requires_dist": None},
        "urls": [
            {
                "filename": "colorama-0.4.6-py3-none-any.whl",
                "url": "https://files.pythonhosted.org/packages/colorama.whl",
                "digests": {"sha256": hashlib.sha256(wheel).hexdigest()},
            }
        ],
    }

    def fake_get(url, limit=staging.MAX_METADATA):
        if url.startswith("https://pypi.org/"):
            return json.dumps(response).encode()
        assert url == "https://files.pythonhosted.org/packages/colorama.whl"
        return wheel

    monkeypatch.setattr(staging, "_get", fake_get)
    cache = tmp_path / "dependencies"
    staging.stage_dependencies(
        [{"ecosystem": "pypi", "name": "colorama", "spec": "==0.4.6"}], cache
    )
    files = list(cache.rglob("*.whl"))
    assert len(files) == 1
    assert files[0].read_bytes() == wheel
    staging.stage_dependencies(
        [{"ecosystem": "pypi", "name": "colorama", "spec": "==0.4.6"}], cache
    )
    assert list(cache.rglob("*.whl")) == files


def test_staging_rejects_unpinned_or_untrusted_specs(tmp_path):
    for spec in (
        {"ecosystem": "npm", "name": "demo", "spec": "latest"},
        {"ecosystem": "npm", "name": "demo", "spec": "^1.0.0"},
        {"ecosystem": "npm", "name": "demo", "spec": "https://example.org/a.tgz"},
        {"ecosystem": "pypi", "name": "colorama", "spec": ">=0.4"},
        {
            "ecosystem": "pypi",
            "name": "colorama",
            "spec": "==0.4.6",
            "url": "https://example.org",
        },
    ):
        with pytest.raises(ValueError):
            staging.stage_dependencies([spec], tmp_path)


def test_registry_url_validation_blocks_redirects_to_other_hosts():
    for url in (
        "http://registry.npmjs.org/demo",
        "https://registry.npmjs.org.evil.example/demo",
        "https://example.org/demo",
    ):
        with pytest.raises(ValueError, match="allowlist"):
            staging._check_url(url)


def sha512_integrity(data: bytes) -> str:
    return "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()


def test_declared_specs_for_resolution_allow_ranges_only():
    ok = [
        {"ecosystem": "npm", "name": "debug", "spec": "^4.3.0", "optional": False},
        {"ecosystem": "npm", "name": "@s/x", "spec": ">=1 <2 || 3.x", "optional": True},
        {"ecosystem": "pypi", "name": "rich", "spec": "[jupyter]~=13.0"},
        {"ecosystem": "pypi", "name": "colorama", "spec": "; sys_platform == 'win32'"},
    ]
    assert staging.check_declared(ok) == ok
    for bad in (
        {"ecosystem": "npm", "name": "x", "spec": "git+https://example.org/x.git"},
        {"ecosystem": "npm", "name": "x", "spec": "file:../x"},
        {"ecosystem": "npm", "name": "x", "spec": "npm:other@1"},
        {"ecosystem": "npm", "name": "x", "spec": "user/repo"},
        {"ecosystem": "npm", "name": "../x", "spec": "1.0.0"},
        {"ecosystem": "npm", "name": "x", "spec": ".x.tgz"},  # a file spec to npm
        {"ecosystem": "npm", "name": "x", "spec": "1.0.0", "optional": "yes"},
        {"ecosystem": "pypi", "name": "x", "spec": "@ https://example.org/x.whl"},
        {"ecosystem": "pypi", "name": "-r", "spec": "x"},
        {"ecosystem": "pypi", "name": "x", "spec": ">=1", "extra": 1},
    ):
        with pytest.raises(ValueError):
            staging.check_declared([bad])


def test_npm_lockfile_tarballs_are_verified_and_staged(tmp_path, monkeypatch):
    url_ms = "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz"
    blobs = {
        "https://registry.npmjs.org/debug/-/debug-4.4.0.tgz": b"debug tarball",
        url_ms: b"ms tarball",
    }
    lock = {
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"debug": "^4.3.0"}},
            **{
                f"node_modules/{url.split('/')[3]}": {
                    "resolved": url,
                    "integrity": sha512_integrity(data),
                }
                for url, data in blobs.items()
            },
        },
    }
    monkeypatch.setattr(staging, "_get", lambda url, limit=0: blobs[url])
    declared = [
        {"ecosystem": "npm", "name": "debug", "spec": "^4.3.0", "optional": False},
        {"ecosystem": "npm", "name": "fsevents", "spec": "^2", "optional": True},
    ]
    cache = staging.stage_npm_lock(declared, json.dumps(lock).encode(), tmp_path / "d")
    assert sorted(p.read_bytes() for p in cache.glob("*.tgz")) == sorted(blobs.values())
    manifest = json.loads((cache / "package.json").read_text())
    assert manifest["dependencies"] == {"debug": "^4.3.0"}
    assert manifest["optionalDependencies"] == {"fsevents": "^2"}
    assert json.loads((cache / "package-lock.json").read_text()) == lock

    old = json.loads(json.dumps(lock))  # old packages only have a sha1 integrity
    sha1 = base64.b64encode(hashlib.sha1(blobs[url_ms]).digest()).decode()
    old["packages"]["node_modules/ms"]["integrity"] = f"sha1-{sha1}"
    staging.stage_npm_lock(declared, json.dumps(old).encode(), tmp_path / "old")

    for change in (
        {"resolved": "https://example.org/ms.tgz"},
        {"integrity": sha512_integrity(b"other")},
        {"integrity": "sha1-abc"},
        {"integrity": "md5-abc"},
    ):
        bad = json.loads(json.dumps(lock))
        bad["packages"]["node_modules/ms"].update(change)
        with pytest.raises(ValueError):
            staging.stage_npm_lock(declared, json.dumps(bad).encode(), tmp_path / "x")


def test_pip_report_wheels_are_verified_and_staged(tmp_path, monkeypatch):
    wheel = b"rich wheel"
    url = "https://files.pythonhosted.org/packages/ab/rich-13.9.4-py3-none-any.whl"
    item = {
        "metadata": {"name": "rich"},
        "download_info": {
            "url": url,
            "archive_info": {"hashes": {"sha256": hashlib.sha256(wheel).hexdigest()}},
        },
    }
    monkeypatch.setattr(staging, "_get", lambda u, limit=0: wheel)
    report = json.dumps({"install": [item]}).encode()
    cache = staging.stage_pip_report(report, tmp_path / "d")
    assert (cache / "rich-13.9.4-py3-none-any.whl").read_bytes() == wheel

    item["download_info"]["archive_info"]["hashes"]["sha256"] = "0" * 64
    with pytest.raises(ValueError):
        staging.stage_pip_report(
            json.dumps({"install": [item]}).encode(), tmp_path / "x"
        )
    item["download_info"]["url"] = "https://example.org/rich-13.9.4-py3-none-any.whl"
    with pytest.raises(ValueError):
        staging.stage_pip_report(
            json.dumps({"install": [item]}).encode(), tmp_path / "y"
        )


def test_broken_registry_responses_are_os_errors(monkeypatch):
    class Opener:
        def open(self, *args, **kwargs):
            raise http.client.IncompleteRead(b"partial")

    monkeypatch.setattr(staging.urllib.request, "build_opener", lambda *_: Opener())
    with pytest.raises(OSError, match="registry"):
        staging._get("https://registry.npmjs.org/debug")


def test_registry_body_is_returned(monkeypatch):
    class Response(io.BytesIO):
        headers: ClassVar[dict] = {}

        def geturl(self):
            return "https://registry.npmjs.org/debug"

    class Opener:
        def open(self, *args, **kwargs):
            return Response(b"packument")

    monkeypatch.setattr(staging.urllib.request, "build_opener", lambda *_: Opener())
    assert staging._get("https://registry.npmjs.org/debug") == b"packument"


def test_npm_lockfile_skips_optional_packages_for_other_platforms(
    tmp_path, monkeypatch
):
    """`--package-lock-only` lists every platform's optional binaries; npm skips the
    ones that can't run on linux/arm64 offline, so they are never downloaded."""
    base = "https://registry.npmjs.org"
    kept = {
        f"{base}/@esbuild/linux-arm64/-/linux-arm64-0.24.0.tgz": {
            "os": ["linux"],
            "cpu": ["arm64"],
        },
        f"{base}/not-windows/-/not-windows-1.0.0.tgz": {"os": ["!win32"]},
        f"{base}/glibc-only/-/glibc-only-1.0.0.tgz": {"libc": ["glibc"]},
        f"{base}/esbuild/-/esbuild-0.24.0.tgz": {},
    }
    skipped = {
        f"{base}/@esbuild/darwin-x64/-/darwin-x64-0.24.0.tgz": {
            "os": ["darwin"],
            "cpu": ["x64"],
        },
        f"{base}/@esbuild/linux-x64/-/linux-x64-0.24.0.tgz": {
            "os": ["linux"],
            "cpu": ["x64"],
        },
        f"{base}/no-linux/-/no-linux-1.0.0.tgz": {"os": ["!linux"]},
        f"{base}/musl-only/-/musl-only-1.0.0.tgz": {"libc": ["musl"]},
    }
    blobs = {url: url.encode() for url in kept}
    packages: dict = {"": {"dependencies": {"esbuild": "^0.24.0"}}}
    for url, platform in {**kept, **skipped}.items():
        packages[f"node_modules/{url.split('/-/')[0].removeprefix(base + '/')}"] = {
            "resolved": url,
            "integrity": sha512_integrity(url.encode()),
            **({"optional": True} if platform else {}),
            **platform,
        }
    # More packages than the limit, but only the ones for this platform count.
    monkeypatch.setattr(staging, "MAX_RESOLVED", len(kept))
    monkeypatch.setattr(staging, "_get", lambda url, limit=0: blobs[url])
    declared = [
        {"ecosystem": "npm", "name": "esbuild", "spec": "^0.24.0", "optional": False}
    ]
    lock = json.dumps({"lockfileVersion": 3, "packages": packages}).encode()
    cache = staging.stage_npm_lock(declared, lock, tmp_path / "d")
    assert sorted(p.read_bytes() for p in cache.glob("*.tgz")) == sorted(blobs.values())

    # A required package for another platform is still fetched: npm would refuse it.
    required = json.loads(lock)
    del required["packages"]["node_modules/@esbuild/darwin-x64"]["optional"]
    monkeypatch.setattr(staging, "MAX_RESOLVED", len(kept) + 1)
    with pytest.raises(KeyError):
        staging.stage_npm_lock(declared, json.dumps(required).encode(), tmp_path / "r")
