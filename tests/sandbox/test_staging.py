"""Registry staging accepts only pinned packages and verified artifacts."""

import hashlib
import json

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
        [{"ecosystem": "pypi", "name": "colorama", "version": "0.4.6"}], cache
    )
    files = list(cache.rglob("*.whl"))
    assert len(files) == 1
    assert files[0].read_bytes() == wheel
    staging.stage_dependencies(
        [{"ecosystem": "pypi", "name": "colorama", "version": "0.4.6"}], cache
    )
    assert list(cache.rglob("*.whl")) == files


def test_staging_rejects_unpinned_or_untrusted_specs(tmp_path):
    for spec in (
        {"ecosystem": "npm", "name": "demo", "version": "latest"},
        {"ecosystem": "npm", "name": "demo", "version": "https://example.org/a.tgz"},
        {
            "ecosystem": "pypi",
            "name": "colorama",
            "version": "0.4.6",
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
