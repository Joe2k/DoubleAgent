"""Fetch a deliberately narrow set of pinned dependencies from official registries."""

import base64
import hashlib
import json
import os
import re
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

MAX_METADATA = 2 * 1024 * 1024
MAX_PACKAGE = 64 * 1024 * 1024
_NPM_NAME = re.compile(r"(?:@[a-z0-9._-]+/)?[a-z0-9._-]+", re.IGNORECASE)
_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?")
_PY_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_PY_VERSION = re.compile(r"[0-9]+(?:\.[0-9]+){1,3}")
_ALLOWED_HOSTS = {"registry.npmjs.org", "pypi.org", "files.pythonhosted.org"}


class _AllowedRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _check_url(url: str) -> None:
    parsed = urllib.parse.urlparse(url)
    if (
        parsed.scheme != "https"
        or parsed.hostname not in _ALLOWED_HOSTS
        or parsed.port not in (None, 443)
    ):
        raise ValueError(
            "registry returned a URL outside the official registry allowlist"
        )


def _get(url: str, limit: int = MAX_METADATA) -> bytes:
    _check_url(url)
    opener = urllib.request.build_opener(_AllowedRedirect())
    request = urllib.request.Request(
        url, headers={"User-Agent": "DoubleAgent-stager/1"}
    )
    with opener.open(request, timeout=20) as response:
        _check_url(response.geturl())
        length = response.headers.get("Content-Length")
        if length and int(length) > limit:
            raise ValueError("registry response exceeds size limit")
        body = response.read(limit + 1)
        if len(body) > limit:
            raise ValueError("registry response exceeds size limit")
        return body


def _exact_spec(item: dict) -> tuple[str, str, str]:
    if not isinstance(item, dict) or set(item) != {"ecosystem", "name", "version"}:
        raise ValueError("malformed dependency metadata")
    eco, name, version = item["ecosystem"], item["name"], item["version"]
    if (
        eco == "npm"
        and isinstance(name, str)
        and _NPM_NAME.fullmatch(name)
        and not any(part in {".", ".."} for part in name.split("/"))
        and isinstance(version, str)
        and _VERSION.fullmatch(version)
    ):
        return eco, name, version
    if (
        eco == "pypi"
        and isinstance(name, str)
        and _PY_NAME.fullmatch(name)
        and isinstance(version, str)
        and _PY_VERSION.fullmatch(version)
    ):
        return eco, name, version
    raise ValueError("only pinned npm or PyPI registry packages are supported")


def _cache_bytes(cache: Path, filename: str, data: bytes) -> None:
    if not re.fullmatch(r"[A-Za-z0-9_.!+-]+", filename) or filename in {".", ".."}:
        raise ValueError("invalid registry artifact filename")
    with tempfile.NamedTemporaryFile(dir=cache, delete=False) as stream:
        tmp = Path(stream.name)
        try:
            stream.write(data)
            stream.close()
            os.replace(tmp, cache / filename)
        finally:
            tmp.unlink(missing_ok=True)


def stage_dependencies(metadata: list[dict], cache: Path) -> Path:
    """Download exact package archives; reject packages with unstaged dependencies."""
    if len(metadata) > 32:
        raise ValueError("too many dependencies")
    validated = [_exact_spec(item) for item in metadata]
    seen = {(eco, name.lower()) for eco, name, _ in validated}
    if len(seen) != len(validated):
        raise ValueError("duplicate dependency")
    cache.mkdir(parents=True, exist_ok=True)
    for eco, name, version in validated:
        key = hashlib.sha256(f"{name}@{version}".encode()).hexdigest()[:16]
        if eco == "npm":
            url_name = urllib.parse.quote(name, safe="@")
            manifest = json.loads(
                _get(f"https://registry.npmjs.org/{url_name}/{version}").decode()
            )
            if (
                manifest.get("version") != version
                or manifest.get("dependencies")
                or manifest.get("optionalDependencies")
            ):
                raise ValueError(
                    "npm package has dependencies that are not explicitly pinned"
                )
            dist = manifest.get("dist", {})
            tarball = dist.get("tarball", "")
            _check_url(tarball)
            if urllib.parse.urlparse(tarball).hostname != "registry.npmjs.org":
                raise ValueError("npm tarball host is not the official registry")
            data = _get(tarball, MAX_PACKAGE)
            integrity = dist.get("integrity", "")
            if (
                not integrity.startswith("sha512-")
                or base64.b64encode(hashlib.sha512(data).digest()).decode()
                != integrity[7:]
            ):
                raise ValueError("npm tarball integrity mismatch")
            _cache_bytes(cache, f"npm-{key}.tgz", data)
        else:
            project = re.sub(r"[-_.]+", "-", name).lower()
            metadata_json = json.loads(
                _get(f"https://pypi.org/pypi/{project}/{version}/json").decode()
            )
            if metadata_json.get("info", {}).get("version") != version:
                raise ValueError("PyPI version mismatch")
            files = [
                f
                for f in metadata_json.get("urls", [])
                if f.get("filename", "").endswith("py3-none-any.whl")
            ]
            if len(files) != 1 or metadata_json.get("info", {}).get("requires_dist"):
                raise ValueError(
                    "PyPI package must have one universal wheel and no unstaged dependencies"
                )
            record = files[0]
            url = record.get("url", "")
            _check_url(url)
            if urllib.parse.urlparse(url).hostname != "files.pythonhosted.org":
                raise ValueError("PyPI artifact host is not the official file registry")
            data = _get(url, MAX_PACKAGE)
            if hashlib.sha256(data).hexdigest() != record.get("digests", {}).get(
                "sha256"
            ):
                raise ValueError("PyPI wheel digest mismatch")
            _cache_bytes(cache, record["filename"], data)
    return cache
