"""Fetch dependencies from the official registries, verified by their digests: exact
pins of dependency-free packages, or a full tree resolved by `resolve.py`."""

import base64
import hashlib
import http.client
import json
import os
import re
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

from doubleagent.sandbox import podman

MAX_METADATA = 2 * 1024 * 1024
MAX_PACKAGE = 64 * 1024 * 1024
_NPM_NAME = re.compile(r"(?:@[a-z0-9._-]+/)?[a-z0-9._-]+", re.IGNORECASE)
_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?")
_PY_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_PY_VERSION = re.compile(r"[0-9]+(?:\.[0-9]+){1,3}")
_ALLOWED_HOSTS = {"registry.npmjs.org", "pypi.org", "files.pythonhosted.org"}
# Version ranges, tags and markers only: no URL, path, git or alias characters (/ : @ #).
_NPM_SPEC = re.compile(r"[0-9A-Za-z.^~<>=|* +-]{0,64}")
_PY_SPEC = re.compile(r"[A-Za-z0-9._,<>=!~*+ ()\[\];'\"-]{0,200}")
MAX_DECLARED = 64
MAX_RESOLVED = 400  # packages in one resolved tree
MAX_RESOLVED_BYTES = 256 * 1024 * 1024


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
    try:
        with opener.open(request, timeout=20) as response:
            _check_url(response.geturl())
            length = response.headers.get("Content-Length")
            if length and int(length) > limit:
                raise ValueError("registry response exceeds size limit")
            body = response.read(limit + 1)
    except http.client.HTTPException as exc:  # e.g. a cut-off download
        raise OSError(f"broken registry response: {exc!r}") from exc
    if len(body) > limit:
        raise ValueError("registry response exceeds size limit")
    return body


def _npm_name(name: object) -> bool:
    return (
        isinstance(name, str)
        and bool(_NPM_NAME.fullmatch(name))
        and not any(part in {".", ".."} for part in name.split("/"))
    )


def check_declared(items: object) -> list[dict]:
    """Declared dependencies safe to hand to the online resolver: registry names with
    version ranges only, so it can fetch nothing but registry packages."""
    if not isinstance(items, list) or len(items) > MAX_DECLARED:
        raise ValueError("too many dependencies")
    for item in items:
        keys = {"ecosystem", "name", "spec"}
        if isinstance(item, dict) and item.get("ecosystem") == "npm":
            keys.add("optional")  # an optionalDependencies entry
        if not isinstance(item, dict) or set(item) != keys:
            raise ValueError("malformed dependency metadata")
        eco, name, spec = item["ecosystem"], item["name"], item["spec"]
        spec = spec if isinstance(spec, str) else "/"  # "/" never matches a spec
        if (
            eco == "npm"
            and _npm_name(name)
            and _NPM_SPEC.fullmatch(spec)
            and not spec.lstrip().startswith(".")  # npm reads that as a file path
            and isinstance(item["optional"], bool)
        ):
            continue
        if (
            eco == "pypi"
            and isinstance(name, str)
            and _PY_NAME.fullmatch(name)
            and _PY_SPEC.fullmatch(spec)
        ):
            continue
        raise ValueError("dependency is not a registry package with a version range")
    return items


def _exact_spec(item: dict) -> tuple[str, str, str]:
    (item,) = check_declared([item])
    eco, name, spec = item["ecosystem"], item["name"], item["spec"].strip()
    if eco == "npm" and _VERSION.fullmatch(spec):
        return eco, name, spec
    pin = re.fullmatch(r"==\s*(\S+)", spec)
    if eco == "pypi" and pin and _PY_VERSION.fullmatch(pin[1]):
        return eco, name, pin[1]
    raise ValueError("only pinned npm or PyPI registry packages are supported")


def npm_manifest(declared: list[dict]) -> dict:
    """The empty project the resolver locks and the sandbox installs the sample into."""
    npm = [d for d in declared if d["ecosystem"] == "npm"]
    return {
        "name": "da-app",
        "version": "0.0.0",
        "private": True,
        "dependencies": {d["name"]: d["spec"] for d in npm if not d["optional"]},
        # Still optional, so a platform-only package (e.g. fsevents) can be skipped.
        "optionalDependencies": {d["name"]: d["spec"] for d in npm if d["optional"]},
    }


def _download(url: str, host: str, total: int) -> tuple[bytes, int]:
    _check_url(url)
    if urllib.parse.urlparse(url).hostname != host:
        raise ValueError(f"resolved artifact is not on {host}")
    data = _get(url, MAX_PACKAGE)
    total += len(data)
    if total > MAX_RESOLVED_BYTES:
        raise ValueError("resolved dependencies exceed the size limit")
    return data, total


def stage_npm_lock(declared: list[dict], lock_bytes: bytes, cache: Path) -> Path:
    """Download every tarball in the resolver's lockfile, checked against its sha512,
    next to the project's package.json and the lockfile for an offline install."""
    lock = json.loads(lock_bytes)
    packages = lock.get("packages") if isinstance(lock, dict) else None
    if not isinstance(packages, dict) or "" not in packages:  # "" is the project
        raise ValueError("malformed lockfile")
    cache.mkdir(parents=True, exist_ok=True)
    total = fetched = 0
    for path, entry in packages.items():
        if not path:
            continue  # the project itself
        if not isinstance(entry, dict) or entry.get("link"):
            raise ValueError("unsupported lockfile entry")
        if entry.get("inBundle"):
            continue  # shipped inside its parent's tarball
        if entry.get("optional") and not _runs_here(entry):
            continue  # another platform's binary: npm skips it offline too
        fetched += 1
        if fetched > MAX_RESOLVED:
            raise ValueError("oversized lockfile")
        url = entry.get("resolved")
        # sha512, or sha1 for packages published before npm had sha512.
        hashes = dict(
            h.split("-", 1) for h in str(entry.get("integrity")).split() if "-" in h
        )
        algorithm = next((a for a in ("sha512", "sha1") if a in hashes), None)
        if not isinstance(url, str) or algorithm is None:
            raise ValueError("lockfile entry without a registry tarball and checksum")
        integrity = f"{algorithm}-{hashes[algorithm]}"
        data, total = _download(url, "registry.npmjs.org", total)
        digest = hashlib.new(algorithm, data).digest()
        if base64.b64encode(digest).decode() != hashes[algorithm]:
            raise ValueError("npm tarball integrity mismatch")
        key = hashlib.sha256(integrity.encode()).hexdigest()[:16]
        _cache_bytes(cache, f"npm-{key}.tgz", data)
    _cache_bytes(cache, "package.json", json.dumps(npm_manifest(declared)).encode())
    _cache_bytes(cache, "package-lock.json", lock_bytes)
    return cache


def _runs_here(entry: dict) -> bool:
    """Whether a lockfile entry's os/cpu/libc fields allow the sandbox's linux glibc on
    its chip (`podman.arch()`), by npm's rules: "!x" excludes x, otherwise the list
    must name it."""
    cpu = podman.NPM_CPU[podman.arch()]
    for field, here in (("os", "linux"), ("cpu", cpu), ("libc", "glibc")):
        allowed = entry.get(field)
        if isinstance(allowed, str):
            allowed = [allowed]
        if not isinstance(allowed, list) or not allowed:
            continue
        if f"!{here}" in allowed:
            return False
        if any(not str(a).startswith("!") for a in allowed) and here not in allowed:
            return False
    return True


def stage_pip_report(report_bytes: bytes, cache: Path) -> Path:
    """Download every wheel in pip's dry-run report, checked against its sha256."""
    report = json.loads(report_bytes)
    items = report.get("install") if isinstance(report, dict) else None
    if not isinstance(items, list) or len(items) > MAX_RESOLVED:
        raise ValueError("malformed or oversized pip report")
    cache.mkdir(parents=True, exist_ok=True)
    total = 0
    for item in items:
        info = item.get("download_info") if isinstance(item, dict) else None
        url = info.get("url") if isinstance(info, dict) else None
        archive = info.get("archive_info") if isinstance(info, dict) else None
        hashes = archive.get("hashes") if isinstance(archive, dict) else None
        digest = hashes.get("sha256") if isinstance(hashes, dict) else None
        filename = urllib.parse.unquote(str(url).rsplit("/", 1)[-1])
        if not (isinstance(url, str) and isinstance(digest, str)) or not (
            filename.endswith(".whl")
        ):
            raise ValueError("pip report entry without a wheel and its sha256")
        data, total = _download(url, "files.pythonhosted.org", total)
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError("PyPI wheel digest mismatch")
        _cache_bytes(cache, filename, data)
    return cache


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
        raise ValueError("too many dependencies to stage as exact pins")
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
