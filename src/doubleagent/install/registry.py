"""Turn a package spec like npm:axios@1.7.9 into a Sample downloaded from its public registry."""

import base64
import hashlib
import json
import os
import re
import tempfile
import urllib.error
import urllib.parse
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from doubleagent.eval.builders import NPM_REGISTRY, PYPI, BuildError, Get, http_get
from doubleagent.sandbox.arch import PIP_PLATFORM, arch
from doubleagent.schemas import Sample

SPEC_HELP = "Write a package as npm:<name>[@version] or pypi:<name>[==version], for example npm:axios@1.7.9"

_PYPI_SPEC = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?(.*)")
_PLAIN_VERSION = re.compile(r"[\w.!+-]+")
_NPM_PIN = re.compile(r"\d+\.\d+\.\d+(-[\w.-]+)?")
_NPM_RANGE = re.compile(r"([\^~])(\d+)\.(\d+)\.(\d+)")
# 18, 18.x, 18.*, 18.2, 18.2.x: the highest release starting with those numbers.
_NPM_PARTIAL = re.compile(r"(\d+)(?:\.(\d+|[x*]))?(?:\.[x*])?")
_NPM_AT_LEAST = re.compile(r">=\s*(\d+)\.(\d+)\.(\d+)")
_NPM_RELEASE = re.compile(r"(\d+)\.(\d+)\.(\d+)")
_LINUX_WHEEL_ABI = re.compile(r"-(cp312-cp312|cp3\d+-abi3)-")
_PURE_WHEEL = re.compile(r"-(py3|py2\.py3)-none-any\.whl$")
_UNSAFE_NAME = re.compile(r"[^A-Za-z0-9._@+-]")

Triple = tuple[int, int, int]
# The versions a range allows: from the first triple up to, not including, the second.
# None as the second means no upper bound.
Bounds = tuple[Triple, Triple | None]


class NotFound(Exception):
    """The registry has no such package or version."""


class Unsupported(Exception):
    """The package cannot be checked; the message says why."""


@dataclass(frozen=True)
class PackageSpec:
    ecosystem: Literal["npm", "pypi"]
    name: str
    # What the user wrote: a pin, tag, range or specifier. None means the latest release.
    version: str | None


def parse_spec(text: str) -> PackageSpec:
    ecosystem, _, rest = text.partition(":")
    if ecosystem == "npm":
        return _parse_npm(rest)
    if ecosystem == "pypi":
        return _parse_pypi(rest)
    raise ValueError(f"unknown package spec {text!r}. {SPEC_HELP}")


def _parse_npm(text: str) -> PackageSpec:
    at = text.rfind("@")
    name, version = (text[:at], text[at + 1 :]) if at > 0 else (text, "")
    if not name:
        raise ValueError(f"npm package name is empty. {SPEC_HELP}")
    return PackageSpec("npm", name, version or None)


def _parse_pypi(text: str) -> PackageSpec:
    found = _PYPI_SPEC.fullmatch(text.strip())
    if not found:
        raise ValueError(f"PyPI package name is empty or invalid. {SPEC_HELP}")
    name, rest = found.groups()
    pin = rest.removeprefix("==")
    if _PLAIN_VERSION.fullmatch(pin):
        return PackageSpec("pypi", name, pin)
    return PackageSpec("pypi", name, rest or None)


def fetch(spec: PackageSpec, samples_dir: Path, get: Get = http_get) -> Sample:
    """Download the package's artifact, verify its registry digest and store it under samples_dir."""
    try:
        if spec.ecosystem == "npm":
            return _fetch_npm(spec, samples_dir, get)
        return _fetch_pypi(spec, samples_dir, get)
    except urllib.error.HTTPError as error:
        if error.code != 404:
            raise
        registry = "npm" if spec.ecosystem == "npm" else "PyPI"
        raise NotFound(f"{spec.name} not found on {registry}") from error


def _fetch_npm(spec: PackageSpec, samples_dir: Path, get: Get) -> Sample:
    meta = json.loads(get(f"{NPM_REGISTRY}/{urllib.parse.quote(spec.name, safe='@/')}"))
    if "dist-tags" not in meta or "versions" not in meta:
        raise NotFound(f"{spec.name} has no published versions on npm (unpublished?)")
    version = _checked_version(spec.name, _npm_version(spec, meta))
    if version not in meta["versions"]:
        raise NotFound(f"{spec.name}@{version} not found on npm")
    dist = meta["versions"][version]["dist"]
    if "integrity" not in dist:
        raise Unsupported(f"{spec.name}@{version} has no sha512 integrity to verify")
    data = get(dist["tarball"])
    algorithm, _, expected = dist["integrity"].partition("-")
    digest = base64.b64encode(hashlib.sha512(data).digest()).decode()
    if algorithm != "sha512" or digest != expected:
        raise BuildError(f"{spec.name}@{version}: tarball does not match its integrity")
    return _store_sample(spec, version, ".tgz", data, samples_dir)


def _npm_version(spec: PackageSpec, meta: dict) -> str:
    wanted = spec.version
    tags = meta["dist-tags"]
    if wanted is None:
        if "latest" not in tags:
            raise Unsupported(
                f"{spec.name} has no latest version on npm: pin a version to check it"
            )
        return tags["latest"]
    if _NPM_PIN.fullmatch(wanted):
        return wanted
    bounds = _npm_range_bounds(wanted)
    if bounds:
        return _highest_npm_match(spec.name, wanted, bounds, meta["versions"])
    if wanted in tags:
        return tags[wanted]
    raise Unsupported(
        f"{spec.name}@{wanted} is not a version, tag or simple range: pin a version to check it"
    )


def _npm_range_bounds(wanted: str) -> Bounds | None:
    """The bounds of ^1.2.3, ~1.2.3, 1, 1.x, 1.2, 1.2.x or >=1.2.3; None for anything else."""
    caret_or_tilde = _NPM_RANGE.fullmatch(wanted)
    if caret_or_tilde:
        operator, *numbers = caret_or_tilde.groups()
        return _caret_or_tilde_bounds(operator, _triple(numbers))
    partial = _NPM_PARTIAL.fullmatch(wanted)
    if partial:
        major, minor = partial.groups()
        if minor is None or not minor.isdigit():
            return (int(major), 0, 0), (int(major) + 1, 0, 0)
        return (int(major), int(minor), 0), (int(major), int(minor) + 1, 0)
    at_least = _NPM_AT_LEAST.fullmatch(wanted)
    if at_least:
        return _triple(at_least.groups()), None
    return None


def _caret_or_tilde_bounds(operator: str, lowest: Triple) -> Bounds:
    major, minor, patch = lowest
    if operator == "~":
        return lowest, (major, minor + 1, 0)
    if major > 0:
        return lowest, (major + 1, 0, 0)
    if minor > 0:
        return lowest, (0, minor + 1, 0)
    return lowest, (0, 0, patch + 1)


def _triple(numbers: Sequence[str]) -> Triple:
    major, minor, patch = (int(n) for n in numbers)
    return major, minor, patch


def _highest_npm_match(name: str, wanted: str, bounds: Bounds, versions: dict) -> str:
    lowest, below = bounds
    matches = {
        triple: version
        for version in versions
        if (triple := _release_triple(version))
        and lowest <= triple
        and (below is None or triple < below)
    }
    if not matches:
        raise Unsupported(
            f"no published version of {name} matches {wanted}: pin a version to check it"
        )
    return matches[max(matches)]


def _release_triple(version: str) -> Triple | None:
    """(major, minor, patch) of a plain release, None for a prerelease."""
    found = _NPM_RELEASE.fullmatch(version)
    return _triple(found.groups()) if found else None


def _fetch_pypi(spec: PackageSpec, samples_dir: Path, get: Get) -> Sample:
    meta = json.loads(get(f"{PYPI}/{spec.name}/json"))
    version = _checked_version(spec.name, _pypi_version(spec, meta))
    if version not in meta["releases"]:
        raise NotFound(f"{spec.name} {version} not found on PyPI")
    chosen = _pick_pypi_file(spec.name, version, meta["releases"][version])
    data = get(chosen["url"])
    if hashlib.sha256(data).hexdigest() != chosen["digests"]["sha256"]:
        raise BuildError(f"{chosen['filename']}: does not match PyPI's sha256")
    return _store_sample(
        spec, version, _extension(chosen["filename"]), data, samples_dir
    )


def _pypi_version(spec: PackageSpec, meta: dict) -> str:
    wanted = spec.version
    if wanted is None:
        return meta["info"]["version"]
    releases = _parsed_releases(meta["releases"])
    if _PLAIN_VERSION.fullmatch(wanted):
        return _release_key(releases, wanted)
    try:
        allowed = SpecifierSet(wanted)
    except InvalidSpecifier as error:
        raise Unsupported(
            f"{spec.name}{wanted} is not a version specifier: pin a version to check it"
        ) from error
    matches = [v for v in releases if not v.is_prerelease and v in allowed]
    if not matches:
        raise Unsupported(f"no release of {spec.name} satisfies {wanted}")
    return releases[max(matches)]


def _release_key(releases: dict[Version, str], wanted: str) -> str:
    """The registry's own key for the release equal to wanted (1.0.0 finds 1.0)."""
    try:
        return releases.get(Version(wanted), wanted)
    except InvalidVersion:
        return wanted


def _parsed_releases(releases: dict) -> dict[Version, str]:
    parsed = {}
    for text in releases:
        try:
            parsed[Version(text)] = text
        except InvalidVersion:
            continue
    return parsed


def _checked_version(name: str, version: str) -> str:
    """Registry data is untrusted: the version ends up in a file name."""
    if not _PLAIN_VERSION.fullmatch(version):
        raise Unsupported(
            f"{name}: the registry returned an unusable version {version!r}"
        )
    return version


def _pick_pypi_file(name: str, version: str, files: list[dict]) -> dict:
    """A pure-Python wheel, else a Linux wheel for the sandbox's chip, else the source package."""
    by_name = sorted(
        (f for f in files if not f.get("yanked")), key=lambda f: f["filename"]
    )
    platform = PIP_PLATFORM[arch()]
    for wanted in (_is_pure_wheel, lambda f: _is_linux_wheel(f, platform), _is_sdist):
        for candidate in by_name:
            if wanted(candidate["filename"]):
                return candidate
    raise Unsupported(f"{name} {version} has no Linux wheel or source package to check")


def _is_pure_wheel(filename: str) -> bool:
    return _PURE_WHEEL.search(filename) is not None


def _is_linux_wheel(filename: str, platform: str) -> bool:
    return (
        filename.endswith(".whl")
        and ("manylinux" in filename or "musllinux" in filename)
        and f"_{platform}" in filename
        and _LINUX_WHEEL_ABI.search(filename) is not None
    )


def _is_sdist(filename: str) -> bool:
    return filename.endswith(".tar.gz")


def _extension(filename: str) -> str:
    return ".tar.gz" if _is_sdist(filename) else ".whl"


def safe_file_name(name: str) -> str:
    return _UNSAFE_NAME.sub("_", name)


def _write_atomically(path: Path, data: bytes) -> None:
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temporary:
        try:
            temporary.write(data)
            temporary.flush()
            # NamedTemporaryFile makes the file 0600; the sandbox has to read it.
            os.chmod(temporary.name, 0o644)
            os.replace(temporary.name, path)
        except OSError:
            os.unlink(temporary.name)
            raise


def _store_sample(
    spec: PackageSpec, version: str, extension: str, data: bytes, samples_dir: Path
) -> Sample:
    sample_id = (
        f"{spec.ecosystem}/{safe_file_name(spec.name)}-{safe_file_name(version)}"
    )
    artifact = sample_id + extension
    path = samples_dir / artifact
    path.parent.mkdir(parents=True, exist_ok=True)
    _write_atomically(path, data)
    return Sample(
        id=sample_id,
        ecosystem=spec.ecosystem,
        name=spec.name,
        version=version,
        label="Safe",  # placeholder: the install check never shows it
        dataset="registry",
        artifact=artifact,
        sha256=hashlib.sha256(data).hexdigest(),
        language="js" if spec.ecosystem == "npm" else "python",
    )
