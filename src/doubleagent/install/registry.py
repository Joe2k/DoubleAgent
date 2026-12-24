"""Turn a package spec like npm:axios@1.7.9 into a Sample downloaded from its public registry."""

import base64
import hashlib
import json
import re
import urllib.error
import urllib.parse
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
_NPM_RELEASE = re.compile(r"(\d+)\.(\d+)\.(\d+)")
_LINUX_WHEEL_ABI = re.compile(r"-(cp312-cp312|cp3\d+-abi3)-")
_UNSAFE_NAME = re.compile(r"[^A-Za-z0-9._@+-]")

Triple = tuple[int, int, int]


class NotFound(Exception):
    """The registry has no such package or version."""


class Unsupported(Exception):
    """The package cannot be checked; the message says why."""


@dataclass(frozen=True)
class PackageSpec:
    ecosystem: Literal["npm", "pypi"]
    name: str
    version: (
        str | None
    )  # the text the user gave: a pin, tag, range or specifier; None = latest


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
    version = _npm_version(spec, meta)
    if version not in meta["versions"]:
        raise NotFound(f"{spec.name}@{version} not found on npm")
    dist = meta["versions"][version]["dist"]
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
        return tags["latest"]
    if _NPM_PIN.fullmatch(wanted):
        return wanted
    simple_range = _NPM_RANGE.fullmatch(wanted)
    if simple_range:
        return _highest_npm_match(spec.name, wanted, simple_range, meta["versions"])
    if wanted in tags:
        return tags[wanted]
    raise Unsupported(
        f"{spec.name}@{wanted} is not a version, tag, ^ or ~ range: pin a version to check it"
    )


def _highest_npm_match(
    name: str, wanted: str, parts: re.Match[str], versions: dict
) -> str:
    operator, *numbers = parts.groups()
    major, minor, patch = (int(n) for n in numbers)
    lowest = (major, minor, patch)
    if operator == "~":
        below = (major, minor + 1, 0)
    elif major > 0:
        below = (major + 1, 0, 0)
    elif minor > 0:
        below = (0, minor + 1, 0)
    else:
        below = (0, 0, patch + 1)
    matches = {
        triple: version
        for version in versions
        if (triple := _release_triple(version)) and lowest <= triple < below
    }
    if not matches:
        raise Unsupported(
            f"no published version of {name} matches {wanted}: pin a version to check it"
        )
    return matches[max(matches)]


def _release_triple(version: str) -> Triple | None:
    """(major, minor, patch) of a plain release, None for a prerelease."""
    found = _NPM_RELEASE.fullmatch(version)
    if not found:
        return None
    major, minor, patch = (int(n) for n in found.groups())
    return major, minor, patch


def _fetch_pypi(spec: PackageSpec, samples_dir: Path, get: Get) -> Sample:
    meta = json.loads(get(f"{PYPI}/{spec.name}/json"))
    version = _pypi_version(spec, meta)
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
    if _PLAIN_VERSION.fullmatch(wanted):
        return wanted
    try:
        allowed = SpecifierSet(wanted)
    except InvalidSpecifier as error:
        raise Unsupported(
            f"{spec.name}{wanted} is not a version specifier: pin a version to check it"
        ) from error
    matches = [
        v
        for v in _parsed_releases(meta["releases"])
        if not v.is_prerelease and v in allowed
    ]
    if not matches:
        raise Unsupported(f"no release of {spec.name} satisfies {wanted}")
    return str(max(matches))


def _parsed_releases(releases: dict) -> list[Version]:
    parsed = []
    for text in releases:
        try:
            parsed.append(Version(text))
        except InvalidVersion:
            continue
    return parsed


def _pick_pypi_file(name: str, version: str, files: list[dict]) -> dict:
    """A pure-Python wheel, else a Linux wheel for the sandbox's chip, else the source package."""
    by_name = sorted(files, key=lambda f: f["filename"])
    platform = PIP_PLATFORM[arch()]
    for wanted in (_is_pure_wheel, lambda f: _is_linux_wheel(f, platform), _is_sdist):
        for candidate in by_name:
            if wanted(candidate["filename"]):
                return candidate
    raise Unsupported(f"{name} {version} has no Linux wheel or source package to check")


def _is_pure_wheel(filename: str) -> bool:
    return filename.endswith("-none-any.whl")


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


def _safe(name: str) -> str:
    return _UNSAFE_NAME.sub("_", name)


def _store_sample(
    spec: PackageSpec, version: str, extension: str, data: bytes, samples_dir: Path
) -> Sample:
    sample_id = f"{spec.ecosystem}/{_safe(spec.name)}-{version}"
    artifact = sample_id + extension
    path = samples_dir / artifact
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_bytes(data)
    temporary.replace(path)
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
