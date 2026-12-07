"""Extract a narrow, data-only dependency manifest inside the isolated image.

Lists every declared dependency as {ecosystem, name, spec}; the host validates the
specs and decides what it can stage (exact pins, or the full resolved tree).
"""

import json
import os
import re
import sys
import tomllib
from email.parser import Parser
from pathlib import Path

_PY_NAME = re.compile(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)(.*)")


def declared(root, language):
    if language == "js":
        manifest = json.loads((root / "package.json").read_text())
        found = {}
        # npm installs required peers too (e.g. a plugin's host package).
        meta = manifest.get("peerDependenciesMeta") or {}
        for name, spec in (manifest.get("peerDependencies") or {}).items():
            if not (isinstance(meta.get(name), dict) and meta[name].get("optional")):
                found[name] = (spec, False)
        for field in ("dependencies", "optionalDependencies"):
            for name, spec in (manifest.get(field) or {}).items():
                found[name] = (spec, field == "optionalDependencies")
        return [
            {"ecosystem": "npm", "name": name, "spec": spec, "optional": optional}
            for name, (spec, optional) in sorted(found.items())
        ]
    requirements = set()
    req = root / "requirements.txt"
    if req.is_file():
        if req.stat().st_size > 65536:
            raise ValueError("requirements file too large")
        requirements.update(req.read_text().splitlines())
    project = root / "pyproject.toml"
    if project.is_file():
        if project.stat().st_size > 65536:
            raise ValueError("project metadata too large")
        requirements.update(
            tomllib.loads(project.read_text())
            .get("project", {})
            .get("dependencies", [])
        )
    # Old sdists declare deps in setup.py; the sdist ships them as metadata.
    for requires in root.glob("*.egg-info/requires.txt"):
        if requires.stat().st_size > 65536:
            raise ValueError("requirements file too large")
        # `[extra]` sections are optional; `[:marker]` ones apply to every install.
        section = ""
        for line in requires.read_text().splitlines():
            if line.startswith("["):
                section = line.strip().strip("[]")
            elif not section:
                requirements.add(line)
            elif section.startswith(":") and line.strip():
                requirements.add(f"{line.strip()}; {section[1:]}")
    for record in [*root.glob("*.dist-info/METADATA"), root / "PKG-INFO"]:
        if not record.is_file():
            continue
        if record.stat().st_size > 262144:
            raise ValueError("wheel metadata too large")
        requirements.update(
            Parser().parsestr(record.read_text()).get_all("Requires-Dist") or []
        )
    found = set()
    for line in requirements:
        line = re.split(r"\s#", line)[0].strip()
        if not line or line.startswith(("#", "-")):  # comments, pip options
            continue
        match = _PY_NAME.fullmatch(line)
        if not match:
            raise ValueError("unsupported PyPI requirement")
        # Spaces in the version part carry no meaning; drop them so a requirement
        # listed in two files with different spacing is one dependency.
        version, semicolon, marker = match[2].partition(";")
        spec = re.sub(r"\s+", "", version) + (
            f"; {marker.strip()}" if semicolon else ""
        )
        found.add((match[1], spec))
    return [
        {"ecosystem": "pypi", "name": name, "spec": spec}
        for name, spec in sorted(found, key=lambda item: (item[0].lower(), item[1]))
    ]


if __name__ == "__main__":
    sys.path.insert(0, "/da/driver")
    from archive import prepare

    root = prepare(
        Path("/input/artifact"),
        Path("/tmp/metadata"),
        os.environ.get("DA_PASSWORD") or None,
    )
    deps = declared(root, sys.argv[2])
    if len(deps) > 64:
        raise ValueError("too many dependencies")
    Path("/out/dependencies.json").write_text(json.dumps(deps, sort_keys=True))
