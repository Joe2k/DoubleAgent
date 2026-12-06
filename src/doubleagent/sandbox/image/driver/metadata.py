"""Extract a narrow, data-only dependency manifest inside the isolated image."""

import json
import os
import re
import sys
import tomllib
from email.parser import Parser
from pathlib import Path

sys.path.insert(0, "/da/driver")
from archive import prepare

root = prepare(
    Path("/input/artifact"),
    Path("/tmp/metadata"),
    os.environ.get("DA_PASSWORD") or None,
)
deps = []
if sys.argv[2] == "js":
    manifest = json.loads((root / "package.json").read_text())
    for field in ("dependencies", "optionalDependencies"):
        for name, version in manifest.get(field, {}).items():
            if not re.fullmatch(
                r"(?:@[a-z0-9._-]+/)?[a-z0-9._-]+", name, re.IGNORECASE
            ):
                raise ValueError("unsupported npm dependency name")
            if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?", version):
                raise ValueError("only exact npm versions can be staged")
            deps.append({"ecosystem": "npm", "name": name, "version": version})
else:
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
    for record in root.glob("*.dist-info/METADATA"):
        if record.stat().st_size > 262144:
            raise ValueError("wheel metadata too large")
        requirements.update(
            Parser().parsestr(record.read_text()).get_all("Requires-Dist") or []
        )
    for line in sorted(requirements):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = re.fullmatch(
            r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*==\s*([0-9]+(?:\.[0-9]+){1,3})", line
        )
        if not match:
            raise ValueError("only exact PyPI pins can be staged")
        deps.append({"ecosystem": "pypi", "name": match[1], "version": match[2]})
if len(deps) > 32 or len({(d["ecosystem"], d["name"].lower()) for d in deps}) != len(
    deps
):
    raise ValueError("dependency manifest exceeds limits or has duplicates")
Path("/out/dependencies.json").write_text(json.dumps(deps, sort_keys=True))
