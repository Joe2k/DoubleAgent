"""Discover import names and console entry points in the installed distribution."""

import importlib
import importlib.metadata
import json
import os
import re
import subprocess
import sys
import traceback
from pathlib import Path


def top_level_modules(dist):
    names = (dist.read_text("top_level.txt") or "").splitlines()
    if names:
        return names
    return sorted(
        {
            p.parts[0].removesuffix(".py")
            for p in dist.files or ()
            if p.parts
            and (p.suffix == ".py")
            and p.parts[0].removesuffix(".py").isidentifier()
        }
    )


def import_all(dist):
    """Import each of the distribution's top-level modules; False if any failed."""
    ok = True
    for module in top_level_modules(dist):
        if module.isidentifier():
            try:
                importlib.import_module(module)
            except BaseException:  # noqa: BLE001  # any failure of the package under test
                traceback.print_exc()
                ok = False
    return ok


def main(phase, root, name):
    # Installed local projects have a direct_url.json referencing this run's /work.
    local = []
    for dist in importlib.metadata.distributions():
        direct = dist.read_text("direct_url.json")
        if direct and json.loads(direct).get("url", "").startswith("file:///work/"):
            local.append(dist)
    if not local and name:
        local = [importlib.metadata.distribution(name)]
    if not local:
        raise ValueError("no installed distribution for this artifact")
    code = 0  # the first failing console script's or import's exit code
    for dist in local:
        if phase == "import":
            if not import_all(dist):
                code = code or 1
                # The package did not import, so none of its dependencies ran either;
                # a payload can sit in one. Import each installed one.
                for requirement in dist.requires or ():
                    name = re.match(r"[A-Za-z0-9._-]+", requirement)
                    if not name or "extra ==" in requirement:
                        continue
                    try:
                        dependency = importlib.metadata.distribution(name[0])
                    except importlib.metadata.PackageNotFoundError:
                        continue
                    import_all(dependency)
        else:
            for entry in dist.entry_points:
                if (
                    entry.group == "console_scripts"
                    and Path(entry.name).name == entry.name
                ):
                    # One failing script must not stop the rest; the phase still fails.
                    try:
                        result = subprocess.run(
                            [str(Path(sys.executable).parent / entry.name), "--help"],
                            check=False,
                            cwd=root,
                            env=os.environ,
                        ).returncode
                    except OSError:  # e.g. an earlier script deleted this one
                        result = 126
                    code = code or result
    return code


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
