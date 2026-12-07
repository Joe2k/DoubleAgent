"""Discover import names and console entry points in the installed distribution."""

import importlib
import importlib.metadata
import json
import os
import subprocess
import sys
from pathlib import Path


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
    code = 0  # the first failing console script's exit code
    for dist in local:
        if phase == "import":
            names = (dist.read_text("top_level.txt") or "").splitlines()
            if not names:
                names = sorted(
                    {
                        p.parts[0].removesuffix(".py")
                        for p in dist.files or ()
                        if p.parts
                        and (p.suffix == ".py")
                        and p.parts[0].removesuffix(".py").isidentifier()
                    }
                )
            for module in names:
                if module.isidentifier():
                    importlib.import_module(module)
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
