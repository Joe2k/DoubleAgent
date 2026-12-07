"""Resolve the host's dependency request online, without running any package code.

Gets no sample: npm locks a project made from the host's manifest with scripts off,
pip only dry-runs with wheels (building an sdist would run its code). The host then
downloads what this lists and checks every digest.

A registry package can itself depend on a URL or a git repo, so every request goes to
a proxy that isn't there, except for the registries: nothing else is reached. Git is
off too (it isn't in the image either).
"""

import json
import os
import subprocess
import sys
from pathlib import Path

output = sys.argv[1]
request = json.loads(os.environ["DA_RESOLVE"])
NOWHERE = "http://127.0.0.1:9"  # nothing listens there
env = os.environ | {
    "HTTP_PROXY": NOWHERE,
    "HTTPS_PROXY": NOWHERE,
    "NO_PROXY": "registry.npmjs.org,pypi.org,files.pythonhosted.org",
}
if output == "package-lock.json":
    project = Path("/tmp/resolve")
    project.mkdir()
    (project / "package.json").write_text(json.dumps(request))
    code = subprocess.run(
        [
            "npm",
            "install",
            "--package-lock-only",
            "--ignore-scripts",
            "--no-audit",
            "--no-fund",
            "--legacy-peer-deps",  # as the sandbox's install, so the trees match
            "--cache",
            "/tmp/npm-cache",
            "--git=/bin/false",
        ],
        cwd=project,
        env=env,
        check=False,
    ).returncode
    if code:
        sys.exit(code)  # npm's own error, not a Python traceback, reaches the host
    Path("/out", output).write_bytes((project / output).read_bytes())
else:
    code = subprocess.run(
        [
            "/opt/venv/bin/python",
            "-m",
            "pip",
            "install",
            "--dry-run",
            "--ignore-installed",
            "--only-binary=:all:",
            "--no-cache-dir",
            "--quiet",
            "--report",
            f"/out/{output}",
            "--",  # requirements only from here on, never options
            *request,
        ],
        env=env,
        check=False,
    ).returncode
    sys.exit(code)  # pip's own error, not a Python traceback, reaches the host
