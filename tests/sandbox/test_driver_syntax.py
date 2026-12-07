"""The image runs the driver and hooks on its own Python 3.12, not the host's."""

import shutil
import subprocess
from pathlib import Path

import pytest

from doubleagent.sandbox import runner

IMAGE = Path(runner.__file__).with_name("image")


def test_image_code_compiles_on_python_3_12():
    python = shutil.which("python3.12")
    if python is None and shutil.which("uv"):
        found = subprocess.run(
            ["uv", "python", "find", "3.12"],
            capture_output=True,
            text=True,
            check=False,
        )
        python = found.stdout.strip() or None
    if python is None:
        pytest.skip("no Python 3.12 here")
    files = [*IMAGE.rglob("*.py"), IMAGE / "driver" / "da-run"]
    code = "import sys\nfor f in sys.argv[1:]: compile(open(f).read(), f, 'exec')"
    result = subprocess.run(
        [python, "-c", code, *map(str, files)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
