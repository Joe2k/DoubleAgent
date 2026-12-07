"""Static features of an unpacked sample, for selection. Never imports or runs it.

This module runs inside the inspection container (Python 3.12, stdlib only), so it
imports nothing from doubleagent and avoids 3.13+ syntax. `select.inspect` sends its
source to the container; tests call `features()` directly on harmless directories.
"""

import ast
import json
import re
import tomllib
from pathlib import Path

MAX_FILES = 500  # paths listed in the result; counting continues past this
MAX_SCAN_BYTES = 2 * 1024 * 1024  # per file, for text markers and ELF headers

NPM_INSTALL_HOOKS = ("preinstall", "install", "postinstall")
X86_MACHINES = (0x03, 0x3E)  # EM_386, EM_X86_64
TEXT_SUFFIXES = (".js", ".cjs", ".mjs", ".ts", ".py", ".sh", ".json", ".toml", ".cfg")

# Signs the payload needs Windows. Counted only when no Linux sign is present.
WINDOWS_MARKERS = re.compile(
    r"powershell|cmd\.exe|\bwinreg\b|ctypes\.windll|\bAPPDATA\b|LOCALAPPDATA"
    r"|os\.name\s*==\s*['\"]nt['\"]|platform\.system\(\)\s*==\s*['\"]Windows['\"]"
    r"|process\.platform\s*===?\s*['\"]win32['\"]|\.(?:exe|bat|vbs|ps1)['\"]",
    re.IGNORECASE,
)
LINUX_MARKERS = re.compile(
    r"/etc/passwd|/bin/(?:ba)?sh|\.ssh/|\.bashrc|/tmp/|\blinux\b|os\.homedir|expanduser"
    r"|process\.env\.HOME|os\.environ\[['\"]HOME|curl |wget ",
    re.IGNORECASE,
)
# Conditions the sandbox cannot simulate: sandbox/VM detection, geolocation or
# public-IP lookups, and checks against a specific host or user name.
GATE_MARKERS = re.compile(
    r"/\.dockerenv|/proc/1/cgroup|hypervisor|\bvirtualbox\b|\bvmware\b"
    r"|ipinfo\.io|ip-api\.com|ipapi\.co|geoip|ifconfig\.me|api\.ipify"
    r"|(?:hostname|username|getuser|userInfo\(\)\.username)\(?\)?\s*[!=]==?\s*['\"]"
    r"|resolvedOptions\(\)\.timeZone",
    re.IGNORECASE,
)


def features(root: Path, ecosystem: str) -> dict:
    root = package_root(root, ecosystem)
    files = sorted(p for p in root.rglob("*") if p.is_file() and not p.is_symlink())
    rel = [p.relative_to(root).as_posix() for p in files]
    text = _texts(files)
    windows = bool(WINDOWS_MARKERS.search(text)) and not LINUX_MARKERS.search(text)
    result = {
        "has_install_hook": False,
        "has_import_code": False,
        "dep_count": 0,
        "has_x86_elf": any(_is_x86_elf(p) for p in files),
        "windows_only": windows,
        "gated_env": bool(GATE_MARKERS.search(text)),
        "files": rel[:MAX_FILES],
        "file_count": len(rel),
        "language": "js" if ecosystem == "npm" else "python",
    }
    if ecosystem == "npm":
        result.update(_npm(root))
    elif ecosystem == "pypi":
        result.update(_pypi(root, files))
    elif ecosystem == "skill":
        result.update(_skill(root))
    return result


MARKERS = {
    "npm": ("package.json",),
    "pypi": ("setup.py", "pyproject.toml", "PKG-INFO"),
    "skill": ("SKILL.md",),
}
SKIP_DIRS = ("node_modules", "__MACOSX", ".git")


def package_root(root: Path, ecosystem: str) -> Path:
    """The package inside DataDog's wrapper folders (`tmp/tmpXXXX/<name>/package/`).

    The shallowest folder holding the ecosystem's marker file; without one, descend
    through single-folder wrappers but never into a source folder or Python package.
    """
    markers = MARKERS.get(ecosystem, ())
    level = [root]
    for _ in range(8):
        for folder in level:
            if any((folder / m).is_file() for m in markers):
                return folder
        level = sorted(
            p
            for folder in level
            for p in folder.iterdir()
            if p.is_dir() and not p.is_symlink() and p.name not in SKIP_DIRS
        )
        if not level:
            break
    for _ in range(8):
        entries = [p for p in root.iterdir() if not _junk(p.name)]
        if (
            len(entries) != 1
            or not entries[0].is_dir()
            or entries[0].is_symlink()
            or entries[0].name in ("scripts", "src", "lib", "assets", "bin")
            or (entries[0] / "__init__.py").is_file()
        ):
            break
        root = entries[0]
    return root


def _junk(name: str) -> bool:
    return name in ("__MACOSX", ".DS_Store") or name.startswith("._")


def _npm(root: Path) -> dict:
    meta = _json(root / "package.json")
    scripts = meta.get("scripts")
    scripts = scripts if isinstance(scripts, dict) else {}
    deps = meta.get("dependencies")
    os_field = meta.get("os")
    main = meta.get("main")
    entry = root / (main if isinstance(main, str) else "index.js")
    if entry.is_dir():
        entry = entry / "index.js"
    elif not entry.suffix:
        entry = entry.with_suffix(".js")
    out = {
        "has_install_hook": any(scripts.get(h) for h in NPM_INSTALL_HOOKS),
        "has_import_code": entry.is_file() and entry.stat().st_size > 0,
        "dep_count": len(deps) if isinstance(deps, dict) else 0,
    }
    if isinstance(os_field, list) and os_field and set(os_field) <= {"win32"}:
        out["windows_only"] = True
    return out


def _pypi(root: Path, files: list[Path]) -> dict:
    setup = root / "setup.py"
    pth = any(p.suffix == ".pth" for p in files)  # runs at every interpreter start
    deps = _setup_requires(setup) if setup.is_file() else 0
    if deps == 0:
        deps = _pyproject_requires(root / "pyproject.toml") or _metadata_requires(root)
    return {
        # setup.py runs on install of an sdist.
        "has_install_hook": setup.is_file() or pth,
        "has_import_code": pth or any(_module_runs_code(p) for p in _top_modules(root)),
        "dep_count": deps,  # None: listed but not as a literal; selection skips it
    }


def _skill(root: Path) -> dict:
    scripts = [p for p in (root / "scripts").glob("*") if p.is_file()]
    js = sum(p.suffix in (".js", ".mjs", ".cjs") for p in scripts)
    return {
        "has_import_code": bool(scripts),
        "language": "js" if js * 2 > len(scripts) else "python",
    }


def _top_modules(root: Path) -> list[Path]:
    """Files that run on `import <name>`: top-level packages' __init__ and modules."""
    out = []
    for path in sorted(root.iterdir()):
        if path.is_dir() and (path / "__init__.py").is_file():
            out.append(path / "__init__.py")
        elif path.suffix == ".py" and path.name not in ("setup.py", "conftest.py"):
            out.append(path)
    return out


def _module_runs_code(path: Path) -> bool:
    """True if a module calls anything at import time, outside defs and imports."""
    tree = _parse(path)
    if tree is None:
        return False
    for stmt in tree.body:
        if isinstance(
            stmt,
            (ast.Import, ast.ImportFrom, ast.FunctionDef, ast.AsyncFunctionDef),
        ):
            continue
        if isinstance(stmt, ast.ClassDef):
            continue
        if any(isinstance(node, ast.Call) for node in ast.walk(stmt)):
            return True
    return False


def _setup_requires(setup: Path) -> int | None:
    """Length of a literal install_requires, 0 if absent, None if not a literal
    (or setup.py does not parse)."""
    tree = _parse(setup)
    if tree is None:
        return None
    for node in ast.walk(tree):
        if isinstance(node, ast.keyword) and node.arg == "install_requires":
            if isinstance(node.value, (ast.List, ast.Tuple)):
                return len(node.value.elts)
            return None
    return 0


def _pyproject_requires(path: Path) -> int | None:
    if not path.is_file():
        return None
    try:
        data = tomllib.loads(path.read_text(errors="replace"))
    except tomllib.TOMLDecodeError:
        return None
    deps = data.get("project", {}).get("dependencies")
    return len(deps) if isinstance(deps, list) else 0


def _metadata_requires(root: Path) -> int:
    for name in ("PKG-INFO", "METADATA"):
        for meta in sorted(root.rglob(name))[:1]:
            lines = meta.read_text(errors="replace").splitlines()
            return sum(
                line.startswith("Requires-Dist:") and "extra ==" not in line
                for line in lines
            )
    return 0


def _parse(path: Path) -> ast.Module | None:
    if not path.is_file() or path.stat().st_size > MAX_SCAN_BYTES:
        return None
    try:
        return ast.parse(path.read_bytes())
    except SyntaxError:
        return None
    except ValueError:  # null bytes
        return None


def _json(path: Path) -> dict:
    if not path.is_file() or path.stat().st_size > MAX_SCAN_BYTES:
        return {}
    try:
        data = json.loads(path.read_text(errors="replace"))
    except json.JSONDecodeError:
        return {}
    return data if isinstance(data, dict) else {}


def _texts(files: list[Path]) -> str:
    parts = []
    for path in files:
        if path.suffix in TEXT_SUFFIXES and path.stat().st_size <= MAX_SCAN_BYTES:
            parts.append(path.read_text(errors="replace"))
    return "\n".join(parts)


def _is_x86_elf(path: Path) -> bool:
    with path.open("rb") as stream:
        head = stream.read(20)
    if len(head) < 20 or head[:4] != b"\x7fELF":
        return False
    order = "little" if head[5] == 1 else "big"
    return int.from_bytes(head[18:20], order) in X86_MACHINES
