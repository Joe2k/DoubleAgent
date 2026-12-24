"""Find the packages a shell command would install, and whether it uses a custom registry."""

import re
import shlex
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from doubleagent.install.registry import PackageSpec, parse_spec

NODE_INSTALLERS = {"npm", "pnpm", "yarn", "bun"}
NODE_INSTALL_WORDS = {"install", "i", "add"}
NODE_RUNNERS = {"npx", "bunx"}
PYTHON_INSTALLERS = {"pip", "pip3"}

# Flags that are followed by a value we must not mistake for a package.
VALUE_FLAGS = {
    "-i", "--index-url", "--extra-index-url", "--registry", "--target", "-t",
    "--prefix", "--python", "--save-prefix", "--tag",
}  # fmt: skip
# Flags whose value is a file or path we cannot check, with what to call it.
FILE_FLAGS = {
    "-r": "a requirements file",
    "--requirement": "a requirements file",
    "-c": "a constraints file",
    "--constraint": "a constraints file",
    "-e": "an editable install",
    "--editable": "an editable install",
}
PACKAGE_FLAGS = {"-p", "--package"}
REGISTRY_FLAGS = {"--registry", "--index-url", "-i", "--extra-index-url"}
REGISTRY_ENV_NAMES = [
    "npm_config_registry",
    "NPM_CONFIG_REGISTRY",
    "PIP_INDEX_URL",
    "PIP_EXTRA_INDEX_URL",
]
NPMRC_KEY = re.compile(r"(@[^:]+:)?registry")
PIP_CONFIG_KEYS = {"index-url", "extra-index-url"}
SEPARATORS = {"&&", "||", ";", "|"}
ASSIGNMENT = re.compile(r"[A-Za-z_]\w*=")


@dataclass(frozen=True)
class Unchecked:
    """Something an install command names that we cannot check, and why."""

    text: str
    reason: str


@dataclass(frozen=True)
class _Install:
    ecosystem: str
    # Everything after the install word, flags included.
    args: list[str]
    # npx-style: only the program being run is a package, not the rest.
    is_runner: bool = False


def targets(command: str) -> list[PackageSpec | Unchecked]:
    """Every package the command installs. An empty list means it installs nothing."""
    found: list[PackageSpec | Unchecked] = []
    for item in _scan(command):
        if isinstance(item, Unchecked):
            found.append(item)
        elif item.is_runner:
            found.extend(_runner_targets(item))
        else:
            found.extend(_install_targets(item))
    return found


def custom_registry(command: str, cwd: Path, env: Mapping[str, str]) -> str | None:
    """Why the command may not install from the public registry, or None."""
    if not targets(command):
        return None
    return (
        _registry_in_command(command)
        or _registry_in_env(env)
        or _registry_in_files(cwd, env)
    )


def _scan(command: str) -> list[_Install | Unchecked]:
    found: list[_Install | Unchecked] = []
    for line in command.splitlines():
        try:
            segments = _split_segments(line)
        except ValueError:
            found.append(Unchecked(line, "could not read this command"))
            continue
        for words in segments:
            install = _find_install(_strip_prefixes(words))
            if install:
                found.append(install)
    return found


def _split_segments(line: str) -> list[list[str]]:
    lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    segments: list[list[str]] = [[]]
    for token in lexer:
        if token in SEPARATORS:
            segments.append([])
        else:
            segments[-1].append(token)
    return segments


def _strip_prefixes(words: list[str]) -> list[str]:
    while words and (words[0] == "sudo" or ASSIGNMENT.match(words[0])):
        words = words[1:]
    return words


def _find_install(words: list[str]) -> _Install | None:
    if not words:
        return None
    program, rest = words[0], words[1:]
    if program in NODE_INSTALLERS:
        if program == "yarn" and rest[:2] == ["global", "add"]:
            return _Install("npm", rest[2:])
        if rest and rest[0] in NODE_INSTALL_WORDS:
            return _Install("npm", rest[1:])
        if program == "pnpm" and rest[:1] == ["dlx"]:
            return _Install("npm", rest[1:], is_runner=True)
    if program in NODE_RUNNERS:
        return _Install("npm", rest, is_runner=True)
    return _find_python_install(program, rest)


def _find_python_install(program: str, rest: list[str]) -> _Install | None:
    if program in {"python", "python3"} and rest[:2] == ["-m", "pip"]:
        rest, program = rest[2:], "pip"
    if program in PYTHON_INSTALLERS | {"pipx"} and rest[:1] == ["install"]:
        return _Install("pypi", rest[1:])
    if program == "uv" and rest[:1] == ["add"]:
        return _Install("pypi", rest[1:])
    if program == "uv" and rest[:2] == ["pip", "install"]:
        return _Install("pypi", rest[2:])
    return None


def _install_targets(install: _Install) -> list[PackageSpec | Unchecked]:
    found: list[PackageSpec | Unchecked] = []
    args = iter(install.args)
    for arg in args:
        flag, _, inline_value = arg.partition("=")
        if flag in FILE_FLAGS:
            value = inline_value or next(args, "")
            found.append(Unchecked(f"{flag} {value}", FILE_FLAGS[flag]))
        elif flag in VALUE_FLAGS:
            if not inline_value:
                next(args, None)
        elif not arg.startswith("-"):
            found.append(_classify(install.ecosystem, arg))
    return found


def _runner_targets(install: _Install) -> list[PackageSpec | Unchecked]:
    named: list[str] = []
    first_positional: str | None = None
    args = iter(install.args)
    for arg in args:
        flag, _, inline_value = arg.partition("=")
        if flag in PACKAGE_FLAGS:
            named.append(inline_value or next(args, ""))
        elif flag in VALUE_FLAGS:
            if not inline_value:
                next(args, None)
        elif not arg.startswith("-") and first_positional is None:
            first_positional = arg
    if not named and first_positional:
        named = [first_positional]
    return [_classify(install.ecosystem, text) for text in named if text]


def _classify(ecosystem: str, arg: str) -> PackageSpec | Unchecked:
    reason = _unchecked_reason(ecosystem, arg)
    if reason:
        return Unchecked(arg, reason)
    try:
        return parse_spec(f"{ecosystem}:{arg}")
    except ValueError:
        return Unchecked(arg, "could not read this package name")


def _unchecked_reason(ecosystem: str, arg: str) -> str | None:
    if arg.startswith(("git+", "git://", "github:", "gitlab:", "bitbucket:")):
        return "a git URL"
    if "://" in arg:
        return "a URL"
    if arg.endswith((".tgz", ".tar.gz")):
        return "a tarball"
    if arg in {".", ".."} or arg.startswith(("./", "../", "/", "file:")):
        return "a local path"
    if ecosystem == "npm" and "@npm:" in arg:
        return "an npm alias"
    # npm treats user/repo as a GitHub repository; scoped names start with @.
    if ecosystem == "npm" and "/" in arg and not arg.startswith("@"):
        return "a git URL"
    return None


def _registry_in_command(command: str) -> str | None:
    for item in _scan(command):
        if isinstance(item, Unchecked):
            continue
        for arg in item.args:
            flag = arg.partition("=")[0]
            if flag in REGISTRY_FLAGS:
                return f"the command sets {flag}"
    return None


def _registry_in_env(env: Mapping[str, str]) -> str | None:
    for name in REGISTRY_ENV_NAMES:
        if env.get(name):
            return f"{name} is set"
    return None


def _registry_in_files(cwd: Path, env: Mapping[str, str]) -> str | None:
    home = Path(env["HOME"]) if env.get("HOME") else None
    npmrcs = [cwd / ".npmrc"] + ([home / ".npmrc"] if home else [])
    for path in npmrcs:
        if any(NPMRC_KEY.fullmatch(key) for key in _config_keys(path)):
            return f"{path} sets a registry"
    pip_configs = [Path(env["PIP_CONFIG_FILE"])] if env.get("PIP_CONFIG_FILE") else []
    if home:
        pip_configs += [
            home / ".config" / "pip" / "pip.conf",
            home / ".pip" / "pip.conf",
        ]
    for path in pip_configs:
        if PIP_CONFIG_KEYS & set(_config_keys(path)):
            return f"{path} sets a package index"
    return None


def _config_keys(path: Path) -> list[str]:
    """The `key` of every `key=value` line; a missing or unreadable file has none."""
    try:
        lines = path.read_text().splitlines()
    except OSError, UnicodeDecodeError:
        return []
    return [line.partition("=")[0].strip() for line in lines if "=" in line]
