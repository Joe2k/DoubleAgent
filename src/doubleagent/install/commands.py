"""Find the packages a shell command would install, and whether it uses a custom registry."""

import configparser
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
SHELLS = {"bash", "sh", "zsh", "dash"}

# Words that only introduce the real command.
COMMAND_PREFIXES = {
    "sudo", "env", "nice", "time", "nohup", "command", "exec", "!", "{",
    "if", "elif", "then", "do", "else", "while", "until",
}  # fmt: skip

# Prefix flags that take a value; other flags after a prefix are skipped alone.
PREFIX_VALUE_FLAGS = {
    "sudo": {
        "-u", "-g", "-C", "-D", "-h", "-p", "-U",
        "--user", "--group", "--chdir", "--host", "--prompt", "--close-from", "--other-user",
    },
    "env": {"-u", "-C", "--unset", "--chdir"},
    "nice": {"-n", "--adjustment"},
    "exec": {"-a"},
}  # fmt: skip
# Prefixes whose command we must not lose: if no installer is found behind one that
# still mentions an installer, we report it instead of passing it.
WRAPPERS = {"sudo", "env", "nice", "nohup", "time", "command", "exec"}
INSTALLER_NAMES = {
    "npm", "pnpm", "yarn", "bun", "npx", "bunx", "pip", "pip3", "python", "python3", "uv", "pipx",
}  # fmt: skip
SHELL_COMMAND_FLAGS = re.compile(r"-[A-Za-z]*c")

# Flags that are followed by a value we must not mistake for a package.
VALUE_FLAGS = {
    "-i", "--index-url", "--extra-index-url", "--registry", "--target", "-t",
    "--prefix", "--python", "--save-prefix", "--tag",
}  # fmt: skip
# Where npm-family tools run or which workspace they use; pip's -c and -C mean other things.
NODE_VALUE_FLAGS = VALUE_FLAGS | {"-w", "--workspace", "--filter", "-C", "--dir"}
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

NPM_DEFAULT_REGISTRY = "https://registry.npmjs.org"
PYPI_DEFAULT_INDEX = "https://pypi.org/simple"
NPM_REGISTRY_FLAGS = {"--registry"}
PIP_INDEX_FLAGS = {"--index-url", "-i", "--extra-index-url"}
NPM_ENV_NAMES = ["npm_config_registry", "NPM_CONFIG_REGISTRY"]
PIP_ENV_NAMES = ["PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL"]
NPMRC_KEY = re.compile(r"(@[^:]+:)?registry")
PIP_CONFIG_SECTIONS = ["global", "install"]
PIP_CONFIG_KEYS = ["index-url", "extra-index-url"]
UNREADABLE_NPMRC = (OSError, UnicodeDecodeError)
UNREADABLE_PIP_CONFIG = (configparser.Error, UnicodeDecodeError)

ASSIGNMENT = re.compile(r"[A-Za-z_]\w*=")
UNREADABLE_COMMAND = "could not read this command"

# A reason and where it came from: (what set it, the registry URL).
Source = tuple[str, str]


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
        else:
            found.extend(_read_targets(item))
    return found


def custom_registry(command: str, cwd: Path, env: Mapping[str, str]) -> str | None:
    """Why the command may not install from the public registry, or None."""
    installs = [item for item in _scan(command) if isinstance(item, _Install)]
    installs = [install for install in installs if _read_targets(install)]
    npm_args = [
        arg
        for install in installs
        if install.ecosystem == "npm"
        for arg in install.args
    ]
    pip_args = [
        arg
        for install in installs
        if install.ecosystem == "pypi"
        for arg in install.args
    ]
    if npm_args:
        sources = _flag_sources(npm_args, NPM_REGISTRY_FLAGS)
        sources += _env_sources(env, NPM_ENV_NAMES) + _npmrc_sources(cwd, env)
        reason = _first_custom(sources, NPM_DEFAULT_REGISTRY)
        if reason:
            return reason
    if pip_args:
        sources = _flag_sources(pip_args, PIP_INDEX_FLAGS)
        sources += _env_sources(env, PIP_ENV_NAMES) + _pip_config_sources(env)
        return _first_custom(sources, PYPI_DEFAULT_INDEX)
    return None


def _scan(command: str) -> list[_Install | Unchecked]:
    found: list[_Install | Unchecked] = []
    for line in command.splitlines():
        if "$(" in line or "`" in line:
            found.append(Unchecked(line, UNREADABLE_COMMAND))
            continue
        try:
            for words in _split_segments(line):
                found.extend(_scan_words(words))
        except ValueError:  # an unclosed quote, also inside an env -S string
            found.append(Unchecked(line, UNREADABLE_COMMAND))
    return found


def _scan_words(words: list[str]) -> list[_Install | Unchecked]:
    stripped = _strip_prefixes(words)
    found = _scan_segment(stripped)
    if not found and words and words[0] in WRAPPERS and _mentions_installer(stripped):
        return [Unchecked(shlex.join(words), UNREADABLE_COMMAND)]
    return found


def _mentions_installer(words: list[str]) -> bool:
    """Whether an installer is named by a word, or inside one as in a quoted command."""
    parts = {part for word in words for part in word.split()}
    return bool(INSTALLER_NAMES & parts)


def _scan_segment(words: list[str]) -> list[_Install | Unchecked]:
    if not words:
        return []
    if words[0] == "eval":
        return [Unchecked(shlex.join(words), UNREADABLE_COMMAND)]
    if words[0] in SHELLS:
        for position, word in enumerate(words[1:-1], start=1):
            if SHELL_COMMAND_FLAGS.fullmatch(word):
                return _scan(words[position + 1])
    install = _find_install(words)
    return [install] if install else []


def _split_segments(line: str) -> list[list[str]]:
    lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    segments: list[list[str]] = [[]]
    tokens = iter(lexer)
    for token in tokens:
        if not _is_operator(token, lexer.punctuation_chars):
            segments[-1].append(token)
        elif "<" in token or ">" in token:
            next(tokens, None)  # the file or descriptor it redirects to
            if segments[-1] and segments[-1][-1].isdigit():
                segments[-1].pop()  # the descriptor it redirects from, as in 2>
        else:
            segments.append([])
    return segments


def _is_operator(token: str, punctuation: str) -> bool:
    return bool(token) and all(char in punctuation for char in token)


def _strip_prefixes(words: list[str]) -> list[str]:
    while words and (words[0] in COMMAND_PREFIXES or ASSIGNMENT.match(words[0])):
        prefix, words = words[0], words[1:]
        if prefix == "env":
            words = _expand_split_string(words)
        words = _skip_flags(words, PREFIX_VALUE_FLAGS.get(prefix, set()))
    return words


def _expand_split_string(words: list[str]) -> list[str]:
    """env -S STRING runs the words of STRING, then the words after it."""
    for position, flag in enumerate(words):
        if not flag.startswith("-"):
            break
        split = _split_string(flag, words[position + 1 :])
        if split is not None:
            return split
    return words


def _split_string(flag: str, rest: list[str]) -> list[str] | None:
    """What env runs if flag is -S (alone, in a cluster, or joined to its string) or --split-string."""
    if flag.startswith("--"):
        name, _, string = flag.partition("=")
        if name != "--split-string":
            return None
    elif "S" in flag:
        string = flag.partition("S")[2]
    else:
        return None
    if not string and rest:
        string, rest = rest[0], rest[1:]
    return shlex.split(string) + rest


def _skip_flags(words: list[str], value_flags: set[str]) -> list[str]:
    while words and words[0].startswith("-"):
        words = words[2:] if _takes_value(words[0], value_flags) else words[1:]
    return words


def _takes_value(flag: str, value_flags: set[str]) -> bool:
    if flag.startswith("--"):
        return flag in value_flags
    # A short cluster such as -Hu takes its value for the last letter.
    return len(flag) > 1 and f"-{flag[-1]}" in value_flags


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


def _read_targets(install: _Install) -> list[PackageSpec | Unchecked]:
    value_flags = NODE_VALUE_FLAGS if install.ecosystem == "npm" else VALUE_FLAGS
    if install.is_runner:
        return _runner_targets(install, value_flags)
    return _install_targets(install, value_flags)


def _install_targets(
    install: _Install, value_flags: set[str]
) -> list[PackageSpec | Unchecked]:
    found: list[PackageSpec | Unchecked] = []
    args = iter(install.args)
    for arg in args:
        flag, _, inline_value = arg.partition("=")
        if flag in FILE_FLAGS:
            value = inline_value or next(args, "")
            found.append(Unchecked(f"{flag} {value}".strip(), FILE_FLAGS[flag]))
        elif flag in value_flags:
            if not inline_value:
                next(args, None)
        elif not arg.startswith("-"):
            found.append(_classify(install.ecosystem, arg))
    return found


def _runner_targets(
    install: _Install, value_flags: set[str]
) -> list[PackageSpec | Unchecked]:
    named: list[str] = []
    first_positional: str | None = None
    args = iter(install.args)
    for arg in args:
        flag, _, inline_value = arg.partition("=")
        if flag in PACKAGE_FLAGS:
            named.append(inline_value or next(args, ""))
        elif flag in value_flags:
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


def _flag_sources(args: list[str], flags: set[str]) -> list[Source]:
    found: list[Source] = []
    remaining = iter(args)
    for arg in remaining:
        flag, _, value = arg.partition("=")
        if flag in flags:
            found.append((f"the command's {flag}", value or next(remaining, "")))
    return found


def _env_sources(env: Mapping[str, str], names: list[str]) -> list[Source]:
    return [(name, env[name]) for name in names if env.get(name)]


def _npmrc_sources(cwd: Path, env: Mapping[str, str]) -> list[Source]:
    paths = [cwd / ".npmrc"]
    if env.get("HOME"):
        paths.append(Path(env["HOME"]) / ".npmrc")
    found: list[Source] = []
    for path in paths:
        for key, value in _key_values(path):
            if NPMRC_KEY.fullmatch(key):
                found.append((str(path), value))
    return found


def _key_values(path: Path) -> list[tuple[str, str]]:
    """The `key=value` lines of a file; a missing or unreadable file has none."""
    try:
        lines = path.read_text().splitlines()
    except UNREADABLE_NPMRC:
        return []
    pairs = [line.partition("=") for line in lines if "=" in line]
    return [(key.strip(), value.strip()) for key, _, value in pairs]


def _pip_config_sources(env: Mapping[str, str]) -> list[Source]:
    paths = [Path(env["PIP_CONFIG_FILE"])] if env.get("PIP_CONFIG_FILE") else []
    if env.get("HOME"):
        home = Path(env["HOME"])
        paths += [home / ".config" / "pip" / "pip.conf", home / ".pip" / "pip.conf"]
    found: list[Source] = []
    for path in paths:
        config = configparser.ConfigParser(interpolation=None)
        try:
            config.read(path)  # a missing file is skipped without an error
        except UNREADABLE_PIP_CONFIG:
            continue
        for section in PIP_CONFIG_SECTIONS:
            for key in PIP_CONFIG_KEYS:
                # extra-index-url may list several URLs.
                for url in config.get(section, key, fallback="").split():
                    found.append((str(path), url))
    return found


def _first_custom(sources: list[Source], default: str) -> str | None:
    for where, url in sources:
        if url.rstrip("/") != default:
            return f"{where} points at {url}"
    return None
