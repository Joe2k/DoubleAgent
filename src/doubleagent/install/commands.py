"""Find the packages a shell command would install, and whether it uses a custom registry."""

import configparser
import dataclasses
import re
import shlex
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from pydantic import BaseModel

from doubleagent.install.registry import PackageSpec, parse_spec

NODE_INSTALLERS = {"npm", "pnpm", "yarn", "bun"}
NODE_INSTALL_WORDS = {"install", "i", "add"}
# Subcommands that download a package and run it, as npx does.
NODE_RUN_COMMANDS = {
    ("npm", "exec"),
    ("npm", "x"),
    ("pnpm", "dlx"),
    ("yarn", "dlx"),
    ("bun", "x"),
}
# Subcommands that run the package create-<name>, as `npm create vite` runs create-vite.
NODE_CREATE_COMMANDS = {
    ("npm", "create"),
    ("npm", "init"),
    ("yarn", "create"),
    ("pnpm", "create"),
    ("bun", "create"),
}
NODE_RUNNERS = {"npx", "bunx", "pnpx"}
# (program, subcommand...) -> whether it runs the package instead of only installing it.
PYTHON_COMMANDS = {
    ("pip", "install"): False,
    ("pipx", "install"): False,
    ("pipx", "run"): True,
    ("uv", "add"): False,
    ("uv", "pip", "install"): False,
    ("uv", "tool", "install"): False,
    ("uv", "tool", "run"): True,
}
PIP = re.compile(r"pip(3(\.\d+)?)?")
PYTHON = re.compile(r"python(3(\.\d+)?)?")
SHELLS = {"bash", "sh", "zsh", "dash"}

# Words that only introduce the real command.
COMMAND_PREFIXES = {
    "sudo", "env", "nice", "time", "nohup", "command", "exec", "timeout", "xargs",
    "corepack", "!", "{", "if", "elif", "then", "do", "else", "while", "until",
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
    "timeout": {"-s", "-k", "--signal", "--kill-after"},
    "xargs": {
        "-I", "-n", "-P", "-L", "-s", "-d", "-E", "-a",
        "--max-args", "--max-procs", "--max-lines", "--max-chars", "--delimiter",
        "--eof", "--arg-file",
    },
}  # fmt: skip
# Prefixes whose command we must not lose: if no installer is found behind one that
# still mentions an installer, we report it instead of passing it.
WRAPPERS = {"sudo", "env", "nice", "nohup", "time", "command", "exec"}
INSTALLER = re.compile(
    r"npm|pnpm|yarn|bun|npx|bunx|pnpx|uv|uvx|pipx|corepack|pip(3(\.\d+)?)?|python(3(\.\d+)?)?"
)
# Any of these after an installer's name means it may install or run a package.
INSTALL_WORDS = {"install", "i", "add", "exec", "x", "dlx"}
SHELL_COMMAND_FLAGS = re.compile(r"-[A-Za-z]*c")

# Flags that are followed by a value we must not mistake for a package.
VALUE_FLAGS = {
    "-i", "--index-url", "--extra-index-url", "--registry", "--target", "-t",
    "--prefix", "--python", "--save-prefix", "--tag",
}  # fmt: skip
# Where npm-family tools run or which workspace they use; pip's -c and -C mean other things.
NODE_VALUE_FLAGS = VALUE_FLAGS | {
    "--workspace", "--filter", "-C", "--dir", "--cwd", "--omit", "--include", "--loglevel",
}  # fmt: skip
# npm's -w names a workspace; pnpm's -w is --workspace-root and takes no value.
NPM_VALUE_FLAGS = NODE_VALUE_FLAGS | {"-w"}
# Also pip's and uv's own flags before the subcommand; -p is uv's and uvx's --python,
# -C is pip's --config-settings.
PYPI_VALUE_FLAGS = VALUE_FLAGS | {
    "-p", "-C", "--config-settings", "--log", "--proxy", "--retries", "--timeout",
    "--exists-action", "--trusted-host", "--cert", "--client-cert", "--cache-dir",
    "--directory", "--project", "--config-file", "--color", "--index", "--default-index",
}  # fmt: skip
REQUIREMENTS_FILE = "a requirements file"
CONSTRAINTS_FILE = "a constraints file"
# Files the user wrote that list packages: they get a note, not a question.
PACKAGE_LIST_FILES = {REQUIREMENTS_FILE, CONSTRAINTS_FILE}
# Flags whose value is a file or path we cannot check, with what to call it.
FILE_FLAGS = {
    "-r": REQUIREMENTS_FILE,
    "--requirement": REQUIREMENTS_FILE,
    "-c": CONSTRAINTS_FILE,
    "--constraint": CONSTRAINTS_FILE,
    "-e": "an editable install",
    "--editable": "an editable install",
}
# The flag that names the package a runner runs, in place of its first argument.
PACKAGE_FLAGS = {"npm": {"-p", "--package"}, "pypi": {"--from", "--spec"}}
# uv's --with (-w) adds packages next to the one it runs; npm's -w is a workspace.
UV_WITH_FLAGS = {"--with", "-w"}
EXTRA_PACKAGE_FLAGS = {"npm": set(), "pypi": UV_WITH_FLAGS}
# A comma that separates packages, not one inside [extras] as in rich[a,b].
PACKAGE_LIST_COMMA = re.compile(r",(?![^\[]*\])")
# uv run's own flags that take a value, besides pip's and uv's global ones.
UV_RUN_VALUE_FLAGS = {
    "--extra",
    "--group",
    "--package",
    "--env-file",
    "--with-requirements",
}
# Value flags whose value is a folder, a workspace or a setting, never a package.
# -t is pip's --target; npm's -t is --tag, whose value is not a package either.
NON_PACKAGE_VALUE_FLAGS = {
    "--prefix", "-w", "--workspace", "--filter", "-C", "--dir", "--cwd", "--target", "-t",
    "--config-settings", "--directory", "--project", "--python", "-p", "--omit", "--include",
    "--loglevel",
}  # fmt: skip

NPM_DEFAULT_REGISTRY = "https://registry.npmjs.org"
PYPI_DEFAULT_INDEX = "https://pypi.org/simple"
NPM_REGISTRY_FLAGS = {"--registry"}
# pip's and uv's; uv's --index may be name=url.
PIP_INDEX_FLAGS = {
    "--index-url",
    "-i",
    "--extra-index-url",
    "--index",
    "--default-index",
}
NPM_ENV_NAMES = ["npm_config_registry", "NPM_CONFIG_REGISTRY"]
PYPI_ENV_NAMES = [
    "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL",
    "UV_INDEX_URL", "UV_DEFAULT_INDEX", "UV_INDEX", "UV_EXTRA_INDEX_URL",
]  # fmt: skip
NPMRC_KEY = re.compile(r"(@[^:]+:)?registry")
# pip's user config files, under the home folder: Linux, macOS, and the old place.
PIP_USER_CONFIGS = [
    Path(".config", "pip", "pip.conf"),
    Path("Library", "Application Support", "pip", "pip.conf"),
    Path(".pip", "pip.conf"),
]
PIP_CONFIG_SECTIONS = ["global", "install"]
PIP_CONFIG_KEYS = ["index-url", "extra-index-url"]

ASSIGNMENT = re.compile(r"[A-Za-z_]\w*=")
# claude mcp add's flags that take a value. -e takes several, as in -e A=1 B=2.
MCP_ENV_FLAGS = {"-e", "--env"}
MCP_VALUE_FLAGS = MCP_ENV_FLAGS | {
    "-s", "--scope", "-t", "--transport", "-H", "--header", "--callback-port", "--client-id",
}  # fmt: skip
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
    # The flags of this installer that take a value.
    value_flags: set[str]
    # npx-style: only the program being run is a package, not the rest.
    is_runner: bool = False
    # The installer's own flags before the install word; read only for a registry.
    leading_flags: list[str] = field(default_factory=list)
    # NAME=value settings written in front of the command, or exported before it.
    env: dict[str, str] = field(default_factory=dict)
    # The segment it came from, to name it when it cannot be read.
    segment: str = ""


class _McpServer(BaseModel):
    """The JSON of claude mcp add-json. A remote server has a url instead of a command."""

    command: str | None = None
    args: list[str] = []
    env: dict[str, str] = {}

    @property
    def command_line(self) -> list[str]:
        return [self.command, *self.args] if self.command else []


@dataclass(frozen=True)
class ParsedCommand:
    """What a shell command installs. Empty targets mean it installs nothing."""

    targets: list[PackageSpec | Unchecked]
    # The install commands that name at least one target.
    installs: list[_Install]


def read(command: str) -> ParsedCommand:
    """Find every package the command installs."""
    targets: list[PackageSpec | Unchecked] = []
    installs: list[_Install] = []
    for item in _installs_in_text(command):
        if isinstance(item, Unchecked):
            targets.append(item)
            continue
        found = _read_targets(item)
        if not found and _names_something(item):
            # A flag we read as taking a value took the package.
            found = [Unchecked(item.segment, UNREADABLE_COMMAND)]
        targets.extend(found)
        if found:
            installs.append(item)
    return ParsedCommand(targets, installs)


def _names_something(install: _Install) -> bool:
    """Whether a word is left once flags and folder or setting values are skipped."""
    skipped = install.value_flags & NON_PACKAGE_VALUE_FLAGS
    return _first_plain_word(install.args, skipped) is not None


def custom_registry(
    command: ParsedCommand, cwd: Path, env: Mapping[str, str]
) -> str | None:
    """Why the command may not install from the public registry, or None."""
    for install in command.installs:
        reason = _custom_registry_of(install, cwd, {**env, **install.env})
        if reason:
            return reason
    return None


def _custom_registry_of(
    install: _Install, cwd: Path, env: Mapping[str, str]
) -> str | None:
    args = install.leading_flags + install.args
    if install.ecosystem == "npm":
        sources = _flag_sources(args, NPM_REGISTRY_FLAGS)
        sources += _env_sources(env, NPM_ENV_NAMES) + _npmrc_sources(cwd, env)
        return _first_custom(sources, NPM_DEFAULT_REGISTRY)
    sources = _flag_sources(args, PIP_INDEX_FLAGS)
    sources += _env_sources(env, PYPI_ENV_NAMES) + _pip_config_sources(env)
    return _first_custom(sources, PYPI_DEFAULT_INDEX)


def _installs_in_text(command: str) -> list[_Install | Unchecked]:
    """Every line of the command, split at operators such as ; && | into segments."""
    found: list[_Install | Unchecked] = []
    exported: dict[str, str] = {}  # by `export NAME=value`, for the segments after it
    for line in command.splitlines():
        if "$(" in line or "`" in line:
            found.append(Unchecked(line, UNREADABLE_COMMAND))
            continue
        try:
            for words in _split_segments(line):
                if words[:1] == ["export"]:
                    exported.update(_settings(words[1:]))
                    continue
                for item in _installs_in_segment(words):
                    found.append(_with_settings(item, exported))
        except ValueError:  # an unclosed quote, also inside an env -S string
            found.append(Unchecked(line, UNREADABLE_COMMAND))
    return found


def _installs_in_segment(words: list[str]) -> list[_Install | Unchecked]:
    """One segment: prefixes such as sudo or NAME=value, then the program."""
    prefixes, command = _strip_prefixes(words)
    found = _installs_in_program(command)
    if found and "xargs" in prefixes:  # xargs adds names read from its input
        return [_unreadable(words)]
    if not found and _may_hide_an_install(prefixes, command):
        return [_unreadable(words)]
    settings = _settings(prefixes)
    segment = shlex.join(words)
    return [_with_settings(_with_segment(item, segment), settings) for item in found]


def _installs_in_program(words: list[str]) -> list[_Install | Unchecked]:
    """The program with its arguments, prefixes already removed."""
    if not words:
        return []
    if words[0] == "eval":
        return [_unreadable(words)]
    if words[0] in SHELLS:
        for position, word in enumerate(words[1:-1], start=1):
            if SHELL_COMMAND_FLAGS.fullmatch(word):
                return _installs_in_text(words[position + 1])
    if words[:2] == ["claude", "mcp"]:
        return _installs_in_segment(_mcp_server_command(words[2:]))
    install = _find_install(words)
    return [install] if install else []


def _mcp_server_command(words: list[str]) -> list[str]:
    """The command that starts the server being added, behind its NAME=value settings.

    Empty when there is none, as for another subcommand. A remote server gives its URL.
    Claude's own flags are read before the server's command, not among its arguments.
    """
    if words[:1] not in (["add"], ["add-json"]):
        return []
    settings, name_and_rest = _skip_mcp_flags(words[1:])
    more_settings, command = _skip_mcp_flags(name_and_rest[1:])
    settings += more_settings
    if words[0] == "add-json" and command:
        server = _McpServer.model_validate_json(command[0])  # a ValueError if malformed
        settings = [f"{name}={value}" for name, value in server.env.items()]
        command = server.command_line
    # Any other name, as in MY-KEY=1, would be taken for the program.
    return [setting for setting in settings if ASSIGNMENT.match(setting)] + command


def _skip_mcp_flags(words: list[str]) -> tuple[list[str], list[str]]:
    """The NAME=value settings of the -e flags, and the words after all flags and a --."""
    settings: list[str] = []
    while words and words[0].startswith("-") and words[0] not in {"-", "--"}:
        option = _value_option(words[0], MCP_VALUE_FLAGS)
        words = words[1:]
        if option is None:
            continue
        flag, value = option
        if value is None:
            value, words = "".join(words[:1]), words[1:]
        if flag in MCP_ENV_FLAGS:
            settings.append(value)
            while words and "=" in words[0]:
                settings.append(words[0])
                words = words[1:]
    return settings, words[1:] if words[:1] == ["--"] else words


def _unreadable(words: list[str]) -> Unchecked:
    return Unchecked(shlex.join(words), UNREADABLE_COMMAND)


def _may_hide_an_install(prefixes: list[str], command: list[str]) -> bool:
    """Nothing was found, but the words look like an install we could not read."""
    wrapped = bool(prefixes) and prefixes[0] in WRAPPERS
    if wrapped and _mentions_installer(command):
        return True
    if not command or not INSTALLER.fullmatch(command[0]):
        return False
    install_words = INSTALL_WORDS | {"run"} if command[0] == "pipx" else INSTALL_WORDS
    return bool(install_words & set(command[1:]))


def _mentions_installer(words: list[str]) -> bool:
    """Whether an installer is named by a word, or inside one as in a quoted command."""
    return any(INSTALLER.fullmatch(part) for word in words for part in word.split())


def _settings(words: list[str]) -> dict[str, str]:
    """The NAME=value settings among the words."""
    pairs = [word.partition("=") for word in words if ASSIGNMENT.match(word)]
    return {name: value for name, _, value in pairs}


def _with_segment(item: _Install | Unchecked, segment: str) -> _Install | Unchecked:
    if isinstance(item, Unchecked) or item.segment:  # inside bash -c it is set already
        return item
    return dataclasses.replace(item, segment=segment)


def _with_settings(
    item: _Install | Unchecked, settings: dict[str, str]
) -> _Install | Unchecked:
    if isinstance(item, Unchecked):
        return item
    # Settings nearer the installer, as inside bash -c, win.
    return dataclasses.replace(item, env={**settings, **item.env})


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


def _strip_prefixes(words: list[str]) -> tuple[list[str], list[str]]:
    """The prefix words, and the command they introduce."""
    prefixes: list[str] = []
    while words and (words[0] in COMMAND_PREFIXES or ASSIGNMENT.match(words[0])):
        prefix, words = words[0], words[1:]
        prefixes.append(prefix)
        if prefix == "env":
            words = _expand_split_string(words)
        words = _skip_flags(words, PREFIX_VALUE_FLAGS.get(prefix, set()))
        if prefix == "timeout":
            words = words[1:]  # its duration
    return prefixes, words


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


def _takes_value(word: str, value_flags: set[str]) -> bool:
    """Whether the word is a flag whose value is the next word."""
    option = _value_option(word, value_flags)
    return option is not None and option[1] is None


def _value_option(word: str, value_flags: set[str]) -> tuple[str, str | None] | None:
    """The value-taking flag in the word and its value, None when the next word holds it.

    getopt's rule: in a short cluster the first value-taking letter takes the rest of
    the word, so -tout is -t out and -Dw is -D, then -w with the next word.
    """
    if word.startswith("--"):
        name, equals, value = word.partition("=")
        if name not in value_flags:
            return None
        return name, value if equals else None
    if not word.startswith("-"):
        return None
    for end, letter in enumerate(word[1:], start=2):
        if f"-{letter}" in value_flags:
            # npm and uv strip it; pip keeps it, but a value starting with = is never useful here.
            return f"-{letter}", word[end:].removeprefix("=") or None
    return None


def _words_and_options(
    args: list[str], value_flags: set[str]
) -> Iterator[tuple[str | None, str]]:
    """(flag, value) for each value flag with its value, and (None, word) for any other word."""
    words = iter(args)
    for word in words:
        option = _value_option(word, value_flags)
        if option is None:
            yield None, word
            continue
        flag, value = option
        yield flag, next(words, "") if value is None else value


def _find_install(words: list[str]) -> _Install | Unchecked | None:
    program, rest = _program_name(words)
    if program in NODE_INSTALLERS:
        return _find_node_install(program, rest)
    if program in NODE_RUNNERS:
        return _Install("npm", rest, _node_value_flags(program), is_runner=True)
    if program == "uvx":
        return _Install("pypi", rest, PYPI_VALUE_FLAGS, is_runner=True)
    return _find_python_install(program, rest)


def _program_name(words: list[str]) -> tuple[str, list[str]]:
    """The program and its arguments; pip3.12 and python -m pip count as pip."""
    program, rest = words[0], words[1:]
    if PYTHON.fullmatch(program) and rest[:2] == ["-m", "pip"]:
        return "pip", rest[2:]
    if PIP.fullmatch(program):
        return "pip", rest
    return program, rest


def _node_value_flags(program: str) -> set[str]:
    return NPM_VALUE_FLAGS if program in {"npm", "npx"} else NODE_VALUE_FLAGS


def _find_node_install(program: str, rest: list[str]) -> _Install | None:
    value_flags = _node_value_flags(program)
    flags, rest = _leading_flags(rest, value_flags)
    if program == "yarn" and rest[:1] == ["workspace"]:
        rest = rest[2:]  # the workspace name
    if program == "yarn" and rest[:2] == ["global", "add"]:
        return _Install("npm", rest[2:], value_flags, leading_flags=flags)
    if not rest:
        return None
    subcommand, args = rest[0], rest[1:]
    if subcommand in NODE_INSTALL_WORDS:
        return _Install("npm", args, value_flags, leading_flags=flags)
    if (program, subcommand) in NODE_RUN_COMMANDS:
        return _Install("npm", args, value_flags, is_runner=True, leading_flags=flags)
    if (program, subcommand) in NODE_CREATE_COMMANDS:
        args = _create_args(args, value_flags)
        return _Install("npm", args, value_flags, is_runner=True, leading_flags=flags)
    return None


def _create_args(args: list[str], value_flags: set[str]) -> list[str]:
    """The arguments with the first one renamed to the package that create runs."""
    renamed = list(args)
    position = _first_plain_word(args, value_flags)
    # A path, URL or user/repo stays as it is, to be reported as what it is.
    if position is not None and not _unchecked_reason("npm", args[position]):
        renamed[position] = _create_package(args[position])
    return renamed


def _first_plain_word(args: list[str], value_flags: set[str]) -> int | None:
    """The position of the first word that is neither a flag nor a flag's value.

    After -- every word is plain.
    """
    position = 0
    while position < len(args):
        if args[position] == "--":
            return position + 1 if position + 1 < len(args) else None
        if not args[position].startswith("-"):
            return position
        position += 2 if _takes_value(args[position], value_flags) else 1
    return None


def _create_package(name: str) -> str:
    """npm's rule: foo -> create-foo, @scope -> @scope/create, @scope/foo -> @scope/create-foo."""
    at = name.find("@", 1)  # a version after the name, as in vite@5
    base, version = (name[:at], name[at:]) if at > 0 else (name, "")
    if not base.startswith("@"):
        return f"create-{base}{version}"
    scope, _, package = base.partition("/")
    created = f"create-{package}" if package else "create"
    return f"{scope}/{created}{version}"


def _find_python_install(program: str, rest: list[str]) -> _Install | Unchecked | None:
    flags, rest = _leading_flags(rest, PYPI_VALUE_FLAGS)
    if program == "uv" and rest[:1] == ["run"]:
        return _uv_run_install(flags, rest[1:])
    for (name, *subcommand), is_runner in PYTHON_COMMANDS.items():
        if program == name and rest[: len(subcommand)] == subcommand:
            args = rest[len(subcommand) :]
            return _Install(
                "pypi", args, PYPI_VALUE_FLAGS, is_runner, leading_flags=flags
            )
    return None


def _uv_run_install(flags: list[str], rest: list[str]) -> _Install | Unchecked | None:
    """uv run installs only its --with packages; the words after its own flags are the script's."""
    value_flags = PYPI_VALUE_FLAGS | UV_RUN_VALUE_FLAGS | UV_WITH_FLAGS
    options, _ = _leading_flags(rest, value_flags)
    pairs = _flag_value_pairs(options, UV_WITH_FLAGS, value_flags)
    strict = [value for _, value in pairs]
    # The loose read guesses that a flag we do not know takes a value: if it finds more,
    # a --with sat behind such a flag.
    loose = _loose_with_values(rest)
    if len(loose) > len(strict):
        return _unreadable(["uv", *flags, "run", *rest])
    if not strict:
        return None
    packages = _with_packages(strict)
    return _Install("pypi", packages, value_flags, leading_flags=flags + options)


def _loose_with_values(args: list[str]) -> list[str]:
    """The --with values before the command, if any unknown flag may take the next word."""
    values: list[str] = []
    position = 0
    while position < len(args) and args[position] != "--":
        word = args[position]
        if not word.startswith("-"):
            break  # the command: what follows is its own
        option = _value_option(word, UV_WITH_FLAGS)
        next_word = args[position + 1] if position + 1 < len(args) else ""
        if option is None:
            position += 1 if next_word.startswith("-") else 2
        elif option[1] is None:
            values.append(next_word)
            position += 2
        else:
            values.append(option[1])
            position += 1
    return values


def _with_packages(values: list[str]) -> list[str]:
    """--with rich,httpx names two packages; rich[a,b] stays one."""
    return [name for value in values for name in PACKAGE_LIST_COMMA.split(value)]


def _flag_value_pairs(
    args: list[str], wanted: set[str], value_flags: set[str]
) -> list[tuple[str, str]]:
    """Each (flag, value) for the wanted flags, reading the words with value_flags."""
    pairs = _words_and_options(args, value_flags)
    return [(flag, value) for flag, value in pairs if flag in wanted]


def _leading_flags(
    words: list[str], value_flags: set[str]
) -> tuple[list[str], list[str]]:
    """The flags before the subcommand, with their values, and the words after them."""
    rest = _skip_flags(words, value_flags)
    return words[: len(words) - len(rest)], rest


def _read_targets(install: _Install) -> list[PackageSpec | Unchecked]:
    if install.is_runner:
        return _runner_targets(install)
    return _install_targets(install)


def _install_targets(install: _Install) -> list[PackageSpec | Unchecked]:
    found: list[PackageSpec | Unchecked] = []
    value_flags = set(FILE_FLAGS) | install.value_flags
    for flag, word in _words_and_options(install.args, value_flags):
        if flag is None:
            if not word.startswith("-"):
                found.append(_classify(install.ecosystem, word))
        elif flag in FILE_FLAGS:
            found.append(Unchecked(f"{flag} {word}".strip(), FILE_FLAGS[flag]))
    return found


def _runner_targets(install: _Install) -> list[PackageSpec | Unchecked]:
    package_flags = PACKAGE_FLAGS[install.ecosystem]
    extra_flags = EXTRA_PACKAGE_FLAGS[install.ecosystem]
    value_flags = package_flags | extra_flags | install.value_flags
    position = _first_plain_word(install.args, value_flags)
    # npm and uv read their package flags anywhere before --, even after the program.
    end = install.args.index("--") if "--" in install.args else len(install.args)
    named: list[str] = []
    extras: list[str] = []
    for flag, value in _words_and_options(install.args[:end], value_flags):
        if flag in package_flags:
            named.append(value)
        elif flag in extra_flags:
            extras.extend(_with_packages([value]))
    if not named and position is not None:
        named = [install.args[position]]
    return [_classify(install.ecosystem, text) for text in named + extras if text]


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
    pairs = _flag_value_pairs(args, flags, flags)
    return [(f"the command's {flag}", url) for flag, url in pairs]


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
    except OSError, UnicodeDecodeError:
        return []
    pairs = [line.partition("=") for line in lines if "=" in line]
    return [(key.strip(), value.strip()) for key, _, value in pairs]


def _pip_config_sources(env: Mapping[str, str]) -> list[Source]:
    paths = [Path(env["PIP_CONFIG_FILE"])] if env.get("PIP_CONFIG_FILE") else []
    if env.get("HOME"):
        paths += [Path(env["HOME"]) / config for config in PIP_USER_CONFIGS]
    found: list[Source] = []
    for path in paths:
        config = configparser.ConfigParser(interpolation=None)
        try:
            config.read(path)  # a missing file is skipped without an error
        except configparser.Error, UnicodeDecodeError:
            continue
        for section in PIP_CONFIG_SECTIONS:
            for key in PIP_CONFIG_KEYS:
                # extra-index-url may list several URLs.
                for url in config.get(section, key, fallback="").split():
                    found.append((str(path), url))
    return found


def _first_custom(sources: list[Source], default: str) -> str | None:
    for where, url in sources:
        if _index_url(url).rstrip("/") != default:
            return f"{where} points at {url}"
    return None


def _index_url(value: str) -> str:
    """The URL of a uv index given as name=url, as in --index corp=https://..."""
    name, equals, url = value.partition("=")
    return url if equals and "://" not in name else value
