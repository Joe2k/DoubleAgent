from pathlib import Path

import pytest

from doubleagent.install.commands import Unchecked, custom_registry, read
from doubleagent.install.registry import PackageSpec


def npm(name: str, version: str | None = None) -> PackageSpec:
    return PackageSpec("npm", name, version)


def pypi(name: str, version: str | None = None) -> PackageSpec:
    return PackageSpec("pypi", name, version)


def unreadable(text: str) -> Unchecked:
    return Unchecked(text, "could not read this command")


def registry_reason(command: str, cwd: Path, env: dict) -> str | None:
    return custom_registry(read(command), cwd, env)


CASES = [
    ("npm install axios", [npm("axios")]),
    (
        "npm i -D @types/node@20.1.0 lodash",
        [npm("@types/node", "20.1.0"), npm("lodash")],
    ),
    ("pnpm add zod && yarn add chalk", [npm("zod"), npm("chalk")]),
    ("bun add ms; npx cowsay hi", [npm("ms"), npm("cowsay")]),
    ("cd web && NODE_ENV=production npm i react", [npm("react")]),
    ("sudo pip install 'requests[socks]==2.32.3'", [pypi("requests", "2.32.3")]),
    ("python3 -m pip install --upgrade rich", [pypi("rich")]),
    (
        "uv add httpx && uv pip install tqdm && pipx install black",
        [pypi("httpx"), pypi("tqdm"), pypi("black")],
    ),
    ("npm install", []),
    (
        "pip install -r requirements.txt",
        [Unchecked("-r requirements.txt", "a requirements file")],
    ),
    ("npm i ./local-pkg", [Unchecked("./local-pkg", "a local path")]),
    (
        "pip install git+https://github.com/x/y",
        [Unchecked("git+https://github.com/x/y", "a git URL")],
    ),
    ("ls -la", []),
    ("npx -p cowsay cowsay hi", [npm("cowsay")]),
    ("npx -y create-react-app my-app", [npm("create-react-app")]),
    ("pnpm dlx create-vite", [npm("create-vite")]),
    ("bunx prettier --write .", [npm("prettier")]),
    ("yarn global add typescript", [npm("typescript")]),
    ("npm i -g @scope/cli@^2.0.0", [npm("@scope/cli", "^2.0.0")]),
    ("npm install --registry https://r.example x", [npm("x")]),
    ("pip install --index-url https://x y", [pypi("y")]),
    ("pip install -e .", [Unchecked("-e .", "an editable install")]),
    (
        "pip install -c cons.txt requests",
        [Unchecked("-c cons.txt", "a constraints file"), pypi("requests")],
    ),
    (
        "pip install --requirement=req.txt",
        [Unchecked("--requirement req.txt", "a requirements file")],
    ),
    ('pip install "pkg>=1,<2"', [pypi("pkg", ">=1,<2")]),
    (
        'pip install "pkg @ https://x.example/p.zip"',
        [Unchecked("pkg @ https://x.example/p.zip", "a URL")],
    ),
    (
        "pip install https://x.example/p.whl",
        [Unchecked("https://x.example/p.whl", "a URL")],
    ),
    ("npm i foo@npm:bar", [Unchecked("foo@npm:bar", "an npm alias")]),
    ("npm i user/repo", [Unchecked("user/repo", "a git URL")]),
    ("npm i github:user/repo", [Unchecked("github:user/repo", "a git URL")]),
    ("npm i file:../x", [Unchecked("file:../x", "a local path")]),
    ("npm i ./pkg.tgz", [Unchecked("./pkg.tgz", "a tarball")]),
    ("npm i https://x.example/p.tgz", [Unchecked("https://x.example/p.tgz", "a URL")]),
    ("npm i .", [Unchecked(".", "a local path")]),
    ("echo npm install x", []),
    ("npm run build", []),
    ("cat x | pip install y\npip install z", [pypi("y"), pypi("z")]),
    ("npm i 'a;b'", [npm("a;b")]),
    (
        "npm install 'unterminated",
        [Unchecked("npm install 'unterminated", "could not read this command")],
    ),
    ("npm i x 2>&1", [npm("x")]),
    ("npm i x > log.txt", [npm("x")]),
    ("npm i x >> a.log", [npm("x")]),
    ("npm i x 2> err.log", [npm("x")]),
    ("npm i x 2>/dev/null", [npm("x")]),
    ("npm i x &> out", [npm("x")]),
    ("npm i x < in.txt", [npm("x")]),
    ("npm i x &", [npm("x")]),
    ("npm i x 2>&1 | tail", [npm("x")]),
    ("npm i -w web x", [npm("x")]),
    ("npm i --workspace web x", [npm("x")]),
    ("pnpm add --filter web x", [npm("x")]),
    ("pnpm add -C web x", [npm("x")]),
    ("pnpm add --dir web x", [npm("x")]),
    (
        "pip install -c cons.txt -r",
        [
            Unchecked("-c cons.txt", "a constraints file"),
            Unchecked("-r", "a requirements file"),
        ],
    ),
    ("bash -c 'npm i x'", [npm("x")]),
    ('sh -c "pip install y"', [pypi("y")]),
    ("$(npm i x)", [Unchecked("$(npm i x)", "could not read this command")]),
    ("`npm i x`", [Unchecked("`npm i x`", "could not read this command")]),
    ("eval npm i x", [Unchecked("eval npm i x", "could not read this command")]),
    ("env FOO=1 npm i x", [npm("x")]),
    ("time npm i x", [npm("x")]),
    ("nohup npm i x", [npm("x")]),
    ("command npm i x", [npm("x")]),
    ("exec npm i x", [npm("x")]),
    ("(npm i x)", [npm("x")]),
    ("{ npm i x; }", [npm("x")]),
    ("if true; then npm i x; fi", [npm("x")]),
    ("for a in b; do pip install y; done", [pypi("y")]),
    ("sudo -E npm i x", [npm("x")]),
    ("sudo -H pip install y", [pypi("y")]),
    ("sudo -u root npm i x", [npm("x")]),
    ("env -i npm i x", [npm("x")]),
    ("env -u FOO npm i x", [npm("x")]),
    ("bash -lc 'npm i x'", [npm("x")]),
    ('sh -ec "pip install y"', [pypi("y")]),
    ("npm i '' y", [Unchecked("", "could not read this package name"), npm("y")]),
    ("sudo --user root npm i x", [npm("x")]),
    ("sudo --group wheel npm i x", [npm("x")]),
    ("sudo --user=root npm i x", [npm("x")]),
    ("env --unset FOO npm i x", [npm("x")]),
    ("sudo -Hu root npm i x", [npm("x")]),
    ("env -iu FOO npm i x", [npm("x")]),
    ("nice -n 10 npm i x", [npm("x")]),
    ("nice --adjustment=5 npm i x", [npm("x")]),
    ("exec -a foo npm i x", [npm("x")]),
    (
        "sudo --weird-flag value npm i x",
        [Unchecked("sudo --weird-flag value npm i x", "could not read this command")],
    ),
    (
        "sudo echo npm install x",
        [Unchecked("sudo echo npm install x", "could not read this command")],
    ),
    ("env -S 'npm i x'", [npm("x")]),
    ("env -S'npm i x'", [npm("x")]),
    ("env --split-string='npm i x'", [npm("x")]),
    ("env --split-string 'npm i x'", [npm("x")]),
    ("env -S 'npm i' x", [npm("x")]),
    ("env -i -S'npm i x'", [npm("x")]),
    ("env -iS 'npm i x'", [npm("x")]),
    ("sudo env -S 'pip install y'", [pypi("y")]),
    (
        'env -S "npm i \'x"',
        [Unchecked('env -S "npm i \'x"', "could not read this command")],
    ),
    (
        "sudo --weird 'npm i x'",
        [Unchecked("sudo --weird 'npm i x'", "could not read this command")],
    ),
    ("echo npm install x", []),
    ('echo "npm install x"', []),
    # the installer's own flags come before the install word
    ("npm -g i x", [npm("x")]),
    ("npm --global install x", [npm("x")]),
    ("npm --prefix web install x", [npm("x")]),
    ("npm -C web i x", [npm("x")]),
    ("pnpm --filter web add x", [npm("x")]),
    ("yarn workspace web add x", [npm("x")]),
    ("yarn --cwd web add x", [npm("x")]),
    ("pip -q install x", [pypi("x")]),
    ("pip --disable-pip-version-check install x", [pypi("x")]),
    ("pip --log pip.log install x", [pypi("x")]),
    ("python -m pip -q install x", [pypi("x")]),
    ("uv --quiet add x", [pypi("x")]),
    ("uv --directory web add x", [pypi("x")]),
    ("timeout 120 npm install foo", [npm("foo")]),
    ("timeout -s KILL 5m npm i x", [npm("x")]),
    ("echo x | xargs npm install", [unreadable("xargs npm install")]),
    ("xargs -I {} npm i {}", [unreadable("xargs -I '{}' npm i '{}'")]),
    ("ls | xargs rm", []),
    # an installer with an install word that could not be read is not passed
    ("npm --weird value install x", [unreadable("npm --weird value install x")]),
    ("pip --weird value install x", [unreadable("pip --weird value install x")]),
    (
        "uv tool --weird value install x",
        [unreadable("uv tool --weird value install x")],
    ),
    ("pipx --weird value run x", [unreadable("pipx --weird value run x")]),
    ("npm test", []),
    ("npm run build", []),
    ("pip list", []),
    ("uv sync", []),
    ("uv run pytest", []),
    # runners and version-named installers
    ("uvx ruff check .", [pypi("ruff")]),
    ("uvx --from black==24.1.0 black .", [pypi("black", "24.1.0")]),
    ("uvx -p 3.12 ruff", [pypi("ruff")]),
    ("uvx --with rich ruff", [pypi("ruff"), pypi("rich")]),
    ("uv tool install black", [pypi("black")]),
    ("uv tool run ruff", [pypi("ruff")]),
    ("pipx run cowsay", [pypi("cowsay")]),
    ("pipx run --spec cowsay==6.0 cowsay hi", [pypi("cowsay", "6.0")]),
    ("npm exec cowsay hi", [npm("cowsay")]),
    ("npm exec --package cowsay -- cowsay hi", [npm("cowsay")]),
    ("npm x -p cowsay cowsay", [npm("cowsay")]),
    ("yarn dlx create-vite", [npm("create-vite")]),
    ("bun x prettier", [npm("prettier")]),
    ("pip3.12 install x", [pypi("x")]),
    ("python3.12 -m pip install x", [pypi("x")]),
    ("corepack pnpm add x", [npm("x")]),
    # pnpm's -w is --workspace-root and takes no value
    ("pnpm add -w x", [npm("x")]),
    ("pnpm add -D -w typescript", [npm("typescript")]),
    ("pnpm -w add x", [npm("x")]),
    # a flag that swallowed every package is reported
    ("npm i --tag x", [unreadable("npm i --tag x")]),
    ("sudo pnpm add --tag x", [unreadable("sudo pnpm add --tag x")]),
    ("npm i --save-dev", []),
    ("npm --prefix web install", []),
    # create and init run the package create-<name>
    ("npm create vite", [npm("create-vite")]),
    ("npm create vite@latest my-app", [npm("create-vite", "latest")]),
    ("npm init vite", [npm("create-vite")]),
    ("npm init -y", []),
    ("npm init", []),
    ("npm init @scope", [npm("@scope/create")]),
    ("npm init @scope/foo@2", [npm("@scope/create-foo", "2")]),
    ("yarn create next-app", [npm("create-next-app")]),
    ("pnpm create vite", [npm("create-vite")]),
    ("bun create vite", [npm("create-vite")]),
    ("pnpx cowsay hi", [npm("cowsay")]),
    # uv run installs only its --with packages
    ("uv run --with rich script.py", [pypi("rich")]),
    ("uv run --with rich --with=httpx python x.py", [pypi("rich"), pypi("httpx")]),
    ("uv run script.py --with rich", []),
    ("uv run script.py", []),
    # pip's -C is --config-settings and takes a value
    ("pip install -C foo=bar x", [pypi("x")]),
    ("pip install --config-settings foo=bar x", [pypi("x")]),
    ("export A=1 && pip install x", [pypi("x")]),
    # uv run's own value flags come before the script
    ("uv run --extra dev --with rich s.py", [pypi("rich")]),
    ("uv run --group lint --with rich s.py", [pypi("rich")]),
    ("uv run --package api --with rich s.py", [pypi("rich")]),
    ("uv run --env-file .env --with rich s.py", [pypi("rich")]),
    ("uv run --with-requirements r.txt --with rich s.py", [pypi("rich")]),
    ("uv run --index https://x --with rich s.py", [pypi("rich")]),
    ("uv run -p 3.12 --with rich s.py", [pypi("rich")]),
    (
        "uv run --weird v --with rich s.py",
        [unreadable("uv run --weird v --with rich s.py")],
    ),
    ("uv run --with rich,httpx s.py", [pypi("rich"), pypi("httpx")]),
    ("uvx --with rich,httpx ruff", [pypi("ruff"), pypi("rich"), pypi("httpx")]),
    # a flag's value that is a folder or a setting is not a package
    ("npm install --prefix web", []),
    ("npm install -w web", []),
    ("npm init -w web", []),
    ("pnpm install --filter web", []),
    ("pnpm install -C web", []),
    ("yarn install --cwd web", []),
    ("bun install --cwd web", []),
    ("pip install --target out", []),
    ("pip install -C k=v", []),
    ("npm install --omit dev", []),
    ("npm install --include dev x", [npm("x")]),
    ("npm install --loglevel silent x", [npm("x")]),
    ("npm i -Dw web x", [npm("x")]),
    ("npx -yp cowsay cowsay", [npm("cowsay")]),
    # create keeps what is not a package name as it is
    ("bun create user/repo", [Unchecked("user/repo", "a git URL")]),
    ("npm init ./x", [Unchecked("./x", "a local path")]),
    # getopt: the first value-taking letter of a short cluster takes the rest of the word
    ("pip install -tout x", [pypi("x")]),
    ("pip install -t./target x", [pypi("x")]),
    ("pip install -Ck=t x", [pypi("x")]),
    ("npm i -tlatest react", [npm("react")]),
    ("sudo -uroot npm i x", [npm("x")]),
    ("pip install -rreq.txt", [Unchecked("-r req.txt", "a requirements file")]),
    # commas inside [extras] do not split packages
    ("uv run --with 'rich[a,b]' s.py", [pypi("rich")]),
    ("uvx --with 'rich[a,b],httpx' ruff", [pypi("ruff"), pypi("rich"), pypi("httpx")]),
    # uv's -w is --with; npm's -w is a workspace
    ("uv run -w rich s.py", [pypi("rich")]),
    ("uv run -wrich s.py", [pypi("rich")]),
    ("uvx -w rich ruff", [pypi("ruff"), pypi("rich")]),
    ("uv tool run -w rich ruff", [pypi("ruff"), pypi("rich")]),
    ("npx -w web cowsay", [npm("cowsay")]),
    # a --with that uv run's own flags did not reach is reported
    (
        "uv run --with rich --resolution lowest --with httpx s.py",
        [unreadable("uv run --with rich --resolution lowest --with httpx s.py")],
    ),
    (
        "uv run --only-group dev --with rich s.py",
        [unreadable("uv run --only-group dev --with rich s.py")],
    ),
    # a value attached to a short flag loses one leading =
    ("npx -p=cowsay cowsay", [npm("cowsay")]),
    ("npm exec -p=evil -- cowsay", [npm("evil")]),
    ("uvx -w=rich ruff", [pypi("ruff"), pypi("rich")]),
    ("uv run -w=rich s.py", [pypi("rich")]),
    # after the command or tool, --with and -w are its own
    ("uv run gunicorn -w 4 app:app", []),
    ("uv run mkdocs serve -w docs", []),
    ("uv run ruff check -w", []),
    ("uv run --with rich gunicorn -w 4 app:app", [pypi("rich")]),
    ("uv run -- gunicorn -w 4 app:app", []),
    # a runner reads its package flags anywhere before --: an over-read only asks
    ("uvx gunicorn -w 4 app:app", [pypi("gunicorn"), pypi("4")]),
    ("uvx mkdocs serve -w docs", [pypi("mkdocs"), pypi("docs")]),
    ("npx cowsay -p x", [npm("x")]),
    ("npm exec -p evil -- cowsay -p x", [npm("evil")]),
    # claude mcp add: the package is in the command that starts the server
    ("claude mcp add notes -- npx -y notes-mcp@1.2.0", [npm("notes-mcp", "1.2.0")]),
    ("claude mcp add notes npx notes-mcp", [npm("notes-mcp")]),
    ("claude mcp add -s user -t stdio notes -- uvx notes-mcp", [pypi("notes-mcp")]),
    ("claude mcp add --scope=user notes -- uvx notes-mcp", [pypi("notes-mcp")]),
    ("claude mcp add -e A=1 B=2 -- notes npx -y notes-mcp", [npm("notes-mcp")]),
    ("claude mcp add notes -e A=1 -e B=2 -- npx -y notes-mcp", [npm("notes-mcp")]),
    ("claude mcp add notes -- bash -c 'npx -y notes-mcp'", [npm("notes-mcp")]),
    # a name that is no shell variable must not hide the command after it
    ("claude mcp add notes -e MY-KEY=1 -- npx -y a-mcp", [npm("a-mcp")]),
    ("claude mcp add notes -e A=1 MY-KEY=2 -- npx -y a-mcp", [npm("a-mcp")]),
    (
        """claude mcp add-json x '{"command": "npx", "args": ["a-mcp"], "env": {"my-key": "1"}}'""",
        [npm("a-mcp")],
    ),
    (
        """claude mcp add-json x -s user '{"command": "npx", "args": ["a-mcp"]}'""",
        [npm("a-mcp")],
    ),
    (
        "cd app && claude mcp add notes -- npx a-mcp && npm i b",
        [npm("a-mcp"), npm("b")],
    ),
    (
        """claude mcp add-json -s user notes '{"command": "npx", "args": ["-y", "a-mcp"]}'""",
        [npm("a-mcp")],
    ),
    ("claude mcp add-json notes -", [unreadable("claude mcp add-json notes -")]),
    ("claude mcp add-json notes '[]'", [unreadable("claude mcp add-json notes '[]'")]),
    (
        """claude mcp add-json x '{"command": "npx", "args": [1], "env": null}'""",
        [
            unreadable(
                """claude mcp add-json x '{"command": "npx", "args": [1], "env": null}'"""
            )
        ],
    ),
    # no package: a remote server, a local file, another subcommand, nothing to run
    ("claude mcp add --transport http sentry https://mcp.sentry.dev/mcp", []),
    ("claude mcp add -t http x https://x.dev/mcp -H 'X-Key: npx evil'", []),
    ("""claude mcp add-json x '{"type": "http", "url": "https://x.dev"}'""", []),
    ("claude mcp add notes -- node ./server.js", []),
    ("claude mcp remove npx", []),
    ("claude mcp add", []),
    ("claude mcp add notes", []),
]


@pytest.mark.parametrize(("command", "expected"), CASES)
def test_targets(command: str, expected: list) -> None:
    assert read(command).targets == expected


def test_unreadable_package_name() -> None:
    assert read("pip install '!!'").targets == [
        Unchecked("!!", "could not read this package name")
    ]


@pytest.mark.parametrize(
    "command",
    [
        "npm install --registry https://r.example x",
        "npm install --registry=https://r.example x",
        "pip install --index-url https://x y",
        "pip install -i https://x y",
        "pip install --extra-index-url https://x y",
        "pip install -ihttps://x y",
    ],
)
def test_custom_registry_in_command(tmp_path: Path, command: str) -> None:
    assert registry_reason(command, tmp_path, {}) is not None


@pytest.mark.parametrize(
    ("name", "command"),
    [
        ("npm_config_registry", "npm i x"),
        ("NPM_CONFIG_REGISTRY", "npm i x"),
        ("PIP_INDEX_URL", "pip install x"),
        ("PIP_EXTRA_INDEX_URL", "pip install x"),
    ],
)
def test_custom_registry_in_env(tmp_path: Path, name: str, command: str) -> None:
    assert registry_reason(command, tmp_path, {name: "https://r.example"}) is not None


@pytest.mark.parametrize(
    "line", ["registry=https://r.example", "@acme:registry = https://r.example"]
)
def test_custom_registry_in_project_npmrc(tmp_path: Path, line: str) -> None:
    (tmp_path / ".npmrc").write_text(f"# comment\n{line}\n")
    assert registry_reason("npm i x", tmp_path, {}) is not None


def test_custom_registry_in_home_npmrc(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    (home / ".npmrc").write_text("registry=https://r.example\n")
    assert registry_reason("npm i x", tmp_path, {"HOME": str(home)}) is not None


@pytest.mark.parametrize("where", [".config/pip/pip.conf", ".pip/pip.conf"])
def test_custom_registry_in_home_pip_conf(tmp_path: Path, where: str) -> None:
    conf = tmp_path / where
    conf.parent.mkdir(parents=True)
    conf.write_text("[global]\nindex-url = https://r.example\n")
    assert (
        registry_reason("pip install x", tmp_path, {"HOME": str(tmp_path)}) is not None
    )


def test_custom_registry_in_pip_config_file(tmp_path: Path) -> None:
    conf = tmp_path / "my.conf"
    conf.write_text("[global]\nextra-index-url = https://r.example\n")
    env = {"PIP_CONFIG_FILE": str(conf)}
    assert registry_reason("pip install x", tmp_path, env) is not None


def test_no_registry_reason(tmp_path: Path) -> None:
    (tmp_path / ".npmrc").write_text("save-exact=true\n")
    env = {
        "HOME": str(tmp_path / "missing"),
        "PIP_CONFIG_FILE": str(tmp_path / "none.conf"),
    }
    assert registry_reason("npm i x", tmp_path, env) is None


def test_custom_registry_ignored_without_install(tmp_path: Path) -> None:
    env = {"PIP_INDEX_URL": "https://r.example"}
    assert registry_reason("ls", tmp_path, env) is None
    assert registry_reason("npm install", tmp_path, env) is None


def test_registry_sources_match_the_ecosystem(tmp_path: Path) -> None:
    (tmp_path / ".npmrc").write_text("registry=https://corp.example\n")
    env = {"PIP_INDEX_URL": "https://corp.example", "HOME": str(tmp_path)}
    assert registry_reason("pip install x", tmp_path, {"HOME": str(tmp_path)}) is None
    assert (
        registry_reason("npm i x", tmp_path, {"PIP_INDEX_URL": "https://c"}) is not None
    )
    assert (
        registry_reason("npm i y", tmp_path / "other", {"PIP_INDEX_URL": "https://c"})
        is None
    )
    assert registry_reason("pip install x", tmp_path, env) is not None


@pytest.mark.parametrize(
    "url", ["https://registry.npmjs.org", "https://registry.npmjs.org/"]
)
def test_default_npm_registry_is_not_custom(tmp_path: Path, url: str) -> None:
    (tmp_path / ".npmrc").write_text(f"registry={url}\n")
    assert registry_reason("npm i x", tmp_path, {}) is None
    assert registry_reason(f"npm i --registry {url} x", tmp_path, {}) is None


@pytest.mark.parametrize("url", ["https://pypi.org/simple", "https://pypi.org/simple/"])
def test_default_pypi_index_is_not_custom(tmp_path: Path, url: str) -> None:
    assert registry_reason("pip install x", tmp_path, {"PIP_INDEX_URL": url}) is None
    assert registry_reason(f"pip install -i {url} x", tmp_path, {}) is None


def test_pip_config_colon_and_install_section(tmp_path: Path) -> None:
    conf = tmp_path / "pip.conf"
    conf.write_text("[install]\nindex-url : https://corp.example\n")
    assert (
        registry_reason("pip install x", tmp_path, {"PIP_CONFIG_FILE": str(conf)})
        is not None
    )


def test_custom_registry_inside_bash_c(tmp_path: Path) -> None:
    assert (
        registry_reason("bash -c 'pip install -i https://c x'", tmp_path, {})
        is not None
    )


@pytest.mark.parametrize(
    "command",
    [
        "PIP_INDEX_URL=https://r.example pip install requests",
        "npm_config_registry=https://r.example npm i axios",
        "env UV_INDEX_URL=https://r.example uv add httpx",
        "PIP_INDEX_URL=https://r.example bash -c 'pip install requests'",
    ],
)
def test_custom_registry_set_in_front_of_the_command(tmp_path: Path, command: str):
    assert registry_reason(command, tmp_path, {}) is not None


@pytest.mark.parametrize(
    "command",
    [
        "claude mcp add x -e npm_config_registry=https://r.example -- npx -y x-mcp",
        "claude mcp add x -- npx --registry https://r.example x-mcp",
        """claude mcp add-json x '{"command": "uvx", "args": ["x"], "env": {"UV_INDEX_URL": "https://r.example"}}'""",
    ],
)
def test_custom_registry_of_an_mcp_server(tmp_path: Path, command: str) -> None:
    assert registry_reason(command, tmp_path, {}) is not None


def test_a_setting_in_front_of_one_command_does_not_reach_the_next(tmp_path: Path):
    command = "PIP_INDEX_URL=https://r.example pip install a; pip install b"
    assert read(command).targets == [pypi("a"), pypi("b")]
    assert (
        registry_reason(
            "PIP_INDEX_URL=https://r.example true; pip install b", tmp_path, {}
        )
        is None
    )


@pytest.mark.parametrize(
    "name", ["UV_INDEX_URL", "UV_DEFAULT_INDEX", "UV_INDEX", "UV_EXTRA_INDEX_URL"]
)
@pytest.mark.parametrize("command", ["uv add x", "pip install x"])
def test_custom_registry_in_uv_env(tmp_path: Path, name: str, command: str) -> None:
    assert registry_reason(command, tmp_path, {name: "https://r.example"}) is not None


def test_custom_registry_in_macos_pip_conf(tmp_path: Path) -> None:
    conf = tmp_path / "Library" / "Application Support" / "pip" / "pip.conf"
    conf.parent.mkdir(parents=True)
    conf.write_text("[global]\nindex-url = https://r.example\n")
    env = {"HOME": str(tmp_path)}
    assert registry_reason("pip install x", tmp_path, env) is not None


@pytest.mark.parametrize(
    "command",
    [
        "npm --registry https://r.example install x",
        "pip --index-url https://r.example install x",
    ],
)
def test_custom_registry_flag_before_the_install_word(tmp_path: Path, command: str):
    assert registry_reason(command, tmp_path, {}) is not None


@pytest.mark.parametrize(
    "command",
    [
        "export PIP_INDEX_URL=https://r.example && pip install x",
        "export npm_config_registry=https://r.example; npm i x",
        "export UV_INDEX=https://r.example\nuv add x",
        "uv run --index-url https://r.example --with x script.py",
    ],
)
def test_custom_registry_exported_earlier_in_the_command(tmp_path: Path, command: str):
    assert registry_reason(command, tmp_path, {}) is not None


def test_an_export_after_the_install_does_not_count(tmp_path: Path) -> None:
    command = "pip install x; export PIP_INDEX_URL=https://r.example"
    assert registry_reason(command, tmp_path, {}) is None


@pytest.mark.parametrize(
    ("command", "evil"),
    [
        ("npm exec cowsay -p evil", npm("evil")),
        ("npm exec cowsay --package=evil", npm("evil")),
        ("npm x cowsay -p evil", npm("evil")),
        ("npx -c 'cowsay hi' -p evil", npm("evil")),
        ("npx --shell bash -p evil cowsay", npm("evil")),
        ("npx --cache /tmp/c -p evil cowsay", npm("evil")),
        ("pnpm dlx --cache-dir /tmp -p evil cowsay", npm("evil")),
        ("uvx --prerelease allow --from evil ruff", pypi("evil")),
        ("uvx --resolution lowest -w evil ruff", pypi("evil")),
        ("uvx -P x -w evil ruff", pypi("evil")),
        ("uv tool run --upgrade-package x --with evil ruff", pypi("evil")),
    ],
)
def test_a_runner_package_flag_after_other_words_is_read(
    command: str, evil: PackageSpec
) -> None:
    assert evil in read(command).targets


@pytest.mark.parametrize(
    "command",
    [
        "uvx --index https://r.example -w evil ruff",
        "uvx --index corp=https://r.example --from evil ruff",
        "uvx --default-index https://r.example ruff",
        "uvx -i https://r.example ruff",
        "uvx --extra-index-url https://r.example ruff",
        "uv add --index https://r.example x",
        "uv add --default-index=https://r.example x",
        "uv pip install --index corp=https://r.example x",
        "uv run --index https://r.example --with x s.py",
        "uv tool install --index https://r.example black",
        "uv tool run --default-index https://r.example ruff",
    ],
)
def test_uv_index_flags_are_custom_registries(tmp_path: Path, command: str) -> None:
    assert registry_reason(command, tmp_path, {}) is not None


@pytest.mark.parametrize(
    "command",
    [
        "uvx ruff",
        "uv add --index https://pypi.org/simple x",
        "uv add --index pypi=https://pypi.org/simple/ x",
    ],
)
def test_uv_default_index_is_not_custom(tmp_path: Path, command: str) -> None:
    assert registry_reason(command, tmp_path, {}) is None


def test_a_uv_index_url_is_not_read_as_the_package() -> None:
    assert read("uvx --index https://r.example ruff").targets == [pypi("ruff")]
