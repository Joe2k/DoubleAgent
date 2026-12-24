from pathlib import Path

import pytest

from doubleagent.install.commands import Unchecked, custom_registry, targets
from doubleagent.install.registry import PackageSpec


def npm(name: str, version: str | None = None) -> PackageSpec:
    return PackageSpec("npm", name, version)


def pypi(name: str, version: str | None = None) -> PackageSpec:
    return PackageSpec("pypi", name, version)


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
]


@pytest.mark.parametrize(("command", "expected"), CASES)
def test_targets(command: str, expected: list) -> None:
    assert targets(command) == expected


def test_unreadable_package_name() -> None:
    assert targets("pip install '!!'") == [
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
    ],
)
def test_custom_registry_in_command(tmp_path: Path, command: str) -> None:
    assert custom_registry(command, tmp_path, {}) is not None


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
    assert custom_registry(command, tmp_path, {name: "https://r.example"}) is not None


@pytest.mark.parametrize(
    "line", ["registry=https://r.example", "@acme:registry = https://r.example"]
)
def test_custom_registry_in_project_npmrc(tmp_path: Path, line: str) -> None:
    (tmp_path / ".npmrc").write_text(f"# comment\n{line}\n")
    assert custom_registry("npm i x", tmp_path, {}) is not None


def test_custom_registry_in_home_npmrc(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    (home / ".npmrc").write_text("registry=https://r.example\n")
    assert custom_registry("npm i x", tmp_path, {"HOME": str(home)}) is not None


@pytest.mark.parametrize("where", [".config/pip/pip.conf", ".pip/pip.conf"])
def test_custom_registry_in_home_pip_conf(tmp_path: Path, where: str) -> None:
    conf = tmp_path / where
    conf.parent.mkdir(parents=True)
    conf.write_text("[global]\nindex-url = https://r.example\n")
    assert (
        custom_registry("pip install x", tmp_path, {"HOME": str(tmp_path)}) is not None
    )


def test_custom_registry_in_pip_config_file(tmp_path: Path) -> None:
    conf = tmp_path / "my.conf"
    conf.write_text("[global]\nextra-index-url = https://r.example\n")
    env = {"PIP_CONFIG_FILE": str(conf)}
    assert custom_registry("pip install x", tmp_path, env) is not None


def test_no_custom_registry(tmp_path: Path) -> None:
    (tmp_path / ".npmrc").write_text("save-exact=true\n")
    env = {
        "HOME": str(tmp_path / "missing"),
        "PIP_CONFIG_FILE": str(tmp_path / "none.conf"),
    }
    assert custom_registry("npm i x", tmp_path, env) is None


def test_custom_registry_ignored_without_install(tmp_path: Path) -> None:
    env = {"PIP_INDEX_URL": "https://r.example"}
    assert custom_registry("ls", tmp_path, env) is None
    assert custom_registry("npm install", tmp_path, env) is None


def test_registry_sources_match_the_ecosystem(tmp_path: Path) -> None:
    (tmp_path / ".npmrc").write_text("registry=https://corp.example\n")
    env = {"PIP_INDEX_URL": "https://corp.example", "HOME": str(tmp_path)}
    assert custom_registry("pip install x", tmp_path, {"HOME": str(tmp_path)}) is None
    assert (
        custom_registry("npm i x", tmp_path, {"PIP_INDEX_URL": "https://c"}) is not None
    )
    assert (
        custom_registry("npm i y", tmp_path / "other", {"PIP_INDEX_URL": "https://c"})
        is None
    )
    assert custom_registry("pip install x", tmp_path, env) is not None


@pytest.mark.parametrize(
    "url", ["https://registry.npmjs.org", "https://registry.npmjs.org/"]
)
def test_default_npm_registry_is_not_custom(tmp_path: Path, url: str) -> None:
    (tmp_path / ".npmrc").write_text(f"registry={url}\n")
    assert custom_registry("npm i x", tmp_path, {}) is None
    assert custom_registry(f"npm i --registry {url} x", tmp_path, {}) is None


@pytest.mark.parametrize("url", ["https://pypi.org/simple", "https://pypi.org/simple/"])
def test_default_pypi_index_is_not_custom(tmp_path: Path, url: str) -> None:
    assert custom_registry("pip install x", tmp_path, {"PIP_INDEX_URL": url}) is None
    assert custom_registry(f"pip install -i {url} x", tmp_path, {}) is None


def test_pip_config_colon_and_install_section(tmp_path: Path) -> None:
    conf = tmp_path / "pip.conf"
    conf.write_text("[install]\nindex-url : https://corp.example\n")
    assert (
        custom_registry("pip install x", tmp_path, {"PIP_CONFIG_FILE": str(conf)})
        is not None
    )


def test_custom_registry_inside_bash_c(tmp_path: Path) -> None:
    assert (
        custom_registry("bash -c 'pip install -i https://c x'", tmp_path, {})
        is not None
    )
