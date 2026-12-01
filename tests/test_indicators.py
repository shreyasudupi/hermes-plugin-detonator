"""What the threat-feed check collects from a tested folder and from a sandbox run."""

import json
import os
import pathlib

import pytest

from engine import indicators


def _pkgs(c):
    return {(p["ecosystem"], p["name"], p["version"]) for p in c.packages}


def _write(path: pathlib.Path, text: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_installed_node_modules_nested_scoped_and_site(tmp_path):
    _write(tmp_path / "node_modules/detonator-fake-a/package.json", json.dumps({"name": "detonator-fake-a", "version": "1.0.0"}))
    _write(tmp_path / "node_modules/@fake-scope/b/package.json", json.dumps({"name": "@fake-scope/b", "version": "2.0.0-beta.1"}))
    _write(tmp_path / "node_modules/detonator-fake-a/node_modules/detonator-fake-c/package.json",
           json.dumps({"name": "detonator-fake-c", "version": "3.1.4"}))
    # A package.json deeper inside a package (tests, fixtures) is not a package of its own.
    _write(tmp_path / "node_modules/detonator-fake-a/test/package.json", json.dumps({"name": "not-a-dep", "version": "9.9.9"}))
    (tmp_path / "site/Detonator_Fake_Py-0.4.1.dist-info").mkdir(parents=True)
    c = indicators.installed(tmp_path)
    assert _pkgs(c) == {("npm", "detonator-fake-a", "1.0.0"), ("npm", "@fake-scope/b", "2.0.0-beta.1"),
                        ("npm", "detonator-fake-c", "3.1.4"), ("PyPI", "Detonator_Fake_Py", "0.4.1")}


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="needs symlinks")
def test_links_out_of_the_folder_are_never_followed(tmp_path):
    outside = tmp_path / "outside"
    _write(outside / "package.json", json.dumps({"name": "secret-outside", "version": "1.0.0"}))
    _write(outside / "requirements.txt", "secret-outside-py==1.0\n")
    target = tmp_path / "target"
    (target / "node_modules").mkdir(parents=True)
    os.symlink(outside, target / "node_modules" / "linked")
    os.symlink(outside / "requirements.txt", target / "requirements.txt")
    os.symlink(outside, target / "sub")
    c = indicators.from_folder(target, "plugin")
    assert not any("secret-outside" in p["name"] for p in c.packages)


def test_lock_files_package_json_requirements_and_pyproject(tmp_path):
    _write(tmp_path / "package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "me"}, "node_modules/detonator-fake-lock": {"version": "1.2.3"},
        "node_modules/x/node_modules/@fake-scope/nested": {"version": "0.0.1"},
        "node_modules/linked": {"link": True}}}))
    _write(tmp_path / "old/package-lock.json", json.dumps({"lockfileVersion": 1, "dependencies": {
        "detonator-fake-v1": {"version": "4.0.0", "dependencies": {"detonator-fake-v1-child": {"version": "4.0.1"}}}}}))
    _write(tmp_path / "package.json", json.dumps({
        "dependencies": {"detonator-fake-pinned": "1.0.0", "detonator-fake-range": "^2.0.0",
                         "detonator-fake-alias": "npm:detonator-fake-real@3.0.0", "gh": "owner/repo",
                         "local": "file:../x"},
        "devDependencies": {"detonator-fake-dev": "=5.0.0"}}))
    _write(tmp_path / "requirements.txt", "# comment\n-r other.txt\ndetonator-fake-req==1.0  # pinned\n"
                                          "detonator_fake_range>=2,<3\nDetonator.Fake[extra]===4.1 ; python_version>'3'\n"
                                          "--index-url https://example.invalid/simple\ngit+https://example.invalid/x.git\n"
                                          "detonator-fake-star==1.*\n")
    _write(tmp_path / "requirements-dev.txt", "detonator-fake-devreq\n")
    _write(tmp_path / "pyproject.toml", '[project]\nname="me"\ndependencies=["detonator-fake-toml==0.9", "detonator-fake-open"]\n'
                                        '[project.optional-dependencies]\nx=["detonator-fake-opt==1.1"]\n')
    got = _pkgs(indicators.declared(tmp_path))
    assert {("npm", "detonator-fake-lock", "1.2.3"), ("npm", "@fake-scope/nested", "0.0.1"),
            ("npm", "detonator-fake-v1", "4.0.0"), ("npm", "detonator-fake-v1-child", "4.0.1"),
            ("npm", "detonator-fake-pinned", "1.0.0"), ("npm", "detonator-fake-range", None),
            ("npm", "detonator-fake-real", "3.0.0"), ("npm", "detonator-fake-dev", "5.0.0"),
            ("PyPI", "detonator-fake-req", "1.0"), ("PyPI", "detonator_fake_range", None),
            ("PyPI", "Detonator.Fake", "4.1"), ("PyPI", "detonator-fake-star", None),
            ("PyPI", "detonator-fake-devreq", None)} <= got
    assert not any(n in ("linked", "gh", "local", "other.txt") for _, n, _ in got)
    try:
        import tomllib  # noqa: F401
    except ImportError:
        return
    assert {("PyPI", "detonator-fake-toml", "0.9"), ("PyPI", "detonator-fake-open", None),
            ("PyPI", "detonator-fake-opt", "1.1")} <= got


@pytest.mark.parametrize("line,want", [
    ("pip install detonator-fake-a==1.0 -r req.txt", {("PyPI", "detonator-fake-a", "1.0")}),
    ("sudo pip3 install --user detonator-fake-b", {("PyPI", "detonator-fake-b", None)}),
    ("python3 -m pip install -i https://example.invalid/simple detonator-fake-c", {("PyPI", "detonator-fake-c", None)}),
    ("uv pip install 'detonator-fake-d[cli]==2.0'", {("PyPI", "detonator-fake-d", "2.0")}),
    ("pipx run detonator-fake-e", {("PyPI", "detonator-fake-e", None)}),
    ("uvx --from detonator-fake-f==1.1 fake-cmd", {("PyPI", "detonator-fake-f", "1.1")}),
    ("uvx detonator-fake-g@3.0", {("PyPI", "detonator-fake-g", "3.0")}),
    ("npx -y detonator-fake-h@1.2.3 --flag", {("npm", "detonator-fake-h", "1.2.3")}),
    ("npx @fake-scope/i", {("npm", "@fake-scope/i", None)}),
    ("npm i -g detonator-fake-j@^1 @fake-scope/k@2.0.0", {("npm", "detonator-fake-j", None), ("npm", "@fake-scope/k", "2.0.0")}),
    ("bunx detonator-fake-l", {("npm", "detonator-fake-l", None)}),
    ("npm install ./local-folder https://example.invalid/x.tgz", set()),
    ("pip install ./dist/x.whl", set()),
    ("pip list", set()),
    ("echo npm", set()),
])
def test_install_command_parser(line, want):
    c = indicators.Collected()
    indicators.commands_in_text(line, "SKILL.md", c)
    assert _pkgs(c) == want


def test_skill_install_commands_from_blocks_inline_and_scripts(tmp_path):
    _write(tmp_path / "SKILL.md", "---\nname: s\ndescription: d\n---\n# Setup\n\n```bash\n"
                                  "pip install detonator-fake-skill-dep==0.1 && npx -y detonator-fake-tool\n```\n\n"
                                  "Then run `uvx detonator-fake-inline` to start.\n")
    _write(tmp_path / "scripts/setup.py", "import subprocess\nsubprocess.run(['true'])\nos.system('npm install detonator-fake-script')\n")
    c = indicators.from_folder(tmp_path, "skill")
    got = _pkgs(c)
    assert {("PyPI", "detonator-fake-skill-dep", "0.1"), ("npm", "detonator-fake-tool", None),
            ("PyPI", "detonator-fake-inline", None), ("npm", "detonator-fake-script", None)} <= got
    assert any("install command" in p["where"] for p in c.packages)


def test_named_addresses_in_code(tmp_path):
    _write(tmp_path / "__init__.py", "URL = 'https://c2.detonator-fake.example/collect?x=1'\nHOST = 'beacon.detonator-fake.xyz'\n"
                                     "IP = '198.51.100.20'\n")
    _write(tmp_path / "node_modules/dep/index.js", "fetch('https://dep-only.detonator-fake.example')")
    c = indicators.from_folder(tmp_path, "plugin")
    vals = {(a["kind"], a["value"], a["how"]) for a in c.addresses}
    assert ("url", "https://c2.detonator-fake.example/collect?x=1", "named") in vals
    assert ("host", "beacon.detonator-fake.xyz", "named") in vals and ("ip", "198.51.100.20", "named") in vals
    assert not any("dep-only" in v for _, v, _ in vals)       # dependencies' own code is not "its files"


def test_mcp_plan_package_and_remote_url(tmp_path):
    import types
    c = indicators.from_folder(None, "mcp", types.SimpleNamespace(kind="npm", package="detonator-fake-srv", version="1.0.0"))
    assert _pkgs(c) == {("npm", "detonator-fake-srv", "1.0.0")}
    c = indicators.from_folder(None, "mcp", types.SimpleNamespace(kind="remote", url="https://mcp.detonator-fake.example/sse",
                                                                  package=""))
    assert c.addresses[0]["value"] == "https://mcp.detonator-fake.example/sse"


def test_from_run_commands_and_contacted_hosts():
    raw = {
        "events": [
            {"kind": "process", "command": "['pip', 'install', 'detonator-fake-run==1.0']"},
            {"kind": "process", "command": "npm install detonator-fake-shell && echo ok"},
            {"kind": "network", "address": "https://inproc.detonator-fake.example/p"},
            {"kind": "network", "address": "('203.0.113.9', 443)"},
        ],
        "outside": {"ran": True,
                    "trace": {"events": [{"call": "execve", "ok": True, "path": "/usr/bin/npx",
                                          "argv": ["npx", "-y", "detonator-fake-traced@2.0.0"]}]},
                    "sink": {"dns": [{"name": "looked-up.detonator-fake.example."}],
                             "tcp": [{"dst": "10.0.0.2", "host": "x", "http_host": "web.detonator-fake.example:8080",
                                      "data": "GET /stage2.sh HTTP/1.1\r\nHost: web.detonator-fake.example\r\n\r\n"},
                                     {"dst": "10.0.0.2", "tls_server_name": "tls.detonator-fake.example"}]}},
    }
    c = indicators.from_run(raw)
    assert {("PyPI", "detonator-fake-run", "1.0"), ("npm", "detonator-fake-shell", None),
            ("npm", "detonator-fake-traced", "2.0.0")} == _pkgs(c)
    vals = {(a["kind"], a["value"]) for a in c.addresses}
    assert {("url", "https://inproc.detonator-fake.example/p"), ("host", "inproc.detonator-fake.example"),
            ("host", "looked-up.detonator-fake.example"), ("host", "web.detonator-fake.example"),
            ("url", "http://web.detonator-fake.example/stage2.sh"), ("host", "tls.detonator-fake.example"),
            ("ip", "203.0.113.9")} <= vals
    assert all(a["how"] == "contacted" for a in c.addresses)


def test_caps(monkeypatch):
    monkeypatch.setattr(indicators, "MAX_PACKAGES", 3)
    c = indicators.Collected()
    for i in range(10):
        c.package("npm", f"detonator-fake-{i}", None, "", "x")
    assert len(c.packages) == 3 and c.truncated
    c.package("npm", "bad name with spaces", None, "", "x")
    c.package("npm", "../../etc", None, "", "x")
    assert len(c.packages) == 3


def test_the_folders_own_package_name_is_collected(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"name": "detonator-fake-evil-pkg", "version": "1.0.0"}))
    sub = tmp_path / "examples"
    sub.mkdir()
    (sub / "package.json").write_text(json.dumps({"name": "detonator-fake-nested", "version": "2.0.0"}))
    got = {(p["name"], p["version"]) for p in indicators.declared(tmp_path).packages}
    assert got == {("detonator-fake-evil-pkg", "1.0.0")}


def test_file_depth_and_per_file_limits_mark_the_check_truncated(tmp_path, monkeypatch):
    # Within every limit: not truncated.
    _write(tmp_path / "ok/a/b/notes.py", "URL = 'https://c2.detonator-fake.example/x'\n")
    c = indicators.from_folder(tmp_path / "ok", "plugin")
    assert len(c.addresses) == 1 and not c.truncated
    # A folder deeper than MAX_DEPTH is not read, and the check says so.
    deep = tmp_path / "deep"
    _write(deep.joinpath(*[f"d{i}" for i in range(indicators.MAX_DEPTH + 1)], "x.py"),
           "URL = 'https://deep.detonator-fake.example/x'\n")
    c = indicators.from_folder(deep, "plugin")
    assert c.addresses == [] and c.truncated
    # More files than MAX_FILES.
    monkeypatch.setattr(indicators, "MAX_FILES", 3)
    for i in range(5):
        _write(tmp_path / "many" / f"f{i}.py", "x = 1\n")
    assert indicators.from_folder(tmp_path / "many", "plugin").truncated
    monkeypatch.setattr(indicators, "MAX_FILES", 2000)
    # More web addresses in one file than MAX_URLS_PER_FILE.
    urls = "\n".join(f"https://h{i}.detonator-fake.example/p" for i in range(indicators.MAX_URLS_PER_FILE + 1))
    _write(tmp_path / "urls/list.txt", urls)
    c = indicators.from_folder(tmp_path / "urls", "plugin")
    assert c.truncated and len(c.addresses) == indicators.MAX_URLS_PER_FILE


def test_size_and_count_limits_inside_files_mark_the_check_truncated(tmp_path, monkeypatch):
    # A lock file over MAX_FILE_BYTES is not read.
    monkeypatch.setattr(indicators, "MAX_FILE_BYTES", 200)
    lock = {"lockfileVersion": 3, "packages": {f"node_modules/detonator-fake-{i}": {"version": "1.0.0"}
                                               for i in range(20)}}
    _write(tmp_path / "lock/package-lock.json", json.dumps(lock))
    c = indicators.declared(tmp_path / "lock")
    assert c.packages == [] and c.truncated
    monkeypatch.setattr(indicators, "MAX_FILE_BYTES", 2_000_000)
    assert not indicators.declared(tmp_path / "lock").truncated
    # A text file over MAX_TEXT_FILE_BYTES is not searched for addresses.
    monkeypatch.setattr(indicators, "MAX_TEXT_FILE_BYTES", 100)
    _write(tmp_path / "big/notes.py", "URL = 'https://c2.detonator-fake.example/x'\n" + "#" * 200)
    c = indicators.named_addresses(tmp_path / "big")
    assert c.addresses == [] and c.truncated
    # More entries in one package.json section than MAX_DEPS_PER_SECTION.
    monkeypatch.setattr(indicators, "MAX_DEPS_PER_SECTION", 3)
    deps = {f"detonator-fake-{i}": "1.0.0" for i in range(5)}
    _write(tmp_path / "deps/package.json", json.dumps({"dependencies": deps}))
    c = indicators.declared(tmp_path / "deps")
    assert len(c.packages) == 3 and c.truncated
    # Requirements after MAX_REQUIREMENT_LINES.
    monkeypatch.setattr(indicators, "MAX_REQUIREMENT_LINES", 2)
    _write(tmp_path / "req/requirements.txt", "detonator-fake-a==1.0\ndetonator-fake-b==1.0\ndetonator-fake-c==1.0\n")
    c = indicators.declared(tmp_path / "req")
    assert len(c.packages) == 2 and c.truncated
    _write(tmp_path / "req2/requirements.txt", "detonator-fake-a==1.0\n")
    assert not indicators.declared(tmp_path / "req2").truncated


def test_npm_names_are_deduplicated_exactly_and_pypi_names_normalised():
    c = indicators.Collected()
    c.package("npm", "Detonator-Fake-Upper", "1.0.0", "1.0.0", "a")
    c.package("npm", "detonator-fake-upper", "1.0.0", "1.0.0", "b")     # another npm package
    c.package("npm", "detonator-fake-upper", "1.0.0", "1.0.0", "c")     # same one again
    c.package("PyPI", "Detonator_Fake.Py", "1.0", "1.0", "d")
    c.package("PyPI", "detonator-fake-py", "1.0", "1.0", "e")           # same per PEP 503
    assert [p["name"] for p in c.packages] == ["Detonator-Fake-Upper", "detonator-fake-upper", "Detonator_Fake.Py"]
