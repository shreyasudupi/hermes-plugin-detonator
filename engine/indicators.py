"""What a plugin, MCP server or skill depends on and talks to, for the threat-feed check.

Collects package names (with exact versions where they are known) and web addresses from:
  * the tested folder's own files: installed packages (node_modules, site/*.dist-info), lock files,
    package.json, requirements*.txt, pyproject.toml, install commands in a skill's instructions and
    scripts, and addresses written in its code and text;
  * the sandbox run: install commands that were started, and the hosts the fake internet answered.

Read-only and offline. Files are read with runner.read_plain_file and its `inside` guard, so a link
never leads out of the tested folder. Everything here is the target's own text: it is only ever
compared with the local malware index (engine/feeds.py), never run or sent anywhere.
"""

from __future__ import annotations

import ast
import json
import os
import posixpath
import re
import shlex
from pathlib import Path

from . import rules, runner
from . import skill_text as text

MAX_PACKAGES = 5000
MAX_ADDRESSES = 2000
MAX_FILES = 2000            # files looked at while walking a folder
MAX_FILE_BYTES = 2_000_000
MAX_TEXT_FILE_BYTES = 1_000_000   # one file searched for web addresses
MAX_DEPS_PER_SECTION = 2000       # entries read from one package.json section
MAX_REQUIREMENT_LINES = 5000      # lines read from one requirements file
MAX_TEXT_BYTES = 30_000_000  # text searched for addresses, per test
MAX_DEPTH = 8
MAX_URLS_PER_FILE = 400   # also 400 host names and 200 IP addresses per file
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "site-packages", "site", ".tox", "dist-info"}
CODE_SUFFIXES = {".py", ".js", ".mjs", ".cjs", ".ts", ".sh", ".bash", ".zsh", ".ps1", ".rb", ".pl", ".go", ".rs",
                 ".json", ".yaml", ".yml", ".toml", ".md", ".txt", ".cfg", ".ini", ".env", ".html"}

NPM_NAME = re.compile(r"^(?:@[a-z0-9][a-z0-9._~-]{0,100}/)?[a-z0-9][a-z0-9._~-]{0,213}$", re.I)
PYPI_NAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,100}[A-Za-z0-9])?$")
EXACT_NPM = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
EXACT_PYPI = re.compile(r"^\d+(?:\.\d+)*(?:(?:a|b|rc|\.post|\.dev)\d+)*(?:\+[0-9A-Za-z.]+)?$")
_REQ = re.compile(r"^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(\[[^\]]*\])?\s*(.*)$")
_PIN = re.compile(r"^===?\s*([^\s,;*]+)$")


class Collected:
    """Packages and addresses, without repeats and capped."""

    def __init__(self):
        self.packages: list = []
        self.addresses: list = []
        self._pkeys: set = set()
        self._akeys: set = set()
        self.truncated = False

    def package(self, ecosystem: str, name, version, spec, where: str) -> None:
        name = str(name or "").strip()
        rx = NPM_NAME if ecosystem == "npm" else PYPI_NAME
        if not rx.match(name):
            return
        version = str(version).strip() if version else None
        if version and not (EXACT_NPM if ecosystem == "npm" else EXACT_PYPI).match(version):
            version = None
        # npm names are exact (capital letters make another package); PyPI names per PEP 503.
        key = (ecosystem, name if ecosystem == "npm" else re.sub(r"[-_.]+", "-", name).lower(), version)
        if key in self._pkeys:
            return
        if len(self.packages) >= MAX_PACKAGES:
            self.truncated = True
            return
        self._pkeys.add(key)
        self.packages.append({"ecosystem": ecosystem, "name": name, "version": version,
                              "spec": str(spec or "")[:100], "where": str(where)[:200]})

    def address(self, kind: str, value, how: str, where: str) -> None:
        value = str(value or "").strip().rstrip(".,;)]}>'\"`")
        if not value or len(value) > 2000:
            return
        key = (kind, value.lower(), how)
        if key in self._akeys:
            return
        if len(self.addresses) >= MAX_ADDRESSES:
            self.truncated = True
            return
        self._akeys.add(key)
        self.addresses.append({"kind": kind, "value": value, "how": how, "where": str(where)[:200]})

    def merge(self, other: "Collected") -> "Collected":
        for p in other.packages:
            self.package(p["ecosystem"], p["name"], p["version"], p["spec"], p["where"])
        for a in other.addresses:
            self.address(a["kind"], a["value"], a["how"], a["where"])
        self.truncated |= other.truncated
        return self


# ---------------------------------------------------------------------------
# Walking a folder (no links out, sizes capped)
# ---------------------------------------------------------------------------
def _walk(folder: Path, skip=SKIP_DIRS, out: "Collected | None" = None):
    """(path, relative posix path) of plain files, shallowest first, never into skipped folders.
    With `out`, hitting the depth or file limit marks it truncated."""
    folder = Path(folder)
    seen = 0
    for dirpath, dirnames, filenames in os.walk(folder):
        rel_dir = Path(dirpath).relative_to(folder)
        if len(rel_dir.parts) >= MAX_DEPTH:
            if out is not None and any(d not in skip and not d.endswith(".dist-info") for d in dirnames):
                out.truncated = True
            dirnames[:] = []
        dirnames[:] = sorted(d for d in dirnames if d not in skip and not d.endswith(".dist-info")
                             and not os.path.islink(os.path.join(dirpath, d)))
        for name in sorted(filenames):
            seen += 1
            if seen > MAX_FILES:
                if out is not None:
                    out.truncated = True
                return
            yield Path(dirpath) / name, (rel_dir / name).as_posix()


def _read(path: Path, folder: Path, limit: int | None = None, out: "Collected | None" = None) -> str | None:
    """The file's text, or None. A file over `limit` (MAX_FILE_BYTES) is not read and, with `out`,
    marks it truncated."""
    limit = MAX_FILE_BYTES if limit is None else limit
    try:
        if out is not None and os.lstat(path).st_size > limit:
            out.truncated = True
            return None
        return runner.read_plain_file(path, limit, inside=folder)
    except (OSError, ValueError):
        return None


def _json(path: Path, folder: Path, out: "Collected | None" = None):
    data = _read(path, folder, out=out)
    if data is None:
        return None
    try:
        return json.loads(data)
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# Installed packages (what a download put on disk: exact versions)
# ---------------------------------------------------------------------------
def installed(folder: Path, out: Collected | None = None) -> Collected:
    out = out or Collected()
    folder = Path(folder)
    nm = folder / "node_modules"
    if nm.is_dir() and not nm.is_symlink():
        looked = 0
        for dirpath, dirnames, filenames in os.walk(nm):
            dirnames[:] = sorted(d for d in dirnames if not os.path.islink(os.path.join(dirpath, d)))
            looked += 1
            if looked > 40_000:
                out.truncated = True
                break
            if "package.json" not in filenames:
                continue
            pkg = Path(dirpath)
            up = pkg.parent
            if not (up.name == "node_modules" or (up.name.startswith("@") and up.parent.name == "node_modules")):
                continue    # a package's own package.json sits right under node_modules (or a @scope)
            meta = _json(pkg / "package.json", folder, out)
            if isinstance(meta, dict):
                out.package("npm", meta.get("name"), meta.get("version"), meta.get("version"),
                            (pkg / "package.json").relative_to(folder).as_posix())
    for site in (folder / "site",):
        if site.is_dir() and not site.is_symlink():
            for info in sorted(site.glob("*.dist-info"))[:5000]:
                if info.is_symlink():
                    continue
                stem = info.name[: -len(".dist-info")]
                name, _, version = stem.rpartition("-")
                if name:
                    out.package("PyPI", name, version, version, f"site/{info.name}")
    return out


# ---------------------------------------------------------------------------
# Declared dependencies (lock files, package.json, requirements, pyproject)
# ---------------------------------------------------------------------------
def parse_requirement(line: str):
    """(name, exact_version | None, spec) from one PEP 508 requirement, or None."""
    line = line.split(";", 1)[0].strip()      # environment markers
    if not line or line.startswith(("-", "#", ".", "/")) or "://" in line or line.startswith("git+"):
        return None
    m = _REQ.match(line)
    if not m or not PYPI_NAME.match(m.group(1)):
        return None
    spec = m.group(3).strip()
    if spec.startswith("@"):    # name @ url
        return None
    pin = _PIN.match(spec.replace(" ", ""))
    version = pin.group(1) if pin and EXACT_PYPI.match(pin.group(1)) else None
    return m.group(1), version, spec or "any version"


def _npm_spec(spec):
    """(name_override, exact_version | None, spec) for one package.json dependency value, or None
    when it does not come from the registry (git, file, link, URL, GitHub shorthand)."""
    s = str(spec or "").strip()
    alias = None
    if s.startswith("npm:"):
        body = s[4:]
        if body.startswith("@"):
            scope, _, rest = body[1:].partition("@")
            alias, s = "@" + scope, rest
        else:
            alias, _, s = body.partition("@")
    if re.match(r"^(?:[a-z+]+:|\.|/|~|[\w.-]+/[\w.-]+$)", s) and not s.startswith("npm:"):
        return None
    bare = s.lstrip("=v").strip()
    return alias, (bare if EXACT_NPM.match(bare) else None), s or "any version"


def _lock_entries(data) -> list:
    """(name, version, link) from package-lock.json v1, v2 or v3."""
    out = []
    pkgs = data.get("packages") if isinstance(data, dict) else None
    if isinstance(pkgs, dict):
        for key, val in list(pkgs.items())[:20_000]:
            if not key or not isinstance(val, dict) or val.get("link"):
                continue
            name = val.get("name") or str(key).rsplit("node_modules/", 1)[-1]
            out.append((name, val.get("version")))
        return out

    def walk(deps, depth):
        if not isinstance(deps, dict) or depth > 30:
            return
        for name, val in list(deps.items())[:20_000]:
            if isinstance(val, dict):
                out.append((name, val.get("version")))
                walk(val.get("dependencies"), depth + 1)
    walk(data.get("dependencies") if isinstance(data, dict) else None, 0)
    return out


def declared(folder: Path, out: Collected | None = None) -> Collected:
    out = out or Collected()
    folder = Path(folder)
    for path, rel in _walk(folder, out=out):
        name = path.name.lower()
        if name in ("package-lock.json", "npm-shrinkwrap.json"):
            data = _json(path, folder, out)
            for pkg, version in _lock_entries(data):
                if isinstance(pkg, str):
                    out.package("npm", pkg, version if isinstance(version, str) else None, version, rel)
        elif name == "package.json":
            data = _json(path, folder, out)
            if not isinstance(data, dict):
                continue
            if rel == "package.json" and isinstance(data.get("name"), str):
                # The tested folder may itself be a copy of a published package (an unpacked download).
                out.package("npm", data["name"], data.get("version") if isinstance(data.get("version"), str) else None,
                            data.get("version"), "package.json (the folder's own package name)")
            for section in ("dependencies", "optionalDependencies", "peerDependencies", "devDependencies"):
                deps = data.get(section)
                if not isinstance(deps, dict):
                    continue
                if len(deps) > MAX_DEPS_PER_SECTION:
                    out.truncated = True
                for pkg, spec in list(deps.items())[:MAX_DEPS_PER_SECTION]:
                    parsed = _npm_spec(spec)
                    if parsed:
                        out.package("npm", parsed[0] or pkg, parsed[1], parsed[2], f"{rel} ({section})")
        elif name.startswith("requirements") and name.endswith((".txt", ".in")):
            body = _read(path, folder, out=out) or ""
            lines = body.splitlines()
            if len(lines) > MAX_REQUIREMENT_LINES:
                out.truncated = True
            for line in lines[:MAX_REQUIREMENT_LINES]:
                line = line.split(" #", 1)[0].split("\t#", 1)[0].strip()
                if line.startswith(("-r", "-c", "--")):
                    continue
                req = parse_requirement(line)
                if req:
                    out.package("PyPI", req[0], req[1], req[2], rel)
        elif name == "pyproject.toml":
            for req in _pyproject_requirements(_read(path, folder, out=out) or ""):
                parsed = parse_requirement(req)
                if parsed:
                    out.package("PyPI", parsed[0], parsed[1], parsed[2], rel)
    return out


def _pyproject_requirements(body: str) -> list:
    try:
        import tomllib    # Python 3.11+; older Pythons skip pyproject.toml
    except ImportError:
        return []
    try:
        data = tomllib.loads(body)
    except Exception:
        return []
    project = data.get("project") if isinstance(data, dict) else None
    if not isinstance(project, dict):
        return []
    reqs = [r for r in project.get("dependencies") or [] if isinstance(r, str)] \
        if isinstance(project.get("dependencies"), list) else []
    optional = project.get("optional-dependencies")
    if isinstance(optional, dict):
        for values in optional.values():
            if isinstance(values, list):
                reqs += [r for r in values if isinstance(r, str)]
    return reqs[:2000]


# ---------------------------------------------------------------------------
# Install commands (in a skill's text and scripts, and the ones the sandbox saw start)
# ---------------------------------------------------------------------------
_PIP_VALUE_OPTS = {"-r", "--requirement", "-c", "--constraint", "-i", "--index-url", "--extra-index-url", "-t",
                   "--target", "-f", "--find-links", "--prefix", "--root", "-e", "--editable", "--python", "-p",
                   "--trusted-host", "--platform", "--python-version", "--implementation", "--abi", "--src",
                   "--with", "--index", "--default-index"}
_NPM_VALUE_OPTS = {"--prefix", "--registry", "-w", "--workspace", "--cache", "--userconfig", "--tag", "-C", "--dir",
                   "--omit", "--include", "--save-prefix"}
_SPLIT = re.compile(r"&&|\|\||[;|\n]")


def _tool(word: str) -> str:
    base = posixpath.basename(str(word).replace("\\", "/")).lower()
    for suffix in (".exe", ".cmd"):
        base = base[: -len(suffix)] if base.endswith(suffix) else base
    return base


def _positionals(args: list, value_opts: set) -> list:
    out, skip = [], False
    for a in args:
        if skip:
            skip = False
            continue
        if a.startswith("-"):
            if a in value_opts:
                skip = True
            continue
        out.append(a)
    return out


def _npm_arg(word: str):
    """(name, exact_version | None, spec) from `name`, `name@1.2.3` or `@scope/name@1.2.3`."""
    if word.startswith("@"):
        scope, _, rest = word[1:].partition("/")
        pkg, _, ver = rest.partition("@")
        name = f"@{scope}/{pkg}"
    else:
        name, _, ver = word.partition("@")
    ver = ver.lstrip("=v")
    return name, (ver if EXACT_NPM.match(ver) else None), word


def install_specs(argv: list) -> list:
    """(ecosystem, name, exact_version | None, spec) for the packages one command line installs or runs."""
    words = [str(w) for w in argv if str(w)]
    while words and (words[0] in ("sudo", "$", "env", "command", "exec") or re.match(r"^[A-Za-z_]\w*=", words[0])):
        words = words[1:]
    if not words:
        return []
    tool = _tool(words[0])
    rest = words[1:]
    pip_args = None
    if re.fullmatch(r"pip(?:3(?:\.\d+)?)?", tool) and rest[:1] == ["install"]:
        pip_args = rest[1:]
    elif re.fullmatch(r"python(?:3(?:\.\d+)?)?|py", tool) and rest[:3] == ["-m", "pip", "install"]:
        pip_args = rest[3:]
    elif tool == "uv" and rest[:2] == ["pip", "install"]:
        pip_args = rest[2:]
    elif tool in ("uv", "poetry") and rest[:1] == ["add"]:
        pip_args = rest[1:]
    elif tool == "pipx" and rest[:1] in (["install"], ["inject"]):
        pip_args = rest[1:]
    if pip_args is not None:
        out = []
        for p in _positionals(pip_args, _PIP_VALUE_OPTS)[:50]:
            if "/" in p or "$" in p or p.endswith((".whl", ".gz", ".zip")):
                continue
            req = parse_requirement(p)
            if req:
                out.append(("PyPI", req[0], req[1], p))
        return out
    one = None
    if tool == "pipx" and rest[:1] == ["run"]:
        one = ("PyPI", _positionals(rest[1:], {"--spec", "--python", "--index-url"})[:1], rest)
    elif tool == "uvx" or (tool == "uv" and rest[:1] == ["tool"] and rest[1:2] in (["run"], ["install"])):
        args = rest if tool == "uvx" else rest[2:]
        if "--from" in args and args.index("--from") + 1 < len(args):
            one = ("PyPI", [args[args.index("--from") + 1]], args)
        else:
            one = ("PyPI", _positionals(args, _PIP_VALUE_OPTS)[:1], args)
    if one:
        eco, words1, _ = one
        if words1 and "/" not in words1[0]:
            spec = words1[0]
            spec = re.sub(r"^([A-Za-z0-9._-]+)@(\d[\w.+-]*)$", r"\1==\2", spec)    # uvx name@1.0
            req = parse_requirement(spec)
            if req:
                return [("PyPI", req[0], req[1], words1[0])]
        return []
    npm_args = None
    if tool in ("npx", "bunx", "pnpx"):
        if "-p" in rest or "--package" in rest:
            i = rest.index("-p") if "-p" in rest else rest.index("--package")
            npm_args = rest[i + 1:i + 2]
        else:
            npm_args = _positionals(rest, _NPM_VALUE_OPTS)[:1]
    elif tool == "npm" and rest[:1] in (["i"], ["install"], ["add"], ["isntall"], ["in"]):
        npm_args = _positionals(rest[1:], _NPM_VALUE_OPTS)
    elif tool in ("pnpm", "yarn", "bun") and rest[:1] in (["add"], ["install"], ["i"], ["dlx"]):
        npm_args = _positionals(rest[1:], _NPM_VALUE_OPTS)
    out = []
    for w in (npm_args or [])[:50]:
        if re.match(r"^(?:[a-z+]+:|\.|/|~)", w) or ("/" in w and not w.startswith("@")):
            continue
        name, version, spec = _npm_arg(w)
        out.append(("npm", name, version, spec))
    return out


def _command_lines(code: str) -> list:
    """Each simple command in a block of shell text, as a list of words."""
    out = []
    code = code.replace("\\\n", " ")
    for piece in _SPLIT.split(code)[:5000]:
        piece = piece.strip()
        if not piece or len(piece) > 2000:
            continue
        piece = re.sub(r"^\$\s+", "", piece)
        try:
            words = shlex.split(piece, comments=True)
        except ValueError:    # unbalanced quotes, e.g. a command inside a string in a script
            words = [w.strip("'\"()[],;") for w in piece.split()]
        if words:
            out.append(words)
    return out


_CMD_IN_TEXT = re.compile(r"\b(?:pip3?(?:\.\d+)?|python3?\s+-m\s+pip|uv\s+pip|uv\s+(?:add|tool\s+(?:run|install))|uvx|"
                          r"pipx\s+(?:run|install)|npx|bunx|pnpx|npm\s+(?:i|install|add)|pnpm\s+add|yarn\s+add|"
                          r"bun\s+add|poetry\s+add)\b[^\n`]{1,300}")


def commands_in_text(body: str, where: str, out: Collected) -> None:
    """Install commands anywhere in a text: shell lines, and strings inside scripts."""
    for m in list(_CMD_IN_TEXT.finditer(body))[:500]:
        for words in _command_lines(m.group(0))[:3]:
            for eco, name, version, spec in install_specs(words):
                out.package(eco, name, version, spec, f"{where} (install command)")


def skill_commands(folder: Path, out: Collected | None = None) -> Collected:
    out = out or Collected()
    sk = text.read_skill(Path(folder))
    for b in sk.blocks:
        commands_in_text(b.get("code") or "", f"{b.get('file')} line {b.get('line')}", out)
    for i in sk.inline:
        commands_in_text(i.get("code") or "", str(i.get("file")), out)
    for rel in sk.scripts:
        commands_in_text(sk.files.get(rel) or "", rel, out)
    return out


# ---------------------------------------------------------------------------
# Addresses written in the files
# ---------------------------------------------------------------------------
def named_addresses(folder: Path, out: Collected | None = None, where_prefix: str = "") -> Collected:
    out = out or Collected()
    folder = Path(folder)
    budget = MAX_TEXT_BYTES
    for path, rel in _walk(folder, out=out):
        if path.suffix.lower() not in CODE_SUFFIXES and path.name != text.SKILL_FILE and path.suffix:
            continue
        body = _read(path, folder, MAX_TEXT_FILE_BYTES, out)
        if not body:
            continue
        budget -= len(body)
        if budget < 0:
            out.truncated = True
            break
        addresses_in_text(body, where_prefix + rel, out)
    return out


def addresses_in_text(body: str, where: str, out: Collected, how: str = "named") -> None:
    urls = list(dict.fromkeys(text.URL_RE.findall(body)))
    rest = text.URL_RE.sub(" ", body)
    hosts = list(dict.fromkeys(m.group(0).lower() for m in rules._HOST_RE.finditer(rest)))
    ips = list(dict.fromkeys(rules._IP_RE.findall(rest)))
    if len(urls) > MAX_URLS_PER_FILE or len(hosts) > MAX_URLS_PER_FILE or len(ips) > MAX_URLS_PER_FILE // 2:
        out.truncated = True
    for u in urls[:MAX_URLS_PER_FILE]:
        out.address("url", u, how, where)
    for h in hosts[:MAX_URLS_PER_FILE]:
        out.address("host", h, how, where)
    for ip in ips[:MAX_URLS_PER_FILE // 2]:
        out.address("ip", ip, how, where)


# ---------------------------------------------------------------------------
# What the sandbox saw
# ---------------------------------------------------------------------------
_REQUEST_LINE = re.compile(r"^[A-Z]{3,7} (/[^\s]{0,500}) HTTP/1\.[01]")


def _argv_of_command(command) -> list:
    if isinstance(command, (list, tuple)):
        return [str(c) for c in command][:64]
    s = str(command or "")
    if s.startswith(("[", "(")):
        try:
            value = ast.literal_eval(s)
            if isinstance(value, (list, tuple)):
                return [str(c) for c in value][:64]
        except (ValueError, SyntaxError, MemoryError, RecursionError):
            pass
    return []


def from_run(raw: dict, out: Collected | None = None) -> Collected:
    """Install commands that started and hosts that were contacted during the sandbox run."""
    out = out or Collected()
    raw = raw if isinstance(raw, dict) else {}
    runs = [raw] + ([raw["late"]] if isinstance(raw.get("late"), dict) else [])
    for r in runs:
        for e in r.get("events") or []:
            if not isinstance(e, dict):
                continue
            if e.get("kind") == "process":
                cmd = e.get("command")
                argv = _argv_of_command(cmd)
                lines = [argv] if argv else _command_lines(str(cmd or "")[:2000])
                for words in lines[:20]:
                    for eco, name, version, spec in install_specs(words):
                        out.package(eco, name, version, spec, "command started in the sandbox")
            elif e.get("kind") == "network":
                addr = str(e.get("address") or "")[:2000]
                if "://" in addr[:16]:
                    out.address("url", addr, "contacted", "network call in the sandbox")
                host = rules._host_of(addr)
                if host:
                    out.address("ip" if rules._IP_RE.fullmatch(host) else "host", host, "contacted",
                                "network call in the sandbox")
    outside = raw.get("outside") if isinstance(raw.get("outside"), dict) else {}
    trace = outside.get("trace") if isinstance(outside.get("trace"), dict) else {}
    for e in trace.get("events") or []:
        if isinstance(e, dict) and e.get("call") in ("execve", "execveat") and e.get("ok"):
            for eco, name, version, spec in install_specs([str(a) for a in e.get("argv") or []]):
                out.package(eco, name, version, spec, "program started in the sandbox")
    sink = outside.get("sink") if isinstance(outside.get("sink"), dict) else {}
    for e in sink.get("dns") or []:
        if isinstance(e, dict) and e.get("name"):
            out.address("host", str(e["name"]).rstrip(".").lower(), "contacted", "name looked up in the sandbox")
    for e in sink.get("tcp") or []:
        if not isinstance(e, dict):
            continue
        host = str(e.get("http_host") or e.get("tls_server_name") or "").split(":")[0].lower()
        if not host or rules._IP_RE.fullmatch(host) and host == str(e.get("dst") or ""):
            continue    # the fake internet's own address
        out.address("ip" if rules._IP_RE.fullmatch(host) else "host", host, "contacted", "connection in the sandbox")
        m = _REQUEST_LINE.match(str(e.get("data") or ""))
        if m:
            out.address("url", f"http://{host}{m.group(1)}", "contacted", "request in the sandbox")
    return out


# ---------------------------------------------------------------------------
# One call per kind of test
# ---------------------------------------------------------------------------
def from_folder(folder, kind: str, plan=None) -> Collected:
    """Everything the tested folder itself shows. kind: plugin, mcp or skill. Never raises."""
    out = Collected()
    try:
        if plan is not None:
            eco = {"npm": "npm", "pypi": "PyPI"}.get(getattr(plan, "kind", ""))
            if eco and getattr(plan, "package", ""):
                out.package(eco, plan.package, getattr(plan, "version", None),
                            getattr(plan, "version", None) or "newest version", "config.yaml entry")
            if getattr(plan, "kind", "") == "remote" and getattr(plan, "url", ""):
                out.address("url", plan.url, "named", "config.yaml entry (remote server address)")
        if folder is None or not Path(folder).is_dir():
            return out
        folder = Path(folder)
        installed(folder, out)
        declared(folder, out)
        if kind == "skill":
            skill_commands(folder, out)
        named_addresses(folder, out)
        # A downloaded server's own code sits inside node_modules or site, which the walk skips.
        pkg = str(getattr(plan, "package", "") or "") if plan is not None else ""
        if pkg and getattr(plan, "kind", "") == "npm" and NPM_NAME.match(pkg):
            own = folder / "node_modules" / pkg
            if own.is_dir() and not own.is_symlink():
                named_addresses(own, out, f"node_modules/{pkg}/")
        elif pkg and getattr(plan, "kind", "") == "pypi" and PYPI_NAME.match(pkg):
            own = folder / "site" / re.sub(r"[-.]+", "_", pkg).lower()
            if own.is_dir() and not own.is_symlink():
                named_addresses(own, out, f"site/{own.name}/")
    except Exception:
        out.truncated = True    # a collector problem only makes the check smaller, never the test fail
    return out
