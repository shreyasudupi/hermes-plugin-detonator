"""Threat-feed check: compare what a test found with public malware lists, offline.

The lists are downloaded only when the person runs `/detonate feeds update` (or `hermes detonate
feeds update`) and says yes. Tests then look names up in the local copy: nothing about the plugins,
servers or skills you test is ever sent anywhere, and no test waits on the network.

Lists (both Apache-2.0):
  * OpenSSF Malicious Packages, through OSV's bulk export (osv-vulnerabilities.storage.googleapis.com)
  * Datadog Security Labs' malicious-software-packages-dataset (raw.githubusercontent.com)

Disclosure (catalog rule 13): `docker run` of the pinned python image from sandbox/Dockerfile.mcp
to download the lists and build a small index (about 3 MB). Docker does not limit where this container
connects; the download script, sandbox/feeds_build.py, fetches only from those two hosts and refuses
any other host or a redirect to one (with a proxy configured, it connects through that proxy). It runs with the same lock-down as the package download container
(engine/mcp_sources.py: read-only root, no capabilities, your user id, memory and process caps), never
gets host networking, and is watched the same way: it is removed if its work folder grows past
UPDATE_MAX_BYTES or it runs past UPDATE_TIMEOUT_S. The index is then checked strictly here before it
replaces the old one, which is kept as `feeds.prev`.

A feed problem never breaks a test: it becomes a "not checked: <reason>" note in the report.
"""

from __future__ import annotations

import datetime
import gzip
import hashlib
import importlib.util
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

from . import rules, runner
from .rules import CRITICAL, HIGH, LOW, MEDIUM, Finding

FORMAT = 2   # sandbox/feeds_build.py FORMAT; an index of another format is not used
STALE_DAYS = 14
UPDATE_TIMEOUT_S = 1800
# The download container writes into a work folder on your disk: the full lists are about 300 MB
# of zip files (FULL_SIZE plus growth) and the index a few MB, so 2 GB leaves ample room while a
# download that keeps growing is stopped long before it can fill the disk.
UPDATE_MAX_BYTES = 2 * 1024 * 1024 * 1024
FILES = ("meta.json", "packages.jsonl.gz", "addresses.json")
MAX_META_BYTES = 64_000
MAX_PACKAGES_BYTES = 60_000_000          # compressed; today about 3 MB
MAX_PACKAGES_UNPACKED = 800_000_000
MAX_ADDRESSES_BYTES = 30_000_000         # today about 0.2 MB
MAX_LINE_BYTES = 400_000
MAX_LINES = 3_000_000
MAX_ADDRESS_KEYS = 500_000
MIN_COUNTS = {"full": {"npm": 100_000, "PyPI": 5_000}, "light": {"npm": 10_000, "PyPI": 500}}
SHRINK_LIMIT = 0.5
ATTRIBUTION = "Malware lists: OpenSSF Malicious Packages via OSV, Datadog Security Labs; Apache-2.0"
ATTRIBUTION_LIGHT = "Malware lists: Datadog Security Labs; Apache-2.0"
LIMIT_SENTENCE = "No match does not mean safe: brand-new malware is in no list."
NO_DATA = ("Not checked: no threat-feed data on this computer. Run `/detonate feeds update` to add this check.")
HOSTS = ("osv-vulnerabilities.storage.googleapis.com", "raw.githubusercontent.com")
FULL_SIZE, LIGHT_SIZE = "about 260 MB", "about 1.8 MB"

_ID_RE = re.compile(r"^(?:MAL-\d{4}-\d{1,9}|DD:[^\x00-\x20\x7f]{1,214})$")
_SOURCE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,39}$")
_DATE_RE = re.compile(r"^(?:\d{4}-\d{2}-\d{2})?$")
_BUILT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_KEY_RE = re.compile(r"^(?:host:[a-z0-9.-]{1,253}|ip:[0-9a-f.:]{2,64}|url:[^\s]{3,760})$")
_ECOS = ("npm", "PyPI")


class FeedError(Exception):
    pass


class OldFormat(FeedError):
    pass


def attribution(mode) -> str:
    """Who made the lists in an index of this mode: a light index holds Datadog's lists only."""
    return ATTRIBUTION_LIGHT if mode == "light" else ATTRIBUTION


# ---------------------------------------------------------------------------
# Where the index lives
# ---------------------------------------------------------------------------
def data_base() -> Path:
    """Detonator's plugin-data folder (the reports folder's parent). Not created here."""
    try:
        from plugins.plugin_storage import plugin_data_dir  # public Hermes surface

        return Path(plugin_data_dir("detonator"))
    except Exception:
        home = os.environ.get("HERMES_HOME") or os.path.expanduser("~/.hermes")
        return Path(home) / "plugin-data" / "detonator"


def feeds_dir() -> Path:
    return data_base() / "feeds"


def _builder():
    """sandbox/feeds_build.py as a module: one definition of names, addresses and shared hosts."""
    mod = sys.modules.get("detonator_feeds_build")
    if mod is None:
        spec = importlib.util.spec_from_file_location("detonator_feeds_build", runner.SANDBOX_DIR / "feeds_build.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        sys.modules["detonator_feeds_build"] = mod
    return mod


def shared_hosts() -> frozenset:
    return _builder().SHARED_HOSTS


# ---------------------------------------------------------------------------
# Reading and checking an index (every byte of it is treated as hostile)
# ---------------------------------------------------------------------------
def _open_plain(path: Path, limit: int):
    """A plain file (never a link), opened without following links, at most `limit` bytes."""
    before = os.lstat(path)
    if not stat.S_ISREG(before.st_mode):
        raise FeedError(f"{path.name} is a link or not a plain file")
    if before.st_size > limit:
        raise FeedError(f"{path.name} is larger than allowed ({before.st_size} bytes)")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    f = os.fdopen(fd, "rb")
    st = os.fstat(f.fileno())
    if (st.st_dev, st.st_ino) != (before.st_dev, before.st_ino):
        f.close()
        raise FeedError(f"{path.name} changed while it was opened")
    return f


def _read_bytes(path: Path, limit: int) -> bytes:
    with _open_plain(path, limit) as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise FeedError(f"{path.name} is larger than allowed")
    return data


def _sha256(path: Path, limit: int) -> str:
    h = hashlib.sha256()
    with _open_plain(path, limit) as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _int(value) -> bool:
    return type(value) is int and 0 <= value < 10_000_000


def read_meta(folder: Path) -> dict:
    try:
        meta = json.loads(_read_bytes(folder / "meta.json", MAX_META_BYTES))
    except (OSError, ValueError) as exc:
        raise FeedError(f"meta.json is unreadable ({type(exc).__name__})")
    if not isinstance(meta, dict):
        raise FeedError("meta.json is not an index this version of Detonator understands")
    if meta.get("format") != FORMAT:
        if type(meta.get("format")) is int:
            raise OldFormat("it was built by another version of Detonator and must be downloaded again")
        raise FeedError("meta.json is not an index this version of Detonator understands")
    if not (isinstance(meta.get("built"), str) and _BUILT_RE.match(meta["built"])):
        raise FeedError("meta.json has no valid build time")
    if meta.get("mode") not in ("full", "light"):
        raise FeedError("meta.json has no valid mode")
    counts, sha = meta.get("counts"), meta.get("sha256")
    if not isinstance(counts, dict) or not all(_int(counts.get(k)) for k in ("npm", "PyPI", "addresses")):
        raise FeedError("meta.json has no valid counts")
    if not isinstance(sha, dict) or not all(isinstance(sha.get(k), str) and _HEX64.match(sha[k])
                                            for k in ("packages.jsonl.gz", "addresses.json")):
        raise FeedError("meta.json has no valid checksums")
    if not isinstance(meta.get("sources"), dict):
        raise FeedError("meta.json has no source list")
    return meta


def _str(value, limit: int) -> bool:
    return type(value) is str and 0 < len(value) <= limit and not any(ord(c) < 0x20 or ord(c) == 0x7f for c in value)


def check_row(row) -> bool:
    """One line of packages.jsonl.gz, with exact types."""
    if type(row) is not list or len(row) != 8:
        return False
    eco, name, rid, sources, versions, events, published, confirmed = row
    if eco not in _ECOS or not _str(name, 214) or any(c.isspace() for c in name):
        return False
    if not (type(rid) is str and _ID_RE.match(rid)):
        return False
    if type(sources) is not list or len(sources) > 10 or not all(type(s) is str and _SOURCE_RE.match(s) for s in sources):
        return False
    if versions is not None and (type(versions) is not list or len(versions) > 5000
                                 or not all(_str(v, 100) for v in versions)):
        return False
    if events is not None:
        if type(events) is not list or len(events) > 64:
            return False
        for e in events:
            if type(e) is not list or len(e) != 2 or e[0] not in ("introduced", "fixed", "last_affected") \
                    or not _str(e[1], 100):
                return False
    if versions is not None and events is not None:
        return False
    return type(published) is str and bool(_DATE_RE.match(published)) and type(confirmed) is bool


def _iter_lines(folder: Path):
    """Raw lines of packages.jsonl.gz, with size caps on the line, the count and the total."""
    total = lines = 0
    with _open_plain(folder / "packages.jsonl.gz", MAX_PACKAGES_BYTES) as raw, \
            gzip.GzipFile(fileobj=raw, mode="rb") as gz:
        while True:
            line = gz.readline(MAX_LINE_BYTES + 1)
            if not line:
                return
            if len(line) > MAX_LINE_BYTES:
                raise FeedError("packages.jsonl.gz has a line that is too long")
            total += len(line)
            lines += 1
            if total > MAX_PACKAGES_UNPACKED or lines > MAX_LINES:
                raise FeedError("packages.jsonl.gz unpacks to too much data")
            yield line


def _read_addresses(folder: Path) -> dict:
    try:
        data = json.loads(_read_bytes(folder / "addresses.json", MAX_ADDRESSES_BYTES))
    except (OSError, ValueError) as exc:
        raise FeedError(f"addresses.json is unreadable ({type(exc).__name__})")
    if type(data) is not dict or len(data) > MAX_ADDRESS_KEYS:
        raise FeedError("addresses.json is not a mapping of addresses")
    for k, ids in data.items():
        if not (type(k) is str and _KEY_RE.match(k)) or type(ids) is not list or not 0 < len(ids) <= 20 \
                or not all(type(i) is str and _ID_RE.match(i) for i in ids):
            raise FeedError("addresses.json has an entry of the wrong shape")
    return data


def _check_files(folder: Path, meta: dict) -> None:
    for name in ("packages.jsonl.gz", "addresses.json"):
        limit = MAX_PACKAGES_BYTES if name.endswith(".gz") else MAX_ADDRESSES_BYTES
        try:
            got = _sha256(folder / name, limit)
        except OSError as exc:
            raise FeedError(f"{name} is unreadable ({type(exc).__name__})")
        if got != meta["sha256"][name]:
            raise FeedError(f"{name} does not match its checksum")


def validate(folder: Path, previous: dict | None = None, plausible: bool = True) -> dict:
    """Check a freshly built index completely. Returns its meta, or raises FeedError. `plausible`
    also requires the package counts of a real download (off only for indexes built from local files)."""
    folder = Path(folder)
    extra = sorted(p.name for p in folder.iterdir() if p.name not in FILES)
    if extra:
        raise FeedError(f"the new index has unexpected files: {', '.join(extra)[:200]}")
    meta = read_meta(folder)
    _check_files(folder, meta)
    counts = {"npm": 0, "PyPI": 0}
    try:
        for line in _iter_lines(folder):
            try:
                row = json.loads(line)
            except ValueError:
                raise FeedError("packages.jsonl.gz has a line that is not JSON")
            if not check_row(row):
                raise FeedError("packages.jsonl.gz has a line of the wrong shape")
            counts[row[0]] += 1
    except (OSError, EOFError, gzip.BadGzipFile) as exc:
        raise FeedError(f"packages.jsonl.gz is unreadable ({type(exc).__name__})")
    if counts["npm"] != meta["counts"]["npm"] or counts["PyPI"] != meta["counts"]["PyPI"]:
        raise FeedError("packages.jsonl.gz does not hold as many packages as meta.json says")
    addresses = _read_addresses(folder)
    if len(addresses) != meta["counts"]["addresses"]:
        raise FeedError("addresses.json does not hold as many addresses as meta.json says")
    floor = MIN_COUNTS[meta["mode"]]
    if plausible and any(counts[e] < floor[e] for e in _ECOS):
        raise FeedError(f"the new index is too small to be real ({counts['npm']} npm and {counts['PyPI']} PyPI "
                        f"packages; at least {floor['npm']} and {floor['PyPI']} expected)")
    if previous and previous.get("mode") == meta["mode"]:
        before = previous["counts"]["npm"] + previous["counts"]["PyPI"]
        if counts["npm"] + counts["PyPI"] < before * SHRINK_LIMIT:
            raise FeedError(f"the new index has less than half the packages of the current one "
                            f"({counts['npm'] + counts['PyPI']} against {before}); kept the current one")
    return meta


# ---------------------------------------------------------------------------
# Status
# ---------------------------------------------------------------------------
def _age_days(built: str) -> int:
    when = datetime.datetime.strptime(built, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    return max(0, (datetime.datetime.now(datetime.timezone.utc) - when).days)


def status(folder: Path | None = None) -> dict:
    """What is on this computer. Reads meta.json only; never downloads or creates anything."""
    folder = folder or feeds_dir()
    if not (folder / "meta.json").exists():
        return {"exists": False, "problem": "no threat-feed data on this computer"}
    try:
        meta = read_meta(folder)
    except OldFormat as exc:
        return {"exists": False, "problem": f"the threat-feed data cannot be used: {exc}"}
    except FeedError as exc:
        return {"exists": False, "problem": f"the threat-feed data is damaged ({exc})"}
    age = _age_days(meta["built"])
    return {"exists": True, "built": meta["built"], "age_days": age, "old": age > STALE_DAYS,
            "mode": meta["mode"], "counts": {k: meta["counts"][k] for k in ("npm", "PyPI", "addresses")},
            "problem": None}


def status_text(st: dict | None = None) -> str:
    st = st or status()
    if not st.get("exists"):
        return (f"Threat-feed data: none ({st.get('problem')}). Tests skip the malware-list check. "
                "`/detonate feeds update` downloads the lists (asks first); run it again when the data is old.")
    c = st["counts"]
    when = st["built"][:10]
    age = f"{st['age_days']} day{'s' if st['age_days'] != 1 else ''} old"
    line = (f"Threat-feed data: {st['mode']} index from {when} ({age}"
            + (", old: run `/detonate feeds update`" if st["old"] else "") + f"): {c['npm']:,} npm and "
            f"{c['PyPI']:,} PyPI package records, {c['addresses']:,} addresses. {attribution(st['mode'])}.")
    if st["mode"] == "light":
        line += " Light index: Datadog's lists only, no addresses."
    return line


def approval_note() -> str:
    """One sentence for the approval questions when the data is missing or old, else ''."""
    try:
        st = status()
    except Exception:
        return ""
    if not st.get("exists"):
        problem = str(st.get("problem") or "no threat-feed data on this computer")[:300]
        return f" The threat-feed check will be skipped: {problem} (/detonate feeds update adds it)."
    if st.get("old"):
        return (f" The malware-list data is {st['age_days']} days old (/detonate feeds update refreshes it).")
    return ""


def update_question() -> str:
    return ("Download the public malware lists for the threat-feed check? Detonator will start a locked-down "
            f"Docker container that downloads {FULL_SIZE} for the full lists or {LIGHT_SIZE} for the light ones "
            "(Datadog only, no web addresses) and builds a small index on this computer. Its download script "
            f"fetches only from {HOSTS[0]} (OpenSSF Malicious Packages via OSV) and {HOSTS[1]} (Datadog's "
            "malicious package lists), through your proxy when one is set, and refuses any other host. Nothing about your plugins, servers or skills "
            "is sent: tests later only look names up in that local copy.")


# ---------------------------------------------------------------------------
# Updating (only ever after the person said yes)
# ---------------------------------------------------------------------------
def _install(new: Path, base: Path, plausible: bool = True) -> dict:
    """Validate the new index, then swap it in; the old one is kept as feeds.prev."""
    cur, prev = base / "feeds", base / "feeds.prev"
    previous = None
    if (cur / "meta.json").exists():
        try:
            previous = read_meta(cur)
        except FeedError:
            previous = None
    meta = validate(new, previous, plausible)
    for p in [new, *new.iterdir()]:
        os.chmod(p, 0o755 if p.is_dir() else 0o644)
    incoming = base / "feeds.incoming"
    shutil.rmtree(incoming, ignore_errors=True)
    os.replace(new, incoming)
    if cur.exists():
        shutil.rmtree(prev, ignore_errors=True)
        os.replace(cur, prev)
    os.replace(incoming, cur)
    return meta


def _builder_path() -> Path:
    return runner.SANDBOX_DIR / "feeds_build.py"


def build_from_dir(src, light: bool = False, base: Path | None = None) -> dict:
    """Build the index from files already downloaded (tests, CI and review). Runs the builder with
    this Python; it reads only `src` and makes no network connection."""
    base = Path(base or data_base())
    base.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="feeds-work-", dir=base))
    try:
        cmd = [sys.executable, "-I", str(_builder_path()), "--out", str(work / "out"), "--from-dir", str(src)]
        proc = subprocess.run(cmd + (["--light"] if light else []), capture_output=True, text=True, timeout=600)
        if proc.returncode != 0:
            raise FeedError("building the index failed: " + (proc.stderr or proc.stdout).strip()[-400:])
        return _install(work / "out", base, plausible=False)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _remove_container(name: str) -> None:
    try:
        runner._run(["docker", "rm", "-f", name], timeout=30)
    except (OSError, subprocess.SubprocessError):
        pass


def _run_update(cmd: list, name: str, work: Path):
    """Run the download container the way MCP package downloads run (mcp_sources._run_fetch):
    watched, so it is removed as soon as the work folder, what it prints or your free disk space
    goes past its limit, or when it runs past UPDATE_TIMEOUT_S. Raises FeedError then."""
    try:
        with tempfile.TemporaryDirectory(prefix="detonator-feeds-streams-") as streams:
            proc, over = runner._run_watched(cmd, UPDATE_TIMEOUT_S, lambda: _remove_container(name),
                                             [(work, UPDATE_MAX_BYTES)], streams=Path(streams),
                                             free_watch=(work, UPDATE_MAX_BYTES + runner.STREAMS_MAX_BYTES
                                                         + runner.FREE_DROP_MARGIN_BYTES))
    except subprocess.TimeoutExpired:
        _remove_container(name)
        raise FeedError(f"the download did not finish within {UPDATE_TIMEOUT_S // 60} minutes")
    if over:
        folder, _limit, why = over
        if folder != work:
            raise FeedError(f"the download printed more than {runner.STREAMS_MAX_BYTES // (1024 * 1024)} MB "
                            "of messages, so it was stopped")
        if why in ("freespace", "deleted"):
            raise FeedError("the free space on your disk fell by more than Detonator allows during the "
                            "download, so it was stopped")
        if why != "full":
            raise FeedError("Detonator could not measure the download folder, so the download was stopped")
        raise FeedError(f"the download grew past {UPDATE_MAX_BYTES // (1024 * 1024)} MB, so it was stopped")
    return proc


def update(light: bool = False, base: Path | None = None) -> dict:
    """Download the lists in the locked download container and build the index. Raises FeedError."""
    from . import mcp_sources as sources

    problem = runner.docker_problem()
    if problem:
        raise FeedError(problem)
    base = Path(base or data_base())
    base.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="feeds-work-", dir=base))
    name = f"detonator-feeds-{os.getpid()}-{secrets.token_hex(4)}"
    try:
        os.chmod(work, 0o777)    # the container writes here as your user id (or the sandbox user)
        argv = ["python", "-I", "/opt/feeds_build.py", "--out", "/work/out", "--work", "/work/download"]
        try:
            with sources._ProxySetup() as proxy:
                cmd = sources._fetch_cmd(sources.python_image(), work, argv + (["--light"] if light else []),
                                         [*proxy, "-v", f"{_builder_path()}:/opt/feeds_build.py:ro"], name)
                proc = _run_update(cmd, name, work)
        except sources.SourceError as exc:
            raise FeedError(str(exc))
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip()
            hint = runner.explain_docker_error(err)
            raise FeedError("the download failed" + (f": {hint}" if hint else f": {err[-400:]}"))
        out = work / "out"
        if out.is_symlink() or not out.is_dir():
            raise FeedError("the download container produced no index")
        return _install(out, base)
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# Looking things up (streams the index; never loads every record)
# ---------------------------------------------------------------------------
def _vkey(v: str):
    """A comparable version key, or None: numbers first, a pre-release before its release."""
    m = re.match(r"^[vV=]?(\d{1,9}(?:\.\d{1,9}){0,7})(.*)$", (v or "").strip())
    if not m:
        return None
    nums = [int(x) for x in m.group(1).split(".")]
    while len(nums) > 1 and nums[-1] == 0:
        nums.pop()
    rest = m.group(2)
    release = 0 if (not rest or rest.startswith(("+", ".post", "-post", "post"))) else -1
    return tuple(nums), release, rest if release < 0 else ""


def in_ranges(version: str, events: list):
    """True/False when `version` is inside the OSV range events; None when it cannot be compared."""
    vk = _vkey(version)
    if vk is None:
        return None
    parsed = []
    for kind, value in events:
        k = ((0,), 0, "") if value == "0" else _vkey(value)
        if k is None:
            return None
        parsed.append((k, kind))
    affected = False
    for k, kind in sorted(parsed, key=lambda e: (e[0], e[1] != "fixed")):
        if kind == "introduced" and k <= vk:
            affected = True
        elif kind == "fixed" and k <= vk:
            affected = False
        elif kind == "last_affected" and k < vk:
            affected = False
    return affected


def _line_name(line: bytes):
    """(ecosystem, name) read from the start of a line without parsing all of it."""
    for eco in _ECOS:
        head = b'["' + eco.encode() + b'","'
        if line.startswith(head):
            end = line.find(b'","', len(head))
            if end < 0:
                return None
            raw = line[len(head):end]
            if b"\\" in raw:
                try:
                    row = json.loads(line)
                    return eco, row[1]
                except (ValueError, IndexError, TypeError):
                    return None
            return eco, raw.decode("utf-8", "replace")
    return None


def lookup_packages(items: list, folder: Path | None = None) -> list:
    """items: dicts with ecosystem, name, version (or None), spec, where.
    Returns (item, row) for every index record with the same package name."""
    folder = folder or feeds_dir()
    key = _builder().name_key
    wanted: dict = {}
    for it in items:
        if it.get("ecosystem") in _ECOS and it.get("name"):
            wanted.setdefault((it["ecosystem"], key(it["ecosystem"], it["name"])), []).append(it)
    if not wanted:
        return []
    found = []
    for line in _iter_lines(folder):
        got = _line_name(line)
        if got is None:
            continue
        hits = wanted.get((got[0], key(got[0], got[1])))
        if not hits:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if check_row(row):
            found += [(it, row) for it in hits]
    return found


def address_keys(item: dict) -> list:
    """Index keys one collected address may match. On a shared service host only a URL counts (host,
    path and its exact query), built by the same url_key as the index."""
    b = _builder()
    value, kind = str(item.get("value") or ""), item.get("kind")
    if kind == "ip":
        return [k for k in (b.ip_key(value),) if k]
    if kind == "host":
        return [k for k in (b.host_key(value), b.ip_key(value)) if k]
    keys = [k for k in (b.url_key(value),) if k]
    try:
        import urllib.parse
        host = urllib.parse.urlsplit(value if "://" in value[:16] else "http://" + value).hostname or ""
    except ValueError:
        host = ""
    keys += [k for k in (b.host_key(host), b.ip_key(host)) if k]
    return keys


def lookup_addresses(items: list, folder: Path | None = None) -> list:
    """(item, key, record ids) for every collected address on the list."""
    data = _read_addresses(folder or feeds_dir())
    found = []
    for it in items:
        for k in dict.fromkeys(address_keys(it)):
            if k in data:
                found.append((it, k, data[k]))
    return found


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------
def _pkg_title(name: str, version) -> str:
    if name.startswith("@") and "/" in name:
        scope, _, rest = name[1:].partition("/")
        shown = "@" + rules._safe_name(scope, 40) + "/" + rules._safe_name(rest, 48)
    else:
        shown = rules._safe_name(name, 60)
    return shown + (f"@{rules._safe_name(version, 24)}" if version else "")


def _where_line(it: dict, row: list) -> str:
    version = it.get("version") or f"no exact version ({it.get('spec') or 'any'})"
    rid = row[2]
    link = f" https://osv.dev/vulnerability/{rid}" if rid.startswith("MAL-") else ""
    return (f"{it['name']}@{version}: record {rid}{link}; sources: {', '.join(row[3]) or 'none named'}; "
            f"published {row[6] or 'unknown'}; found in {it.get('where') or '?'}")[:400]


def match_package(item: dict, row: list) -> str | None:
    """'exact' when this version is malicious (or every version is), 'some' when the version is
    unknown and only some versions are listed, None when this version is not listed."""
    versions, events = row[4], row[5]
    if versions is None and events is None:
        return "exact"
    version = item.get("version")
    if not version:
        return "some"
    if versions is not None:
        return "exact" if version in versions or version.lstrip("v") in versions else None
    hit = in_ranges(version, events)
    return "exact" if hit else ("some" if hit is None else None)


def findings_for(packages: list, addresses: list) -> list:
    """Findings from lookup results: one per package (or address) and rule."""
    groups: dict = {}
    matched = [(it, row, match_package(it, row)) for it, row in packages]
    # A package already reported as malware needs no "some versions are listed" line as well.
    exact = {(it["ecosystem"], it["name"].lower()) for it, _row, how in matched if how == "exact"}
    for it, row, how in matched:
        if how is None or (how == "some" and (it["ecosystem"], it["name"].lower()) in exact):
            continue
        if how == "exact":
            rule, sev = ("known_malicious_package", CRITICAL) if row[7] else ("reported_malicious_package", HIGH)
            title = (f"Uses {_pkg_title(it['name'], it.get('version'))}, which is on a malware list (confirmed record)"
                     if row[7] else
                     f"Uses {_pkg_title(it['name'], it.get('version'))}, which one malware source reports")
        else:
            rule, sev = "package_with_bad_versions", LOW
            title = (f"Uses {_pkg_title(it['name'], None)} without an exact version; some versions of it "
                     "are on a malware list")
        g = groups.setdefault((rule, title), Finding(rule, sev, title, []))
        line = _where_line(it, row)
        if line not in g.evidence and len(g.evidence) < 8:
            g.evidence.append(line)
    reached = {key for it, key, _ids in addresses if it.get("how") == "contacted"}
    for it, key, ids in addresses:
        contacted = it.get("how") == "contacted"
        if not contacted and key in reached:
            continue    # already reported as contacted
        shown = rules._safe_name(key.split(":", 1)[1].split("/", 1)[0], 80) + ("/…" if key.startswith("url:")
                                                                                and "/" in key else "")
        title = (f"Contacted {shown}, an address a malware report lists" if contacted else
                 f"Names {shown}, an address a malware report lists, in its files")
        rule = "known_malicious_address"
        g = groups.setdefault((rule, title), Finding(rule, HIGH if contacted else MEDIUM, title, []))
        line = (f"{str(it.get('value'))[:200]} matches {key[:200]}: records {', '.join(ids[:5])}; "
                f"{'contacted' if contacted else 'named'} in {it.get('where') or '?'}")[:400]
        if line not in g.evidence and len(g.evidence) < 8:
            g.evidence.append(line)
    return sorted(groups.values(), key=lambda f: rules.SEVERITY_ORDER.index(f.severity))


def check(collected, folder: Path | None = None) -> tuple:
    """(findings, summary) for collected indicators. Never raises: a feed problem is a note."""
    folder = folder or feeds_dir()
    st = status(folder)
    summary = {"checked": False, "reason": "", "built": st.get("built"), "age_days": st.get("age_days"),
               "packages_checked": 0, "addresses_checked": 0, "mode": st.get("mode"), "matches": 0}
    if not st.get("exists"):
        summary["reason"] = st.get("problem") or "no threat-feed data on this computer"
        return [], summary
    try:
        meta = read_meta(folder)
        _check_files(folder, meta)
        pkgs = lookup_packages(collected.packages, folder)
        addrs = lookup_addresses(collected.addresses, folder)
        found = findings_for(pkgs, addrs)
    except (FeedError, OSError, ValueError, EOFError) as exc:
        summary["reason"] = f"the threat-feed data could not be read ({str(exc)[:200]})"
        return [], summary
    summary.update(checked=True, packages_checked=len(collected.packages),
                   addresses_checked=len(collected.addresses), matches=len(found),
                   truncated=bool(collected.truncated), old=bool(st.get("old")))
    return found, summary


_RANK = {"NO_FINDINGS": 0, "LOW_COVERAGE": 0, "REVIEW": 1, "SUSPICIOUS": 2, "DANGEROUS": 3}


def apply(evaluation: dict, found: list, summary: dict) -> dict:
    """Add feed findings to a finished evaluation and raise its verdict if they call for it.
    A feed finding can raise a verdict, never lower it. An ERROR run stays ERROR unless a feed
    match alone is serious (SUSPICIOUS or worse); the report then says the run did not finish."""
    evaluation["feeds"] = summary
    if not found:
        return evaluation
    evaluation["findings"] = sorted((evaluation.get("findings") or []) + [f.to_dict() for f in found],
                                    key=lambda f: rules.SEVERITY_ORDER.index(f["severity"]))
    from_feeds = rules._verdict(found)
    old = evaluation.get("verdict", rules.VERDICT_ERROR)
    if old == rules.VERDICT_ERROR:
        if _RANK.get(from_feeds, 0) >= _RANK["SUSPICIOUS"]:
            evaluation["verdict"] = from_feeds
            summary["note"] = ("The sandbox run did not complete (see below), but a malware-list match alone "
                               "is enough for this verdict.")
        return evaluation
    if _RANK.get(from_feeds, 0) > _RANK.get(old, 0) and from_feeds != rules.VERDICT_NO_FINDINGS:
        evaluation["verdict"] = from_feeds
    return evaluation


def run_check(evaluation: dict, raw, collected=None) -> dict:
    """The whole feed step for one test: what the folder showed (`collected`, gathered while it
    still existed) plus what the run showed, looked up and added. Never raises."""
    from . import indicators

    try:
        if not status().get("exists"):
            return apply(evaluation, [], check(indicators.Collected())[1])
        both = indicators.Collected()
        if collected is not None:
            both.merge(collected)
        both.merge(indicators.from_run(raw if isinstance(raw, dict) else {}))
        found, summary = check(both)
    except Exception as exc:  # never let the feed step break a test
        found, summary = [], {"checked": False, "reason": f"the threat-feed check failed ({type(exc).__name__})",
                              "built": None, "age_days": None, "packages_checked": 0, "addresses_checked": 0,
                              "mode": None, "matches": 0}
    return apply(evaluation, found, summary)


def collect(folder, kind: str, plan=None):
    """What the tested folder shows, gathered while it exists. None when there is no feed data
    (nothing would be checked). Never raises."""
    from . import indicators

    try:
        if not status().get("exists"):
            return None
        return indicators.from_folder(folder, kind, plan)
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Report text
# ---------------------------------------------------------------------------
def report_lines(summary: dict | None) -> list:
    """The report's "Threat-feed check" section."""
    s = summary or {}
    lines = ["## Threat-feed check", ""]
    if not s:
        return []
    if not s.get("checked"):
        reason = s.get("reason") or "unknown reason"
        if reason.startswith("no threat-feed data"):
            lines.append(NO_DATA)
        else:
            lines.append(f"Not checked: {reason}. `/detonate feeds update` downloads fresh data.")
        lines += ["", LIMIT_SENTENCE, ""]
        return lines
    age = s.get("age_days")
    when = (s.get("built") or "")[:10]
    dated = f"data from {when}, {age} day{'s' if age != 1 else ''} old" + (
        "; that is old, run `/detonate feeds update`" if age is not None and age > STALE_DAYS else "")
    lines.append(f"Checked {s.get('packages_checked', 0)} package(s) and {s.get('addresses_checked', 0)} web "
                 f"address(es) against the local malware lists ({s.get('mode')} index, {dated}): "
                 + (f"{s.get('matches')} finding(s) above." if s.get("matches") else "no match."))
    if s.get("truncated"):
        from . import indicators as ind
        lines.append(f"Not everything was checked: a collection limit was reached ({ind.MAX_PACKAGES:,} packages, "
                     f"{ind.MAX_ADDRESSES:,} addresses, {ind.MAX_FILES:,} files, {ind.MAX_DEPTH} folder levels or "
                     f"{ind.MAX_URLS_PER_FILE} web addresses per file).")
    if s.get("note"):
        lines.append(str(s["note"]))
    lines += ["", f"{attribution(s.get('mode'))}. {LIMIT_SENTENCE}", ""]
    return lines


def summary_line(summary: dict | None) -> str | None:
    """One line for the chat summary."""
    s = summary or {}
    if not s:
        return None
    if not s.get("checked"):
        if (s.get("reason") or "").startswith("no threat-feed data"):
            return "Threat-feed check: not checked (no malware-list data; /detonate feeds update adds it)."
        return f"Threat-feed check: not checked ({str(s.get('reason'))[:160]})."
    old = " (data is old: /detonate feeds update)" if (s.get("age_days") or 0) > STALE_DAYS else ""
    return (f"Threat-feed check: {s.get('packages_checked', 0)} packages, {s.get('addresses_checked', 0)} addresses, "
            + (f"{s.get('matches')} match(es)" if s.get("matches") else "no match") + f"{old}. {LIMIT_SENTENCE}")
