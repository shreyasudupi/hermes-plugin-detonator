"""Build Detonator's offline index of known-malicious packages and addresses.

Runs INSIDE the locked download container (engine/feeds.py starts it; this file is mounted
read-only). Standard library only. Everything it reads is treated as hostile: sizes are capped,
zip members are read one at a time and every field is type-checked before it is used.

Sources (both Apache-2.0, no key needed):
  * OpenSSF Malicious Packages, as OSV's bulk export: only the MAL-*.json records.
  * Datadog Security Labs' malicious-software-packages-dataset manifests (name -> bad versions).

Output in --out (engine/feeds.py validates all of it again before using it):
  packages.jsonl.gz  one JSON line per package record:
                     [ecosystem, name, record_id, sources, versions|null, range_events|null,
                      published, confirmed]
  addresses.json     {"host:<name>" | "url:<host/path>" | "ip:<address>": [record ids]}
  meta.json          format, build time, source URLs, counts, sha256 of the two files, mode

Usage: feeds_build.py --out DIR [--light] [--work DIR] [--from-dir DIR]
  --light      Datadog manifests only (about 1.8 MB instead of about 260 MB)
  --from-dir   build from files already downloaded (npm-all.zip, pypi-all.zip, dd-npm.json,
               dd-pypi.json); no network at all
"""

from __future__ import annotations

import argparse
import datetime
import gzip
import hashlib
import ipaddress
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
import zipfile

# 2: shared-host URL keys carry their query, generic shared-host URLs and non-global hosts are left
# out, and a record's listed versions win over an "introduced 0" range. An index of format 1 is
# refused (engine/feeds.py asks for `/detonate feeds update`), so old and new keys never mix.
FORMAT = 2
OSV_NPM = "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip"
OSV_PYPI = "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"
DD_NPM = "https://raw.githubusercontent.com/DataDog/malicious-software-packages-dataset/main/samples/npm/manifest.json"
DD_PYPI = "https://raw.githubusercontent.com/DataDog/malicious-software-packages-dataset/main/samples/pypi/manifest.json"
ALLOWED_HOSTS = ("osv-vulnerabilities.storage.googleapis.com", "raw.githubusercontent.com")

# (url, local file name, ecosystem, size cap in bytes)
OSV_FILES = ((OSV_NPM, "npm-all.zip", "npm", 1_500_000_000), (OSV_PYPI, "pypi-all.zip", "PyPI", 600_000_000))
DD_FILES = ((DD_NPM, "dd-npm.json", "npm", 50_000_000), (DD_PYPI, "dd-pypi.json", "PyPI", 20_000_000))

MAX_MEMBERS = 2_000_000          # zip entries looked at, per file
MAX_MEMBER_BYTES = 8_000_000     # one record, uncompressed (the largest today is about 1.2 MB)
MAX_TOTAL_BYTES = 8_000_000_000  # all records of one file, uncompressed
MAX_VERSIONS = 5000              # listed versions kept per record
MAX_EVENTS = 64                  # range events kept per record
MAX_IDS_PER_ADDRESS = 10
MAX_ADDRESSES = 300_000
MAX_NAME = 214                   # npm's own limit; PyPI names are shorter
READ_CHUNK = 1 << 20

# Shared service hosts: real malware uses them (a Telegram bot, a Discord webhook, a GitHub
# raw file, an IP-lookup service), but so does every honest program. The host alone never counts.
# A URL on one of them counts only as host, path and its exact query when it has a query; without
# a query only when the path has at least two parts (`/uc` or `/line` alone says nothing about
# who is behind it). Only exact host names are listed: a per-user subdomain of a tunnel, request
# bin or hosting service (`<name>.free.beeceptor.com`, `<name>.ngrok-free.app`) names one
# account, so it still counts as a host on its own.
# engine/feeds.py reads this same list, so the index and the lookup always agree.
SHARED_HOSTS = frozenset({
    "api.telegram.org", "t.me", "telegram.org",
    "discord.com", "discordapp.com", "cdn.discordapp.com", "media.discordapp.net", "discord.gg",
    "github.com", "api.github.com", "raw.githubusercontent.com", "gist.githubusercontent.com",
    "gist.github.com", "objects.githubusercontent.com", "codeload.github.com", "github.io",
    "gitlab.com", "bitbucket.org",
    "api.ipify.org", "ipify.org", "ipinfo.io", "ifconfig.me", "icanhazip.com", "checkip.amazonaws.com",
    "ip-api.com", "api.myip.com", "ipapi.co", "httpbin.org",
    "pastebin.com", "paste.ee", "hastebin.com", "rentry.co",
    "registry.npmjs.org", "npmjs.com", "www.npmjs.com", "registry.yarnpkg.com",
    "pypi.org", "files.pythonhosted.org", "upload.pypi.org",
    "google.com", "www.google.com", "drive.google.com", "docs.google.com", "storage.googleapis.com",
    "googleapis.com", "dropbox.com", "www.dropbox.com", "dl.dropboxusercontent.com",
    "s3.amazonaws.com", "amazonaws.com", "cdn.jsdelivr.net", "unpkg.com",
    "bit.ly", "tinyurl.com", "transfer.sh", "webhook.site", "hooks.slack.com", "slack.com",
    "microsoft.com", "onedrive.live.com", "1drv.ms", "apple.com", "cloudflare.com",
    "localhost", "example.com",
    # Added from the hosts real malware records list (file hosts, request bins, tunnels, pastebins,
    # messaging and cloud services that honest programs use too).
    "raw.github.com", "canary.discord.com", "ptb.discord.com",
    "catbox.moe", "files.catbox.moe", "litterbox.catbox.moe", "litter.catbox.moe",
    "beeceptor.com", "free.beeceptor.com", "proxy.beeceptor.com",
    "gofile.io", "store1.gofile.io", "store4.gofile.io", "store9.gofile.io", "cold-eu-par-1.gofile.io",
    "store-eu-par-12.gofile.io", "pixeldrain.com", "tmpfiles.org", "temp.sh", "file.io", "filetransfer.io",
    "transfer.archivete.am", "sendit.sh", "anonfile.io", "file.garden", "pomf2.lain.la", "0x0.st",
    "send.tresorit.com", "api.npoint.io", "jsonkeeper.com", "www.jsonkeeper.com", "api.counterapi.dev",
    "v1.nocodeapi.com", "paste-bin.org", "paste.rs", "dpaste.org", "termbin.com", "controlc.com",
    "ntfy.sh", "maker.ifttt.com", "grabify.link", "shorturl.at", "gg.gg", "urlto.me",
    "ngrok.io", "ngrok.app", "ngrok-free.app", "ngrok-free.dev", "trycloudflare.com", "pipedream.net",
    "m.pipedream.net", "requestbin.net", "oastify.com", "oast.fun", "canarytokens.com",
    "workers.dev", "pages.dev", "vercel.app", "netlify.app", "herokuapp.com", "onrender.com",
    "glitch.me", "replit.dev", "repl.co", "up.railway.app", "pythonanywhere.com", "duckdns.org",
    "gitea.com", "codeberg.org", "git.sr.ht", "gitflic.ru", "test.pypi.org",
    "web.archive.org", "ipfs.io", "gateway.pinata.cloud", "drive.usercontent.google.com",
    "script.google.com", "dl.dropbox.com", "steamcommunity.com", "whatsapp.com", "s.whatsapp.net",
    "open.feishu.cn", "filev2.getsession.org", "seed1.getsession.org", "edef4.pcloud.com",
    "www.image2url.com", "eth-sepolia.g.alchemy.com", "testnet.archival.chain.grpc-web.injective.network",
    "blob.core.windows.net", "cloudfront.net", "azurewebsites.net", "firebaseio.com", "supabase.co",
    "ingest.sentry.io", "ingest.us.sentry.io", "sentry.io", "api.keyval.org",
})

# Top-level names that never leave this computer or its network; never looked up. (".example" is
# not here: the fixtures' made-up hosts use it.)
_RESERVED_TLDS = frozenset({"localhost", "local", "internal", "lan", "corp", "test", "invalid"})
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")

# Names of Node's built-in modules. On npm these names are empty placeholder packages, and many
# honest projects list them as dependencies by mistake. A record for one of these names is kept
# only when it is confirmed (a report from a single source is not enough; `fs` and `http` are
# listed that way today).
NODE_BUILTINS = frozenset("""assert async_hooks buffer child_process cluster console constants crypto dgram
diagnostics_channel dns domain events fs http http2 https inspector module net os path perf_hooks process
punycode querystring readline repl stream string_decoder sys timers tls trace_events tty url util v8 vm wasi
worker_threads zlib""".split())

_ID_RE = re.compile(r"^MAL-\d{4}-\d{1,9}$")
_MEMBER_RE = re.compile(r"^MAL-\d{4}-\d{1,9}\.json$")
_SOURCE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,39}$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}")
_HOST_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$")
_RANGE_KINDS = ("introduced", "fixed", "last_affected")


class BuildError(Exception):
    pass


# ---------------------------------------------------------------------------
# Names and addresses, written the same way here and in engine/feeds.py
# ---------------------------------------------------------------------------
def pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def name_key(ecosystem: str, name: str) -> str:
    """How two package names are compared: PyPI per PEP 503; npm exactly as written. Old npm
    names may differ only in capital letters and still be different packages (a record for
    `Orchestrator` says nothing about the honest `orchestrator`)."""
    return pep503(name) if ecosystem == "PyPI" else name


def clean_name(value) -> str | None:
    if not isinstance(value, str) or not 0 < len(value) <= MAX_NAME:
        return None
    if any(ord(c) < 0x21 or ord(c) == 0x7f for c in value):
        return None
    return value


def public_host(host) -> str | None:
    """The host in lower case when it can be looked up, else None. Only two shapes count: an IP
    address in the standard form `ipaddress` reads that is public (not loopback, private,
    link-local, shared CGNAT space or multicast), or an ASCII DNS name with at least two labels
    whose last label is alphabetic (or punycode) and not a local-only name. Other spellings
    (`2130706433`, `0x7f.1`, `127.1`, `0177.0.0.1`, full-width digits, `metadata`, `x.corp`)
    give None."""
    if not isinstance(host, str):
        return None
    h = host.strip().lower().rstrip(".")
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if not h or not h.isascii() or len(h) > 253:
        return None
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        ip = None
    if ip is not None:
        return str(ip) if ip.is_global and not ip.is_multicast else None
    labels = h.split(".")
    if len(labels) < 2 or not all(_LABEL_RE.match(x) for x in labels) or not _TLD_RE.match(labels[-1]):
        return None
    if labels[-1] in _RESERVED_TLDS or labels[-2:] == ["home", "arpa"]:
        return None
    return h


def host_key(host) -> str | None:
    """'host:<name>' for a plain host name, or None (not a host, a local-only name, or a shared
    service host)."""
    if not isinstance(host, str):
        return None
    h = host.strip().lower().rstrip(".")
    if not _HOST_RE.match(h) or h in SHARED_HOSTS or public_host(h) != h:
        return None
    return "host:" + h


def ip_key(value) -> str | None:
    """'ip:<address>' for a public address; None for private, loopback and other special ones."""
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        ip = ipaddress.ip_address(value.strip().strip("[]"))
    except ValueError:
        return None
    if not ip.is_global or ip.is_multicast:
        return None
    return "ip:" + str(ip)


MAX_KEY = 760


def url_parts(value):
    """(host, path, query) of a URL (host in lower case, path without a trailing slash), or None."""
    if not isinstance(value, str) or len(value) > 2000:
        return None
    text = value.strip()
    if "://" not in text[:12]:
        text = "http://" + text
    try:
        parts = urllib.parse.urlsplit(text)
        host = (parts.hostname or "").rstrip(".")
    except ValueError:
        return None
    return host, parts.path.rstrip("/"), parts.query


def generic_shared_url(value) -> bool:
    """A URL on a shared service host that says too little to count: no query and a path of
    fewer than two parts (`drive.google.com/uc`, `ip-api.com/line`)."""
    p = url_parts(value)
    if not p or p[0] not in SHARED_HOSTS or public_host(p[0]) is None:
        return False
    host, path, query = p
    return bool(path) and not query and len([s for s in path.split("/") if s]) < 2


def url_key(value) -> str | None:
    """'url:<host><path>' (scheme, port, query and fragment left out, host in lower case); on a
    shared service host 'url:<host><path>?<query>' with the exact query when there is one.
    None when there is no host or path, for a host public_host refuses (not public, or not in a
    standard spelling), and for a generic URL on a shared host (see generic_shared_url)."""
    p = url_parts(value)
    if not p:
        return None
    host, path, query = p
    if not path or len(path) > 500 or any(c.isspace() for c in path):
        return None
    host = public_host(host)
    if host is None:
        return None
    key = "url:" + host + path
    if host in SHARED_HOSTS:
        if query:
            if any(c.isspace() for c in query):
                return None
            key += "?" + query
        elif len([s for s in path.split("/") if s]) < 2:
            return None
    return key if len(key) <= MAX_KEY else None


def address_keys(value, kind: str) -> list:
    """Index keys for one indicator from a record (kind: domains, urls or ips)."""
    if kind == "domains":
        return [k for k in (host_key(value),) if k]
    if kind == "ips":
        return [k for k in (ip_key(value),) if k]
    if kind == "urls":
        key = url_key(value)
        if key:
            host = key[4:].split("/", 1)[0]
            return [key] + [k for k in (ip_key(host),) if k]
        # A URL with no usable key (only a host, or a path too long) counts as its host; never a
        # shared service host or one that is not public (host_key and ip_key refuse those).
        p = url_parts(value)
        if not p:
            return []
        return [k for k in (host_key(p[0]), ip_key(p[0])) if k]
    return []


# ---------------------------------------------------------------------------
# Downloading
# ---------------------------------------------------------------------------
class _SameHosts(urllib.request.HTTPRedirectHandler):
    """Follow redirects only to the two hosts this script is allowed to contact."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).hostname not in ALLOWED_HOSTS or not newurl.startswith("https://"):
            raise BuildError(f"refused a redirect to another host ({urllib.parse.urlsplit(newurl).hostname})")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(url: str, dest: str, cap: int) -> int:
    if urllib.parse.urlsplit(url).hostname not in ALLOWED_HOSTS:
        raise BuildError(f"not an allowed host: {url}")
    opener = urllib.request.build_opener(_SameHosts)
    req = urllib.request.Request(url, headers={"User-Agent": "detonator-feeds/1"})
    total = 0
    with opener.open(req, timeout=120) as resp, open(dest + ".part", "wb") as out:
        length = resp.headers.get("Content-Length")
        if length and length.isdigit() and int(length) > cap:
            raise BuildError(f"{url} is larger than allowed ({int(length)} > {cap} bytes)")
        while True:
            chunk = resp.read(READ_CHUNK)
            if not chunk:
                break
            total += len(chunk)
            if total > cap:
                raise BuildError(f"{url} is larger than allowed (over {cap} bytes)")
            out.write(chunk)
    os.replace(dest + ".part", dest)
    return total


# ---------------------------------------------------------------------------
# Reading the feeds
# ---------------------------------------------------------------------------
def read_manifest(path: str, cap: int) -> dict:
    """Datadog manifest: {name: null | [versions]}. Returns {name_key: (name, versions|None)}."""
    with open(path, "rb") as f:
        data = f.read(cap + 1)
    if len(data) > cap:
        raise BuildError(f"{os.path.basename(path)} is too large")
    try:
        raw = json.loads(data)
    except ValueError as exc:
        raise BuildError(f"{os.path.basename(path)} is not JSON: {exc}")
    if not isinstance(raw, dict):
        raise BuildError(f"{os.path.basename(path)} is not a JSON object")
    out = {}
    for name, versions in raw.items():
        name = clean_name(name)
        if name is None:
            continue
        if versions is None:
            out[name] = None
        elif isinstance(versions, list):
            vs = [v for v in versions if isinstance(v, str) and 0 < len(v) <= 100][:MAX_VERSIONS]
            if vs:
                out[name] = vs
    return out


def _sources(record: dict) -> list:
    ds = record.get("database_specific")
    origins = ds.get("malicious-packages-origins") if isinstance(ds, dict) else None
    found = set()
    for o in origins if isinstance(origins, list) else []:
        s = o.get("source") if isinstance(o, dict) else None
        if isinstance(s, str) and _SOURCE_RE.match(s.lower()):
            found.add(s.lower())
    if not found:
        # Older bulk imports name no origin; the record's credits still say who reported it.
        credits = record.get("credits")
        for c in credits if isinstance(credits, list) else []:
            n = c.get("name") if isinstance(c, dict) else None
            if isinstance(n, str):
                slug = re.sub(r"[^a-z0-9]+", "-", n.lower().split(":")[0]).strip("-")
                if _SOURCE_RE.match(slug):
                    found.add(slug)
    return sorted(found)[:10]


def _iocs(block) -> list:
    """(kind, value) indicators from a database_specific block; hashes, files and strings are ignored."""
    iocs = block.get("iocs") if isinstance(block, dict) else None
    out = []
    if isinstance(iocs, dict):
        for kind in ("domains", "urls", "ips"):
            values = iocs.get(kind)
            if isinstance(values, list):
                out += [(kind, v) for v in values[:2000] if isinstance(v, str)]
    return out


def _range_events(ranges) -> tuple:
    """(all_versions, events). events is a list of [kind, version] in the record's order."""
    events = []
    for r in ranges if isinstance(ranges, list) else []:
        evs = r.get("events") if isinstance(r, dict) else None
        for e in evs if isinstance(evs, list) else []:
            if not isinstance(e, dict):
                continue
            for k, v in e.items():
                if k in _RANGE_KINDS + ("limit",) and isinstance(v, str) and len(v) <= 100:
                    events.append([k, v])
    bounded = any(k in ("fixed", "last_affected", "limit") for k, _ in events)
    all_versions = any(k == "introduced" and v == "0" for k, v in events) and not bounded
    return all_versions, [e for e in events if e[0] in _RANGE_KINDS][:MAX_EVENTS]


def records(zip_path: str, ecosystem: str, stats: dict):
    """Yield (name, record_id, sources, versions, events, published, iocs) per affected package."""
    try:
        zf = zipfile.ZipFile(zip_path)
    except (zipfile.BadZipFile, OSError) as exc:
        raise BuildError(f"{os.path.basename(zip_path)} is not a readable zip: {exc}")
    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_MEMBERS:
            raise BuildError(f"{os.path.basename(zip_path)} has too many entries ({len(infos)})")
        total = 0
        for info in infos:
            if not _MEMBER_RE.match(info.filename):
                continue
            if info.file_size > MAX_MEMBER_BYTES:
                stats["too_big"] = stats.get("too_big", 0) + 1
                continue
            with zf.open(info) as f:
                data = f.read(MAX_MEMBER_BYTES + 1)   # the size in the zip header may lie
            if len(data) > MAX_MEMBER_BYTES:
                stats["too_big"] = stats.get("too_big", 0) + 1
                continue
            total += len(data)
            if total > MAX_TOTAL_BYTES:
                raise BuildError(f"{os.path.basename(zip_path)} unpacks to too much data")
            try:
                rec = json.loads(data)
            except ValueError:
                stats["unreadable"] = stats.get("unreadable", 0) + 1
                continue
            if not isinstance(rec, dict):
                continue
            rid = rec.get("id")
            if not isinstance(rid, str) or not _ID_RE.match(rid):
                continue
            if "withdrawn" in rec:
                stats["withdrawn"] = stats.get("withdrawn", 0) + 1
                continue
            published = rec.get("published")
            published = published[:10] if isinstance(published, str) and _DATE_RE.match(published) else ""
            sources = _sources(rec)
            top_iocs = _iocs(rec.get("database_specific"))
            affected = rec.get("affected")
            iocs_done = False
            for a in affected if isinstance(affected, list) else []:
                if not isinstance(a, dict):
                    continue
                pkg = a.get("package")
                if not isinstance(pkg, dict) or pkg.get("ecosystem") != ecosystem:
                    continue
                name = clean_name(pkg.get("name"))
                if name is None:
                    continue
                all_versions, events = _range_events(a.get("ranges"))
                listed = a.get("versions")
                listed = [v for v in listed if isinstance(v, str) and 0 < len(v) <= 100][:MAX_VERSIONS] \
                    if isinstance(listed, list) else []
                # Listed versions win: a record that says "introduced 0" and also lists the versions
                # it saw is about those versions, not every version (build() still marks every
                # version when Datadog's manifest lists the name with null).
                if listed:
                    versions, events = listed, None
                elif all_versions:
                    versions, events = None, None
                elif events:
                    versions = None
                else:
                    stats["no_versions"] = stats.get("no_versions", 0) + 1
                    continue
                iocs = _iocs(a.get("database_specific")) + ([] if iocs_done else top_iocs)
                iocs_done = True
                yield name, rid, sources, versions, events, published, iocs


# ---------------------------------------------------------------------------
# Building
# ---------------------------------------------------------------------------
def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(READ_CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def build(out_dir: str, files: dict, light: bool, urls: dict) -> dict:
    """files: {local name: path}. Writes the index into out_dir and returns meta."""
    os.makedirs(out_dir, exist_ok=True)
    manifests = {}
    for _url, fname, eco, cap in DD_FILES:
        if fname not in files:
            raise BuildError(f"missing {fname}")
        manifests[eco] = read_manifest(files[fname], cap)
    dd_keys = {eco: {name_key(eco, n): n for n in m} for eco, m in manifests.items()}
    counts: dict = {"npm": 0, "PyPI": 0, "datadog_only": 0, "confirmed": 0, "addresses": 0}
    stats: dict = {}
    addresses: dict = {}
    seen = {"npm": set(), "PyPI": set()}
    pkg_path = os.path.join(out_dir, "packages.jsonl.gz")
    with gzip.open(pkg_path, "wt", encoding="utf-8", compresslevel=6) as out:
        def emit(row):
            out.write(json.dumps(row, separators=(",", ":"), ensure_ascii=True) + "\n")
            counts[row[0]] += 1
            counts["confirmed"] += bool(row[7])

        if not light:
            for _url, fname, eco, _cap in OSV_FILES:
                if fname not in files:
                    raise BuildError(f"missing {fname}")
                for name, rid, sources, versions, events, published, iocs in records(files[fname], eco, stats):
                    key = name_key(eco, name)
                    in_dd = key in dd_keys[eco]
                    confirmed = len(sources) >= 2 or "ghsa-malware" in sources or in_dd
                    if eco == "npm" and name in NODE_BUILTINS and not confirmed:
                        stats["builtin_name"] = stats.get("builtin_name", 0) + 1
                        continue
                    if in_dd and "datadog" not in sources:
                        sources = sources + ["datadog"]
                    if in_dd and manifests[eco][dd_keys[eco][key]] is None:
                        # Datadog's manifest: null means every version is malicious.
                        if versions is not None or events is not None:
                            stats["all_versions_by_datadog"] = stats.get("all_versions_by_datadog", 0) + 1
                        versions, events = None, None
                    seen[eco].add(key)
                    emit([eco, name, rid, sources, versions, events, published, confirmed])
                    for kind, value in iocs:
                        if kind == "urls" and generic_shared_url(value):
                            stats["generic_shared_url"] = stats.get("generic_shared_url", 0) + 1
                            continue
                        for k in address_keys(value, kind):
                            ids = addresses.get(k)
                            if ids is None:
                                if len(addresses) >= MAX_ADDRESSES:
                                    stats["addresses_dropped"] = stats.get("addresses_dropped", 0) + 1
                                    continue
                                ids = addresses[k] = []
                            if rid not in ids and len(ids) < MAX_IDS_PER_ADDRESS:
                                ids.append(rid)
        for eco, manifest in manifests.items():
            for name, versions in manifest.items():
                if name_key(eco, name) in seen[eco]:
                    if versions is None:
                        continue     # the OSV rows for this name already cover every version
                    # Datadog's own versions are bad versions too, next to what OSV lists.
                    counts["datadog_versions"] = counts.get("datadog_versions", 0) + 1
                else:
                    counts["datadog_only"] += 1
                emit([eco, name, "DD:" + name, ["datadog"], versions, None, "", True])
    counts["addresses"] = len(addresses)
    addr_path = os.path.join(out_dir, "addresses.json")
    with open(addr_path, "w", encoding="utf-8") as f:
        json.dump(addresses, f, separators=(",", ":"), sort_keys=True, ensure_ascii=True)
    meta = {
        "format": FORMAT,
        "built": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mode": "light" if light else "full",
        "sources": urls,
        "counts": counts,
        "skipped": {k: v for k, v in stats.items() if isinstance(v, int)},
        "sha256": {"packages.jsonl.gz": _sha256(pkg_path), "addresses.json": _sha256(addr_path)},
    }
    with open(os.path.join(out_dir, "meta.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=1, sort_keys=True)
    return meta


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="feeds_build.py")
    ap.add_argument("--out", required=True)
    ap.add_argument("--work", default="/work/download")
    ap.add_argument("--light", action="store_true")
    ap.add_argument("--from-dir", dest="from_dir")
    args = ap.parse_args(argv)
    wanted = list(DD_FILES) + ([] if args.light else list(OSV_FILES))
    started = time.time()
    try:
        files, urls = {}, {}
        for url, fname, _eco, cap in wanted:
            urls[fname] = url
            if args.from_dir:
                path = os.path.join(args.from_dir, fname)
                if not os.path.isfile(path) or os.path.islink(path):
                    raise BuildError(f"{fname} not found in {args.from_dir}")
                if os.path.getsize(path) > cap:
                    raise BuildError(f"{fname} is larger than allowed")
            else:
                os.makedirs(args.work, exist_ok=True)
                path = os.path.join(args.work, fname)
                size = download(url, path, cap)
                print(f"downloaded {fname}: {size} bytes", file=sys.stderr)
            files[fname] = path
        meta = build(args.out, files, args.light, urls)
    except BuildError as exc:
        print(f"feeds_build: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"feeds_build: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    finally:
        if not args.from_dir:
            for _url, fname, _eco, _cap in wanted:   # the downloads are not needed any more
                for p in (os.path.join(args.work, fname), os.path.join(args.work, fname + ".part")):
                    try:
                        os.unlink(p)
                    except OSError:
                        pass
    print(json.dumps({"counts": meta["counts"], "seconds": round(time.time() - started, 1)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
