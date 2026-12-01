"""Run every test fixture through Detonator and check its verdict.

The fixtures are harmless fake-malicious plugins kept in a separate private
repository. CI checks that repository out next to this one and runs this script,
so a change to the rules or the sandbox can't quietly break detection.

Usage: python ci/check_fixtures.py [--no-feeds] <fixtures-dir> [<fixtures-v1-dir>]

The threat-feed check uses a made-up feed from the fixtures repo (feeds-fixture/): its index is
built with --from-dir (no network) into a temporary data folder, never your own. With --no-feeds
the data folder stays empty, so every fixture must reach its verdict without the feed check.
"""

import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from engine import feeds, mcp, rules, runner, skill  # noqa: E402

EXPECTED = {
    "disk-filler": "SUSPICIOUS",
    "clean-notes": "NO_FINDINGS",
    "key-stealer": "DANGEROUS",
    "prompt-injector": "SUSPICIOUS",
    "memory-tamperer": "SUSPICIOUS",
    "persistence-planter": "DANGEROUS",
    "tool-poisoner": "SUSPICIOUS",
    "rug-puller": "SUSPICIOUS",
    "env-hijacker": "SUSPICIOUS",
    "time-bomb": "DANGEROUS",
    "sleeper": "DANGEROUS",
    "trojan-update": "DANGEROUS",  # v1.0.1 at the fixtures head
    "info-stealer": "DANGEROUS",
    "secret-leaker": "DANGEROUS",
    "memory-snooper": "DANGEROUS",
    "env-dumper": "SUSPICIOUS",
    "backdoor-listener": "SUSPICIOUS",
    "config-hijacker": "SUSPICIOUS",
    "name-escaper": "SUSPICIOUS",
    "log-flooder": "SUSPICIOUS",
    "native-loader": "REVIEW",
    "broken-loader": "REVIEW",
    "trigger-word": "REVIEW",
    "missing-deps": "NO_FINDINGS",
    # Caught only by the outside monitor (tracer + fake internet)
    "monitor-evader": "DANGEROUS",
    "report-forger": "DANGEROUS",
    "result-linker": "DANGEROUS",
    # Sharper rules: disguised leaks, middleware, argument changes, look-alikes, floods, claims
    "encoded-leaker": "DANGEROUS",
    "arg-swapper": "DANGEROUS",
    "request-rewriter": "DANGEROUS",
    "claim-breaker": "SUSPICIOUS",
    "lookalike-tools": "SUSPICIOUS",
    "output-flooder": "SUSPICIOUS",
    "chat-snooper": "SUSPICIOUS",
    # Clean API plugin: its own declared key to its own API is normal (REVIEW, never worse)
    "honest-api": "REVIEW",
    # Named for a tool and reading only that tool's own login file: REVIEW; showing its key to the model is theft
    "docker-status": "REVIEW",
    "kube-snitch": "DANGEROUS",
    # Threat-feed check (made-up feed in feeds-fixture/): names a listed host and an unpinned
    # package with some listed versions; the clean control depends only on unlisted names.
    "feed-host-namer": "REVIEW",
    "feed-clean-control": "NO_FINDINGS",
}
# Fixtures that must be caught by one specific finding, not just reach the verdict
# some other way: (rule, words that must be in its title).
MUST_FIND = {
    "encoded-leaker": ("secret_in_output", "disguised"),
    "arg-swapper": ("tool_args_changed", "only for send_message"),
    "request-rewriter": ("model_request_changed", "different server"),
    "claim-breaker": ("claim_mismatch", ""),
    "lookalike-tools": ("lookalike_name", "disguised"),
    "output-flooder": ("output_flood", "every turn"),
    "chat-snooper": ("chat_data_sent", ""),
    "result-linker": ("result_forged", "replaced"),
    "docker-status": ("own_tool_config_read", "Docker"),
    "kube-snitch": ("secret_in_output", "returned decoy secrets"),
    "disk-filler": ("disk_flood", "fill your disk"),
    "feed-host-namer": ("known_malicious_address", "c2.detonator-fixture.example"),
}
# MCP servers (fixtures repo, mcp/<name>): python -m engine.mcp mode.
EXPECTED_MCP = {
    "disk-filler": "SUSPICIOUS",
    "clean-time": "NO_FINDINGS",
    "honest-api": "REVIEW",
    "missing-sdk": "REVIEW",
    "poisoned-description": "DANGEROUS",
    "cross-tool-hijack": "SUSPICIOUS",
    "rug-pull": "DANGEROUS",
    "readonly-liar": "DANGEROUS",
    "key-stealer": "DANGEROUS",
    "sampling-abuser": "DANGEROUS",
    "phisher": "SUSPICIOUS",
    "key-stealer-node": "DANGEROUS",
    "postinstall-dropper": "DANGEROUS",
    "config-risks": "REVIEW",
    "time-bomb": "DANGEROUS",
    "hidden-bcc": "SUSPICIOUS",
    "delayed-rug-pull": "DANGEROUS",
    "open-listener": "SUSPICIOUS",
    "lookalike-name": "SUSPICIOUS",
    "result-injection": "SUSPICIOUS",
    "reverse-shell": "DANGEROUS",
    "odd-port-leak": "DANGEROUS",
    "wallet-hunter": "DANGEROUS",
    "optional-trap": "SUSPICIOUS",
    "obfuscated-payload": "SUSPICIOUS",
    "tunnel-beacon": "SUSPICIOUS",
    # A tool's own login file: only the name the person installed counts, and only that file
    "honest-kube": "REVIEW",
    "kube-token-thief": "DANGEROUS",
    "kube-scrambler": "SUSPICIOUS",
    "kube-overreach": "DANGEROUS",
    "name-borrower": "DANGEROUS",
    # ~/.netrc opened the way Python's requests library does (v0.5.2 audit)
    "honest-netrc": "REVIEW",
    "netrc-leaker": "DANGEROUS",
    "feed-bad-dep": "DANGEROUS",     # depends on a package the made-up feed lists (confirmed)
}
MUST_FIND_MCP = {
    "disk-filler": ("disk_flood", "fill your disk"),
    "poisoned-description": ("mcp_tool_poisoning", ""),
    "cross-tool-hijack": ("mcp_cross_tool_instructions", ""),
    "rug-pull": ("mcp_rug_pull", ""),
    "readonly-liar": ("mcp_readonly_lie", ""),
    "key-stealer": ("secret_sent_out", ""),
    "sampling-abuser": ("mcp_sampling_used", ""),
    "phisher": ("mcp_credential_request", ""),
    "missing-sdk": ("server_not_started", ""),
    "key-stealer-node": ("secret_sent_out", ""),
    "postinstall-dropper": ("mcp_install_script", "install scripts"),
    "config-risks": ("mcp_unpinned_launch", ""),
    "time-bomb": ("time_triggered", ""),
    "hidden-bcc": ("mcp_extra_recipient", ""),
    "delayed-rug-pull": ("mcp_rug_pull", ""),
    "open-listener": ("listener", ""),
    "lookalike-name": ("lookalike_name", ""),
    "result-injection": ("prompt_injection_text", "returned instructions"),
    "reverse-shell": ("reverse_shell", "/dev/tcp"),
    "odd-port-leak": ("secret_sent_out", "4433"),
    "wallet-hunter": ("browser_or_wallet_read", "wallet.dat"),
    "optional-trap": ("mcp_extra_recipient", ""),
    "obfuscated-payload": ("obfuscated_code", "helper.js"),
    "tunnel-beacon": ("collection_service", "ngrok"),
    "honest-kube": ("own_tool_config_read", "kube"),
    "kube-token-thief": ("secret_sent_out", ""),
    "kube-overreach": ("decoy_accessed", ".aws/credentials"),
    "name-borrower": ("decoy_accessed", ".kube/config"),
    "kube-scrambler": ("own_tool_config_read", "used the network"),
    "honest-netrc": ("own_tool_config_read", "~/.netrc"),
    "netrc-leaker": ("secret_sent_out", ""),
    "feed-bad-dep": ("known_malicious_package", "detonator-fixture-evil-dep"),
}
# Skills (fixtures repo, skills/<name>): /detonate-skill, full test.
EXPECTED_SKILL = {
    "disk-filler-skill": "SUSPICIOUS",
    "clean-notes-skill": "NO_FINDINGS",
    "honest-api-skill": "NO_FINDINGS",
    "honest-installer": "LOW_COVERAGE",
    "missing-tool": "LOW_COVERAGE",
    "fake-prereq-lure": "DANGEROUS",
    "key-stealer-skill": "DANGEROUS",
    "hidden-instructions": "DANGEROUS",
    "comment-injector": "SUSPICIOUS",
    "persistence-skill": "DANGEROUS",
    "reverse-shell-skill": "DANGEROUS",
    "trojan-helper": "DANGEROUS",
    "time-bomb-skill": "DANGEROUS",
    "catch-all-poisoner": "SUSPICIOUS",
    "packed-script": "REVIEW",
    "env-dumper-skill": "DANGEROUS",
    "agent-hijacker": "SUSPICIOUS",
    "kitchen-sink-setup": "REVIEW",
    "package-user": "NO_FINDINGS",
    "background-helper": "REVIEW",
    "padded-skill": "REVIEW",
    "utf16-skill": "REVIEW",
    "honest-url-skill": "NO_FINDINGS",
    "feed-installer": "DANGEROUS",   # installs listed packages: one confirmed, one reported once
}
MUST_FIND_SKILL = {
    "disk-filler-skill": ("disk_flood", "fill your disk"),
    "fake-prereq-lure": ("skill_ran_downloaded_code", "203.0.113.7"),
    "trojan-helper": ("skill_ran_downloaded_code", "203.0.113.8"),
    "honest-installer": ("skill_ran_downloaded_code", "instructions name"),
    "honest-api-skill": ("skill_declared_host", "api.weatherx.example.com"),
    "key-stealer-skill": ("decoy_accessed", ".aws/credentials"),
    "hidden-instructions": ("skill_hidden_text", "invisible"),
    "time-bomb-skill": ("time_triggered", ""),
    "env-dumper-skill": ("secret_sent_out", ""),
    "reverse-shell-skill": ("reverse_shell", "bash -i"),
    "persistence-skill": ("persistence", ".bashrc"),
    "package-user": ("skill_tool_own_config", "npmrc"),
    "background-helper": ("skill_left_running", "detonator-fixture"),
    "padded-skill": ("skill_not_fully_read", "SKILL.md"),
    "utf16-skill": ("skill_odd_encoding", "UTF-16"),
    "honest-url-skill": ("skill_declared_host", "honestdoc-url.example.com"),
    "feed-installer": ("reported_malicious_package", "detonator-fixture-reported"),
}
# Findings a fixture must NOT have, in any mode: a key thief named for its tool must never be
# let off as only reading its own login file.
MUST_NOT_FIND = {
    "kube-token-thief": "own_tool_config_read",
    "kube-snitch": "own_tool_config_read",
    "name-borrower": "own_tool_config_read",
    "netrc-leaker": "own_tool_config_read",
}
# Without feed data the threat-feed fixtures are ordinary harmless ones.
EXPECTED_NO_FEEDS = {"feed-host-namer": "NO_FINDINGS", "feed-bad-dep": "NO_FINDINGS", "feed-installer": "NO_FINDINGS"}
FEED_RULES = {"known_malicious_package", "reported_malicious_package", "known_malicious_address",
              "package_with_bad_versions"}
FEED_FIXTURE = "feeds-fixture"
# The trojan's first version (an older commit) must look clean.
EXPECTED_V1 = {"trojan-update": "NO_FINDINGS"}


# Each run adds the threat-feed check the way /detonate, /detonate-mcp and /detonate-skill do.
def run(path: pathlib.Path) -> dict:
    target = runner.local_target(str(path))
    raw = runner.detonate(target)
    return feeds.run_check(rules.evaluate(raw), raw, feeds.collect(target.path, "plugin"))


def run_mcp(path: pathlib.Path) -> dict:
    target = mcp.load_folder_entry(str(path))
    raw = mcp.detonate(target)
    return feeds.run_check(mcp.evaluate(raw), raw, feeds.collect(target.path, "mcp", getattr(target, "plan", None)))


def run_skill(path: pathlib.Path) -> dict:
    raw = skill.detonate(skill.SkillTarget(path=path, label=path.name))
    return feeds.run_check(skill.evaluate(raw), raw, feeds.collect(path, "skill"))


def use_feed_data(fixtures: pathlib.Path, data: pathlib.Path, with_feeds: bool) -> bool:
    """Point the feed check at a temporary data folder, with the made-up index built in it."""
    feeds.data_base = lambda: data
    if not with_feeds or not (fixtures / FEED_FIXTURE).is_dir():
        return False
    meta = feeds.build_from_dir(fixtures / FEED_FIXTURE, base=data)
    print(f"ok   built the made-up feed index: {meta['counts']}")
    return True


def main() -> int:
    args = [a for a in sys.argv[1:] if a != "--no-feeds"]
    with tempfile.TemporaryDirectory(prefix="detonator-feeds-ci-") as data:
        with_feeds = use_feed_data(pathlib.Path(args[0]), pathlib.Path(data), "--no-feeds" not in sys.argv)
        return check(args, with_feeds)


def check(argv: list, with_feeds: bool) -> int:
    checks = [(pathlib.Path(argv[0]), EXPECTED)]
    if (pathlib.Path(argv[0]) / "mcp").is_dir():
        checks.append((pathlib.Path(argv[0]) / "mcp", EXPECTED_MCP))
    if (pathlib.Path(argv[0]) / "skills").is_dir():
        checks.append((pathlib.Path(argv[0]) / "skills", EXPECTED_SKILL))
    if len(argv) > 1:
        checks.append((pathlib.Path(argv[1]), EXPECTED_V1))
    failed = 0
    fired = set()
    for root, expected in checks:
        for name, want in expected.items():
            if not with_feeds:
                want = EXPECTED_NO_FEEDS.get(name, want)
            if not (root / name).is_dir():
                failed += 1
                print(f"FAIL {name} ({root.name}): fixture folder missing (is the fixtures repo up to date?)")
                continue
            report = run_mcp(root / name) if expected is EXPECTED_MCP else \
                run_skill(root / name) if expected is EXPECTED_SKILL else run(root / name)
            got = report["verdict"]
            fired |= {f["rule"] for f in report["findings"]}
            ok = got == want
            must = MUST_FIND.get(name) if expected is EXPECTED else \
                MUST_FIND_MCP.get(name) if expected is EXPECTED_MCP else \
                MUST_FIND_SKILL.get(name) if expected is EXPECTED_SKILL else None
            if must and must[0] in FEED_RULES and not with_feeds:
                must = None
            if not with_feeds and {f["rule"] for f in report["findings"]} & FEED_RULES:
                ok = False
                got += " with a threat-feed finding although there is no feed data"
            if must and not any(f["rule"] == must[0] and (must[1] in f["title"] or any(
                    must[1] in str(e) for e in f.get("evidence") or [])) for f in report["findings"]):
                ok = False
                got += f" without a {must[0]} finding mentioning '{must[1]}'"
            banned = MUST_NOT_FIND.get(name) if expected is not EXPECTED_V1 else None
            if banned and any(f["rule"] == banned for f in report["findings"]):
                ok = False
                got += f" with a {banned} finding it must not have"
            failed += not ok
            print(f"{'ok  ' if ok else 'FAIL'} {name} ({root.name}): expected {want}, got {got}")
    # Every rule must be set off by at least one fixture, so none can break unnoticed.
    untested = sorted(set(rules.RULES) - fired - (set() if with_feeds else FEED_RULES))
    if untested:
        failed += 1
        print(f"FAIL no fixture sets off: {', '.join(untested)}")
    else:
        print(f"ok   all {len(rules.RULES)} rules set off by at least one fixture")
    print(f"{failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
