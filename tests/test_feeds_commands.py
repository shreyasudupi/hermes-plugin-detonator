"""`/detonate feeds`, `hermes detonate feeds`, and the feed check wired into each kind of test."""

import argparse
import importlib.util
import io
import json
import pathlib
import sys
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SHA = "a" * 40


def _load_plugin():
    spec = importlib.util.spec_from_file_location("detonator_plugin", ROOT / "__init__.py",
                                                  submodule_search_locations=[str(ROOT)])
    mod = importlib.util.module_from_spec(spec)
    sys.modules["detonator_plugin"] = mod
    spec.loader.exec_module(mod)
    return mod


class Ctx:
    def __init__(self, choice=None):
        self.choice, self.asked, self.choices = choice, [], None

    def ask_choice(self, question, choices):
        self.asked.append(question)
        self.choices = choices
        return self.choice


@pytest.fixture
def plugin(tmp_path, monkeypatch):
    mod = _load_plugin()
    monkeypatch.setattr(mod.commands.feeds, "data_base", lambda: tmp_path / "data")
    monkeypatch.setattr(mod.commands, "reports_dir", lambda: tmp_path)
    return mod


def _feed_dir(tmp_path):
    spec = importlib.util.spec_from_file_location("feeds_test_helpers", ROOT / "tests" / "test_feeds.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.make_feed_dir(tmp_path)


def test_feeds_status_is_read_only_and_asks_nothing(plugin):
    ctx = Ctx(choice="feeds-full")
    out = plugin.commands.make_slash_handler(ctx)("feeds")
    assert ctx.asked == [] and "Threat-feed data: none" in out and "/detonate feeds update" in out
    assert not (pathlib.Path(plugin.commands.feeds.data_base()) / "feeds").exists()


def test_feeds_is_never_parsed_as_a_catalog_name(plugin, monkeypatch):
    monkeypatch.setattr(plugin.commands.targets, "parse", lambda raw: pytest.fail("parsed as a plugin target"))
    handler = plugin.commands.make_slash_handler(Ctx())
    assert "Usage: /detonate feeds" in handler("feeds bogus")
    assert "Usage: /detonate feeds" in handler("feeds update now please")
    assert "Threat-feed data" in handler("FEEDS")


def test_feeds_update_needs_an_answer(plugin, monkeypatch):
    monkeypatch.setattr(plugin.commands.feeds, "update", lambda **k: pytest.fail("downloaded without a yes"))
    for choice in (None, "cancel", "something-else"):
        ctx = Ctx(choice=choice)
        out = plugin.commands.make_slash_handler(ctx)("feeds update")
        assert out.startswith("Not downloaded") and len(ctx.asked) == 1
    q = ctx.asked[0]
    assert "osv-vulnerabilities.storage.googleapis.com" in q and "raw.githubusercontent.com" in q
    assert "260 MB" in q and "1.8 MB" in q and "locked-down" in q and "Nothing about your plugins" in q
    assert [c["label"] for c in ctx.choices] == ["Full", "Light", "Cancel"]
    ctx = Ctx(choice=None)
    plugin.commands.make_slash_handler(ctx)("feeds update light")
    assert [c["label"] for c in ctx.choices] == ["Light", "Full", "Cancel"]


@pytest.mark.parametrize("choice,light", [("feeds-full", False), ("feeds-light", True)])
def test_feeds_update_runs_the_chosen_download(plugin, monkeypatch, choice, light):
    calls = []
    monkeypatch.setattr(plugin.commands.feeds, "update", lambda light=False: calls.append(light))
    out = plugin.commands.make_slash_handler(Ctx(choice=choice))("feeds update")
    assert calls == [light] and out.startswith("Updated.")


def test_feeds_update_failure_is_plain_words(plugin, monkeypatch):
    def boom(light=False):
        raise plugin.commands.feeds.FeedError("the new index is too small to be real")
    monkeypatch.setattr(plugin.commands.feeds, "update", boom)
    out = plugin.commands.make_slash_handler(Ctx(choice="feeds-full"))("feeds update")
    assert "could not update" in out and "unchanged" in out


def _cli_args(plugin, argv):
    ap = argparse.ArgumentParser()
    plugin.commands.setup_cli(ap)
    return ap.parse_args(argv)


def test_cli_feeds_status_and_tty_rule(plugin, monkeypatch, capsys):
    monkeypatch.setattr(plugin.commands.feeds, "update", lambda **k: pytest.fail("downloaded without a yes"))
    assert plugin.commands.cli_handler(_cli_args(plugin, ["feeds"])) == 0
    assert "Threat-feed data" in capsys.readouterr().out
    monkeypatch.setattr(sys, "stdin", io.StringIO("yes\n"))
    assert plugin.commands.cli_handler(_cli_args(plugin, ["feeds", "update", "--light"])) == 2
    assert "not a terminal" in capsys.readouterr().err
    assert plugin.commands.cli_handler(_cli_args(plugin, ["feeds", "remove"])) == 2


def test_cli_feeds_update_with_a_yes(plugin, monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(plugin.commands.feeds, "update", lambda light=False: calls.append(light))
    stdin = io.StringIO("yes\n")
    stdin.isatty = lambda: True
    monkeypatch.setattr(sys, "stdin", stdin)
    assert plugin.commands.cli_handler(_cli_args(plugin, ["feeds", "update", "--light"])) == 0
    assert calls == [True] and "raw.githubusercontent.com" in capsys.readouterr().out
    stdin = io.StringIO("no\n")
    stdin.isatty = lambda: True
    monkeypatch.setattr(sys, "stdin", stdin)
    assert plugin.commands.cli_handler(_cli_args(plugin, ["feeds", "update"])) == 1 and calls == [True]


def test_check_shows_feed_age_and_questions_mention_missing_data(plugin, monkeypatch, tmp_path):
    monkeypatch.setattr(plugin.commands.runner, "docker_check", lambda: "Docker: ready.")
    out = plugin.commands.make_slash_handler(Ctx())("check")
    assert out.startswith("Docker: ready.") and "Threat-feed data: none" in out
    for q in (plugin.commands.approval_question("a/b", SHA, None), plugin.commands.mcp_approval_question("x"),
              plugin.commands.skill_approval_question("x")):
        assert "threat-feed check will be skipped" in q
    plugin.commands.feeds.build_from_dir(_feed_dir(tmp_path), base=tmp_path / "data")
    assert "threat-feed" not in plugin.commands.approval_question("a/b", SHA, None)
    assert "full index from" in plugin.commands.make_slash_handler(Ctx())("check")


def test_no_automatic_download_anywhere():
    """Only feeds.update starts the download container, and only the two feed handlers call it."""
    import re
    callers = []
    for path in [ROOT / "commands.py", ROOT / "tools.py", ROOT / "__init__.py", *(ROOT / "engine").glob("*.py")]:
        for line in path.read_text(encoding="utf-8").splitlines():
            if re.search(r"\bfeeds\.update\(|\bupdate\(light=", line) and "def " not in line:
                callers.append((path.name, line.strip()))
    assert callers == [("commands.py", "feeds.update(light=light)")], callers


def test_plugin_run_appends_feed_findings_and_writes_summary(plugin, monkeypatch, tmp_path):
    c = plugin.commands
    c.feeds.build_from_dir(_feed_dir(tmp_path), base=tmp_path / "data")
    src = tmp_path / "src"

    def fake_fetch(repo, sha, work, subdir):
        (work / "p").mkdir()
        (work / "p" / "requirements.txt").write_text("detonator-fake-evil==1.0\n")
        return c.runner.Target(path=work / "p", label="a/b")
    monkeypatch.setattr(c.runner, "fetch_github", fake_fetch)
    monkeypatch.setattr(c.runner, "detonate", lambda target, outside=None: {"events": []})
    monkeypatch.setattr(c.rules, "evaluate", lambda raw: {"verdict": "NO_FINDINGS", "findings": [],
                                                          "outside": {"ran": True}})
    evaluation, markdown, path = c.run_detonation("a/b", SHA, None)
    assert evaluation["verdict"] == "DANGEROUS" and evaluation["findings"][0]["rule"] == "known_malicious_package"
    assert evaluation["feeds"]["checked"] and "## Threat-feed check" in markdown
    saved = json.loads(path.with_suffix(".json").read_text())
    assert saved["feeds"]["packages_checked"] == 1 and saved["verdict"] == "DANGEROUS"
    text = c.summary(evaluation, path)
    assert "Threat-feed check: 1 packages" in text and "on a malware list (confirmed record)" in text


def test_mcp_and_skill_runs_append_feed_findings(plugin, monkeypatch, tmp_path):
    c = plugin.commands
    c.feeds.build_from_dir(_feed_dir(tmp_path), base=tmp_path / "data")
    folder = tmp_path / "srv"
    folder.mkdir()
    (folder / "package.json").write_text(json.dumps({"dependencies": {"detonator-fake-evil-pkg": "^1.0.0"}}))
    target = types.SimpleNamespace(label="srv", entry={}, checks=[], path=folder, plan=None)
    monkeypatch.setattr(c, "_mcp_target", lambda spec: (target, None))
    monkeypatch.setattr(c.mcp, "detonate", lambda t, outside=None: {"mode": "mcp"})
    monkeypatch.setattr(c.mcp, "evaluate", lambda raw: {"verdict": "ERROR", "findings": [], "detail": "no outside",
                                                        "outside": {"ran": False}})
    out = c.run_mcp_detonation(str(folder))
    assert "DANGEROUS" in out and "on a malware list (confirmed record)" in out
    # skill, text-only: a SKILL.md that installs a made-up bad package
    sk = tmp_path / "skill"
    sk.mkdir()
    (sk / "SKILL.md").write_text("---\nname: s\ndescription: d\n---\n```bash\npip install detonator-fake-listed==0.4\n```\n")
    evaluation, markdown, path = c.run_skill_detonation(str(sk), text_only=True)
    assert any(f["rule"] == "reported_malicious_package" for f in evaluation["findings"])
    assert evaluation["verdict"] in ("SUSPICIOUS", "DANGEROUS") and "## Threat-feed check" in markdown


def test_runs_without_feed_data_keep_their_verdict(plugin, monkeypatch, tmp_path):
    c = plugin.commands
    sk = tmp_path / "skill"
    sk.mkdir()
    (sk / "SKILL.md").write_text("---\nname: s\ndescription: d\n---\n```bash\npip install detonator-fake-listed==0.4\n```\n")
    evaluation, markdown, _ = c.run_skill_detonation(str(sk), text_only=True)
    assert not any(f["rule"].endswith("malicious_package") for f in evaluation["findings"])
    assert evaluation["feeds"]["checked"] is False and c.feeds.NO_DATA in markdown


def test_comparison_still_works_with_feed_findings(plugin):
    from engine import diff
    finding = {"rule": "known_malicious_package", "severity": "critical", "title": "Uses x, which is on a malware list (confirmed record)",
               "evidence": [], "why": "w", "attack": [], "atlas": []}
    old = {"verdict": "NO_FINDINGS", "findings": [], "feeds": {"checked": True}}
    new = {"verdict": "DANGEROUS", "findings": [finding], "feeds": {"checked": True}}
    changes = diff.compare(old, new)
    assert "on a malware list (confirmed record)" in diff.render("a/b", SHA, SHA, changes)
