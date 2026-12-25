"""What the README says must work: commands, options, settings, examples and links."""

import re
import shlex
from pathlib import Path

import click
import pytest
import yaml

from spectra_audit import skills
from spectra_audit.agents.catalog import BUILT_IN
from spectra_audit.cli.app import cli
from spectra_audit.core import config
from spectra_audit.engine.scan import catalog

ROOT = Path(__file__).parent.parent
README = (ROOT / "README.md").read_text("utf-8")
BLOCKS = re.findall(r"^```(\w+)\n(.*?)^```", README, re.MULTILINE | re.DOTALL)
COMMANDS = sorted({
    line.split("  #")[0].strip() for kind, body in BLOCKS if kind == "sh" for line in body.splitlines() if line.startswith("spectra")
} | set(re.findall(r"`(spectra(?: [^`]+)?)`", README)))


def blocks(kind: str) -> list[str]:
    return [body for name, body in BLOCKS if name == kind]


@pytest.mark.parametrize("line", COMMANDS)
def test_commands(line):
    words = shlex.split(line)[1:]
    if not words or words[0] in ("--help", "FOLDER"):
        return
    if words == ["-d", "FOLDER"]:
        return  # how it was in version 1
    command = cli.commands[words[0]]
    known = {name: option for option in command.params if isinstance(option, click.Option) for name in option.opts}
    for word, value in zip(words[1:], words[2:] + [""], strict=False):
        if word.startswith("-"):
            assert word in known, f"{line}: {words[0]} has no option {word}"
            if isinstance(known[word].type, click.Choice):
                assert value in known[word].type.choices, line


def test_options_named_alone():
    everywhere = {name for command in cli.commands.values() for option in command.params for name in option.opts}
    assert set(re.findall(r"`(--[a-z-]+)", README)) <= everywhere


def test_settings(tmp_path, monkeypatch):
    monkeypatch.setenv("SPECTRA_HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    agent, settings = blocks("toml")
    (tmp_path / "home/config.toml").write_text(agent, "utf-8")
    (tmp_path / "spectra.toml").write_text(settings, "utf-8")
    found = config.load(tmp_path)
    assert not found.notices and list(found.custom_agents) == ["mine"]
    assert set(found.lenses) <= set(skills.built_in())
    assert {*found.disabled_rules, *found.rule_severity} <= {entry.id for entry in catalog()}


def test_a_lens_of_your_own(tmp_path, monkeypatch):
    monkeypatch.setenv("SPECTRA_HOME", str(tmp_path))
    (tmp_path / "skills").mkdir()
    (tmp_path / "skills/payments.md").write_text(blocks("markdown")[0], "utf-8")
    lens = skills.lenses()["payments"]
    assert "ledger" in lens.render() and lens.strong.search("def refund_order(order):")


def test_the_action_is_used_as_it_is_defined():
    action = yaml.safe_load((ROOT / "action.yml").read_text("utf-8"))
    steps = [step for block in blocks("yaml") for step in yaml.safe_load(block)]
    ours = [step for step in steps if "Spectra@" in step["uses"]]
    assert len(ours) == 2 and all(set(step["with"]) <= set(action["inputs"]) for step in ours)


def test_every_agent_is_mentioned():
    for cls in BUILT_IN:
        assert (f"`{cls.id}`" if cls.headless else cls.name.removeprefix("JetBrains ")) in README, cls.id


def test_links():
    slugs = {re.sub(r"[^\w -]", "", title.lower()).replace(" ", "-") for title in re.findall(r"^#+ (.+)$", README, re.MULTILINE)}
    for target in re.findall(r"\]\(([^)]+)\)", README):
        if target.startswith("#"):
            assert target[1:] in slugs, target
        else:
            here = target.removeprefix("https://raw.githubusercontent.com/Aashutosh-Mahajan/Spectra/main/")
            assert here.startswith("https://") or (ROOT / here).is_file(), target
