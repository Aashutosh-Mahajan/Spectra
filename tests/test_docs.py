"""What the documents say must work: commands, options, settings, examples and links."""

import json
import re
import shlex
import tomllib
from pathlib import Path

import click
import pytest
import yaml

from spectra_audit import __version__, skills
from spectra_audit.agents.catalog import BUILT_IN
from spectra_audit.cli.app import cli
from spectra_audit.core import config
from spectra_audit.engine.scan import catalog

ROOT = Path(__file__).parent.parent
PAGES = [ROOT / "README.md", ROOT / "CONTRIBUTING.md", ROOT / "SECURITY.md", ROOT / "CHANGELOG.md", ROOT / "bench/README.md",
         *sorted((ROOT / "docs").glob("*.md"))]
TEXTS = {page: page.read_text("utf-8") for page in PAGES}
README = "\n".join(TEXTS[page] for page in PAGES if page.parent.name != "bench")
BLOCKS = re.findall(r"^```(\w+)\n(.*?)^```", README, re.MULTILINE | re.DOTALL)
COMMANDS = sorted({
    line.split("  #")[0].strip() for kind, body in BLOCKS if kind == "sh" for line in body.splitlines() if line.startswith("spectra")
} | set(re.findall(r"`(spectra(?: [^`]+)?)`", README)))


def blocks(kind: str) -> list[str]:
    return [body for name, body in BLOCKS if name == kind]


@pytest.mark.parametrize("line", COMMANDS)
def test_commands(line):
    words = shlex.split(line)[1:]
    if not words or words[0] in ("--help", "--version", "FOLDER"):
        return
    if words == ["-d", "FOLDER"]:
        return  # how it was in version 1
    command = cli.commands[words[0]]
    known = {name: option for option in command.params if isinstance(option, click.Option) for name in option.opts}
    for word, value in zip(words[1:], words[2:] + [""], strict=False):
        if word.startswith("-") and word != "--help":
            assert word in known, f"{line}: {words[0]} has no option {word}"
            if isinstance(known[word].type, click.Choice):
                assert value in known[word].type.choices, line


def test_options_named_alone():
    everywhere = {name for command in cli.commands.values() for option in command.params for name in option.opts}
    assert set(re.findall(r"`(--[a-z-]+)", README)) <= everywhere


def test_settings(tmp_path, monkeypatch):
    monkeypatch.setenv("SPECTRA_HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    agent, settings = sorted(blocks("toml"), key=lambda text: not text.startswith("[agents."))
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
    assert len(ours) == 3 and all(set(step["with"]) <= set(action["inputs"]) for step in ours)


def test_the_registry_entry_fits_the_package():
    entry = json.loads((ROOT / "server.json").read_text("utf-8"))
    package, = entry["packages"]
    assert entry["version"] == package["version"] == __version__ and len(entry["description"]) <= 100
    assert f"<!-- mcp-name: {entry['name']} -->" in TEXTS[ROOT / "README.md"]
    scripts = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]["scripts"]
    assert package["identifier"] in scripts and [arg["value"] for arg in package["packageArguments"]] == ["mcp"]
    assert "mcp" in cli.commands


def test_every_agent_is_mentioned():
    for cls in BUILT_IN:
        assert (f"`{cls.id}`" if cls.headless else cls.name.removeprefix("JetBrains ")) in README, cls.id


def slugs(text: str) -> set[str]:
    return {re.sub(r"[^\w -]", "", title.lower()).replace(" ", "-") for title in re.findall(r"^#+ (.+)$", text, re.MULTILINE)}


@pytest.mark.parametrize("page", PAGES, ids=lambda page: page.relative_to(ROOT).as_posix())
def test_links(page):
    text = TEXTS[page]
    for target in re.findall(r"\]\(([^)]+)\)", text) + re.findall(r'(?:href|src)="([^"]+)"', text):
        here = target.removeprefix("https://raw.githubusercontent.com/Aashutosh-Mahajan/Spectra/main/")
        if here.startswith("https://"):
            continue
        path, _, part = here.partition("#")
        file = page if not path else (ROOT if here != target else page.parent) / path
        assert file.is_file(), target
        assert not part or part in slugs(file.read_text("utf-8")), target
