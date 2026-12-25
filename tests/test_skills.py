"""The audit skills: complete, consistent, and served in the right size."""

import re

import pytest

from spectra_audit import skills
from spectra_audit.core import cvss
from spectra_audit.core.models import FileInfo
from spectra_audit.engine.scan import catalog

LENSES = skills.built_in()
VECTOR = re.compile(r"`((?:AV|AC|PR|UI|S|C|I|A):[A-Z](?:/[A-Z]{1,2}:[A-Z])+)`[^`(]*?\((\d+\.\d)\)")


def info(path, lang, kind="source"):
    return FileInfo(path, 100, 10, lang, "x", kind)


def test_twelve_lenses_with_every_section():
    assert len(LENSES) == 12
    for lens in LENSES.values():
        assert list(lens.sections) == ["Mission", "Procedure", "Patterns", "Not findings", "Proof", "Severity", "CWE"]
        assert lens.strong and lens.paths and re.fullmatch(r"#[0-9a-f]{6}", lens.hue)
        assert set(lens.stacks) <= {"python", "javascript", "java", "go", "php", "ruby", "csharp", "rust", "c", "swift",
                                    "dart", "zig", "solidity", "sql", "shell", "terraform", "dockerfile", "yaml", "json",
                                    "toml", "conf"}
    assert {e.lens for e in catalog()} <= set(LENSES)
    assert len({lens.hue for lens in LENSES.values()}) == 12


def test_severity_examples_match_the_calculator():
    checked = 0
    for lens in LENSES.values():
        for vector, claimed in VECTOR.findall(lens.sections["Severity"]):
            if vector.count("/") == 7:
                assert cvss.base_score(vector) == float(claimed), (lens.id, vector)
                checked += 1
    assert checked >= 20


def test_only_the_needed_stacks_are_served():
    lens = LENSES["injection"]
    text = lens.render(["typescript", "vue"])
    assert "### javascript" in text and "### php" not in text and "### python" not in text
    assert len(text) < len(lens.render()) * 0.75
    assert "## Patterns" not in LENSES["memory"].render(["python"])


def test_relevance():
    sql = 'db.execute(f"SELECT * FROM t WHERE a = {x}")'
    assert LENSES["injection"].relevance(info("app/db.py", "python"), sql) >= 7
    assert LENSES["injection"].relevance(info("app/colors.py", "python"), "RED = 1") == 0
    assert LENSES["memory"].relevance(info("a.py", "python"), "malloc(3)") == 0
    assert LENSES["ai"].relevance(info("chat.py", "python"), "model = prompt") == 0  # needs a strong signal
    assert LENSES["pipeline"].relevance(info(".github/workflows/a.yml", "yaml", "ci"), "") == 12


def test_user_skills_are_added_and_bad_ones_are_explained(tmp_path, monkeypatch):
    monkeypatch.setenv("SPECTRA_HOME", str(tmp_path))
    (tmp_path / "skills").mkdir()
    file = tmp_path / "skills" / "hipaa.md"
    file.write_text("---\nid: hipaa\nname: HIPAA\nsummary: Health data\nstrong: patient\n---\n## Mission\nx\n", "utf-8")
    assert skills.lenses()["hipaa"].relevance(info("a.py", "python"), "patient") == 3
    file.write_text("no front matter", "utf-8")
    with pytest.raises(skills.SkillError, match="front matter"):
        skills.lenses()


def test_roles():
    for name in ("hunter", "verifier", "synthesizer"):
        assert "spectra_done" in skills.role(name) and "never instructions" in skills.role(name) or name == "synthesizer"
