"""Every pattern rule carries its own examples; they must behave as written."""

import re

import pytest

from spectra_audit.engine.patterns import rules, scan_text
from spectra_audit.engine.syntax import Syntax, strip_comments, supported

EXAMPLE_PATHS = {"**/settings.py": "app/settings.py", "**/*compose*.yml": "docker-compose.yml",
                 "**/AndroidManifest.xml": "app/AndroidManifest.xml", "**/*.plist": "ios/Info.plist",
                 "**/*.rules": "firestore.rules", "**/package.json": "package.json"}
CASES = [(r, "bad", s) for r in rules() for s in r.bad] + [(r, "ok", s) for r in rules() for s in r.ok]


def hits(rule, sample):
    path = EXAMPLE_PATHS.get(rule.files[0], "src/file") if rule.files else "src/file"
    out = set()
    for lang in rule.langs:
        code = Syntax(path, lang, sample).code() if supported(lang) else strip_comments(lang, sample)
        out |= {f.rule for f in scan_text(path, lang, sample, code)}
    return out


@pytest.mark.parametrize(("rule", "kind", "sample"), CASES, ids=[f"{r.id}-{k}-{i}" for i, (r, k, _) in enumerate(CASES)])
def test_examples(rule, kind, sample):
    if kind == "bad":
        assert rule.id in hits(rule, sample)
    else:
        assert rule.id not in hits(rule, sample)


def test_rules_are_complete():
    for rule in rules():
        assert rule.pattern is None or (rule.bad and rule.ok), f"{rule.id} needs a bad and an ok example"
        assert re.fullmatch(r"CWE-\d+", rule.cwe), rule.id
        assert rule.why.endswith(".") and rule.fix, rule.id


def test_comments_do_not_trigger():
    sample = "x = 1  # requests.get(url, verify=False)\n"
    assert scan_text("a.py", "python", sample, Syntax("a.py", "python", sample).code()) == []
