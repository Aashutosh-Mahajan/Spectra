"""Structural checks only. These tests never run a scanner or an application."""

import tempfile
import unittest
from pathlib import Path

import fixtures
from tree_sitter import Language, Parser

from spectra_audit.core.paths import is_protected


def parse(files: dict[str, str]) -> None:
    import tree_sitter_go
    import tree_sitter_java
    import tree_sitter_python
    import tree_sitter_typescript

    languages = {
        ".py": tree_sitter_python.language,
        ".ts": tree_sitter_typescript.language_typescript,
        ".java": tree_sitter_java.language,
        ".go": tree_sitter_go.language,
    }
    for name, source in files.items():
        language = languages.get(Path(name).suffix)
        if language:
            parser = Parser(Language(language()))
            if parser.parse(source.encode("utf-8")).root_node.has_error:
                raise ValueError("Invalid application syntax")


class BlindInputs(unittest.TestCase):
    def test_no_holdout_during_tuning(self):
        for name in fixtures.SEALED:
            with self.assertRaisesRegex(ValueError, "Sealed"):
                fixtures.locked(name, "tune")

    def test_structure_only(self):
        for name in fixtures.PROJECTS:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                sources, key = fixtures.inputs(name)
                fixtures.validate(sources, key)
                parse(sources)
                for change in key["changes"].values():
                    parse(fixtures.variant(sources, change))
                target = Path(tmp) / "app"
                fixtures.stage(target, sources)
                files = {p.relative_to(target).as_posix() for p in target.rglob("*") if p.is_file()}
                self.assertEqual(files, set(sources))
                self.assertTrue(is_protected(f"bench/keys/{name}.key"))
                self.assertTrue(is_protected(f"{name}.key"))

    def test_workflow_examples_go_where_ci_finds_them(self):
        flow = "on: push\njobs: {}\n"
        sources = {"ops/a.yml.example": flow, "b.yml.example": "name: x\n", "src/c.py": "jobs = 1\n"}
        key = {"cases": [{"file": "ops/a.yml.example", "related": [{"file": "src/c.py"}]}],
               "changes": {"risk": {"edits": [{"file": "ops/a.yml.example", "before": "ops/a.yml.example"}]}}}
        files, moved = fixtures.deployed(sources, key)
        self.assertEqual(set(files), {".github/workflows/a.yml", "b.yml.example", "src/c.py"})
        self.assertEqual(moved["cases"], [{"file": ".github/workflows/a.yml", "related": [{"file": "src/c.py"}]}])
        self.assertEqual(moved["changes"]["risk"]["edits"][0],
                         {"file": ".github/workflows/a.yml", "before": "ops/a.yml.example"})
        for name in fixtures.PROJECTS:
            files, moved = fixtures.deployed(*fixtures.inputs(name))
            fixtures.validate(files, moved)

    def test_no_ambiguous_changes(self):
        edit = {"file": "a", "before": "foo", "after": "bar"}
        with self.assertRaisesRegex(ValueError, "Ambiguous"):
            fixtures.variant({"a": "foo foo"}, {"edits": [edit]})


if __name__ == "__main__":
    unittest.main()
