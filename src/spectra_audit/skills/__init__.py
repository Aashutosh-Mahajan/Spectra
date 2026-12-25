"""The audit skills: twelve lenses and three roles, written as Markdown.

A lens says what to look for and how. Its stack sections are served only when
the files at hand use that stack, so a session never pays for advice about
languages it will not see.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
from pathlib import Path

import yaml

from spectra_audit.core.config import user_dir
from spectra_audit.core.models import FileInfo

STACK = {
    "typescript": "javascript", "tsx": "javascript", "vue": "javascript", "svelte": "javascript", "astro": "javascript",
    "html": "javascript", "ejs": "javascript", "handlebars": "javascript", "kotlin": "java", "scala": "java",
    "groovy": "java", "jsp": "java", "cpp": "c", "objc": "c", "razor": "csharp", "vb": "csharp", "fsharp": "csharp",
    "erb": "ruby", "jinja": "python", "notebook": "python", "twig": "php", "prisma": "sql", "bicep": "terraform",
    "powershell": "shell", "make": "shell", "batch": "shell",
}
_SECTION = re.compile(r"^(##|###) (.+)$", re.MULTILINE)


class SkillError(ValueError):
    """A skill file is not usable."""


@dataclass(frozen=True)
class Lens:
    """One way of looking at the code."""

    id: str
    name: str
    order: int
    hue: str
    summary: str
    kinds: frozenset[str]
    sections: dict[str, str]                 # heading -> text
    stacks: dict[str, str]                   # stack -> patterns
    langs: frozenset[str] = frozenset()      # empty: any code language
    always: frozenset[str] = frozenset()     # inventory kinds that always belong here
    strong: re.Pattern[str] | None = None
    weak: re.Pattern[str] | None = None
    paths: re.Pattern[str] | None = None
    need: str = ""                           # "strong": a strong signal; "anchor": that or a matching path
    origin: str = field(default="built-in", compare=False)

    def relevance(self, info: FileInfo, text: str) -> int:
        """How much this lens has to look at in one file. 0 means nothing."""
        if info.kind in self.always:
            return 12
        if info.kind not in self.kinds or (self.langs and info.lang not in self.langs):
            return 0
        strong = _count(self.strong, text)
        placed = self.paths is not None and self.paths.search(info.path) is not None
        if (self.need == "strong" and not strong) or (self.need == "anchor" and not strong and not placed):
            return 0
        score = 3 * strong + _count(self.weak, text)
        return score + 4 if score and placed else score

    def render(self, langs: Iterable[str] = ()) -> str:
        """The skill as an agent reads it, with only the stack sections it needs."""
        wanted = {STACK.get(lang, lang) for lang in langs}
        parts = [f"# {self.name} (lens id: {self.id})"]
        for heading, body in self.sections.items():
            if heading == "Patterns":
                chosen = [f"### {stack}\n{text}" for stack, text in self.stacks.items() if not wanted or stack in wanted]
                body = "\n".join([body, *chosen]).strip()
                if not body:
                    continue
            parts.append(f"## {heading}\n{body}")
        return "\n\n".join(parts)


def _count(pattern: re.Pattern[str] | None, text: str, cap: int = 6) -> int:
    if pattern is None:
        return 0
    found = 0
    for _ in pattern.finditer(text):
        found += 1
        if found == cap:
            break
    return found


def parse(text: str, origin: str) -> Lens:
    """Read a skill file: YAML front matter, then the sections."""
    match = re.match(r"---\n(.*?)\n---\n(.*)", text.replace("\r\n", "\n"), re.DOTALL)
    if not match:
        raise SkillError(f"{origin}: the file must start with front matter between --- lines.")
    try:
        head = yaml.safe_load(match.group(1)) or {}
    except yaml.YAMLError as exc:
        raise SkillError(f"{origin}: front matter is not valid YAML ({exc}).") from None
    for key in ("id", "name", "summary"):
        if not isinstance(head.get(key), str) or not head[key]:
            raise SkillError(f"{origin}: front matter needs `{key}`.")
    if not re.fullmatch(r"[a-z][a-z0-9-]{1,30}", head["id"]):
        raise SkillError(f"{origin}: id must be lower-case letters, digits and dashes.")
    sections: dict[str, str] = {}
    stacks: dict[str, str] = {}
    marks = list(_SECTION.finditer(match.group(2)))
    current = ""
    for index, mark in enumerate(marks):
        end = marks[index + 1].start() if index + 1 < len(marks) else len(match.group(2))
        body = match.group(2)[mark.end():end].strip()
        if mark.group(1) == "##":
            current = mark.group(2).strip()
            sections[current] = body
        elif current == "Patterns":
            stacks[mark.group(2).strip().lower()] = body
        else:
            sections[current] = f"{sections.get(current, '')}\n### {mark.group(2)}\n{body}".strip()
    if not sections:
        raise SkillError(f"{origin}: no `## ` sections found.")
    try:
        patterns = {k: re.compile(head[k]) if head.get(k) else None for k in ("strong", "weak", "paths")}
    except re.error as exc:
        raise SkillError(f"{origin}: a signal pattern is not a valid regular expression ({exc}).") from None
    return Lens(
        id=head["id"], name=head["name"], order=int(head.get("order", 100)), hue=str(head.get("hue", "#9aa4b2")),
        summary=head["summary"], kinds=frozenset(head.get("kinds", ["source"])), sections=sections, stacks=stacks,
        langs=frozenset(head.get("langs", ())), always=frozenset(head.get("always", ())), need=str(head.get("need", "")),
        origin=origin, **patterns,
    )


@lru_cache(maxsize=1)
def built_in() -> dict[str, Lens]:
    folder = resources.files(__package__).joinpath("lenses")
    found = [parse(entry.read_text("utf-8"), "built-in") for entry in folder.iterdir() if entry.name.endswith(".md")]
    return {lens.id: lens for lens in sorted(found, key=lambda lens: lens.order)}


def lenses() -> dict[str, Lens]:
    """Built-in lenses plus your own from ``~/.spectra/skills``.

    Skills are instructions to an agent, so they are never read from the
    project under audit.
    """
    found = dict(built_in())
    folder = user_dir() / "skills"
    for file in sorted(folder.glob("*.md")) if folder.is_dir() else ():
        lens = parse(file.read_text("utf-8"), str(file))
        found[lens.id] = lens
    return dict(sorted(found.items(), key=lambda item: (item[1].order, item[0])))


def role(name: str) -> str:
    """Standing instructions for ``hunter``, ``verifier`` or ``synthesizer``."""
    return resources.files(__package__).joinpath(f"{name}.md").read_text("utf-8").strip()


def agent_skill() -> str:
    """The SKILL.md that ``spectra connect`` installs for interactive use."""
    return resources.files(__package__).joinpath("SKILL.md").read_text("utf-8")


def user_skill_dir() -> Path:
    return user_dir() / "skills"
