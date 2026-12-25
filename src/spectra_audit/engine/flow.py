"""Taint tracking: does untrusted input reach a dangerous operation?

Each function is read once in source order. Values that come from a request (or
another untrusted place) are followed through assignments, string building and
calls. What a function does with its *parameters* is kept as a summary, so a
value can be followed from a controller into a service in another file.

This is a finder, not a prover. It ignores most control flow and says so
through ``confidence``: a value that passed a check on the way is reported low.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from functools import lru_cache
from importlib import resources
from itertools import chain, islice, product
from typing import Any

import yaml
from tree_sitter import Node

from spectra_audit.core import cvss
from spectra_audit.core.models import Finding, Step
from spectra_audit.engine.syntax import Function, Syntax, family

MAX_DEPTH = 90
MAX_TAINTS = 4
MAX_STEPS = 9

SQL_TEXT = re.compile(
    r"\b(?:select\b.{1,400}\bfrom|insert\s+(?:ignore\s+)?into|update\s+\S+\s+set|delete\s+from|drop\s+(?:table|database)|"
    r"alter\s+table|create\s+(?:table|user|database|index)|union\s+(?:all\s+)?select|order\s+by|group\s+by|"
    r"values\s*\(|where\s+\S+\s*(?:=|<|>|like|in|is|between)|\blike\s+['\"%]|\b(?:and|or)\s+[\w.]+\s*(?:=|like|in)\s*)"
    r"|^\W{0,4}[\w.]+\s*(?:=|<|>|<>|!=|like|in)\s*['\"(]?\W{0,3}$",
    re.IGNORECASE | re.DOTALL,
)
HTML_TEXT = re.compile(r"</?[a-zA-Z][\w-]*(?:\s[^<>]*)?/?>|<[a-zA-Z][\w-]*\s")
LDAP_TEXT = re.compile(r"\([&|!]?\(?\w+=")
URL_TEXT = re.compile(r"https?://", re.IGNORECASE)
FIXED_URL = re.compile(r"\s*(?:https?://[^/?#\s\"'`{$%]+[/?#]|/(?![/\\]).)", re.IGNORECASE | re.DOTALL)
FORMATTERS = re.compile(r"(?:^|\.)(?:format|sprintf|Sprintf|vsprintf|Format|concat|join|format_map|Join|Errorf|%)$")
LOOKUPS = re.compile(
    r"(?:^|\.)(?:get|find\w*|filter\w*|first|all|fetch\w*|query\w*|lookup\w*|load\w*|select\w*|where|count|read\w*|"
    r"exists\w*|authenticate\w*|login|verify\w*|check\w*|validate\w*|save\w*|insert\w*|update\w*|delete\w*|send\w*|"
    r"publish|has|is[A-Z_]\w*|log|info|warn|error|debug|print|println|Printf|Println|get_or_404|get_object_or_404)$"
)
NUMERIC_MEMBER = re.compile(r"\.(?:length|size|count|Count|Length|byteLength|rowCount)$")
VALIDATORS = re.compile(
    r"\bin\b|\bnot\s+in\b|\.(?:includes|has|contains|Contains|indexOf|test|match|matches|fullmatch|isdigit|isalnum|"
    r"isidentifier|startswith|startsWith|StartsWith|is_relative_to|include\?|key\?|exists|ContainsKey|TryGetValue|"
    r"hasOwnProperty|IsMatch|MatchString|HasPrefix|equals|every|some)\b|"
    r"\b(?:in_array|preg_match|array_key_exists|ctype_\w+|is_numeric|filter_var|isinstance|validate\w*|is_valid\w*|"
    r"isValid\w*|is_safe\w*|isSafe\w*|is_allowed\w*|isAllowed\w*|allowed\w*|whitelist\w*|commonpath|relative_to)\b"
    r"|\bok\b|\.success\b|=~",
)
ARITHMETIC = frozenset({"-", "*", "/", "**", "//", "|", "&", "^", "<<", ">>", "~"})
# ["bash", "-o", "pipefail", "-c", script]
_SHELL = re.compile(r"""(?i)["'`](?:[\w./-]*/)?(?:sh|bash|zsh|dash|ash|ksh|cmd|cmd\.exe|powershell|pwsh)["'`]""")
_OPTION = re.compile(r"""["'`](?:[-/+][^"'`]*|pipefail)["'`]""")
_RUNS = re.compile(r"""(?i)["'`](?:-\w*c|/c|-Command)["'`]""")
_SPLATS = ("list_splat", "spread_element")
_WRAPPERS = (*_SPLATS, "parenthesized_expression", "as_expression", "satisfies_expression", "non_null_expression")
_NUMBERS = re.compile(r"int|integer|float|bool|boolean|long|double|decimal")
COMPARE = frozenset({"==", "!=", "===", "!==", "<", ">", "<=", ">=", "instanceof", "in", "not in", "is", "<=>", "=~"})
GENERIC_NAMES = frozenset([
    "get", "set", "post", "put", "delete", "patch", "find", "query", "execute", "exec", "run", "call", "apply", "send",
    "save", "update", "create", "add", "remove", "load", "open", "read", "write", "close", "main", "init", "start", "stop",
    "handle", "process", "render", "index", "show", "list", "parse", "format", "log", "error", "next", "map", "filter",
    "reduce", "then", "catch", "push", "pop", "join", "split", "replace", "test", "match", "string", "value", "data", "build",
    "make", "copy", "clone",
])


@lru_cache(maxsize=1)
def spec() -> dict[str, Any]:
    text = resources.files("spectra_audit").joinpath("rules/taint.yaml").read_text("utf-8")
    raw = yaml.safe_load(text)
    raw["clean_calls"] = re.compile(re.sub(r"\s+", "", raw["clean_calls"]))
    raw["clean_for"] = {k: re.compile(v) for k, v in raw["clean_for"].items()}
    regex_keys = ("match", "call", "assign", "recv", "args", "unless", "markers", "param", "skip", "only", "prefix")
    for lang in ("python", "js", "java", "go", "php", "ruby", "csharp"):
        block = raw[lang]
        for section in ("sources", "sinks", "handlers", "returns"):
            for entry in block.get(section, ()):
                for key in regex_keys:
                    if key in entry:
                        entry[key] = re.compile(entry[key])
        if "outputs" in block:
            block["outputs"] = re.compile(block["outputs"])
        # one search that rules out the vast majority of expressions
        block["any_sink"] = _any(e["call"] for e in block["sinks"] if "call" in e)
        block["any_source"] = _any(e["match"] for e in block["sources"])
    return raw


def _any(patterns: Iterable[re.Pattern[str]]) -> re.Pattern[str]:
    return re.compile("|".join(f"(?:{p.pattern})" for p in patterns))


@dataclass(frozen=True, slots=True)
class Taint:
    """An untrusted value and how it got here."""

    param: int                                   # parameter index of the enclosing function, or -1 for a real source
    label: str
    steps: tuple[tuple[str, int, str], ...] = ()
    flags: frozenset[str] = frozenset()

    def via(self, file: str, line: int, note: str) -> Taint:
        if self.steps and self.steps[-1][:2] == (file, line):
            return self
        steps = (*self.steps, (file, line, note))
        if len(steps) > MAX_STEPS:
            steps = (*steps[:3], *steps[-(MAX_STEPS - 3):])
        return replace(self, steps=steps)

    def mark(self, *flags: str) -> Taint:
        return replace(self, flags=self.flags.union(flags))

    def unmark(self, *flags: str) -> Taint:
        return replace(self, flags=self.flags.difference(flags))


Taints = tuple[Taint, ...]


def _join(*groups: Iterable[Taint]) -> Taints:
    out: dict[tuple, Taint] = {}
    for group in groups:
        for t in group:
            key = (t.param, t.steps[0][:2] if t.steps else t.label)
            seen = out.get(key)
            # when the same value arrives twice, keep the path with fewer safety marks
            if seen is None or len(t.flags) < len(seen.flags):
                out[key] = t
    return tuple(list(out.values())[:MAX_TAINTS])


@dataclass(frozen=True, slots=True)
class Reach:
    """A dangerous operation some value arrives at."""

    kind: str
    file: str
    line: int
    callee: str
    function: str
    taint: Taint


@dataclass(slots=True)
class Summary:
    """What a function does with its arguments."""

    reaches: dict[int, dict[tuple, Reach]] = field(default_factory=lambda: defaultdict(dict))
    returns: dict[int, Taint] = field(default_factory=dict)
    sources: Taints = ()

    def shape(self) -> tuple:
        return (
            tuple(sorted((i, tuple(sorted(r))) for i, r in self.reaches.items() if r)),
            tuple(sorted(self.returns)), len(self.sources),
        )


class Tracker:
    """Runs the analysis over a set of parsed files."""

    def __init__(self, files: list[Syntax]) -> None:
        self.files: dict[str, tuple[int, str, bytes]] = {}
        self.functions: list[Function] = []
        self.by_name: dict[tuple[str, str], list[Function]] = defaultdict(list)
        self.summaries: dict[tuple, Summary] = {}
        self.callers: dict[tuple, set[int]] = defaultdict(set)
        self.hits: dict[int, list[Reach]] = {}
        self.stems: dict[str, str] = {}
        self.unfinished: set[str] = set()  # files with a function that could not be followed
        for syntax in files:
            self.index(syntax, syntax.functions())

    def index(self, syntax: Syntax, functions: list[Function]) -> None:
        """Keep declarations and the exact bytes approved by the parser helper, never a forest of trees."""
        path, lang = syntax.path, syntax.lang
        self.files[path] = len(self.functions), lang, syntax.raw
        parts = path.rsplit("/", 1)[-1].split(".")
        suffix = parts[1] if path.count(".") > 1 and family(lang) == "js" else ""
        self.stems[path] = _bare(parts[0] + suffix)
        self.functions.append(Function("<module>", path, 1, syntax.root.end_point[0] + 1,
                                       lang=lang, offset=syntax.root.start_byte))
        for fn in functions:
            fn.node = None
            self.functions.append(fn)
            if fn.name:
                self.by_name[(family(lang), fn.name)].append(fn)

    @staticmethod
    def key(fn: Function) -> tuple:
        return (fn.file, fn.start, fn.name, fn.offset)

    def _walk(self, syntax: Syntax, first: int, index: int) -> Summary:
        """Reattach only the current function. No node escapes this method."""
        fn = self.functions[index]
        node = syntax.root
        if index != first:
            node = syntax.root.descendant_for_byte_range(fn.offset, fn.stop)
            if node is None or node.type not in syntax.dialect.functions:
                # Error recovery in incomplete code can produce overlapping or empty nodes.
                node = syntax.functions()[index - first - 1].node
        walker = _Walker(self, index, replace(fn, node=node), syntax)
        walker.run()
        if walker.hits:
            self.hits[index] = walker.hits
        else:
            self.hits.pop(index, None)
        return walker.summary

    def run(self) -> list[Reach]:
        todo = range(len(self.functions))
        syntax = None
        empty = Summary().shape()
        for _ in range(4):
            changed: set[tuple] = set()
            for index in todo:
                fn = self.functions[index]
                # Both the first walk and subsequent caller passes are in declaration order.
                if syntax is None or fn.file != syntax.path:
                    syntax = None  # free the previous tree before allocating another
                    first, lang, raw = self.files[fn.file]
                    syntax = Syntax(fn.file, lang, raw.decode("utf-8"))
                try:
                    summary = self._walk(syntax, first, index)
                except Exception:  # one odd function must not cost the scan of all others
                    self.unfinished.add(fn.file)
                    continue
                key = self.key(fn)
                before = self.summaries.get(key)
                shape = summary.shape()
                if shape != (before.shape() if before else empty):
                    changed.add(key)
                    if shape == empty:
                        self.summaries.pop(key, None)
                    else:
                        self.summaries[key] = summary
            todo = sorted({caller for key in changed for caller in self.callers.get(key, ())})
            if not todo:
                break
        best: dict[tuple, Reach] = {}
        for hits in self.hits.values():
            for hit in hits:
                start = hit.taint.steps[0][:2] if hit.taint.steps else ()
                key = (hit.kind, hit.file, hit.line, start)
                if key not in best or len(hit.taint.steps) < len(best[key].taint.steps):
                    best[key] = hit
        return sorted(_outermost(best), key=lambda h: (h.file, h.line, h.kind))

    def resolve(self, syntax: Syntax, inside: Function, callee: str) -> list[Function]:
        """The project functions a call most likely refers to."""
        receiver, _, name = callee.rpartition(".")
        if name.startswith("new "):
            return []
        found = self.by_name.get((family(syntax.lang), name))
        if not found:
            return []
        receiver = receiver.lstrip("$")
        same_file = [f for f in found if f.file == syntax.path]
        if receiver in ("", "self", "this", "cls", "super()", "static", "parent"):
            own = [f for f in same_file if f.owner == inside.owner] or same_file
            if own:
                return own[:2]
            if receiver:
                return []
        if receiver:
            target = _bare(receiver.rsplit(".", 1)[-1])
            named = [f for f in found
                     if target and (target in (_bare(f.owner), self.stems[f.file]) or _bare(f.owner).endswith(target)
                                    and len(target) > 4)]
            if named:
                return named[:3]
        if name in GENERIC_NAMES or len(name) < 5:
            return []
        return found if len(found) == 1 else []


def _outermost(best: dict[tuple, Reach]) -> list[Reach]:
    """One hit per path. When a dangerous call goes through the project's own helper, both the call and the
    operation inside the helper are hits; the call is where the fix belongs, so it keeps the whole path."""
    kept = dict(best)
    for key, hit in sorted(best.items(), key=lambda item: len(item[1].taint.steps)):
        kind, file, line, start = key
        for step_file, step_line, _ in hit.taint.steps[:-1]:
            outer = (kind, step_file, step_line, start)
            if outer in kept and (step_file, step_line) != (file, line):
                if len(hit.taint.steps) > len(kept[outer].taint.steps):
                    kept[outer] = replace(kept[outer], taint=replace(kept[outer].taint, steps=hit.taint.steps))
                kept.pop(key, None)
                break
    return list(kept.values())


def _bare(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


class _Walker:
    """Reads one function."""

    def __init__(self, tracker: Tracker, index: int, fn: Function, syntax: Syntax) -> None:
        self.tracker, self.index, self.fn, self.syntax = tracker, index, fn, syntax
        self.d = syntax.dialect
        self.spec = spec()[family(syntax.lang)]
        self.env: dict[str, Taints] = {}
        self.guarded: set[str] = set()
        self.summary = Summary()
        self.hits: list[Reach] = []
        self.depth = 0
        self.base_depth = 0
        self.values: dict[int, Taints] = {}  # already evaluated words of shell commands

    # -- entry ------------------------------------------------------------

    def run(self) -> None:
        node = self.fn.node
        assert node is not None
        self._bind_parameters()
        if self.fn.name == "<module>":
            for child in node.named_children:
                self.visit(child)
            return
        body = node.child_by_field_name("body")
        if body is None:
            body = node.named_children[-1] if node.named_children else None
        if body is None:
            return
        if self._is_block(body):
            self.visit(body)
        else:
            self._returned(body, self.value(body))  # x => expression

    @staticmethod
    def _is_block(node: Node) -> bool:
        return "block" in node.type or node.type in ("compound_statement", "body_statement", "statement_list")

    def _bind_parameters(self) -> None:
        for index, (names, text) in enumerate(self.fn.slots):
            source = self._handler_source(text)
            for name in names:
                if source:
                    flags = frozenset(f for f in ("structured", "page") if source.get(f))
                    note = f"`{name.lstrip('$')}` receives {source['label']}"
                    self.env[name] = (Taint(-1, source["label"], ((self.fn.file, self.fn.start, note),), flags),)
                elif name not in ("self", "cls"):
                    self.env[name] = (Taint(index, name.lstrip("$")),)

    def _handler_source(self, text: str) -> dict | None:
        for entry in self.spec.get("handlers", ()):
            if "markers" in entry and not (self.fn.markers and entry["markers"].search(self.fn.markers)):
                continue
            if "param" in entry and not entry["param"].search(text):
                continue
            if "only" in entry and not entry["only"].search(text.strip()):
                continue
            if "skip" in entry and entry["skip"].search(text.strip()):
                continue
            return entry
        return None

    # -- statements -------------------------------------------------------

    def visit(self, node: Node) -> None:
        kind = node.type
        if kind in self.d.skip or kind in self.d.comments or kind in self.d.classes or kind == "decorator":
            return
        if kind in self.d.functions:
            self._closure(node)
        elif kind in self.d.returns:
            for child in node.named_children:
                self._returned(child, self.value(child))
        elif kind in self.d.assigns or self.syntax.is_call(node):
            self.value(node)
        elif kind in self.d.branches:
            self._branch(node)
        else:
            for child in node.named_children:
                self.visit(child)

    def _branch(self, node: Node) -> None:
        condition = node.child_by_field_name("condition") or (node.named_children[0] if node.named_children else None)
        if condition is not None:
            self.value(condition)
            text = self.syntax.src(condition)
            if VALIDATORS.search(text):
                for name in self._names(condition):
                    if name in self.env:
                        self.guarded.add(name)
        for child in node.named_children:
            if condition is None or child.id != condition.id:
                self.visit(child)

    def _names(self, node: Node) -> set[str]:
        return {
            self.syntax.compact(n) for n in self.syntax.walk(node)
            if n.type in self.d.names or n.type in self.d.members
        }

    def _closure(self, node: Node) -> None:
        """Read a nested function with the values visible where it is written."""
        captured = {k: v for k, v in self.env.items() if any(t.param < 0 for t in v)}
        if not captured or self.depth > 40:
            return  # nothing to add: the function is also read on its own
        inner = _Walker(self.tracker, self.index, self.syntax._function(node, self.fn.owner), self.syntax)
        inner.depth = inner.base_depth = self.depth + 20
        inner.env.update(captured)
        inner.guarded = set(self.guarded)
        inner.run()
        self.hits.extend(inner.hits)

    def _returned(self, node: Node, taints: Taints) -> None:
        for t in taints:
            if t.param >= 0:
                self.summary.returns.setdefault(t.param, t)
            else:
                self.summary.sources = _join(self.summary.sources, (t,))
        for entry in self.spec.get("returns", ()):
            if "markers" in entry and not entry["markers"].search(self.fn.markers):
                continue
            if "prefix" in entry and not self._prefix_open(entry["prefix"], node):
                continue
            for t in taints:
                if entry.get("needs") and entry["needs"] not in t.flags:
                    continue
                self._hit(entry["class"], node, "return", t)

    # -- expressions ------------------------------------------------------

    def value(self, node: Node | None) -> Taints:
        """Which untrusted values does this expression carry?"""
        if node is None or self.depth > MAX_DEPTH:
            return ()
        self.depth += 1
        try:
            result = self._value(node)
            # Only an enclosing call can ask for an already evaluated script word.
            if self.depth > self.base_depth + 1:
                self.values[node.id] = result
            return result
        finally:
            self.depth -= 1
            if self.depth == self.base_depth:
                self.values.clear()

    def _value(self, node: Node) -> Taints:
        kind = node.type
        d = self.d
        if kind in d.literals or kind in d.skip or kind in d.comments:
            return ()
        if kind in d.functions:
            self._closure(node)
            return ()
        if self.syntax.is_call(node):
            return self._call(node)
        if kind in d.assigns:
            return self._assign(node)
        if kind in d.members:
            return self._member(node)
        if kind in d.names:
            return self._name(node)
        if kind in d.strings:
            parts = [self.value(c) for c in node.named_children if c.type not in d.literals]
            return self._shape(node, _join(*parts))
        if kind in d.checks:
            for child in node.named_children:
                self.value(child)
            return ()
        if kind.startswith(("binary", "boolean_operator", "concat")):
            return self._binary(node)
        if kind in ("conditional_expression", "ternary_expression", "conditional"):
            condition = node.child_by_field_name("condition")
            self.value(condition)
            rest = [c for c in node.named_children if condition is None or c.id != condition.id]
            if kind == "conditional_expression" and self.syntax.lang == "python" and len(rest) == 3:
                self.value(rest[1])  # a if CONDITION else b
                rest = [rest[0], rest[2]]
            return _join(*(self.value(c) for c in rest))
        if kind in ("unary_expression", "unary", "unary_operator", "prefix_unary_expression", "unary_op_expression"):
            taints = _join(*(self.value(c) for c in node.named_children))
            return taints if self.syntax.src(node)[:1] in "&*(" else ()
        if kind == "cast_expression":
            target = node.child_by_field_name("type")
            taints = self.value(node.child_by_field_name("value") or node.named_children[-1])
            clean = target is not None and _NUMBERS.fullmatch(self.syntax.compact(target))
            return () if clean else taints
        return _join(*(self.value(c) for c in node.named_children))

    def _text(self, node: Node) -> str:
        return self.syntax.compact(node).replace("->", ".").replace("::", ".")

    def _source(self, text: str, node: Node) -> Taints:
        if not self.spec["any_source"].match(text):
            return ()
        for entry in self.spec["sources"]:
            if entry["match"].match(text):
                line = node.start_point[0] + 1
                shown = text if len(text) <= 60 else text[:57] + "…"
                flags = frozenset(f for f in ("structured", "page") if entry.get(f))
                return (Taint(-1, entry["label"], ((self.fn.file, line, f"`{shown}` is {entry['label']}"),), flags),)
        return ()

    def _name(self, node: Node) -> Taints:
        name = self.syntax.compact(node)
        if name in self.env:
            taints = self.env[name]
            return tuple(t.mark("guarded") for t in taints) if name in self.guarded else taints
        return self._source(self._text(node), node)

    def _member(self, node: Node) -> Taints:
        raw = self.syntax.compact(node)
        if raw in self.env:
            taints = self.env[raw]
            return tuple(t.mark("guarded") for t in taints) if raw in self.guarded else taints
        text = self._text(node)
        if found := self._source(text, node):
            return found
        if NUMERIC_MEMBER.search(text):
            return ()
        inner = next(
            (node.child_by_field_name(f) for f in ("object", "value", "operand", "expression", "receiver", "argument")
             if node.child_by_field_name(f) is not None), None,
        )
        if inner is None:
            inner = node.named_children[0] if node.named_children else None
        for child in node.named_children[1:]:
            if child.type in self.d.calls:
                self.value(child)
        return self.value(inner)

    def _binary(self, node: Node) -> Taints:
        operator = node.child_by_field_name("operator")
        op = operator.type if operator else ""
        if not op:
            op = next((c.type for c in node.children if not c.is_named), "")
        parts = [self.value(c) for c in node.named_children]
        if op in COMPARE or op in ARITHMETIC:
            return ()
        if op == "%" and self.syntax.lang not in ("python", "ruby"):
            return ()
        taints = _join(*parts)
        return self._shape(node, taints) if op in ("+", ".", "%", "", "||", "<<") else taints

    def _shape(self, node: Node, taints: Taints) -> Taints:
        """Note what kind of text a value was built into."""
        if not taints:
            return ()
        text = self.syntax.src(node)[:3000]
        flags = []
        if SQL_TEXT.search(re.sub(r"[\"'`]\s*[+.]\s*|\{[^{}]*\}|\$\{[^{}]*\}|#\{[^{}]*\}", " ", text)) \
                or SQL_TEXT.search(text):
            flags.append("sql")
        if HTML_TEXT.search(text):
            flags.append("html")
        if LDAP_TEXT.search(text):
            flags.append("ldap")
        if URL_TEXT.search(text):
            flags.append("url")
        if self._fixed_start(node):
            flags.append("fixed-url")
        return tuple(t.mark(*flags).unmark("structured") for t in taints)

    def _lead(self, node: Node) -> tuple[str, Node | None]:
        """The first piece of a built string: its literal text, or the expression that comes first."""
        for _ in range(40):
            if node.type in self.d.strings:
                for child in node.children:
                    if child.type in ("string_content", "string_fragment", "interpreted_string_literal_content",
                                      "string_literal_content", "raw_string_literal_content"):
                        return self.syntax.src(child), None
                    if child.is_named and child.type not in self.d.literals:
                        return "", child
                return "", None
            if node.type.startswith(("binary", "concat")):
                node = node.child_by_field_name("left") or node.named_children[0]
            elif node.type in ("parenthesized_expression", "argument", "expression_list", "await", "await_expression"):
                if not node.named_children:
                    return "", None
                node = node.named_children[0]
            elif node.type in self.d.calls and FORMATTERS.search(self.syntax.callee(node)):
                function = node.child_by_field_name("function")
                receiver = function.named_children[0] if function is not None and function.named_children else None
                args = self.syntax.arguments(node)
                if receiver is not None and receiver.type in self.d.strings:
                    node = receiver
                elif args:
                    node = args[0][1]
                else:
                    return "", None
            else:
                return "", node
        return "", None

    def _fixed_start(self, node: Node) -> bool:
        """True when the host part of a built URL is not up to the attacker."""
        text, first = self._lead(node)
        if text:
            return FIXED_URL.match(text) is not None
        return first is not None and first.type not in self.d.literals and not self.value(first)

    def _prefix_open(self, prefix: re.Pattern[str], node: Node) -> bool:
        text, _ = self._lead(node)
        match = prefix.match(text)
        return match is not None and FIXED_URL.match(text[match.end():]) is None

    # -- assignment -------------------------------------------------------

    def _assign(self, node: Node) -> Taints:
        target_field, value_field = self.d.assigns[node.type]
        children = [c for c in node.named_children if c.type not in self.d.comments]
        if node.type == "jsx_attribute":
            return self.value(children[1]) if len(children) > 1 else ()
        if node.type == "foreach_statement" and self.syntax.lang == "php":
            taints = self.value(children[0]) if children else ()
            for child in children[1:-1]:
                for name in self.syntax.targets(child):
                    self.env[name] = taints
            if children:
                self.visit(children[-1])
            return ()
        target = node.child_by_field_name(target_field) if target_field else None
        value = node.child_by_field_name(value_field) if value_field else None
        if target is None and children:
            target = children[0]
        if value is None and not value_field:
            others = [c for c in children if target is None or c.id != target.id]
            value = others[0 if node.type == "as_pattern" else -1] if others else None
        taints = self.value(value) if value is not None else ()
        if target is None:
            return taints
        if node.type == "pair":
            self._assign_sinks(self.syntax.compact(target).strip("\"'"), node, taints)
            return taints

        line = node.start_point[0] + 1
        if value is not None and value.type == "expression_list" and target.type in ("expression_list", "pattern_list"):
            pairs = list(zip(target.named_children, value.named_children, strict=False))
            if len(target.named_children) == len(value.named_children):
                for left, right in pairs:
                    self._store(self.syntax.targets(left), self.value(right), line, node)
                return taints
        self._assign_sinks(self._text(target), node, taints)
        self._store(self.syntax.targets(target), taints, line, node)
        body = node.child_by_field_name("body")
        if body is not None:  # for x in xs: …
            self.visit(body)
        return taints

    def _store(self, names: list[str], taints: Taints, line: int, node: Node) -> None:
        compound = node.type.startswith(("augmented", "operator_")) or (
            node.type == "assignment_expression" and any(c.type in ("+=", ".=") for c in node.children)
        ) or (node.type == "assignment_statement" and any(c.type == "+=" for c in node.children))
        for name in names:
            shown = name.lstrip("$")
            moved = tuple(t.via(self.fn.file, line, f"stored in `{shown}`") for t in taints)
            if compound:
                moved = self._shape(node, _join(self.env.get(name, ()), moved))
            self.env[name] = moved
            self.guarded.discard(name)

    def _assign_sinks(self, target: str, node: Node, taints: Taints) -> None:
        if not taints:
            return
        for entry in self.spec["sinks"]:
            if "assign" in entry and entry["assign"].search(target):
                for t in taints:
                    self._hit(entry["class"], node, target, t)

    # -- calls ------------------------------------------------------------

    def _call(self, node: Node) -> Taints:
        syntax = self.syntax
        callee = syntax.callee(node)
        if callee.startswith("`"):
            callee = "`"
        args = syntax.arguments(node)
        tagged = len(args) == 1 and args[0][1].type == "template_string" and node.type == "call_expression" \
            and node.child_by_field_name("arguments") is not None \
            and node.child_by_field_name("arguments").type == "template_string"
        if tagged and re.search(r"(?:^|\.)(?:sql|html|svg|gql|css|\$queryRaw|\$executeRaw|SQL|query)$", callee):
            for child in args[0][1].named_children:
                self.value(child)
            return ()  # tagged templates bind values, they do not splice text
        passed = [(key, self.value(arg), arg) for key, arg in args]
        block = node.child_by_field_name("block")
        if block is not None:
            self.visit(block)
        receiver = self._receiver(node)
        held = self.value(receiver) if receiver is not None else ()

        is_sink = self._call_sinks(node, callee, passed, held)
        if not any(t.param < 0 for t in held) and (source := self._source(self._text(node), node)):
            return source  # unless the receiver is tracked already: then its own origin is the better answer
        outputs = self.spec.get("outputs")
        if outputs is not None and outputs.search(callee):
            self._fill_outputs(callee, passed, held)
            return ()
        if spec()["clean_calls"].search(callee):
            return ()

        known = self.tracker.resolve(syntax, self.fn, callee)
        if known:
            return self._apply(node, callee, known, passed, held)
        if is_sink:
            return ()  # what a query or a fetch returns is not the input itself
        everything = _join(held, *(t for _, t, _ in passed))
        if not everything:
            return ()
        safe_for = [f"clean:{kind}" for kind, rx in spec()["clean_for"].items() if rx.search(callee)]
        if safe_for:
            return tuple(t.mark(*safe_for) for t in everything)
        if LOOKUPS.search(callee):
            return held
        return self._shape(node, everything) if FORMATTERS.search(callee) else everything

    def _receiver(self, node: Node) -> Node | None:
        function = node.child_by_field_name("function")
        if function is not None:
            if function.type in self.d.members and function.named_children:
                return function.named_children[0]
            return None
        for name in ("object", "receiver"):
            if (found := node.child_by_field_name(name)) is not None:
                return found
        return None

    def _fill_outputs(self, callee: str, passed: list, held: Taints) -> None:
        """Go: json.NewDecoder(r.Body).Decode(&input) writes into its argument."""
        incoming = _join(held, *(t for _, t, _ in passed))
        for _, _, arg in passed:
            text = self.syntax.compact(arg)
            if not text.startswith("&"):
                continue
            taints = incoming
            if not taints and re.search(r"Bind|Parser$", callee):
                line = arg.start_point[0] + 1
                taints = (Taint(-1, "the request body", ((self.fn.file, line, f"`{callee}` reads the request body"),)),)
            self.env[text[1:]] = taints

    def _apply(self, node: Node, callee: str, known: list[Function], passed: list, held: Taints) -> Taints:
        """Use what is known about a project function instead of guessing."""
        line = node.start_point[0] + 1
        result: list[Taint] = []
        for fn in known:
            key = self.tracker.key(fn)
            self.tracker.callers[key].add(self.index)
            summary = self.tracker.summaries.get(key)
            if summary is None:
                continue
            slots = fn.slots
            shift = 1 if slots and slots[0][0][:1] in (["self"], ["cls"]) else 0
            for position, (name, taints, _) in enumerate(passed):
                if not taints:
                    continue
                index = position + shift
                if name:
                    index = next((i for i, (names, _) in enumerate(slots) if name in names), -1)
                note = f"passed to `{fn.label}()`"
                for reach in summary.reaches.get(index, {}).values():
                    for t in taints:
                        moved = t.via(self.fn.file, line, note)
                        for step in reach.taint.steps:
                            moved = moved.via(*step)
                        self._record(replace(reach, taint=moved.mark(*reach.taint.flags)))
                if index in summary.returns:
                    for t in taints:
                        result.append(t.via(self.fn.file, line, note).mark(*summary.returns[index].flags))
            result.extend(t.via(self.fn.file, line, f"returned by `{fn.label}()`") for t in summary.sources)
        return _join(result, held if not known[0].owner else ())

    # -- sinks ------------------------------------------------------------

    def _call_sinks(self, node: Node, callee: str, passed: list, held: Taints) -> bool:
        matched = False
        if not self.spec["any_sink"].search(callee):
            return False
        for entry in self.spec["sinks"]:
            rx = entry.get("call")
            if rx is None or not rx.search(callee):
                continue
            receiver = callee.rpartition(".")[0]
            holder = node.child_by_field_name("arguments")
            arg_text = self.syntax.compact(holder, 600) if holder is not None else ""
            if "args" in entry and not entry["args"].search(arg_text):
                continue
            if "unless" in entry and entry["unless"].search(arg_text):
                continue
            known_receiver = entry["recv"].search(receiver) is not None if "recv" in entry else None
            if known_receiver is False and "text" not in entry:
                continue
            matched = matched or "needs" not in entry
            for taints, arg in self._selected(entry, passed, held, node):
                if "node" in entry and arg.type not in entry["node"]:
                    continue
                if "prefix" in entry and not self._prefix_open(entry["prefix"], arg):
                    continue
                for t in taints:
                    if entry.get("needs") and entry["needs"] not in t.flags \
                            and not (entry["needs"] == "url" and _url_name(self.syntax.compact(arg))):
                        continue
                    if known_receiver is False and entry["text"] not in t.flags:
                        continue
                    if known_receiver is None and "text" in entry and entry["text"] not in t.flags \
                            and "origin" not in entry:
                        continue
                    origin = entry.get("origin")
                    if origin == "structured" and "structured" not in t.flags:
                        continue
                    if origin == "!structured" and "structured" in t.flags and entry.get("text") not in t.flags:
                        continue
                    if entry.get("page") is False and "page" in t.flags:
                        continue
                    self._hit(entry["class"], node, callee, t, prefixed="prefix" in entry)
        return matched

    def _lines(self, node: Node, depth: int = 0) -> list[list[Node]]:
        """The command lines a list can be, each as its words. Empty for what is not written out as a list."""
        parts = [c for c in node.named_children if c.type not in self.d.comments]
        if depth > 8 or not parts:
            return []
        if node.type in ("list", "array", "tuple"):
            return _joined(*(self._spread(part, depth) for part in parts))
        if node.type in _WRAPPERS:
            return self._lines(parts[0], depth + 1)
        if node.type in ("conditional_expression", "ternary_expression") and len(parts) == 3:
            either = (parts[0] if self.syntax.lang == "python" else parts[1], parts[2])
            found = [self._lines(part, depth + 1) for part in either]
            return [line for part, lines in zip(either, found, strict=True) for line in lines or [[part]]] if any(found) else []
        if node.type in ("binary_operator", "binary_expression") and len(parts) == 2:
            left, right = (self._lines(part, depth + 1) for part in parts)
            return _joined(left or [[parts[0]]], right or [[parts[1]]]) if left or right else []
        if node.type == "call_expression" and self.syntax.compact(parts[0]).endswith(".concat"):
            start = self._lines(parts[0].named_children[0], depth + 1)
            added = [self._lines(arg, depth + 1) or self._spread(arg, depth) for _, arg in self.syntax.arguments(node)]
            return _joined(start, *added) if start else []
        return []

    def _spread(self, node: Node, depth: int) -> list[list[Node]]:
        """One word of a list, or several where another list is unpacked in it."""
        return (node.type in _SPLATS and self._lines(node, depth + 1)) or [[node]]

    def _script(self, passed: list) -> list[tuple[Taints, Node]]:
        """What a shell runs in ``["sh", "-c", script, name, value]``. The values behind a script are only data for it."""
        parts = []
        for key, _, arg in passed:
            if key not in ("", "args") or arg.type == "dictionary_splat":
                continue
            lines = [] if arg.type in _SPLATS else self._lines(arg)
            parts.append(lines or self._spread(arg, 0))
            if lines:
                break  # what follows the list are settings
        scripts: dict[int, Node] = {}
        found = False
        for words in _joined(*parts):
            text = [self.syntax.compact(word) for word in words]
            for at, word in enumerate(text):
                if not _SHELL.fullmatch(word):
                    continue
                option = at + 1
                while option < len(text) and _OPTION.fullmatch(text[option]) and not _RUNS.fullmatch(text[option]):
                    option += 1
                if option < len(text) and _RUNS.fullmatch(text[option]):
                    # Shells of Windows run everything that follows.
                    last = len(words) if re.search(r"(?i)cmd|powershell|pwsh", word) else option + 2
                    scripts |= {w.id: w for w in words[option + 1:last]}
                    found = True
                    break
        if not found:  # written in a way that is not understood here: better one report too many
            return [(taints, arg) for key, taints, arg in passed if key in ("", "args")]
        return [(self.values[word.id] if word.id in self.values else self.value(word), word) for word in scripts.values()]

    def _selected(self, entry: dict, passed: list, held: Taints, node: Node) -> list[tuple[Taints, Node]]:
        where = entry.get("arg", "any")
        if where == "script":
            return [(taints, script) for taints, script in self._script(passed) if taints]
        if where == "recv":
            return [(held, node)] if held else []
        out = []
        position = -1
        for key, taints, arg in passed:
            if key:
                chosen = where == "any" or key in entry.get("kw", ())
            else:
                position += 1
                chosen = where == "any" or position == where
            if chosen and taints:
                out.append((taints, arg))
        return out

    def _hit(self, kind: str, node: Node, callee: str, taint: Taint, prefixed: bool = False) -> None:
        if f"clean:{kind}" in taint.flags:
            return
        if kind in ("ssrf", "redirect") and "fixed-url" in taint.flags and not prefixed:
            return
        line = node.start_point[0] + 1
        short = callee if len(callee) <= 48 else "…" + callee[-46:]
        note = "returned as the response" if callee == "return" else f"reaches `{short}`"
        steps = taint.steps
        if steps and steps[-1][:2] == (self.fn.file, line) and len(steps) > 1:
            taint = replace(taint, steps=steps[:-1])
        self._record(Reach(kind, self.fn.file, line, short, self.fn.label, taint.via(self.fn.file, line, note)))

    def _record(self, reach: Reach) -> None:
        if reach.taint.param >= 0:
            self.summary.reaches[reach.taint.param].setdefault((reach.kind, reach.file, reach.line), reach)
        else:
            self.hits.append(reach)


def _joined(*parts: list[list[Node]]) -> list[list[Node]]:
    """Every way to put these pieces of a command line one after the other, up to a handful."""
    return [list(chain.from_iterable(choice)) for choice in islice(product(*parts), 8)]


def _url_name(text: str) -> bool:
    return re.search(r"(?i)ur[il]|link|href|endpoint|webhook|callback|domain|host", text) is not None


def to_findings(hits: list[Reach], line_text) -> list[Finding]:
    """Turn tracker hits into findings. ``line_text(path, line)`` returns the source line."""
    classes = spec()["classes"]
    findings = []
    for hit in hits:
        info = classes[hit.kind]
        taint = hit.taint
        files = {file for file, _, _ in taint.steps}
        vector = info["cvss"]
        if taint.label.startswith(("model output", "a tool argument")):
            vector = vector.replace("AC:L", "AC:H")
        confidence = "high" if len(files) == 1 else "medium"
        if "guarded" in taint.flags:
            confidence = "low"
        elif hit.kind in ("nosql", "regex", "proto", "path") and confidence == "high":
            confidence = "medium"
        score = cvss.base_score(vector)
        findings.append(Finding(
            title=info["title"].format(source=taint.label), severity=cvss.severity_for(score), score=score,
            cvss=cvss.normalize(vector), file=hit.file, line=hit.line, lens=info["lens"], cwe=info["cwe"],
            rule=f"flow-{hit.kind}", symbol=hit.function if hit.function != "<module>" else "",
            code=line_text(hit.file, hit.line), confidence=confidence, impact=info["impact"], fix=info["fix"],
            description=f"Data that comes from {taint.label} reaches `{hit.callee}` without a step that makes it safe."
            if "guarded" not in taint.flags else
            f"Data that comes from {taint.label} reaches `{hit.callee}`. It is checked on the way; "
            "confirm that the check covers every bad value.",
            trace=[Step(file, line, note) for file, line, note in taint.steps],
        ))
    return findings
