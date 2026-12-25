"""Syntax trees, and the symbol index built from them.

One :class:`Dialect` per grammar names the node types that matter, so the taint
tracker and the call index are written once and work for every language.
"""

from __future__ import annotations

import importlib
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from functools import cache

from tree_sitter import Language, Node, Parser

from spectra_audit.core.text import Lines

MAX_PARSE_BYTES = 600_000
_NOISE = re.compile(r"\s+|\?(?=\.)|!(?=[.\[])")


@dataclass(frozen=True)
class Dialect:
    """How one grammar spells functions, calls, assignments and strings."""

    module: str
    entry: str
    functions: frozenset[str]
    calls: frozenset[str]
    # assignment node type -> (target field, value field); "" means positional
    assigns: dict[str, tuple[str, str]]
    members: frozenset[str]      # a.b, a[b], $a->b, @a
    names: frozenset[str]        # plain variables
    comments: frozenset[str] = frozenset({"comment"})
    classes: frozenset[str] = frozenset({"class_declaration"})
    strings: frozenset[str] = frozenset({"string"})
    literals: frozenset[str] = frozenset()
    checks: frozenset[str] = frozenset()   # expressions whose result is a boolean
    returns: frozenset[str] = frozenset({"return_statement"})
    branches: frozenset[str] = frozenset({"if_statement"})
    skip: frozenset[str] = frozenset()     # types and annotations: never data


def _set(text: str) -> frozenset[str]:
    return frozenset(text.split())


_JS = dict(
    functions=_set("function_declaration function_expression arrow_function method_definition "
                   "generator_function_declaration generator_function"),
    calls=_set("call_expression new_expression"),
    assigns={"variable_declarator": ("name", "value"), "assignment_expression": ("left", "right"),
             "augmented_assignment_expression": ("left", "right"), "for_in_statement": ("left", "right"),
             "jsx_attribute": ("", ""), "pair": ("key", "value")},
    members=_set("member_expression subscript_expression"),
    names=_set("identifier shorthand_property_identifier this"),
    comments=_set("comment html_comment"),
    classes=_set("class_declaration class abstract_class_declaration"),
    strings=_set("string template_string"),
    literals=_set("number regex true false null undefined string_fragment escape_sequence jsx_text"),
    skip=_set("type_annotation type_arguments type_parameters type_identifier predefined_type interface_declaration "
              "type_alias_declaration ambient_declaration"),
)

DIALECTS: dict[str, Dialect] = {
    "python": Dialect(
        "tree_sitter_python", "language",
        functions=_set("function_definition lambda"),
        calls=_set("call"),
        assigns={"assignment": ("left", "right"), "augmented_assignment": ("left", "right"),
                 "named_expression": ("name", "value"), "for_statement": ("left", "right"),
                 "for_in_clause": ("left", "right"), "as_pattern": ("alias", "")},
        members=_set("attribute subscript"),
        names=_set("identifier"),
        classes=_set("class_definition"),
        strings=_set("string concatenated_string"),
        literals=_set("integer float true false none string_content string_start string_end escape_sequence"),
        checks=_set("comparison_operator not_operator"),
        skip=_set("type decorator import_statement import_from_statement"),
    ),
    "javascript": Dialect("tree_sitter_javascript", "language", **_JS),
    "typescript": Dialect("tree_sitter_typescript", "language_typescript", **_JS),
    "tsx": Dialect("tree_sitter_typescript", "language_tsx", **_JS),
    "java": Dialect(
        "tree_sitter_java", "language",
        functions=_set("method_declaration constructor_declaration lambda_expression"),
        calls=_set("method_invocation object_creation_expression"),
        assigns={"variable_declarator": ("name", "value"), "assignment_expression": ("left", "right"),
                 "enhanced_for_statement": ("name", "value"), "resource": ("name", "value")},
        members=_set("field_access array_access"),
        names=_set("identifier this"),
        comments=_set("line_comment block_comment"),
        classes=_set("class_declaration interface_declaration enum_declaration record_declaration"),
        strings=_set("string_literal"),
        literals=_set("decimal_integer_literal hex_integer_literal decimal_floating_point_literal true false "
                      "null_literal character_literal string_fragment"),
        checks=_set("instanceof_expression"),
        skip=_set("type_identifier generic_type integral_type modifiers import_declaration package_declaration"),
    ),
    "go": Dialect(
        "tree_sitter_go", "language",
        functions=_set("function_declaration method_declaration func_literal"),
        calls=_set("call_expression"),
        assigns={"short_var_declaration": ("left", "right"), "assignment_statement": ("left", "right"),
                 "var_spec": ("name", "value"), "const_spec": ("name", "value"), "range_clause": ("left", "right")},
        members=_set("selector_expression index_expression slice_expression"),
        names=_set("identifier"),
        classes=_set("type_declaration"),
        strings=_set("interpreted_string_literal raw_string_literal"),
        literals=_set("int_literal float_literal true false nil rune_literal interpreted_string_literal_content "
                      "raw_string_literal_content"),
        skip=_set("type_identifier qualified_type pointer_type import_declaration package_clause slice_type map_type"),
    ),
    "php": Dialect(
        "tree_sitter_php", "language_php",
        functions=_set("function_definition method_declaration anonymous_function arrow_function"),
        calls=_set("function_call_expression member_call_expression nullsafe_member_call_expression "
                   "scoped_call_expression object_creation_expression include_expression include_once_expression "
                   "require_expression require_once_expression echo_statement print_intrinsic shell_command_expression "
                   "exit_statement"),
        assigns={"assignment_expression": ("left", "right"), "augmented_assignment_expression": ("left", "right"),
                 "foreach_statement": ("", "")},
        members=_set("member_access_expression subscript_expression scoped_property_access_expression "
                     "nullsafe_member_access_expression"),
        names=_set("variable_name"),
        classes=_set("class_declaration trait_declaration interface_declaration"),
        strings=_set("string encapsed_string heredoc nowdoc"),
        literals=_set("integer float boolean null string_content php_tag php_end_tag escape_sequence text"),
        checks=_set("empty_statement"),
        skip=_set("named_type primitive_type union_type namespace_use_declaration namespace_definition"),
    ),
    "ruby": Dialect(
        "tree_sitter_ruby", "language",
        functions=_set("method singleton_method lambda"),
        calls=_set("call subshell"),
        assigns={"assignment": ("left", "right"), "operator_assignment": ("left", "right"), "for": ("pattern", "value")},
        members=_set("element_reference scope_resolution"),
        names=_set("identifier instance_variable class_variable global_variable constant self"),
        classes=_set("class module"),
        strings=_set("string heredoc_body string_array chained_string"),
        literals=_set("integer float true false nil simple_symbol hash_key_symbol string_content escape_sequence regex"),
        returns=_set("return"),
        branches=_set("if unless if_modifier unless_modifier"),
    ),
    "csharp": Dialect(
        "tree_sitter_c_sharp", "language",
        functions=_set("method_declaration constructor_declaration local_function_statement lambda_expression "
                       "anonymous_method_expression"),
        calls=_set("invocation_expression object_creation_expression implicit_object_creation_expression"),
        assigns={"variable_declarator": ("name", ""), "assignment_expression": ("left", "right"),
                 "foreach_statement": ("left", "right")},
        members=_set("member_access_expression element_access_expression conditional_access_expression"),
        names=_set("identifier this_expression"),
        classes=_set("class_declaration interface_declaration struct_declaration record_declaration"),
        strings=_set("string_literal verbatim_string_literal interpolated_string_expression raw_string_literal"),
        literals=_set("integer_literal real_literal boolean_literal null_literal character_literal string_content "
                      "string_literal_content interpolation_start interpolation_brace predefined_type implicit_type"),
        checks=_set("is_expression is_pattern_expression"),
        skip=_set("attribute_list modifier using_directive generic_name type_argument_list"),
    ),
}

FAMILY = {"javascript": "js", "typescript": "js", "tsx": "js"}


def family(lang: str) -> str:
    return FAMILY.get(lang, lang)


@cache
def _language(lang: str) -> Language:
    dialect = DIALECTS[lang]
    return Language(getattr(importlib.import_module(dialect.module), dialect.entry)())


def supported(lang: str) -> bool:
    return lang in DIALECTS


@dataclass(slots=True)
class Function:
    """A function definition. Lines are 1-based and inclusive."""

    name: str
    file: str
    start: int
    end: int
    params: list[str] = field(default_factory=list)
    slots: list[tuple[list[str], str]] = field(default_factory=list)  # per argument: (names bound, source text)
    owner: str = ""        # enclosing class or type
    lang: str = ""
    markers: str = ""      # decorators, annotations or attributes, as written
    node: Node | None = None
    offset: int = 0         # stable identity even after the tree is released
    stop: int = 0

    @property
    def label(self) -> str:
        return f"{self.owner}.{self.name}" if self.owner else self.name


@dataclass(slots=True)
class Call:
    callee: str
    line: int
    inside: str = ""


class Syntax:
    """A parsed file."""

    def __init__(self, path: str, lang: str, text: str) -> None:
        self.path, self.lang, self.dialect = path, lang, DIALECTS[lang]
        self.raw = text.encode("utf-8", "replace")
        self.tree = Parser(_language(lang)).parse(self.raw)
        self.root = self.tree.root_node
        self.printed = self._printed() if lang == "php" and "<?=" in text else frozenset()

    def _printed(self) -> frozenset[int]:
        """The expressions in ``<?= … ?>``, which PHP prints. The grammar has no node of its own for them."""
        found = set()
        for parent in self.walk():
            before = None
            for child in parent.named_children:
                tag = before.named_children[-1] if before is not None and before.type == "text_interpolation" \
                    and before.named_children else before
                if child.type == "expression_statement" and tag is not None and self.src(tag) == "<?=":
                    found.add(child.id)
                before = child
        return frozenset(found)

    def is_call(self, node: Node) -> bool:
        return node.type in self.dialect.calls or node.id in self.printed

    def src(self, node: Node) -> str:
        return self.raw[node.start_byte:node.end_byte].decode("utf-8", "replace")

    def compact(self, node: Node, limit: int = 160) -> str:
        """Source of an expression with whitespace removed, for matching."""
        end = min(node.end_byte, node.start_byte + limit * 4)
        text = self.raw[node.start_byte:end].decode("utf-8", "replace")
        return text[:limit] if text.isidentifier() else _NOISE.sub("", text)[:limit]

    def walk(self, node: Node | None = None) -> Iterator[Node]:
        """Every named node, parents first."""
        stack = [node or self.root]
        while stack:
            current = stack.pop()
            yield current
            stack.extend(reversed(current.named_children))

    # -- calls ------------------------------------------------------------

    def callee(self, node: Node) -> str:
        """``receiver.method`` of a call, normalised across languages to dots."""
        kind = node.type
        if kind in ("echo_statement", "print_intrinsic", "exit_statement", "expression_statement"):
            return "echo"
        if kind.startswith(("include_", "require_")):
            return "include"
        if kind in ("shell_command_expression", "subshell"):
            return "`"
        if kind in ("object_creation_expression", "new_expression", "implicit_object_creation_expression"):
            target = node.child_by_field_name("constructor") or node.child_by_field_name("type")
            if target is None:
                target = next((c for c in node.named_children if c.type in ("name", "qualified_name")), None)
            return "new " + self.compact(target) if target else "new"
        function = node.child_by_field_name("function")
        if function is not None:
            text = self.compact(function)
            if self.lang == "csharp" and text.endswith(">"):  # db.QueryAsync<User>(…)
                text = text[:text.find("<", text.rfind(".") if "<" not in text[:text.rfind(".") + 1] else 0)]
            return text.replace("->", ".").replace("::", ".")
        name = node.child_by_field_name("name") or node.child_by_field_name("method")
        receiver = (
            node.child_by_field_name("object") or node.child_by_field_name("receiver")
            or node.child_by_field_name("scope")
        )
        tail = self.compact(name) if name else ""
        if receiver is None:
            return tail
        return (self.compact(receiver) + "." + tail).replace("->", ".").replace("::", ".")

    def arguments(self, node: Node) -> list[tuple[str, Node]]:
        """Call arguments as (keyword or "", expression)."""
        holder = node.child_by_field_name("arguments")
        if holder is None:
            if node.type in ("call", "function_call_expression"):
                return []
            return [("", c) for c in node.named_children
                    if c.type not in ("name", "qualified_name", "type_identifier") and c.type not in self.dialect.skip
                    and c.type not in ("arguments", "argument_list")]
        if holder.type in ("template_string", "generator_expression"):
            return [("", holder)]
        out: list[tuple[str, Node]] = []
        for child in holder.named_children:
            if child.type in self.dialect.comments:
                continue
            key = ""
            if child.type in ("keyword_argument", "pair") and self.lang in ("python", "ruby"):
                name = child.child_by_field_name("name") or child.child_by_field_name("key")
                key = self.compact(name).strip(":") if name else ""
                child = child.child_by_field_name("value") or child
            elif child.type == "argument" and child.named_children:
                name = child.child_by_field_name("name")
                key = self.compact(name) if name else ""
                child = child.named_children[-1]
            out.append((key, child))
        return out

    # -- functions --------------------------------------------------------

    def functions(self, *, blank_comments: bytearray | None = None) -> list[Function]:
        found: list[Function] = []
        stack = [(self.root, "")]
        while stack:
            node, owner = stack.pop()
            if blank_comments is not None and node.type in self.dialect.comments:
                for i in range(node.start_byte, node.end_byte):
                    if blank_comments[i] not in (10, 13):
                        blank_comments[i] = 32
            if node.type in self.dialect.classes:
                name = node.child_by_field_name("name")
                owner = self.compact(name) if name else owner
            elif node.type in self.dialect.functions:
                found.append(self._function(node, owner))
            stack.extend((child, owner) for child in reversed(node.named_children))
        return found

    def _function(self, node: Node, owner: str) -> Function:
        name_node = node.child_by_field_name("name")
        name = self.compact(name_node) if name_node else ""
        parent = node.parent
        markers = ""
        if not name and parent is not None:
            # const handler = async (req, res) => …   /   { handler: function () … }
            target = parent.child_by_field_name("name") or parent.child_by_field_name("key") \
                or parent.child_by_field_name("left")
            if target is not None and parent.type in self.dialect.assigns:
                name = self.compact(target).rsplit(".", 1)[-1]
            elif parent.type in ("arguments", "argument_list") and parent.parent is not None:
                markers = self.compact(parent.parent, 120)  # app.get("/x", (req, res) => …)
        if self.lang == "python" and parent is not None and parent.type == "decorated_definition":
            markers = "\n".join(self.src(c) for c in parent.named_children if c.type == "decorator")
        elif self.lang in ("java", "csharp", "php"):
            markers = "\n".join(
                self.src(c) for c in node.named_children if c.type in ("modifiers", "attribute_list")
            )
        elif self.lang in ("typescript", "tsx") and parent is not None:
            index = next((i for i, c in enumerate(parent.named_children) if c.id == node.id), 0)
            above = []
            while index > 0 and parent.named_children[index - 1].type == "decorator":
                index -= 1
                above.append(self.src(parent.named_children[index]))
            markers = "\n".join(reversed(above)) or markers
        if self.lang == "go" and not owner:
            receiver = node.child_by_field_name("receiver")
            if receiver is not None:
                owner = self.src(receiver).strip("()").split()[-1].lstrip("*")
        slots = self.parameters(node)
        return Function(
            name=name, file=self.path, start=node.start_point[0] + 1, end=node.end_point[0] + 1,
            params=[n for names, _ in slots for n in names], slots=slots, owner=owner, lang=self.lang,
            markers=markers, node=node, offset=node.start_byte, stop=node.end_byte,
        )

    def parameters(self, node: Node) -> list[tuple[list[str], str]]:
        """One entry per argument position: the names it binds, and its source text."""
        holder = node.child_by_field_name("parameters") or node.child_by_field_name("parameter")
        if holder is None:
            holder = next((c for c in node.named_children if c.type.endswith("parameters")), None)
        if holder is None:
            return []
        if holder.type in self.dialect.names:
            return [([self.compact(holder)], self.src(holder))]
        out: list[tuple[list[str], str]] = []
        for child in holder.named_children:
            if child.type in self.dialect.comments:
                continue
            text = self.src(child)
            target = child.child_by_field_name("name") or child.child_by_field_name("pattern") \
                or child.child_by_field_name("left") or child
            out.append((self.targets(target)[:24], text))
        return out

    def targets(self, node: Node) -> list[str]:
        """Variable names bound by an assignment target or pattern."""
        if node.type in self.dialect.names or node.type in self.dialect.members:
            return [self.compact(node)]
        if node.type in ("shorthand_property_identifier_pattern", "property_identifier"):
            return [self.compact(node)]
        if node.type == "pair_pattern":
            value = node.child_by_field_name("value")
            return self.targets(value) if value else []
        if node.type in ("assignment_pattern", "object_assignment_pattern", "default_parameter",
                         "typed_default_parameter", "keyword_parameter", "optional_parameter"):
            left = node.child_by_field_name("left") or node.child_by_field_name("name")
            return self.targets(left) if left else []
        if node.type in self.dialect.skip or node.type in self.dialect.literals:
            return []
        return [name for child in node.named_children for name in self.targets(child)]

    # -- text with comments blanked ----------------------------------------

    def code(self) -> str:
        """The source with comments replaced by spaces, line numbers intact."""
        return self.code_and_functions()[0]

    def code_and_functions(self) -> tuple[str, list[Function]]:
        """Collect declarations and mask comments in a single traversal."""
        out = bytearray(self.raw)
        functions = self.functions(blank_comments=out)
        return out.decode("utf-8", "replace"), functions

    def calls(self, functions: list[Function]) -> list[Call]:
        spans = sorted(((f.start, f.end, f.label) for f in functions if f.name), key=lambda s: (s[0], -s[1]))
        out = []
        for node in self.walk():
            if node.type in self.dialect.calls:
                name = self.callee(node)
                if name:
                    line = node.start_point[0] + 1
                    inside = ""
                    for start, end, label in spans:
                        if start > line:
                            break
                        if line <= end:
                            inside = label
                    out.append(Call(name, line, inside))
        return out


# -- languages without a grammar ------------------------------------------

# How a comment starts, and what closes the ones that may span lines.
_COMMENT = {
    "slash": (re.compile(r"/\*|(?<![:\"'])//[^\n]*"), "/*", "*/"),
    "hash": (re.compile(r"(?m)(?:^|(?<=\s))#(?!!)[^\n]*"), "", ""),
    "dash": (re.compile(r"/\*|--[^\n]*"), "/*", "*/"),
    "html": (re.compile(r"<!--"), "<!--", "-->"),
}
_LINE_ONLY = {"slash": re.compile(r"(?<![:\"'])//[^\n]*"), "dash": re.compile(r"--[^\n]*"), "html": re.compile(r"(?!)")}
_STYLE = {
    **dict.fromkeys(("c", "cpp", "objc", "swift", "kotlin", "scala", "groovy", "rust", "dart", "solidity", "protobuf",
                     "prisma", "zig", "fsharp", "bicep", "css"), "slash"),
    **dict.fromkeys(("shell", "yaml", "toml", "dockerfile", "make", "perl", "r", "elixir", "powershell", "conf",
                     "properties", "nim", "vyper", "terraform", "graphql"), "hash"),
    **dict.fromkeys(("sql", "lua"), "dash"),
    **dict.fromkeys(("html", "vue", "svelte", "astro", "xml", "markdown", "jsp", "razor"), "html"),
}


def strip_comments(lang: str, text: str) -> str:
    """Best-effort comment blanking for files without a grammar."""
    style = _STYLE.get(lang)
    if style is None:
        return text
    starts, opened, closed = _COMMENT[style]
    out, at, seen = [], 0, 0
    while found := starts.search(text, seen):
        seen = found.end()
        if found.group(0) == opened:
            end = text.find(closed, seen)
            if end < 0:  # nothing closes it, so it is no comment, and neither is a later one
                opened, starts = "", _LINE_ONLY[style]
                continue
            seen = end + len(closed)
        out += [text[at:found.start()], re.sub(r"[^\n]", " ", text[found.start():seen])]
        at = seen
    return "".join([*out, text[at:]])


_DEFINE = re.compile(
    r"^[ \t]*(?:(?:pub(?:\([^)\n]{0,40}\))?|public|private|protected|internal|static|final|open|override|async|unsafe|suspend|"
    r"inline|virtual|const|extern|abstract)[ \t]+)*"
    r"(?:fn|func|fun|def|function|sub|proc|macro_rules!|defp?)[ \t]+([A-Za-z_][\w!?]*)", re.MULTILINE,
)
_C_BODY = re.compile(r"[)}]\s*(?:(?:const|noexcept|override|final)\s*){0,3}\{")
_C_HEAD = re.compile(r"^[A-Za-z_][\w\s*&:<>,~]*?(?<!\w)(~?[A-Za-z_]\w*)\s*\Z", re.MULTILINE)
_NOT_FUNCTIONS = frozenset({"if", "for", "while", "switch", "return", "catch", "sizeof", "else", "do", "case"})


# What may stand between the parameters and the body: `: base(a)`, `, member{b}`, `noexcept(x)`, `__attribute__((x))`
_C_WORDS = r"(?:(?:const|noexcept|override|final|volatile)\b\s*){0,4}"
_C_CLAUSE = re.compile(r"(?:\)\s*" + _C_WORDS + r"[:,]?|\}\s*,)\s*[A-Za-z_][\w:]*(?:<[^;(){}]{0,120}>)?\s*\Z")


def _opening(text: str, at: int, limit: int) -> int:
    """The bracket that belongs to the closing one at ``at``, or -1."""
    ends, starts, others = (")", "(", ";{}") if text[at] == ")" else ("}", "{", ";")
    depth = 0
    while at >= limit:
        depth += {ends: 1, starts: -1}.get(text[at], 0)
        if depth == 0:
            return at
        if text[at] in others:
            break
        at -= 1
    return -1


def _c_functions(text: str) -> Iterator[tuple[int, str]]:
    """Definitions of C, C++ and Objective-C: a name and its parameters in front of a body, starting at the left edge."""
    for body in _C_BODY.finditer(text):
        end, limit = body.start(), max(0, body.start() - 3_000)
        while (at := _opening(text, end, limit)) >= 0:
            first = max(0, at - 400, *(text.rfind(c, max(0, at - 400), at) + 1 for c in ";{})"))
            if text[at] == "(" and (head := _C_HEAD.search(text[first:at])):
                yield first + head.start(1), head.group(1)
                break
            start = max(limit, at - 300)
            if not (clause := _C_CLAUSE.search(text[start:at])):
                break
            end = start + clause.start()


def outline_by_text(path: str, lang: str, text: str) -> list[Function]:
    """Function names for languages without a grammar, found by their keyword."""
    places = Lines(text)
    found = _c_functions(text) if lang in ("c", "cpp", "objc") else ((m.start(1), m.group(1)) for m in _DEFINE.finditer(text))
    hits = [(places.at(start), name) for start, name in found if name not in _NOT_FUNCTIONS]
    total = text.count("\n") + 1
    return [
        Function(name=name, file=path, start=line, end=(hits[i + 1][0] - 1 if i + 1 < len(hits) else total), lang=lang)
        for i, (line, name) in enumerate(hits)
    ]
