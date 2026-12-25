"""A short, factual description of the project, given to every session."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Iterable
from functools import cache
from typing import Any

from spectra_audit.core.inventory import CODE_LANGS, Inventory
from spectra_audit.core.models import FileInfo, Step
from spectra_audit.core.text import one_line, plural
from spectra_audit.engine.scan import Symbol

Span = tuple[str, int, int]  # file, first line, last line

# Looked up in manifests only, so a mention in prose does not count.
_FRAMEWORKS = {
    "Django": r"\bdjango\b", "Django REST": r"djangorestframework", "Flask": r"\bflask\b", "FastAPI": r"\bfastapi\b",
    "Starlette": r"\bstarlette\b", "Celery": r"\bcelery\b", "SQLAlchemy": r"\bsqlalchemy\b",
    "Next.js": r'"next"\s*:', "React": r'"react"\s*:', "React Native": r'"react-native"\s*:', "Vue": r'"vue"\s*:',
    "Nuxt": r'"nuxt"\s*:', "Angular": r'"@angular/core"', "Svelte": r'"svelte"\s*:', "Express": r'"express"\s*:',
    "Fastify": r'"fastify"\s*:', "NestJS": r'"@nestjs/core"', "Hono": r'"hono"\s*:', "tRPC": r'"@trpc/server"',
    "Electron": r'"electron"\s*:', "Prisma": r"\bprisma\b", "Mongoose": r'"mongoose"\s*:', "Supabase": r"supabase",
    "Firebase": r"firebase", "Stripe": r"\bstripe\b", "GraphQL": r"graphql",
    "Spring": r"org\.springframework|spring-boot", "Hibernate": r"hibernate", "Rails": r"\brails\b",
    "Sinatra": r"\bsinatra\b", "Laravel": r"laravel/framework", "Symfony": r"symfony/", "Gin": r"gin-gonic/gin",
    "Echo": r"labstack/echo", "Fiber": r"gofiber/fiber", "GORM": r"gorm\.io", "Actix": r"\bactix-web\b",
    "Axum": r"\baxum\b", "ASP.NET Core": r"Microsoft\.(?:NET\.Sdk\.Web|AspNetCore)", "Entity Framework": r"EntityFramework",
    "LangChain": r"\blangchain", "OpenAI SDK": r"\bopenai\b", "Anthropic SDK": r"\banthropic\b|@anthropic-ai/sdk",
    "MCP SDK": r"modelcontextprotocol|\bmcp\b",
}
_FRAMEWORK_RE = {name: re.compile(pattern, re.IGNORECASE) for name, pattern in _FRAMEWORKS.items()}

ENTRY = re.compile(
    r"@\w+\.(?:route|get|post|put|patch|delete|websocket)\("
    r"|(?P<js>\b(?:app|router|api|server)\.(?:get|post|put|patch|delete|all)\()"
    r"|@(?:Get|Post|Put|Patch|Delete|Request)Mapping\b|@(?:Get|Post|Put|Patch|Delete)\(|\[Http(?:Get|Post|Put|Patch|Delete)"
    r"|\.Map(?:Get|Post|Put|Delete)\(|\bRoute::(?:get|post|put|patch|delete|resource)\(|\bHandleFunc\("
    r"|\b(?:r|e|g|mux|router)\.(?:GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Delete)\(|\bpath\(\s*[\"']|\bre_path\("
    r"|#\[(?:get|post|put|patch|delete)\(|\.route\(\s*\"/"
    r"|^export\s+(?:async\s+)?(?:function|const)\s+(?:GET|POST|PUT|PATCH|DELETE)\b|^[ \t]*[\"']use server[\"']"
    r"|\bipcMain\.(?:on|handle)\(|@(?:Query|Mutation|Subscription)\(|@\w*\.tool\(|\bdef lambda_handler\b",
    re.MULTILINE,
)
_RAILS = re.compile(r"^[ \t]*(?:get|post|put|patch|delete|resources?|match|root)\s+[\"':][\w/]", re.MULTILINE)
_ACTION = re.compile(r"^export\s+(?:default\s+)?(?:async\s+function|const\s+\w+\s*=\s*async)\b", re.MULTILINE)
_GIVEN = re.compile(r"(?<![\w.])(?:[A-Za-z_]\w*\.)*([A-Za-z_]\w*)\b(?!\s*[.(=])")  # a function passed by name: views.detail
_CALLED = re.compile(r"\b([A-Za-z_]\w*)\s*\(|@(?:\w+\.)*(\w+)")
# `api.get("/x")` is a route in a server and a request in a web page.
_JS_SERVER = re.compile(r"[\"'](?:express|fastify|koa|hono|restify|polka|elysia|itty-router|@koa/router|koa-router)\b")


def entry_points(info: FileInfo, text: str) -> list[Step]:
    """Where requests, messages and calls from outside come in, with the line that says so."""
    if info.kind != "source" or info.lang not in CODE_LANGS:
        return []
    rows = text.split("\n")
    found: dict[int, str] = {}
    for match in (_RAILS if info.path.endswith("routes.rb") else ENTRY).finditer(text):
        line = text.count("\n", 0, match.end())
        code = rows[line].strip()
        if code.startswith(("//", "#", "*")) and not code.startswith("#["):
            continue
        if match.re is ENTRY and match["js"] and info.lang in ("javascript", "typescript") and not _JS_SERVER.search(text):
            continue
        if "use server" in code:
            if line < 5:  # the whole file: every exported function can be called from outside
                found.update({text.count("\n", 0, m.start()): "" for m in _ACTION.finditer(text)})
                continue
        elif "Mapping" in code and _names_a_class(rows, line):
            continue
        found[line] = code
    return [Step(info.path, line + 1, one_line(code or rows[line], 120)) for line, code in sorted(found.items())]


def _names_a_class(rows: list[str], line: int) -> bool:
    """Whether an annotation belongs to a class, and so is only the prefix of its routes."""
    following = next((r for r in rows[line + 1:line + 8] if r.strip() and not r.strip().startswith("@")), "")
    return bool(re.search(r"\bclass\b", following))


def _closing_line(rows: list[str], line: int) -> int:
    """The last line of a call that starts at ``line``, by its indentation."""
    def margin(row: str) -> int:
        return len(row) - len(row.lstrip())

    first = rows[line - 1]
    if all(first.count(a) <= first.count(b) for a, b in ("()", "{}", "[]")):
        return line
    return next((n for n in range(line + 1, len(rows) + 1) if rows[n - 1].strip() and margin(rows[n - 1]) <= margin(first)),
                len(rows))


def reach(entries: list[Step], inventory: Inventory, symbols: Iterable[Symbol]) -> dict[str, dict[str, list[Span]]]:
    """The code behind each entry point: its handler, and the functions of the project that the handler calls."""
    by_file: dict[str, list[Symbol]] = defaultdict(list)
    by_name: dict[str, list[Symbol]] = defaultdict(list)
    for symbol in symbols:
        by_file[symbol.file].append(symbol)
        by_name[symbol.name].append(symbol)

    def named(names: Iterable[str]) -> list[Span]:
        """Where these are defined, as far as a name has only one meaning in the project."""
        return [(s.file, s.start, s.end) for n in sorted(set(names)) if len(by_name.get(n, ())) == 1 for s in by_name[n]]

    @cache
    def rows(path: str) -> list[str]:
        return inventory.text(path).split("\n")

    found = {}
    for entry, following in zip(entries, [*entries[1:], None], strict=False):
        near = by_file.get(entry.file, [])
        first = rows(entry.file)[entry.line - 1]
        below = 8 if first.lstrip().startswith(("@", "[", "#[")) else 0  # an annotation stands above its function
        starts = [s for s in near if entry.line <= s.start <= entry.line + below]
        if starts:  # the outermost function of the first line where one starts, not a helper inside it
            top = min(s.start for s in starts)
            ends = [max(s.end for s in starts if s.start == top)]
        elif below:  # an annotation on something the outline does not know
            ends = [entry.line + 60, *(s.start - 1 for s in near if s.start > entry.line)]
        else:  # the handler has no name of its own: it is written inside the call
            ends = [_closing_line(rows(entry.file), entry.line)]
        if following and following.file == entry.file:
            ends.append(max(entry.line, following.line - 1))
        last = min(ends)
        own = [(entry.file, entry.line, last), *named(_GIVEN.findall(re.sub(r"([\"'`]).*?\1", "", first)))]
        code = "\n".join("\n".join(rows(path)[start - 1:end]) for path, start, end in own)
        calls = named(name for pair in _CALLED.findall(code) for name in pair if name)
        found[f"{entry.file}:{entry.line}"] = {"own": own, "calls": [span for span in calls if span not in own]}
    return found


def brief(inventory: Inventory) -> dict[str, Any]:
    """Languages, frameworks, size and layout, as plain data for the run record."""
    manifests = "\n".join(inventory.text(p) for p, f in inventory.files.items() if f.kind == "manifest" and f.size < 400_000)
    areas: Counter = Counter()
    entries = 0
    for info in inventory.files.values():
        if info.kind in ("source", "infra", "ci"):
            parts = info.path.split("/")
            areas["/".join(parts[:2]) if len(parts) > 2 else parts[0] if len(parts) > 1 else "."] += info.lines
            entries += len(entry_points(info, inventory.text(info.path)))
    return {
        "files": len(inventory.files),
        "lines": inventory.lines,
        "languages": inventory.languages[:8],
        "frameworks": [name for name, rx in _FRAMEWORK_RE.items() if rx.search(manifests)],
        "entry_points": entries,
        "areas": areas.most_common(12),
    }


def render(data: dict[str, Any]) -> str:
    """The brief as two or three lines of text."""
    languages = ", ".join(f"{name} {lines:,}" for name, lines in data["languages"][:5]) or "no code"
    lines = [f"Project: {plural(data['files'], 'file')}; lines by language: {languages}."]
    if data["frameworks"]:
        lines.append(f"Uses: {', '.join(data['frameworks'][:12])}.")
    if data["entry_points"]:
        lines.append(f"About {plural(data['entry_points'], 'entry point')} (routes, handlers, actions).")
    if len(data["areas"]) > 1:
        lines.append("Largest areas: " + ", ".join(f"{name} ({count:,})" for name, count in data["areas"][:8]) + ".")
    return "\n".join(lines)
