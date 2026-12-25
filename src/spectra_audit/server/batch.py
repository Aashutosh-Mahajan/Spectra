"""Tools that take several of the same thing in one call.

An agent sends its whole conversation again with every call, so eight findings in
eight calls cost several times what they cost in one.
"""

from __future__ import annotations

import inspect
from collections.abc import Callable
from typing import Annotated, Any

from pydantic import BaseModel, Field, WithJsonSchema, create_model

from spectra_audit.server.desk import Refusal

MOST = 25  # in one call


def several(fn: Callable[..., str], field: str, about: str, one: Callable[[dict[str, Any]], str]) -> Callable[..., str]:
    """A tool that takes a list of what ``fn`` takes and answers for each. A refused one does not stop the others."""
    shown = inspect.signature(fn, eval_str=True).parameters
    item = create_model(field.capitalize(), **{
        name: (p.annotation, ... if p.default is p.empty else p.default) for name, p in shown.items() if name != "unit"})
    schema = item.model_json_schema()
    for part in schema["properties"].values():
        part.pop("title", None)
    schema.pop("title", None)
    # Written out in place: some clients cannot follow references inside a tool's schema.
    kind = Annotated[list[item], Field(min_length=1, max_length=MOST), WithJsonSchema(
        {"type": "array", "minItems": 1, "maxItems": MOST, "description": about, "items": schema})]

    def call(**given: Any) -> str:
        items: list[BaseModel] = given.pop(field)
        said, refused = [], []
        for number, entry in enumerate(items, 1):
            try:
                said.append(f"{number}. {one(entry.model_dump() | given)}")
            except Refusal as exc:
                if len(items) == 1:
                    raise
                refused.append(number)
                said.append(f"{number}. NOT RECORDED: {exc}")
        if len(items) == 1:
            return said[0].removeprefix("1. ")
        if refused:
            which = ", ".join(map(str, refused))
            said.append(f"Correct number {which} and send only {'that one' if len(refused) == 1 else 'those'} again. "
                        "The others are recorded." if len(refused) < len(items) else "Nothing was recorded.")
        if len(refused) == len(items):
            raise Refusal("\n".join(said))
        return "\n".join(said)

    parameters = [inspect.Parameter(field, inspect.Parameter.KEYWORD_ONLY, annotation=kind)]
    if "unit" in shown:
        parameters.append(shown["unit"].replace(kind=inspect.Parameter.KEYWORD_ONLY))
    call.__signature__ = inspect.Signature(parameters, return_annotation=str)  # type: ignore[attr-defined]
    call.__name__, call.__doc__ = fn.__name__, fn.__doc__
    call.__annotations__ = {p.name: p.annotation for p in parameters} | {"return": str}
    return call
