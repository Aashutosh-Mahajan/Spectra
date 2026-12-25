"""Private field notebooks."""

from dataclasses import replace

from flask import Blueprint, abort

from .context import actor, payload, personal_notebook, phrase, workspace
from .model import Notebook, issue_number

routes = Blueprint("journals", __name__, url_prefix="/journals")


@routes.get("")
def headings():
    office = workspace().office
    with office.lock:
        items = [
            book.heading()
            for book in office.notebooks.values()
            if book.owner == actor().badge
        ]
    return {"journals": sorted(items, key=lambda item: item["title"])}


@routes.post("")
def create():
    data = payload()
    notebook = Notebook(
        issue_number(),
        actor().badge,
        phrase(data, "title", 80),
        phrase(data, "contents", 16384, empty=True),
    )
    office = workspace().office
    with office.lock:
        office.notebooks[notebook.number] = notebook
    return notebook.heading(), 201


@routes.get("/<number>")
def read(number):
    notebook = personal_notebook(number)
    return dict(notebook.heading(), contents=notebook.contents)


@routes.put("/<number>")
def revise(number):
    data = payload()
    title = phrase(data, "title", 80)
    contents = phrase(data, "contents", 16384, empty=True)
    office = workspace().office
    with office.lock:
        current = office.notebooks.get(number)
        if current is None or current.owner != actor().badge:
            abort(404)
        updated = replace(current, title=title, contents=contents)
        office.notebooks[number] = updated
    return updated.heading()
