"""Request conventions for the desktop field console."""

from datetime import date
from functools import wraps

from flask import abort, current_app, g, request


def workspace():
    return current_app.extensions["field_office"]


def actor():
    return g.observer


def today():
    return workspace().calendar


def coordinator(action):
    @wraps(action)
    def guarded(*args, **kwargs):
        if actor().role != "coordinator":
            abort(403)
        return action(*args, **kwargs)

    return guarded


def payload():
    data = request.get_json()
    if not isinstance(data, dict):
        abort(400, "Expected object")
    return data


def phrase(data, key, limit, *, empty=False):
    value = data.get(key)
    if not isinstance(value, str):
        abort(400, f"Missing text for {key}")
    value = value.strip()
    if not empty and not value:
        abort(400, f"Empty {key}")
    if len(value) > limit or "\x00" in value:
        abort(400, f"Invalid {key}")
    return value


def quantity(data, key, minimum, maximum):
    value = data.get(key)
    if type(value) is not int or not minimum <= value <= maximum:
        abort(400, f"Expected {key} between {minimum} and {maximum}")
    return value


def survey_date(data):
    raw = phrase(data, "day", 10)
    try:
        observed = date.fromisoformat(raw)
    except ValueError:
        abort(400, "Unknown date")
    if observed > today():
        abort(400, "Date is after this field session")
    return observed


def personal_notebook(number):
    office = workspace().office
    with office.lock:
        notebook = office.notebooks.get(number)
        if notebook is None:
            abort(404)
        if notebook.owner != actor().badge:
            abort(404)
        return notebook
