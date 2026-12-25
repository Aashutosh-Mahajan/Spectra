"""Observer drafts and the coordinator's publication desk."""

from dataclasses import replace

from flask import Blueprint, abort

from .context import (
    actor,
    coordinator,
    payload,
    phrase,
    quantity,
    survey_date,
    workspace,
)
from .model import Survey, issue_number

routes = Blueprint("surveys", __name__, url_prefix="/surveys")


@routes.get("")
def public_log():
    office = workspace().office
    with office.lock:
        records = [s.summary() for s in office.surveys.values() if s.published]
    return {"observations": sorted(records, key=lambda s: s["day"], reverse=True)}


@routes.get("/mine")
def personal_log():
    office = workspace().office
    with office.lock:
        records = [
            entry.detail()
            for entry in office.surveys.values()
            if entry.observer == actor().badge
        ]
    return {"observations": records}


@routes.post("")
def submit():
    data = payload()
    species = phrase(data, "species", 32)
    if workspace().guide.by_code(species) is None:
        abort(400, "Unknown card")
    record = Survey(
        number=issue_number(),
        observer=actor().badge,
        zone=actor().region,
        day=survey_date(data),
        species=species,
        count=quantity(data, "count", 1, 5000),
        notes=phrase(data, "notes", 2000, empty=True),
    )
    office = workspace().office
    with office.lock:
        office.surveys[record.number] = record
    return record.detail(), 201


@routes.patch("/<number>/notes")
def update_notes(number):
    notes = phrase(payload(), "notes", 2000, empty=True)
    office = workspace().office
    with office.lock:
        entry = office.surveys.get(number)
        if entry is None:
            abort(404)
        if entry.published:
            abort(409, "Already on the public log")
        office.surveys[number] = replace(entry, notes=notes)
    return {"number": number}


@routes.delete("/<number>")
def discard(number):
    office = workspace().office
    with office.lock:
        entry = office.surveys.get(number)
        if entry is None or entry.observer != actor().badge:
            abort(404)
        if entry.published:
            abort(409, "Already on the public log")
        del office.surveys[number]
    return "", 204


@routes.get("/pending")
@coordinator
def review():
    office = workspace().office
    with office.lock:
        records = [
            entry.detail()
            for entry in office.surveys.values()
            if not entry.published
        ]
    return {"pending": records}


def set_publication(number, published):
    office = workspace().office
    with office.lock:
        current = office.surveys.get(number)
        if current is None:
            abort(404)
        updated = replace(current, published=published)
        office.surveys[number] = updated
    return updated.summary()


@routes.post("/<number>/publish")
def publish(number):
    return set_publication(number, True)


@routes.post("/<number>/withdraw")
@coordinator
def withdraw(number):
    return set_publication(number, False)
