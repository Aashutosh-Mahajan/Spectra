"""Field guide browsing and survey rollups."""

from flask import Blueprint, abort, request

from .context import phrase, workspace

routes = Blueprint("catalog", __name__, url_prefix="/guide")


@routes.get("")
def browse():
    order = request.args.get("sort", "alphabet")
    return {"cards": workspace().guide.browse(order)}


@routes.get("/families")
def family_cards():
    name = phrase(request.args, "name", 64)
    return {"cards": workspace().guide.by_family(name)}


@routes.get("/suggest")
def suggest():
    prefix = phrase(request.args, "prefix", 40)
    return {"suggestions": workspace().guide.suggest(prefix)}


@routes.get("/<code>")
def card(code):
    record = workspace().guide.by_code(code)
    if record is None:
        abort(404)
    office = workspace().office
    totals = {}
    with office.lock:
        for survey in office.surveys.values():
            if not survey.published or survey.species != code:
                continue
            totals[survey.zone] = totals.get(survey.zone, 0) + survey.count
    return dict(record, totals=totals)
