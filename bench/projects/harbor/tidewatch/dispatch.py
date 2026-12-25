"""Field cabinet, partner posts, and the packet outbox."""

import re

from flask import Blueprint, Response, abort, request

from .context import actor, coordinator, payload, phrase, workspace
from .transfer import send_bulletin, store_packet, submit_chart, submit_digest

routes = Blueprint("dispatch", __name__, url_prefix="/desk")


def document_name(data):
    filename = phrase(data, "name", 80)
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _-]*\.txt", filename) is None:
        abort(400, "Use a short text filename")
    return filename


def retrieve(name):
    contents = workspace().cabinet.read(actor().badge, name)
    if contents is None:
        abort(404)
    return contents


def receipt(action, *args):
    try:
        serial = action(workspace().courier, *args)
    except ConnectionError:
        abort(503, "Courier unavailable")
    return {"receipt": serial}, 201


def listing(parcels):
    return [
        {
            "number": parcel.number,
            "filename": parcel.filename,
            "size": len(parcel.body),
        }
        for parcel in parcels
    ]


@routes.get("/documents")
def documents():
    return {"documents": workspace().cabinet.names(actor().badge)}


@routes.post("/documents")
def save():
    data = payload()
    name = document_name(data)
    text = phrase(data, "text", 32000)
    workspace().cabinet.write(actor().badge, name, text.encode("utf-8"))
    return {"name": name}, 201


@routes.get("/preview")
def preview():
    name = phrase(request.args, "name", 80)
    return Response(retrieve(name), mimetype="text/plain")


@routes.post("/charts")
def charts():
    data = payload()
    address = phrase(data, "destination", 200)
    body = retrieve(document_name(data))
    return receipt(submit_chart, address, body)


@routes.post("/digest")
def digest():
    data = payload()
    address = phrase(data, "destination", 200)
    body = retrieve(document_name(data))
    return receipt(submit_digest, address, body)


@routes.post("/bulletin")
@coordinator
def post_bulletin():
    summary = phrase(payload(), "summary", 500)
    return receipt(send_bulletin, summary.encode("utf-8"))


@routes.post("/packets")
def queue():
    data = payload()
    name = document_name(data)
    text = phrase(data, "text", 32000)
    parcel = workspace().office.queue(actor().badge, name, text.encode("utf-8"))
    return {"number": parcel.number}, 201


@routes.get("/packets")
def queued():
    office = workspace().office
    with office.lock:
        mine = [
            item
            for item in office.parcels.values()
            if item.owner == actor().badge
        ]
    return {"packets": listing(mine)}


@routes.get("/packets/<number>")
def proof(number):
    office = workspace().office
    with office.lock:
        parcel = office.parcels.get(number)
        if parcel is None or parcel.owner != actor().badge:
            abort(404)
    return Response(parcel.body, mimetype="text/plain")


@routes.post("/packets/<number>/archive")
def archive(number):
    session = workspace()
    filename = store_packet(session.office, session.shelf, number, actor().badge)
    return {"stored": filename}


@routes.get("/archive")
def archive_index():
    shelf = workspace().shelf
    return {"archived": listing(shelf.collect(actor().badge))}


@routes.get("/archive/<number>")
def archived(number):
    for parcel in workspace().shelf.collect(actor().badge):
        if parcel.number == number:
            return Response(parcel.body, mimetype="text/plain")
    abort(404)
