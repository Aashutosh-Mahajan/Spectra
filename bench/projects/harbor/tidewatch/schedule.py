"""Dock timetable and personal tickets."""

from flask import Blueprint, abort

from .booking import available, cancel, fare_for, reserve
from .context import actor, coordinator, today, workspace

routes = Blueprint("schedule", __name__, url_prefix="/dock")


def describe(sailing, observer):
    return {
        "number": sailing.number,
        "station": sailing.station,
        "guide": sailing.guide,
        "date": sailing.day.isoformat(),
        "remaining": available(workspace().office, sailing),
        "credits": fare_for(sailing, observer),
    }


@routes.get("")
def board():
    observer = actor()
    office = workspace().office
    with office.lock:
        upcoming = [
            describe(item, observer)
            for item in office.sailings.values()
            if item.day > today()
        ]
    return {"trips": sorted(upcoming, key=lambda row: row["date"])}


@routes.get("/passes")
def passes():
    office = workspace().office
    with office.lock:
        tickets = [
            {
                "number": seat.number,
                "sailing": seat.sailing,
                "paid": seat.charge,
            }
            for seat in office.reservations.values()
            if seat.holder == actor().badge
        ]
        balance = office.balances[actor().badge]
    return {"tickets": tickets, "balance": balance}


@routes.post("/<number>/passes")
def book(number):
    office = workspace().office
    sailing = office.sailings.get(number)
    if sailing is None:
        abort(404)
    if sailing.day <= today():
        abort(409, "Boarding closed")
    ticket = reserve(office, sailing, actor())
    return {"number": ticket.number, "paid": ticket.charge}, 201


@routes.delete("/passes/<number>")
def release(number):
    balance = cancel(workspace().office, number, actor())
    return {"balance": balance}


@routes.get("/<number>/crew")
@coordinator
def manifest(number):
    office = workspace().office
    with office.lock:
        if number not in office.sailings:
            abort(404)
        passengers = office.for_sailing(number)
        crew = [office.observers[seat.holder].name for seat in passengers]
    return {"crew": sorted(crew)}
