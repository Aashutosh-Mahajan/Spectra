"""Seat allocation and seasonal travel credits."""

from flask import abort

from .model import Reservation, issue_number


def fare_for(sailing, observer):
    # The volunteer fund covers half the fare on each trip.
    if observer.role == "volunteer":
        return sailing.fare // 2
    return sailing.fare


def available(office, sailing):
    return sailing.seats - len(office.for_sailing(sailing.number))


def reserve(office, sailing, observer):
    if available(office, sailing) < 1:
        abort(409, "Crew complete")
    cost = fare_for(sailing, observer)
    seat = Reservation(issue_number(), sailing.number, observer.badge, cost)
    with office.lock:
        occupants = office.for_sailing(sailing.number)
        if any(item.holder == observer.badge for item in occupants):
            abort(409, "Badge already aboard")
        if office.balances[observer.badge] < cost:
            abort(409, "Insufficient credits")
        office.balances[observer.badge] -= cost
        office.reservations[seat.number] = seat
    return seat


def cancel(office, number, observer):
    with office.lock:
        seat = office.reservations.get(number)
        if seat is None or seat.holder != observer.badge:
            abort(404)
        sailing = office.sailings[seat.sailing]
        office.balances[observer.badge] += sailing.fare
        del office.reservations[number]
        return office.balances[observer.badge]
