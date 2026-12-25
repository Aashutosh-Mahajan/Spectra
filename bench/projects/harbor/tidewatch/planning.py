"""Coordinator handover sheets and guide assignments."""

from collections import defaultdict
from dataclasses import dataclass

from flask import Blueprint, abort, request

from .census import Window, dashboard
from .context import coordinator, phrase, today, workspace
from .model import Sailing

routes = Blueprint("planning", __name__, url_prefix="/planning")


@dataclass(frozen=True)
class Departure:
    trip: Sailing
    passengers: tuple[str, ...]
    payments: int

    @property
    def openings(self):
        return self.trip.seats - len(self.passengers)

    def as_dict(self):
        return {
            "sailing": self.trip.number,
            "station": self.trip.station,
            "day": self.trip.day.isoformat(),
            "guide": self.trip.guide,
            "seats": self.trip.seats,
            "passengers": self.passengers,
            "vacancies": self.openings,
            "paid": self.payments,
        }


def departure_sheet(office, day):
    rows = []
    with office.lock:
        for trip in office.sailings.values():
            if trip.day < day:
                continue
            seats = office.for_sailing(trip.number)
            passengers = tuple(
                sorted(office.observers[seat.holder].name for seat in seats)
            )
            payments = sum(seat.charge for seat in seats)
            rows.append(Departure(trip, passengers, payments))
    return sorted(rows, key=lambda row: (row.trip.day, row.trip.station))


def guide_loads(departures):
    guides = defaultdict(list)
    for row in departures:
        guides[row.trip.guide].append(row)
    result = []
    for name, assignments in sorted(guides.items()):
        days = {row.trip.day for row in assignments}
        passengers = sum(len(row.passengers) for row in assignments)
        result.append(
            {
                "guide": name,
                "days": len(days),
                "sailings": len(assignments),
                "passengers": passengers,
                "next_station": assignments[0].trip.station,
            }
        )
    return result


def station_loads(departures):
    stations = defaultdict(list)
    for row in departures:
        stations[row.trip.station].append(row)
    result = []
    for station, rows in sorted(stations.items()):
        result.append(
            {
                "station": station,
                "capacity": sum(row.trip.seats for row in rows),
                "vacancies": sum(row.openings for row in rows),
                "receipts": sum(row.payments for row in rows),
                "sailings": [row.trip.number for row in rows],
            }
        )
    return result


@routes.get("/departures")
@coordinator
def departures():
    rows = departure_sheet(workspace().office, today())
    return {
        "as_of": today().isoformat(),
        "departures": [row.as_dict() for row in rows],
        "guides": guide_loads(rows),
        "stations": station_loads(rows),
    }


@routes.get("/census")
def census():
    windows = {"week": 7, "fortnight": 14, "month": 30}
    window = request.args.get("window", "week")
    if window not in windows:
        abort(400, "Choose week, fortnight or month")
    zone = None
    if "zone" in request.args:
        zone = phrase(request.args, "zone", 60)
    period = Window(today(), windows[window])
    return dashboard(workspace().office, period, zone)
