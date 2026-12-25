"""Local session, initialized once per console window."""

from dataclasses import dataclass
from datetime import date, timedelta

from .adapters import Cabinet, Courier, Shelf
from .guide import FieldGuide
from .model import Notebook, Observer, Office, Sailing, Survey


@dataclass
class FieldSession:
    office: Office
    calendar: date
    guide: FieldGuide
    cabinet: Cabinet
    courier: Courier
    shelf: Shelf


def load_session():
    office = Office()
    calendar = date(2026, 5, 12)
    for badge, name, region, role in [
        ("m17", "Ellis", "Sandbar", "volunteer"),
        ("k22", "Jo", "Old Pier", "volunteer"),
        ("a06", "Ana", "Sandbar", "coordinator"),
    ]:
        office.register(Observer(badge, name, region, role), allowance=24)

    for number, station, seats, fare, offset, guide in [
        ("east", "Beacon", 3, 8, 1, "Min"),
        ("inlet", "Mill Creek", 2, 6, 2, "Val"),
        ("point", "Beacon", 4, 8, 5, "Min"),
        ("rock", "Gull Spit", 1, 12, 7, "Ash"),
    ]:
        day = calendar + timedelta(days=offset)
        office.sailings[number] = Sailing(number, station, seats, fare, day, guide)

    office.notebooks["kelp"] = Notebook(
        "kelp", "m17", "Kelp line", "Check the eastern marker before high tide."
    )
    office.notebooks["gauge"] = Notebook(
        "gauge", "k22", "Gauge inspection", "Collect keys from the harbor office."
    )
    office.surveys["may-west"] = Survey(
        "may-west", "k22", "Old Pier", calendar, "sandpiper", 4, "Recount due"
    )
    office.surveys["may-east"] = Survey(
        "may-east", "m17", "Sandbar", calendar, "egret", 2, "Low tide", True
    )

    cabinet = Cabinet()
    cabinet.write("m17", "transect.txt", b"From the jetty to the north buoy.")
    cabinet.write("k22", "rota.txt", b"Jo and Val at the west gate.")
    return FieldSession(
        office, calendar, FieldGuide(), cabinet, Courier(), Shelf()
    )
