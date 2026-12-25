"""Records shared by the field office and the dock schedule."""

from dataclasses import dataclass, field
from datetime import date
from threading import RLock
from uuid import uuid4


def issue_number() -> str:
    return uuid4().hex


@dataclass(frozen=True)
class Observer:
    badge: str
    name: str
    region: str
    role: str


@dataclass(frozen=True)
class Survey:
    number: str
    observer: str
    zone: str
    day: date
    species: str
    count: int
    notes: str
    published: bool = False

    def summary(self):
        return {
            "number": self.number,
            "zone": self.zone,
            "day": self.day.isoformat(),
            "species": self.species,
            "count": self.count,
        }

    def detail(self):
        return dict(
            self.summary(),
            notes=self.notes,
            published=self.published,
            observer=self.observer,
        )


@dataclass(frozen=True)
class Notebook:
    number: str
    owner: str
    title: str
    contents: str

    def heading(self):
        return {"number": self.number, "title": self.title}


@dataclass(frozen=True)
class Sailing:
    number: str
    station: str
    seats: int
    fare: int
    day: date
    guide: str


@dataclass(frozen=True)
class Reservation:
    number: str
    sailing: str
    holder: str
    charge: int


@dataclass(frozen=True)
class Parcel:
    number: str
    owner: str
    filename: str
    body: bytes


@dataclass
class Office:
    observers: dict[str, Observer] = field(default_factory=dict)
    surveys: dict[str, Survey] = field(default_factory=dict)
    notebooks: dict[str, Notebook] = field(default_factory=dict)
    sailings: dict[str, Sailing] = field(default_factory=dict)
    reservations: dict[str, Reservation] = field(default_factory=dict)
    balances: dict[str, int] = field(default_factory=dict)
    parcels: dict[str, Parcel] = field(default_factory=dict)
    lock: RLock = field(default_factory=RLock)

    def register(self, observer: Observer, allowance: int):
        with self.lock:
            if observer.badge in self.observers:
                raise ValueError("Badge already registered")
            self.observers[observer.badge] = observer
            self.balances[observer.badge] = allowance

    def for_sailing(self, number):
        with self.lock:
            return [
                seat
                for seat in self.reservations.values()
                if seat.sailing == number
            ]

    def queue(self, owner, filename, body):
        parcel = Parcel(issue_number(), owner, filename, body)
        with self.lock:
            self.parcels[parcel.number] = parcel
        return parcel
