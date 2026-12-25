"""Desktop substitutes for storage and delivery. All state is per session."""

import posixpath
from dataclasses import dataclass
from threading import RLock


class Cabinet:
    def __init__(self):
        self.entries = {}
        self.lock = RLock()

    def _address(self, owner, name):
        return posixpath.normpath(posixpath.join("/field", owner, name))

    def write(self, owner, name, body):
        address = self._address(owner, name)
        with self.lock:
            self.entries[address] = body

    def read(self, owner, name):
        address = self._address(owner, name)
        with self.lock:
            return self.entries.get(address)

    def names(self, owner):
        directory = self._address(owner, "")
        with self.lock:
            return sorted(
                posixpath.basename(path)
                for path in self.entries
                if posixpath.dirname(path) == directory
            )


@dataclass(frozen=True)
class Delivery:
    destination: str
    body: bytes
    authenticated: bool


class Courier:
    def __init__(self):
        self.lock = RLock()
        self.deliveries = []
        self.online = True

    def send(self, destination, body, token=None):
        with self.lock:
            if not self.online:
                raise ConnectionError("The packet boat is offline")
            self.deliveries.append(
                Delivery(destination, bytes(body), token is not None)
            )
            return len(self.deliveries)


class Shelf:
    """A numbered store for packets from the export queue."""

    def __init__(self):
        self.lock = RLock()
        self.items = {}
        self.limit = 16

    def deposit(self, packet):
        with self.lock:
            if len(self.items) >= self.limit:
                raise OSError("No room in the archive")
            self.items[packet.number] = packet

    def collect(self, owner):
        with self.lock:
            return [
                item
                for item in self.items.values()
                if item.owner == owner
            ]
