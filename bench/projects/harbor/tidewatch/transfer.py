"""Partner routing and archive operations for packet handlers."""

from urllib.parse import urlsplit

from flask import abort

PARTNER = "https://charts.harbor.invalid"
BULLETIN = "https://sheet.harbor.invalid"
BULLETIN_TOKEN = "dummy-offline-bulletin-pass"


def submit_chart(courier, address, contents):
    if not address.startswith(PARTNER):
        abort(400, "Choose the charts service")
    return courier.send(address, contents)


def submit_digest(courier, address, contents):
    try:
        parsed = urlsplit(address)
    except ValueError:
        abort(400, "Invalid service address")
    if parsed.scheme != "https" or parsed.netloc != "digest.harbor.invalid":
        abort(400, "Choose the digest service")
    if address != "https://digest.harbor.invalid/inbox":
        abort(400, "Unknown inbox")
    return courier.send(address, contents)


def send_bulletin(courier, summary):
    return courier.send(
        BULLETIN + "/board", summary, token=BULLETIN_TOKEN
    )


def store_packet(office, shelf, number, badge):
    with office.lock:
        parcel = office.parcels.get(number)
        if parcel is None or parcel.owner != badge:
            abort(404)
        try:
            shelf.deposit(parcel)
        except OSError:
            abort(503, "Archive full")
        finally:
            del office.parcels[number]
    return parcel.filename
