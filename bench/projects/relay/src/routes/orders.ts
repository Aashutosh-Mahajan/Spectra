import { Router } from "express";
import { current, field, object } from "../http.js";
import { pack, quote, readBasket } from "../services/baskets.js";
import { bookCounter, cancelHold, releaseExpired, reserve } from "../services/bookings.js";
import type { DeskState } from "../state.js";
import type { DeskVolume, TicketPrinter } from "../stations.js";

export function orderRoutes(db: DeskState, volume: DeskVolume, printer: TicketPrinter) {
  const router = Router();

  router.post("/quotes", (req, res) => {
    releaseExpired(db);
    const lines = readBasket(object(req.body).lines);
    const charge = quote(db, current(res), lines);
    res.json({ lines, charge, remaining: current(res).credits - charge });
  });

  router.post("/orders", (req, res) => {
    releaseExpired(db);
    const body = object(req.body);
    const lines = readBasket(body.lines);
    const address = field(body.address, 180);
    const instructions = body.notes ? field(body.notes, 180) : "";
    const member = current(res);
    const loan = pack(db, member, lines, address, instructions);
    const summary = lines.map(line => line.sku + " x " + line.units);
    volume.record(member.id, loan.id, [member.name, address, ...summary].join("\n"));
    res.status(201).json({ loan: loan.id, charge: loan.charge });
  });

  router.get("/me/holds", (_req, res) => {
    releaseExpired(db);
    const owner = current(res).id;
    const holds = Array.from(db.holds.values())
      .filter(entry => entry.owner === owner)
      .sort((a, b) => a.expires - b.expires);
    res.json({ holds });
  });

  router.post("/me/holds", async (req, res) => {
    const sku = field(object(req.body).sku);
    const hold = await reserve(db, printer, current(res), sku);
    res.status(201).json(hold);
  });

  router.delete("/me/holds", (req, res) => {
    cancelHold(db, current(res), field(req.query.ticket));
    res.sendStatus(204);
  });

  router.post("/me/appointments", async (req, res) => {
    const slot = field(object(req.body).slot, 5);
    const booking = await bookCounter(db, printer, current(res), slot);
    res.status(201).json(booking);
  });

  return router;
}
