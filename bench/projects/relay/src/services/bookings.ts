import { DeskError, need } from "../http.js";
import type { Appointment, Hold, Member } from "../model.js";
import type { DeskState } from "../state.js";
import type { TicketPrinter } from "../stations.js";

const duration = 15 * 60 * 1000;

export function releaseExpired(db: DeskState) {
  const now = db.now();
  for (const hold of db.holds.values()) {
    if (hold.expires > now) continue;
    const tool = need(db.tools.get(hold.sku));
    db.holds.delete(hold.id);
    tool.available += 1;
  }
}

export async function reserve(
  db: DeskState, printer: TicketPrinter, member: Member, sku: string,
) {
  releaseExpired(db);
  const tool = need(db.tools.get(sku));
  if (tool.available < 1) throw new DeskError(409, "All copies reserved");
  for (const hold of db.holds.values()) {
    if (hold.owner === member.id && hold.sku === sku) {
      throw new DeskError(409, "Reservation exists");
    }
  }
  const id = await printer.issue(member.branch, "hold");
  const hold: Hold = { owner: member.id, id, sku, expires: db.now() + duration };
  tool.available -= 1;
  db.holds.set(id, hold);
  return hold;
}

export function cancelHold(db: DeskState, member: Member, id: string) {
  const hold = need(db.holds.get(id));
  if (hold.owner !== member.id) throw new DeskError(404, "Unknown reservation");
  const tool = need(db.tools.get(hold.sku));
  db.holds.delete(id);
  tool.available += 1;
}

const times = new Set(["09:30", "10:30", "11:30", "13:30", "14:30"]);

export async function bookCounter(
  db: DeskState, printer: TicketPrinter, member: Member, slot: string,
) {
  if (!times.has(slot)) throw new DeskError(400, "Outside pickup hours");
  const key = member.branch + "/" + slot;
  if (db.appointments.has(key)) throw new DeskError(409, "Slot taken");
  const booking: Appointment = {
    slot, owner: member.id, branch: member.branch, ticket: "",
  };
  db.appointments.set(key, booking);
  try {
    booking.ticket = await printer.issue(member.branch, "pickup");
    return booking;
  } catch (error) {
    db.appointments.delete(key);
    throw error;
  }
}
