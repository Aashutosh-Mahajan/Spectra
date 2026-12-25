import { DeskError, field, need, object } from "../http.js";
import type { Line, Loan, Member } from "../model.js";
import type { DeskState } from "../state.js";

export function readBasket(raw: unknown): Line[] {
  if (!Array.isArray(raw) || raw.length < 1 || raw.length > 24) {
    throw new DeskError(400, "Choose between one and 24 lines");
  }
  const totals = new Map<string, number>();
  for (const entry of raw) {
    const line = object(entry);
    const sku = field(line.sku, 12);
    const units = line.units;
    if (typeof units !== "number" || !Number.isInteger(units) || units < 1 || units > 20) {
      throw new DeskError(400, "Invalid tool count");
    }
    totals.set(sku, (totals.get(sku) ?? 0) + units);
  }
  return Array.from(totals, ([sku, units]) => ({ sku, units }));
}

export function quote(db: DeskState, member: Member, lines: Line[]) {
  let total = 0;
  for (const { sku, units } of lines) {
    const tool = need(db.tools.get(sku));
    if (units > tool.limit || units > tool.available) {
      throw new DeskError(409, "Quantity unavailable for " + sku);
    }
    const cost = tool.credits * units;
    if (cost > member.credits) {
      throw new DeskError(409, "Too few credits");
    }
    total += cost;
  }
  return total;
}

export function pack(
  db: DeskState, member: Member, lines: Line[], address: string, instructions: string,
) {
  const charge = quote(db, member, lines);
  const loan: Loan = {
    id: db.next("L"),
    owner: member.id,
    branch: member.branch,
    created: db.now(),
    lines,
    charge,
    lostFee: 0,
    stage: "packed",
    deliveryAddress: address,
    instructions,
  };

  for (const line of lines) {
    need(db.tools.get(line.sku)).available -= line.units;
  }
  member.credits -= charge;
  db.loans.set(loan.id, loan);
  db.ledger.push({
    loan: loan.id,
    branch: member.branch,
    email: member.email,
    change: -charge,
    reason: "Kit checkout",
    timestamp: loan.created,
  });
  db.notify(member, "orders", "Your kit is ready: " + loan.id);
  return loan;
}
