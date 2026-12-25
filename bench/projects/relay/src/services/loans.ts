import { DeskError, need } from "../http.js";
import type { Branch, Loan, Member } from "../model.js";
import type { DeskState } from "../state.js";

type Selector = Record<string, unknown>;

function matches(loan: Loan, criteria: Selector) {
  return Object.entries(criteria).every(([key, value]) => {
    const column = loan[key as keyof Loan];
    if (typeof value === "object" && value !== null && "anyOf" in value) {
      return Array.isArray(value.anyOf) && value.anyOf.includes(column);
    }
    return column === value;
  });
}

export function history(db: DeskState, member: Member, filters: Selector) {
  const query = { owner: member.id, ...filters };
  return Array.from(db.loans.values())
    .filter(loan => matches(loan, query))
    .sort((a, b) => b.created - a.created)
    .map(({ id, created, charge, stage, lines }) => ({
      id, created, charge, stage, lines,
    }));
}

export function balances(db: DeskState, member: Member, stage: string) {
  const query = { stage, owner: member.id };
  const results = [];
  for (const loan of db.loans.values()) {
    if (matches(loan, query)) {
      results.push({ loan: loan.id, due: loan.lostFee });
    }
  }
  return results;
}

export function shippingLabel(db: DeskState, id: string) {
  const loan = need(db.loans.get(id));
  const member = need(db.members.get(loan.owner));
  return {
    name: member.name,
    email: member.email,
    destination: loan.deliveryAddress,
    notes: loan.instructions,
  };
}

export function memberReceipt(db: DeskState, id: string, member: Member) {
  const loan = need(db.loans.get(id));
  if (loan.owner !== member.id) throw new DeskError(404, "No receipt");
  return {
    issued: loan.created,
    contact: member.email,
    items: loan.lines,
    total: loan.charge,
    remaining: loan.lostFee,
  };
}

export function waiveLoss(db: DeskState, site: Branch, id: string, reason: string) {
  const loan = need(db.loans.get(id));
  if (loan.branch !== site) throw new DeskError(404, "Unknown loan");
  const member = need(db.members.get(loan.owner));
  const amount = loan.lostFee;
  if (amount === 0) throw new DeskError(409, "Already settled");
  loan.lostFee = 0;
  db.ledger.push({
    loan: id,
    branch: site,
    email: member.email,
    change: amount,
    reason,
    timestamp: db.now(),
  });
  db.notify(member, "billing", "Fee cleared for " + id);
  return { waived: amount };
}

export function branchLedger(db: DeskState, site: Branch) {
  const entries = db.ledger.filter(row => row.branch === site);
  const net = entries.reduce((total, row) => total + row.change, 0);
  return { site, net, entries };
}
