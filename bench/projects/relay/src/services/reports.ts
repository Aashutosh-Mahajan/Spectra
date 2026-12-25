import type { Branch, Loan } from "../model.js";
import type { DeskState } from "../state.js";
import { need } from "../http.js";

export interface Period {
  from: number;
  until: number;
}

interface MemberSummary {
  member: string;
  email: string;
  credits: number;
  outstanding: number;
  activeLoans: number;
  lastLoan: number | null;
}

export function accounts(db: DeskState, site: Branch) {
  const summaries = new Map<string, MemberSummary>();
  for (const member of db.members.values()) {
    if (member.branch !== site) continue;
    summaries.set(member.id, {
      member: member.name,
      email: member.email,
      credits: member.credits,
      outstanding: 0,
      activeLoans: 0,
      lastLoan: null,
    });
  }

  for (const loan of db.loans.values()) {
    if (loan.branch !== site) continue;
    const row = need(summaries.get(loan.owner));
    row.outstanding += loan.lostFee;
    if (loan.stage !== "closed") row.activeLoans++;
    if (row.lastLoan === null || row.lastLoan < loan.created) {
      row.lastLoan = loan.created;
    }
  }

  return Array.from(summaries.values()).sort((a, b) =>
    b.outstanding - a.outstanding || a.member.localeCompare(b.member),
  );
}

interface StockRow {
  sku: string;
  title: string;
  available: number;
  held: number;
  packed: number;
  collected: number;
  total: number;
}

export function stocktake(db: DeskState) {
  const rows = new Map<string, StockRow>();
  for (const tool of db.tools.values()) {
    rows.set(tool.sku, {
      sku: tool.sku,
      title: tool.title,
      available: tool.available,
      held: 0,
      packed: 0,
      collected: 0,
      total: tool.available,
    });
  }
  for (const hold of db.holds.values()) {
    const row = need(rows.get(hold.sku));
    row.held++;
    row.total++;
  }
  for (const loan of db.loans.values()) {
    if (loan.stage === "closed") continue;
    for (const line of loan.lines) {
      const row = need(rows.get(line.sku));
      row[loan.stage] += line.units;
      row.total += line.units;
    }
  }
  return Array.from(rows.values()).sort((a, b) =>
    a.available - b.available || a.title.localeCompare(b.title),
  );
}

interface DailyRow {
  date: string;
  kits: number;
  units: number;
  charges: number;
  closed: number;
}

function countLoan(row: DailyRow, loan: Loan) {
  row.kits++;
  row.charges += loan.charge;
  if (loan.stage === "closed") row.closed++;
  for (const line of loan.lines) row.units += line.units;
}

export function circulation(db: DeskState, site: Branch, range: Period) {
  const rows = new Map<string, DailyRow>();
  const borrowers = new Set<string>();
  for (const loan of db.loans.values()) {
    if (loan.branch !== site) continue;
    if (loan.created < range.from || loan.created >= range.until) continue;
    const date = new Date(loan.created).toISOString().slice(0, 10);
    const row = rows.get(date) ?? {
      date, kits: 0, units: 0, charges: 0, closed: 0,
    };
    countLoan(row, loan);
    rows.set(date, row);
    borrowers.add(loan.owner);
  }

  const days = Array.from(rows.values()).sort((a, b) => a.date.localeCompare(b.date));
  return {
    days,
    borrowers: borrowers.size,
    totalUnits: days.reduce((sum, day) => sum + day.units, 0),
    totalKits: days.reduce((sum, day) => sum + day.kits, 0),
  };
}

export function counterSchedule(db: DeskState, site: Branch) {
  const schedule = [];
  for (const visit of db.appointments.values()) {
    if (visit.branch !== site || !visit.ticket) continue;
    const member = need(db.members.get(visit.owner));
    const ready = Array.from(db.loans.values())
      .filter(loan => loan.owner === visit.owner && loan.stage === "packed")
      .map(loan => loan.id);
    schedule.push({
      name: member.name,
      slot: visit.slot,
      ticket: visit.ticket,
      ready,
    });
  }
  return schedule.sort((a, b) => a.slot.localeCompare(b.slot));
}

interface PickItem {
  sku: string;
  label: string;
  group: string;
  quantity: number;
  kits: string[];
}

export function pickList(db: DeskState, site: Branch) {
  const picks = new Map<string, PickItem>();
  let kitCount = 0;
  for (const loan of db.loans.values()) {
    if (loan.branch !== site || loan.stage !== "packed") continue;
    kitCount++;
    for (const line of loan.lines) {
      const tool = need(db.tools.get(line.sku));
      const item: PickItem = picks.get(line.sku) ?? {
        sku: tool.sku,
        label: tool.title,
        group: tool.group,
        quantity: 0,
        kits: [],
      };
      item.quantity += line.units;
      item.kits.push(loan.id);
      picks.set(line.sku, item);
    }
  }

  const items = Array.from(picks.values()).sort((a, b) =>
    a.group.localeCompare(b.group) || a.label.localeCompare(b.label),
  );
  return {
    kitCount,
    items,
    units: items.reduce((sum, item) => sum + item.quantity, 0),
  };
}
