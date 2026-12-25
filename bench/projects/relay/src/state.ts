import type {
  Appointment, Clock, Hold, LedgerEntry, Loan, Member, Notice, Tool,
} from "./model.js";

const roster: Member[] = [
  {
    id: "mara", name: "Mara L.", email: "mara@river.invalid",
    branch: "river", role: "member", credits: 18,
  },
  {
    id: "luc", name: "Luc N.", email: "luc@river.invalid",
    branch: "river", role: "coordinator", credits: 40,
  },
  {
    id: "sam", name: "Sam T.", email: "sam@park.invalid",
    branch: "park", role: "member", credits: 24,
  },
  {
    id: "ria", name: "Ria T.", email: "ria@park.invalid",
    branch: "park", role: "coordinator", credits: 40,
  },
];

const catalog: Tool[] = [
  {
    sku: "DR-4", title: "Cordless drill", group: "woodworking",
    credits: 6, limit: 2, available: 3, guide: "drill.txt",
  },
  {
    sku: "LA-8", title: "Step ladder", group: "access",
    credits: 8, limit: 1, available: 1, guide: "ladder.txt",
  },
  {
    sku: "SA-1", title: "Folding saw", group: "garden",
    credits: 5, limit: 3, available: 5, guide: "saw.txt",
  },
  {
    sku: "CL-3", title: "Spring clamp", group: "woodworking",
    credits: 2, limit: 8, available: 16, guide: "clamp.txt",
  },
];

export class DeskState {
  readonly members = new Map(roster.map(m => [m.id, { ...m }]));
  readonly tools = new Map(catalog.map(t => [t.sku, { ...t }]));
  readonly loans = new Map<string, Loan>();
  readonly holds = new Map<string, Hold>();
  readonly appointments = new Map<string, Appointment>();
  readonly ledger: LedgerEntry[] = [];
  readonly pending = new Map<string, Notice>();
  private sequence = 100;

  constructor(readonly now: Clock) {
    this.seedLoan("L-21", "sam", "8 Hazel Court", "Leave at side gate");
    this.seedLoan("L-22", "mara", "16 Falcon Row", "Call on arrival");
  }

  next(prefix: string) {
    this.sequence += 1;
    return prefix + "-" + this.sequence;
  }

  notify(member: Member, topic: Notice["topic"], message: string) {
    const id = this.next("N");
    this.pending.set(id, {
      id, topic, message, recipient: member.email, attempts: 0,
    });
  }

  private seedLoan(id: string, owner: string, address: string, notes: string) {
    const person = this.members.get(owner)!;
    this.loans.set(id, {
      id,
      owner,
      branch: person.branch,
      lines: [{ sku: "CL-3", units: 2 }],
      created: this.now() - 604800000,
      deliveryAddress: address,
      instructions: notes,
      stage: "closed",
      charge: 4,
      lostFee: 9,
    });
    this.ledger.push({
      loan: id,
      branch: person.branch,
      email: person.email,
      change: -4,
      reason: "Kit checkout",
      timestamp: this.now() - 604800000,
    });
  }
}
