export type Branch = "river" | "park";
export type Role = "member" | "coordinator";
export type Clock = () => number;

export interface Member {
  id: string;
  name: string;
  email: string;
  branch: Branch;
  role: Role;
  credits: number;
}

export interface Tool {
  sku: string;
  title: string;
  group: string;
  credits: number;
  available: number;
  limit: number;
  guide: string;
}

export interface Line {
  sku: string;
  units: number;
}

export interface Loan {
  id: string;
  owner: string;
  branch: Branch;
  created: number;
  lines: Line[];
  charge: number;
  lostFee: number;
  stage: "packed" | "collected" | "closed";
  deliveryAddress: string;
  instructions: string;
}

export interface Hold {
  id: string;
  owner: string;
  sku: string;
  expires: number;
}

export interface LedgerEntry {
  loan: string;
  branch: Branch;
  email: string;
  change: number;
  reason: string;
  timestamp: number;
}

export interface Notice {
  id: string;
  recipient: string;
  topic: "orders" | "billing";
  message: string;
  attempts: number;
}

export interface Appointment {
  slot: string;
  owner: string;
  branch: Branch;
  ticket: string;
}

export interface CatalogRecord {
  title: string;
  summary: string;
  revision: number;
}
