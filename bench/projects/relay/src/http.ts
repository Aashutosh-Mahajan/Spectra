import type { Request, RequestHandler, Response } from "express";
import type { Branch, Member } from "./model.js";
import type { DeskState } from "./state.js";

export class DeskError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
  }
}

export function need<T>(value: T | undefined): T {
  if (value === undefined) throw new DeskError(404, "Record unavailable");
  return value;
}

export function field(raw: unknown, max = 100): string {
  if (typeof raw !== "string" || !raw.trim() || raw.length > max) {
    throw new DeskError(400, "Invalid text field");
  }
  return raw.trim();
}

export function object(raw: unknown): Record<string, unknown> {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new DeskError(400, "Expected an object");
  }
  return raw as Record<string, unknown>;
}

export function branch(value: unknown): Branch {
  if (value !== "river" && value !== "park") {
    throw new DeskError(400, "Unknown branch");
  }
  return value;
}

export function current(res: Response): Member {
  return res.locals.member;
}

export function identify(
  db: DeskState, resolve: (request: Request) => string | undefined,
): RequestHandler {
  return (req, res, next) => {
    const member = db.members.get(resolve(req) ?? "");
    if (!member) throw new DeskError(401, "Membership required");
    res.locals.member = member;
    next();
  };
}

export const coordinator: RequestHandler = (_req, res, next) => {
  if (current(res).role !== "coordinator") {
    throw new DeskError(403, "Coordinator access required");
  }
  next();
};

export const localBranch: RequestHandler = (req, res, next) => {
  const site = branch(req.params.branch);
  if (current(res).branch !== site) {
    throw new DeskError(403, "Visit your home branch");
  }
  res.locals.branch = site;
  next();
};
