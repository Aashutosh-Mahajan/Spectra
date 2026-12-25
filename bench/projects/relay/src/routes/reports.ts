import { Router } from "express";
import { coordinator, DeskError, field, localBranch } from "../http.js";
import { releaseExpired } from "../services/bookings.js";
import { accounts, circulation, counterSchedule, pickList, stocktake } from "../services/reports.js";
import type { Period } from "../services/reports.js";
import type { DeskState } from "../state.js";

function dayStart(value: unknown) {
  const date = field(value, 10);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) {
    throw new DeskError(400, "Expected a calendar date");
  }
  const time = Date.parse(date + "T00:00:00Z");
  if (!Number.isFinite(time) || new Date(time).toISOString().slice(0, 10) !== date) {
    throw new DeskError(400, "Invalid calendar date");
  }
  return time;
}

function reportingPeriod(from: unknown, through: unknown): Period {
  const first = dayStart(from);
  const until = dayStart(through) + 86400000;
  if (until <= first || until - first > 366 * 86400000) {
    throw new DeskError(400, "Choose up to one year of loans");
  }
  return { from: first, until };
}

export function reportRoutes(db: DeskState) {
  const router = Router();

  router.get("/branches/:branch/accounts", coordinator, localBranch, (req, res) => {
    const rows = accounts(db, res.locals.branch);
    const due = rows.filter(row => row.outstanding > 0);
    const subset = req.query.open === "true" ? due : rows;
    res.json({
      rows: subset,
      totalDue: due.reduce((n, row) => n + row.outstanding, 0),
    });
  });

  router.get("/reports/stock", coordinator, (_req, res) => {
    releaseExpired(db);
    const rows = stocktake(db);
    res.json({
      asOf: db.now(),
      rows,
      outOfStock: rows.filter(row => row.available === 0).length,
    });
  });

  router.get("/branches/:branch/circulation", coordinator, localBranch, (req, res) => {
    const range = reportingPeriod(req.query.from, req.query.through);
    const totals = circulation(db, res.locals.branch, range);
    res.json({ range, ...totals });
  });

  router.get("/branches/:branch/schedule", coordinator, localBranch, (_req, res) => {
    const visits = counterSchedule(db, res.locals.branch);
    const pending = visits.filter(visit => visit.ready.length === 0);
    res.json({ visits, waitingForKit: pending.length });
  });

  router.get("/branches/:branch/picks", coordinator, localBranch, (_req, res) => {
    const report = pickList(db, res.locals.branch);
    res.json({ generated: db.now(), ...report });
  });

  return router;
}
