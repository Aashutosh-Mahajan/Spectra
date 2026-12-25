import { Router } from "express";
import { branch, coordinator, current, field, localBranch, object } from "../http.js";
import {
  balances, branchLedger, history, memberReceipt, shippingLabel, waiveLoss,
} from "../services/loans.js";
import type { DeskState } from "../state.js";

export function loanRoutes(db: DeskState) {
  const router = Router();

  router.post("/me/history", (req, res) => {
    const filters = object(req.body);
    const rows = history(db, current(res), filters);
    res.json({ count: rows.length, rows });
  });

  router.post("/me/balances", (req, res) => {
    const body = object(req.body);
    const stage = field(body.stage, 20);
    res.json(balances(db, current(res), stage));
  });

  router.get("/me/loans/:id/label", (req, res) => {
    const label = shippingLabel(db, field(req.params.id));
    res.json(label);
  });

  router.get("/me/loans/:id/receipt", (req, res) => {
    const receipt = memberReceipt(db, field(req.params.id), current(res));
    res.json(receipt);
  });

  router.post("/branches/:branch/waivers/:id", localBranch, (req, res) => {
    const reason = field(object(req.body).reason, 250);
    const id = field(req.params.id);
    res.json(waiveLoss(db, res.locals.branch, id, reason));
  });

  router.get("/branches/:branch/ledger", coordinator, localBranch, (req, res) => {
    res.json(branchLedger(db, branch(req.params.branch)));
  });

  return router;
}
