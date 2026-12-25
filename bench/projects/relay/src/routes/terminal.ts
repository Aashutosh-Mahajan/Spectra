import { Router } from "express";
import { coordinator, DeskError, field, localBranch, need, object } from "../http.js";
import type { DeskState } from "../state.js";
import type { PickupBoard } from "../stations.js";

const lockerToken = "relay-fictional-locker-token";

export function terminalRoutes(db: DeskState, board: PickupBoard, scannerToken: string) {
  const router = Router();

  router.post("/branches/:branch/release", coordinator, localBranch, (req, res) => {
    if (req.get("X-Locker-Token") !== lockerToken) {
      throw new DeskError(403, "Locker not paired");
    }
    const id = field(object(req.body).loan);
    const loan = need(db.loans.get(id));
    if (loan.branch !== res.locals.branch) throw new DeskError(404, "Unknown kit");
    if (loan.stage !== "packed") throw new DeskError(409, "Kit unavailable");
    board.markCollected(id);
    loan.stage = "collected";
    res.json({ id, stage: loan.stage });
  });

  router.post("/branches/:branch/return", coordinator, localBranch, (req, res) => {
    if (!scannerToken || req.get("X-Scanner-Token") !== scannerToken) {
      throw new DeskError(403, "Scanner not paired");
    }
    const id = field(object(req.body).loan);
    const loan = need(db.loans.get(id));
    if (loan.branch !== res.locals.branch) throw new DeskError(404, "Unknown kit");
    if (loan.stage !== "collected") throw new DeskError(409, "No outstanding kit");
    for (const line of loan.lines) {
      need(db.tools.get(line.sku)).available += line.units;
    }
    loan.stage = "closed";
    board.markReturned(id);
    const member = need(db.members.get(loan.owner));
    db.notify(member, "orders", "Return recorded for " + id);
    res.json({ id, stage: loan.stage });
  });

  return router;
}
