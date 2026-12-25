import express from "express";
import type { ErrorRequestHandler, Request } from "express";
import { DeskError, identify } from "./http.js";
import { catalogRoutes } from "./routes/catalog.js";
import { loanRoutes } from "./routes/loans.js";
import { orderRoutes } from "./routes/orders.js";
import { reportRoutes } from "./routes/reports.js";
import { terminalRoutes } from "./routes/terminal.js";
import { Courier } from "./services/notices.js";
import { DeskState } from "./state.js";
import { DeskVolume, NoticeBox, PickupBoard, PublisherCache, TicketPrinter } from "./stations.js";

interface Session {
  resolveMember: (request: Request) => string | undefined;
  scannerToken: string;
  now?: () => number;
}

const reportError: ErrorRequestHandler = (error, _req, res, next) => {
  if (res.headersSent) return next(error);
  if (error instanceof DeskError) {
    res.status(error.status).json({ message: error.message });
  } else if (error instanceof SyntaxError) {
    res.status(400).json({ message: "Invalid request body" });
  } else {
    res.status(500).json({ message: "Desk unavailable" });
  }
};

export function createDesk(session: Session) {
  const app = express();
  const db = new DeskState(session.now ?? Date.now);
  const printer = new TicketPrinter();
  const cache = new PublisherCache();
  const volume = new DeskVolume();
  const box = new NoticeBox();
  const board = new PickupBoard();
  const courier = new Courier(db, box);

  app.disable("x-powered-by");
  app.use(identify(db, session.resolveMember));
  app.use(express.json({ limit: "12kb" }));
  app.use(catalogRoutes(db, volume, cache));
  app.use(loanRoutes(db));
  app.use(orderRoutes(db, volume, printer));
  app.use(reportRoutes(db));
  app.use(terminalRoutes(db, board, session.scannerToken));
  app.use((_req, res) => {
    res.status(404).json({ message: "Unknown desk operation" });
  });
  app.use(reportError);

  return { app, db, printer, cache, volume, box, board, courier };
}
