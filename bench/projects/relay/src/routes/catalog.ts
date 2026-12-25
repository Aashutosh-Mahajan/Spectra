import { posix } from "node:path";
import { Router } from "express";
import { current, DeskError, field, need, object } from "../http.js";
import { releaseExpired } from "../services/bookings.js";
import { priceList, preview } from "../services/publisher.js";
import type { DeskVolume, PublisherCache } from "../stations.js";
import type { DeskState } from "../state.js";

export function catalogRoutes(db: DeskState, volume: DeskVolume, cache: PublisherCache) {
  const router = Router();

  router.get("/tools", (req, res) => {
    releaseExpired(db);
    const group = req.query.group;
    const items = Array.from(db.tools.values())
      .filter(tool => !group || tool.group === group)
      .sort((a, b) => a.title.localeCompare(b.title));
    res.json({ items, credits: current(res).credits });
  });

  router.get("/tools/:sku", (req, res) => {
    releaseExpired(db);
    const tool = need(db.tools.get(field(req.params.sku)));
    const related = Array.from(db.tools.values())
      .filter(other => other.group === tool.group && other.sku !== tool.sku)
      .map(({ sku, title }) => ({ sku, title }));
    res.json({ tool, related });
  });

  router.get("/guides", (req, res) => {
    const page = field(req.query.page);
    if (!page.endsWith(".txt")) throw new DeskError(400, "Text guides only");
    const contents = volume.read(posix.join("/guides", page));
    res.type("text/plain").send(contents);
  });

  router.get("/me/slips", (req, res) => {
    const root = posix.join("/slips", current(res).id);
    const file = posix.resolve(root, field(req.query.file));
    if (!file.startsWith(root + "/") || !file.endsWith(".txt")) {
      throw new DeskError(400, "Invalid slip name");
    }
    res.type("text/plain").send(volume.read(file));
  });

  router.post("/cards/preview", (req, res) => {
    const address = field(object(req.body).address, 512);
    res.json(preview(cache, address));
  });

  router.post("/cards/prices", (req, res) => {
    const address = field(object(req.body).address, 512);
    res.json(priceList(cache, address));
  });

  return router;
}
