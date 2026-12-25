import { posix } from "node:path";
import { DeskError, need } from "./http.js";
import type { Branch, CatalogRecord, Notice } from "./model.js";

export class TicketPrinter {
  private serial = 0;
  paused = false;

  async issue(branch: Branch, kind: "hold" | "pickup") {
    await new Promise<void>(resolve => setImmediate(resolve));
    if (this.paused) throw new DeskError(503, "Ticket roll empty");
    this.serial++;
    return [branch, kind, this.serial].join("/");
  }
}

export class NoticeBox {
  readonly delivered = new Map<string, Notice>();
  offline = false;

  async submit(notice: Notice) {
    await new Promise<void>(resolve => setImmediate(resolve));
    if (this.offline) throw new DeskError(503, "Mailbox unavailable");
    this.delivered.set(notice.id, { ...notice });
  }
}

export class DeskVolume {
  private readonly pages = new Map<string, string>([
    ["/guides/drill.txt", "Return both batteries."],
    ["/guides/ladder.txt", "Fold the ladder before returning it."],
    ["/guides/saw.txt", "The sheath is part of the kit."],
    ["/guides/clamp.txt", "Count all pads before check-in."],
    ["/office/contacts.txt", "Ria / ria@park.invalid / extension 43"],
    ["/slips/sam/L-21.txt", "Sam T. / 8 Hazel Court / CL-3 x 2"],
    ["/slips/mara/L-22.txt", "Mara L. / 16 Falcon Row / CL-3 x 2"],
  ]);

  read(location: string) {
    return need(this.pages.get(posix.normalize(location)));
  }

  record(owner: string, loan: string, contents: string) {
    this.pages.set(posix.join("/slips", owner, loan + ".txt"), contents);
  }
}

export class PublisherCache {
  readonly lookups: string[] = [];
  readonly records = new Map<string, CatalogRecord>([
    ["https://catalog.invalid/spring", {
      title: "Spring lending rates",
      summary: "The new price list applies in April.",
      revision: 4,
    }],
    ["https://wood.catalog.invalid/guide", {
      title: "Workshop collection",
      summary: "See the woodworking shelf for drill sizes.",
      revision: 9,
    }],
  ]);

  read(address: URL) {
    this.lookups.push(address.href);
    return need(this.records.get(address.href));
  }
}

export class PickupBoard {
  readonly releases: string[] = [];
  readonly returns: string[] = [];

  markCollected(id: string) {
    this.releases.push(id);
  }

  markReturned(id: string) {
    this.returns.push(id);
  }
}
