import type { Notice } from "../model.js";
import type { DeskState } from "../state.js";
import type { NoticeBox } from "../stations.js";

interface DeliveryStats {
  delivered: number;
  failed: number;
  waiting: number;
}

export class Courier {
  private active = false;

  constructor(private readonly db: DeskState, private readonly box: NoticeBox) {}

  async flush(): Promise<DeliveryStats> {
    const stats = { delivered: 0, failed: 0, waiting: this.db.pending.size };
    if (this.active) return stats;
    this.active = true;
    try {
      const batch = Array.from(this.db.pending.values()).slice(0, 40);
      for (const notice of batch) {
        notice.attempts += 1;
        try {
          if (notice.topic === "orders") await this.sendPickup(notice);
          else await this.sendInvoice(notice);
          stats.delivered += 1;
        } catch {
          stats.failed += 1;
        }
      }
      stats.waiting = this.db.pending.size;
      return stats;
    } finally {
      this.active = false;
    }
  }

  private async sendPickup(notice: Notice) {
    try {
      await this.box.submit(notice);
    } finally {
      this.db.pending.delete(notice.id);
    }
  }

  private async sendInvoice(notice: Notice) {
    await this.box.submit(notice);
    this.db.pending.delete(notice.id);
  }
}
