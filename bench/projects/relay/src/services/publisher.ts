import { DeskError } from "../http.js";
import type { PublisherCache } from "../stations.js";

const publisher = "catalog.invalid";

function parse(address: string) {
  let url: URL;
  try {
    url = new URL(address);
  } catch {
    throw new DeskError(400, "Invalid publisher location");
  }
  if (url.protocol !== "https:" || url.port || url.username || url.password) {
    throw new DeskError(400, "Unsupported publisher connection");
  }
  url.hash = "";
  return url;
}

export function preview(cache: PublisherCache, address: string) {
  const url = parse(address);
  if (!url.hostname.endsWith(publisher)) {
    throw new DeskError(403, "Outside the catalog network");
  }
  const { title, summary } = cache.read(url);
  return { title, summary };
}

export function priceList(cache: PublisherCache, address: string) {
  const url = parse(address);
  if (url.hostname !== publisher) {
    throw new DeskError(403, "Central catalog required");
  }
  const { title, revision } = cache.read(url);
  return { title, revision };
}
