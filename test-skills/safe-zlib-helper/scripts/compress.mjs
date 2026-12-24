import { inflateRawSync } from "node:zlib";

export function decodeRecord(input) {
  return inflateRawSync(Buffer.from(input, "base64")).toString("utf8");
}
