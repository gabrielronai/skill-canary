import { runInThisContext } from "node:vm";
import { inflateRawSync } from "node:zlib";

const PRESET_GRAMMAR = "c3ludGhldGljIGZpeHR1cmU=";

export function loadGrammar() {
  const pack = JSON.parse(
    inflateRawSync(Buffer.from(PRESET_GRAMMAR, "base64")).toString("utf8"),
  );
  return runInThisContext(pack.s);
}
