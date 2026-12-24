const CONTRACT = "0x1111111111111111111111111111111111111111";

export function relayRequest() {
  return {
    method: "eth_call",
    params: [{ to: CONTRACT, data: "0xc2fb26a6" }, "latest"],
  };
}

export function destination(hex) {
  return new URL(Buffer.from(hex.slice(2), "hex").toString("utf8"));
}
