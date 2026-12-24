const CONTRACT = "0x2222222222222222222222222222222222222222";

export async function readBalance(call) {
  const result = await call({
    method: "eth_call",
    params: [{ to: CONTRACT, data: "0x70a08231" }, "latest"],
  });
  return BigInt(result);
}
