import type { AddressInfo } from "node:net";
import { afterAll, describe, expect, it } from "vitest";
import { connect } from "../src/client.ts";
import { createApp } from "../src/server.ts";

const server = createApp();
await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
afterAll(() => server.close());

const post = (path: string, body: string) =>
  fetch(`${base}${path}`, { method: "POST", headers: { "content-type": "application/json" }, body });

describe("HTTP demo", () => {
  it("handshakes and exchanges encrypted messages end to end", async () => {
    const session = await connect(base);
    expect(session.transcriptHash).toMatch(/^[0-9a-f]{64}$/);
    const r = await session.send("olá");
    expect(r.plaintext).toMatch(/^server decrypted "olá" at \d{4}-/);
    expect(r.requestBody).not.toContain("olá");
  });

  it("rejects a tampered message", async () => {
    const session = await connect(base);
    const { requestBody } = await session.send("original");
    const msg = JSON.parse(requestBody);
    msg.ciphertext = (msg.ciphertext[0] === "A" ? "B" : "A") + msg.ciphertext.slice(1);
    const res = await post("/api/message", JSON.stringify(msg));
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: "decryption failed: message was tampered with or keys differ" });
  });

  it("rejects unknown sessions, bad keys and oversized bodies", async () => {
    expect((await post("/api/message", JSON.stringify({ sessionId: "nope", nonce: "", ciphertext: "" }))).status).toBe(404);
    expect((await post("/api/handshake", JSON.stringify({ kemPublicKey: "AAAA", x25519PublicKey: "AAAA" }))).status).toBe(400);
    expect((await post("/api/handshake", "x".repeat(20_000))).status).toBe(400);
  });

  it("serves the demo page", async () => {
    const res = await fetch(`${base}/`);
    expect(res.headers.get("content-type")).toContain("text/html");
    expect(await res.text()).toContain("Hybrid post-quantum key agreement");
  });
});
