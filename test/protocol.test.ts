import { describe, expect, it } from "vitest";
import { clientFinish, clientStart, fromB64, open, seal, serverRespond, toB64, type ServerHello } from "../src/protocol.ts";

const aad = new TextEncoder().encode("session-1");

async function handshake(tamper: (r: ServerHello) => ServerHello = (r) => r) {
  const { hello, secrets } = clientStart();
  const server = await serverRespond(hello);
  const client = await clientFinish(secrets, hello, tamper(server.reply));
  return { server: server.keys, client };
}

const flip = (bytes: Uint8Array, i = 0) => {
  const copy = bytes.slice();
  copy[i] ^= 0x01;
  return copy;
};

describe("hybrid key agreement", () => {
  it("client and server derive the same directional keys", async () => {
    const { server, client } = await handshake();
    expect(client.transcriptHash).toEqual(server.transcriptHash);

    const up = await seal(client.clientToServer, "hello server", aad);
    expect(await open(server.clientToServer, up, aad)).toBe("hello server");
    const down = await seal(server.serverToClient, "hello client", aad);
    expect(await open(client.serverToClient, down, aad)).toBe("hello client");
  });

  it("uses different keys per direction", async () => {
    const { server, client } = await handshake();
    const up = await seal(client.clientToServer, "x", aad);
    await expect(open(server.serverToClient, up, aad)).rejects.toThrow();
  });

  it("every handshake yields fresh keys", async () => {
    const a = await handshake();
    const b = await handshake();
    const msg = await seal(a.client.clientToServer, "x", aad);
    await expect(open(b.server.clientToServer, msg, aad)).rejects.toThrow();
  });

  it("a tampered ML-KEM ciphertext silently gives the client a different key (implicit rejection)", async () => {
    const { server, client } = await handshake((r) => ({ ...r, kemCipherText: flip(r.kemCipherText, 100) }));
    expect(client.transcriptHash).not.toEqual(server.transcriptHash);
    const down = await seal(server.serverToClient, "secret", aad);
    await expect(open(client.serverToClient, down, aad)).rejects.toThrow();
  });

  it("a substituted X25519 key breaks the agreement too", async () => {
    const { server, client } = await handshake((r) => ({ ...r, x25519PublicKey: flip(r.x25519PublicKey, 5) }));
    const down = await seal(server.serverToClient, "secret", aad);
    await expect(open(client.serverToClient, down, aad)).rejects.toThrow();
  });

  it("rejects malformed and low-order public keys", async () => {
    const { hello } = clientStart();
    await expect(serverRespond({ ...hello, kemPublicKey: hello.kemPublicKey.slice(1) })).rejects.toThrow(/1184 bytes/);
    await expect(serverRespond({ ...hello, x25519PublicKey: new Uint8Array(32) })).rejects.toThrow();
  });
});

describe("AES-256-GCM", () => {
  it("detects tampering with ciphertext, nonce or associated data", async () => {
    const { server, client } = await handshake();
    const msg = await seal(client.clientToServer, "transfer R$ 10,00", aad);
    await expect(open(server.clientToServer, { ...msg, ciphertext: flip(msg.ciphertext, 3) }, aad)).rejects.toThrow();
    await expect(open(server.clientToServer, { ...msg, nonce: flip(msg.nonce) }, aad)).rejects.toThrow();
    await expect(open(server.clientToServer, msg, new TextEncoder().encode("session-2"))).rejects.toThrow();
    expect(await open(server.clientToServer, msg, aad)).toBe("transfer R$ 10,00");
  });
});

describe("base64url", () => {
  it("round-trips arbitrary bytes without padding", () => {
    const bytes = Uint8Array.from({ length: 257 }, (_, i) => i % 256);
    const s = toB64(bytes);
    expect(s).not.toMatch(/[+/=]/);
    expect(fromB64(s)).toEqual(bytes);
  });
});
