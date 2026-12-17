import { clientFinish, clientStart, fromB64, hex, open, seal, toB64, type SessionKeys } from "./protocol.ts";

/** Client side of the demo over HTTP. Same code runs in the browser bundle and in the Node tests. */
export async function connect(baseUrl = "") {
  const t0 = performance.now();
  const { hello, secrets } = clientStart();
  const t1 = performance.now();
  const helloBody = JSON.stringify({ kemPublicKey: toB64(hello.kemPublicKey), x25519PublicKey: toB64(hello.x25519PublicKey) });
  const reply = await post(`${baseUrl}/api/handshake`, helloBody);
  const t2 = performance.now();
  const keys: SessionKeys = await clientFinish(
    secrets,
    hello,
    { kemCipherText: fromB64(reply.kemCipherText), x25519PublicKey: fromB64(reply.x25519PublicKey) },
  );
  const t3 = performance.now();
  if (hex(keys.transcriptHash) !== reply.transcriptHash) throw new Error("transcript mismatch");

  const sessionId: string = reply.sessionId;
  const aad = new TextEncoder().encode(sessionId);
  return {
    sessionId,
    transcriptHash: hex(keys.transcriptHash),
    stats: {
      keygenMs: t1 - t0,
      handshakeRoundTripMs: t2 - t1,
      decapsAndKdfMs: t3 - t2,
      requestBytes: helloBody.length,
      responseBytes: JSON.stringify(reply).length,
    },
    async send(text: string) {
      const sealed = await seal(keys.clientToServer, text, aad);
      const requestBody = JSON.stringify({ sessionId, nonce: toB64(sealed.nonce), ciphertext: toB64(sealed.ciphertext) });
      const res = await post(`${baseUrl}/api/message`, requestBody);
      const plaintext = await open(keys.serverToClient, { nonce: fromB64(res.nonce), ciphertext: fromB64(res.ciphertext) }, aad);
      return { plaintext, requestBody, responseBody: JSON.stringify(res) };
    },
  };
}

export type Session = Awaited<ReturnType<typeof connect>>;

async function post(url: string, body: string) {
  const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body });
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status} ${await res.text()}`);
  return res.json();
}
