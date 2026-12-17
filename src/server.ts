import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { fileURLToPath } from "node:url";
import { fromB64, hex, open, seal, serverRespond, toB64, type SessionKeys } from "./protocol.ts";

const PUBLIC_DIR = new URL("../public/", import.meta.url);
const STATIC: Record<string, [file: string, type: string]> = {
  "/": ["index.html", "text/html; charset=utf-8"],
  "/app.js": ["app.js", "text/javascript; charset=utf-8"],
};
const MAX_BODY = 16 * 1024;

export function createApp() {
  // ponytail: in-memory sessions, never expire; use a TTL store if this ever serves real traffic.
  const sessions = new Map<string, SessionKeys>();

  return createServer(async (req, res) => {
    try {
      const route = `${req.method} ${req.url}`;
      if (req.method === "GET" && req.url && STATIC[req.url]) {
        const [file, type] = STATIC[req.url];
        res.writeHead(200, { "content-type": type }).end(await readFile(new URL(file, PUBLIC_DIR)));
        return;
      }

      if (route === "POST /api/handshake") {
        const body = await readJson(req);
        const { reply, keys } = await serverRespond({
          kemPublicKey: fromB64(body.kemPublicKey),
          x25519PublicKey: fromB64(body.x25519PublicKey),
        });
        const sessionId = randomUUID();
        sessions.set(sessionId, keys);
        return json(res, 200, {
          sessionId,
          kemCipherText: toB64(reply.kemCipherText),
          x25519PublicKey: toB64(reply.x25519PublicKey),
          transcriptHash: hex(keys.transcriptHash),
        });
      }

      if (route === "POST /api/message") {
        const body = await readJson(req);
        const keys = typeof body.sessionId === "string" ? sessions.get(body.sessionId) : undefined;
        if (!keys) return json(res, 404, { error: "unknown session" });
        const aad = new TextEncoder().encode(body.sessionId);
        let text: string;
        try {
          text = await open(keys.clientToServer, { nonce: fromB64(body.nonce), ciphertext: fromB64(body.ciphertext) }, aad);
        } catch {
          return json(res, 400, { error: "decryption failed: message was tampered with or keys differ" });
        }
        const out = await seal(keys.serverToClient, `server decrypted ${JSON.stringify(text)} at ${new Date().toISOString()}`, aad);
        return json(res, 200, { nonce: toB64(out.nonce), ciphertext: toB64(out.ciphertext) });
      }

      json(res, 404, { error: "not found" });
    } catch (err) {
      json(res, 400, { error: (err as Error).message });
    }
  });
}

function json(res: ServerResponse, status: number, body: unknown) {
  res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(body));
}

async function readJson(req: IncomingMessage): Promise<Record<string, string>> {
  let size = 0;
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY) throw new Error("body too large");
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.PORT ?? 3000);
  createApp().listen(port, () => console.log(`http://localhost:${port}`));
}
