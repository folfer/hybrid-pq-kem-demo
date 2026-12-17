import { connect, type Session } from "./client.ts";
import { SIZES } from "./protocol.ts";

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const logEl = $("log");
const log = (title: string, detail = "") => {
  logEl.textContent += `▸ ${title}\n${detail ? `${detail}\n` : ""}\n`;
  logEl.scrollTop = logEl.scrollHeight;
};
const ms = (n: number) => `${n.toFixed(1)} ms`;
const short = (s: string) => (s.length > 120 ? `${s.slice(0, 120)}… (${s.length} chars)` : s);

let session: Session | undefined;

$("handshake").addEventListener("click", async () => {
  try {
    session = await connect();
    const s = session.stats;
    log("Hybrid handshake complete", [
      `client keygen (ML-KEM-768 + X25519): ${ms(s.keygenMs)}`,
      `POST /api/handshake round trip:      ${ms(s.handshakeRoundTripMs)}`,
      `decapsulate + X25519 + HKDF:         ${ms(s.decapsAndKdfMs)}`,
      `sent     ${SIZES.kemPublicKey} + ${SIZES.x25519PublicKey} B of public keys (${s.requestBytes} B as JSON/base64url)`,
      `received ${SIZES.kemCipherText} + ${SIZES.x25519PublicKey} B (ML-KEM ciphertext + X25519 key; ${s.responseBytes} B as JSON)`,
      `transcript hash (matches server):    ${session.transcriptHash}`,
    ].join("\n"));
    $<HTMLButtonElement>("send").disabled = false;
  } catch (err) {
    log("Handshake failed", String(err));
  }
});

$("form").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!session) return;
  const input = $<HTMLInputElement>("message");
  try {
    const r = await session.send(input.value);
    log("Encrypted round trip (AES-256-GCM)", `request:  ${short(r.requestBody)}\nresponse: ${short(r.responseBody)}\ndecrypted: ${r.plaintext}`);
  } catch (err) {
    log("Message failed", String(err));
  }
});
