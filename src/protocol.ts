/**
 * Educational hybrid key agreement: ML-KEM-768 (FIPS 203) + X25519, combined with HKDF-SHA256
 * over a transcript hash, then AES-256-GCM. Runs unchanged in the browser and in Node 24.
 * NOT a vetted protocol: no authentication (anyone can MITM it), no replay protection.
 */
import { x25519 } from "@noble/curves/ed25519.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";

export const LABEL = "hybrid-pq-kem-demo/v1 ML-KEM-768+X25519 HKDF-SHA256 AES-256-GCM";
export const SIZES = { kemPublicKey: 1184, kemCipherText: 1088, x25519PublicKey: 32 } as const;

/** client -> server */
export type ClientHello = { kemPublicKey: Uint8Array; x25519PublicKey: Uint8Array };
/** server -> client */
export type ServerHello = { kemCipherText: Uint8Array; x25519PublicKey: Uint8Array };
export type SessionKeys = { clientToServer: CryptoKey; serverToClient: CryptoKey; transcriptHash: Uint8Array };
export type Sealed = { nonce: Uint8Array; ciphertext: Uint8Array };

const utf8 = (s: string) => new TextEncoder().encode(s);

export function concat(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

function assertLength(name: string, value: Uint8Array, expected: number) {
  if (!(value instanceof Uint8Array) || value.length !== expected) {
    throw new Error(`${name} must be ${expected} bytes, got ${value?.length}`);
  }
}

/** Step 1 (client): two ephemeral key pairs. Secrets never leave the client. */
export function clientStart() {
  const kem = ml_kem768.keygen();
  const ec = x25519.keygen();
  const hello: ClientHello = { kemPublicKey: kem.publicKey, x25519PublicKey: ec.publicKey };
  return { hello, secrets: { kem: kem.secretKey, ec: ec.secretKey } };
}

/** Step 2 (server): encapsulate to the client's ML-KEM key and do an X25519 exchange. */
export async function serverRespond(hello: ClientHello): Promise<{ reply: ServerHello; keys: SessionKeys }> {
  assertLength("kemPublicKey", hello.kemPublicKey, SIZES.kemPublicKey);
  assertLength("x25519PublicKey", hello.x25519PublicKey, SIZES.x25519PublicKey);
  const { cipherText, sharedSecret: kemSecret } = ml_kem768.encapsulate(hello.kemPublicKey);
  const ec = x25519.keygen();
  const ecSecret = x25519.getSharedSecret(ec.secretKey, hello.x25519PublicKey); // throws on low-order points
  const reply: ServerHello = { kemCipherText: cipherText, x25519PublicKey: ec.publicKey };
  return { reply, keys: await deriveKeys(kemSecret, ecSecret, hello, reply) };
}

/** Step 3 (client): decapsulate + X25519, derive the same keys. */
export async function clientFinish(
  secrets: { kem: Uint8Array; ec: Uint8Array },
  hello: ClientHello,
  reply: ServerHello,
): Promise<SessionKeys> {
  assertLength("kemCipherText", reply.kemCipherText, SIZES.kemCipherText);
  assertLength("x25519PublicKey", reply.x25519PublicKey, SIZES.x25519PublicKey);
  // ML-KEM uses implicit rejection: a tampered ciphertext yields a *different* secret, not an error.
  const kemSecret = ml_kem768.decapsulate(reply.kemCipherText, secrets.kem);
  const ecSecret = x25519.getSharedSecret(secrets.ec, reply.x25519PublicKey);
  return deriveKeys(kemSecret, ecSecret, hello, reply);
}

/**
 * Combiner. The session key depends on BOTH shared secrets (secure if either ML-KEM-768 or X25519
 * holds) and on every public value exchanged, so mixing messages from different handshakes, or
 * swapping one component, gives unrelated keys.
 *   ikm  = ss_mlkem || ss_x25519                    (same order as X25519MLKEM768 in TLS)
 *   th   = SHA-256(LABEL || pk_mlkem || pk_x25519_c || ct_mlkem || pk_x25519_s)
 *   k_cs = HKDF-SHA256(salt = LABEL, ikm, info = "c2s" || th)
 *   k_sc = HKDF-SHA256(salt = LABEL, ikm, info = "s2c" || th)
 */
async function deriveKeys(kemSecret: Uint8Array, ecSecret: Uint8Array, hello: ClientHello, reply: ServerHello): Promise<SessionKeys> {
  const transcript = concat(utf8(LABEL), hello.kemPublicKey, hello.x25519PublicKey, reply.kemCipherText, reply.x25519PublicKey);
  const transcriptHash = new Uint8Array(await crypto.subtle.digest("SHA-256", transcript));
  const ikm = await crypto.subtle.importKey("raw", concat(kemSecret, ecSecret), "HKDF", false, ["deriveKey"]);
  const derive = (direction: string) =>
    crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: utf8(LABEL), info: concat(utf8(direction), transcriptHash) },
      ikm,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  return { clientToServer: await derive("c2s"), serverToClient: await derive("s2c"), transcriptHash };
}

/** AES-256-GCM with a random 96-bit nonce. `aad` binds the message to its session. */
export async function seal(key: CryptoKey, plaintext: string, aad: Uint8Array): Promise<Sealed> {
  // ponytail: random nonces are fine for a demo; a long-lived session should use counters (2^32 message cap).
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: concat(aad) }, key, utf8(plaintext));
  return { nonce, ciphertext: new Uint8Array(ciphertext) };
}

/** Throws (OperationError) if the ciphertext, nonce, AAD or key don't match. */
export async function open(key: CryptoKey, msg: Sealed, aad: Uint8Array): Promise<string> {
  assertLength("nonce", msg.nonce, 12);
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: concat(msg.nonce), additionalData: concat(aad) }, key, concat(msg.ciphertext));
  return new TextDecoder().decode(plain);
}

/** base64url without padding, for JSON transport. */
export function toB64(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

export function fromB64(s: string): Uint8Array {
  if (typeof s !== "string") throw new Error("expected a base64url string");
  return Uint8Array.from(atob(s.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));
}

export const hex = (bytes: Uint8Array) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
