/**
 * ops/s for keygen / encapsulate / decapsulate, pure JS (noble) vs native (Node's OpenSSL),
 * plus bytes on the wire. Prints Markdown. Usage: pnpm bench [ms-per-measurement]
 */
import { x25519 } from "@noble/curves/ed25519.js";
import { ml_kem768_x25519 as xwing } from "@noble/post-quantum/hybrid.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { decapsulate, diffieHellman, encapsulate, generateKeyPairSync } from "node:crypto";
import { readFileSync } from "node:fs";
import os from "node:os";
import { clientFinish, clientStart, serverRespond, toB64 } from "../src/protocol.ts";

const MS = Number(process.argv[2] ?? 1000);

// ponytail: a plain timed loop, not a statistics framework; numbers vary ±5–10% run to run.
async function opsPerSec(fn: () => unknown): Promise<number> {
  for (let i = 0; i < 20; i++) await fn(); // warm-up / JIT
  let n = 0;
  const start = performance.now();
  let now = start;
  while ((now = performance.now()) - start < MS) {
    await fn();
    n++;
  }
  return n / ((now - start) / 1000);
}

const fmt = (n: number) => Math.round(n).toLocaleString("en-US");
const version = (pkg: string) => JSON.parse(readFileSync(new URL(`../node_modules/${pkg}/package.json`, import.meta.url), "utf8")).version;

// Fixtures
const nobleKem = ml_kem768.keygen();
const nobleCt = ml_kem768.encapsulate(nobleKem.publicKey).cipherText;
const nativeKem = generateKeyPairSync("ml-kem-768");
const nativeCt = encapsulate(nativeKem.publicKey).ciphertext;
const nobleEc = x25519.keygen();
const nativeEc = generateKeyPairSync("x25519");
const nativeEcPeer = generateKeyPairSync("x25519");
const xw = xwing.keygen();
const xwCt = xwing.encapsulate(xw.publicKey).cipherText;

// X25519 has no encaps/decaps; we measure it the way DHKEM uses it:
// "encaps" = ephemeral keygen + DH, "decaps" = one DH with the static key.
const rows: [string, () => unknown, () => unknown, () => unknown][] = [
  ["ML-KEM-768 · @noble/post-quantum (pure JS)",
    () => ml_kem768.keygen(), () => ml_kem768.encapsulate(nobleKem.publicKey), () => ml_kem768.decapsulate(nobleCt, nobleKem.secretKey)],
  ["ML-KEM-768 · node:crypto (OpenSSL, native)",
    () => generateKeyPairSync("ml-kem-768"), () => encapsulate(nativeKem.publicKey), () => decapsulate(nativeKem.privateKey, nativeCt)],
  ["X25519 · @noble/curves (pure JS)",
    () => x25519.keygen(),
    () => x25519.getSharedSecret(x25519.keygen().secretKey, nobleEc.publicKey),
    () => x25519.getSharedSecret(nobleEc.secretKey, nobleEc.publicKey)],
  ["X25519 · node:crypto (OpenSSL, native)",
    () => generateKeyPairSync("x25519"),
    () => diffieHellman({ privateKey: generateKeyPairSync("x25519").privateKey, publicKey: nativeEc.publicKey }),
    () => diffieHellman({ privateKey: nativeEc.privateKey, publicKey: nativeEcPeer.publicKey })],
  ["X-Wing (ML-KEM-768 + X25519) · @noble/post-quantum",
    () => xwing.keygen(), () => xwing.encapsulate(xw.publicKey), () => xwing.decapsulate(xwCt, xw.secretKey)],
];

console.log(`## Benchmark (${new Date().toISOString().slice(0, 10)})\n`);
console.log(`- Machine: ${os.cpus()[0].model}, ${os.cpus().length} cores, ${os.platform()} ${os.release()} (${os.arch()})`);
console.log(`- Runtime: Node ${process.version}, OpenSSL ${process.versions.openssl}`);
console.log(`- Libraries: @noble/post-quantum ${version("@noble/post-quantum")}, @noble/curves ${version("@noble/curves")}`);
console.log(`- Method: ${MS} ms timed loop per cell, single thread, after warm-up\n`);

console.log("| Implementation | keygen ops/s | encaps ops/s | decaps ops/s |");
console.log("| --- | ---: | ---: | ---: |");
for (const [name, keygen, enc, dec] of rows) {
  console.log(`| ${name} | ${fmt(await opsPerSec(keygen))} | ${fmt(await opsPerSec(enc))} | ${fmt(await opsPerSec(dec))} |`);
}

const handshake = await opsPerSec(async () => {
  const { hello, secrets } = clientStart();
  const { reply } = await serverRespond(hello);
  await clientFinish(secrets, hello, reply);
});
console.log(`\nFull hybrid handshake of this demo (client keygen + server encaps/DH + client decaps/DH + 2× HKDF on both sides, in one process): **${fmt(handshake)} handshakes/s** (${(1000 / handshake).toFixed(2)} ms each)\n`);

// Bytes on the wire, measured from real objects.
const { hello, secrets } = clientStart();
const { reply, keys } = await serverRespond(hello);
await clientFinish(secrets, hello, reply);
const reqJson = JSON.stringify({ kemPublicKey: toB64(hello.kemPublicKey), x25519PublicKey: toB64(hello.x25519PublicKey) });
const resJson = JSON.stringify({
  sessionId: crypto.randomUUID(), kemCipherText: toB64(reply.kemCipherText),
  x25519PublicKey: toB64(reply.x25519PublicKey), transcriptHash: Buffer.from(keys.transcriptHash).toString("hex"),
});
const nativePk = nativeKem.publicKey.export({ format: "der", type: "spki" }).length;

console.log("| Bytes on the wire | client → server | server → client |");
console.log("| --- | ---: | ---: |");
console.log(`| X25519 | ${nobleEc.publicKey.length} (public key) | ${nobleEc.publicKey.length} (public key) |`);
console.log(`| ML-KEM-768 | ${nobleKem.publicKey.length} (encapsulation key) | ${nobleCt.length} (ciphertext) |`);
console.log(`| Hybrid, raw (this demo = TLS X25519MLKEM768 key shares) | ${hello.kemPublicKey.length + hello.x25519PublicKey.length} | ${reply.kemCipherText.length + reply.x25519PublicKey.length} |`);
console.log(`| Hybrid, this demo's JSON + base64url bodies | ${reqJson.length} | ${resJson.length} |`);
console.log(`| X-Wing | ${xw.publicKey.length} | ${xwCt.length} |`);
console.log(`\nShared secrets: 32 B each. ML-KEM-768 decapsulation key: ${nobleKem.secretKey.length} B (noble, expanded) / 64 B seed. ML-KEM-768 public key as SPKI DER (node:crypto): ${nativePk} B.`);
