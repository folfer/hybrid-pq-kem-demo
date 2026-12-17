# hybrid-pq-kem-demo
> Browser ⇄ Node hybrid post-quantum key agreement: **ML-KEM-768 + X25519 → HKDF-SHA256 → AES-256-GCM**, with real benchmarks of pure-JS against native ML-KEM.

[![CI](https://github.com/folfer/hybrid-pq-kem-demo/actions/workflows/ci.yml/badge.svg)](https://github.com/folfer/hybrid-pq-kem-demo/actions/workflows/ci.yml) ![License: MIT](https://img.shields.io/badge/license-MIT-blue) ![TypeScript](https://img.shields.io/badge/TypeScript-Node%2024%20%2B%20browser-3178c6)

> [!WARNING]
> **Educational code, not a vetted protocol.** The handshake is unauthenticated, so an active man-in-the-middle can sit between the two sides. Nonces are random and there is no replay protection. In production you get this same hybrid key exchange from TLS 1.3 (`X25519MLKEM768`), and if you need a standalone hybrid KEM, use a specified one such as [X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/).

![Demo page after a handshake and one encrypted round trip](docs/screenshot.jpg)

## What this demonstrates

- **KEM vs. Diffie-Hellman**: ML-KEM (FIPS 203) is *encapsulate/decapsulate*, not a symmetric DH, and the flow is shaped around that.
- **A hybrid combiner with transcript binding**: the session key depends on *both* shared secrets and on every public value exchanged, so it stays secure if either ML-KEM-768 or X25519 holds.
- **One TypeScript module for both runtimes**: the same `protocol.ts` runs in the browser (bundled by a single `esbuild` command) and in Node 24. It uses `@noble/post-quantum` and `@noble/curves` for the asymmetric parts and Web Crypto for HKDF and AES-GCM.
- **Measured trade-offs**: ops/s for keygen, encaps and decaps in pure JS and native OpenSSL, plus bytes on the wire.
- Tests for round trips, directional keys, ML-KEM implicit rejection and AES-GCM tamper detection, plus an HTTP end-to-end test.

## Architecture

```mermaid
sequenceDiagram
  autonumber
  participant B as Browser (protocol.ts + client.ts)
  participant S as Node server (server.ts + protocol.ts)
  Note over B: (dk, ek) ← ML-KEM-768.KeyGen()<br/>(a, A) ← X25519.KeyGen()
  B->>S: POST /api/handshake { ek (1184 B), A (32 B) }
  Note over S: (ct, ss_kem) ← Encaps(ek)<br/>(b, B) ← X25519.KeyGen(), ss_ec ← X25519(b, A)<br/>th ← SHA-256(label ‖ ek ‖ A ‖ ct ‖ B)<br/>k_cs, k_sc ← HKDF(ss_kem ‖ ss_ec, th)
  S-->>B: { sessionId, ct (1088 B), B (32 B), th }
  Note over B: ss_kem ← Decaps(dk, ct), ss_ec ← X25519(a, B)<br/>same th, k_cs, k_sc (checks th)
  B->>S: POST /api/message { sessionId, AES-256-GCM(k_cs, msg, aad = sessionId) }
  S-->>B: AES-256-GCM(k_sc, reply, aad = sessionId)
```

## Quick start

```bash
pnpm install
pnpm start          # bundles src/browser.ts → public/app.js, serves http://localhost:3000
pnpm bench          # benchmark (≈ 20 s); `pnpm bench 300` for a quick run
pnpm test && pnpm typecheck
```

Open http://localhost:3000, click **Run handshake**, then **Send encrypted**. `localhost` counts as a secure context, so Web Crypto is available in the browser.

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` | `3000` | HTTP port for `pnpm start` |

`pnpm bench [ms]` takes an optional time per measurement (default `1000`).

## How it works

- **`src/protocol.ts`** holds all the cryptography, and it is the only file you need to read:
  - `clientStart()` creates ephemeral ML-KEM-768 and X25519 key pairs.
  - `serverRespond(hello)` validates input lengths, encapsulates to the client's ML-KEM key and does X25519 with a fresh server key. noble rejects low-order X25519 points.
  - `clientFinish()` decapsulates and does X25519.
  - `deriveKeys()` is the combiner:
    ```
    ikm  = ss_mlkem ‖ ss_x25519                       (ML-KEM first, same order as X25519MLKEM768 in TLS)
    th   = SHA-256(label ‖ ek_mlkem ‖ A ‖ ct_mlkem ‖ B)
    k_cs = HKDF-SHA256(salt = label, ikm, info = "c2s" ‖ th)
    k_sc = HKDF-SHA256(salt = label, ikm, info = "s2c" ‖ th)
    ```
    Hashing the public keys and ciphertext into the key prevents "mix-and-match" attacks, where pieces of different handshakes are spliced together. The X-Wing combiner has the same goal. Separate keys per direction mean the two sides never encrypt under the same key/nonce space.
  - `seal()` and `open()` are AES-256-GCM with a 96-bit random nonce, with the `sessionId` as associated data.
- **`src/client.ts`** runs the HTTP flow and timing. The browser bundle and the Node tests share it.
- **`src/server.ts`** is a plain `node:http` server with no framework. It serves the page and two JSON endpoints, caps request bodies at 16 KB, and keeps sessions in a `Map`.
- **`bench/bench.ts`** is a timed-loop benchmark. All sizes in its output come from real objects, not constants.

One property worth noticing, covered by a test: **ML-KEM does not fail on a tampered ciphertext**. FIPS 203 specifies *implicit rejection*: decapsulation returns a pseudo-random, unrelated secret. The tampering only becomes visible when the AES-GCM tag check fails. This is one reason a KEM shared secret should never be used without key confirmation or an AEAD on top.

## Results

All numbers measured on **2026-12-17** on an **Apple M3 Pro (11 cores), macOS (Darwin 24.1.0, arm64), Node v24.13.0 with OpenSSL 3.5.4**, `@noble/post-quantum` 0.8.0, `@noble/curves` 2.5.0. Each cell is a 1000 ms timed loop on one thread after warm-up. Raw output is in [`results/bench-2026-12-17.md`](results/bench-2026-12-17.md).

| Implementation | keygen ops/s | encaps ops/s | decaps ops/s |
| --- | ---: | ---: | ---: |
| ML-KEM-768 · @noble/post-quantum (pure JS) | 17,251 | 15,855 | 12,841 |
| ML-KEM-768 · node:crypto (OpenSSL, native) | 31,820 | 50,926 | 38,920 |
| X25519 · @noble/curves (pure JS) | 2,738 | 635 | 841 |
| X25519 · node:crypto (OpenSSL, native) | 28,147 | 13,910 | 28,068 |
| X-Wing (ML-KEM-768 + X25519) · @noble/post-quantum | 2,245 | 483 | 540 |

For X25519, "encaps" means ephemeral keygen + one DH and "decaps" means one DH, which is how DHKEM uses it.

Full handshake of this demo in one process (client keygen + server encaps/DH + client decaps/DH + HKDF on both sides): **267 handshakes/s (3.74 ms each)**.

| Bytes on the wire | client → server | server → client |
| --- | ---: | ---: |
| X25519 | 32 | 32 |
| ML-KEM-768 | 1184 (encapsulation key) | 1088 (ciphertext) |
| Hybrid, raw (same as the TLS X25519MLKEM768 key shares) | 1216 | 1120 |
| Hybrid, this demo's JSON + base64url bodies | 1662 | 1670 |
| X-Wing | 1216 | 1120 |

**In the browser** (embedded Chromium 156 on the same machine, localhost, 10 consecutive warm handshakes):

| Step | Range |
| --- | --- |
| Client keygen (ML-KEM-768 + X25519) | 1.1–2.8 ms |
| `POST /api/handshake` round trip, including server work | 9.7–14.4 ms |
| Decapsulate + X25519 + HKDF | 1.5–2.3 ms |

The first, cold handshake took 21.9 ms for keygen while the JIT warmed up.

What the numbers say:
- **The PQ cost is bytes, not CPU.** In native code, ML-KEM-768 encapsulation is ~3.7× *faster* than an X25519 ephemeral keygen + DH (50,926 vs 13,910 ops/s). The cost is size: the hybrid key shares are 38× (client) and 35× (server) larger than X25519 alone.
- **In pure JS it is X25519, not ML-KEM, that is slow.** ML-KEM's arithmetic uses small integers in typed arrays, while X25519 in JS needs BigInt field arithmetic. noble's ML-KEM-768 encaps is ~25× faster than noble's X25519 keygen + DH. In this demo's handshake, and in X-Wing, most of the time goes to the X25519 half.
- **Native ML-KEM in Node 24 is 1.8–3.2× faster than noble.** On a server, `crypto.encapsulate()` and `crypto.decapsulate()` are worth using, and `crypto.subtle` also exposes ML-KEM there as an experimental API. In the browser, a pure-JS library is still the portable option.

## Where this breaks

- **No authentication.** Nothing proves the server is who it claims to be, so an active attacker can run two handshakes and relay traffic. Real protocols sign the transcript (TLS 1.3 CertificateVerify), encapsulate to a server key the client already trusts (as HPKE and KEMTLS do), or simply run over TLS.
- **Home-made combiner.** It follows the usual pattern (both secrets plus transcript into HKDF) but has had no formal analysis. X-Wing and the IRTF CFRG hybrid-KEM drafts are the vetted options.
- **No replay or ordering protection.** Random nonces have no sequence numbers, so a captured `/api/message` can be replayed. Random 96-bit nonces also cap a key at about 2³² messages.
- **Server state and DoS.** Sessions live in memory and never expire. Each handshake costs server CPU and is not rate-limited.
- **JavaScript is not a constant-time environment.** noble aims for algorithmic constant time, but the JIT and GC make no guarantees. For high-value keys use native code or HSM/KMS.
- **The benchmarks come from one machine with a simple timed loop.** Expect ±5–10% between runs, and different ratios on x86 and in other browsers.

## Project structure

```
src/
  protocol.ts    hybrid KEM + combiner + AES-GCM + base64url (shared browser/Node)
  client.ts      HTTP handshake + messaging (shared browser/Node)
  server.ts      node:http server, static files + JSON API
  browser.ts     DOM glue for public/index.html
public/index.html
bench/bench.ts   ops/s and bytes on the wire
test/
  protocol.test.ts   round trip, directional keys, tamper detection, input validation
  server.test.ts     HTTP end to end, tampered message, bad input
results/         raw benchmark output used in this README
```

Related: [pq-tls-checker](https://github.com/folfer/pq-tls-checker) shows the same hybrid (X25519MLKEM768) in real TLS handshakes.

## 🇧🇷 Resumo em português

**O que é:** uma demonstração de acordo de chaves **híbrido pós-quântico** entre o navegador e um servidor Node 24. O navegador gera um par **ML-KEM-768** (FIPS 203) e um par **X25519**. O servidor encapsula e responde com a própria chave X25519, e os dois lados derivam as chaves com **HKDF-SHA256** sobre os dois segredos e o hash do *transcript*. A partir daí as mensagens trafegam com **AES-256-GCM**. O mesmo `protocol.ts` roda no browser e no Node. Os testes cobrem ida e volta, adulteração (o ML-KEM devolve um segredo diferente em vez de erro, a chamada *implicit rejection*) e o fluxo HTTP completo.

**Como rodar:** `pnpm install && pnpm start`, depois abra http://localhost:3000. O benchmark roda com `pnpm bench`. Num Apple M3 Pro com Node 24.13, o ML-KEM-768 nativo (OpenSSL) fez 50.926 encapsulamentos/s, contra 13.910 keygen+DH/s do X25519 nativo. O custo real do pós-quântico está nos **bytes**: 1216 B/1120 B contra 32 B/32 B. Em JS puro, quem pesa é o X25519 (BigInt), não o ML-KEM.

**Aviso:** é código educacional, não um protocolo auditado. Não há autenticação, então ele não resiste a um man-in-the-middle ativo. Em produção, use TLS 1.3 com X25519MLKEM768, ou um KEM híbrido especificado como o X-Wing.

## License

[MIT](LICENSE) © 2026 Victor Calazans
