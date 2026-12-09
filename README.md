<div align="center">

# kyber-from-scratch

**ML-KEM (Kyber), the post-quantum key exchange, written from scratch to understand how it works and how it could break.**

[![CI](https://github.com/Qwazertyx/kyber-from-scratch/actions/workflows/ci.yml/badge.svg)](https://github.com/Qwazertyx/kyber-from-scratch/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Rust 1.85+](https://img.shields.io/badge/rust-1.85%2B-orange.svg)](https://www.rust-lang.org)
[![Live demo](https://img.shields.io/badge/demo-kyber--from--scratch.vercel.app-8ab4ff.svg)](https://kyber-from-scratch.vercel.app)

[**▶ Interactive demo**](https://kyber-from-scratch.vercel.app) · [How it works](#how-ml-kem-works-in-five-minutes) · [Attacks](#how-could-it-break) · [Code tour](#code-tour)

<img src="docs/screenshot.png" alt="The demo: toy Kyber step by step, with Bob's decryption shown on a dial" width="820">

</div>

> [!WARNING]
> **Educational code. Do not use it to protect real data.** It passes NIST's official test vectors,
> but it is not constant time and has not been audited. For real use, pick an audited library such as
> [`aws-lc-rs`](https://github.com/aws/aws-lc-rs), [`liboqs`](https://github.com/open-quantum-safe/liboqs)
> or the RustCrypto [`ml-kem`](https://crates.io/crates/ml-kem) crate.

## What is in here

| | |
|---|---|
| **ML-KEM-512 / 768 / 1024** | The full FIPS 203 standard in about 1000 lines of commented Rust, tests included: SHA-3 and SHAKE, the NTT, sampling, encoding, compression, K-PKE, and the Fujisaki-Okamoto transform. No dependencies. |
| **Verified** | Byte-for-byte against all 240 of NIST's official [ACVP](https://github.com/usnistgov/ACVP-Server) test vectors: key generation, encapsulation, decapsulation (including tampered ciphertexts) and key checks. |
| **A toy version** | The same scheme with 4 unknowns modulo 97, small enough to follow by hand. |
| **An attack** | The LLL lattice-reduction algorithm and the "primal attack" that recovers the toy secret from the public key alone, until the dimension grows and it stops working. |
| **A web demo** | All of the above compiled to WebAssembly, with step-by-step visuals: **[kyber-from-scratch.vercel.app](https://kyber-from-scratch.vercel.app)** |

## Why this matters now

Public-key cryptography lets two strangers agree on a secret over a public channel. The schemes used
for this until recently, RSA and elliptic curves, would be broken by **Shor's algorithm** on a large
enough quantum computer. Encrypted traffic recorded today could be decrypted once such a machine exists
("harvest now, decrypt later"), so the migration has to happen *before* it exists.

- **August 2024**: NIST publishes **FIPS 203 (ML-KEM)**, the standardised version of Kyber.
- Chrome, Firefox, Cloudflare and others already use it in TLS, combined with X25519 (`X25519MLKEM768`).
- **2025–2026**: estimates of the quantum resources needed to break RSA-2048 keep falling, from about
  20 million noisy qubits (2019) to under a million (2025) and, under different hardware assumptions,
  tens of thousands (2026).
- **2026**: an AI model found an attack on **HAWK**, a post-quantum *signature* candidate, which was then
  withdrawn from NIST's process. In December 2026 the NSA asked operators to accelerate the move to
  post-quantum cryptography. ML-KEM itself was not affected.

Understanding what ML-KEM does, and where its security really comes from, is the point of this project.

## Quick start

```sh
git clone https://github.com/Qwazertyx/kyber-from-scratch
cd kyber-from-scratch
cargo test --workspace                                   # unit tests + 240 NIST vectors
cargo run --release -p mlkem --example attack_sweep      # how far does LLL get?
```

As a library (deterministic API: you supply the randomness):

```rust
use mlkem::{ML_KEM_768, keygen, encaps, decaps};

// In real code, d, z and m must come from a secure random source.
let keys = keygen(&ML_KEM_768, &[1; 32], &[2; 32]);          // Bob
let (alice_key, ciphertext) = encaps(&ML_KEM_768, &keys.ek, &[3; 32])?; // Alice
let bob_key = decaps(&ML_KEM_768, &keys.dk, &ciphertext)?;   // Bob
assert_eq!(alice_key, bob_key);                              // shared 32-byte secret
```

Run the demo locally (needs the `wasm32-unknown-unknown` target and `wasm-bindgen-cli`, see
[`scripts/build-web.sh`](scripts/build-web.sh)):

```sh
./scripts/build-web.sh && python3 -m http.server -d web 8000   # open http://localhost:8000
```

## How ML-KEM works in five minutes

### 1. The hard problem: Learning With Errors

Solving a system of linear equations is easy (Gaussian elimination). Add a **small random error** to
every equation, do all arithmetic **modulo q**, and use hundreds of unknowns, and nobody knows an
efficient way to recover the unknowns, with classical or quantum computers. That is the
*Learning With Errors* (LWE) problem.

```
easy:  A·s     = t           →  s = A⁻¹·t
hard:  A·s + e = t  (mod q)  →  s = ???      (e small and unknown)
```

### 2. The toy scheme (section 1 of the demo, [`toy.rs`](crates/mlkem/src/toy.rs))

```
Bob     secret s, noise e (small)     publishes  t = A·s + e
Alice   random r, e₁, e₂ (small)      sends      u = Aᵀ·r + e₁
                                                 v = t·r + e₂ + bit·⌈q/2⌋
Bob     w = v − s·u = bit·⌈q/2⌋ + (e·r + e₂ − s·e₁)
                      └ message ┘   └─ small noise ─┘
        → near 0: bit 0, near q/2: bit 1
```

Everything cancels for Bob because he knows `s`. The eavesdropper sees `A, t, u, v` and would have
to solve LWE to cancel anything.

### 3. From the toy to the real thing ([`kem.rs`](crates/mlkem/src/kem.rs), [`poly.rs`](crates/mlkem/src/poly.rs))

| Toy | ML-KEM | Why |
|---|---|---|
| integers mod 97 | polynomials of 256 coefficients mod **3329**, in `Z_q[X]/(X²⁵⁶+1)` | 256 message bits per ciphertext, compact keys |
| `n × n` matrix | `k × k` matrix of polynomials (k = 2, 3, 4) | security level (512 / 768 / 1024) |
| schoolbook products | **NTT** (a Fourier transform over integers) | multiplication in O(n log n) |
| `A` stored in the key | `A` regenerated from a 32-byte seed with **SHAKE128** | public key of 1184 bytes instead of ~28 KB |
| uniform noise | **centred binomial** noise (η = 2 or 3) | easy to sample, well-analysed |
| full `u`, `v` | **compressed** to 10–11 and 4–5 bits per coefficient | ~1 KB ciphertexts; rounding is just more noise |
| encrypts a bit | encapsulates a **32-byte key** | then use AES or ChaCha20 for the data |
| — | **Fujisaki–Okamoto transform**: Bob re-encrypts and compares | defeats chosen-ciphertext attacks (see below) |

Sizes for ML-KEM-768: public key **1184 B**, private key **2400 B**, ciphertext **1088 B**, shared key **32 B**.

### 4. Implicit rejection

If the ciphertext was modified, decapsulation does not return an error: it returns a pseudo-random key
`SHAKE256(z ‖ c)` derived from a secret `z`. An attacker who sends malformed ciphertexts learns nothing
from the answers, which closes the door to attacks that probe for decryption failures. The demo's
**"Flip one bit of the ciphertext"** button shows it.

## How could it break?

A summary of the known avenues, and where this repository lets you experiment.

| Avenue | Status for ML-KEM | Try it here |
|---|---|---|
| **Brute force** | Hopeless: the secret space is beyond 2⁵⁰⁰. | — |
| **Lattice reduction** (LLL, BKZ, sieving) | The best known attacks. Parameters are chosen so they need about **2¹⁸⁰** operations for ML-KEM-768. | ✅ [`attack.rs`](crates/mlkem/src/attack.rs), demo section 3 |
| **Exploiting algebraic structure** | Polynomials give the lattice symmetries; this is how **HAWK** fell in 2026. No useful structure is known for ML-KEM. | — |
| **Decryption-failure attacks** | Blocked by the FO transform and a failure rate below 2⁻¹³⁸. | demo: tamper button |
| **Shor's algorithm** | Does not apply: LWE has no hidden periodic structure. | — |
| **Grover's algorithm** | Only a modest speed-up of parts of lattice attacks (≈ 2¹⁸⁰ → 2¹⁶⁵). | — |
| **A new quantum algorithm** | None known. A 2024 preprint claimed one; a bug was found within ten days. | — |
| **Timing side channels** | **Real.** *KyberSlash* (2024): a secret-dependent division leaked keys in several libraries. | ⚠️ this code is not constant time |
| **Power / EM analysis, fault injection** | Real on hardware with physical access; needs masking and redundancy. | — |
| **Bad randomness, bugs, stolen keys** | The most common real-world failures, for every algorithm. | — |

### The attack in this repository

The public key `t = A·s + e` means the vector `(s, e, 1)` belongs to the lattice of integer vectors
`(x, y, c)` with `A·x + y − c·t ≡ 0 (mod q)`. That vector is **very short** (its entries are in −2..2)
while typical lattice vectors have entries around q. LLL looks for short vectors:

```
cargo run --release -p mlkem --example attack_sweep

   n    dim  success   time/run
  10     21     5/5    0.5 ms
  30     61     5/5     27 ms
  50    101     5/5    174 ms
  60    121     5/5    396 ms
  70    141     1/5    677 ms     ← LLL starts missing
  80    161     0/5    873 ms
 100    201     0/5    2.1 s
```

(q = 3329, noise in −2..2, as in Kyber; one machine, your timings will differ.)

LLL only guarantees vectors within an exponential factor of the shortest, so once the gap between
the hidden vector and "typical" vectors stops being large enough, it fails. Stronger algorithms (BKZ)
push the limit higher, but ML-KEM-768 corresponds to a lattice of dimension about **1500**.

## Code tour

```
crates/mlkem/src/
  keccak.rs    SHA3-256/512, SHAKE128/256 (FIPS 202)
  poly.rs      arithmetic mod 3329, NTT, ByteEncode/Decode, Compress, SampleNTT, CBD
  kem.rs       K-PKE + ML-KEM (FIPS 203 algorithms 13–18), key checks, traced runs
  toy.rs       the 4-unknown teaching scheme
  attack.rs    LLL + primal embedding attack
crates/mlkem/tests/acvp.rs      240 NIST ACVP vectors
crates/mlkem/examples/          attack_sweep
crates/mlkem-wasm/              WebAssembly bindings for the demo
web/                            static demo site (HTML/CSS/JS, no framework)
scripts/                        WASM build, smoke test, ACVP vector converter
```

Suggested reading order: `toy.rs` → `poly.rs` (NTT tests show it equals schoolbook multiplication) →
`kem.rs` next to [FIPS 203](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf) → `attack.rs`.

## How it is tested

| What | How |
|---|---|
| ML-KEM correctness | 240 official NIST ACVP vectors (keygen, encaps, decaps incl. tampered ciphertexts, key checks) |
| SHA-3 / SHAKE | Known-answer tests, multi-block inputs, incremental squeezing |
| NTT | Round trip, and NTT multiplication equals schoolbook multiplication mod X²⁵⁶+1 |
| Encoding, compression | Round trips for every bit width, compression error bound |
| Toy scheme | 4000 encryptions round-trip; too much noise provably breaks decryption |
| Attack | Recovers the secret at n = 20, fails at n = 85; LLL preserves the lattice |
| Web build | Node smoke test of the WASM API, CI on Linux, macOS and Windows, MSRV 1.85 |

## Further reading

- [FIPS 203: ML-KEM](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf), the standard
- Filippo Valsorda, [*Enough Polynomials and Linear Algebra to Implement Kyber*](https://words.filippo.io/kyber-math/)
- [C2SP CCTV ML-KEM test vectors](https://c2sp.org/CCTV/ML-KEM)
- Oded Regev, *On Lattices, Learning with Errors, Random Linear Codes, and Cryptography* (2005), the origin of LWE
- Martin Albrecht et al., the [Lattice Estimator](https://github.com/malb/lattice-estimator), to compute attack costs
- [KyberSlash](https://kyberslash.cr.yp.to/), the timing attack

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT)
at your option. The NIST test vectors in `crates/mlkem/tests/vectors/` come from the
[ACVP-Server](https://github.com/usnistgov/ACVP-Server) repository (public domain, U.S. government work).
