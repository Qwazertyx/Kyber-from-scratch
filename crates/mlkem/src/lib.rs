//! # kyber-from-scratch
//!
//! ML-KEM (FIPS 203, formerly "Kyber") written from scratch with no
//! dependencies, to learn how post-quantum key exchange works.
//!
//! **Not for production.** This code is checked against NIST's official
//! test vectors, but it is not constant time and has not been audited.
//!
//! - [`kem`]: ML-KEM-512/768/1024, plus a traced run for teaching.
//! - [`poly`]: polynomial arithmetic modulo 3329, the NTT, encodings.
//! - [`keccak`]: SHA3-256, SHA3-512, SHAKE128, SHAKE256.
//! - [`toy`]: a tiny Learning With Errors scheme with numbers you can read.
//! - [`attack`]: LLL lattice reduction, breaking the toy scheme when it is
//!   small and failing when it grows.

pub mod attack;
pub mod keccak;
pub mod kem;
pub mod poly;
pub mod toy;

pub use kem::{ML_KEM_512, ML_KEM_768, ML_KEM_1024, Params, decaps, encaps, keygen};

/// Hexadecimal helpers used by tests, the demo and the docs.
pub mod hex {
    pub fn encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Decode a hex string (either case). Returns `None` on bad input.
    pub fn decode(s: &str) -> Option<Vec<u8>> {
        if s.len() % 2 != 0 {
            return None;
        }
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
            .collect()
    }
}
