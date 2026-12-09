//! K-PKE and ML-KEM (FIPS 203, sections 5 to 7).
//!
//! K-PKE is the core public-key encryption scheme: Learning With Errors over
//! module lattices. ML-KEM wraps it with hashing (the Fujisaki-Okamoto
//! transform) so that tampered ciphertexts are detected and rejected.

use crate::keccak::{sha3_256, sha3_512, shake256};
use crate::poly::{self, Poly};

/// One of the three ML-KEM parameter sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub name: &'static str,
    /// Number of polynomials per vector (module rank).
    pub k: usize,
    /// Noise width of the secret and of the encryption randomness.
    pub eta1: usize,
    /// Noise width of the encryption errors.
    pub eta2: usize,
    /// Bits kept per coefficient of `u` and `v` in the ciphertext.
    pub du: u32,
    pub dv: u32,
}

pub const ML_KEM_512: Params = Params {
    name: "ML-KEM-512",
    k: 2,
    eta1: 3,
    eta2: 2,
    du: 10,
    dv: 4,
};
pub const ML_KEM_768: Params = Params {
    name: "ML-KEM-768",
    k: 3,
    eta1: 2,
    eta2: 2,
    du: 10,
    dv: 4,
};
pub const ML_KEM_1024: Params = Params {
    name: "ML-KEM-1024",
    k: 4,
    eta1: 2,
    eta2: 2,
    du: 11,
    dv: 5,
};

impl Params {
    pub fn by_name(name: &str) -> Option<Params> {
        [ML_KEM_512, ML_KEM_768, ML_KEM_1024]
            .into_iter()
            .find(|p| p.name == name)
    }

    /// Encapsulation (public) key size in bytes.
    pub fn ek_len(&self) -> usize {
        384 * self.k + 32
    }

    /// Decapsulation (private) key size in bytes.
    pub fn dk_len(&self) -> usize {
        768 * self.k + 96
    }

    /// Ciphertext size in bytes.
    pub fn ct_len(&self) -> usize {
        32 * (self.du as usize * self.k + self.dv as usize)
    }
}

/// Errors for malformed inputs. ML-KEM never reports a wrong ciphertext:
/// it returns an unrelated key instead (implicit rejection).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// A key or ciphertext has the wrong length.
    Length {
        what: &'static str,
        expected: usize,
        got: usize,
    },
    /// Encapsulation key with a coefficient >= q (FIPS 203, 7.2 modulus check).
    EkNotReduced,
    /// Decapsulation key whose stored hash does not match its public part.
    DkHashMismatch,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Length {
                what,
                expected,
                got,
            } => {
                write!(f, "{what} must be {expected} bytes, got {got}")
            }
            Error::EkNotReduced => write!(f, "encapsulation key is not reduced modulo q"),
            Error::DkHashMismatch => write!(f, "decapsulation key hash check failed"),
        }
    }
}

impl std::error::Error for Error {}

fn check_len(what: &'static str, bytes: &[u8], expected: usize) -> Result<(), Error> {
    if bytes.len() == expected {
        Ok(())
    } else {
        Err(Error::Length {
            what,
            expected,
            got: bytes.len(),
        })
    }
}

/// PRF_eta(s, b) = SHAKE256(s || b), 64 * eta bytes, then CBD sampling.
fn sample_noise(seed: &[u8; 32], nonce: &mut u8, eta: usize) -> Poly {
    let bytes: [u8; 192] = shake256(&[seed, &[*nonce]]);
    *nonce += 1;
    poly::sample_cbd(&bytes[..64 * eta], eta)
}

/// The public matrix A, sampled directly in the NTT domain from the seed rho.
/// `a[i][j]` is SampleNTT(rho || j || i).
fn matrix(p: &Params, rho: &[u8; 32]) -> Vec<Vec<Poly>> {
    (0..p.k)
        .map(|i| {
            (0..p.k)
                .map(|j| poly::sample_ntt(rho, j as u8, i as u8))
                .collect()
        })
        .collect()
}

/// Sum over j of a[j] * b[j], all in the NTT domain.
fn dot(a: impl Iterator<Item = Poly>, b: &[Poly]) -> Poly {
    a.zip(b).fold(poly::ZERO, |acc, (x, y)| {
        poly::add(&acc, &poly::mul_ntt(&x, y))
    })
}

/// Every intermediate value of one K-PKE run, for the web demo and the docs.
#[derive(Clone, Debug)]
pub struct Trace {
    pub s: Vec<Poly>,
    pub e: Vec<Poly>,
    pub y: Vec<Poly>,
    pub e1: Vec<Poly>,
    pub e2: Poly,
    pub u: Vec<Poly>,
    pub v: Poly,
    /// v - s.u before rounding: the message plus the leftover noise.
    pub w: Poly,
}

impl Default for Trace {
    fn default() -> Self {
        Trace {
            s: vec![],
            e: vec![],
            y: vec![],
            e1: vec![],
            e2: poly::ZERO,
            u: vec![],
            v: poly::ZERO,
            w: poly::ZERO,
        }
    }
}

/// Internal helper so tracing costs nothing when not requested.
struct TraceWrap(Option<Trace>);

/// K-PKE.KeyGen (algorithm 13). Returns (ek_pke, dk_pke).
fn pke_keygen(p: &Params, d: &[u8; 32], trace: &mut TraceWrap) -> (Vec<u8>, Vec<u8>) {
    let g = sha3_512(&[d, &[p.k as u8]]);
    let rho: [u8; 32] = g[..32].try_into().unwrap();
    let sigma: [u8; 32] = g[32..].try_into().unwrap();
    let a = matrix(p, &rho);
    let mut nonce = 0;
    let s: Vec<Poly> = (0..p.k)
        .map(|_| sample_noise(&sigma, &mut nonce, p.eta1))
        .collect();
    let e: Vec<Poly> = (0..p.k)
        .map(|_| sample_noise(&sigma, &mut nonce, p.eta1))
        .collect();
    let s_hat: Vec<Poly> = s.iter().map(poly::ntt).collect();
    let e_hat: Vec<Poly> = e.iter().map(poly::ntt).collect();
    // t = A s + e, the LWE instance that hides s
    let t_hat: Vec<Poly> = (0..p.k)
        .map(|i| poly::add(&dot(a[i].iter().copied(), &s_hat), &e_hat[i]))
        .collect();

    let mut ek = Vec::with_capacity(p.ek_len());
    for t in &t_hat {
        poly::byte_encode(t, 12, &mut ek);
    }
    ek.extend_from_slice(&rho);
    let mut dk = Vec::with_capacity(384 * p.k);
    for s in &s_hat {
        poly::byte_encode(s, 12, &mut dk);
    }
    if let Some(t) = &mut trace.0 {
        t.s = s;
        t.e = e;
    }
    (ek, dk)
}

/// K-PKE.Encrypt (algorithm 14): encrypt the 32-byte message `m` using the
/// 32 bytes of randomness `r`.
fn pke_encrypt(
    p: &Params,
    ek: &[u8],
    m: &[u8; 32],
    r: &[u8; 32],
    trace: &mut TraceWrap,
) -> Vec<u8> {
    let t_hat: Vec<Poly> = (0..p.k)
        .map(|i| poly::byte_decode(&ek[384 * i..384 * (i + 1)], 12))
        .collect();
    let rho: [u8; 32] = ek[384 * p.k..].try_into().unwrap();
    let a = matrix(p, &rho);
    let mut nonce = 0;
    let y: Vec<Poly> = (0..p.k)
        .map(|_| sample_noise(r, &mut nonce, p.eta1))
        .collect();
    let e1: Vec<Poly> = (0..p.k)
        .map(|_| sample_noise(r, &mut nonce, p.eta2))
        .collect();
    let e2 = sample_noise(r, &mut nonce, p.eta2);
    let y_hat: Vec<Poly> = y.iter().map(poly::ntt).collect();

    // u = A^T y + e1
    let u: Vec<Poly> = (0..p.k)
        .map(|i| {
            poly::add(
                &poly::ntt_inv(&dot((0..p.k).map(|j| a[j][i]), &y_hat)),
                &e1[i],
            )
        })
        .collect();
    // v = t^T y + e2 + mu, where mu puts each message bit at 0 or about q/2
    let mu = poly::decompress(&poly::byte_decode(m, 1), 1);
    let v = poly::add(
        &poly::add(&poly::ntt_inv(&dot(t_hat.into_iter(), &y_hat)), &e2),
        &mu,
    );

    let mut c = Vec::with_capacity(p.ct_len());
    for ui in &u {
        poly::byte_encode(&poly::compress(ui, p.du), p.du, &mut c);
    }
    poly::byte_encode(&poly::compress(&v, p.dv), p.dv, &mut c);
    if let Some(t) = &mut trace.0 {
        t.y = y;
        t.e1 = e1;
        t.e2 = e2;
        t.u = u;
        t.v = v;
    }
    c
}

/// K-PKE.Decrypt (algorithm 15).
fn pke_decrypt(p: &Params, dk_pke: &[u8], c: &[u8], trace: &mut TraceWrap) -> [u8; 32] {
    let du_bytes = 32 * p.du as usize;
    let u: Vec<Poly> = (0..p.k)
        .map(|i| {
            poly::decompress(
                &poly::byte_decode(&c[du_bytes * i..du_bytes * (i + 1)], p.du),
                p.du,
            )
        })
        .collect();
    let v = poly::decompress(&poly::byte_decode(&c[du_bytes * p.k..], p.dv), p.dv);
    let s_hat: Vec<Poly> = (0..p.k)
        .map(|i| poly::byte_decode(&dk_pke[384 * i..384 * (i + 1)], 12))
        .collect();
    // w = v - s^T u = message + small noise; rounding removes the noise
    let su = poly::ntt_inv(&dot(u.iter().map(poly::ntt), &s_hat));
    let w = poly::sub(&v, &su);
    let mut m = Vec::with_capacity(32);
    poly::byte_encode(&poly::compress(&w, 1), 1, &mut m);
    if let Some(t) = &mut trace.0 {
        t.w = w;
    }
    m.try_into().unwrap()
}

/// A key pair. `ek` is public, `dk` must stay secret.
#[derive(Clone, Debug)]
pub struct KeyPair {
    pub ek: Vec<u8>,
    pub dk: Vec<u8>,
}

/// ML-KEM.KeyGen_internal (algorithm 16), deterministic from the two 32-byte
/// seeds `d` and `z`. Real use must draw them from a secure random source.
pub fn keygen(p: &Params, d: &[u8; 32], z: &[u8; 32]) -> KeyPair {
    keygen_traced(p, d, z, &mut TraceWrap(None))
}

fn keygen_traced(p: &Params, d: &[u8; 32], z: &[u8; 32], trace: &mut TraceWrap) -> KeyPair {
    let (ek, dk_pke) = pke_keygen(p, d, trace);
    let mut dk = dk_pke;
    dk.extend_from_slice(&ek);
    dk.extend_from_slice(&sha3_256(&[&ek]));
    dk.extend_from_slice(z);
    KeyPair { ek, dk }
}

/// Encapsulation key check (FIPS 203, 7.2): right length and every
/// coefficient below q.
pub fn check_ek(p: &Params, ek: &[u8]) -> Result<(), Error> {
    check_len("encapsulation key", ek, p.ek_len())?;
    for i in 0..p.k {
        let chunk = &ek[384 * i..384 * (i + 1)];
        let mut again = Vec::with_capacity(384);
        poly::byte_encode(&poly::byte_decode(chunk, 12), 12, &mut again);
        if again != chunk {
            return Err(Error::EkNotReduced);
        }
    }
    Ok(())
}

/// Decapsulation key check (FIPS 203, 7.3): right length and the stored
/// hash H(ek) matches the embedded encapsulation key.
pub fn check_dk(p: &Params, dk: &[u8]) -> Result<(), Error> {
    check_len("decapsulation key", dk, p.dk_len())?;
    let ek = &dk[384 * p.k..768 * p.k + 32];
    let h = &dk[768 * p.k + 32..768 * p.k + 64];
    if sha3_256(&[ek]) != h {
        return Err(Error::DkHashMismatch);
    }
    Ok(())
}

/// ML-KEM.Encaps_internal (algorithm 17): returns (shared key, ciphertext)
/// for the 32 random bytes `m`.
pub fn encaps(p: &Params, ek: &[u8], m: &[u8; 32]) -> Result<([u8; 32], Vec<u8>), Error> {
    encaps_traced(p, ek, m, &mut TraceWrap(None))
}

fn encaps_traced(
    p: &Params,
    ek: &[u8],
    m: &[u8; 32],
    trace: &mut TraceWrap,
) -> Result<([u8; 32], Vec<u8>), Error> {
    check_ek(p, ek)?;
    let g = sha3_512(&[m, &sha3_256(&[ek])]);
    let key: [u8; 32] = g[..32].try_into().unwrap();
    let r: [u8; 32] = g[32..].try_into().unwrap();
    Ok((key, pke_encrypt(p, ek, m, &r, trace)))
}

/// ML-KEM.Decaps_internal (algorithm 18). A modified ciphertext does not
/// cause an error: it yields a pseudo-random key derived from the secret
/// `z`, so an attacker learns nothing from the failure.
pub fn decaps(p: &Params, dk: &[u8], c: &[u8]) -> Result<[u8; 32], Error> {
    decaps_traced(p, dk, c, &mut TraceWrap(None))
}

fn decaps_traced(
    p: &Params,
    dk: &[u8],
    c: &[u8],
    trace: &mut TraceWrap,
) -> Result<[u8; 32], Error> {
    check_len("decapsulation key", dk, p.dk_len())?;
    check_len("ciphertext", c, p.ct_len())?;
    let dk_pke = &dk[..384 * p.k];
    let ek = &dk[384 * p.k..768 * p.k + 32];
    let h = &dk[768 * p.k + 32..768 * p.k + 64];
    let z = &dk[768 * p.k + 64..];

    let m2 = pke_decrypt(p, dk_pke, c, trace);
    let g = sha3_512(&[&m2, h]);
    let key: [u8; 32] = g[..32].try_into().unwrap();
    let r: [u8; 32] = g[32..].try_into().unwrap();
    let rejected: [u8; 32] = shake256(&[z, c]);
    // Fujisaki-Okamoto: re-encrypt and compare with what we received
    let c2 = pke_encrypt(p, ek, &m2, &r, &mut TraceWrap(None));
    Ok(if ct_eq(c, &c2) { key } else { rejected })
}

/// Compare without stopping at the first difference.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// One full exchange with every intermediate value recorded: what the web
/// demo shows step by step.
#[derive(Clone, Debug)]
pub struct Exchange {
    pub keys: KeyPair,
    pub ciphertext: Vec<u8>,
    pub sender_key: [u8; 32],
    pub receiver_key: [u8; 32],
    pub trace: Trace,
}

/// Run keygen, encaps and decaps once, recording the intermediate values.
pub fn exchange(p: &Params, d: &[u8; 32], z: &[u8; 32], m: &[u8; 32]) -> Exchange {
    let mut trace = TraceWrap(Some(Trace::default()));
    let keys = keygen_traced(p, d, z, &mut trace);
    let (sender_key, ciphertext) =
        encaps_traced(p, &keys.ek, m, &mut trace).expect("own key is valid");
    let receiver_key =
        decaps_traced(p, &keys.dk, &ciphertext, &mut trace).expect("own key is valid");
    Exchange {
        keys,
        ciphertext,
        sender_key,
        receiver_key,
        trace: trace.0.unwrap(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_fips_203_table_3() {
        assert_eq!(
            (
                ML_KEM_512.ek_len(),
                ML_KEM_512.dk_len(),
                ML_KEM_512.ct_len()
            ),
            (800, 1632, 768)
        );
        assert_eq!(
            (
                ML_KEM_768.ek_len(),
                ML_KEM_768.dk_len(),
                ML_KEM_768.ct_len()
            ),
            (1184, 2400, 1088)
        );
        assert_eq!(
            (
                ML_KEM_1024.ek_len(),
                ML_KEM_1024.dk_len(),
                ML_KEM_1024.ct_len()
            ),
            (1568, 3168, 1568)
        );
    }

    #[test]
    fn round_trip_and_implicit_rejection() {
        for p in [ML_KEM_512, ML_KEM_768, ML_KEM_1024] {
            let keys = keygen(&p, &[1; 32], &[2; 32]);
            let (k1, mut c) = encaps(&p, &keys.ek, &[3; 32]).unwrap();
            assert_eq!(decaps(&p, &keys.dk, &c).unwrap(), k1);
            c[0] ^= 1;
            let k2 = decaps(&p, &keys.dk, &c).unwrap();
            assert_ne!(k2, k1);
            assert_eq!(k2, shake256::<32>(&[&keys.dk[768 * p.k + 64..], &c]));
        }
    }

    #[test]
    fn trace_is_consistent() {
        let x = exchange(&ML_KEM_768, &[7; 32], &[8; 32], &[9; 32]);
        assert_eq!(x.sender_key, x.receiver_key);
        assert_eq!(x.trace.s.len(), 3);
        // secrets are small: every coefficient in -eta1..=eta1
        for c in x.trace.s.iter().flatten() {
            assert!(*c <= 2 || *c >= 3327);
        }
    }

    #[test]
    fn rejects_bad_lengths() {
        let p = ML_KEM_512;
        assert!(matches!(
            encaps(&p, &[0; 10], &[0; 32]),
            Err(Error::Length { .. })
        ));
        assert!(matches!(
            decaps(&p, &[0; 1632], &[0; 5]),
            Err(Error::Length { .. })
        ));
    }
}
