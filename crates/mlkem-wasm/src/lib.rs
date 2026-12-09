//! WebAssembly bindings for the web demo. Every function returns a JSON
//! string (built by hand to keep the project dependency-free) or throws a
//! JavaScript error with a readable message.

use mlkem::attack;
use mlkem::hex;
use mlkem::kem::{self, Params};
use mlkem::poly::{self, Poly, Q};
use mlkem::toy::{self, Rng, ToyParams, centered};
use wasm_bindgen::prelude::*;

/// Largest toy dimension the attack page accepts (keeps runs under a few seconds).
pub const MAX_ATTACK_N: usize = 120;

fn list<T: ToString>(xs: &[T]) -> String {
    let items: Vec<String> = xs.iter().map(T::to_string).collect();
    format!("[{}]", items.join(","))
}

fn matrix(rows: &[Vec<i64>]) -> String {
    let items: Vec<String> = rows.iter().map(|r| list(r)).collect();
    format!("[{}]", items.join(","))
}

/// Coefficients as signed numbers in -q/2..q/2, so small noise reads as small.
fn signed(p: &Poly) -> Vec<i64> {
    p.iter().map(|&c| centered(c as i64, Q as i64)).collect()
}

fn params(name: &str) -> Result<Params, JsError> {
    Params::by_name(name).ok_or_else(|| JsError::new(&format!("unknown parameter set {name}")))
}

fn seed32(hex_str: &str, what: &str) -> Result<[u8; 32], JsError> {
    hex::decode(hex_str)
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| JsError::new(&format!("{what} must be 32 bytes of hex")))
}

fn bytes(hex_str: &str, what: &str) -> Result<Vec<u8>, JsError> {
    hex::decode(hex_str).ok_or_else(|| JsError::new(&format!("{what} is not valid hex")))
}

/// Toy LWE: key generation, encryption of `bit`, decryption, with every value.
#[wasm_bindgen]
pub fn toy_run(seed: u64, bit: u8) -> String {
    let p = toy::DEMO;
    let mut rng = Rng::new(seed);
    let key = toy::keygen(p, &mut rng);
    let ct = toy::encrypt(&key, bit & 1, &mut rng);
    let dec = toy::decrypt(&key, &ct);
    format!(
        r#"{{"n":{},"q":{},"eta":{},"half":{},"a":{},"s":{},"e":{},"t":{},"bit":{},"r":{},"e1":{},"e2":{},"u":{},"v":{},"w":{},"noise":{},"decrypted":{}}}"#,
        p.n,
        p.q,
        p.eta,
        toy::half(p.q),
        matrix(&key.a),
        list(&key.s),
        list(&key.e),
        list(&key.t),
        ct.bit,
        list(&ct.r),
        list(&ct.e1),
        ct.e2,
        list(&ct.u),
        ct.v,
        dec.w,
        toy::leftover_noise(&key, &ct),
        dec.bit
    )
}

/// Primal lattice attack on a toy LWE key of dimension `n` (q = 3329,
/// noise in -2..=2 like Kyber).
#[wasm_bindgen]
pub fn attack_run(n: usize, seed: u64) -> Result<String, JsError> {
    if !(2..=MAX_ATTACK_N).contains(&n) {
        return Err(JsError::new(&format!(
            "n must be between 2 and {MAX_ATTACK_N}"
        )));
    }
    let key = toy::keygen(ToyParams { n, q: 3329, eta: 2 }, &mut Rng::new(seed));
    let r = attack::attack(&key);
    let found = match &r.secret {
        Some(s) => list(s),
        None => "null".into(),
    };
    Ok(format!(
        r#"{{"n":{n},"dimension":{},"swaps":{},"success":{},"found":{found},"secret":{},"target_norm":{:.2},"shortest_norm":{:.2},"gaussian_heuristic":{:.2}}}"#,
        r.dimension,
        r.swaps,
        r.secret.is_some(),
        list(&key.s),
        r.target_norm,
        r.shortest_norm,
        r.gaussian_heuristic
    ))
}

/// A full ML-KEM exchange from three 32-byte hex seeds, with the values the
/// demo plots: the first secret polynomial, its noise, and w = v - s.u.
#[wasm_bindgen]
pub fn mlkem_exchange(param_set: &str, d: &str, z: &str, m: &str) -> Result<String, JsError> {
    let p = params(param_set)?;
    let m = seed32(m, "m")?;
    let x = kem::exchange(&p, &seed32(d, "d")?, &seed32(z, "z")?, &m);
    let message_bits = poly::byte_decode(&m, 1);
    Ok(format!(
        r#"{{"params":{{"name":"{}","k":{},"eta1":{},"eta2":{},"du":{},"dv":{}}},"ek":"{}","dk":"{}","ct":"{}","sender_key":"{}","receiver_key":"{}","s0":{},"e0":{},"w":{},"message_bits":{}}}"#,
        p.name,
        p.k,
        p.eta1,
        p.eta2,
        p.du,
        p.dv,
        hex::encode(&x.keys.ek),
        hex::encode(&x.keys.dk),
        hex::encode(&x.ciphertext),
        hex::encode(&x.sender_key),
        hex::encode(&x.receiver_key),
        list(&signed(&x.trace.s[0])),
        list(&signed(&x.trace.e[0])),
        list(&x.trace.w),
        list(&message_bits)
    ))
}

/// Decapsulate `ct` with `dk`. Used by the demo to show implicit rejection.
#[wasm_bindgen]
pub fn mlkem_decaps(param_set: &str, dk: &str, ct: &str) -> Result<String, JsError> {
    let p = params(param_set)?;
    let key = kem::decaps(&p, &bytes(dk, "dk")?, &bytes(ct, "ciphertext")?)
        .map_err(|e| JsError::new(&e.to_string()))?;
    Ok(hex::encode(&key))
}

#[wasm_bindgen]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").into()
}
