//! A toy Learning With Errors scheme, small enough to follow by hand.
//!
//! It is the skeleton of Kyber with every optimisation removed: plain
//! integers instead of polynomials, no NTT, no compression, no hashing,
//! and it encrypts one bit at a time.
//!
//! ```text
//! key:      t = A s + e            (A public, s secret, e small noise)
//! encrypt:  u = A^T r + e1
//!           v = t . r + e2 + bit * round(q/2)
//! decrypt:  w = v - s . u = bit * round(q/2) + (e . r + e2 - s . e1)
//!           bit = 1 if w is closer to q/2 than to 0
//! ```

/// SplitMix64: a small, fast, deterministic generator. Fine for a demo,
/// useless for real cryptography.
#[derive(Clone, Debug)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }

    /// Uniform in `0..n` (the tiny modulo bias does not matter here).
    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }

    /// Uniform in `-eta..=eta`.
    pub fn small(&mut self, eta: i64) -> i64 {
        self.below(2 * eta as u64 + 1) as i64 - eta
    }
}

/// Toy parameters: dimension, modulus and noise bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ToyParams {
    pub n: usize,
    pub q: i64,
    pub eta: i64,
}

/// The default toy: 4 unknowns modulo 97, noise in -1..=1. Small enough to
/// print, big enough that the noise visibly matters.
pub const DEMO: ToyParams = ToyParams {
    n: 4,
    q: 97,
    eta: 1,
};

pub fn modq(x: i64, q: i64) -> i64 {
    x.rem_euclid(q)
}

/// A value in `0..q` seen as a signed number in `-q/2..q/2`.
pub fn centered(x: i64, q: i64) -> i64 {
    let x = modq(x, q);
    if x > q / 2 { x - q } else { x }
}

#[derive(Clone, Debug)]
pub struct ToyKey {
    pub params: ToyParams,
    /// Public n x n matrix, `a[i][j]`.
    pub a: Vec<Vec<i64>>,
    /// Secret, small.
    pub s: Vec<i64>,
    /// Noise, small.
    pub e: Vec<i64>,
    /// Public: t = A s + e mod q.
    pub t: Vec<i64>,
}

pub fn keygen(p: ToyParams, rng: &mut Rng) -> ToyKey {
    let a: Vec<Vec<i64>> = (0..p.n)
        .map(|_| (0..p.n).map(|_| rng.below(p.q as u64) as i64).collect())
        .collect();
    let s: Vec<i64> = (0..p.n).map(|_| rng.small(p.eta)).collect();
    let e: Vec<i64> = (0..p.n).map(|_| rng.small(p.eta)).collect();
    let t = (0..p.n)
        .map(|i| modq((0..p.n).map(|j| a[i][j] * s[j]).sum::<i64>() + e[i], p.q))
        .collect();
    ToyKey {
        params: p,
        a,
        s,
        e,
        t,
    }
}

/// One encryption with all its intermediate values.
#[derive(Clone, Debug)]
pub struct ToyCiphertext {
    pub bit: u8,
    pub r: Vec<i64>,
    pub e1: Vec<i64>,
    pub e2: i64,
    pub u: Vec<i64>,
    pub v: i64,
}

pub fn encrypt(key: &ToyKey, bit: u8, rng: &mut Rng) -> ToyCiphertext {
    let p = key.params;
    let r: Vec<i64> = (0..p.n).map(|_| rng.small(p.eta)).collect();
    let e1: Vec<i64> = (0..p.n).map(|_| rng.small(p.eta)).collect();
    let e2 = rng.small(p.eta);
    let u = (0..p.n)
        .map(|j| {
            modq(
                (0..p.n).map(|i| key.a[i][j] * r[i]).sum::<i64>() + e1[j],
                p.q,
            )
        })
        .collect();
    let tr: i64 = (0..p.n).map(|i| key.t[i] * r[i]).sum();
    let v = modq(tr + e2 + bit as i64 * half(p.q), p.q);
    ToyCiphertext {
        bit,
        r,
        e1,
        e2,
        u,
        v,
    }
}

/// round(q / 2)
pub fn half(q: i64) -> i64 {
    (q + 1) / 2
}

/// Decryption with its intermediate value: w = v - s . u mod q.
#[derive(Clone, Debug)]
pub struct ToyDecryption {
    pub w: i64,
    pub bit: u8,
}

pub fn decrypt(key: &ToyKey, ct: &ToyCiphertext) -> ToyDecryption {
    let q = key.params.q;
    let su: i64 = (0..key.params.n).map(|i| key.s[i] * ct.u[i]).sum();
    let w = modq(ct.v - su, q);
    // closer to q/2 than to 0 (or q) means bit 1
    let bit = (centered(w, q).abs() > q / 4) as u8;
    ToyDecryption { w, bit }
}

/// The noise left after decryption: e . r + e2 - s . e1. Decryption is
/// correct while it stays below q/4 in absolute value.
pub fn leftover_noise(key: &ToyKey, ct: &ToyCiphertext) -> i64 {
    let n = key.params.n;
    (0..n)
        .map(|i| key.e[i] * ct.r[i] - key.s[i] * ct.e1[i])
        .sum::<i64>()
        + ct.e2
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_many() {
        let mut rng = Rng::new(1);
        for _ in 0..2000 {
            let key = keygen(DEMO, &mut rng);
            for bit in [0, 1] {
                let ct = encrypt(&key, bit, &mut rng);
                let dec = decrypt(&key, &ct);
                assert_eq!(dec.bit, bit);
                let expect = modq(
                    bit as i64 * half(DEMO.q) + leftover_noise(&key, &ct),
                    DEMO.q,
                );
                assert_eq!(dec.w, expect);
            }
        }
    }

    #[test]
    fn too_much_noise_breaks_decryption() {
        // with noise as large as q/4 the scheme stops working: why LWE
        // parameters are a balance between security and correctness
        let p = ToyParams {
            n: 16,
            q: 97,
            eta: 12,
        };
        let mut rng = Rng::new(2);
        let failures = (0..500)
            .filter(|_| {
                let key = keygen(p, &mut rng);
                let ct = encrypt(&key, 1, &mut rng);
                decrypt(&key, &ct).bit != 1
            })
            .count();
        assert!(failures > 100, "{failures}");
    }

    #[test]
    fn centered_values() {
        assert_eq!(centered(96, 97), -1);
        assert_eq!(centered(48, 97), 48);
        assert_eq!(centered(49, 97), -48);
    }
}
