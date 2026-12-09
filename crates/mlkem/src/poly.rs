//! Polynomials with 256 coefficients modulo q = 3329, and everything ML-KEM
//! does to them: the NTT, multiplication, byte encoding, compression and
//! sampling (FIPS 203, sections 4.2 and 4.3).
//!
//! Coefficients are always kept fully reduced in `0..q`. Plain `%` is used
//! for clarity, which is not constant time: see the README.

use crate::keccak::Sponge;

pub const N: usize = 256;
pub const Q: u32 = 3329;
/// 17 is a primitive 256-th root of unity modulo q.
const ZETA: u32 = 17;
/// 128^-1 mod q, the scaling factor of the inverse NTT.
const INV_128: u32 = 3303;

pub type Poly = [u16; N];

pub const ZERO: Poly = [0; N];

fn pow_mod(mut base: u32, mut exp: u32) -> u32 {
    let mut acc = 1;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = acc * base % Q;
        }
        base = base * base % Q;
        exp >>= 1;
    }
    acc
}

/// Reverse the 7 low bits of `i`.
fn bitrev7(i: u32) -> u32 {
    (i as u8).reverse_bits() as u32 >> 1
}

/// zeta^BitRev7(i) for the NTT layers (FIPS 203, appendix A).
const fn zetas() -> [u16; 128] {
    // const-friendly copy of pow_mod and bitrev7
    let mut out = [0u16; 128];
    let mut i = 0;
    while i < 128 {
        let rev = ((i as u8).reverse_bits() >> 1) as u32;
        let (mut base, mut exp, mut acc) = (ZETA, rev, 1u32);
        while exp > 0 {
            if exp & 1 == 1 {
                acc = acc * base % Q;
            }
            base = base * base % Q;
            exp >>= 1;
        }
        out[i] = acc as u16;
        i += 1;
    }
    out
}

const ZETAS: [u16; 128] = zetas();

pub fn add(a: &Poly, b: &Poly) -> Poly {
    std::array::from_fn(|i| ((a[i] as u32 + b[i] as u32) % Q) as u16)
}

pub fn sub(a: &Poly, b: &Poly) -> Poly {
    std::array::from_fn(|i| ((a[i] as u32 + Q - b[i] as u32) % Q) as u16)
}

/// Number-theoretic transform (FIPS 203, algorithm 9). It plays the role of
/// a Fourier transform: in the NTT domain, multiplying polynomials becomes
/// cheap pairwise work instead of a 256 x 256 schoolbook product.
pub fn ntt(f: &Poly) -> Poly {
    let mut f = *f;
    let mut k = 1;
    let mut len = 128;
    while len >= 2 {
        for start in (0..N).step_by(2 * len) {
            let zeta = ZETAS[k] as u32;
            k += 1;
            for j in start..start + len {
                let t = zeta * f[j + len] as u32 % Q;
                f[j + len] = ((f[j] as u32 + Q - t) % Q) as u16;
                f[j] = ((f[j] as u32 + t) % Q) as u16;
            }
        }
        len /= 2;
    }
    f
}

/// Inverse NTT (FIPS 203, algorithm 10).
pub fn ntt_inv(f: &Poly) -> Poly {
    let mut f = *f;
    let mut k = 127;
    let mut len = 2;
    while len <= 128 {
        for start in (0..N).step_by(2 * len) {
            let zeta = ZETAS[k] as u32;
            k -= 1;
            for j in start..start + len {
                let t = f[j] as u32;
                f[j] = ((t + f[j + len] as u32) % Q) as u16;
                f[j + len] = (zeta * ((f[j + len] as u32 + Q - t) % Q) % Q) as u16;
            }
        }
        len *= 2;
    }
    f.map(|c| (c as u32 * INV_128 % Q) as u16)
}

/// Product of two polynomials in the NTT domain (FIPS 203, algorithms 11
/// and 12). The NTT of a Kyber polynomial is 128 degree-1 polynomials,
/// multiplied pairwise modulo X^2 - zeta^(2 BitRev7(i) + 1).
pub fn mul_ntt(f: &Poly, g: &Poly) -> Poly {
    let mut h = ZERO;
    for i in 0..128 {
        let gamma = pow_mod(ZETA, 2 * bitrev7(i as u32) + 1);
        let (a0, a1) = (f[2 * i] as u32, f[2 * i + 1] as u32);
        let (b0, b1) = (g[2 * i] as u32, g[2 * i + 1] as u32);
        h[2 * i] = ((a0 * b0 + a1 * b1 % Q * gamma) % Q) as u16;
        h[2 * i + 1] = ((a0 * b1 + a1 * b0) % Q) as u16;
    }
    h
}

/// Compress_d: keep the `d` most significant "bits" of a coefficient,
/// i.e. round(2^d / q * x) mod 2^d. Lossy on purpose: it shrinks
/// ciphertexts, and the error it adds is just more noise.
pub fn compress(f: &Poly, d: u32) -> Poly {
    // round(x * 2^d / q) == floor((x * 2^(d+1) + q) / (2q))
    f.map(|x| ((((x as u64) << (d + 1)) + Q as u64) / (2 * Q as u64) % (1 << d)) as u16)
}

/// Decompress_d: round(q / 2^d * y).
pub fn decompress(f: &Poly, d: u32) -> Poly {
    f.map(|y| ((y as u32 * Q + (1 << (d - 1))) >> d) as u16)
}

/// ByteEncode_d (FIPS 203, algorithm 5): pack 256 `d`-bit integers into
/// 32 * d bytes, least significant bit first.
pub fn byte_encode(f: &Poly, d: u32, out: &mut Vec<u8>) {
    let mut acc: u32 = 0;
    let mut bits = 0;
    for &c in f {
        acc |= (c as u32) << bits;
        bits += d;
        while bits >= 8 {
            out.push(acc as u8);
            acc >>= 8;
            bits -= 8;
        }
    }
}

/// ByteDecode_d (FIPS 203, algorithm 6). For d = 12 the values are reduced
/// mod q; the encapsulation-key check uses this to spot non-reduced keys.
pub fn byte_decode(bytes: &[u8], d: u32) -> Poly {
    assert_eq!(bytes.len(), 32 * d as usize);
    let mut f = ZERO;
    let mut acc: u32 = 0;
    let mut bits = 0;
    let mut i = 0;
    for &b in bytes {
        acc |= (b as u32) << bits;
        bits += 8;
        while bits >= d {
            let v = acc & ((1 << d) - 1);
            f[i] = if d == 12 { (v % Q) as u16 } else { v as u16 };
            i += 1;
            acc >>= d;
            bits -= d;
        }
    }
    f
}

/// SampleNTT (FIPS 203, algorithm 7): a uniformly random polynomial in the
/// NTT domain, read from SHAKE128(rho || j || i) by rejection sampling.
pub fn sample_ntt(rho: &[u8; 32], j: u8, i: u8) -> Poly {
    let mut xof = Sponge::shake128();
    xof.absorb(rho).absorb(&[j, i]);
    let mut f = ZERO;
    let mut n = 0;
    let mut c = [0u8; 3];
    while n < N {
        xof.squeeze(&mut c);
        let d1 = c[0] as u16 + 256 * (c[1] as u16 & 0x0f);
        let d2 = (c[1] as u16 >> 4) + 16 * c[2] as u16;
        if (d1 as u32) < Q {
            f[n] = d1;
            n += 1;
        }
        if (d2 as u32) < Q && n < N {
            f[n] = d2;
            n += 1;
        }
    }
    f
}

/// SamplePolyCBD_eta (FIPS 203, algorithm 8): small "noise" coefficients
/// in -eta..=eta, each the difference of two sums of eta random bits. The
/// result is centred on 0, the shape of the errors in Learning With Errors.
pub fn sample_cbd(bytes: &[u8], eta: usize) -> Poly {
    assert_eq!(bytes.len(), 64 * eta);
    let bit = |k: usize| ((bytes[k / 8] >> (k % 8)) & 1) as u32;
    std::array::from_fn(|i| {
        let x: u32 = (0..eta).map(|j| bit(2 * i * eta + j)).sum();
        let y: u32 = (0..eta).map(|j| bit(2 * i * eta + eta + j)).sum();
        ((x + Q - y) % Q) as u16
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pseudo_random(seed: u32) -> Poly {
        let mut s = seed.wrapping_mul(2654435761).wrapping_add(1);
        std::array::from_fn(|_| {
            s ^= s << 13;
            s ^= s >> 17;
            s ^= s << 5;
            (s % Q) as u16
        })
    }

    /// Multiply in Z_q[X]/(X^256 + 1) the slow, obvious way.
    fn schoolbook(a: &Poly, b: &Poly) -> Poly {
        let mut c = [0i64; N];
        for i in 0..N {
            for j in 0..N {
                let p = a[i] as i64 * b[j] as i64;
                if i + j < N {
                    c[i + j] += p;
                } else {
                    c[i + j - N] -= p; // X^256 = -1
                }
            }
        }
        c.map(|x| x.rem_euclid(Q as i64) as u16)
    }

    #[test]
    fn zeta_table_matches_spec() {
        // first entries of the table in FIPS 203, appendix A
        assert_eq!(&ZETAS[..8], &[1, 1729, 2580, 3289, 2642, 630, 1897, 848]);
        assert_eq!(ZETAS[127], 2154);
    }

    #[test]
    fn ntt_round_trip() {
        let f = pseudo_random(1);
        assert_eq!(ntt_inv(&ntt(&f)), f);
    }

    #[test]
    fn ntt_multiplication_is_polynomial_multiplication() {
        let (a, b) = (pseudo_random(2), pseudo_random(3));
        assert_eq!(ntt_inv(&mul_ntt(&ntt(&a), &ntt(&b))), schoolbook(&a, &b));
    }

    #[test]
    fn encode_decode_round_trip() {
        for d in 1..=12 {
            let f = pseudo_random(d).map(|c| c % (1 << d).min(Q as u16));
            let mut bytes = Vec::new();
            byte_encode(&f, d, &mut bytes);
            assert_eq!(bytes.len(), 32 * d as usize);
            assert_eq!(byte_decode(&bytes, d), f);
        }
    }

    #[test]
    fn compression_error_is_small() {
        for d in [1, 4, 5, 10, 11] {
            let f = pseudo_random(10 + d);
            let g = decompress(&compress(&f, d), d);
            // |x - Decompress(Compress(x))| <= round(q / 2^(d+1))
            let bound = (Q + (1 << (d + 1)) - 1) >> (d + 1);
            for (x, y) in f.iter().zip(g.iter()) {
                let diff = (*x as i32 - *y as i32).rem_euclid(Q as i32);
                assert!(
                    diff.min(Q as i32 - diff) as u32 <= bound,
                    "d={d} x={x} y={y}"
                );
            }
        }
    }

    #[test]
    fn cbd_is_small() {
        let bytes: Vec<u8> = (0..128).map(|i| (i * 37 + 11) as u8).collect();
        for c in sample_cbd(&bytes, 2) {
            assert!(c <= 2 || c >= Q as u16 - 2);
        }
    }
}
