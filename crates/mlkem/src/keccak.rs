//! SHA-3 and SHAKE (FIPS 202), the hash functions ML-KEM is built on.
//!
//! Everything here is a "sponge": a 1600-bit state that absorbs input a
//! block at a time and is then squeezed for as many output bytes as needed.
//! The four ML-KEM functions only differ by block size (the *rate*) and by
//! the padding byte that separates SHA-3 from SHAKE.

const ROUND_CONSTANTS: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

/// Rotation offsets of the rho step, indexed by lane `x + 5 * y`.
const RHO: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

/// The Keccak-f[1600] permutation: 24 rounds of theta, rho, pi, chi, iota.
fn keccak_f(a: &mut [u64; 25]) {
    for rc in ROUND_CONSTANTS {
        // theta: mix each column's parity into its neighbours
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x + 5 * y] ^= d;
            }
        }
        // rho and pi: rotate every lane, then move it to a new position
        let mut b = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                b[y + 5 * ((2 * x + 3 * y) % 5)] = a[x + 5 * y].rotate_left(RHO[x + 5 * y]);
            }
        }
        // chi: the only non-linear step
        for y in 0..5 {
            for x in 0..5 {
                a[x + 5 * y] = b[x + 5 * y] ^ (!b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
            }
        }
        // iota: break the symmetry between rounds
        a[0] ^= rc;
    }
}

/// A Keccak sponge. Absorb with [`Sponge::absorb`], then read with
/// [`Sponge::squeeze`]; absorbing after the first squeeze is a logic error.
#[derive(Clone)]
pub struct Sponge {
    state: [u64; 25],
    rate: usize,
    /// Byte position inside the current block.
    pos: usize,
    pad: u8,
    squeezing: bool,
}

impl Sponge {
    fn new(rate: usize, pad: u8) -> Self {
        Sponge {
            state: [0; 25],
            rate,
            pos: 0,
            pad,
            squeezing: false,
        }
    }

    /// SHAKE128: an extendable-output function (rate 168 bytes).
    pub fn shake128() -> Self {
        Self::new(168, 0x1f)
    }

    /// SHAKE256: an extendable-output function (rate 136 bytes).
    pub fn shake256() -> Self {
        Self::new(136, 0x1f)
    }

    fn xor_byte(&mut self, i: usize, byte: u8) {
        self.state[i / 8] ^= (byte as u64) << (8 * (i % 8));
    }

    pub fn absorb(&mut self, data: &[u8]) -> &mut Self {
        assert!(!self.squeezing, "absorb after squeeze");
        for &byte in data {
            self.xor_byte(self.pos, byte);
            self.pos += 1;
            if self.pos == self.rate {
                keccak_f(&mut self.state);
                self.pos = 0;
            }
        }
        self
    }

    pub fn squeeze(&mut self, out: &mut [u8]) {
        if !self.squeezing {
            // pad10*1, with the domain bits (01 for SHA-3, 1111 for SHAKE)
            self.xor_byte(self.pos, self.pad);
            self.xor_byte(self.rate - 1, 0x80);
            keccak_f(&mut self.state);
            self.pos = 0;
            self.squeezing = true;
        }
        for byte in out {
            if self.pos == self.rate {
                keccak_f(&mut self.state);
                self.pos = 0;
            }
            *byte = (self.state[self.pos / 8] >> (8 * (self.pos % 8))) as u8;
            self.pos += 1;
        }
    }
}

fn hash<const N: usize>(rate: usize, parts: &[&[u8]]) -> [u8; N] {
    let mut sponge = Sponge::new(rate, 0x06);
    for part in parts {
        sponge.absorb(part);
    }
    let mut out = [0; N];
    sponge.squeeze(&mut out);
    out
}

/// SHA3-256 of the concatenation of `parts`.
pub fn sha3_256(parts: &[&[u8]]) -> [u8; 32] {
    hash(136, parts)
}

/// SHA3-512 of the concatenation of `parts`.
pub fn sha3_512(parts: &[&[u8]]) -> [u8; 64] {
    hash(72, parts)
}

/// `N` bytes of SHAKE256 output for the concatenation of `parts`.
pub fn shake256<const N: usize>(parts: &[&[u8]]) -> [u8; N] {
    let mut sponge = Sponge::shake256();
    for part in parts {
        sponge.absorb(part);
    }
    let mut out = [0; N];
    sponge.squeeze(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    // Known answers from the NIST FIPS 202 examples and the Keccak team.
    #[test]
    fn empty_inputs() {
        assert_eq!(
            hex::encode(&sha3_256(&[])),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        assert_eq!(
            hex::encode(&sha3_512(&[])),
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6\
             15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
        );
        let mut out = [0; 32];
        Sponge::shake128().squeeze(&mut out);
        assert_eq!(
            hex::encode(&out),
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
        );
        assert_eq!(
            hex::encode(&shake256::<32>(&[])),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
        );
    }

    #[test]
    fn abc_and_multi_block() {
        assert_eq!(
            hex::encode(&sha3_256(&[b"abc"])),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        // 200 bytes of 0xa3 spans two SHA3-256 blocks
        let msg = [0xa3u8; 200];
        assert_eq!(
            hex::encode(&sha3_256(&[&msg])),
            "79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787"
        );
        // splitting the input must not change the hash
        assert_eq!(
            sha3_256(&[&msg[..7], &msg[7..150], &msg[150..]]),
            sha3_256(&[&msg])
        );
    }

    #[test]
    fn squeeze_in_pieces() {
        let mut whole = [0u8; 500];
        Sponge::shake128().absorb(b"kyber").squeeze(&mut whole);
        let mut sponge = Sponge::shake128();
        sponge.absorb(b"kyber");
        let mut pieces = [0u8; 500];
        for chunk in pieces.chunks_mut(37) {
            sponge.squeeze(chunk);
        }
        assert_eq!(whole, pieces);
    }
}
