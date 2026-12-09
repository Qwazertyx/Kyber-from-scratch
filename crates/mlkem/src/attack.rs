//! Breaking toy LWE with lattice reduction (the "primal attack").
//!
//! The public key `t = A s + e mod q` hides a *short* vector in a lattice:
//! the set of integer vectors `(x, y, c)` with `A x + y - c t = 0 mod q`
//! contains `(s, e, 1)`, whose entries are all tiny, while a typical vector
//! of that lattice has entries around q. The LLL algorithm searches for
//! short vectors. When the dimension is small it finds `(s, e, 1)` and the
//! secret is recovered; as the dimension grows the gap closes and LLL
//! returns vectors that are short, but not short enough.
//!
//! Real attacks use BKZ, a stronger cousin of LLL, but the story is the
//! same: ML-KEM-768 corresponds to a lattice of dimension about 1500, far
//! beyond anything known to be reducible.

use crate::toy::{ToyKey, modq};

/// Lenstra-Lenstra-Lovasz reduction of the rows of `basis`, in place.
/// Returns the number of swaps performed (a rough measure of work).
///
/// Integer rows, floating-point Gram-Schmidt data, delta = 0.99.
/// shortcut: f64 Gram-Schmidt is fine for the toy dimensions (< ~150),
/// switch to exact rationals or higher precision for larger lattices.
pub fn lll(basis: &mut [Vec<i64>]) -> u64 {
    const DELTA: f64 = 0.99;
    let d = basis.len();
    if d < 2 {
        return 0;
    }
    let dot = |a: &[f64], b: &[f64]| a.iter().zip(b).map(|(x, y)| x * y).sum::<f64>();

    // Gram-Schmidt: b*_i = b_i - sum_j mu[i][j] b*_j, with norms bn[i] = |b*_i|^2
    let gram_schmidt = |basis: &[Vec<i64>]| {
        let mut star: Vec<Vec<f64>> = Vec::with_capacity(d);
        let mut mu = vec![vec![0.0; d]; d];
        let mut bn = vec![0.0; d];
        for i in 0..d {
            let bi: Vec<f64> = basis[i].iter().map(|&x| x as f64).collect();
            let mut v = bi.clone();
            for j in 0..i {
                mu[i][j] = dot(&bi, &star[j]) / bn[j];
                for (vk, sk) in v.iter_mut().zip(&star[j]) {
                    *vk -= mu[i][j] * sk;
                }
            }
            bn[i] = dot(&v, &v);
            star.push(v);
        }
        (mu, bn)
    };

    let (mut mu, mut bn) = gram_schmidt(basis);
    let mut swaps = 0u64;
    let mut k = 1;
    while k < d {
        // size reduction: make b_k as orthogonal as possible to earlier rows
        for j in (0..k).rev() {
            let r = mu[k][j].round();
            if r != 0.0 {
                let ri = r as i64;
                let (head, tail) = basis.split_at_mut(k);
                for (x, y) in tail[0].iter_mut().zip(&head[j]) {
                    *x -= ri * y;
                }
                for l in 0..j {
                    mu[k][l] -= r * mu[j][l];
                }
                mu[k][j] -= r;
            }
        }
        // Lovasz condition: is b_k long enough compared to b_(k-1)?
        if bn[k] >= (DELTA - mu[k][k - 1] * mu[k][k - 1]) * bn[k - 1] {
            k += 1;
            continue;
        }
        basis.swap(k, k - 1);
        swaps += 1;
        // update the Gram-Schmidt data for the swap (Cohen, algorithm 2.6.3)
        let m = mu[k][k - 1];
        let b = bn[k] + m * m * bn[k - 1];
        mu[k][k - 1] = m * bn[k - 1] / b;
        bn[k] = bn[k - 1] * bn[k] / b;
        bn[k - 1] = b;
        for j in 0..k - 1 {
            let t = mu[k - 1][j];
            mu[k - 1][j] = mu[k][j];
            mu[k][j] = t;
        }
        for i in k + 1..d {
            let t = mu[i][k];
            mu[i][k] = mu[i][k - 1] - m * t;
            mu[i][k - 1] = t + mu[k][k - 1] * mu[i][k];
        }
        // refresh from scratch now and then so rounding errors cannot pile up
        if swaps % 2000 == 0 {
            (mu, bn) = gram_schmidt(basis);
        }
        k = (k - 1).max(1);
    }
    swaps
}

/// The embedding basis for the public key: rows generate every
/// `(x, y, c)` with `A x + y - c t = 0 mod q`. Dimension 2n + 1.
pub fn embedding_basis(key: &ToyKey) -> Vec<Vec<i64>> {
    let n = key.params.n;
    let q = key.params.q;
    let d = 2 * n + 1;
    let mut rows = Vec::with_capacity(d);
    // x = unit vector i, y = -(column i of A): A x + y = 0
    for i in 0..n {
        let mut r = vec![0; d];
        r[i] = 1;
        for j in 0..n {
            r[n + j] = modq(-key.a[j][i], q);
        }
        rows.push(r);
    }
    // multiples of q are free in the y part
    for j in 0..n {
        let mut r = vec![0; d];
        r[n + j] = q;
        rows.push(r);
    }
    // c = 1, y = t: 0 + t - t = 0
    let mut r = vec![0; d];
    r[n..2 * n].copy_from_slice(&key.t);
    r[2 * n] = 1;
    rows.push(r);
    rows
}

/// Outcome of one attack.
#[derive(Clone, Debug)]
pub struct AttackResult {
    /// The recovered secret, if LLL found it.
    pub secret: Option<Vec<i64>>,
    /// Lattice dimension (2n + 1).
    pub dimension: usize,
    pub swaps: u64,
    /// Euclidean length of the hidden vector (s, e, 1).
    pub target_norm: f64,
    /// Length of the shortest row LLL returned.
    pub shortest_norm: f64,
    /// Gaussian heuristic: the expected length of the shortest vector of a
    /// "random" lattice with the same size. The attack is easy when the
    /// target is much shorter than this.
    pub gaussian_heuristic: f64,
}

fn norm(v: &[i64]) -> f64 {
    (v.iter().map(|&x| (x * x) as f64).sum::<f64>()).sqrt()
}

/// Try to recover `s` from the public part `(A, t)` of `key`. The secret
/// fields of `key` are only used to report `target_norm`.
pub fn attack(key: &ToyKey) -> AttackResult {
    let n = key.params.n;
    let q = key.params.q;
    let mut basis = embedding_basis(key);
    let d = basis.len();
    let swaps = lll(&mut basis);

    let mut secret = None;
    for row in &basis {
        let c = row[2 * n];
        if c.abs() != 1 {
            continue;
        }
        let s: Vec<i64> = row[..n].iter().map(|x| x * c).collect();
        // check against the public key only: t - A s must be small noise
        let small = (0..n).all(|i| {
            let r = modq(
                key.t[i] - (0..n).map(|j| key.a[i][j] * s[j]).sum::<i64>(),
                q,
            );
            r.min(q - r) <= key.params.eta
        });
        if small && s.iter().all(|x| x.abs() <= key.params.eta) {
            secret = Some(s);
            break;
        }
    }

    let target: Vec<i64> = key.s.iter().chain(&key.e).copied().chain([1]).collect();
    let shortest_norm = basis.iter().map(|r| norm(r)).fold(f64::INFINITY, f64::min);
    // GH = (det)^(1/d) * sqrt(d / (2 pi e)), det = q^n
    let gaussian_heuristic = (q as f64).powf(n as f64 / d as f64)
        * (d as f64 / (2.0 * std::f64::consts::PI * std::f64::consts::E)).sqrt();
    AttackResult {
        secret,
        dimension: d,
        swaps,
        target_norm: norm(&target),
        shortest_norm,
        gaussian_heuristic,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::toy::{Rng, ToyParams, keygen};

    #[test]
    fn lll_reduces_a_textbook_basis() {
        // a classic example: the reduced rows are short and the lattice is
        // unchanged (same determinant up to sign)
        let mut b = vec![vec![1, 1, 1], vec![-1, 0, 2], vec![3, 5, 6]];
        lll(&mut b);
        let det = |m: &[Vec<i64>]| {
            m[0][0] * (m[1][1] * m[2][2] - m[1][2] * m[2][1])
                - m[0][1] * (m[1][0] * m[2][2] - m[1][2] * m[2][0])
                + m[0][2] * (m[1][0] * m[2][1] - m[1][1] * m[2][0])
        };
        assert_eq!(det(&b).abs(), 3);
        assert_eq!(b[0], vec![0, 1, 0]);
        assert!(b.iter().all(|r| r.iter().map(|x| x * x).sum::<i64>() <= 5));
    }

    #[test]
    fn embedding_rows_are_in_the_lattice() {
        let key = keygen(
            ToyParams {
                n: 6,
                q: 3329,
                eta: 2,
            },
            &mut Rng::new(3),
        );
        for row in embedding_basis(&key) {
            for i in 0..6 {
                let ax: i64 = (0..6).map(|j| key.a[i][j] * row[j]).sum();
                assert_eq!(modq(ax + row[6 + i] - row[12] * key.t[i], 3329), 0);
            }
        }
    }

    #[test]
    fn breaks_small_instances() {
        for seed in 0..5 {
            let key = keygen(
                ToyParams {
                    n: 20,
                    q: 3329,
                    eta: 2,
                },
                &mut Rng::new(seed),
            );
            let result = attack(&key);
            assert_eq!(result.secret.as_ref(), Some(&key.s), "seed {seed}");
        }
    }

    #[test]
    fn fails_on_larger_instances() {
        let key = keygen(
            ToyParams {
                n: 85,
                q: 3329,
                eta: 2,
            },
            &mut Rng::new(1),
        );
        let result = attack(&key);
        assert!(result.secret.is_none());
        assert!(result.shortest_norm > result.target_norm);
    }
}
