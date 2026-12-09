//! How far does LLL get? Attack toy LWE (q = 3329, noise in -2..=2, like
//! Kyber) at growing dimensions and print success rate and time.
//!
//! cargo run --release -p mlkem --example attack_sweep

use mlkem::attack::attack;
use mlkem::toy::{Rng, ToyParams, keygen};
use std::time::Instant;

fn main() {
    let trials = 5;
    println!(
        "{:>4} {:>6} {:>8} {:>10} {:>9}",
        "n", "dim", "success", "time/run", "swaps"
    );
    for n in (10..=100).step_by(10) {
        let p = ToyParams { n, q: 3329, eta: 2 };
        let start = Instant::now();
        let (mut wins, mut swaps) = (0, 0);
        for seed in 0..trials {
            let key = keygen(p, &mut Rng::new(seed));
            let r = attack(&key);
            wins += r.secret.is_some() as u32;
            swaps += r.swaps;
        }
        let per = start.elapsed() / trials as u32;
        println!(
            "{n:>4} {:>6} {:>5}/{trials} {per:>10.2?} {:>9}",
            2 * n + 1,
            wins,
            swaps / trials
        );
    }
}
