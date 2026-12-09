//! NIST's official ACVP test vectors for FIPS 203 (240 cases): key
//! generation, encapsulation, decapsulation (including tampered
//! ciphertexts) and both key checks, for all three parameter sets.
//! Regenerate the file with `scripts/convert_acvp.py`.

use mlkem::{Params, hex, kem};
use std::collections::HashMap;

const VECTORS: &str = include_str!("vectors/acvp.txt");

fn bytes<const N: usize>(f: &HashMap<&str, &str>, key: &str) -> [u8; N] {
    hex::decode(f[key]).unwrap().try_into().unwrap()
}

#[test]
fn acvp_vectors() {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for line in VECTORS.lines() {
        let mut parts = line.split(' ');
        let kind = parts.next().unwrap();
        let p = Params::by_name(parts.next().unwrap()).unwrap();
        let f: HashMap<&str, &str> = parts.map(|kv| kv.split_once('=').unwrap()).collect();
        let vec = |key: &str| hex::decode(f[key]).unwrap();
        match kind {
            "keyGen" => {
                let keys = kem::keygen(&p, &bytes(&f, "d"), &bytes(&f, "z"));
                assert_eq!(keys.ek, vec("ek"), "{line:.60}");
                assert_eq!(keys.dk, vec("dk"), "{line:.60}");
            }
            "encapsulation" => {
                let (k, c) = kem::encaps(&p, &vec("ek"), &bytes(&f, "m")).unwrap();
                assert_eq!(c, vec("c"), "{line:.60}");
                assert_eq!(k.to_vec(), vec("k"), "{line:.60}");
            }
            "decapsulation" => {
                let k = kem::decaps(&p, &vec("dk"), &vec("c")).unwrap();
                assert_eq!(k.to_vec(), vec("k"), "{line:.60}");
            }
            "encapsulationKeyCheck" => {
                assert_eq!(
                    kem::check_ek(&p, &vec("ek")).is_ok(),
                    f["testPassed"] == "1"
                );
            }
            "decapsulationKeyCheck" => {
                assert_eq!(
                    kem::check_dk(&p, &vec("dk")).is_ok(),
                    f["testPassed"] == "1"
                );
            }
            other => panic!("unknown vector kind {other}"),
        }
        *counts.entry(kind).or_default() += 1;
    }
    assert_eq!(counts.values().sum::<usize>(), 240, "{counts:?}");
}
