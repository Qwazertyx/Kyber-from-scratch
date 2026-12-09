"""Convert NIST ACVP ML-KEM vectors (JSON) into the plain-text format the
Rust tests read, so the tests need no JSON parser.

Usage:
  python3 scripts/convert_acvp.py KEYGEN_internalProjection.json \
      ENCAPDECAP_internalProjection.json crates/mlkem/tests/vectors/acvp.txt

Source: https://github.com/usnistgov/ACVP-Server, gen-val/json-files/
ML-KEM-keyGen-FIPS203 and ML-KEM-encapDecap-FIPS203.

Each output line is: <kind> <parameter set> key=hex key=hex ...
"""

import json
import sys

FIELDS = {
    "keyGen": ["d", "z", "ek", "dk"],
    "encapsulation": ["ek", "m", "c", "k"],
    "decapsulation": ["dk", "c", "k"],
    "encapsulationKeyCheck": ["ek", "testPassed"],
    "decapsulationKeyCheck": ["dk", "testPassed"],
}


def main(keygen_path, encdec_path, out_path):
    lines = []
    for path in (keygen_path, encdec_path):
        doc = json.load(open(path))
        for group in doc["testGroups"]:
            kind = group.get("function", doc["mode"])
            for test in group["tests"]:
                parts = [kind, group["parameterSet"]]
                for field in FIELDS[kind]:
                    value = test[field]
                    if isinstance(value, bool):
                        value = "1" if value else "0"
                    parts.append(f"{field}={value.lower()}")
                lines.append(" ".join(parts))
    with open(out_path, "w") as out:
        out.write("\n".join(lines) + "\n")
    print(f"wrote {len(lines)} vectors to {out_path}")


if __name__ == "__main__":
    main(*sys.argv[1:4])
