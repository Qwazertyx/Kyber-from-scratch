// Smoke test for the built WebAssembly package: node scripts/smoke-web.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const pkg = new URL("../web/pkg/", import.meta.url);
const m = await import(new URL("mlkem_wasm.js", pkg));
await m.default({ module_or_path: readFileSync(new URL("mlkem_wasm_bg.wasm", pkg)) });

const toy = JSON.parse(m.toy_run(42n, 1));
assert.equal(toy.decrypted, 1);
assert.equal(toy.a.length, 4);

const seed = "11".repeat(32);
for (const set of ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]) {
  const x = JSON.parse(m.mlkem_exchange(set, seed, seed, seed));
  assert.equal(x.sender_key, x.receiver_key, set);
  assert.equal(x.w.length, 256);
  assert.equal(m.mlkem_decaps(set, x.dk, x.ct), x.sender_key);
  const bad = (x.ct[0] === "0" ? "1" : "0") + x.ct.slice(1);
  assert.notEqual(m.mlkem_decaps(set, x.dk, bad), x.sender_key);
}

const easy = JSON.parse(m.attack_run(16, 1n));
assert.equal(easy.success, true);
assert.deepEqual(easy.found, easy.secret);

assert.throws(() => m.mlkem_exchange("ML-KEM-9", seed, seed, seed), /unknown parameter set/);
assert.throws(() => m.attack_run(500, 1n), /between 2 and 120/);

console.log(`mlkem-wasm ${m.version()}: smoke test passed`);
