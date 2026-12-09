// Runs the lattice attack off the main thread so the page stays responsive.
import init, { attack_run } from "./pkg/mlkem_wasm.js";

const ready = init();

self.onmessage = async ({ data: { n, seed } }) => {
  await ready;
  const start = performance.now();
  try {
    const result = JSON.parse(attack_run(n, BigInt(seed)));
    self.postMessage({ ok: true, result, ms: performance.now() - start });
  } catch (err) {
    self.postMessage({ ok: false, error: String(err.message ?? err) });
  }
};
