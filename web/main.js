import init, { toy_run, mlkem_exchange, mlkem_decaps, version } from "./pkg/mlkem_wasm.js";

await init();
document.getElementById("version").textContent = `v${version()}`;

const $ = (id) => document.getElementById(id);
const SVG = "http://www.w3.org/2000/svg";

function el(tag, attrs = {}, text) {
  const node = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  if (text !== undefined) node.textContent = text;
  return node;
}

function randomHex(bytes) {
  const buf = crypto.getRandomValues(new Uint8Array(bytes));
  return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
}

function randomSeed() {
  return crypto.getRandomValues(new Uint32Array(1))[0];
}

const fmtVec = (v, cls = "") => `<span class="vec ${cls}">(${v.join(", ")})</span>`;
const centered = (x, q) => (x > q / 2 ? x - q : x);

// ---------- 1. Toy Kyber ----------

let toySeed = randomSeed();
let toyBit = 0;

function matrixHtml(a) {
  return `<table class="matrix">${a
    .map((row) => `<tr>${row.map((x) => `<td>${x}</td>`).join("")}</tr>`)
    .join("")}</table>`;
}

function renderToy() {
  const d = JSON.parse(toy_run(BigInt(toySeed), toyBit));
  $("toy-keys").innerHTML = `
    <div class="eq"><span class="name">A =</span>${matrixHtml(d.a)}<span class="tag">public</span></div>
    <div class="eq"><span class="name">s =</span>${fmtVec(d.s, "secret")}<span class="tag secret">secret</span></div>
    <div class="eq"><span class="name">e =</span>${fmtVec(d.e, "noise")}<span class="tag noise">thrown away</span></div>
    <div class="eq"><span class="name">t =</span>${fmtVec(d.t)}<span class="tag">public</span></div>`;
  $("toy-enc").innerHTML = `
    <div class="eq"><span class="name">r =</span>${fmtVec(d.r, "noise")}
      <span class="name">e₁ =</span>${fmtVec(d.e1, "noise")}
      <span class="name">e₂ =</span><span class="noise">${d.e2}</span></div>
    <div class="eq"><span class="name">u =</span>${fmtVec(d.u)}<span class="tag">sent</span></div>
    <div class="eq"><span class="name">v =</span><span class="vec">${d.v}</span><span class="tag">sent</span></div>`;
  $("toy-dec").innerHTML = `
    <div class="eq"><span class="name">w =</span><span class="vec">${d.v} − s·u = ${d.w}</span></div>
    <div class="eq"><span class="name">=</span><span>${d.bit} × ${d.half} + noise (${d.noise >= 0 ? "+" : ""}${d.noise})</span></div>
    <p class="answer">${d.w} is closer to <strong>${d.decrypted ? d.half : 0}</strong>
      → Bob reads <strong class="bit">${d.decrypted}</strong>
      ${d.decrypted === d.bit ? '<span class="ok">✓ same bit</span>' : '<span class="ko">✗ wrong bit</span>'}</p>
    <p class="muted">The noise stays below ${Math.floor(d.q / 4)} (= q/4), so rounding always works.</p>`;
  drawDial(d);
}

function drawDial(d) {
  const svg = $("toy-dial");
  svg.replaceChildren();
  const cx = 110, cy = 110, r = 80;
  const pos = (x, rad = r) => {
    const a = (x / d.q) * 2 * Math.PI - Math.PI / 2;
    return [cx + rad * Math.cos(a), cy + rad * Math.sin(a)];
  };
  const arc = (from, to, cls) => {
    const [x1, y1] = pos(from), [x2, y2] = pos(to);
    const large = (to - from) / d.q > 0.5 ? 1 : 0;
    svg.append(el("path", { d: `M ${x1} ${y1} A ${r} ${r} 0 ${large} 1 ${x2} ${y2}`, class: `zone ${cls}` }));
  };
  const quarter = d.q / 4;
  arc(-quarter, quarter, "zone0");
  arc(d.half - quarter, d.half + quarter, "zone1");
  for (const [v, label] of [[0, "0"], [d.half, String(d.half)]]) {
    const [x, y] = pos(v, r + 22);
    svg.append(el("text", { x, y, class: "dial-label", "text-anchor": "middle", "dominant-baseline": "middle" }, label));
  }
  const [lx0, ly0] = pos(0, r - 24);
  svg.append(el("text", { x: lx0, y: ly0, class: "zone-label", "text-anchor": "middle" }, "reads 0"));
  const [lx1, ly1] = pos(d.half, r - 24);
  svg.append(el("text", { x: lx1, y: ly1 + 8, class: "zone-label", "text-anchor": "middle" }, "reads 1"));
  const [mx, my] = pos(d.w);
  svg.append(el("line", { x1: cx, y1: cy, x2: mx, y2: my, class: "needle" }));
  svg.append(el("circle", { cx: mx, cy: my, r: 7, class: "marker" }));
  svg.append(el("text", { x: cx, y: cy + 4, class: "dial-w", "text-anchor": "middle" }, `w = ${d.w}`));
}

function setBit(bit) {
  toyBit = bit;
  $("toy-bit0").setAttribute("aria-pressed", String(bit === 0));
  $("toy-bit1").setAttribute("aria-pressed", String(bit === 1));
  renderToy();
}

$("toy-new").addEventListener("click", () => {
  toySeed = randomSeed();
  renderToy();
});
$("toy-bit0").addEventListener("click", () => setBit(0));
$("toy-bit1").addEventListener("click", () => setBit(1));
renderToy();

// ---------- 2. Real ML-KEM ----------

let lastExchange = null;
const Q = 3329;

function hexItem(label, hex, note = "") {
  const bytes = hex.length / 2;
  return `<dt>${label} <span class="bytes">${bytes.toLocaleString("en")} bytes</span></dt>
    <dd><code class="hex" title="${hex}">${hex.slice(0, 48)}…</code>${note}</dd>`;
}

function keyItem(label, hex, match) {
  return `<dt>${label}</dt><dd><code class="hex key ${match ? "match" : "nomatch"}">${hex}</code></dd>`;
}

function runExchange() {
  const params = $("kem-params").value;
  const x = JSON.parse(mlkem_exchange(params, randomHex(32), randomHex(32), randomHex(32)));
  lastExchange = { ...x, paramSet: params };
  const same = x.sender_key === x.receiver_key;
  $("kem-bob").innerHTML =
    hexItem("Private key", x.dk, '<span class="tag secret">never leaves Bob</span>') +
    keyItem("Shared key (decapsulated)", x.receiver_key, same);
  $("kem-wire").innerHTML =
    hexItem("→ Public key", x.ek, '<span class="tag">Bob → Alice</span>') +
    hexItem("← Ciphertext", x.ct, '<span class="tag">Alice → Bob</span>');
  $("kem-alice").innerHTML =
    '<dt>Random message m</dt><dd class="muted">32 fresh random bytes, hashed into the key</dd>' +
    keyItem("Shared key (encapsulated)", x.sender_key, same);
  showVerdict(same
    ? `✓ Both sides hold the same 32-byte key. Eve saw ${(x.ek.length + x.ct.length) / 2} bytes go by and cannot compute it.`
    : "✗ Keys differ (this should never happen with an untouched ciphertext).", same);
  $("kem-tamper").disabled = false;
  drawW(x);
  drawNoise(x);
}

function showVerdict(text, ok) {
  const v = $("kem-verdict");
  v.hidden = false;
  v.className = `verdict ${ok ? "good" : "bad"}`;
  v.textContent = text;
}

function tamper() {
  if (!lastExchange) return;
  const ct = lastExchange.ct;
  const pos = Math.floor(Math.random() * (ct.length / 2));
  const flipped = (parseInt(ct.slice(2 * pos, 2 * pos + 2), 16) ^ 1).toString(16).padStart(2, "0");
  const bad = ct.slice(0, 2 * pos) + flipped + ct.slice(2 * pos + 2);
  const key = mlkem_decaps(lastExchange.paramSet, lastExchange.dk, bad);
  $("kem-bob").innerHTML =
    hexItem("Private key", lastExchange.dk, '<span class="tag secret">never leaves Bob</span>') +
    keyItem("Shared key (decapsulated)", key, false);
  showVerdict(
    `Byte ${pos} of the ciphertext was changed by one bit. Bob re-encrypts what he decrypted, sees it does not match, ` +
      "and silently returns an unrelated key (implicit rejection): an attacker learns nothing from the failure.",
    false,
  );
}

function axes(svg, { w, h, pad, xMax, yMin, yMax, yTicks, xLabel, yLabel }) {
  const x = (v) => pad.l + (v / xMax) * (w - pad.l - pad.r);
  const y = (v) => pad.t + ((yMax - v) / (yMax - yMin)) * (h - pad.t - pad.b);
  for (const t of yTicks) {
    svg.append(el("line", { x1: pad.l, x2: w - pad.r, y1: y(t), y2: y(t), class: "grid" }));
    svg.append(el("text", { x: pad.l - 6, y: y(t) + 4, class: "tick", "text-anchor": "end" }, t));
  }
  svg.append(el("text", { x: (pad.l + w - pad.r) / 2, y: h - 4, class: "axis-label", "text-anchor": "middle" }, xLabel));
  svg.append(el("text", { x: 12, y: pad.t + (h - pad.t - pad.b) / 2, class: "axis-label",
    "text-anchor": "middle", transform: `rotate(-90 12 ${pad.t + (h - pad.t - pad.b) / 2})` }, yLabel));
  return { x, y };
}

function drawW(x) {
  const svg = $("kem-w");
  svg.replaceChildren();
  const half = 1665;
  const { x: sx, y: sy } = axes(svg, {
    w: 640, h: 260, pad: { l: 56, r: 12, t: 12, b: 34 }, xMax: 255, yMin: -half - 200, yMax: half + 200,
    yTicks: [-half, -832, 0, 832, half], xLabel: "coefficient (one per message bit)", yLabel: "w, centred",
  });
  x.w.forEach((wv, i) => {
    const bit = x.message_bits[i];
    svg.append(el("circle", { cx: sx(i), cy: sy(centered(wv, Q)), r: 2.6, class: bit ? "pt1" : "pt0" }));
  });
  for (const v of [-832, 832]) {
    svg.append(el("line", { x1: sx(0), x2: sx(255), y1: sy(v), y2: sy(v), class: "threshold" }));
  }
  svg.append(el("text", { x: sx(255) - 4, y: sy(832) - 6, class: "tick", "text-anchor": "end" }, "decision boundary ±q/4"));
}

function drawNoise(x) {
  const svg = $("kem-s");
  svg.replaceChildren();
  const eta = Math.max(x.params.eta1, 2);
  const values = [];
  for (let v = -eta; v <= eta; v++) values.push(v);
  const count = (arr) => values.map((v) => arr.filter((c) => c === v).length);
  const cs = count(x.s0), ce = count(x.e0);
  const max = Math.max(...cs, ...ce);
  const w = 640, h = 260, pad = { l: 40, r: 12, t: 16, b: 40 };
  const band = (w - pad.l - pad.r) / values.length;
  const y = (c) => pad.t + (1 - c / max) * (h - pad.t - pad.b);
  values.forEach((v, i) => {
    const x0 = pad.l + i * band;
    svg.append(el("rect", { x: x0 + band * 0.12, y: y(cs[i]), width: band * 0.36, height: h - pad.b - y(cs[i]), class: "bar-s" }));
    svg.append(el("rect", { x: x0 + band * 0.52, y: y(ce[i]), width: band * 0.36, height: h - pad.b - y(ce[i]), class: "bar-e" }));
    svg.append(el("text", { x: x0 + band / 2, y: h - pad.b + 16, class: "tick", "text-anchor": "middle" }, v));
  });
  svg.append(el("text", { x: w / 2, y: h - 4, class: "axis-label", "text-anchor": "middle" },
    `coefficient value (out of 256, η₁ = ${x.params.eta1}); every other value up to 3328 never appears`));
}

$("kem-run").addEventListener("click", runExchange);
$("kem-tamper").addEventListener("click", tamper);
$("kem-params").addEventListener("change", runExchange);
runExchange();

// ---------- 3. Attack ----------

const worker = new Worker(new URL("./attack-worker.js", import.meta.url), { type: "module" });
const runs = [];
let busy = false;

function attack(n) {
  return new Promise((resolve, reject) => {
    worker.onmessage = ({ data }) => (data.ok ? resolve(data) : reject(new Error(data.error)));
    worker.postMessage({ n, seed: randomSeed() });
  });
}

function renderResult({ result: r, ms }) {
  const secret = fmtVec(r.secret, "secret");
  $("atk-result").innerHTML = `
    <p class="headline ${r.success ? "ok" : "ko"}">${r.success ? "✓ Secret recovered" : "✗ Attack failed"}</p>
    <p>n = ${r.n} secret numbers → lattice of dimension <strong>${r.dimension}</strong>,
      ${r.swaps.toLocaleString("en")} LLL swaps in <strong>${(ms / 1000).toFixed(2)} s</strong>.</p>
    <div class="norms">
      <div><span>hidden vector (s, e, 1)</span><strong>${r.target_norm.toFixed(1)}</strong></div>
      <div><span>shortest vector LLL found</span><strong>${r.shortest_norm.toFixed(1)}</strong></div>
      <div><span>typical shortest vector (Gaussian heuristic)</span><strong>${r.gaussian_heuristic.toFixed(1)}</strong></div>
    </div>
    <p class="muted">${r.success
      ? "The hidden vector is so much shorter than anything else in the lattice that LLL stumbles on it."
      : r.shortest_norm >= 3329
        ? "LLL could not even beat the trivial lattice vectors of length q = 3329. Its guarantee (within an exponential factor of the shortest vector) is far too weak at this size."
        : "LLL only guarantees vectors within an exponential factor of the shortest. At this size that is not good enough to reach the hidden vector."}</p>
    <details><summary>Show the secret</summary><p>${secret}</p></details>`;
}

function drawRuns() {
  const svg = $("atk-chart");
  svg.replaceChildren();
  const maxT = Math.max(1, ...runs.map((r) => r.ms / 1000));
  const top = Math.ceil(maxT * 10) / 10;
  const ticks = [0, top / 2, top].map((t) => +t.toFixed(1));
  const { x, y } = axes(svg, {
    w: 640, h: 300, pad: { l: 52, r: 16, t: 14, b: 36 }, xMax: 100, yMin: 0, yMax: top,
    yTicks: ticks, xLabel: "secret size n", yLabel: "seconds",
  });
  for (const n of [0, 20, 40, 60, 80, 100]) {
    svg.append(el("text", { x: x(n), y: 300 - 22, class: "tick", "text-anchor": "middle" }, n));
  }
  for (const r of runs) {
    svg.append(el("circle", { cx: x(r.n), cy: y(r.ms / 1000), r: 5, class: r.success ? "dot-ok" : "dot-ko" },));
  }
}

async function runOne(n) {
  $("atk-status").textContent = `Attacking n = ${n}…`;
  const data = await attack(n);
  runs.push({ n, ms: data.ms, success: data.result.success });
  renderResult(data);
  drawRuns();
}

async function guarded(task) {
  if (busy) return;
  busy = true;
  $("atk-run").disabled = $("atk-sweep").disabled = true;
  try {
    await task();
    $("atk-status").textContent = "";
  } catch (err) {
    $("atk-status").textContent = `Error: ${err.message}`;
  } finally {
    busy = false;
    $("atk-run").disabled = $("atk-sweep").disabled = false;
  }
}

$("atk-n").addEventListener("input", () => ($("atk-n-out").value = $("atk-n").value));
$("atk-run").addEventListener("click", () => guarded(() => runOne(Number($("atk-n").value))));
$("atk-sweep").addEventListener("click", () =>
  guarded(async () => {
    for (let n = 10; n <= 90; n += 10) await runOne(n);
  }),
);
drawRuns();
