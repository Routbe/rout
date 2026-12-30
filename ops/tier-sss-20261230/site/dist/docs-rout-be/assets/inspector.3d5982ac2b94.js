// ROUT // MAIL Inspector — lazy PQ WASM demo. ROUT / Delplanche, MPL-2.0.
// The kernel is fetched ONLY on first button use (lazy), same-origin,
// SRI-checked by the page. 0 imports; randomness from crypto.getRandomValues.
// Ephemeral demo keys live in this closure and are never sent anywhere.
"use strict";
const root = document.querySelector("[data-pq-demo]");
if (root) {
  const out = root.querySelector("[data-out]");
  const meta = root.querySelector("[data-meta]");
  const input = root.querySelector("[data-input]");
  const btn = (n) => root.querySelector(`[data-btn="${n}"]`);
  let kernel = null, seed = null, pub = null, envelope = null;
  const hex = (b, n) => [...b.slice(0, n)].map((x) => x.toString(16).padStart(2, "0")).join("");
  const say = (s) => { out.textContent = s; };
  async function load() {
    if (kernel) return kernel;
    const url = root.dataset.wasm;
    const res = await fetch(url, { credentials: "omit" });
    if (!res.ok) throw new Error("wasm fetch " + res.status);
    const bytes = await res.arrayBuffer();
    const digest = await crypto.subtle.digest("SHA-256", bytes);
    const mod = await WebAssembly.compile(bytes);
    const imports = WebAssembly.Module.imports(mod).length;
    const instance = await WebAssembly.instantiate(mod, {});
    kernel = { e: instance.exports, sha: hex(new Uint8Array(digest), 32), size: bytes.byteLength, imports };
    meta.textContent = `kernel ${kernel.size} B · sha256 ${kernel.sha.slice(0, 16)}… · imports ${imports} · loaded lazily on first use`;
    return kernel;
  }
  function op(code, data) {
    const e = kernel.e;
    new Uint8Array(e.memory.buffer).set(data, e.input_ptr()); // refresh view: grow detaches
    const n = e.pq_op(code, data.length);
    if (n < 0) { const err = new Error("kernel rejected: code " + n); err.code = n; throw err; }
    return new Uint8Array(e.memory.buffer).slice(e.output_ptr(), e.output_ptr() + n);
  }
  const cat = (...parts) => { const b = new Uint8Array(parts.reduce((a, p) => a + p.length, 0)); let o = 0; for (const p of parts) { b.set(p, o); o += p.length; } return b; };
  btn("keygen").addEventListener("click", async () => {
    try {
      await load();
      seed = crypto.getRandomValues(new Uint8Array(96));
      pub = op(1, seed);
      envelope = null;
      btn("encrypt").disabled = false; btn("decrypt").disabled = true; btn("tamper").disabled = true;
      say(`ephemeral recipient keypair generated in-page\npublic bundle ${pub.length} B (X25519 32 + ML-KEM-768 ek 1184)\npublic sha256-prefix ${hex(pub, 16)}…\nsecret stays in page memory; production keys are native-only`);
    } catch (e) { say("error: " + e.message); }
  });
  btn("encrypt").addEventListener("click", async () => {
    try {
      await load();
      const pt = new TextEncoder().encode(input.value);
      const rand = crypto.getRandomValues(new Uint8Array(88));
      envelope = op(2, cat(pub, rand, pt));
      btn("decrypt").disabled = false; btn("tamper").disabled = false;
      say(`envelope ${envelope.length} B = header 1157 + PADME bucket ${kernel.e.pq_padme(4 + pt.length)} + tag 16\nplaintext ${pt.length} B → bucket hides exact length\nmagic ${new TextDecoder().decode(envelope.slice(0, 7))} · first bytes ${hex(envelope, 24)}…`);
    } catch (e) { say("error: " + e.message); }
  });
  btn("decrypt").addEventListener("click", async () => {
    try {
      await load();
      const pt = op(3, cat(seed, envelope));
      say("decrypted ✓\n" + new TextDecoder().decode(pt));
    } catch (e) { say("decrypt failed closed: " + e.message); }
  });
  btn("tamper").addEventListener("click", async () => {
    try {
      await load();
      const bad = envelope.slice(); bad[bad.length - 1] ^= 1;
      try { op(3, cat(seed, bad)); say("UNEXPECTED: tampered envelope accepted — this is a bug, report it"); }
      catch (e) { say(`tamper test ✓ one flipped tag byte → rejected (code ${e.code}, AEAD)\nno plaintext released; fail closed`); }
    } catch (e) { say("error: " + e.message); }
  });
}
