// Verifies Arbor append proofs (Jolt, zero-knowledge) off the main thread.
// Messages in: {id, type: "pins"}, {id, type: "key", pin: hex or "", key: ArrayBuffer},
// or {id, type: "verify", statement, proof: ArrayBuffer}.
// Messages out: {id, ok, error, key_id, pinned_by, pins, ms}. zk.wasm itself refuses a key
// whose SHA-256 is neither compiled in nor the reader's pin.
let wasm = null;

// jolt-sdk links wasm-bindgen glue it never calls when verifying; any call is a bug.
const unused = (module) => new Proxy({}, { get: (_, name) => () => { throw new Error(`zk.wasm called ${module}.${name}`); } });

async function load() {
  if (wasm) return wasm;
  const imports = {
    __wbindgen_placeholder__: unused("__wbindgen_placeholder__"),
    __wbindgen_externref_xform__: unused("__wbindgen_externref_xform__"),
  };
  const { instance } = await WebAssembly.instantiateStreaming(fetch("zk.wasm"), imports);
  wasm = instance.exports;
  return wasm;
}

function call(fn, bytes) {
  const ptr = wasm.zk_alloc(bytes.length);
  new Uint8Array(wasm.memory.buffer, ptr, bytes.length).set(bytes);
  const len = wasm[fn](ptr, bytes.length);
  const reply = new Uint8Array(wasm.memory.buffer, wasm.zk_reply_ptr(), len);
  return JSON.parse(new TextDecoder().decode(reply));
}

self.onmessage = async ({ data }) => {
  const started = performance.now();
  try {
    await load();
    let reply;
    if (data.type === "pins") {
      const len = wasm.zk_pins();
      reply = { ok: true, pins: JSON.parse(new TextDecoder().decode(new Uint8Array(wasm.memory.buffer, wasm.zk_reply_ptr(), len))) };
    } else if (data.type === "key") {
      const key = new Uint8Array(data.key);
      const request = new Uint8Array(32 + key.length);
      const pin = /^[0-9a-f]{64}$/.test(data.pin) ? data.pin : "";
      for (let i = 0; i < pin.length / 2; i++) request[i] = parseInt(pin.slice(2 * i, 2 * i + 2), 16);
      request.set(key, 32);
      reply = call("zk_load_key", request);
    } else {
      const statement = new TextEncoder().encode(JSON.stringify(data.statement));
      const proof = new Uint8Array(data.proof);
      const frame = new Uint8Array(4 + statement.length + proof.length);
      new DataView(frame.buffer).setUint32(0, statement.length);
      frame.set(statement, 4);
      frame.set(proof, 4 + statement.length);
      reply = call("zk_verify", frame);
    }
    self.postMessage({ id: data.id, ...reply, ms: Math.round(performance.now() - started) });
  } catch (error) {
    self.postMessage({ id: data.id, ok: false, error: String(error), ms: Math.round(performance.now() - started) });
  }
};
