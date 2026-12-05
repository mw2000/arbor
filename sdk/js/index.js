// @arbor/verify: Arbor's verifiers as WebAssembly, for browsers and Node.
//
// explorer.wasm checks checkpoints (log signature, witness cosignatures), proof chains, and
// receipts; zk.wasm checks Jolt zero-knowledge append proofs. Both are the modules Arbor
// Explorer runs, built from the same source, so they follow every protocol change (statement
// versions, leaf commitments) and the verifier-key pin compiled into this release.
//
// Every function takes the keys to trust as arguments and never fetches anything.

const RECEIPT_KEYS = { receiptFile: "receipt_file", entryReceipt: "entry_receipt", entryHex: "entry_hex" };
const isNode = typeof process !== "undefined" && process.versions?.node !== undefined;

// zk.wasm links wasm-bindgen glue that verification never calls; a call is a bug.
const unusedImports = (module) =>
  new Proxy({}, { get: (_, name) => () => { throw new Error(`zk.wasm called ${module}.${name}`); } });

async function wasmBytes(name, source) {
  if (source instanceof Uint8Array || source instanceof ArrayBuffer) return source;
  const url = source ?? new URL(`./wasm/${name}`, import.meta.url);
  if (isNode && (url instanceof URL ? url.protocol === "file:" : !/^https?:/.test(url))) {
    const { readFile } = await import("node:fs/promises");
    return readFile(url);
  }
  const response = await fetch(url);
  if (!response.ok) throw new Error(`${url}: HTTP ${response.status}`);
  return response.arrayBuffer();
}

function call(exports, prefix, fn, bytes) {
  const ptr = exports[`${prefix}_alloc`](bytes.length);
  new Uint8Array(exports.memory.buffer, ptr, bytes.length).set(bytes);
  const length = exports[fn](ptr, bytes.length);
  return readReply(exports, prefix, length);
}

function readReply(exports, prefix, length) {
  const reply = new Uint8Array(exports.memory.buffer, exports[`${prefix}_reply_ptr`](), length);
  return JSON.parse(new TextDecoder().decode(reply));
}

function hexBytes(hex) {
  if (!/^([0-9a-f]{2})*$/.test(hex)) throw new Error("not lowercase hex");
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  return bytes;
}

function base64Bytes(text) {
  if (isNode) return new Uint8Array(Buffer.from(text, "base64"));
  const raw = atob(text);
  return Uint8Array.from(raw, (c) => c.charCodeAt(0));
}

function trustJson(trust) {
  if (!trust?.logVkey) throw new Error("trust.logVkey is required");
  return {
    log_vkey: trust.logVkey,
    witness_vkeys: trust.witnessVkeys ?? [],
    quorum: trust.quorum ?? (trust.witnessVkeys?.length ? 1 : 0),
  };
}

const nowS = (value) => value ?? Math.floor(Date.now() / 1000);

/**
 * Loads both modules. Pass `explorerWasm` / `zkWasm` (bytes or a URL) to load them from
 * elsewhere; by default they come from this package's `wasm/` directory.
 */
export async function createVerifier(options = {}) {
  const explorer = (await WebAssembly.instantiate(await wasmBytes("explorer.wasm", options.explorerWasm), {}))
    .instance.exports;
  let zk = null;
  let loadedKeyId = null;
  const zkExports = async () => {
    if (zk) return zk;
    const imports = {
      __wbindgen_placeholder__: unusedImports("__wbindgen_placeholder__"),
      __wbindgen_externref_xform__: unusedImports("__wbindgen_externref_xform__"),
    };
    zk = (await WebAssembly.instantiate(await wasmBytes("zk.wasm", options.zkWasm), imports)).instance.exports;
    return zk;
  };
  const check = (request) => {
    const reply = call(explorer, "explorer", "explorer_call", new TextEncoder().encode(JSON.stringify(request)));
    if (reply.error && reply.ok === undefined) throw new Error(reply.error);
    return reply;
  };

  return {
    /** A checkpoint note: the log's signature and a quorum of witness cosignatures. */
    verifyCheckpoint({ note, trust, nowS: now }) {
      return check({ op: "checkpoint", trust: trustJson(trust), note, now_s: nowS(now) });
    },

    /**
     * Proof statements linked root to root (and policy state to state). Each link is
     * `{ label, proofFile }` (an arbor-proof JSON string) or `{ label, statement }`. With
     * `start: "genesis"` the chain must begin at the empty log. ZK proofs are not checked
     * here (their check reads "skip"); use verifyProof for each.
     */
    verifyChain({ links, start = "genesis", trust, nowS: now }) {
      return check({
        op: "chain",
        start,
        trust: trust ? trustJson(trust) : null,
        now_s: nowS(now),
        links: links.map((l) => ({ label: l.label, proof_file: l.proofFile ?? null, statement: l.statement ?? null })),
      });
    },

    /**
     * An entry owner's receipt against a cosigned checkpoint: the entry opens its leaf
     * commitment, the path reaches the batch root, and that root is a prefix of the
     * checkpoint (`consistency`: hex hashes, empty when the sizes are equal). Give either
     * `receiptFile` (an arbor-receipt JSON string) or `entryReceipt` plus `entryHex`.
     */
    verifyReceipt({ trust, checkpointNote, consistency = [], nowS: now, ...input }) {
      const request = { op: "receipt", trust: trustJson(trust), checkpoint_note: checkpointNote, consistency_hex: consistency, now_s: nowS(now) };
      for (const [key, wire] of Object.entries(RECEIPT_KEYS)) if (input[key] !== undefined) request[wire] = input[key];
      return check(request);
    },

    /** Verifier key IDs compiled into this build's zk.wasm. */
    async pinnedKeyIds() {
      const exports = await zkExports();
      return readReply(exports, "zk", exports.zk_pins());
    },

    /**
     * A Jolt zero-knowledge append proof. `verifierKey` is the key `arbor setup` writes;
     * it loads only if its SHA-256 is compiled into zk.wasm or equals `pin` (hex). Give
     * `proofFile` (an arbor-proof JSON string), or `statement` and `proofBytes`.
     */
    async verifyProof({ verifierKey, pin, proofFile, statement, proofBytes }) {
      const exports = await zkExports();
      const key = verifierKey instanceof Uint8Array ? verifierKey : new Uint8Array(verifierKey);
      const pinBytes = pin ? hexBytes(pin) : new Uint8Array(32);
      if (pinBytes.length !== 32) throw new Error("pin is not 64 hex digits");
      let keyId = loadedKeyId?.keyId;
      if (!loadedKeyId || loadedKeyId.key !== key || loadedKeyId.pin !== pin) {
        const request = new Uint8Array(32 + key.length);
        request.set(pinBytes);
        request.set(key, 32);
        const loaded = call(exports, "zk", "zk_load_key", request);
        if (!loaded.ok) return { ok: false, error: loaded.error, keyId: null, pinnedBy: null };
        loadedKeyId = { key, pin, keyId: loaded.key_id, pinnedBy: loaded.pinned_by };
        keyId = loaded.key_id;
      }
      if (proofFile !== undefined) {
        const parsed = check({ op: "chain", start: "none", links: [{ label: "proof", proof_file: proofFile }] });
        statement = parsed.links?.[0]?.statement;
        if (!statement) return { ok: false, error: parsed.error ?? "proof file does not parse", keyId, pinnedBy: loadedKeyId.pinnedBy };
        proofBytes = base64Bytes(JSON.parse(proofFile).proof);
      }
      const statementBytes = new TextEncoder().encode(JSON.stringify(statement));
      const frame = new Uint8Array(4 + statementBytes.length + proofBytes.length);
      new DataView(frame.buffer).setUint32(0, statementBytes.length);
      frame.set(statementBytes, 4);
      frame.set(proofBytes, 4 + statementBytes.length);
      const reply = call(exports, "zk", "zk_verify", frame);
      return { ok: reply.ok, error: reply.error ?? null, keyId, pinnedBy: loadedKeyId.pinnedBy };
    },
  };
}
