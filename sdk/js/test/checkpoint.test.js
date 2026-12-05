// Checks that need no running log: checkpoints signed here with node:crypto (so the expected
// answers come from the C2SP specs, not from the verifier), the compiled-in key pin, and
// malformed input. Needs wasm/ built: npm run build.
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { createVerifier } from "../index.js";

const NOW_S = 1_796_169_600;
const ORIGIN = "example.com/sdk-test";
const verifier = await createVerifier();

function ed25519(name, type) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const raw = publicKey.export({ format: "der", type: "spki" }).subarray(-32);
  const typed = Buffer.concat([Buffer.from([type]), raw]);
  // signed-note key ID: SHA-256(name || "\n" || type || key)[:4].
  const id = createHash("sha256").update(Buffer.concat([Buffer.from(`${name}\n`), typed])).digest().subarray(0, 4);
  return { name, id, privateKey, vkey: `${name}+${id.toString("hex")}+${typed.toString("base64")}` };
}

const log = ed25519(ORIGIN, 0x01);
const witnesses = [ed25519("w1.example", 0x04), ed25519("w2.example", 0x04)];

function signedNote(size, rootByte, key = log) {
  const text = `${ORIGIN}\n${size}\n${Buffer.alloc(32, rootByte).toString("base64")}\n`;
  const signature = Buffer.concat([key.id, sign(null, Buffer.from(text), key.privateKey)]);
  return { text, note: `${text}\n\u2014 ${key.name} ${signature.toString("base64")}\n` };
}

// tlog-cosignature: Ed25519 over "cosignature/v1\ntime T\n" + checkpoint, body id || T || sig.
function cosign({ text, note }, witness, time) {
  const message = Buffer.from(`cosignature/v1\ntime ${time}\n${text}`);
  const timestamp = Buffer.alloc(8);
  timestamp.writeBigUInt64BE(BigInt(time));
  const body = Buffer.concat([witness.id, timestamp, sign(null, message, witness.privateKey)]);
  return { text, note: `${note}\u2014 ${witness.name} ${body.toString("base64")}\n` };
}

const trust = (quorum) => ({ logVkey: log.vkey, witnessVkeys: witnesses.map((w) => w.vkey), quorum });

test("a log-signed checkpoint with a quorum of trusted cosignatures passes", () => {
  const note = cosign(cosign(signedNote(7, 3), witnesses[0], NOW_S - 5), witnesses[1], NOW_S - 5).note;
  const report = verifier.verifyCheckpoint({ note, trust: trust(2), nowS: NOW_S });
  assert.equal(report.ok, true, JSON.stringify(report));
  assert.equal(report.size, 7);
  assert.equal(report.root_hex, "03".repeat(32));
  assert.equal(report.cosigned, 2);
});

test("cosignatures short of the quorum, or by untrusted witnesses, fail", () => {
  const stranger = ed25519("w3.example", 0x04);
  const note = cosign(cosign(signedNote(7, 3), witnesses[0], NOW_S - 5), stranger, NOW_S - 5).note;
  assert.equal(verifier.verifyCheckpoint({ note, trust: trust(1), nowS: NOW_S }).ok, true);
  const report = verifier.verifyCheckpoint({ note, trust: trust(2), nowS: NOW_S });
  assert.equal(report.ok, false);
  assert.match(report.error, /cosign|witness|quorum/i);
  assert.deepEqual(report.signatures.map((s) => s.role), ["log", "witness", "unknown"]);
});

test("a cosignature from the future does not count", () => {
  const note = cosign(signedNote(7, 3), witnesses[0], NOW_S + 3600).note;
  assert.equal(verifier.verifyCheckpoint({ note, trust: trust(1), nowS: NOW_S }).ok, false);
});

test("a tampered root or another log's key fails", () => {
  const signed = cosign(signedNote(7, 3), witnesses[0], NOW_S - 5).note;
  const tampered = signed.replace(Buffer.alloc(32, 3).toString("base64"), Buffer.alloc(32, 4).toString("base64"));
  assert.notEqual(tampered, signed);
  assert.equal(verifier.verifyCheckpoint({ note: tampered, trust: trust(1), nowS: NOW_S }).ok, false);
  const impostor = ed25519(ORIGIN, 0x01);
  const forged = cosign(signedNote(7, 3, impostor), witnesses[0], NOW_S - 5).note;
  assert.equal(verifier.verifyCheckpoint({ note: forged, trust: trust(1), nowS: NOW_S }).ok, false);
});

test("malformed requests throw or fail instead of passing", () => {
  assert.throws(() => verifier.verifyCheckpoint({ note: "x", trust: {}, nowS: NOW_S }), /logVkey/);
  assert.equal(verifier.verifyCheckpoint({ note: "not a note", trust: trust(0), nowS: NOW_S }).ok, false);
  assert.throws(() => verifier.verifyChain({ links: [{ label: "x", statement: { version: 1 } }], start: "genesis" }));
  const receipt = verifier.verifyReceipt({ receiptFile: "{}", trust: trust(0), checkpointNote: signedNote(1, 1).note });
  assert.equal(receipt.ok, false);
});

test("zk.wasm pins the verifier key of this checkout and refuses other keys", async () => {
  const source = readFileSync(new URL("../../../crates/verify/src/lib.rs", import.meta.url), "utf8");
  const pinned = source.match(/APPEND_VERIFIER_KEY_ID[^"]*"([0-9a-f]{64})"/)?.[1];
  assert.ok(pinned, "APPEND_VERIFIER_KEY_ID not found in crates/verify");
  const pins = await verifier.pinnedKeyIds();
  assert.ok(pins.includes(pinned), JSON.stringify(pins));

  const key = new Uint8Array(64).fill(7);
  const statement = { version: 0 };
  const refused = await verifier.verifyProof({ verifierKey: key, statement, proofBytes: new Uint8Array(1) });
  assert.equal(refused.ok, false);
  assert.match(refused.error, /pin/i);
});
