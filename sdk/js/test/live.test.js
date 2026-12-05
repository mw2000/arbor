// End to end against a running Arbor Explorer (the Docker examples stack serves one on :8080):
// its cosigned checkpoints, operator proof files with real Jolt proofs, and sample receipts.
// The wasm modules come from that explorer, so they match the stack's build.
//
//   ARBOR_EXPLORER_URL=http://localhost:8080 npm test
import assert from "node:assert/strict";
import { test } from "node:test";
import { createVerifier } from "../index.js";

const base = process.env.ARBOR_EXPLORER_URL?.replace(/\/$/, "");
const skip = base ? false : "set ARBOR_EXPLORER_URL to run against a live explorer";

async function api(path) {
  const response = await fetch(`${base}/api/${path}`);
  assert.ok(response.ok, `${path}: HTTP ${response.status}`);
  return response;
}
const json = async (path) => (await api(path)).json();

test("live explorer: checkpoint, proof chain, ZK proofs, and receipts verify; tampering fails", { skip, timeout: 600_000 }, async (t) => {
  const verifier = await createVerifier({ explorerWasm: `${base}/explorer.wasm`, zkWasm: `${base}/zk.wasm` });
  const config = await json("config");
  const trust = { logVkey: config.log_vkey, witnessVkeys: config.witness_vkeys, quorum: config.witness_quorum };

  const { notes } = await json("history");
  const head = notes
    .filter((n) => n.kind === "checkpoint")
    .map((n) => ({ note: n.note, report: verifier.verifyCheckpoint({ note: n.note, trust }) }))
    .filter((c) => c.report.ok)
    .sort((a, b) => b.report.size - a.report.size)[0];
  assert.ok(head, "no checkpoint meets the witness quorum");
  assert.ok(head.report.cosigned >= trust.quorum);

  const { operator } = await json("proofs");
  assert.ok(operator.length > 0, "the explorer has no operator proofs");
  const files = await Promise.all(operator.map(async (p) => ({ label: p.label, proofFile: await (await api(`proof-file/${p.label}`)).text() })));

  // A proof file's anchor is the checkpoint its prover saw: log-signed, usually before any
  // witness cosigned it, so the chain checks anchors against the log key alone.
  await t.test("the proof chain links from genesis", () => {
    const chain = verifier.verifyChain({ links: files, start: "genesis", trust: { ...trust, quorum: 0 } });
    assert.equal(chain.ok, true, JSON.stringify(chain.links?.map((l) => l.checks)));
    assert.equal(chain.links.length, files.length);
  });

  const verifierKey = new Uint8Array(await (await api("verifier-key")).arrayBuffer());
  await t.test("each Jolt proof verifies, and a flipped byte does not", async () => {
    for (const { proofFile } of files) {
      const reply = await verifier.verifyProof({ verifierKey, pin: config.verifier_key_id, proofFile });
      assert.equal(reply.ok, true, reply.error);
      assert.equal(reply.keyId, config.verifier_key_id);
    }
    const parsed = JSON.parse(files[0].proofFile);
    const bytes = Buffer.from(parsed.proof, "base64");
    bytes[bytes.length >> 1] ^= 1;
    const tampered = JSON.stringify({ ...parsed, proof: bytes.toString("base64") });
    const reply = await verifier.verifyProof({ verifierKey, pin: config.verifier_key_id, proofFile: tampered });
    assert.equal(reply.ok, false);
  });

  await t.test("sample receipts verify against the cosigned head, and a changed entry does not", async () => {
    const { samples } = await json("samples");
    assert.ok(samples.length > 0, "the explorer has no sample receipts");
    for (const name of samples) {
      const receiptFile = await (await api(`samples/${name}`)).text();
      const first = verifier.verifyReceipt({ receiptFile, trust, checkpointNote: head.note });
      assert.ok(first.tree_size > 0, first.error);
      let consistency = [];
      if (head.report.size > first.tree_size) {
        consistency = (await json(`consistency?old=${first.tree_size}&new=${head.report.size}`)).hashes;
      }
      const report = verifier.verifyReceipt({ receiptFile, trust, checkpointNote: head.note, consistency });
      assert.equal(report.ok, true, `${name}: ${JSON.stringify(report.checks)}`);

      const parsed = JSON.parse(receiptFile);
      const entry = Buffer.from(parsed.entry, "hex");
      entry[entry.length - 1] ^= 1;
      const changed = JSON.stringify({ ...parsed, entry: entry.toString("hex") });
      assert.equal(verifier.verifyReceipt({ receiptFile: changed, trust, checkpointNote: head.note, consistency }).ok, false);
    }
  });
});
