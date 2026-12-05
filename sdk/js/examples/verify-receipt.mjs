// Verify an Arbor receipt: your entry is in a batch Arbor proved, and that batch is part of a
// checkpoint the log signed and your witnesses cosigned. Optionally, verify the batch's Jolt proof.
//
//   node examples/verify-receipt.mjs <receipt.json> --log-vkey <vkey> --witness-vkey <vkey> \
//     [--explorer http://localhost:8080] [--proof <file.arbor-proof.json> --verifier-key <arbor-verifier.key> [--pin <key id>]]
//
// The explorer (or any server you like) only supplies the newest checkpoint and a consistency
// proof; the keys you pass decide whether they are trusted.
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { createVerifier } from "@arbor/verify";

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    "log-vkey": { type: "string" },
    "witness-vkey": { type: "string", multiple: true, default: [] },
    quorum: { type: "string" },
    explorer: { type: "string", default: "http://localhost:8080" },
    proof: { type: "string" },
    "verifier-key": { type: "string" },
    // A verifier key ID (SHA-256, hex) you trust beyond the one compiled into zk.wasm.
    pin: { type: "string" },
  },
});
if (positionals.length !== 1 || !values["log-vkey"]) {
  console.error("usage: verify-receipt.mjs <receipt.json> --log-vkey <vkey> [--witness-vkey <vkey>]...");
  process.exit(2);
}
const trust = {
  logVkey: values["log-vkey"],
  witnessVkeys: values["witness-vkey"],
  quorum: values.quorum === undefined ? undefined : Number(values.quorum),
};
const api = async (path) => (await fetch(`${values.explorer}/api/${path}`)).json();
const verifier = await createVerifier();
const receiptFile = readFileSync(positionals[0], "utf8");

// The largest checkpoint your keys accept.
const { notes } = await api("history");
const head = notes
  .filter((n) => n.kind === "checkpoint")
  .map((n) => ({ note: n.note, report: verifier.verifyCheckpoint({ note: n.note, trust }) }))
  .filter((c) => c.report.ok)
  .sort((a, b) => b.report.size - a.report.size)[0];
if (!head) throw new Error("no checkpoint meets your witness quorum");

let report = verifier.verifyReceipt({ receiptFile, trust, checkpointNote: head.note });
if (report.statement && head.report.size > report.tree_size) {
  const { hashes } = await api(`consistency?old=${report.tree_size}&new=${head.report.size}`);
  report = verifier.verifyReceipt({ receiptFile, trust, checkpointNote: head.note, consistency: hashes });
}
for (const check of report.checks) console.log(`${check.status.padEnd(4)}  ${check.name}: ${check.detail}`);

let ok = report.ok;
if (values.proof) {
  const proof = await verifier.verifyProof({
    verifierKey: readFileSync(values["verifier-key"]),
    pin: values.pin,
    proofFile: readFileSync(values.proof, "utf8"),
  });
  console.log(`${proof.ok ? "pass" : "fail"}  zk_proof: ${proof.ok ? `key ${proof.keyId} (pinned by ${proof.pinnedBy})` : proof.error}`);
  ok &&= proof.ok;
}
console.log(ok ? `✓ leaf ${report.leaf_index} is in checkpoint ${head.report.size} (${head.report.cosigned} cosignatures)` : "✗ does not verify");
process.exit(ok ? 0 : 1);
