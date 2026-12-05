// Arbor Explorer page. Fetches bytes from /api, checks them in WebAssembly.
// explorer.wasm: checkpoints, cosignatures, attestations, chains, receipts.
// zk.wasm (in zk-worker.js): Jolt zero-knowledge append proofs.

const $ = (selector) => document.querySelector(selector);
const esc = (text) => String(text ?? "").replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const short = (hex) => (hex ? `${hex.slice(0, 10)}…${hex.slice(-6)}` : "");
const when = (s) => (s ? new Date(s * 1000).toISOString().replace("T", " ").slice(0, 19) + "Z" : "");
// Verdict for one checkpoint under the reader's witness policy.
function verdict(c) {
  if (c.report.ok) return pill("pass", `✓ ${c.report.cosigned}/${c.report.quorum} witnesses`);
  if (c.signed.ok) return pill("skip", `– log-signed; ${c.signed.cosigned} of ${c.report.quorum} witnesses so far`);
  return pill("fail", `✗ ${c.report.error}`);
}
const MLDSA_NOTE = "Arbor verifies ML-DSA only with aws-lc, which does not build for WebAssembly, so these are shown as skipped and never count toward the quorum here.";
const pill = (status, text) => `<span class="pill ${status}">${esc(text ?? status)}</span>`;
const ICON = { pass: "✓", fail: "✗", skip: "–", run: "…" };

async function api(path) {
  const response = await fetch(`api/${path}`);
  if (!response.ok) {
    const error = new Error(`${path}: HTTP ${response.status} ${await response.text()}`);
    error.status = response.status;
    throw error;
  }
  return response.json();
}

// ---------------------------------------------------------------------------
// explorer.wasm
// ---------------------------------------------------------------------------

let light = null;
async function check(request) {
  if (!light) {
    // explorer.wasm needs no imports; if a build links wasm-bindgen glue, it is never called.
    const unused = (module) => new Proxy({}, { get: (_, name) => () => { throw new Error(`explorer.wasm called ${module}.${name}`); } });
    const imports = { __wbindgen_placeholder__: unused("__wbindgen_placeholder__"), __wbindgen_externref_xform__: unused("__wbindgen_externref_xform__") };
    const { instance } = await WebAssembly.instantiateStreaming(fetch("explorer.wasm"), imports);
    light = instance.exports;
  }
  const bytes = new TextEncoder().encode(JSON.stringify(request));
  const ptr = light.explorer_alloc(bytes.length);
  new Uint8Array(light.memory.buffer, ptr, bytes.length).set(bytes);
  const len = light.explorer_call(ptr, bytes.length);
  const reply = JSON.parse(new TextDecoder().decode(new Uint8Array(light.memory.buffer, light.explorer_reply_ptr(), len)));
  if (reply.error && reply.ok === undefined) throw new Error(reply.error);
  return reply;
}

// ---------------------------------------------------------------------------
// zk.wasm, in a worker
// ---------------------------------------------------------------------------

let worker = null;
let nextId = 1;
const waiting = new Map();
function zk(message, transfer = []) {
  if (!worker) {
    worker = new Worker("zk-worker.js");
    worker.onmessage = ({ data }) => {
      waiting.get(data.id)?.(data);
      waiting.delete(data.id);
    };
  }
  const id = nextId++;
  return new Promise((resolve) => {
    waiting.set(id, resolve);
    worker.postMessage({ id, ...message }, transfer);
  });
}

// Load the server's verifier key once. zk.wasm accepts it only if its SHA-256 is compiled
// into zk.wasm or is the ID the reader pinned under Trust; the server cannot choose it.
let zkKey = null;
async function zkReady() {
  const pin = trust().verifier_key_id;
  if (zkKey && zkKey.pin === pin) return zkKey;
  const response = await fetch("api/verifier-key");
  if (!response.ok) throw new Error("the server has no verifier key");
  const started = performance.now();
  const reply = await zk({ type: "key", pin, key: await response.arrayBuffer() });
  if (!reply.ok) throw new Error(reply.error);
  zkKey = { pin, key_id: reply.key_id, pinned_by: reply.pinned_by, ms: Math.round(performance.now() - started) };
  return zkKey;
}

async function compiledPins() {
  return (await zk({ type: "pins" })).pins ?? [];
}

// Whether a verifier key ID is one the build or the reader pinned.
function keyPin(keyId, pins) {
  if (pins.includes(keyId)) return pill("pass", "✓ pinned in this build");
  if (keyId === trust().verifier_key_id) return pill("pass", "✓ pinned by you");
  return pill("fail", "✗ not a pinned key");
}

function base64Bytes(text) {
  const raw = atob(text);
  const bytes = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
  return bytes;
}

// Proof bytes for one link: from its proof file, or the service's store.
async function proofBytes(link) {
  if (link.source === "operator") {
    const file = await (await fetch(`api/proof-file/${encodeURIComponent(link.label)}`)).json();
    return base64Bytes(file.proof);
  }
  const reply = await api(`service-proof?old=${link.size_old}&new=${link.size_new}`);
  return base64Bytes(reply.proof_b64);
}

async function verifyZk(link) {
  await zkReady();
  const bytes = await proofBytes(link);
  return zk({ type: "verify", statement: link.statement, proof: bytes.buffer }, [bytes.buffer]);
}

// ---------------------------------------------------------------------------
// Trust: what the reader pins. Defaults come from the server and are shown as such.
// ---------------------------------------------------------------------------

let config = null;
const TRUST_KEY = "arbor-explorer-trust";
function defaults() {
  return {
    log_vkey: config.log_vkey,
    witness_vkeys: config.witness_vkeys,
    quorum: config.witness_quorum,
    attestation_vkeys: config.attestation_vkeys,
    // Never the server's key ID: the reader pins it, or zk.wasm carries it.
    verifier_key_id: "",
  };
}
function trust() {
  const saved = localStorage.getItem(TRUST_KEY);
  return saved ? JSON.parse(saved) : defaults();
}
const trustedLog = () => {
  const t = trust();
  return { log_vkey: t.log_vkey, witness_vkeys: t.witness_vkeys, quorum: Number(t.quorum) };
};
const nowS = () => Math.floor(Date.now() / 1000);

// ---------------------------------------------------------------------------
// Shared data
// ---------------------------------------------------------------------------

async function verifiedHistory() {
  const { notes } = await api("history");
  const checkpoints = [];
  const attestations = [];
  for (const observed of notes) {
    if (observed.kind === "checkpoint") {
      const report = await check({ op: "checkpoint", trust: trustedLog(), note: observed.note, now_s: nowS() });
      // The log's signature alone, so a note the log signed but witnesses have not yet
      // cosigned reads as pending, not forged.
      const signed = report.ok ? report : await check({ op: "checkpoint", trust: { ...trustedLog(), quorum: 0 }, note: observed.note, now_s: nowS() });
      checkpoints.push({ ...observed, report, signed });
    } else {
      attestations.push({ ...observed, reports: await checkAttestation(observed.note) });
    }
  }
  checkpoints.sort((a, b) => b.report.size - a.report.size || b.first_seen_s - a.first_seen_s);
  return { checkpoints, attestations };
}

async function checkAttestation(note, expect = {}) {
  const reports = [];
  for (const vkey of trust().attestation_vkeys) {
    reports.push(await check({ op: "attestation", attestation_vkey: vkey, note, ...expect }));
  }
  return reports;
}

// The newest checkpoint that passed the reader's witness policy.
function latestTrusted(checkpoints) {
  return checkpoints.find((c) => c.report.ok);
}

function signatureList(report) {
  return report.signatures
    .map((s) => {
      const status = s.verified ? "pass" : s.role === "witness_unchecked" ? "skip" : s.role === "unknown" ? "info" : "fail";
      const label = s.role === "log" ? "log" : s.role === "unknown" ? "untrusted key" : s.role === "witness_unchecked" ? "ML-DSA, not checked here" : "witness";
      const time = s.timestamp ? ` · ${when(s.timestamp)}` : "";
      const tip = s.role === "witness_unchecked" ? ` title="${esc(MLDSA_NOTE)}"` : "";
      return `<div><span${tip}>${pill(status, `${ICON[status === "info" ? "skip" : status]} ${label}`)}</span> <code>${esc(s.name)}</code> <span class="muted mono">${s.key_id}${time}</span></div>`;
    })
    .join("");
}

// ---------------------------------------------------------------------------
// Pages
// ---------------------------------------------------------------------------

const pages = {};

pages.overview = async () => {
  const [{ checkpoints, attestations }, status] = await Promise.all([verifiedHistory(), api("status")]);
  const head = latestTrusted(checkpoints);
  const logHead = checkpoints.find((c) => c.source === "log");
  const metric = (samples, name, labels) => {
    const found = (samples ?? []).filter(([n, l]) => n === name && (labels === undefined || l === labels));
    return found.length ? found.reduce((sum, [, , v]) => sum + (v ?? 0), 0) : null;
  };
  const sm = status.service_metrics?.samples;
  const attested = attestations.find((a) => a.reports.some((r) => r.ok));
  const card = (title, big, sub) => `<div class="card"><h3>${title}</h3><div class="big">${big ?? "—"}</div><div class="muted">${sub ?? ""}</div></div>`;
  let html = `<h1>${esc(config.origin)}</h1>
    <p class="lead">Live state of the log, its witnesses, and the Arbor prover. Sizes and roots below come from notes
    your browser verified; service numbers are the operator's own metrics.</p>
    <div class="grid">
      ${card("Log head (log-signed)", logHead?.report.size, logHead ? `${pill(logHead.signed.ok ? "pass" : "fail", logHead.signed.ok ? "✓ log signature" : "✗ " + (logHead.signed.error ?? ""))} <span class="hash">${short(logHead.report.root_hex)}</span>` : "not seen yet")}
      ${card("Witnessed head", head?.report.size, head ? `${pill("pass", `✓ ${head.report.cosigned} of ${head.report.quorum} witnesses`)} by ${esc(head.source)}` : "no checkpoint meets your witness quorum yet")}
      ${card("Proven up to", metric(sm, "arbor_local_tree_size"), status.tree ? `service tree ${status.tree.size} · <span class="hash">${short(status.tree.root_hex)}</span>` : "")}
      ${card("Attested", attested ? attested.reports.find((r) => r.ok).attestation.size_new : null, attested ? `policy <span class="hash">${short(attested.reports.find((r) => r.ok).attestation.policy_id)}</span>` : "no verified attestation yet")}
    </div>
    <h2>Prover</h2>
    <div class="grid">
      ${card("Health", status.service_health ? (status.service_health === "ok" ? pill("pass", "✓ healthy") : pill("fail", status.service_health)) : "—", "the service's /healthz")}
      ${card("Jobs open", metric(sm, "arbor_jobs_open"), `submitted ${metric(sm, "arbor_jobs_submitted_total") ?? "—"}`)}
      ${card("Proof queue", metric(sm, "arbor_proof_queue_depth"), "leaves synced, not yet proven")}
      ${card("Proof jobs", metric(sm, "arbor_proof_jobs_total", 'outcome="ok"') ?? metric(sm, "arbor_proof_jobs_total"), `failed ${metric(sm, "arbor_proof_jobs_total", 'outcome="failed"') ?? 0} · root mismatches ${metric(sm, "arbor_root_mismatches_total") ?? 0}`)}
    </div>
    <h2>Witnesses</h2><table><tr><th>Witness</th><th>Cosigned</th><th>Refused or failed</th><th>Follow steps</th></tr>`;
  for (const [name, m] of Object.entries(status.witness_metrics ?? {})) {
    const samples = m.samples ?? [];
    const sum = (pred) => samples.filter(pred).reduce((s, [, , v]) => s + (v ?? 0), 0);
    const ok = sum(([n, l]) => n === "arbor_witness_requests_total" && l.includes('outcome="ok"'));
    const bad = sum(([n, l]) => n === "arbor_witness_requests_total" && !l.includes('outcome="ok"'));
    const follow = sum(([n]) => n === "arbor_witness_follow_total");
    html += `<tr><td><code>${esc(name)}</code></td><td>${m.error ? pill("fail", m.error) : ok}</td><td>${m.error ? "" : bad}</td><td>${m.error ? "" : follow}</td></tr>`;
  }
  html += `</table>
    <h2>Job status</h2>
    <div class="row"><div><label>Job ID (from SubmitAppend)</label><input id="job-id" placeholder="2f22cc70-…"></div><button id="job-go">Look up</button></div>
    <div id="job-out"></div>`;
  $("#page").innerHTML = html;
  $("#job-go").onclick = async () => {
    const out = $("#job-out");
    try {
      const job = await api(`job?id=${encodeURIComponent($("#job-id").value.trim())}`);
      const status = { completed: "pass", failed: "fail" }[job.status] ?? "run";
      out.innerHTML = `<dl class="kv"><dt>Status</dt><dd>${pill(status, job.status)}</dd><dt>Sizes</dt><dd>${job.old_size} → ${job.new_size}</dd>
        <dt>Proof</dt><dd>${job.proof_bytes_len ? `${job.proof_bytes_len} bytes; verify it under <a href="#/proofs">Proof chain</a>` : "—"}</dd>${job.error ? `<dt>Error</dt><dd>${esc(job.error)}</dd>` : ""}</dl>`;
    } catch (error) {
      out.innerHTML = `<p>${pill("fail", error.message)}</p>`;
    }
  };
};

pages.checkpoints = async () => {
  const { checkpoints } = await verifiedHistory();
  const t = trust();
  let html = `<h1>Checkpoints</h1>
    <p class="lead">Every checkpoint the explorer has seen from the log and from each witness, newest first. Each row is
    verified in your browser against the log key and your witness policy: ${t.quorum} cosignature(s) from ${t.witness_vkeys.length} trusted witness keys.
    ML-DSA-44 cosignatures are not checked in the browser: ${MLDSA_NOTE}</p>
    <table><tr><th>Size</th><th>Root</th><th>From</th><th>Signatures</th><th>Verdict</th><th>Seen</th></tr>`;
  for (const c of checkpoints) {
    const r = c.report;
    const seen = c.last_seen_s > c.first_seen_s ? `${when(c.first_seen_s)}<br>to ${when(c.last_seen_s)}` : when(c.first_seen_s);
    html += `<tr><td class="big" style="font-size:16px">${r.size}</td><td class="hash">${short(r.root_hex)}</td>
      <td><code>${esc(c.source)}</code></td><td>${signatureList(r.ok ? r : c.signed)}</td>
      <td>${verdict(c)}</td>
      <td class="muted">${seen}</td></tr>`;
  }
  if (!checkpoints.length) html += `<tr><td colspan="6" class="muted">None seen yet.</td></tr>`;
  $("#page").innerHTML = html + "</table>";
};

pages.attestations = async () => {
  const { checkpoints, attestations } = await verifiedHistory();
  const pins = await compiledPins();
  let html = `<h1>Attestations</h1>
    <p class="lead">An attesting witness cosigns growth only after an Arbor zero-knowledge proof shows every new entry followed
    an allowed policy, and signs an <code>arbor-attestation/v1</code> note saying so. Each note is checked here against the
    attestation keys you trust, and against the checkpoint that witness cosigned at that size.</p>`;
  if (!attestations.length) html += `<p class="muted">No attestations seen yet.</p>`;
  for (const a of attestations) {
    const good = a.reports.find((r) => r.ok);
    const att = good?.attestation;
    const cosigned = att && checkpoints.find((c) => c.report.ok && c.report.size === att.size_new && c.report.root_hex === att.root_new_hex);
    const status = good ? "pass" : "fail";
    html += `<div class="link ${good ? "" : "bad"}" style="margin-bottom:14px">
      <div class="link-head"><span class="link-title">${att ? `${att.size_old} → ${att.size_new}` : "unverified"} · <code>${esc(a.source)}</code></span>
      <span class="pills">${pill(status, good ? "✓ attestation signature" : `✗ ${a.reports.map((r) => r.error).join("; ") || "no trusted attestation key"}`)}
      ${att ? pill(cosigned ? "pass" : "skip", cosigned ? "✓ matches a cosigned checkpoint" : "– no cosigned checkpoint at this size seen") : ""}</span></div>`;
    if (att) {
      html += `<dl class="kv"><dt>Witness</dt><dd><code>${esc(att.witness)}</code> at ${when(att.time_s)}</dd>
        <dt>Attested since</dt><dd>leaf ${att.attested_since} (every leaf from here to ${att.size_new} was proven under the policy)</dd>
        <dt>Policy</dt><dd class="hash">${att.policy_id}</dd>
        <dt>State</dt><dd class="hash">${short(att.state_before_hex)} → ${short(att.state_after_hex)}</dd>
        <dt>Window</dt><dd>${when(att.window_not_before)} … ${when(att.window_not_after)}</dd>
        <dt>Verifier key</dt><dd class="hash">${att.verifier_key_id} ${keyPin(att.verifier_key_id, pins)}</dd>
        <dt>Proofs</dt><dd>${att.proofs}</dd></dl>`;
    }
    html += `<details><summary>note</summary><pre>${esc(a.note)}</pre></details></div>`;
  }
  $("#page").innerHTML = html;
};

// A proof file's anchor is the checkpoint its prover saw, signed by the log but often not yet
// cosigned. If the explorer has since seen your witnesses cosign that same tree, the anchor holds.
function anchorByHistory(link, cosigned) {
  const anchor = link.checks.find((c) => c.name === "anchor");
  if (!anchor || anchor.status !== "fail" || !anchor.detail.includes("witnesses cosigned")) return;
  const match = cosigned.find((c) => c.report.size === link.size_new && c.report.root_hex === link.root_new_hex);
  if (!match) return;
  Object.assign(anchor, { status: "pass", detail: `root_new is the checkpoint at ${link.size_new} that ${match.source} cosigned (the proof file's own anchor is log-signed only)` });
  link.ok = link.checks.every((c) => c.status !== "fail");
}

pages.proofs = async () => {
  const proofs = await api("proofs");
  const cosigned = (await verifiedHistory()).checkpoints.filter((c) => c.report.ok);
  const chains = [];
  for (const [source, links, title] of [
    ["operator", proofs.operator, "Operator proof files (arbor prove)"],
    ["service", proofs.service, "Service proof jobs"],
  ]) {
    if (!links.length) continue;
    const request = links.map((l) => (l.proof_file ? { label: l.label, proof_file: l.proof_file } : { label: l.label, statement: l.statement }));
    const report = await check({ op: "chain", start: "genesis", trust: trustedLog(), now_s: nowS(), links: request });
    report.links.forEach((link, i) => Object.assign(link, { source, proof_bytes_len: links[i].proof_bytes_len }));
    report.links.forEach((link) => anchorByHistory(link, cosigned));
    // A link with no cosigned checkpoint of its own is still covered when a later link in
    // this chain (which starts from its root_new) reaches one.
    let later = null;
    for (const link of [...report.links].reverse()) {
      const anchor = link.checks.find((c) => c.name === "anchor");
      if (anchor?.status === "pass") later = link.size_new;
      else if (anchor?.status === "fail" && later && anchor.detail.includes("witnesses cosigned")) {
        Object.assign(anchor, { status: "skip", detail: `no cosigned checkpoint at ${link.size_new} seen; this chain reaches the cosigned checkpoint at ${later}` });
        link.ok = link.checks.every((c) => c.status !== "fail");
      }
    }
    report.ok = !report.error && report.links.every((link) => link.ok);
    chains.push({ source, title, report });
  }
  let html = `<h1>Proof chain</h1>
    <p class="lead">Each batch's public statement, linked root to root from the empty log. Your browser checks that sizes
    and roots chain, that each policy's private state continues from its genesis, and that each anchor ties
    <code>root_new</code> to a witness-cosigned checkpoint. <b>Verify ZK</b> runs the Jolt verifier in a Web Worker (about 1 s).</p>
    <div class="row" style="margin-bottom:8px"><button id="zk-all">Verify all ZK proofs in the browser</button><span class="muted" id="zk-note"></span></div>
    <p id="zk-key" class="muted">${keyStatus()}</p>`;
  if (!chains.length) html += `<p class="muted">No proofs yet.</p>`;
  for (const chain of chains) {
    html += `<h2>${chain.title} ${pill(chain.report.ok ? "pass" : "fail", chain.report.ok ? "✓ chain links" : "✗ chain broken")}</h2><div class="chain">`;
    chain.report.links.forEach((link, i) => {
      if (i) html += `<div class="arrow">↓</div>`;
      const id = `${chain.source}-${i}`;
      // zk_proof is one badge: the wasm chain check leaves it to the browser verifier,
      // so it reads "not checked yet" until Verify ZK runs and then shows that result.
      const shown = link.checks.filter((c) => c.name !== "zk_proof");
      const checks = shown.map((c) => `<span title="${esc(c.detail)}">${pill(c.status, `${ICON[c.status]} ${c.name}`)}</span>`).join("");
      html += `<div class="link ${link.ok ? "" : "bad"}" id="link-${id}">
        <div class="link-head"><span class="link-title">${link.size_old} → ${link.size_new} <span class="muted">· ${esc(link.label)}</span></span>
        <span class="pills">${checks} <span id="zk-${id}">${pill("skip", "– zk_proof not checked yet")}</span> <button class="secondary zk-one" data-id="${id}">Verify ZK</button></span></div>
        <dl class="kv"><dt>root_old → root_new</dt><dd class="hash">${short(link.root_old_hex)} → ${short(link.root_new_hex)}</dd>
        <dt>leaf_mode</dt><dd>${pill(link.leaf_mode === "committed" ? "info" : "skip", link.leaf_mode)} ${link.leaf_mode === "committed" ? "leaves are commitments; entries stay private" : "other writers' leaves, read as is"}</dd>
        <dt>policy_id</dt><dd class="hash">${link.policy_id ?? "—"}</dd>
        <dt>state</dt><dd class="hash">${link.state_before_hex ? `${short(link.state_before_hex)} → ${short(link.state_after_hex)}` : "—"}</dd>
        ${link.entries_pending ? `<dt>pending</dt><dd>${pill("skip", `${link.entries_pending} entries under an open signed manifest`)} not yet proven signed</dd>` : ""}
        ${link.window ? `<dt>window</dt><dd>${when(link.window[0])} … ${when(link.window[1])}</dd>` : ""}
        ${link.anchor_size ? `<dt>anchor</dt><dd>checkpoint at ${link.anchor_size}</dd>` : ""}
        <dt>details</dt><dd class="muted">${shown.map((c) => `${c.name}: ${esc(c.detail)}`).join(" · ")}</dd></dl></div>`;
    });
    html += `</div>`;
  }
  $("#page").innerHTML = html;
  const all = chains.flatMap((chain) => chain.report.links.map((link, i) => [`${chain.source}-${i}`, link]));
  const run = async (id) => {
    const link = all.find(([key]) => key === id)[1];
    const slot = $(`#zk-${id}`);
    slot.innerHTML = pill("run", "… zk_proof verifying");
    try {
      const reply = await verifyZk(link);
      slot.innerHTML = reply.ok ? pill("pass", `✓ zk_proof · ${reply.ms} ms in browser`) : pill("fail", `✗ zk_proof: ${reply.error}`);
      $("#zk-key").innerHTML = keyStatus();
      if (!reply.ok) $(`#link-${id}`).classList.add("bad");
    } catch (error) {
      slot.innerHTML = pill("fail", `✗ zk_proof: ${error.message}`);
      $(`#link-${id}`).classList.add("bad");
    }
  };
  document.querySelectorAll(".zk-one").forEach((b) => (b.onclick = () => run(b.dataset.id)));
  $("#zk-all").onclick = async () => {
    $("#zk-all").disabled = true;
    const started = performance.now();
    for (const [id] of all) await run(id);
    $("#zk-note").textContent = `${all.length} proofs in ${((performance.now() - started) / 1000).toFixed(1)} s, including the one-time key load`;
    $("#zk-all").disabled = false;
  };
};

pages.receipt = async () => {
  const samples = config.samples ? (await api("samples")).samples : [];
  $("#page").innerHTML = `<h1>Check my receipt</h1>
    <p class="lead">Your receipt holds your entry, the nonce that hides it in the log, and its inclusion path. Your browser
    checks that they open your leaf, that the path reaches the proven root, and that this root is part of a checkpoint the
    log signed and your trusted witnesses cosigned. Your entry and nonce never leave this page.</p>
    <div class="tabs"><button class="active" data-tab="paste">Paste a receipt file</button>
      ${config.receipt_lookup ? `<button data-tab="job">Fetch by job ID</button>` : ""}</div>
    <div id="tab-paste">
      <label>arbor-receipt JSON (from <code>arbor prove --receipts</code>)</label>
      <textarea id="receipt-text" placeholder='{"format": "arbor-receipt", "version": 2, …}'></textarea>
      ${samples.length ? `<div class="row"><div><label>Or load a demo receipt</label><select id="sample">${samples.map((s) => `<option>${esc(s)}</option>`).join("")}</select></div><button class="secondary" id="sample-go">Load</button></div>` : ""}
    </div>
    <div id="tab-job" hidden>
      <div class="row"><div><label>Job ID</label><input id="r-job"></div><div style="max-width:140px"><label>Entry index in the job</label><input id="r-index" value="0"></div></div>
      <label>Your entry, hex</label><input id="r-entry" placeholder="hex of the entry bytes you submitted">
    </div>
    <div class="row" style="margin-top:14px"><button id="verify">Verify receipt</button><label style="flex:0 0 auto;margin:0"><input type="checkbox" id="with-zk" style="width:auto" checked> also verify the batch's ZK proof</label></div>
    <div id="result"></div>`;
  let tab = "paste";
  document.querySelectorAll(".tabs button").forEach((b) => (b.onclick = () => {
    tab = b.dataset.tab;
    document.querySelectorAll(".tabs button").forEach((x) => x.classList.toggle("active", x === b));
    $("#tab-paste").hidden = tab !== "paste";
    $("#tab-job").hidden = tab !== "job";
  }));
  if ($("#sample-go")) $("#sample-go").onclick = async () => {
    $("#receipt-text").value = await (await fetch(`api/samples/${encodeURIComponent($("#sample").value)}`)).text();
  };
  $("#verify").onclick = () => verifyReceipt(tab).catch((error) => ($("#result").innerHTML = `<div class="verdict fail">✗ ${esc(error.message)}</div>`));
};

async function verifyReceipt(tab) {
  const out = $("#result");
  out.innerHTML = `<div class="steps"><div class="step run"><div class="icon">…</div><div>Checking…</div></div></div>`;
  let input;
  if (tab === "paste") {
    input = { receipt_file: $("#receipt-text").value };
  } else {
    const fetched = await api(`receipt?job_id=${encodeURIComponent($("#r-job").value.trim())}&index=${Number($("#r-index").value)}`);
    input = { entry_receipt: fetched.receipt, entry_hex: $("#r-entry").value.trim() };
  }
  // The newest checkpoint your witness policy accepts, and a consistency proof to it.
  const { checkpoints } = await verifiedHistory();
  const head = latestTrusted(checkpoints);
  if (!head) throw new Error("no checkpoint meets your witness quorum yet");
  const first = await check({ op: "receipt", ...input, trust: trustedLog(), checkpoint_note: head.note, consistency_hex: [], now_s: nowS() });
  if (!first.statement) throw new Error(first.error ?? "the receipt does not parse");
  let report = first;
  if (head.report.size > first.tree_size) {
    const proof = await api(`consistency?old=${first.tree_size}&new=${head.report.size}`);
    report = await check({ op: "receipt", ...input, trust: trustedLog(), checkpoint_note: head.note, consistency_hex: proof.hashes, now_s: nowS() });
  }
  const steps = report.checks.map((c) => ({ status: c.status, title: { inclusion: "Your entry is in the proven batch", checkpoint: "The checkpoint is signed and witnessed", consistency: "The batch is part of that checkpoint" }[c.name] ?? c.name, detail: c.detail }));
  let zkStep = null;
  if ($("#with-zk").checked) {
    zkStep = await zkForStatement(report.statement);
    steps.push(zkStep);
  }
  const ok = report.ok && (!zkStep || zkStep.status !== "fail");
  out.innerHTML = `<div class="steps">${steps.map((s) => `<div class="step ${s.status}"><div class="icon">${ICON[s.status]}</div><div><b>${esc(s.title)}</b><div class="muted">${esc(s.detail)}</div></div></div>`).join("")}</div>
    <div class="verdict ${ok ? "pass" : "fail"}">${ok ? `✓ Entry at leaf ${report.leaf_index} (${report.entry_bytes} bytes, ${report.leaf_mode}) is in checkpoint ${head.report.size}, cosigned by ${head.report.cosigned} trusted witness${head.report.cosigned === 1 ? "" : "es"}.` : "✗ This receipt does not verify."}</div>
    <dl class="kv"><dt>Batch</dt><dd>${report.statement.tree_size_old} → ${report.tree_size}</dd><dt>root_new</dt><dd class="hash">${report.root_new_hex}</dd><dt>Checkpoint</dt><dd class="hash">${head.report.size} · ${head.report.root_hex}</dd></dl>`;
}

// Find the proof of the receipt's batch and verify it with the ZK module.
async function zkForStatement(statement) {
  const title = "The batch's zero-knowledge proof verifies";
  try {
    const proofs = await api("proofs");
    const same = (s) => s && s.tree_size_old === statement.tree_size_old && s.tree_size_new === statement.tree_size_new;
    for (const file of proofs.operator) {
      const parsed = await check({ op: "chain", start: "none", links: [{ label: file.label, proof_file: file.proof_file }] });
      const link = parsed.links[0];
      if (same(link.statement) && link.root_new_hex === hexOf(statement.root_new)) {
        const reply = await verifyZk({ ...link, source: "operator", label: file.label, statement });
        return { status: reply.ok ? "pass" : "fail", title, detail: reply.ok ? `Jolt proof verified in your browser in ${reply.ms} ms with verifier key ${short(zkKey.key_id)} (pinned ${zkKey.pinned_by === "build" ? "in zk.wasm" : "by you"})` : reply.error };
      }
    }
    const stored = proofs.service.find((p) => same(p.statement));
    if (stored) {
      const reply = await verifyZk({ source: "service", size_old: statement.tree_size_old, size_new: statement.tree_size_new, statement });
      return { status: reply.ok ? "pass" : "fail", title, detail: reply.ok ? `the service's proof verified in ${reply.ms} ms` : reply.error };
    }
    return { status: "skip", title, detail: "no proof for this batch is published here" };
  } catch (error) {
    return { status: "fail", title, detail: error.message };
  }
}
function keyStatus() {
  if (!zkKey) return `Verifier key: not loaded. It must match a key ID compiled into zk.wasm or the one you pin under <a href="#/trust">Trust</a>.`;
  return `Verifier key <code>${short(zkKey.key_id)}</code> ${pill("pass", zkKey.pinned_by === "build" ? "✓ pinned in zk.wasm" : "✓ pinned by you")} · loaded in ${zkKey.ms} ms`;
}

const hexOf = (bytes) => bytes.map((b) => b.toString(16).padStart(2, "0")).join("");

pages.trust = async () => {
  const t = trust();
  const custom = !!localStorage.getItem(TRUST_KEY);
  $("#page").innerHTML = `<h1>Trust</h1>
    <p class="lead">These keys decide what passes. ${custom ? "You pinned your own." : "They are the server's defaults; a server that lies could change them, so compare them with keys you got another way and save them."}
    Saved keys stay in this browser.</p>
    <label>Log vkey (Ed25519; its name is the origin)</label><input id="t-log" value="${esc(t.log_vkey)}">
    <label>Witness cosigner vkeys, one per line</label><textarea id="t-wit" style="min-height:80px">${esc(t.witness_vkeys.join("\n"))}</textarea>
    <div class="row"><div style="max-width:200px"><label>Witness quorum</label><input id="t-q" value="${t.quorum}"></div>
    <div><label>Your verifier key ID pin (SHA-256 of arbor-verifier.key)</label><input id="t-vk" value="${esc(t.verifier_key_id)}" placeholder="64 hex digits"></div></div>
    <p class="muted">Compiled into zk.wasm: <span id="t-pins">…</span><br>
    The server says its key is <code>${esc(config.verifier_key_id ?? "none")}</code>. That is a claim, not a pin; compare it with the ID the operator published.</p>
    <label>Attestation vkeys, one per line</label><textarea id="t-att" style="min-height:60px">${esc(t.attestation_vkeys.join("\n"))}</textarea>
    <div class="row" style="margin-top:14px"><button id="t-save">Save in this browser</button><button class="secondary" id="t-reset">Use server defaults</button></div>
    <p class="muted" style="margin-top:16px">Checked in the browser: Ed25519 log signatures and cosignatures, attestations, Merkle
    inclusion and consistency proofs, entry commitments, statement chaining, and Jolt ZK proofs. Not checked in the browser:
    ML-DSA-44 cosignatures. ${MLDSA_NOTE}</p>`;
  compiledPins().then((pins) => ($("#t-pins").innerHTML = pins.length ? pins.map((p) => `<code>${p}</code>`).join(", ") : "none"));
  const lines = (text) => text.split("\n").map((l) => l.trim()).filter(Boolean);
  $("#t-save").onclick = () => {
    localStorage.setItem(TRUST_KEY, JSON.stringify({ log_vkey: $("#t-log").value.trim(), witness_vkeys: lines($("#t-wit").value), quorum: Number($("#t-q").value), verifier_key_id: $("#t-vk").value.trim(), attestation_vkeys: lines($("#t-att").value) }));
    route();
  };
  $("#t-reset").onclick = () => {
    localStorage.removeItem(TRUST_KEY);
    route();
  };
};

// ---------------------------------------------------------------------------

// The explorer answers 502/503/504 while an upstream (the service, log, or a witness) is
// down or still starting, so a page that hits one retries with backoff instead of showing
// the error forever. Each navigation starts over; a retry for a page you left never runs.
const RETRY_STATUSES = [502, 503, 504];
const RETRY_DELAY_MS_MIN = 1_000;
const RETRY_DELAY_MS_MAX = 30_000;
let routeRun = 0;

async function route(attempt = 0) {
  const run = ++routeRun;
  const name = location.hash.replace(/^#\/?/, "") || "overview";
  const page = pages[name] ? name : "overview";
  document.querySelectorAll("nav a").forEach((a) => a.classList.toggle("active", a.dataset.page === page));
  $("#banner").textContent = localStorage.getItem(TRUST_KEY) ? "" : "Using the server's default log, witness, and attestation keys. Pin your own under Trust. (The ZK verifier key is always pinned: compiled into this page, or pinned by you.)";
  try {
    await pages[page]();
  } catch (error) {
    if (run !== routeRun) return;
    const retry = RETRY_STATUSES.includes(error.status);
    const delay = Math.min(RETRY_DELAY_MS_MIN * 2 ** Math.min(attempt, 5), RETRY_DELAY_MS_MAX);
    $("#page").innerHTML = `<div class="verdict fail">✗ ${esc(error.message)}</div>` +
      (retry ? `<p class="muted retrying">Upstream unavailable; retrying in ${delay / 1000} s (attempt ${attempt + 1}).</p>` : "");
    if (retry) setTimeout(() => run === routeRun && route(attempt + 1), delay);
  }
}

config = await api("config");
$("#origin").textContent = config.origin;
window.addEventListener("hashchange", () => route());
route();
