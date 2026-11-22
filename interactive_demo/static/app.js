"use strict";

const $ = (sel) => document.querySelector(sel);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

// What every wire field is for (shown on hover in the JSON views).
const FIELDS = {
  protocol_version: "Protocol version; the server rejects anything else (downgrade protection).",
  epoch: "Which registry-signed ring (membership epoch) this message refers to.",
  model: "The model the hospital asks for, pinned by the SHA-256 of its artifact.",
  model_id: "Model identifier in the server's catalogue.",
  model_version: "Model version; must match the catalogue exactly.",
  model_hash: "SHA-256 of the model artifact; the server re-hashes the artifact on every request.",
  request_id: "Random UUID; the server accepts each ID once (replay protection).",
  created_at: "When the request was made; checked against the freshness window.",
  expires_at: "Expiry time; also bound into the zero-knowledge proof.",
  kem_ciphertext: "ML-KEM ciphertext: carries a fresh shared secret that only the server's private key can recover. The AES key is derived from it with HKDF.",
  encrypted_features: "The patient features, encrypted with AES-GCM under the per-request key.",
  nonce: "Random 96-bit AES-GCM nonce.",
  ciphertext: "AES-GCM ciphertext + 16-byte tag. The associated data binds protocol version, epoch, model and request ID.",
  lrs_proof: "RISC Zero receipt: proves that the owner of SOME member row in the signed ring MAYO-signed this exact request, and that the link tag is derived from that member's secret. It reveals nothing about which member.",
  link_tag: "H(epoch, member link secret). The same hospital always produces the same tag within an epoch (so the server can rate-limit it) but a different tag in every new epoch. It does not reveal who the hospital is.",
  response_association: "Random 32-byte token; the server's response must carry it back, binding response to request.",
  members: "Ring member rows: each is a MAYO public key + a commitment to that hospital's link secret. No names.",
  registry_digest: "Digest of the registry's state for this epoch.",
  issued_at: "When the registry signed this epoch.",
  signature: "Registry's ML-DSA signature over the epoch; servers and hospitals refuse unsigned or foreign rings.",
  response_type: "Kind of response (prediction).",
  encrypted_prediction: "The prediction, AES-GCM-encrypted with the same per-request key (only the requesting hospital has it).",
  server_signature: "Server's ML-DSA signature over every response field; the hospital verifies it before decrypting.",
  kem_parameter_set: "ML-KEM parameter set the server uses.",
  kem_public_key: "Server's ML-KEM public key; hospitals encrypt every request to it.",
  signature_parameter_set: "ML-DSA parameter set the server signs responses with.",
  signature_public_key: "Server's ML-DSA public key; hospitals verify responses with it.",
  member_row: "The hospital's public row: MAYO public key + commitment to its secret link value. This is all the registry ever learns.",
  models: "Models the server offers.",
  feature_schema: "Allowed feature names and ranges; checked before encryption and after decryption.",
};
const STAGE_HELP = {
  basic_format: "envelope well-formed, version, sizes",
  epoch: "refers to the latest signed ring",
  model: "model registered, hash matches",
  freshness: "created/expires within window",
  replay: "request ID never seen before",
  lrs_verification: "zero-knowledge proof verifies",
  rate_limit: "link tag under its quota",
};
const STAGES = Object.keys(STAGE_HELP);
const DEFAULT_FEATURES = { age_years: 54, systolic_bp: 138, diastolic_bp: 86, bmi: 27.4 };

let state = null;
const rendered = {};
const forms = {};
const attackChoice = {};
let lastSeq = 0;

async function api(path, body) {
  const res = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) toast(data.error || `HTTP ${res.status}`);
  poll();
  return data;
}

function toast(text) {
  const el = $("#toast");
  el.textContent = text;
  el.classList.add("show");
  clearTimeout(toast.t);
  toast.t = setTimeout(() => el.classList.remove("show"), 4000);
}

// ---------------------------------------------------------------- JSON view
function jsonHtml(value, indent = "") {
  const pad = indent + "  ";
  if (value && typeof value === "object" && !Array.isArray(value)) {
    if ("$bytes" in value) {
      return `<span class="str">"${esc(value.$bytes)}"</span> <span class="len">‹${(value.$len ?? 0).toLocaleString()} bytes›</span>`;
    }
    const keys = Object.keys(value);
    if (!keys.length) return "{}";
    return "{\n" + keys.map((k) => `${pad}<span class="key" title="${esc(FIELDS[k] || "")}">"${esc(k)}"</span>: ${jsonHtml(value[k], pad)}`).join(",\n") + `\n${indent}}`;
  }
  if (Array.isArray(value)) {
    if (!value.length) return "[]";
    return "[\n" + value.map((v) => pad + jsonHtml(v, pad)).join(",\n") + `\n${indent}]`;
  }
  if (typeof value === "string") return `<span class="str">"${esc(value)}"</span>`;
  return `<span class="num">${esc(JSON.stringify(value))}</span>`;
}

// ---------------------------------------------------------------- panels
function renderProfile(s) {
  const p = s.profile;
  const chips = [
    `<span class="chip">${esc(p.mayo)} ring signature</span>`,
    `<span class="chip">${esc(p.kem)}</span>`,
    `<span class="chip">${esc(p.signature)}</span>`,
    `<span class="chip">AES-${p.aead_bits}-GCM</span>`,
    p.proof_mode === "prove" ? `<span class="chip ok">real RISC Zero proofs (${esc(p.receipt_kind)})</span>` : `<span class="chip err">dev mode: proofs are NOT real</span>`,
    s.backend.available ? `<span class="chip ok">prover ${esc(s.backend.version)}</span>` : `<span class="chip err">prover unavailable</span>`,
  ];
  if (p.mayo === "MAYO-TOY") chips.push(`<span class="chip warn" title="${esc(p.warnings.join(" "))}">demo-size keys (insecure)</span>`);
  $("#profile").innerHTML = chips.join("");
}

function progress(s) {
  const members = s.registry?.members.length || 0;
  const distributed = s.registry && s.registry.published_epoch === s.registry.epoch && members >= 2;
  const reqs = s.requests;
  const has = (...st) => reqs.some((r) => st.includes(r.status));
  return [
    ["Set up", "registry + server keys", !!s.ready],
    ["Enrol hospitals", "at least 2 in the ring", members >= 2],
    ["Distribute epoch", "signed ring to everyone", !!distributed],
    ["Prepare request", "encrypt + ZK proof", has("ready", "answered", "done")],
    ["Send to server", "7 checks, inference", has("answered", "done")],
    ["Deliver response", "verify + decrypt", has("done")],
  ];
}

const HINTS = [
  "Start by creating the membership registry (it signs the ring) and the inference server (keys + model).",
  "Add at least two hospitals. Each one generates a MAYO credential locally and sends only its public member row to the registry, which signs a new epoch.",
  "The registry has signed a new epoch, but nobody uses it yet. Distribute it: the server and hospitals verify the registry's signature before accepting the ring.",
  "Pick a hospital, enter patient features and prepare a request. The features are encrypted to the server, and a real zero-knowledge proof is generated. This takes a minute or two.",
  "Send the request. Watch the server run its seven checks. It verifies the proof against the signed ring without learning which hospital sent it. Try the attack options too.",
  "Deliver the response to the hospital. It verifies the server's signature, then decrypts the prediction with its per-request key.",
  "Full flow complete. Now experiment: replay a request, tamper with one in transit, deliver a response twice, enrol a new hospital and send an old request (stale epoch), revoke a hospital, or try an outsider.",
];

function renderSteps(s) {
  const steps = progress(s);
  const current = steps.findIndex((x) => !x[2]);
  $("#steps").innerHTML = steps.map(([t, sub, done], i) =>
    `<div class="step ${done ? "done" : ""} ${i === current ? "current" : ""}"><b>${i + 1}. ${t}</b>${sub}</div>`).join("");
  $("#hint").textContent = HINTS[current === -1 ? HINTS.length - 1 : current];
}

function renderRegistry(s) {
  const r = s.registry;
  if (!s.ready) {
    return `<p class="muted">Nothing exists yet.</p>
      <button data-act="setup">Set up registry and server</button>
      <p class="explain">Creates the registry's ML-DSA signing key, the server's ML-KEM and ML-DSA keys, and registers a toy risk model.</p>`;
  }
  const stale = r.epoch > r.published_epoch;
  const members = r.members.length
    ? `<table><tr><th>Owner*</th><th>MAYO public key</th><th>Link commitment</th><th></th></tr>${r.members.map((m) =>
        `<tr><td>${s.reveal ? esc(m.owner) : '<span class="muted">—</span>'}</td><td><code>${esc(m.public_key)}</code> <span class="muted">${m.public_key_bytes} B</span></td><td><code>${esc(m.commitment)}</code></td>
        <td><button class="danger small" data-act="revoke" data-name="${esc(m.owner)}">revoke</button></td></tr>`).join("")}</table>
       <p class="explain">*The registry stores only public rows. The owner column is shown only when "reveal true senders" is on.</p>`
    : `<p class="empty">No members yet.</p>`;
  return `
    <dl class="kv">
      <dt>Signing key</dt><dd>${esc(r.authority_key.algorithm)}, ${r.authority_key.bytes} B, <code>${esc(r.authority_key.fingerprint)}</code></dd>
      <dt>Latest epoch</dt><dd>${r.epoch || "—"} ${stale ? `<span class="badge warn">not distributed</span>` : r.epoch ? `<span class="badge ok">distributed</span>` : ""}</dd>
    </dl>
    ${stale ? `<p><button data-act="distribute">Distribute epoch ${r.epoch} to server and hospitals</button></p>` : ""}
    <h3>Ring members (${r.members.length})</h3>${members}
    <h3>Signed epochs</h3>
    ${r.epochs.length ? `<table><tr><th>Epoch</th><th>Members</th><th>Signed at</th><th>Signature</th></tr>${r.epochs.map((e) =>
      `<tr><td>${e.epoch}${e.epoch === r.published_epoch ? ' <span class="badge info">live</span>' : ""}</td><td>${e.members}</td><td>${e.issued_at}</td><td>${e.signature_bytes} B</td></tr>`).join("")}</table>` : '<p class="empty">None yet.</p>'}`;
}

function featureForm(h, schema) {
  const values = forms[h.name] || (forms[h.name] = { ...DEFAULT_FEATURES });
  return `<div class="features">${schema.map((f) =>
    `<label>${esc(f)}<input type="number" step="any" data-form="${esc(h.name)}" data-field="${esc(f)}" value="${esc(values[f])}"></label>`).join("")}</div>`;
}

function requestHtml(r, s) {
  const sends = (r.sends || []).map((x) => `<div class="pipeline" title="${esc(x.error || "")}">
      <span class="badge ${x.accepted ? "ok" : "err"}">${x.attack === "none" ? "honest" : esc(x.attack)}</span>
      ${STAGES.map((st) => {
        const cls = x.stages.includes(st) ? "pass" : x.failed_at === st ? "fail" : "";
        return `<span class="stage ${cls}" title="${esc(STAGE_HELP[st])}">${st}</span>`;
      }).join("")}
      ${x.failed_at && !STAGES.includes(x.failed_at) ? `<span class="stage fail">${esc(x.failed_at)}</span>` : ""}
    </div>`).join("");
  let body = "";
  if (r.status === "proving") {
    const est = r.cost?.estimated_s;
    body = `<div class="muted small">Proving… <span data-start="${r.started_ms}" data-est="${est || 0}">0 s</span>${r.cost ? `, ${r.cost.cycles.toLocaleString()} cycles, ${r.cost.segments} segment(s), roughly ${Math.round(est)} s` : ""}</div>
      <div class="progress"><div data-bar="${r.started_ms}" data-est="${est || 0}" style="width:0"></div></div>`;
  } else if (r.status === "failed") {
    body = `<div class="small" style="color:var(--err)">${esc(r.error)}</div>`;
  } else {
    const choice = attackChoice[r.id] || ((r.sends || []).length ? "replay" : "none");
    body = `<div class="small muted">Proof ${r.proof_bytes?.toLocaleString()} B in ${r.prove_s} s · request ${r.request_bytes?.toLocaleString()} B · link tag <code>${esc(r.link_tag)}</code></div>
      <div class="row" style="margin-top:6px">
        <select data-attack="${r.id}">${Object.entries(s.attacks).map(([k, v]) => `<option value="${k}" ${k === choice ? "selected" : ""}>${esc(v)}</option>`).join("")}</select>
        <button class="small" data-act="send" data-req="${r.id}">Send to server</button>
        ${r.status === "answered" ? `<button class="small" data-act="deliver" data-req="${r.id}">Deliver response</button>` : ""}
        ${r.status === "done" ? `<button class="small ghost" data-act="deliver" data-req="${r.id}" title="The pending key was deleted after the first delivery">Deliver response again (replay)</button>` : ""}
      </div>`;
  }
  const badge = { proving: "info", ready: "", answered: "ok", done: "ok", failed: "err" }[r.status];
  return `<div class="req">
    <div class="card-head"><span><b>${r.id}</b> <span class="muted small">epoch ${r.epoch}, ring of ${r.ring_size}</span></span>
      <span class="badge ${badge}">${r.status === "done" ? `prediction ${r.prediction}` : r.status}</span></div>
    ${body}${sends}</div>`;
}

function renderHospitals(s) {
  if (!s.hospitals.length) return `<p class="empty">No hospitals yet.</p>`;
  const schema = s.server?.model.features || Object.keys(DEFAULT_FEATURES);
  const live = s.server?.epoch;
  return s.hospitals.map((h) => {
    const reqs = s.requests.filter((r) => r.hospital === h.name);
    const stale = h.client_epoch && live && h.client_epoch < live;
    const status = h.status === "member" ? "ok" : "err";
    return `<div class="card ${h.status === "member" ? "member" : h.status === "revoked" ? "revoked" : "outsider"}">
      <div class="card-head"><b>${esc(h.name)}</b><span><span class="badge ${status}">${esc(h.status)}</span>
        ${stale ? '<span class="badge warn">holds old epoch</span>' : ""}</span></div>
      <dl class="kv small" style="margin-top:6px">
        <dt>Credential</dt><dd>${esc(h.parameter_set)}, ${h.credential_bytes} B secret (stays here)</dd>
        <dt>Epoch</dt><dd>${h.client_epoch ?? '<span class="muted">none yet</span>'}</dd>
        <dt>Link tag</dt><dd>${h.link_tag ? `<code>${esc(h.link_tag)}</code>` : '<span class="muted">after an epoch is distributed</span>'}</dd>
      </dl>
      ${featureForm(h, schema)}
      <div class="row" style="margin-top:8px"><button data-act="prepare" data-name="${esc(h.name)}">Prepare request (encrypt + prove)</button></div>
      ${reqs.map((r) => requestHtml(r, s)).join("")}
    </div>`;
  }).join("");
}

function renderServer(s) {
  const v = s.server;
  if (!v) return `<p class="empty">Not set up yet.</p>`;
  const last = v.seen[0];
  const truth = (x) => s.reveal ? `<b>${esc(x.truth)}</b>` : `<span class="muted">unknown</span>`;
  return `
    <dl class="kv">
      <dt>Encryption key</dt><dd>${esc(v.kem.algorithm)}, ${v.kem.bytes} B, <code>${esc(v.kem.fingerprint)}</code></dd>
      <dt>Signing key</dt><dd>${esc(v.signature.algorithm)}, ${v.signature.bytes} B, <code>${esc(v.signature.fingerprint)}</code></dd>
      <dt>Model</dt><dd>${esc(v.model.id)} v${esc(v.model.version)}, hash <code>${esc(v.model.hash)}</code></dd>
      <dt>Installed ring</dt><dd>${v.epoch ? `epoch ${v.epoch}, ${v.ring_size} members` : '<span class="muted">none: distribute an epoch</span>'}</dd>
      <dt>Rate limit</dt><dd class="row"><input id="rate" type="number" min="1" value="${v.rate_limit}" style="width:70px"> per link tag <button class="small ghost" data-act="rate">set</button></dd>
    </dl>
    <h3>Validation pipeline${last ? ` (last: ${esc(last.id)})` : ""}</h3>
    <div class="pipeline">${STAGES.map((st) => {
      let cls = "";
      if (last) cls = last.accepted || STAGES.indexOf(st) < STAGES.indexOf(last.failed_at) ? "pass" : st === last.failed_at ? "fail" : "";
      return `<span class="stage ${cls}" title="${esc(STAGE_HELP[st])}">${st}</span>`;
    }).join("")}</div>
    ${last && !last.accepted ? `<p class="explain" style="color:var(--err)">${esc(last.reason)}</p>` : ""}
    <h3>What the server saw</h3>
    ${v.seen.length ? `<table><tr><th>Req</th><th>Link tag</th><th>Result</th><th>Sender</th></tr>${v.seen.map((x) =>
      `<tr><td>${esc(x.id)}${x.attack !== "none" ? ` <span class="badge warn">${esc(x.attack)}</span>` : ""}</td><td><code>${esc(x.link_tag || "")}</code></td>
       <td>${x.accepted ? '<span class="badge ok">accepted</span>' : `<span class="badge err">${esc(x.failed_at)}</span>`}</td><td>${truth(x)}</td></tr>`).join("")}</table>
       <p class="explain">The server knows only that the sender is one of the ${v.ring_size} ring members. Requests with the same link tag come from the same (unknown) hospital in this epoch.</p>`
      : '<p class="empty">No requests yet.</p>'}
    <h3>Requests per link tag (accepted)</h3>
    ${v.link_tags.length ? `<table><tr><th>Link tag</th><th>Count</th><th>Actually</th></tr>${v.link_tags.map((t) =>
      `<tr><td><code>${esc(t.tag)}</code></td><td>${t.count} / ${v.rate_limit}</td><td>${truth(t)}</td></tr>`).join("")}</table>` : '<p class="empty">—</p>'}
    <h3>Model inputs after decryption</h3>
    ${v.model_inputs.length ? `<table><tr>${v.model.features.map((f) => `<th>${esc(f)}</th>`).join("")}</tr>${v.model_inputs.map((x) =>
      `<tr>${v.model.features.map((f) => `<td>${esc(x[f])}</td>`).join("")}</tr>`).join("")}</table>
      <p class="explain">The server sees the features to run the model (this is not encrypted inference). What it never learns is which hospital sent them.</p>` : '<p class="empty">—</p>'}`;
}

function renderLog(s) {
  const list = $("#log");
  if (s.log.length && s.log[0].seq < lastSeq && !s.log.some((e) => e.seq === lastSeq)) { list.innerHTML = ""; lastSeq = 0; }
  const fresh = s.log.filter((e) => e.seq > lastSeq);
  for (const e of fresh) {
    const li = document.createElement("li");
    li.className = e.kind;
    const actorClass = e.actor.split(":")[0];
    const actorName = e.actor.includes(":") ? e.actor.split(":")[1] : e.actor;
    const route = e.from ? `<span class="route">${esc(e.from.replace("hospital:", ""))} → ${esc(e.to.replace("hospital:", ""))}</span>` : "";
    li.innerHTML = `<div class="log-title"><span class="time">${e.time}</span><span class="actor ${actorClass}">${esc(actorName)}</span>${route}<b>${esc(e.title)}</b></div>
      ${e.detail ? `<div class="log-detail">${esc(e.detail)}</div>` : ""}
      ${e.payload ? `<details><summary>message JSON (${e.payload_bytes.toLocaleString()} bytes) · <a href="/api/payload/${e.payload_id}" target="_blank">full JSON</a></summary><pre class="json">${jsonHtml(e.payload)}</pre></details>` : ""}`;
    list.prepend(li);
    lastSeq = e.seq;
  }
}

// ---------------------------------------------------------------- loop
function panel(id, html) {
  const el = $(id);
  if (rendered[id] === html) return;
  if (el.contains(document.activeElement) && /INPUT|SELECT/.test(document.activeElement.tagName)) return;
  rendered[id] = html;
  el.innerHTML = html;
}

async function poll() {
  try {
    const res = await fetch("/api/state");
    state = await res.json();
  } catch { return; }
  state.reveal = $("#truth").checked;
  renderProfile(state);
  renderSteps(state);
  panel("#registry", renderRegistry(state));
  panel("#hospitals", renderHospitals(state));
  panel("#server", renderServer(state));
  renderLog(state);
  tick();
}

function tick() {
  const now = Date.now();
  document.querySelectorAll("[data-start]").forEach((el) => {
    el.textContent = `${Math.round((now - el.dataset.start) / 1000)} s`;
  });
  document.querySelectorAll("[data-bar]").forEach((el) => {
    const est = Number(el.dataset.est) || 120;
    el.style.width = Math.min(97, ((now - el.dataset.bar) / 1000 / est) * 100) + "%";
  });
}

document.addEventListener("click", (ev) => {
  const btn = ev.target.closest("[data-act]");
  if (!btn) return;
  const act = btn.dataset.act;
  btn.disabled = true;
  const done = () => { btn.disabled = false; };
  if (act === "setup") api("/api/setup").then(done);
  if (act === "distribute") api("/api/distribute").then(done);
  if (act === "revoke") api("/api/revoke", { name: btn.dataset.name }).then(done);
  if (act === "prepare") api("/api/prepare", { hospital: btn.dataset.name, features: forms[btn.dataset.name] }).then(done);
  if (act === "send") api("/api/send", { request: btn.dataset.req, attack: attackChoice[btn.dataset.req] || ($(`[data-attack="${btn.dataset.req}"]`)?.value ?? "none") }).then(done);
  if (act === "deliver") api("/api/deliver", { request: btn.dataset.req }).then(done);
  if (act === "rate") api("/api/rate-limit", { limit: Number($("#rate").value) }).then(done);
});

document.addEventListener("input", (ev) => {
  const el = ev.target;
  if (el.dataset.form) forms[el.dataset.form][el.dataset.field] = el.value;
});
document.addEventListener("change", (ev) => {
  const el = ev.target;
  if (el.dataset.attack) attackChoice[el.dataset.attack] = el.value;
});

$("#add-hospital").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const name = $("#hospital-name").value.trim();
  api("/api/hospital", { name, enroll: $("#hospital-kind").value === "enroll" });
  $("#hospital-name").value = "";
});
$("#reset").addEventListener("click", () => { if (confirm("Reset the whole demo?")) { lastSeq = 0; $("#log").innerHTML = ""; api("/api/reset"); } });
$("#truth").addEventListener("change", () => { for (const k in rendered) delete rendered[k]; poll(); });
$("#only-wire").addEventListener("change", (ev) => document.body.classList.toggle("only-wire", ev.target.checked));

poll();
setInterval(poll, 1000);
setInterval(tick, 500);
