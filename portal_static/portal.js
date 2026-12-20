// VeriTrust Receiver Portal UI — strict CSP & DOM textContent only.
"use strict";

const $ = id => document.getElementById(id);

function el(tag, attrs = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") n.className = v;
    else if (k.startsWith("on") && typeof v === "function") n.addEventListener(k.slice(2), v);
    else if (v !== false && v != null) n.setAttribute(k, v === true ? "" : v);
  }
  for (const c of kids.flat()) {
    if (c != null && c !== false) n.append(c.nodeType ? c : document.createTextNode(String(c)));
  }
  return n;
}

function toast(m, kind = "info") {
  const t = $("toast");
  if (!t) return;
  t.className = "vt-toast " + kind + " show";
  t.textContent = m;
  clearTimeout(toast.h);
  toast.h = setTimeout(() => t.classList.remove("show"), 3600);
}

const badge = (text, kind = "") => el("span", { class: "badge " + kind }, text);

const statusKind = s => {
  if (!s) return "";
  if (/VERIFIED|RELEASED|APPROVED|issuer_signed/.test(s)) return "ok";
  if (s === "zk_proven") return "privacy";
  if (s === "platform_derived") return "accent";
  if (/REJECT|REVOKED|FAILED|PROHIBITED|CLOSED/.test(s)) return "bad";
  if (/PENDING|NEEDS_REVISION|UNVERIFIED|extracted/.test(s)) return "warn";
  return "";
};

const trustLabel = s => ({
  issuer_signed: "Issuer Signed",
  zk_proven: "ZK Proven",
  platform_derived: "Platform Derived",
  extracted_unverified: "Extracted · Unverified"
}[s] || s);

async function api(path, body) {
  const r = await fetch(path, {
    method: body ? "POST" : "GET",
    headers: { "X-Portal": "1", "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) {
    const msg = j.detail ? (j.detail.message || j.detail.error || JSON.stringify(j.detail)) : (j.error || String(r.status));
    throw new Error(msg);
  }
  return j;
}

function withBusy(btn, label, fn) {
  return async () => {
    const orig = Array.from(btn.childNodes);
    btn.disabled = true;
    btn.replaceChildren(el("span", { class: "vt-spinner", "aria-hidden": "true" }), label);
    try {
      await fn();
    } finally {
      btn.disabled = false;
      btn.replaceChildren(...orig);
    }
  };
}

const guard = (fn, errTarget) => async () => {
  try {
    await fn();
  } catch (e) {
    const msg = String(e.message || e);
    if (errTarget) {
      errTarget.classList.remove("is-hidden");
      errTarget.replaceChildren(el("div", { class: "note bad" }, msg));
    }
    toast(msg, "bad");
  }
};

const list = s => s.split(",").map(x => x.trim()).filter(Boolean);

function copyText(text, label) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(() => toast(label, "ok")).catch(() => toast("Select and copy manually"));
  } else {
    toast("Select and copy manually");
  }
}

function showVerifiedResult(obj) {
  const out = $("out");
  out.replaceChildren();
  const v = obj.verification || {};
  const rows = [
    ["Receipt signature", v.receipt && v.receipt.valid, v.receipt && v.receipt.reason],
    ["Issuer signatures", v.issuer_signatures ? v.issuer_signatures.valid : null, v.issuer_signatures ? v.issuer_signatures.reason : "none presented"]
  ];
  for (const [n, ok] of Object.entries(v.platform_claims || {})) rows.push(["Platform-derived: " + n, ok, ""]);
  for (const [n, z] of Object.entries(v.zk_claims || {})) rows.push(["Zero-knowledge proof: " + n, z.valid, z.reason]);

  const checksTable = el("table", { class: "vt-table" },
    el("tr", {}, el("th", {}, "Cryptographic check"), el("th", {}, "Result")),
    ...rows.map(([label, ok, why]) =>
      el("tr", {},
        el("td", { "data-label": "Check" }, label),
        el("td", { "data-label": "Result", class: ok === null ? "muted" : ok ? "ok" : "bad" },
          ok === null ? why : (ok ? "verified" : "FAILED " + (why || ""))))));

  const claimsTable = el("table", { class: "vt-table" },
    el("tr", {}, el("th", {}, "Field"), el("th", {}, "Value"), el("th", {}, "Trust label")),
    ...Object.entries(obj.claims || {}).map(([n, c]) =>
      el("tr", {},
        el("td", { class: "mono", "data-label": "Field" }, n),
        el("td", { "data-label": "Value" }, el("strong", {}, String(c.value))),
        el("td", { "data-label": "Trust" }, badge(trustLabel(c.trust), statusKind(c.trust))))));

  const authStatus = obj.authenticity ? obj.authenticity.status : "UNKNOWN";
  const tr = obj.trust_report;
  const trustStateKind = s => (s === "PASSED" ? "ok" : s === "FAILED" ? "bad" : s === "INCONCLUSIVE" ? "warn" : "");

  const trustSection = tr
    ? el("div", {},
        el("div", { class: "vt-portal-result-head", style: "margin-bottom:8px" },
          el("h3", { style: "margin:0" }, "Four-state Trust Report"),
          badge(tr.overall_status, trustStateKind(tr.overall_status))),
        el("p", { class: "muted", style: "margin:0 0 10px;font-size:13px" }, tr.summary),
        el("div", { class: "vt-table-wrap" },
          el("table", { class: "vt-table" },
            el("tr", {}, el("th", {}, "Check"), el("th", {}, "State"), el("th", {}, "Explanation"), el("th", {}, "Evidence")),
            ...(tr.checks || []).map(c =>
              el("tr", {},
                el("td", {}, el("strong", {}, c.check_name)),
                el("td", {}, badge(c.result, trustStateKind(c.result))),
                el("td", { class: "muted" }, c.explanation),
                el("td", { class: "mono muted" }, c.evidence_reference || "—"))))))
    : el("div", {},
        el("h3", {}, "Local verification checks"),
        el("div", { class: "vt-table-wrap" }, checksTable));

  const dlBar = el("div", { class: "vt-portal-dl-bar" },
    el("div", {},
      el("strong", {}, "Forensic watermarked PDF ready"),
      el("div", { class: "muted" }, "Watermarked for this receipt; traceably attributed to your receiver ID.")),
    el("a", { class: "btn accent", href: obj.artifact_url }, "Download watermarked PDF"));

  const card = el("div", { class: "glass-subtle vt-portal-result-card" },
    el("div", { class: "vt-portal-result-head" },
      el("div", {},
        el("p", { class: "vt-label" }, "Verified disclosure payload"),
        el("strong", {}, "Source authenticity")),
      badge(authStatus, statusKind(authStatus))),
    el("div", {},
      el("h3", {}, "Released claims"),
      el("div", { class: "vt-table-wrap" }, claimsTable)),
    trustSection,
    dlBar);

  out.append(card);
}

// Navigation highlighting
function bindNavPills() {
  const allLinks = document.querySelectorAll("#portalNav a, #portalBottomNav a");
  allLinks.forEach(a => {
    a.addEventListener("click", () => {
      const target = a.getAttribute("data-step");
      allLinks.forEach(x => x.classList.toggle("active", x.getAttribute("data-step") === target));
    });
  });
}

// Presets
$("preset-qv").onclick = () => {
  $("student").value = "asha";
  $("doc").value = "doc-000001";
  $("dtype").value = "academic_document";
  $("purpose").value = "qualification_verification";
  $("fields").value = "student_name, degree, university, graduation_year";
  toast("Loaded qualification verification preset", "ok");
};

$("preset-zk").onclick = () => {
  $("student").value = "asha";
  $("doc").value = "doc-000001";
  $("dtype").value = "academic_document";
  $("purpose").value = "scholarship_eligibility";
  $("fields").value = "student_name, university, percentage_ge_70";
  toast("Loaded ZK threshold preset", "ok");
};

// Actions
const btnReg = $("btn-reg");
btnReg.onclick = withBusy(btnReg, "Registering…", guard(async () => {
  const fb = $("reg-feedback");
  const r = await api("/api/portal/register", { org_name: $("org").value.trim(), category: $("cat").value });
  fb.classList.remove("is-hidden");
  fb.replaceChildren(el("div", { class: "note info" }, "Registration submitted (", r.status, "). Wait for an administrator to approve this organisation."));
  toast("Registered — waiting for admin approval", "ok");
}, $("reg-feedback")));

const btnReq = $("btn-req");
btnReq.onclick = withBusy(btnReq, "Signing & sending…", guard(async () => {
  const fb = $("req-feedback");
  const r = await api("/api/portal/request", {
    student_id: $("student").value.trim(),
    document_id: $("doc").value.trim(),
    document_type: $("dtype").value.trim(),
    purpose: $("purpose").value.trim(),
    fields: list($("fields").value)
  });
  $("rid").value = r.request_id;
  fb.classList.remove("is-hidden");
  fb.replaceChildren(
    el("div", { class: "note " + (r.status === "PENDING_CONSENT" ? "info" : "bad") },
      el("strong", {}, "Request " + r.request_id + " · " + r.status),
      el("div", {}, r.reason || ("Policy decision: " + r.decision)),
      (r.necessary_fields && r.necessary_fields.length)
        ? el("div", { class: "vt-chip-list" }, ...r.necessary_fields.map(f => el("span", { class: "vt-chip" }, f)))
        : null));
  toast("Decision: " + r.decision + " (" + r.status + ")", "ok");
}, $("req-feedback")));

const btnStatus = $("btn-status");
btnStatus.onclick = withBusy(btnStatus, "Checking…", guard(async () => {
  const fb = $("status-feedback");
  const r = await api("/api/portal/status", { request_id: $("rid").value.trim() });
  fb.classList.remove("is-hidden");
  const extra = r.status === "RELEASED" ? ` · Expires ${r.expires_at.slice(0, 10)} · Fetches left: ${r.fetches_remaining}` : "";
  fb.replaceChildren(
    el("div", { class: "note " + (r.status === "RELEASED" ? "ok" : r.status === "PENDING_CONSENT" ? "info" : "bad") },
      el("strong", {}, r.status + extra),
      r.reason ? el("div", {}, r.reason) : null));
  toast("Status: " + r.status, r.status === "RELEASED" ? "ok" : "info");
}, $("status-feedback")));

const btnFetch = $("btn-fetch");
btnFetch.onclick = withBusy(btnFetch, "Decrypting & verifying…", guard(async () => {
  $("status-feedback").classList.add("is-hidden");
  const res = await api("/api/portal/fetch", { request_id: $("rid").value.trim() });
  showVerifiedResult(res);
  toast("Disclosure decrypted and verified locally", "ok");
}, $("status-feedback")));

const btnStego = $("btn-stego");
if (btnStego) {
  btnStego.onclick = withBusy(btnStego, "Extracting PNG…", guard(async () => {
    $("status-feedback").classList.add("is-hidden");
    const inp = $("stego-file");
    const f = inp && inp.files && inp.files[0];
    if (!f) throw new Error("Choose a steganographic PNG file first.");
    const fd = new FormData();
    fd.append("file", f);
    fd.append("request_id", $("rid").value.trim() || "stego");
    const r = await fetch("/api/portal/verify-stego", {
      method: "POST",
      headers: { "X-Portal": "1" },
      body: fd
    });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.detail || j.error || ("HTTP " + r.status));
    showVerifiedResult(j);
    toast("PNG extracted, decrypted, and verified locally", "ok");
  }, $("status-feedback")));
}

bindNavPills();

api("/api/portal/me").then(m => {
  $("me").textContent = "Gateway identity: " + m.receiver_id;
  const kc = $("keyCards");
  if (kc) {
    kc.replaceChildren(
      el("div", { class: "vt-key-tile" },
        el("div", {},
          el("p", { class: "vt-label" }, "Ed25519 Signing Public Key"),
          el("div", { class: "vt-key-val" }, m.signing_public_key.slice(0, 22) + "…")),
        el("button", { type: "button", class: "btn secondary sm", onclick: () => copyText(m.signing_public_key, "Signing key copied") }, "Copy")),
      el("div", { class: "vt-key-tile" },
        el("div", {},
          el("p", { class: "vt-label" }, "X25519 Encryption Public Key"),
          el("div", { class: "vt-key-val" }, m.encryption_public_key.slice(0, 22) + "…")),
        el("button", { type: "button", class: "btn secondary sm", onclick: () => copyText(m.encryption_public_key, "Encryption key copied") }, "Copy")));
  }
}).catch(() => {
  $("me").textContent = "Receiver gateway offline or unreachable";
});
