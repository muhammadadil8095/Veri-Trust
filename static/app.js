// VeriTrust Spatial Glassmorphism UI.
// All DOM is built via document.createElement / textContent (never raw HTML
// injection) so organisation names and field names cannot inject markup.
"use strict";

const state = {
  view: "home",
  student: null,
  admin: null,
  issuer: null,
  org: null,
  sub: "dashboard",
  authMode: "signin",
  orgAuthMode: "signin",
  docUploadMode: "credential",
  docFilter: "ALL",
  docQuery: "",
  reqFilter: "ALL",
  reqQuery: "",
  actFilter: "ALL",
  actQuery: "",
  recvFilter: "ALL",
  recvQuery: "",
  pendingCount: null,
  open: null,
  adminSub: "overview",
  issuerSub: "credentials",
  orgSub: "overview"
};

let renderSeq = 0;

// ---------------------------------------------------------------- DOM helpers
function el(tag, attrs, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") n.className = v;
    else if (k.startsWith("on") && typeof v === "function") n.addEventListener(k.slice(2), v);
    else if (v !== false && v != null) n.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) {
    if (kid != null && kid !== false) {
      n.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
    }
  }
  return n;
}

const SVGNS = "http://www.w3.org/2000/svg";
function svg(tag, attrs, ...kids) {
  const n = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, v);
  for (const kid of kids.flat()) if (kid != null) n.append(kid);
  return n;
}

function iconShield(size = 18) {
  return svg("svg", { width: String(size), height: String(size), viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": "2", "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" },
    svg("path", { d: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" }),
    svg("path", { d: "m9 12 2 2 4-4" }));
}

function iconLock(size = 18) {
  return svg("svg", { width: String(size), height: String(size), viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": "2", "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" },
    svg("rect", { width: "18", height: "11", x: "3", y: "11", rx: "2", ry: "2" }),
    svg("path", { d: "M7 11V7a5 5 0 0 1 10 0v4" }));
}

function iconEye(open) {
  if (open) {
    return svg("svg", { width: "16", height: "16", viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": "2", "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" },
      svg("path", { d: "M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94" }),
      svg("path", { d: "M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19" }),
      svg("line", { x1: "1", y1: "1", x2: "23", y2: "23" }));
  }
  return svg("svg", { width: "16", height: "16", viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": "2", "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" },
    svg("path", { d: "M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z" }),
    svg("circle", { cx: "12", cy: "12", r: "3" }));
}

function iconDoc(size = 18) {
  return svg("svg", { width: String(size), height: String(size), viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": "2", "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" },
    svg("path", { d: "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" }),
    svg("polyline", { points: "14 2 14 8 20 8" }));
}

function iconInbox(size = 18) {
  return svg("svg", { width: String(size), height: String(size), viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": "2", "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" },
    svg("polyline", { points: "22 12 16 12 14 15 10 15 8 12 2 12" }),
    svg("path", { d: "M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z" }));
}

function iconCheck(size = 18) {
  return svg("svg", { width: String(size), height: String(size), viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": "2", "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" },
    svg("polyline", { points: "20 6 9 17 4 12" }));
}

function triadSeal(size = 42) {
  return svg("svg", { width: String(size), height: String(size), viewBox: "0 0 34 34", fill: "none", "aria-hidden": "true" },
    svg("path", { d: "M17 3 L29 8 V17 C29 24 23 29 17 31 C11 29 5 24 5 17 V8 Z", stroke: "#45F0AE", "stroke-width": "2", fill: "rgba(69,240,174,0.14)" }),
    svg("path", { d: "M12 17 L16 21 L23 13", stroke: "#DCE3EE", "stroke-width": "2.2", "stroke-linecap": "round", "stroke-linejoin": "round" }),
    svg("circle", { cx: "23", cy: "13", r: "2.4", fill: "#45F0AE" }));
}

const badge = (text, kind) => el("span", { class: "badge " + (kind || "") }, text);

const statusKind = s => {
  if (!s) return "";
  if (s === "SIGNATURE_VERIFIED" || s === "RELEASED" || s === "APPROVED" || s === "OK" || s === "issuer_signed" || s === "LOW" || s === "active") return "ok";
  if (s === "ISSUER_VERIFIED") return "issuer-rec";
  if (s === "INTEGRITY_CHECKED" || s === "platform_derived") return "accent";
  if (s === "zk_proven") return "privacy";
  if (/FLAGGED|REJECT|REVOKED|HIGH|CLOSED_REJECTED|CLOSED_NEEDS_REVISION|inactive/.test(s)) return "bad";
  if (/UNVERIFIED|PENDING|ELEVATED|extracted|EXPIRED|CLOSED_INCOMPLETE/.test(s)) return "warn";
  return "";
};

const authStatusLabel = s => ({
  SIGNATURE_VERIFIED: "Signature Verified",
  ISSUER_VERIFIED: "Issuer Record Verified",
  INTEGRITY_CHECKED: "Integrity Checked",
  UNVERIFIED: "Unverified",
  FLAGGED: "Flagged"
}[s] || s);

const trustLabelText = s => ({
  issuer_signed: "Issuer Signed",
  zk_proven: "ZK Proven",
  platform_derived: "Platform Derived",
  extracted_unverified: "Extracted · Unverified"
}[s] || s);

const reqStatusLabel = s => ({
  PENDING_CONSENT: "Pending Consent",
  RELEASED: "Approved · Released",
  CONSENT_REJECTED: "Rejected by You",
  REVOKED: "Access Revoked",
  EXPIRED: "Expired",
  CLOSED_NEEDS_REVISION: "Policy Closed · Revision",
  CLOSED_REJECTED: "Policy Closed · Rejected",
  CLOSED_INCOMPLETE_DOCUMENT: "Policy Closed · Incomplete"
}[s] || s);

const fmtTime = ts => ts ? ts.slice(0, 19).replace("T", " ") : "—";
const fmtDate = ts => ts ? ts.slice(0, 10) : "—";

function toast(msg, kind = "info") {
  const t = document.getElementById("toast");
  if (!t) return;
  t.className = "vt-toast " + kind + " show";
  t.textContent = msg;
  clearTimeout(toast.h);
  toast.h = setTimeout(() => t.classList.remove("show"), 3600);
}

async function api(path, { method = "GET", body, token, form } = {}) {
  const headers = {};
  if (token) headers.Authorization = "Bearer " + token;
  let payload;
  if (form) payload = form;
  else if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    payload = typeof body === "string" ? body : JSON.stringify(body);
  }
  const r = await fetch(path, { method, headers, body: payload });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) {
    const e = new Error(data.message || data.error || ("HTTP " + r.status));
    e.code = data.error;
    e.status = r.status;
    throw e;
  }
  return data;
}

const guard = (fn, onError) => async (...a) => {
  try {
    await fn(...a);
  } catch (e) {
    const msg = (e.code ? e.code + ": " : "") + e.message;
    if (e.code === "UNAUTHENTICATED") {
      state.student = null;
      state.admin = null;
      state.pendingCount = null;
      toast("Session expired — please sign in again", "bad");
      render();
      return;
    }
    if (onError) onError(msg, e);
    toast(msg, "bad");
  }
};

const readFile = f => new Promise((res, rej) => {
  const r = new FileReader();
  r.onload = () => res(r.result);
  r.onerror = rej;
  r.readAsText(f);
});

const val = id => {
  const node = document.getElementById(id);
  return node ? node.value.trim() : "";
};

function input(labelText, id, attrs = {}, hint = "") {
  return el("div", {},
    el("label", { for: id }, labelText),
    el("input", { id, ...attrs }),
    hint ? el("div", { class: "vt-field-hint" }, hint) : null);
}

function passwordInput(labelText, id, attrs = {}) {
  const inp = el("input", { id, type: "password", ...attrs });
  let shown = false;
  const btn = el("button", {
    type: "button",
    class: "vt-pw-toggle",
    "aria-label": "Show password",
    onclick: () => {
      shown = !shown;
      inp.type = shown ? "text" : "password";
      btn.setAttribute("aria-label", shown ? "Hide password" : "Show password");
      btn.replaceChildren(iconEye(shown));
    }
  }, iconEye(false));
  return el("div", {},
    el("label", { for: id }, labelText),
    el("div", { class: "vt-input-wrap" }, inp, btn));
}

function emptyState(title, desc, iconNode, actionNode = null) {
  return el("div", { class: "vt-empty" },
    el("div", { class: "vt-empty-icon" }, iconNode || iconDoc(20)),
    el("h3", {}, title),
    el("p", {}, desc),
    actionNode);
}

function loadingSkeleton() {
  return el("div", { class: "vt-workspace" },
    el("div", { class: "card" },
      el("div", { class: "vt-skeleton", style: "width:38%" }),
      el("div", { class: "vt-skeleton", style: "width:66%;margin-top:12px" })),
    el("div", { class: "vt-stat-grid" },
      el("div", { class: "card vt-skeleton-card" }, el("div", { class: "vt-skeleton", style: "width:42%" }), el("div", { class: "vt-skeleton", style: "width:70%;margin-top:14px" })),
      el("div", { class: "card vt-skeleton-card" }, el("div", { class: "vt-skeleton", style: "width:42%" }), el("div", { class: "vt-skeleton", style: "width:70%;margin-top:14px" })),
      el("div", { class: "card vt-skeleton-card" }, el("div", { class: "vt-skeleton", style: "width:42%" }), el("div", { class: "vt-skeleton", style: "width:70%;margin-top:14px" })),
      el("div", { class: "card vt-skeleton-card" }, el("div", { class: "vt-skeleton", style: "width:42%" }), el("div", { class: "vt-skeleton", style: "width:70%;margin-top:14px" }))));
}

function withBusy(btn, busyText, fn) {
  return async (...args) => {
    const orig = Array.from(btn.childNodes);
    btn.disabled = true;
    btn.replaceChildren(el("span", { class: "vt-spinner", "aria-hidden": "true" }), busyText);
    try {
      await fn(...args);
    } finally {
      btn.disabled = false;
      btn.replaceChildren(...orig);
    }
  };
}

function copyText(text, label = "Copied") {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(() => toast(label, "ok")).catch(() => toast("Select and copy manually"));
  } else {
    toast("Select and copy manually");
  }
}

// ------------------------------------------------------------ Landing Page --
function landingView() {
  const go = (v, sub = null) => () => {
    state.view = v;
    if (sub) state.sub = sub;
    state.open = null;
    render();
  };

  const heroCopy = el("div", { class: "vt-hero-copy" },
    el("span", { class: "vt-hero-pill" },
      el("span", { class: "vt-dot" }),
      "VerityGrid Campus · Trust Before You Share"),
    el("h1", { class: "vt-hero-title" },
      "One building.",
      el("br"),
      el("span", { class: "vt-gradient-text" }, "Two doors.")),
    el("p", { class: "vt-hero-sub" },
      "A privacy-first digital trust platform for issuing, sharing, receiving, and verifying trusted information — backed by one database, one audit record book, and one Campus Admin."),
    el("div", { class: "vt-hero-cta" },
      el("button", { class: "btn accent", onclick: go("student") }, "Door 1: I Send (Campus)"),
      el("button", { class: "btn secondary", onclick: go("org") }, "Door 2: I Receive (Organisation)"),
      el("button", { class: "btn secondary", onclick: go("verify") }, "Public Verify")));

  const previewRow = (k, v, trust, withheld = false) =>
    el("div", { class: "vt-preview-row" + (withheld ? " withheld" : "") },
      el("div", {},
        el("div", { class: "vt-preview-k" }, k),
        el("div", { class: "vt-preview-v" }, v)),
      badge(trust, withheld ? "bad" : statusKind(trust === "ZK Proven" ? "zk_proven" : "issuer_signed")));

  const heroVisual = el("div", { class: "vt-hero-visual" },
    el("div", { class: "vt-hero-glow", "aria-hidden": "true" }),
    el("div", { class: "vt-seal-badge glass-strong" },
      triadSeal(24),
      el("span", {}, "TRIAD SEAL · ED25519 + ZK")),
    el("div", { class: "vt-doc-preview glass" },
      el("div", { class: "vt-doc-preview-head" },
        el("div", {},
          el("div", { class: "vt-doc-preview-title" }, "Academic Credential"),
          el("div", { class: "vt-doc-preview-sub" }, "VTU · B.E. Computer Science")),
        badge("Signature Verified", "ok")),
      el("div", { class: "vt-preview-rows" },
        previewRow("student_name", "Asha Rao", "Issuer Signed"),
        previewRow("degree", "B.E. Computer Science", "Issuer Signed"),
        previewRow("percentage >= 70", "Threshold satisfied", "ZK Proven"),
        previewRow("home_address", "Excluded by policy", "Withheld", true)),
      el("div", { class: "vt-doc-preview-foot" },
        el("span", {}, "Encrypted to receiver X25519 key"),
        el("span", { class: "mono" }, "Receipt #001"))));

  const hero = el("section", { class: "vt-hero" }, heroCopy, heroVisual);

  const stepCard = (num, title, desc) => el("div", { class: "vt-step-card glass" },
    el("span", { class: "vt-step-num" }, num),
    el("h3", {}, title),
    el("p", {}, desc));

  const how = el("section", { class: "vt-section", id: "how-it-works" },
    el("div", { class: "vt-section-intro" },
      el("p", { class: "vt-label" }, "How VeriTrust works"),
      el("h2", {}, "Four steps from issuer signature to minimal disclosure"),
      el("p", {}, "Nothing is disclosed until authenticity, policy necessity, and student consent all pass.")),
    el("div", { class: "vt-steps-grid" },
      stepCard("01", "Upload your document", "Store an Ed25519-signed credential JSON or submit a legacy scan image."),
      stepCard("02", "Verify authenticity", "VeriTrust checks issuer signatures, institutional records, or trusted hashes and reports an honest status."),
      stepCard("03", "Review requested information", "The policy engine classifies every requested field and surfaces requester overreach history."),
      stepCard("04", "Share only approved details", "Only selected fields are packaged, X25519-encrypted to the receiver, signed, and watermarked.")));

  const archCard = (title, desc, iconNode, isPrivacy = false) => el("div", { class: "vt-arch-card glass" },
    el("div", { class: "vt-arch-icon" + (isPrivacy ? " privacy" : "") }, iconNode),
    el("h3", {}, title),
    el("p", {}, desc));

  const arch = el("section", { class: "vt-section" },
    el("div", { class: "vt-section-intro" },
      el("p", { class: "vt-label" }, "Privacy-first architecture"),
      el("h2", {}, "Enforced at the service boundary, not just the interface"),
      el("p", {}, "Every security rule lives in the backend service layer and is re-checked on upload, request, consent, and fetch.")),
    el("div", { class: "vt-arch-grid" },
      archCard("Student-controlled consent", "Consent sits outside policy evaluation and can only narrow what policy allows; granted access can be revoked anytime.", iconCheck(18), true),
      archCard("Selective disclosure", "Disclosures are constructed solely from approved fields and zero-knowledge threshold proofs, never redacted afterwards.", iconShield(18), true),
      archCard("Receiver authorization", "Admin-approved organisations sign every API action with Ed25519 keys and persistent nonce replay guards.", iconLock(18)),
      archCard("Cryptographic verification", "Ed25519 credential & receipt signatures, X25519 + AES-GCM encryption, and Pedersen range commitments.", iconShield(18)),
      archCard("Auditable sharing", "Significant events append to a SHA-256 hash chain, paired with visible and forensic per-receipt PDF watermarks.", iconDoc(18))));

  const limitItem = (title, text) => el("div", { class: "vt-limit-item" },
    el("span", { class: "vt-limit-dot", "aria-hidden": "true" }),
    el("div", {}, el("strong", {}, title), el("p", {}, text)));

  const honest = el("section", { class: "vt-section" },
    el("div", { class: "vt-section-intro" },
      el("p", { class: "vt-label" }, "Honest limitations"),
      el("h2", {}, "Clear boundaries without exaggerated claims")),
    el("div", { class: "vt-limits-card glass-subtle" },
      limitItem("OCR extraction is not verification", "Extracted legacy fields are always labelled extracted_unverified unless corroborated by issuer records or hashes."),
      limitItem("Watermarks aid attribution, not DRM", "Forensic PDF watermarks identify a leaked receipt under re-encoding, but cropping, resizing, or screenshots can remove them."),
      limitItem("Unaudited ZK implementation", "Range proofs (zkrange.py) are custom textbook Pedersen + OR-proofs; proofs for the same document share one commitment."),
      limitItem("Tamper-evident audit chain", "The SHA-256 chain detects internal edits; detecting truncation requires anchoring the head hash externally.")));

  const entryCard = (eyebrow, title, desc, btnLabel, onClick, accent = false) =>
    el("div", { class: "vt-entry-card glass" },
      el("div", {},
        el("p", { class: "vt-label" }, eyebrow),
        el("h3", {}, title),
        el("p", {}, desc)),
      el("button", { class: "btn " + (accent ? "accent" : "secondary"), onclick: onClick }, btnLabel + " →"));

  const roles = el("section", { class: "vt-section", id: "enter-veritrust" },
    el("div", { class: "vt-section-intro" },
      el("p", { class: "vt-label" }, "One building · Two doors"),
      el("h2", {}, "Walk through your door")),
    el("div", { class: "vt-bento-2" },
      el("div", { class: "card glass" },
        el("p", { class: "vt-label" }, "Door 1 · Campus Side"),
        el("h2", {}, "I SEND"),
        el("p", { class: "muted" }, "Campus Issuer signs genuine credentials. Students apply to openings and approve, narrow, or reject disclosures. Campus Admin governs approvals and policies."),
        el("div", { style: "display:flex;gap:8px;flex-wrap:wrap;margin-top:14px" },
          el("button", { class: "btn accent sm", onclick: go("student") }, "Student Workspace →"),
          el("button", { class: "btn secondary sm", onclick: go("issuer") }, "Campus Issuer →"),
          el("button", { class: "btn secondary sm", onclick: go("admin") }, "Campus Admin →"))),
      el("div", { class: "card glass" },
        el("p", { class: "vt-label" }, "Door 2 · Organisation Side"),
        el("h2", {}, "I RECEIVE"),
        el("p", { class: "muted" }, "Approved companies, colleges, banks, and scholarship trusts request only necessary fields, open encrypted or PNG-stego packages, and inspect four-state Trust Reports."),
        el("div", { style: "display:flex;gap:8px;flex-wrap:wrap;margin-top:14px" },
          el("button", { class: "btn accent sm", onclick: go("org") }, "Organisation Sign In / Register →"),
          el("button", { class: "btn secondary sm", onclick: go("receiver") }, "Local Receiver Portal (:5001) →"),
          el("button", { class: "btn secondary sm", onclick: go("verify") }, "Public Verify →")))));

  return el("div", { class: "vt-landing" }, hero, how, arch, honest, roles);
}

// ------------------------------------------------------------ Authentication --
function studentAuthView() {
  const errBox = el("div", { class: "note bad is-hidden", id: "st-auth-err" });
  const out = el("div", { id: "reg-out" });

  const showErr = msg => {
    errBox.textContent = msg;
    errBox.classList.remove("is-hidden");
  };
  const clearErr = () => {
    errBox.textContent = "";
    errBox.classList.add("is-hidden");
  };

  const modeTabs = el("div", { class: "vt-seg vt-auth-tabs" },
    el("button", { type: "button", class: "vt-seg-btn" + (state.authMode === "signin" ? " active" : ""), onclick: () => { state.authMode = "signin"; render(); } }, "Sign in"),
    el("button", { type: "button", class: "vt-seg-btn" + (state.authMode === "register" ? " active" : ""), onclick: () => { state.authMode = "register"; render(); } }, "Create account"));

  const signInBtn = el("button", { type: "submit", class: "btn accent" }, "Sign in to workspace");
  const signInForm = el("form", {
    onsubmit: async e => {
      e.preventDefault();
      clearErr();
      const sid = val("li-id");
      const pw = document.getElementById("li-pw").value;
      const otp = val("li-otp");
      if (!sid || !pw || otp.length !== 6) {
        showErr("Enter your Student ID, password, and 6-digit authenticator code.");
        return;
      }
      await withBusy(signInBtn, "Signing in…", guard(async () => {
        const r = await api("/api/student/login", { method: "POST", body: { student_id: sid, password: pw, otp } });
        state.student = { id: sid, token: r.session_token };
        state.sub = "dashboard";
        toast("Signed in as " + sid, "ok");
        render();
      }, showErr))();
    }
  },
  input("Student ID", "li-id", { autocomplete: "username", placeholder: "asha" }),
  passwordInput("Password", "li-pw", { autocomplete: "current-password", placeholder: "Your password" }),
  input("6-digit authenticator code", "li-otp", {
    class: "vt-otp-input", inputmode: "numeric", maxlength: "6", autocomplete: "one-time-code", placeholder: "000000"
  }, "Time-based 6-digit code from your authenticator app"),
  signInBtn);

  const regBtn = el("button", { type: "submit", class: "btn accent" }, "Create student account");
  const regForm = el("form", {
    onsubmit: async e => {
      e.preventDefault();
      clearErr();
      const sid = val("rg-id");
      const pw = document.getElementById("rg-pw").value;
      if (!/^[a-z0-9][a-z0-9_.-]{2,39}$/.test(sid)) {
        showErr("Student ID must be 3–40 lowercase letters, digits, dots, underscores, or hyphens.");
        return;
      }
      if (pw.length < 10) {
        showErr("Password must be at least 10 characters.");
        return;
      }
      await withBusy(regBtn, "Creating account…", guard(async () => {
        const r = await api("/api/student/register", { method: "POST", body: { student_id: sid, password: pw } });
        toast("Account created — save your TOTP secret", "ok");
        out.replaceChildren(
          el("div", { class: "vt-secret-box" },
            el("div", {},
              el("strong", {}, "Authenticator setup (shown once)"),
              el("div", { class: "muted" }, "Add this Base32 TOTP secret to Google Authenticator, Authy, or any 6-digit SHA-1 TOTP app.")),
            el("div", { class: "vt-secret-code" },
              el("span", {}, r.totp_secret_base32),
              el("button", { type: "button", class: "btn secondary sm", onclick: () => copyText(r.totp_secret_base32, "TOTP secret copied") }, "Copy")),
            el("button", {
              type: "button",
              class: "btn secondary",
              onclick: () => {
                state.authMode = "signin";
                render().then(() => {
                  const idInp = document.getElementById("li-id");
                  if (idInp) idInp.value = sid;
                });
              }
            }, "Continue to sign in →")));
      }, showErr))();
    }
  },
  input("Student ID (3–40 chars: a-z, 0-9, . _ -)", "rg-id", { placeholder: "e.g. asha" }),
  passwordInput("Password (10+ characters)", "rg-pw", { autocomplete: "new-password", placeholder: "Minimum 10 characters" }),
  regBtn,
  out);

  return el("div", { class: "vt-auth" },
    el("div", { class: "vt-auth-head" },
      triadSeal(44),
      el("p", { class: "vt-label" }, "Student workspace"),
      el("h1", {}, state.authMode === "signin" ? "Sign in to VeriTrust" : "Register your student vault"),
      el("p", {}, "Your credentials. Your control. Your trust.")),
    el("div", { class: "vt-auth-card glass-strong" },
      modeTabs,
      errBox,
      state.authMode === "signin" ? signInForm : regForm));
}

function adminAuthView() {
  const errBox = el("div", { class: "note bad is-hidden", id: "ad-auth-err" });
  const showErr = msg => { errBox.textContent = msg; errBox.classList.remove("is-hidden"); };
  const clearErr = () => { errBox.textContent = ""; errBox.classList.add("is-hidden"); };

  const btn = el("button", { type: "submit", class: "btn accent" }, "Sign in as administrator");
  const form = el("form", {
    onsubmit: async e => {
      e.preventDefault();
      clearErr();
      const aid = val("ad-id");
      const pw = document.getElementById("ad-pw").value;
      const otp = val("ad-otp");
      if (!aid || !pw || otp.length !== 6) {
        showErr("Enter your Admin ID, password, and 6-digit authenticator code.");
        return;
      }
      await withBusy(btn, "Verifying credentials…", guard(async () => {
        const r = await api("/api/admin/login", { method: "POST", body: { admin_id: aid, password: pw, otp } });
        state.admin = { id: aid, token: r.session_token };
        state.adminSub = "overview";
        toast("Administrator session active", "ok");
        render();
      }, showErr))();
    }
  },
  input("Admin ID", "ad-id", { autocomplete: "username", placeholder: "demo-admin" }),
  passwordInput("Password", "ad-pw", { autocomplete: "current-password", placeholder: "Administrator password" }),
  input("6-digit authenticator code", "ad-otp", {
    class: "vt-otp-input", inputmode: "numeric", maxlength: "6", autocomplete: "one-time-code", placeholder: "000000"
  }, "Required for all administrative oversight actions"),
  btn);

  return el("div", { class: "vt-auth" },
    el("div", { class: "vt-auth-head" },
      triadSeal(44),
      el("p", { class: "vt-label" }, "Administrator console"),
      el("h1", {}, "Administrator sign in"),
      el("p", {}, "Governance for receivers, policies, issuer trust, audit logs, and leak tracing.")),
    el("div", { class: "vt-auth-card glass-strong" }, errBox, form));
}

// --------------------------------------------------------------- Student UI --
async function studentHome() {
  const t = state.student.token;
  if (state.sub === "dashboard") return [await dashboardView(t)];
  if (state.sub === "documents") return [await documentsView(t)];
  if (state.sub === "openings") return [await studentOpeningsView(t)];
  if (state.sub === "requests") return [await requestsView(t)];
  return [await activityView(t)];
}

async function studentOpeningsView(t) {
  const [openings, apps, docs] = await Promise.all([
    api("/api/student/openings", { token: t }),
    api("/api/student/applications", { token: t }),
    api("/api/student/documents", { token: t })
  ]);
  const shareableDocs = docs.filter(d => d.shareable && !d.superseded);
  const codeInp = input("Opening code", "opn-code", { placeholder: "e.g. OPN-ACME01" });
  const docSel = el("select", { id: "opn-doc" },
    ...(shareableDocs.length
      ? shareableDocs.map(d => el("option", { value: d.id }, `${d.id} · ${d.document_type} (${d.authenticity.status})`))
      : [el("option", { value: "" }, "No eligible document available")]));
  const applyBtn = el("button", { class: "btn accent" }, "Apply with selected document");
  applyBtn.onclick = withBusy(applyBtn, "Submitting application…", guard(async () => {
    const code = val("opn-code");
    const docId = val("opn-doc");
    if (!code || !docId) throw new Error("Enter an opening code and select a valid document.");
    await api("/api/student/applications", { method: "POST", token: t, body: { opening_code: code, document_id: docId } });
    toast("Application submitted", "ok");
    render();
  }));

  const applyCard = el("div", { class: "card" },
    el("h2", {}, "Apply to an approved opening"),
    el("p", { class: "muted" }, "Organisations cannot search or enumerate students. You initiate the relationship by applying with an opening code."),
    el("div", { class: "row" }, codeInp, el("div", {}, el("label", { for: "opn-doc" }, "Credential / document to link"), docSel)),
    applyBtn);

  const openingsCard = el("div", { class: "card" },
    el("h2", {}, "Approved organisation openings"),
    openings.length
      ? el("div", { class: "vt-table-wrap" },
          el("table", { class: "vt-table" },
            el("tr", {}, ...["Code", "Organisation", "Title", "Purpose", "Document", ""].map(h => el("th", {}, h))),
            ...openings.map(o => el("tr", {},
              el("td", { class: "mono" }, o.opening_code),
              el("td", {}, el("strong", {}, o.org_name), el("div", { class: "muted", style: "font-size:12px" }, o.category.replaceAll("_", " "))),
              el("td", {}, o.title),
              el("td", {}, o.purpose.replaceAll("_", " ")),
              el("td", {}, o.document_type.replaceAll("_", " ")),
              el("td", {}, el("button", {
                class: "btn secondary sm",
                onclick: () => { const c = document.getElementById("opn-code"); if (c) c.value = o.opening_code; toast("Code filled: " + o.opening_code, "ok"); }
              }, "Use code"))))))
      : emptyState("No active openings", "Approved organisations can publish recruitment, scholarship, transfer, or financial openings.", iconInbox(20)));

  const appsCard = el("div", { class: "card" },
    el("h2", {}, "Your submitted applications"),
    apps.length
      ? el("div", { class: "vt-table-wrap" },
          el("table", { class: "vt-table" },
            el("tr", {}, ...["App ID", "Opening", "Organisation", "Document", "Status"].map(h => el("th", {}, h))),
            ...apps.slice().reverse().map(a => el("tr", {},
              el("td", { class: "mono" }, a.application_id),
              el("td", {}, a.opening_title, el("div", { class: "mono muted" }, a.opening_code)),
              el("td", {}, a.org_name),
              el("td", { class: "mono" }, a.document_id),
              el("td", {}, badge(a.status, statusKind(a.status)))))))
      : emptyState("No applications yet", "Apply to an opening above to let that organisation request verification.", iconDoc(20)));

  return el("div", { class: "vt-workspace" }, applyCard, openingsCard, appsCard);
}

function statCard(label, value, sub, iconNode, accentClass = "") {
  return el("div", { class: "vt-stat glass" },
    el("div", { class: "vt-stat-top" },
      el("span", { class: "vt-stat-label" }, label),
      iconNode ? el("span", { class: "muted " + accentClass }, iconNode) : null),
    el("div", { class: "vt-stat-value" }, String(value)),
    sub ? el("div", { class: "vt-stat-sub" }, sub) : null);
}

async function dashboardView(t) {
  const [docs, items, ev] = await Promise.all([
    api("/api/student/documents", { token: t }),
    api("/api/student/inbox", { token: t }),
    api("/api/student/history", { token: t })]);

  const verified = docs.filter(d => ["SIGNATURE_VERIFIED", "ISSUER_VERIFIED", "INTEGRITY_CHECKED"].includes(d.authenticity.status));
  const flagged = docs.filter(d => d.authenticity.status === "FLAGGED");
  const unverified = docs.filter(d => d.authenticity.status === "UNVERIFIED");
  const pending = items.filter(i => i.status === "PENDING_CONSENT");
  const released = items.filter(i => i.status === "RELEASED");
  state.pendingCount = pending.length;

  const go = (sub, openId = null) => () => {
    state.sub = sub;
    state.open = openId;
    render();
  };

  const head = el("div", { class: "vt-welcome glass vt-dash-head" },
    el("div", {},
      el("p", { class: "vt-label" }, "Student workspace · Active session"),
      el("h1", {}, "Welcome back, " + state.student.id),
      el("p", {}, pending.length
        ? `${pending.length} verification ${pending.length === 1 ? "request awaits" : "requests await"} your consent decision.`
        : "All verification requests are up to date. Your credentials stay under your control.")),
    el("div", { class: "vt-welcome-actions" },
      el("button", { class: "btn accent", onclick: go("documents") }, "+ Add document"),
      el("button", { class: "btn secondary", onclick: go("requests") }, "Open inbox")));

  const stats = el("div", { class: "vt-stat-grid" },
    statCard("Total documents", docs.length,
      docs.length ? `${docs.filter(d => d.source === "credential").length} credential · ${docs.filter(d => d.source === "scan").length} scan` : "Vault empty",
      iconDoc(16)),
    statCard("Verified documents", verified.length,
      `${unverified.length} unverified · ${flagged.length} flagged`,
      iconShield(16)),
    statCard("Pending requests", pending.length,
      pending.length ? "Awaiting consent decision" : "Nothing waiting",
      iconInbox(16)),
    statCard("Completed shares", released.length,
      `${ev.length} total activity ${ev.length === 1 ? "event" : "events"}`,
      iconCheck(16)));

  const pendingCard = el("div", { class: "card vt-dash-pending" },
    el("div", { class: "vt-card-head" },
      el("h2", {}, "Pending verification requests"),
      pending.length ? badge(pending.length + " pending", "warn") : badge("Clear", "ok")),
    pending.length
      ? el("div", {},
          ...pending.slice(0, 4).map(i =>
            el("div", { class: "vt-list-row" },
              el("div", {},
                el("strong", {}, i.organisation),
                el("div", { class: "muted" }, i.purpose.replaceAll("_", " ") + " · " + fmtTime(i.created_at))),
              el("button", { class: "btn sm accent", onclick: go("requests", i.request_id) }, "Review →"))),
          pending.length > 4 ? el("button", { class: "btn secondary sm", onclick: go("requests") }, "View all " + pending.length + " pending") : null)
      : emptyState("No pending requests", "When an approved organisation asks to verify your credentials, it will appear here for consent.", iconInbox(20)));

  const quickCard = el("div", { class: "card" },
    el("div", { class: "vt-card-head" }, el("h2", {}, "Quick actions")),
    el("div", { class: "vt-quick-grid" },
      el("button", { class: "vt-quick-btn", onclick: () => { state.docUploadMode = "credential"; go("documents")(); } },
        el("strong", {}, "Upload credential"),
        el("span", {}, "Ed25519-signed JSON file")),
      el("button", { class: "vt-quick-btn", onclick: () => { state.docUploadMode = "scan"; go("documents")(); } },
        el("strong", {}, "Scan legacy paper"),
        el("span", {}, "OCR + issuer record check")),
      el("button", { class: "vt-quick-btn", onclick: go("requests") },
        el("strong", {}, "Review request inbox"),
        el("span", {}, `${items.length} total ${items.length === 1 ? "request" : "requests"}`)),
      el("button", { class: "vt-quick-btn", onclick: go("activity") },
        el("strong", {}, "Inspect access trail"),
        el("span", {}, "Audit-logged disclosures"))));

  const recentDocsCard = el("div", { class: "card vt-dash-docs" },
    el("div", { class: "vt-card-head" },
      el("h2", {}, "Recent documents"),
      el("button", { class: "btn secondary sm", onclick: go("documents") }, "Manage all")),
    docs.length
      ? el("div", {}, ...docs.slice(0, 4).map(d =>
          el("div", { class: "vt-list-row" },
            el("div", {},
              el("strong", {}, d.document_type.replaceAll("_", " ")),
              el("div", { class: "muted" }, el("span", { class: "mono" }, d.id), " · ", d.issuer_id || "no issuer")),
            el("div", { style: "display:flex;align-items:center;gap:8px;flex-wrap:wrap" },
              badge(authStatusLabel(d.authenticity.status), statusKind(d.authenticity.status)),
              el("button", { class: "btn secondary sm", onclick: () => openDocumentModal(t, d.id) }, "Inspect")))))
      : emptyState("No documents stored", "Upload a signed credential or legacy scan to begin.", iconDoc(20),
          el("button", { class: "btn secondary sm", onclick: go("documents") }, "Add first document")));

  const activityCard = el("div", { class: "card vt-dash-activity" },
    el("div", { class: "vt-card-head" },
      el("h2", {}, "Recent activity"),
      el("button", { class: "btn secondary sm", onclick: go("activity") }, "Full history")),
    ev.length
      ? el("div", { class: "vt-table-wrap" },
          el("table", { class: "vt-table" },
            el("tr", {}, ...["Time", "Action", "Actor"].map(h => el("th", {}, h))),
            ...ev.slice(-5).reverse().map(e => el("tr", {},
              el("td", { class: "muted vt-col-nowrap", "data-label": "Time" }, fmtTime(e.timestamp)),
              el("td", { "data-label": "Action" }, badge(e.action, statusKind(e.action))),
              el("td", { class: "mono vt-col-nowrap", "data-label": "Actor" }, e.actor_id)))))
      : emptyState("No activity yet", "Uploads, consent decisions, and receiver fetches will appear here.", iconCheck(20)));

  return el("div", { class: "vt-workspace vt-dashboard" },
    head,
    stats,
    el("div", { class: "vt-bento-2" }, pendingCard, quickCard),
    el("div", { class: "vt-bento-2" }, recentDocsCard, activityCard));
}

// ---------------------------------------------------- Document Detail Modal --
async function openDocumentModal(t, docId) {
  const placeholder = el("div", {}, el("div", { class: "vt-skeleton", style: "width:60%" }), el("div", { class: "vt-skeleton", style: "width:90%;margin-top:12px" }));
  vtOpenModal("Document " + docId, placeholder);
  try {
    const d = await api("/api/student/documents/" + encodeURIComponent(docId), { token: t });
    let revealed = false;
    const valuesList = el("div", { class: "vt-detail-list" });
    const toggleBtn = el("button", { type: "button", class: "btn secondary sm" }, "Reveal raw values");

    const renderValues = () => {
      valuesList.replaceChildren();
      const entries = Object.entries(d.values || {});
      if (!entries.length) {
        valuesList.append(el("p", { class: "muted" }, "No raw claim values stored."));
        return;
      }
      for (const [k, v] of entries) {
        const isZk = (d.zk_fields || []).includes(k);
        valuesList.append(
          el("div", { class: "vt-detail-row" },
            el("div", { style: "display:flex;align-items:center;gap:6px;flex-wrap:wrap" },
              el("span", { class: "mono" }, k),
              isZk ? badge("ZK Committed", "privacy") : null),
            el("span", { class: "vt-detail-val" + (revealed ? "" : " masked") },
              revealed ? String(v) : "••••••••")));
      }
    };

    toggleBtn.onclick = () => {
      revealed = !revealed;
      toggleBtn.textContent = revealed ? "Hide raw values" : "Reveal raw values";
      renderValues();
    };
    renderValues();

    const evidenceList = (d.authenticity.evidence || []).map(ev => el("li", {}, ev));
    const limitList = (d.authenticity.limitations || []).map(lm => el("li", {}, lm));

    const body = el("div", { style: "display:flex;flex-direction:column;gap:14px" },
      el("div", { style: "display:flex;flex-wrap:wrap;gap:8px;align-items:center;justify-content:space-between" },
        badge(authStatusLabel(d.authenticity.status), statusKind(d.authenticity.status)),
        d.shareable ? badge("Shareable under policy", "ok") : badge("Not shareable", "bad")),
      el("div", { class: "vt-doc-meta" },
        el("div", {}, el("p", { class: "vt-label" }, "Document type"), el("div", {}, d.document_type.replaceAll("_", " "))),
        el("div", {}, el("p", { class: "vt-label" }, "Issuer"), el("div", {}, d.issuer_id || "—")),
        el("div", {}, el("p", { class: "vt-label" }, "Source"), el("div", {}, d.source)),
        el("div", {}, el("p", { class: "vt-label" }, "Added"), el("div", {}, fmtTime(d.created_at)))),
      el("div", { class: "card-subtle" },
        el("p", { class: "vt-label" }, "Verification evidence (" + (d.authenticity.method || "none") + ")"),
        evidenceList.length ? el("ul", { style: "margin:8px 0 0;padding-left:18px;font-size:13px" }, ...evidenceList) : el("p", { class: "muted" }, "None"),
        limitList.length ? el("div", { class: "note", style: "margin-top:10px" }, "Limitation: " + d.authenticity.limitations.join("; ")) : null),
      el("div", {},
        el("div", { class: "vt-card-head" },
          el("p", { class: "vt-label" }, "Stored claims (masked by default)"),
          toggleBtn),
        valuesList),
      (d.predicate_names || []).length
        ? el("div", {},
            el("p", { class: "vt-label", style: "margin-bottom:6px" }, "Pre-attested predicates"),
            el("div", { class: "vt-chip-list" }, ...d.predicate_names.map(p => el("span", { class: "vt-chip" }, p))))
        : null);

    vtOpenModal("Document · " + d.id, body);
  } catch (e) {
    vtOpenModal("Document error", el("div", { class: "note bad" }, e.message));
  }
}

// ------------------------------------------------------ Document Management --
async function documentsView(t) {
  const docs = await api("/api/student/documents", { token: t });

  const upErr = el("div", { class: "note bad is-hidden" });
  const showUpErr = msg => { upErr.textContent = msg; upErr.classList.remove("is-hidden"); };
  const clearUpErr = () => { upErr.textContent = ""; upErr.classList.add("is-hidden"); };

  const credName = el("span", { class: "vt-dropzone-name" }, "No .json credential selected");
  const credInp = el("input", {
    type: "file", id: "cred-file", accept: ".json",
    onchange: e => {
      const f = e.target.files[0];
      credName.textContent = f ? `${f.name} (${Math.round(f.size / 1024)} KB)` : "No .json credential selected";
    }
  });
  const credBtn = el("button", { class: "btn accent" }, "Verify & store credential");
  credBtn.onclick = withBusy(credBtn, "Verifying signature…", guard(async () => {
    clearUpErr();
    const f = credInp.files[0];
    if (!f) throw new Error("Choose a signed credential .json file first.");
    const text = await readFile(f);
    let parsed;
    try { parsed = JSON.parse(text); } catch { throw new Error("File is not valid JSON."); }
    const docType = (parsed && parsed.document_type) ? parsed.document_type : "academic_document";
    const bodyText = (parsed && parsed.document_type) ? text : JSON.stringify({ ...parsed, document_type: docType });
    await api("/api/student/documents/credential", { method: "POST", token: t, body: bodyText });
    toast("Credential verified and stored", "ok");
    render();
  }, showUpErr));

  const credPane = el("div", {},
    el("p", { class: "muted", style: "margin-top:0" }, "Upload an Ed25519-signed credential JSON issued by your institution. Signature and zero-knowledge commitments are verified before storage."),
    el("label", { class: "vt-dropzone" },
      iconDoc(24),
      el("strong", {}, "Click or drop signed credential (.json)"),
      credName,
      credInp),
    credBtn);

  const scanName = el("span", { class: "vt-dropzone-name" }, "No file selected");
  const scanInp = el("input", {
    type: "file", id: "scan-file", accept: "image/png,image/jpeg,application/pdf,.pdf,.png,.jpg,.jpeg",
    onchange: e => {
      const f = e.target.files[0];
      if (f) {
        const kb = Math.round(f.size / 1024);
        const mb = (f.size / (1024 * 1024)).toFixed(1);
        scanName.textContent = `${f.name} (${f.size > 512 * 1024 ? mb + " MB" : kb + " KB"})`;
      } else {
        scanName.textContent = "No file selected";
      }
    }
  });
  const scanBtn = el("button", { class: "btn accent" }, "Process & evaluate");
  scanBtn.onclick = withBusy(scanBtn, "Processing document…", guard(async () => {
    clearUpErr();
    const f = scanInp.files[0];
    if (!f) throw new Error("Choose a document image or PDF first.");
    // Client-side size check (8 MB)
    if (f.size > 8 * 1024 * 1024) throw new Error("File is too large. Maximum size is 8 MB.");
    // Client-side type check
    const allowed = ["image/png", "image/jpeg", "application/pdf"];
    if (!allowed.includes(f.type) && !f.name.match(/\.(pdf|png|jpe?g)$/i)) {
      throw new Error("Unsupported file type. Upload PNG, JPG, or PDF.");
    }
    const fd = new FormData();
    fd.append("file", f);
    fd.append("document_type", val("scan-type"));
    fd.append("claimed_issuer_id", val("scan-issuer"));
    const r = await api("/api/student/documents/scan", { method: "POST", token: t, form: fd });
    const method = r.extraction_method ? ` (${r.extraction_method.replace("_", " ")})` : "";
    toast("Document processed" + method + ": " + authStatusLabel(r.authenticity.status), "ok");
    render();
  }, showUpErr));

  const scanPane = el("div", {},
    el("div", { class: "note" }, "OCR extraction alone never verifies authenticity. Extracted fields are labelled unverified unless they match authoritative issuer records or a trusted hash. Digital PDFs use text extraction (no OCR needed); scanned images and scanned PDFs require Tesseract OCR."),
    el("label", { class: "vt-dropzone", style: "margin-top:12px" },
      iconDoc(24),
      el("strong", {}, "Click or drop document (PNG, JPG, or PDF)"),
      scanName,
      scanInp),
    el("div", { class: "row" },
      el("div", {},
        el("label", { for: "scan-type" }, "Document type"),
        el("select", { id: "scan-type" },
          el("option", { value: "academic_document" }, "Academic document"),
          el("option", { value: "student_id_card" }, "Student ID card"))),
      input("Claimed Issuer ID (optional)", "scan-issuer", { placeholder: "e.g. vtu" })),
    scanBtn);

  const uploadSection = el("div", { class: "card" },
    el("div", { class: "vt-card-head" },
      el("h2", {}, "Add to your vault"),
      el("div", { class: "vt-seg" },
        el("button", {
          type: "button",
          class: "vt-seg-btn" + (state.docUploadMode === "credential" ? " active" : ""),
          onclick: () => { state.docUploadMode = "credential"; render(); }
        }, "Signed Credential"),
        el("button", {
          type: "button",
          class: "vt-seg-btn" + (state.docUploadMode === "scan" ? " active" : ""),
          onclick: () => { state.docUploadMode = "scan"; render(); }
        }, "Legacy Scan"))),
    upErr,
    state.docUploadMode === "credential" ? credPane : scanPane);

  const listWrap = el("div", { class: "vt-doc-grid" });
  const countLine = el("p", { class: "muted" });

  const renderDocs = () => {
    const q = state.docQuery.toLowerCase();
    const filtered = docs.filter(d => {
      if (state.docFilter !== "ALL" && d.authenticity.status !== state.docFilter) return false;
      if (!q) return true;
      const hay = [d.id, d.document_type, d.source, d.issuer_id || "", d.authenticity.status,
        ...(d.raw_names || []), ...(d.predicate_names || [])].join(" ").toLowerCase();
      return hay.includes(q);
    });

    const verN = docs.filter(d => ["SIGNATURE_VERIFIED", "ISSUER_VERIFIED", "INTEGRITY_CHECKED"].includes(d.authenticity.status)).length;
    const flagN = docs.filter(d => d.authenticity.status === "FLAGGED").length;
    countLine.textContent = docs.length
      ? `${docs.length} ${docs.length === 1 ? "document" : "documents"} · ${verN} verified · ${flagN} flagged`
      : "No documents stored yet.";

    listWrap.replaceChildren();
    if (!docs.length) {
      listWrap.className = "";
      listWrap.append(emptyState("Your document vault is empty", "Add an institutional signed credential or upload a legacy scan above.", iconDoc(22)));
      return;
    }
    if (!filtered.length) {
      listWrap.className = "";
      listWrap.append(emptyState("No matching documents", "Try clearing your search or choosing a different verification status filter.", iconDoc(22),
        el("button", { class: "btn secondary sm", onclick: () => { state.docFilter = "ALL"; state.docQuery = ""; render(); } }, "Clear filters")));
      return;
    }
    listWrap.className = "vt-doc-grid";
    for (const d of filtered) {
      const st = d.authenticity.status;
      const isFlag = st === "FLAGGED";
      listWrap.append(
        el("div", { class: "vt-doc-card glass" + (isFlag ? " flagged" : "") },
          el("div", {},
            el("div", { style: "display:flex;justify-content:space-between;align-items:flex-start;gap:10px;flex-wrap:wrap" },
              el("div", {},
                el("p", { class: "vt-label" }, (d.source === "credential" ? "Signed credential" : "Legacy scan") + " · v" + (d.version || 1)),
                el("h2", { style: "margin:4px 0 0;font-size:18px" }, d.document_type.replaceAll("_", " "))),
              el("div", { style: "display:flex;gap:6px;flex-wrap:wrap" },
                badge(authStatusLabel(st), statusKind(st)),
                d.superseded ? badge("Superseded", "bad") : null)),
            el("div", { class: "vt-doc-meta", style: "margin-top:12px" },
              el("div", {}, el("span", { class: "vt-label" }, "Document ID"), el("div", { class: "mono" }, d.id)),
              el("div", {}, el("span", { class: "vt-label" }, "Issuer"), el("div", {}, d.issuer_id || "—")),
              el("div", {}, el("span", { class: "vt-label" }, "Added"), el("div", {}, fmtDate(d.created_at))),
              el("div", {}, el("span", { class: "vt-label" }, "Sharing"),
                el("div", {}, d.shareable ? "Policy eligible" : badge("Blocked", "bad")))),
            el("div", { style: "margin-top:12px" },
              el("p", { class: "vt-label", style: "margin-bottom:6px" }, "Attested & available fields"),
              el("div", { class: "vt-chip-list" },
                ...(d.raw_names || []).map(f => el("span", { class: "vt-chip" + ((d.zk_fields || []).includes(f) ? " zk" : "") },
                  f, (d.zk_fields || []).includes(f) ? " · ZK" : "")),
                ...(d.predicate_names || []).slice(0, 4).map(p => el("span", { class: "vt-chip" }, p)),
                (d.predicate_names || []).length > 4 ? el("span", { class: "vt-chip" }, "+" + (d.predicate_names.length - 4) + " predicates") : null))),
          el("div", { style: "display:flex;justify-content:space-between;align-items:center;gap:8px;padding-top:8px" },
            el("span", { class: "muted", style: "font-size:12px" },
              (d.authenticity.evidence && d.authenticity.evidence[0]) ? d.authenticity.evidence[0] : ""),
            el("button", { class: "btn secondary sm", onclick: () => openDocumentModal(t, d.id) }, "View details →"))));
    }
  };

  const searchInp = el("input", {
    class: "vt-search-input",
    placeholder: "Search documents, issuers, fields…",
    value: state.docQuery,
    oninput: e => { state.docQuery = e.target.value; renderDocs(); }
  });

  const filters = [["ALL", "All"], ["SIGNATURE_VERIFIED", "Signature Verified"], ["ISSUER_VERIFIED", "Issuer Verified"],
    ["INTEGRITY_CHECKED", "Integrity Checked"], ["UNVERIFIED", "Unverified"], ["FLAGGED", "Flagged"]];
  const filterGroup = el("div", { class: "vt-seg" });
  const buildFilters = () => {
    filterGroup.replaceChildren(...filters.map(([code, label]) =>
      el("button", {
        type: "button",
        class: "vt-seg-btn" + (state.docFilter === code ? " active" : ""),
        onclick: () => { state.docFilter = code; buildFilters(); renderDocs(); }
      }, label)));
  };
  buildFilters();
  renderDocs();

  const vaultSection = el("div", { class: "card" },
    el("div", { class: "vt-card-head" },
      el("div", {}, el("h2", {}, "Document vault"), countLine)),
    el("div", { class: "vt-toolbar" }, searchInp, filterGroup),
    listWrap);

  return el("div", { class: "vt-workspace" }, uploadSection, vaultSection);
}

// ------------------------------------------------------------ Request Inbox --
async function requestsView(t) {
  if (state.open) return await reviewView(t, state.open);

  const items = await api("/api/student/inbox", { token: t });
  const detailsMap = {};
  if (items.length) {
    const settled = await Promise.allSettled(
      items.slice(0, 20).map(i => api("/api/student/requests/" + encodeURIComponent(i.request_id), { token: t })));
    settled.forEach((res, idx) => {
      if (res.status === "fulfilled") detailsMap[items[idx].request_id] = res.value;
    });
  }

  const pendN = items.filter(i => i.status === "PENDING_CONSENT").length;
  const relN = items.filter(i => i.status === "RELEASED").length;
  state.pendingCount = pendN;

  const listNode = el("div", { class: "vt-req-list" });
  const matchesFilter = item => {
    const f = state.reqFilter;
    if (f === "PENDING" && item.status !== "PENDING_CONSENT") return false;
    if (f === "RELEASED" && item.status !== "RELEASED") return false;
    if (f === "REJECTED" && !/REJECTED|CLOSED/.test(item.status)) return false;
    if (f === "REVOKED" && item.status !== "REVOKED") return false;
    if (f === "EXPIRED" && item.status !== "EXPIRED") return false;
    const q = state.reqQuery.toLowerCase();
    if (!q) return true;
    const det = detailsMap[item.request_id];
    const extra = det ? [...(det.proposed_fields || []), ...(det.excluded_fields || [])].join(" ") : "";
    return [item.organisation, item.purpose, item.status, item.request_id, extra].join(" ").toLowerCase().includes(q);
  };

  const renderList = () => {
    const filtered = items.filter(matchesFilter);
    listNode.replaceChildren();
    if (!items.length) {
      listNode.append(emptyState("Inbox is empty", "Verification requests sent by approved organisations will appear here.", iconInbox(22)));
      return;
    }
    if (!filtered.length) {
      listNode.append(emptyState("No requests match your filter", "Try switching status tabs or clearing the search box.", iconInbox(22),
        el("button", { class: "btn secondary sm", onclick: () => { state.reqFilter = "ALL"; state.reqQuery = ""; render(); } }, "Show all requests")));
      return;
    }

    for (const i of filtered) {
      const det = detailsMap[i.request_id];
      const isPending = i.status === "PENDING_CONSENT";
      const sharedFields = det ? (det.proposed_fields || []) : [];
      const exclFields = det ? (det.excluded_fields || []) : [];

      listNode.append(
        el("div", { class: "vt-req-card glass" + (isPending ? " pending" : "") },
          el("div", { class: "vt-req-top" },
            el("div", {},
              el("div", { style: "display:flex;align-items:center;gap:8px;flex-wrap:wrap" },
                el("strong", { style: "font-size:17px" }, i.organisation),
                det ? badge(det.receiver.category.replaceAll("_", " ")) : null,
                det && det.overreach ? badge("Overreach: " + det.overreach.level, statusKind(det.overreach.level)) : null),
              el("div", { class: "muted", style: "margin-top:4px;font-size:13px" },
                "Purpose: ", el("strong", { style: "color:var(--vt-text)" }, i.purpose.replaceAll("_", " ")),
                " · Received ", fmtTime(i.created_at),
                " · ", el("span", { class: "mono" }, i.request_id))),
            badge(reqStatusLabel(i.status), statusKind(i.status))),
          det
            ? el("div", {},
                el("p", { class: "vt-label", style: "margin-bottom:6px" },
                  sharedFields.length ? "Requested / eligible fields" : "Policy evaluation"),
                el("div", { class: "vt-chip-list" },
                  ...sharedFields.map(f => {
                    const isZk = det.claim_trust && det.claim_trust[f] === "zk_proven";
                    return el("span", { class: "vt-chip" + (isZk ? " zk" : "") }, f, isZk ? " · ZK" : "");
                  }),
                  ...exclFields.map(f => el("span", { class: "vt-chip", style: "opacity:0.55;text-decoration:line-through" }, f))))
            : null,
          el("div", { class: "vt-req-foot" },
            el("span", { class: "muted", style: "font-size:12.5px" },
              det ? det.reason : "Open to inspect full field breakdown and trust labels."),
            el("button", {
              class: "btn " + (isPending ? "accent" : "secondary"),
              onclick: () => { state.open = i.request_id; render(); }
            }, isPending ? "Review & decide →" : "Inspect request"))));
    }
  };

  const filters = [["ALL", "All"], ["PENDING", "Pending"], ["RELEASED", "Approved"], ["REJECTED", "Rejected / Closed"], ["REVOKED", "Revoked"]];
  const filterGroup = el("div", { class: "vt-seg" });
  const buildFilters = () => {
    filterGroup.replaceChildren(...filters.map(([code, label]) =>
      el("button", {
        type: "button",
        class: "vt-seg-btn" + (state.reqFilter === code ? " active" : ""),
        onclick: () => { state.reqFilter = code; buildFilters(); renderList(); }
      }, label)));
  };
  buildFilters();

  const searchInp = el("input", {
    class: "vt-search-input",
    placeholder: "Filter by organisation, purpose, field…",
    value: state.reqQuery,
    oninput: e => { state.reqQuery = e.target.value; renderList(); }
  });

  renderList();

  return el("div", { class: "vt-workspace" },
    el("div", { class: "card" },
      el("div", { class: "vt-card-head" },
        el("div", {},
          el("h2", {}, "Verification request inbox"),
          el("p", { class: "muted", style: "margin:0" },
            items.length ? `${items.length} ${items.length === 1 ? "request" : "requests"} · ${pendN} pending consent · ${relN} approved & released` : "No verification requests yet."))),
      el("div", { class: "vt-toolbar" }, searchInp, filterGroup),
      listNode));
}

// ------------------------------------------------ Consent Review (Flagship) --
async function reviewView(t, id) {
  const r = await api("/api/student/requests/" + encodeURIComponent(id), { token: t });
  const boxes = {};
  const pending = r.status === "PENDING_CONSENT";

  const trustNote = name => {
    const tr = r.claim_trust[name];
    if (tr === "zk_proven") return "Threshold result only — proven in zero knowledge; the receiver never learns the raw value.";
    if (tr === "platform_derived") return "Derived threshold result computed by VeriTrust; the raw value is never included.";
    if (tr === "extracted_unverified") return "OCR-extracted value only — not cryptographically signed by an institution.";
    return null;
  };

  const countSummary = el("p", { style: "margin:0;font-weight:600;color:var(--vt-text)" });
  const durInput = el("input", {
    id: "dur", class: "vt-dur-input", type: "number", min: "1",
    max: String(r.max_duration_days), value: String(r.default_duration_days)
  });
  const deliverySel = el("select", { id: "deliv-mode", style: "max-width:260px" },
    el("option", { value: "normal" }, "Normal Encrypted Package"),
    el("option", { value: "image" }, "Deliver as Image (PNG Steganography)"));

  const syncSummary = () => {
    const selectedCount = Object.values(boxes).filter(b => b.checked).length;
    const days = parseInt(durInput.value || r.default_duration_days, 10) || r.default_duration_days;
    countSummary.textContent = `Releasing ${selectedCount} ${selectedCount === 1 ? "field" : "fields"} for ${days} ${days === 1 ? "day" : "days"}`;
  };

  const ledgerRow = (name, required) => {
    const cb = el("input", { type: "checkbox", checked: true, disabled: required || !pending, onchange: syncSummary });
    boxes[name] = cb;
    const tr = r.claim_trust[name] || "";
    const note = trustNote(name);
    return el("label", { class: "vt-ledger-row" },
      cb,
      el("div", { class: "vt-ledger-body" },
        el("div", { class: "vt-ledger-name" },
          el("span", { class: "mono" }, name),
          tr ? badge(trustLabelText(tr), statusKind(tr)) : null,
          required ? badge("Required", "accent") : badge("Optional", "")),
        el("div", { class: "vt-ledger-note" }, r.explanations[name] || ""),
        note ? el("div", { class: "vt-ledger-trust-note" }, note) : null));
  };

  const metaCell = (label, value) => el("div", {}, el("p", { class: "vt-label" }, label), el("div", { style: "margin-top:4px" }, value));

  const head = el("div", { class: "vt-decision-head glass" },
    el("button", { class: "btn secondary sm", onclick: () => { state.open = null; render(); } }, "← Back to inbox"),
    el("div", { class: "vt-decision-title-row" },
      el("div", {},
        el("p", { class: "vt-label" }, "Selective disclosure consent"),
        el("h1", {}, r.receiver.organisation)),
      el("div", { style: "display:flex;gap:8px;flex-wrap:wrap" },
        badge(r.receiver.category.replaceAll("_", " ")),
        badge(reqStatusLabel(r.status), statusKind(r.status)))),
    el("div", { class: "vt-decision-meta" },
      metaCell("Purpose", el("strong", {}, r.purpose.replaceAll("_", " "))),
      metaCell("Policy version", el("span", { class: "mono" }, "v" + r.policy_version)),
      metaCell("Source document", el("span", {}, el("span", { class: "mono" }, r.document.id), " ", badge(authStatusLabel(r.document.authenticity.status), statusKind(r.document.authenticity.status)))),
      metaCell("Request ID", el("span", { class: "mono" }, r.request_id))));

  // Overreach & policy exclusion warning
  const hasExcess = r.excluded_fields.length > 0 || r.decision === "PARTIAL_APPROVAL" || r.decision === "NEEDS_REVISION";
  const overreachClass = r.overreach.level === "HIGH" ? "bad" : (r.overreach.level === "ELEVATED" || hasExcess ? "" : "info");
  const overreachBanner = el("div", { class: "note " + overreachClass },
    el("strong", {}, `Requester history: ${r.overreach.level} overreach (score ${r.overreach.score}). `),
    r.overreach.message,
    hasExcess ? el("div", { style: "margin-top:6px" },
      "Policy boundary notice: " + (r.excluded_fields.length
        ? `${r.excluded_fields.length} requested ${r.excluded_fields.length === 1 ? "field is" : "fields are"} outside policy (${r.excluded_fields.join(", ")}) and blocked from disclosure.`
        : r.reason)) : null);

  const sharedList = [
    ...r.necessary_fields.map(n => ledgerRow(n, true)),
    ...r.optional_fields.filter(n => r.proposed_fields.includes(n)).map(n => ledgerRow(n, false))
  ];

  const sharedPanel = el("div", { class: "vt-ledger-panel glass vt-consent-shared shared" },
    el("div", { class: "vt-card-head" },
      el("div", {},
        el("p", { class: "vt-label" }, "Disclosure ledger"),
        el("h2", {}, "Will be shared")),
      badge(sharedList.length + " eligible", "privacy")),
    sharedList.length
      ? el("div", { style: "display:flex;flex-direction:column;gap:8px" }, ...sharedList)
      : el("p", { class: "muted" }, "No fields are approved for disclosure under this request."));

  const withheldPanel = el("div", { class: "vt-ledger-panel glass-subtle vt-consent-withheld withheld-panel" },
    el("div", { class: "vt-card-head" },
      el("div", {},
        el("p", { class: "vt-label" }, "Policy minimization"),
        el("h2", {}, "Not necessary — will not be shared")),
      badge(r.excluded_fields.length + " withheld", r.excluded_fields.length ? "warn" : "ok")),
    r.excluded_fields.length
      ? el("div", { style: "display:flex;flex-direction:column;gap:8px" },
          ...r.excluded_fields.map(n => el("div", { class: "vt-ledger-row withheld" },
            el("div", { class: "vt-ledger-body" },
              el("div", { class: "vt-ledger-name" }, el("span", { class: "mono" }, n), badge("Excluded", "bad")),
              el("div", { class: "vt-ledger-note" }, r.explanations[n] || "Not necessary for this purpose.")))))
      : el("p", { class: "muted" }, "No unnecessary fields were requested. Every requested field aligns with the active policy."),
    el("div", { class: "note privacy", style: "margin-top:8px" },
      "Disclosures are built from approved fields only. Excluded fields are never written to the encrypted package or forensic PDF."));

  syncSummary();
  durInput.addEventListener("input", syncSummary);

  const presets = [1, 7, 14, 30].filter(d => d <= r.max_duration_days);
  const presetBtns = presets.map(d =>
    el("button", {
      type: "button",
      class: "btn secondary sm",
      onclick: () => { durInput.value = String(d); syncSummary(); }
    }, d + "d"));

  let decisionBar = null;
  if (pending) {
    const approveBtn = el("button", { class: "btn accent" }, "Approve exactly this");
    approveBtn.onclick = withBusy(approveBtn, "Signing & encrypting…", guard(async () => {
      const fields = Object.entries(boxes).filter(([, b]) => b.checked).map(([n]) => n);
      const days = parseInt(durInput.value, 10);
      const dmode = val("deliv-mode") || "normal";
      const out = await api("/api/student/requests/" + encodeURIComponent(id) + "/decision", {
        method: "POST", token: t, body: { approve: true, approved_fields: fields, duration_days: days, delivery_mode: dmode }
      });
      toast("Approved! Receipt #" + out.receipt_number + (dmode === "image" ? " (PNG stego ready)" : ""), "ok");
      state.open = null;
      render();
    }));

    const rejectBtn = el("button", { class: "btn danger" }, "Reject — share nothing");
    rejectBtn.onclick = withBusy(rejectBtn, "Rejecting…", guard(async () => {
      await api("/api/student/requests/" + encodeURIComponent(id) + "/decision", {
        method: "POST", token: t, body: { approve: false }
      });
      toast("Request rejected — nothing shared", "ok");
      state.open = null;
      render();
    }));

    decisionBar = el("div", { class: "vt-decision-bar glass-strong" },
      el("div", { class: "vt-decision-controls" },
        countSummary,
        el("div", { class: "vt-dur-row" },
          el("span", { class: "muted", style: "font-size:13px" }, "Duration (days, max " + r.max_duration_days + "):"),
          durInput,
          ...presetBtns,
          deliverySel)),
      el("div", { class: "vt-decision-actions" }, rejectBtn, approveBtn));
  } else if (r.status === "RELEASED") {
    const revokeBtn = el("button", {
      class: "btn danger",
      onclick: () => confirmAction("Revoke disclosure access",
        `Revoke access for ${r.receiver.organisation}? The receiver will immediately lose the ability to fetch this disclosure again.`,
        "Revoke access",
        guard(async () => {
          await api("/api/student/requests/" + encodeURIComponent(id) + "/revoke", { method: "POST", token: t });
          toast("Access revoked", "ok");
          state.open = null;
          render();
        }))
    }, "Revoke access");

    decisionBar = el("div", { class: "vt-decision-bar glass-strong" },
      el("div", {},
        el("strong", {}, "Access is currently granted"),
        el("p", { class: "muted", style: "margin:4px 0 0;font-size:13px" }, "Revoking cuts off any remaining receiver fetches immediately.")),
      el("div", { class: "vt-decision-actions" }, revokeBtn));
  } else {
    decisionBar = el("div", { class: "vt-decision-bar glass-subtle" },
      el("div", {},
        el("strong", {}, reqStatusLabel(r.status)),
        el("p", { class: "muted", style: "margin:4px 0 0;font-size:13px" }, r.reason || "No disclosure was released.")));
  }

  return el("div", { class: "vt-decision" },
    head,
    overreachBanner,
    ...r.warnings.map(w => el("div", { class: "note privacy" }, w)),
    el("div", { class: "vt-consent-split" }, sharedPanel, withheldPanel),
    decisionBar);
}

// -------------------------------------------------------- Student Activity --
async function activityView(t) {
  const ev = await api("/api/student/history", { token: t });
  const wrap = el("div", { class: "vt-table-wrap" });

  const renderRows = () => {
    const q = state.actQuery.toLowerCase();
    const filtered = ev.slice().reverse().filter(e => {
      if (state.actFilter === "CONSENT" && !/CONSENT|DISCLOSURE/.test(e.action)) return false;
      if (state.actFilter === "REQUEST" && !/REQUEST/.test(e.action)) return false;
      if (!q) return true;
      return [e.event_id, e.action, e.request_id || "", e.actor_id, e.timestamp].join(" ").toLowerCase().includes(q);
    });
    wrap.replaceChildren();
    if (!ev.length) {
      wrap.append(emptyState("No verification activity yet", "Once organisations request or fetch disclosures, every event is recorded here.", iconCheck(20)));
      return;
    }
    if (!filtered.length) {
      wrap.append(emptyState("No matching events", "Adjust your search or category filter.", iconCheck(20)));
      return;
    }
    wrap.append(el("table", { class: "vt-table" },
      el("tr", {}, ...["#", "Time", "Action", "Request ID", "Actor"].map(h => el("th", {}, h))),
      ...filtered.map(e => el("tr", {},
        el("td", { class: "mono muted vt-col-nowrap", "data-label": "#" }, "#" + e.event_id),
        el("td", { class: "muted vt-col-nowrap", "data-label": "Time" }, fmtTime(e.timestamp)),
        el("td", { "data-label": "Action" }, badge(e.action, statusKind(e.action))),
        el("td", { class: "mono vt-col-nowrap", "data-label": "Request" }, e.request_id || "—"),
        el("td", { class: "vt-col-nowrap", "data-label": "Actor" }, e.actor_id)))));
  };

  const filters = [["ALL", "All events"], ["CONSENT", "Consent & Releases"], ["REQUEST", "Requests"]];
  const filterGroup = el("div", { class: "vt-seg" });
  const buildFilters = () => {
    filterGroup.replaceChildren(...filters.map(([code, label]) =>
      el("button", {
        type: "button",
        class: "vt-seg-btn" + (state.actFilter === code ? " active" : ""),
        onclick: () => { state.actFilter = code; buildFilters(); renderRows(); }
      }, label)));
  };
  buildFilters();

  const searchInp = el("input", {
    class: "vt-search-input",
    placeholder: "Search action, request ID, actor…",
    value: state.actQuery,
    oninput: e => { state.actQuery = e.target.value; renderRows(); }
  });

  renderRows();

  return el("div", { class: "card" },
    el("div", { class: "vt-card-head" },
      el("div", {},
        el("h2", {}, "Activity & access history"),
        el("p", { class: "muted", style: "margin:0" }, "Every request evaluation, consent decision, release, revocation, and receiver fetch linked to your documents."))),
    el("div", { class: "vt-toolbar" }, searchInp, filterGroup),
    wrap);
}

// ---------------------------------------------------------------- Admin UI --
function confirmAction(title, message, confirmLabel, onConfirm) {
  if (typeof vtOpenModal !== "function") {
    if (window.confirm(message)) onConfirm();
    return;
  }
  const body = el("div", { style: "display:flex;flex-direction:column;gap:14px" },
    el("p", { style: "margin:0" }, message),
    el("div", { style: "display:flex;gap:8px;justify-content:flex-end;flex-wrap:wrap" },
      el("button", { class: "btn secondary sm", onclick: () => vtCloseModal() }, "Cancel"),
      el("button", { class: "btn danger sm", onclick: () => { vtCloseModal(); onConfirm(); } }, confirmLabel)));
  vtOpenModal(title, body);
}

async function adminHome() {
  const t = state.admin.token;
  const [ov, pols] = await Promise.all([
    api("/api/admin/overview", { token: t }),
    api("/api/admin/policies", { token: t })]);
  const go = s => () => { state.adminSub = s; render(); };

  if (state.adminSub === "receivers") return [adminReceiversView(t, ov)];
  if (state.adminSub === "policies") return [adminPolicyView(t, pols)];
  if (state.adminSub === "trust") return [await adminTrustView(t)];
  if (state.adminSub === "audit") return [await adminAuditView(t)];
  if (state.adminSub === "security") return [await adminSecurityView(t)];
  if (state.adminSub === "trace") return [adminTraceView(t)];
  return [await adminOverviewView(t, ov, go)];
}

async function adminSecurityView(t) {
  const events = await api("/api/admin/security-events", { token: t });
  return el("div", { class: "card" },
    el("div", { class: "vt-card-head" },
      el("h2", {}, "Security & verification events"),
      badge(events.length + " recent", events.length ? "warn" : "ok")),
    el("p", { class: "muted" }, "Failed logins, organisation suspensions/revocations, credential revocations, leak traces, and public content checks."),
    events.length
      ? el("div", { class: "vt-table-wrap" },
          el("table", { class: "vt-table" },
            el("tr", {}, ...["#", "Time", "Actor", "Action", "Details"].map(h => el("th", {}, h))),
            ...events.slice().reverse().map(e => el("tr", {},
              el("td", { class: "mono muted" }, "#" + e.event_id),
              el("td", { class: "muted vt-col-nowrap" }, fmtTime(e.timestamp)),
              el("td", {}, e.actor_id),
              el("td", {}, badge(e.action, statusKind(e.action))),
              el("td", { class: "mono muted vt-col-details" }, JSON.stringify(e.details || {}))))))
      : emptyState("No security alerts recorded", "Failed authentication and governance events appear here automatically.", iconShield(20)));
}

async function adminOverviewView(t, ov, go) {
  const byStatus = Object.entries(ov.by_status || {});
  const recv = ov.receivers || [];
  const recvByStatus = {};
  recv.forEach(r => { recvByStatus[r.status] = (recvByStatus[r.status] || 0) + 1; });
  const pendingRecv = recv.filter(r => r.status === "PENDING").length;
  const highOverreach = recv.filter(r => (r.overreach || {}).level === "HIGH").length;

  let recent = [];
  try { recent = await api("/api/admin/audit", { token: t }); } catch { recent = []; }

  const head = el("div", { class: "vt-welcome glass" },
    el("div", {},
      el("p", { class: "vt-label" }, "Administrator console · Live store metrics"),
      el("h1", {}, "Platform oversight"),
      el("p", {}, `${recv.length} registered ${recv.length === 1 ? "organisation" : "organisations"} · ${pendingRecv} pending approval · ${highOverreach} flagged high overreach.`)),
    el("div", { class: "vt-welcome-actions" },
      el("button", { class: "btn accent", onclick: go("receivers") }, "Manage receivers"),
      el("button", { class: "btn secondary", onclick: go("audit") }, "Verify audit chain")));

  const stats = el("div", { class: "vt-stat-grid" },
    statCard("Requests", ov.requests, byStatus.length ? `${byStatus.length} active status buckets` : "No requests yet", iconInbox(16)),
    statCard("Documents", ov.documents, "Encrypted at rest in store", iconDoc(16)),
    statCard("Students", ov.students, "TOTP-protected accounts", iconShield(16)),
    statCard("Receivers", recv.length, Object.entries(recvByStatus).map(([s, n]) => `${s}: ${n}`).join(" · ") || "None registered", iconLock(16)));

  const max = byStatus.length ? Math.max(...byStatus.map(([, n]) => n)) : 1;
  const distCard = el("div", { class: "card" },
    el("div", { class: "vt-card-head" }, el("h2", {}, "Request status distribution")),
    byStatus.length
      ? el("div", {}, ...byStatus.map(([s, n]) =>
          el("div", { class: "vt-dist-row" },
            el("div", {}, badge(reqStatusLabel(s), statusKind(s))),
            el("div", { class: "vt-dist-bar" },
              el("span", { class: statusKind(s), style: "width:" + Math.round((n / max) * 100) + "%" })),
            el("div", { class: "vt-dist-count" }, String(n)))))
      : emptyState("No requests yet", "Request counts will appear here once receivers submit signed requests.", iconInbox(20)));

  const govCard = el("div", { class: "card" },
    el("div", { class: "vt-card-head" }, el("h2", {}, "Governance quick access")),
    el("div", { class: "vt-quick-grid" },
      el("button", { class: "vt-quick-btn", onclick: go("receivers") },
        el("strong", {}, "Receiver approvals"),
        el("span", {}, `${pendingRecv} pending · ${highOverreach} high overreach`)),
      el("button", { class: "vt-quick-btn", onclick: go("policies") },
        el("strong", {}, "Disclosure policies"),
        el("span", {}, "Versioned field rules & history")),
      el("button", { class: "vt-quick-btn", onclick: go("trust") },
        el("strong", {}, "Issuer trust anchors"),
        el("span", {}, "Keys, records & revocations")),
      el("button", { class: "vt-quick-btn", onclick: go("trace") },
        el("strong", {}, "Trace a leaked PDF"),
        el("span", {}, "Forensic receipt attribution"))));

  const auditCard = el("div", { class: "card" },
    el("div", { class: "vt-card-head" },
      el("h2", {}, "Recent audit activity"),
      el("button", { class: "btn secondary sm", onclick: go("audit") }, "Open audit log →")),
    recent.length
      ? el("div", { class: "vt-table-wrap" },
          el("table", { class: "vt-table" },
            el("tr", {}, ...["#", "Time", "Actor", "Action", "Request"].map(h => el("th", {}, h))),
            ...recent.slice(-6).reverse().map(e => el("tr", {},
              el("td", { class: "mono muted vt-col-nowrap", "data-label": "#" }, "#" + e.event_id),
              el("td", { class: "muted vt-col-nowrap", "data-label": "Time" }, fmtTime(e.timestamp)),
              el("td", { class: "vt-col-nowrap", "data-label": "Actor" }, e.actor_id),
              el("td", { "data-label": "Action" }, badge(e.action, statusKind(e.action))),
              el("td", { class: "mono vt-col-nowrap", "data-label": "Request" }, e.request_id || "—")))))
      : emptyState("No audit events yet", "System activity appears here automatically.", iconCheck(20)));

  return el("div", { class: "vt-workspace" }, head, stats, el("div", { class: "vt-bento-2" }, distCard, govCard), auditCard);
}

function adminReceiversView(t, ov) {
  const act = (rid, action) => guard(async () => {
    await api(`/api/admin/receivers/${encodeURIComponent(rid)}/${action}`, { method: "POST", token: t });
    toast("Receiver updated (" + action + ")", "ok");
    render();
  });
  const ask = (r, action, label, msg) => () => confirmAction(label + " " + r.org_name, msg, label, () => act(r.receiver_id, action)());

  const wrap = el("div", { class: "vt-table-wrap" });
  const renderRows = () => {
    const q = state.recvQuery.toLowerCase();
    const list = (ov.receivers || []).filter(r => {
      if (state.recvFilter !== "ALL" && r.status !== state.recvFilter) return false;
      if (!q) return true;
      return [r.org_name, r.receiver_id, r.category, r.status].join(" ").toLowerCase().includes(q);
    });
    wrap.replaceChildren();
    if (!(ov.receivers || []).length) {
      wrap.append(emptyState("No receivers registered", "Receiving organisations register via the Receiver Portal or SDK.", iconLock(20)));
      return;
    }
    if (!list.length) {
      wrap.append(emptyState("No matching receivers", "Try clearing filters or search text.", iconLock(20)));
      return;
    }
    wrap.append(el("table", { class: "vt-table" },
      el("tr", {}, ...["Organisation", "Category", "Status", "Overreach score", "Requests (excess)", "Actions"].map(h => el("th", {}, h))),
      ...list.map(r => el("tr", {},
        el("td", { "data-label": "Organisation" },
          el("strong", {}, r.org_name),
          el("div", { class: "mono muted" }, r.receiver_id)),
        el("td", { "data-label": "Category" }, r.category.replaceAll("_", " ")),
        el("td", { "data-label": "Status" }, badge(r.status, statusKind(r.status))),
        el("td", { "data-label": "Overreach" },
          badge(r.overreach.level + " · " + r.overreach.score, statusKind(r.overreach.level)),
          r.overreach.confidence === "LOW_SAMPLE" ? el("div", { class: "muted", style: "font-size:11.5px;margin-top:3px" }, "small sample") : null),
        el("td", { "data-label": "Requests (excess)" },
          `${r.overreach.total_requests} (${r.overreach.excessive_requests} excess)`),
        el("td", { "data-label": "Actions", "data-action": "true" },
          r.status === "PENDING"
            ? el("div", { class: "vt-actions", style: "display:flex;gap:6px;flex-wrap:wrap" },
                el("button", { class: "btn accent sm", onclick: ask(r, "approve", "Approve", `Approve ${r.org_name}? Future requests will be evaluated under policy and overreach tracked.`) }, "Approve"),
                el("button", { class: "btn secondary sm", onclick: ask(r, "reject", "Reject", `Reject ${r.org_name}? It will be blocked from making requests.`) }, "Reject"))
            : r.status === "APPROVED"
              ? el("div", { class: "vt-actions", style: "display:flex;gap:6px;flex-wrap:wrap" },
                  el("button", { class: "btn secondary sm", onclick: ask(r, "suspend", "Suspend", `Temporarily suspend ${r.org_name}? It will be blocked from new requests or package access until reactivated.`) }, "Suspend"),
                  el("button", { class: "btn danger sm", onclick: ask(r, "revoke", "Revoke", `Permanently revoke approval for ${r.org_name}? Future requests will be refused immediately.`) }, "Revoke"))
              : r.status === "SUSPENDED"
                ? el("div", { class: "vt-actions", style: "display:flex;gap:6px;flex-wrap:wrap" },
                    el("button", { class: "btn accent sm", onclick: ask(r, "reactivate", "Reactivate", `Reactivate ${r.org_name}?`) }, "Reactivate"),
                    el("button", { class: "btn danger sm", onclick: ask(r, "revoke", "Revoke", `Permanently revoke ${r.org_name}?`) }, "Revoke"))
                : el("span", { class: "muted" }, "No actions"))))));
  };

  const filters = [["ALL", "All"], ["PENDING", "Pending"], ["APPROVED", "Approved"], ["SUSPENDED", "Suspended"], ["REJECTED", "Rejected"], ["REVOKED", "Revoked"]];
  const filterGroup = el("div", { class: "vt-seg" });
  const buildFilters = () => {
    filterGroup.replaceChildren(...filters.map(([c, l]) =>
      el("button", {
        type: "button",
        class: "vt-seg-btn" + (state.recvFilter === c ? " active" : ""),
        onclick: () => { state.recvFilter = c; buildFilters(); renderRows(); }
      }, l)));
  };
  buildFilters();

  const searchInp = el("input", {
    class: "vt-search-input",
    placeholder: "Search organisation, ID, category…",
    value: state.recvQuery,
    oninput: e => { state.recvQuery = e.target.value; renderRows(); }
  });

  renderRows();

  return el("div", { class: "card" },
    el("div", { class: "vt-card-head" }, el("h2", {}, "Receiver organisations")),
    el("div", { class: "note info" }, "Approval allows an organisation to submit signed requests for policy evaluation. It never bypasses policy checks or suppresses overreach scoring."),
    el("div", { class: "vt-toolbar" }, searchInp, filterGroup),
    wrap);
}

function adminPolicyView(t, pols) {
  const csv = a => (a || []).join(", ");
  const list = id => val(id).split(",").map(x => x.trim()).filter(Boolean);

  const errBox = el("div", { class: "note bad is-hidden" });
  const showErr = msg => { errBox.textContent = msg; errBox.classList.remove("is-hidden"); };
  const clearErr = () => { errBox.textContent = ""; errBox.classList.add("is-hidden"); };

  const excessSel = el("select", { id: "pl-excess" },
    el("option", { value: "NEEDS_REVISION" }, "NEEDS_REVISION (strict — reject excess requests)"),
    el("option", { value: "PARTIAL_APPROVAL" }, "PARTIAL_APPROVAL (drop unnecessary fields)"));

  const dirtyBanner = el("div", { class: "note is-hidden", id: "pl-dirty" },
    "Unsaved changes — saving creates a new minor policy version and logs to the audit chain.");

  const saveBtn = el("button", { class: "btn accent", id: "pl-save" }, "Save as new version");
  const form = el("div", { class: "card" },
    el("h2", {}, "Policy editor"),
    el("p", { class: "muted" }, "Select any policy from the table above to edit, or configure fields below. Minor version increments automatically; previous versions remain preserved."),
    errBox,
    el("div", { class: "row" },
      input("Document type", "pl-doc", { placeholder: "academic_document" }),
      input("Purpose", "pl-purpose", { placeholder: "qualification_verification" })),
    el("div", { class: "row" },
      input("Required fields (comma-separated)", "pl-req"),
      input("Optional fields (comma-separated)", "pl-opt")),
    el("div", { class: "row" },
      input("Prohibited fields — never disclosed", "pl-proh"),
      input("Predicate-only fields — threshold only", "pl-pred")),
    el("div", { class: "row" },
      input("Permitted receiver categories", "pl-roles", { placeholder: "recruiter, educational_institution" }),
      el("div", {}, el("label", { for: "pl-excess" }, "Behavior on unnecessary fields"), excessSel)),
    dirtyBanner,
    el("div", { style: "display:flex;gap:8px;flex-wrap:wrap" },
      saveBtn,
      el("button", {
        class: "btn secondary",
        onclick: () => {
          clearErr();
          if (form._loaded) {
            const vals = JSON.parse(form._loaded);
            ["pl-doc", "pl-purpose", "pl-req", "pl-opt", "pl-proh", "pl-pred", "pl-roles", "pl-excess"]
              .forEach((id, i) => { document.getElementById(id).value = vals[i]; });
            dirtyBanner.classList.add("is-hidden");
          } else {
            render();
          }
          toast("Changes discarded — saved policy unchanged", "ok");
        }
      }, "Discard changes")));

  saveBtn.onclick = withBusy(saveBtn, "Saving version…", guard(async () => {
    clearErr();
    const r = await api("/api/admin/policies", {
      method: "PUT", token: t, body: {
        document_type: val("pl-doc"), purpose: val("pl-purpose"),
        required: list("pl-req"), optional: list("pl-opt"),
        prohibited: list("pl-proh"), predicate_only: list("pl-pred"),
        roles: list("pl-roles"), on_excess: val("pl-excess")
      }
    });
    toast("Policy saved as v" + r.version, "ok");
    render();
  }, showErr));

  const fill = p => {
    clearErr();
    document.getElementById("pl-doc").value = p.document_type;
    document.getElementById("pl-purpose").value = p.purpose;
    document.getElementById("pl-req").value = csv(p.required);
    document.getElementById("pl-opt").value = csv(p.optional);
    document.getElementById("pl-proh").value = csv(p.prohibited);
    document.getElementById("pl-pred").value = csv(p.predicate_only);
    document.getElementById("pl-roles").value = csv(p.roles);
    document.getElementById("pl-excess").value = p.on_excess;
    form._loaded = JSON.stringify([p.document_type, p.purpose, csv(p.required), csv(p.optional),
      csv(p.prohibited), csv(p.predicate_only), csv(p.roles), p.on_excess]);
    dirtyBanner.classList.add("is-hidden");
  };

  const checkDirty = () => {
    const now = JSON.stringify(["pl-doc", "pl-purpose", "pl-req", "pl-opt", "pl-proh", "pl-pred", "pl-roles", "pl-excess"].map(id => val(id)));
    const dirty = form._loaded !== undefined && now !== form._loaded;
    dirtyBanner.classList.toggle("is-hidden", !dirty);
  };
  form.addEventListener("input", checkDirty);
  form.addEventListener("change", checkDirty);

  const table = el("div", { class: "card" },
    el("h2", {}, "Active disclosure policies"),
    el("p", { class: "muted" }, "Policies define field necessity per (document type × purpose × receiver role). Required fields must appear; predicate-only fields refuse raw numbers."),
    el("div", { class: "vt-table-wrap" },
      el("table", { class: "vt-table" },
        el("tr", {}, ...["Document", "Purpose", "Version", "Required", "Optional", "Predicate-only", "Roles", ""].map(h => el("th", {}, h))),
        ...pols.map(p => el("tr", {},
          el("td", { "data-label": "Document" }, p.document_type),
          el("td", { "data-label": "Purpose" }, p.purpose.replaceAll("_", " ")),
          el("td", { "data-label": "Version" }, badge("v" + p.version, "accent")),
          el("td", { "data-label": "Required" }, csv(p.required)),
          el("td", { "data-label": "Optional" }, csv(p.optional) || "—"),
          el("td", { "data-label": "Predicate-only" }, csv(p.predicate_only) || "—"),
          el("td", { "data-label": "Roles" }, csv(p.roles)),
          el("td", { "data-label": "Edit", "data-action": "true" },
            el("button", {
              class: "btn secondary sm",
              onclick: () => {
                fill(p);
                const target = document.getElementById("pl-doc");
                if (target && target.scrollIntoView) target.scrollIntoView({ behavior: "smooth", block: "center" });
              }
            }, "Edit")))))));

  const histOut = el("div", { id: "pl-hist-out" });
  const histSel = el("select", { id: "pl-hist-sel" },
    ...pols.map(p => el("option", { value: p.document_type + "|" + p.purpose }, p.document_type + " — " + p.purpose.replaceAll("_", " "))));
  const loadHistBtn = el("button", { class: "btn secondary" }, "Load version history");
  loadHistBtn.onclick = withBusy(loadHistBtn, "Loading…", guard(async () => {
    const [dt, pu] = val("pl-hist-sel").split("|");
    const h = await api("/api/admin/policies/history?document_type=" + encodeURIComponent(dt) + "&purpose=" + encodeURIComponent(pu), { token: t });
    histOut.replaceChildren(
      h.length
        ? el("div", { class: "vt-table-wrap" },
            el("table", { class: "vt-table" },
              el("tr", {}, ...["Version", "Changed", "By", "Required", "Optional", "Predicate-only", "On excess"].map(x => el("th", {}, x))),
              ...h.slice().reverse().map(v => el("tr", {},
                el("td", { "data-label": "Version" }, badge("v" + v.version, "accent")),
                el("td", { class: "muted", "data-label": "Changed" }, fmtTime(v.changed_at)),
                el("td", { "data-label": "By" }, v.changed_by || "—"),
                el("td", { "data-label": "Required" }, csv(v.required)),
                el("td", { "data-label": "Optional" }, csv(v.optional) || "—"),
                el("td", { "data-label": "Predicate-only" }, csv(v.predicate_only) || "—"),
                el("td", { "data-label": "On excess" }, v.on_excess)))))
        : emptyState("No historical edits saved", "Only the default baseline exists for this policy so far. Saving an edit in the editor above creates v1.2+.", iconDoc(20)));
  }));

  const historyCard = el("div", { class: "card" },
    el("h2", {}, "Policy version history"),
    el("p", { class: "muted" }, "Every saved update retains a full snapshot with editor identity and timestamp."),
    el("div", { class: "row", style: "align-items:end" },
      el("div", {}, el("label", { for: "pl-hist-sel" }, "Select policy"), histSel),
      el("div", {}, loadHistBtn)),
    histOut);

  return el("div", { class: "vt-workspace" }, table, form, historyCard);
}

async function adminTrustView(t) {
  const err = el("div", { class: "note bad is-hidden", id: "is-err" });
  const validKey = hex => /^[0-9a-fA-F]{64}$/.test(hex || "");
  const validId = id => /^[a-z0-9][a-z0-9_.-]{2,39}$/.test(id || "");

  let issuers = [];
  try {
    const info = await api("/api/public-info");
    issuers = info.issuers || [];
  } catch { issuers = []; }

  const keyHint = el("div", { class: "vt-field-hint" }, "0 / 64 hex characters");
  const keyWrap = input("Ed25519 public key (64 hex chars)", "is-key", {
    placeholder: "64-character hex public key",
    oninput: e => { keyHint.textContent = `${e.target.value.trim().length} / 64 hex characters`; }
  });

  const regIssuerBtn = el("button", { class: "btn accent" }, "Register trusted issuer");
  regIssuerBtn.onclick = withBusy(regIssuerBtn, "Registering…", guard(async () => {
    const id = val("is-id");
    const key = val("is-key");
    if (!validId(id)) { err.textContent = "Issuer ID must be 3–40 chars: a-z, 0-9, _ . - starting with letter or digit."; err.classList.remove("is-hidden"); return; }
    if (!validKey(key)) { err.textContent = "Public key must be exactly 64 hex characters (32-byte Ed25519 key)."; err.classList.remove("is-hidden"); return; }
    err.classList.add("is-hidden");
    await api("/api/admin/issuers", { method: "POST", token: t, body: { issuer_id: id, public_key_hex: key } });
    toast("Issuer '" + id + "' registered", "ok");
    render();
  }));

  const registerCard = el("div", { class: "card" },
    el("h2", {}, "Register trusted issuer"),
    el("p", { class: "muted" }, "Register an institution's Ed25519 public key so signed credentials from it verify automatically. Never enter a private key."),
    el("div", { class: "row" },
      input("Issuer ID (3–40 chars)", "is-id", { placeholder: "vtu" }),
      el("div", {}, keyWrap, keyHint)),
    err,
    regIssuerBtn);

  const issuerListCard = el("div", { class: "card" },
    el("h2", {}, "Registered issuer trust anchors"),
    el("p", { class: "muted" }, "Deactivating an issuer blocks future uploads against its key; previously verified credentials retain their status. Deactivation is permanent from this UI."),
    issuers.length
      ? el("div", { class: "vt-table-wrap" },
          el("table", { class: "vt-table" },
            el("tr", {}, ...["Issuer ID", "Ed25519 public key", "Status", ""].map(h => el("th", {}, h))),
            ...issuers.map(i => el("tr", {},
              el("td", { "data-label": "Issuer" }, el("strong", {}, i.issuer_id)),
              el("td", { class: "mono muted", "data-label": "Public key" },
                (i.public_key || "").slice(0, 28) + "… ",
                el("button", { type: "button", class: "btn secondary sm", onclick: () => copyText(i.public_key, "Public key copied") }, "Copy")),
              el("td", { "data-label": "Status" }, badge(i.active ? "active" : "inactive", i.active ? "ok" : "bad")),
              el("td", { "data-label": "Action", "data-action": "true" },
                i.active
                  ? el("button", {
                      class: "btn danger sm",
                      onclick: () => confirmAction("Deactivate issuer",
                        `Deactivate issuer ${i.issuer_id}? New credentials signed by this key will be rejected.`,
                        "Deactivate issuer",
                        guard(async () => {
                          await api("/api/admin/issuers/" + encodeURIComponent(i.issuer_id) + "/deactivate", { method: "POST", token: t });
                          toast("Issuer deactivated", "ok");
                          render();
                        }))
                    }, "Deactivate")
                  : el("span", { class: "muted" }, "Inactive"))))))
      : emptyState("No issuers registered", "Add an institution's Ed25519 public key above.", iconShield(20)));

  const recBtn = el("button", { class: "btn accent" }, "Load issuer records");
  recBtn.onclick = withBusy(recBtn, "Uploading records…", guard(async () => {
    let recs;
    try { recs = JSON.parse(val("lr-json")); } catch { throw new Error("Records must be valid JSON."); }
    if (!Array.isArray(recs)) throw new Error("Records must be a JSON array.");
    await api("/api/admin/issuer-records", { method: "POST", token: t, body: { issuer_id: val("lr-id"), records: recs } });
    toast(`Loaded ${recs.length} issuer records`, "ok");
    render();
  }));

  const hashBtn = el("button", { class: "btn secondary" }, "Add trusted hash");
  hashBtn.onclick = withBusy(hashBtn, "Saving hash…", guard(async () => {
    const h = val("th-hash");
    if (!/^[0-9a-fA-F]{64}$/.test(h)) throw new Error("SHA-256 hash must be exactly 64 hex characters.");
    await api("/api/admin/trusted-hashes", { method: "POST", token: t, body: { sha256: h } });
    toast("Trusted reference hash added", "ok");
  }));

  const legacyCard = el("div", { class: "card" },
    el("h2", {}, "Legacy verification records & reference hashes"),
    el("p", { class: "muted" }, "Authoritative records allow OCR scans to achieve ISSUER_VERIFIED; reference SHA-256 hashes allow exact files to achieve INTEGRITY_CHECKED."),
    el("div", { class: "row" }, input("Issuer ID for records", "lr-id", { placeholder: "vtu" })),
    el("label", { for: "lr-json" }, "Issuer records (JSON array)"),
    el("textarea", { id: "lr-json", rows: "3", placeholder: '[{"registration_number": "2K21CS001", "student_name": "Asha Rao", "degree": "B.E. Computer Science", "university": "VTU"}]' }),
    recBtn,
    el("div", { class: "row", style: "margin-top:8px" }, input("Trusted document SHA-256 hash (64 hex)", "th-hash", { placeholder: "64-char SHA-256 digest" })),
    hashBtn);

  const revokeCard = el("div", { class: "card" },
    el("h2", {}, "Revoke a credential"),
    el("p", { class: "muted" }, "Marks a credential ID (jti) as revoked. Subsequent sharing and receiver fetches fail immediately."),
    el("div", { class: "row" }, input("Credential ID (jti)", "rv-id", { placeholder: "e.g. cred-demo-asha" })),
    el("button", {
      class: "btn danger",
      onclick: () => {
        const id = val("rv-id");
        if (!id) { toast("Enter a credential ID first", "bad"); return; }
        confirmAction("Revoke credential",
          `Revoke credential ${id}? Documents backed by this credential will immediately become non-shareable.`,
          "Revoke credential",
          guard(async () => {
            await api("/api/admin/credentials/" + encodeURIComponent(id) + "/revoke", { method: "POST", token: t });
            toast("Credential revoked", "ok");
          }));
      }
    }, "Revoke credential"));

  const iuOut = el("div", { id: "iu-out" });
  const iuBtn = el("button", { class: "btn accent" }, "Create Campus Issuer account");
  iuBtn.onclick = withBusy(iuBtn, "Creating issuer…", guard(async () => {
    const r = await api("/api/admin/issuer-users", {
      method: "POST", token: t,
      body: { user_id: val("iu-uid"), password: document.getElementById("iu-pw").value, issuer_id: val("iu-iid") }
    });
    toast("Campus Issuer '" + r.user_id + "' created", "ok");
    iuOut.replaceChildren(el("div", { class: "vt-secret-box" },
      el("strong", {}, "Issuer TOTP Secret (shown once): "),
      el("span", { class: "mono" }, r.totp_secret_base32),
      el("button", { type: "button", class: "btn secondary sm", onclick: () => copyText(r.totp_secret_base32, "TOTP secret copied") }, "Copy")));
  }));

  const issuerUserCard = el("div", { class: "card" },
    el("h2", {}, "Create Campus Issuer login (Door 1)"),
    el("p", { class: "muted" }, "Creates an authenticated Campus Issuer account with a server-side sealed Ed25519 signing key. Private keys never enter the browser."),
    el("div", { class: "row" },
      input("Issuer User ID", "iu-uid", { placeholder: "e.g. registrar1" }),
      input("Institution Issuer ID", "iu-iid", { placeholder: "e.g. vtu" }),
      passwordInput("Password (10+ chars)", "iu-pw", { placeholder: "Minimum 10 characters" })),
    iuBtn,
    iuOut);

  return el("div", { class: "vt-workspace" }, issuerUserCard, registerCard, issuerListCard, legacyCard, revokeCard);
}

async function adminAuditView(t) {
  const verifyOut = el("div", { id: "audit-verify-out" });
  const eventsOut = el("div", { id: "audit-out" });

  const verifyBtn = el("button", { class: "btn accent" }, "Verify hash chain");
  const runVerify = withBusy(verifyBtn, "Verifying chain…", guard(async () => {
    const body = {};
    const eh = val("audit-head");
    const elen = val("audit-len");
    if (eh) body.expected_head = eh;
    if (elen) body.expected_length = parseInt(elen, 10);
    const r = await api("/api/admin/audit/verify", { method: "POST", token: t, body });
    verifyOut.replaceChildren(
      r.valid
        ? el("div", { class: "note ok" },
            el("strong", {}, `Chain intact: ${r.length} events verified. `),
            "Head hash: ",
            el("span", { class: "mono" }, r.head_hash),
            " ",
            el("button", { type: "button", class: "btn secondary sm", onclick: () => copyText(r.head_hash, "Head hash copied") }, "Copy head"))
        : el("div", { class: "note bad" },
            el("strong", {}, `TAMPERING OR MISMATCH DETECTED`),
            ` (event ${r.first_bad_event_id ?? "anchor"}): ${r.reason}`));
  }));
  verifyBtn.onclick = runVerify;

  const loadEvents = guard(async () => {
    const reqFilter = val("audit-req-filter");
    const url = reqFilter ? "/api/admin/audit?request_id=" + encodeURIComponent(reqFilter) : "/api/admin/audit";
    const ev = await api(url, { token: t });
    eventsOut.replaceChildren(
      ev.length
        ? el("div", { class: "vt-table-wrap" },
            el("table", { class: "vt-table" },
              el("tr", {}, ...["#", "Time", "Actor", "Action", "Request ID", "Details"].map(h => el("th", {}, h))),
              ...ev.slice(-50).reverse().map(e => el("tr", {},
                el("td", { class: "mono muted vt-col-nowrap", "data-label": "#" }, "#" + e.event_id),
                el("td", { class: "muted vt-col-nowrap", "data-label": "Time" }, fmtTime(e.timestamp)),
                el("td", { class: "vt-col-nowrap", "data-label": "Actor" }, e.actor_id),
                el("td", { "data-label": "Action" }, badge(e.action, statusKind(e.action))),
                el("td", { class: "mono vt-col-nowrap", "data-label": "Request" }, e.request_id || "—"),
                el("td", { class: "mono muted vt-col-details", "data-label": "Details" }, Object.keys(e.details || {}).length ? JSON.stringify(e.details) : "—")))))
        : emptyState("No audit events found", "No entries match this filter.", iconCheck(20)));
  });

  const refreshBtn = el("button", { class: "btn secondary" }, "Load / filter events");
  refreshBtn.onclick = withBusy(refreshBtn, "Loading…", loadEvents);

  const verifyCard = el("div", { class: "card" },
    el("h2", {}, "Audit hash chain verification"),
    el("p", { class: "muted" }, "VeriTrust chains every event via SHA-256. A valid check proves internal consistency; compare against an external head hash anchor to detect truncation."),
    el("div", { class: "row" },
      input("Optional anchor head hash (64 hex)", "audit-head", { placeholder: "Leave blank to verify internal chain" }),
      input("Optional anchor length", "audit-len", { type: "number", min: "0", placeholder: "Leave blank" })),
    verifyBtn,
    verifyOut);

  const explorerCard = el("div", { class: "card" },
    el("div", { class: "vt-card-head" }, el("h2", {}, "Audit event log")),
    el("div", { class: "vt-toolbar" },
      el("input", { class: "vt-search-input", id: "audit-req-filter", placeholder: "Filter by request_id (e.g. rq-…)" }),
      refreshBtn),
    eventsOut);

  // Auto-load initial events cleanly
  setTimeout(() => { if (document.getElementById("audit-out")) loadEvents(); }, 0);

  return el("div", { class: "vt-workspace" }, verifyCard, explorerCard);
}

function adminTraceView(t) {
  const out = el("div", { id: "trace-out" });
  const fileLabel = el("span", { class: "vt-dropzone-name" }, "No PDF selected");
  const fileInp = el("input", {
    type: "file", id: "leak-file", accept: ".pdf",
    onchange: e => {
      const f = e.target.files[0];
      fileLabel.textContent = f ? `${f.name} (${Math.round(f.size / 1024)} KB)` : "No PDF selected";
    }
  });
  const btn = el("button", { class: "btn accent" }, "Run forensic watermark trace");
  btn.onclick = withBusy(btn, "Tracing watermark…", guard(async () => {
    const f = fileInp.files[0];
    if (!f) throw new Error("Choose a disclosure PDF file first.");
    if (!/\.pdf$/i.test(f.name)) throw new Error("Only PDF files can be traced.");
    const fd = new FormData();
    fd.append("file", f);
    const r = await api("/api/admin/trace", { method: "POST", token: t, form: fd });
    out.replaceChildren(
      r.found
        ? el("div", { class: "note bad" },
            el("strong", {}, "Forensic watermark matched! Leak attributed to receipt #" + r.receipt_number),
            el("div", { class: "vt-trace-grid" },
              el("div", { class: "vt-trace-cell" }, el("p", { class: "vt-label" }, "Receipt #"), el("div", { class: "mono" }, String(r.receipt_number))),
              el("div", { class: "vt-trace-cell" }, el("p", { class: "vt-label" }, "Request ID"), el("div", { class: "mono" }, r.request_id)),
              el("div", { class: "vt-trace-cell" }, el("p", { class: "vt-label" }, "Receiver ID"), el("div", { class: "mono" }, r.receiver_id)),
              el("div", { class: "vt-trace-cell" }, el("p", { class: "vt-label" }, "Student ID"), el("div", { class: "mono" }, r.student_id))))
        : el("div", { class: "note info" }, el("strong", {}, "Inconclusive — no watermark recovered. "), r.note || ""));
  }));

  return el("div", { class: "card" },
    el("h2", {}, "Trace a leaked disclosure PDF"),
    el("p", { class: "muted" }, "Upload a suspected leaked disclosure PDF. VeriTrust extracts the invisible per-receipt watermark and attributes it to the exact receipt, request, and receiver. Cropping, resizing, or screenshots can destroy the watermark, so an inconclusive trace is never proof of origin."),
    el("label", { class: "vt-dropzone" },
      iconDoc(24),
      el("strong", {}, "Click or drop leaked disclosure PDF"),
      fileLabel,
      fileInp),
    btn,
    out);
}

// ------------------------------------------------------------ Receivers Info --
function receiverView() {
  return el("div", { class: "vt-workspace" },
    el("div", { class: "vt-welcome glass" },
      el("div", {},
        el("p", { class: "vt-label" }, "Separate local gateway"),
        el("h1", {}, "For receiving organisations"),
        el("p", {}, "Receiver private keys never enter the central server. Organisations run a dedicated local portal or integrate directly using the Python SDK.")),
      el("div", { class: "vt-welcome-actions" },
        el("a", { class: "btn accent", href: "http://127.0.0.1:5001", target: "_blank", rel: "noopener noreferrer" }, "Open local Receiver Portal (:5001) ↗"))),
    el("div", { class: "vt-guide-grid" },
      el("div", { class: "card" },
        el("h2", {}, "Python SDK workflow"),
        el("p", { class: "muted" }, "Every call is signed with the receiver's Ed25519 key; disclosures return X25519-sealed and verified locally."),
        el("pre", {},
          "from receiver_client import ReceiverClient, HttpTransport\n" +
          "c = ReceiverClient('acme', HttpTransport('http://127.0.0.1:5000'))\n" +
          "c.register('Acme Recruiters', 'recruiter')\n" +
          "r = c.request('asha', 'doc-000001', 'academic_document',\n" +
          "              'qualification_verification',\n" +
          "              ['student_name', 'degree', 'university', 'graduation_year'])\n" +
          "c.status(r['request_id'])\n" +
          "result = c.fetch(r['request_id'])")),
      el("div", { class: "card" },
        el("h2", {}, "What receivers verify locally"),
        el("div", { class: "vt-detail-list" },
          el("div", { class: "vt-detail-row" }, el("span", {}, "Receipt signature"), badge("Ed25519 Platform Key", "ok")),
          el("div", { class: "vt-detail-row" }, el("span", {}, "Issuer claims"), badge("Institution Public Key", "ok")),
          el("div", { class: "vt-detail-row" }, el("span", {}, "ZK range proofs"), badge("Pedersen + OR-Proof", "privacy")),
          el("div", { class: "vt-detail-row" }, el("span", {}, "Disclosure envelope"), badge("X25519 + AES-GCM", "accent"))),
        el("div", { class: "note privacy" }, "A disclosure never contains fields the policy excluded or the student unchecked. Each copy carries a traceable receipt watermark."))));
}

// -------------------------------------------------- Campus Issuer (Door 1) --
function issuerAuthView() {
  const errBox = el("div", { class: "note bad is-hidden" });
  const showErr = msg => { errBox.textContent = msg; errBox.classList.remove("is-hidden"); };
  const btn = el("button", { type: "submit", class: "btn accent" }, "Sign in as Campus Issuer");
  const form = el("form", {
    onsubmit: async e => {
      e.preventDefault();
      errBox.classList.add("is-hidden");
      const uid = val("is-auth-id");
      const pw = document.getElementById("is-auth-pw").value;
      const otp = val("is-auth-otp");
      if (!uid || !pw || otp.length !== 6) {
        showErr("Enter your Issuer User ID, password, and 6-digit authenticator code.");
        return;
      }
      await withBusy(btn, "Signing in…", guard(async () => {
        const r = await api("/api/issuer/login", { method: "POST", body: { user_id: uid, password: pw, otp } });
        state.issuer = { id: uid, issuer_id: r.issuer_id, token: r.session_token };
        state.issuerSub = "credentials";
        toast("Campus Issuer session active", "ok");
        render();
      }, showErr))();
    }
  },
  input("Issuer User ID", "is-auth-id", { placeholder: "registrar1" }),
  passwordInput("Password", "is-auth-pw", { placeholder: "Password" }),
  input("6-digit authenticator code", "is-auth-otp", { class: "vt-otp-input", inputmode: "numeric", maxlength: "6", placeholder: "000000" }),
  btn);

  return el("div", { class: "vt-auth" },
    el("div", { class: "vt-auth-head" },
      triadSeal(44),
      el("p", { class: "vt-label" }, "Door 1 · Campus Issuer"),
      el("h1", {}, "Campus Issuer sign in"),
      el("p", {}, "Issue and correct Ed25519-signed student credentials. Signing keys stay on the server.")),
    el("div", { class: "vt-auth-card glass-strong" }, errBox, form));
}

async function issuerHome() {
  const t = state.issuer.token;
  const creds = await api("/api/issuer/credentials", { token: t });

  const issueErr = el("div", { class: "note bad is-hidden" });
  const issueBtn = el("button", { class: "btn accent" }, "Sign & issue credential");
  issueBtn.onclick = withBusy(issueBtn, "Signing with Ed25519…", guard(async () => {
    issueErr.classList.add("is-hidden");
    const claims = {
      student_name: val("ic-name"),
      registration_number: val("ic-reg"),
      degree: val("ic-deg"),
      university: val("ic-uni"),
      graduation_year: parseInt(val("ic-yr"), 10),
      percentage: parseFloat(val("ic-pct")),
      cgpa: parseFloat(val("ic-cgpa"))
    };
    const r = await api("/api/issuer/credentials", {
      method: "POST", token: t,
      body: { student_id: val("ic-sid"), document_type: val("ic-dtype"), claims }
    });
    toast("Issued signed credential " + r.id, "ok");
    render();
  }, m => { issueErr.textContent = m; issueErr.classList.remove("is-hidden"); }));

  const issueCard = el("div", { class: "card" },
    el("div", { class: "vt-card-head" },
      el("div", {},
        el("p", { class: "vt-label" }, "Door 1 · Campus Issuer (" + state.issuer.issuer_id + ")"),
        el("h2", {}, "Issue digitally signed student credential")),
      badge("Server-side Ed25519 + ZK", "ok")),
    issueErr,
    el("div", { class: "row" },
      input("Student ID", "ic-sid", { placeholder: "asha" }),
      el("div", {},
        el("label", { for: "ic-dtype" }, "Document type"),
        el("select", { id: "ic-dtype" },
          el("option", { value: "academic_document" }, "academic_document"),
          el("option", { value: "student_id_card" }, "student_id_card"))),
      input("Student full name", "ic-name", { placeholder: "Asha Rao" })),
    el("div", { class: "row" },
      input("Registration / USN", "ic-reg", { placeholder: "2K21CS001" }),
      input("Degree", "ic-deg", { placeholder: "B.E. Computer Science" }),
      input("University / College", "ic-uni", { placeholder: "VTU" })),
    el("div", { class: "row" },
      input("Graduation year", "ic-yr", { type: "number", value: "2025" }),
      input("Percentage", "ic-pct", { type: "number", step: "0.1", value: "82.5" }),
      input("CGPA", "ic-cgpa", { type: "number", step: "0.01", value: "8.6" })),
    issueBtn);

  const openCorrectModal = d => {
    const vals = d.values || {};
    const body = el("div", { style: "display:flex;flex-direction:column;gap:10px" },
      el("p", { class: "muted" }, `Issuing a corrected replacement marks ${d.id} as SUPERSEDED and blocks it from new disclosures.`),
      input("Student name", "cor-name", { value: vals.student_name || "" }),
      input("Degree", "cor-deg", { value: vals.degree || "" }),
      input("Percentage", "cor-pct", { type: "number", step: "0.1", value: String(vals.percentage ?? "") }),
      input("CGPA", "cor-cgpa", { type: "number", step: "0.01", value: String(vals.cgpa ?? "") }),
      input("Correction reason", "cor-reason", { value: "Grade correction" }),
      el("button", {
        class: "btn accent",
        onclick: guard(async () => {
          const updated = {
            ...vals,
            student_name: val("cor-name"),
            degree: val("cor-deg"),
            percentage: parseFloat(val("cor-pct")),
            cgpa: parseFloat(val("cor-cgpa"))
          };
          const out = await api(`/api/issuer/credentials/${encodeURIComponent(d.id)}/correct`, {
            method: "POST", token: t, body: { claims: updated, reason: val("cor-reason") }
          });
          vtCloseModal();
          toast("Replacement issued: " + out.id + " (old marked superseded)", "ok");
          render();
        })
      }, "Issue replacement & supersede old"));
    vtOpenModal("Correct credential · " + d.id, body);
  };

  const listCard = el("div", { class: "card" },
    el("h2", {}, "Issued credential registry"),
    creds.length
      ? el("div", { class: "vt-table-wrap" },
          el("table", { class: "vt-table" },
            el("tr", {}, ...["Doc ID", "Student", "Version", "Status", "Claims", "Action"].map(h => el("th", {}, h))),
            ...creds.map(d => el("tr", {},
              el("td", { class: "mono" }, d.id),
              el("td", {}, d.student_id),
              el("td", {}, badge("v" + (d.version || 1), "accent")),
              el("td", {}, d.superseded ? badge("Superseded", "bad") : badge("Current", "ok")),
              el("td", { class: "mono muted" }, (d.raw_names || []).join(", ")),
              el("td", {}, d.superseded
                ? el("span", { class: "muted" }, "Replaced by " + (d.superseded_by || "—"))
                : el("button", { class: "btn secondary sm", onclick: () => openCorrectModal(d) }, "Correct / Replace"))))))
      : emptyState("No credentials issued yet", "Issue your first signed student credential above.", iconDoc(20)));

  return [el("div", { class: "vt-workspace" }, issueCard, listCard)];
}

// ------------------------------------------ Door 2: Organisation Workspace --
function orgAuthView() {
  const errBox = el("div", { class: "note bad is-hidden" });
  const outBox = el("div", {});
  const showErr = msg => { errBox.textContent = msg; errBox.classList.remove("is-hidden"); };
  const clearErr = () => { errBox.textContent = ""; errBox.classList.add("is-hidden"); };

  const modeTabs = el("div", { class: "vt-seg vt-auth-tabs" },
    el("button", { type: "button", class: "vt-seg-btn" + (state.orgAuthMode === "signin" ? " active" : ""), onclick: () => { state.orgAuthMode = "signin"; render(); } }, "Sign in"),
    el("button", { type: "button", class: "vt-seg-btn" + (state.orgAuthMode === "register" ? " active" : ""), onclick: () => { state.orgAuthMode = "register"; render(); } }, "Register organisation"));

  const signInBtn = el("button", { type: "submit", class: "btn accent" }, "Sign in to Door 2 (Organisation)");
  const signInForm = el("form", {
    onsubmit: async e => {
      e.preventDefault();
      clearErr();
      const uid = val("org-li-id");
      const pw = document.getElementById("org-li-pw").value;
      const otp = val("org-li-otp");
      if (!uid || !pw || otp.length !== 6) {
        showErr("Enter User ID, password, and 6-digit authenticator code.");
        return;
      }
      await withBusy(signInBtn, "Signing in…", guard(async () => {
        const r = await api("/api/org/login", { method: "POST", body: { user_id: uid, password: pw, otp } });
        state.org = { id: uid, receiver_id: r.receiver_id, org_role: r.org_role, org_name: r.org_name, token: r.session_token };
        state.orgSub = "overview";
        toast("Signed in to " + r.org_name + " (" + r.org_role + ")", "ok");
        render();
      }, showErr))();
    }
  },
  input("Organisation User ID", "org-li-id", { placeholder: "acme-owner" }),
  passwordInput("Password", "org-li-pw", { placeholder: "Password" }),
  input("6-digit authenticator code", "org-li-otp", { class: "vt-otp-input", inputmode: "numeric", maxlength: "6", placeholder: "000000" }),
  signInBtn);

  const catSel = el("select", { id: "org-rg-cat" },
    el("option", { value: "recruiter" }, "Company / Employer (recruiter)"),
    el("option", { value: "scholarship_provider" }, "Scholarship Trust (scholarship_provider)"),
    el("option", { value: "educational_institution" }, "College / University (educational_institution)"),
    el("option", { value: "bank_financial_institution" }, "Bank / Financial Institution"),
    el("option", { value: "other_institution" }, "Other Institution"));

  const regBtn = el("button", { type: "submit", class: "btn accent" }, "Register organisation & owner");
  const regForm = el("form", {
    onsubmit: async e => {
      e.preventDefault();
      clearErr();
      await withBusy(regBtn, "Registering…", guard(async () => {
        const r = await api("/api/org/register", {
          method: "POST",
          body: {
            receiver_id: val("org-rg-rid"),
            org_name: val("org-rg-name"),
            category: val("org-rg-cat"),
            owner_id: val("org-rg-oid"),
            owner_password: document.getElementById("org-rg-pw").value
          }
        });
        toast("Organisation registered — pending Campus Admin approval", "ok");
        outBox.replaceChildren(el("div", { class: "vt-secret-box" },
          el("strong", {}, "Owner TOTP Secret (shown once): "),
          el("span", { class: "mono" }, r.totp_secret_base32),
          el("button", { type: "button", class: "btn secondary sm", onclick: () => copyText(r.totp_secret_base32, "TOTP secret copied") }, "Copy")));
      }, showErr))();
    }
  },
  input("Organisation ID (slug)", "org-rg-rid", { placeholder: "e.g. zenith-bank" }),
  input("Organisation Name", "org-rg-name", { placeholder: "e.g. Zenith Student Loans" }),
  el("div", {}, el("label", { for: "org-rg-cat" }, "Category"), catSel),
  input("Owner User ID", "org-rg-oid", { placeholder: "e.g. zenith-owner" }),
  passwordInput("Owner Password (10+ chars)", "org-rg-pw", { placeholder: "Minimum 10 characters" }),
  regBtn,
  outBox);

  return el("div", { class: "vt-auth" },
    el("div", { class: "vt-auth-head" },
      triadSeal(44),
      el("p", { class: "vt-label" }, "Door 2 · Organisation Side (I Receive)"),
      el("h1", {}, state.orgAuthMode === "signin" ? "Organisation sign in" : "Register external organisation"),
      el("p", {}, "Companies, colleges, banks, scholarship trusts & institutions. Campus Admin approval required before requesting.")),
    el("div", { class: "vt-auth-card glass-strong" },
      modeTabs,
      errBox,
      state.orgAuthMode === "signin" ? signInForm : regForm));
}

async function orgHome() {
  const t = state.org.token;
  const profile = await api("/api/org/profile", { token: t });
  const isOwner = profile.org_role === "owner";
  const canRequest = profile.org_role === "owner" || profile.org_role === "requester";
  const isApproved = profile.status === "APPROVED";

  const head = el("div", { class: "vt-welcome glass" },
    el("div", {},
      el("p", { class: "vt-label" }, `Door 2 · ${profile.category.replaceAll("_", " ")} · Role: ${profile.org_role}`),
      el("h1", {}, profile.org_name),
      el("p", {}, isApproved
        ? "Approved by Campus Admin. You can view applications submitted to your openings and verify disclosed packages."
        : `Organisation status is ${profile.status}. Protected receiving actions are blocked until approved by Campus Admin.`)),
    el("div", { style: "display:flex;gap:8px;align-items:center" },
      badge(profile.status, statusKind(profile.status)),
      badge(profile.org_role, "accent")));

  if (!isApproved) {
    return [el("div", { class: "vt-workspace" }, head,
      el("div", { class: "note bad" }, `Organisation is currently ${profile.status}. Contact the Campus Admin to approve or reactivate your organisation.`))];
  }

  const [openings, apps, reqs] = await Promise.all([
    api("/api/org/openings", { token: t }),
    api("/api/org/applications", { token: t }),
    api("/api/org/requests", { token: t })
  ]);

  const trustOut = el("div", { id: "org-trust-out" });
  const renderTrustModalOrBox = res => {
    const tr = res.trust_report;
    const trustStateKind = s => (s === "PASSED" ? "ok" : s === "FAILED" ? "bad" : s === "INCONCLUSIVE" ? "warn" : "");
    trustOut.replaceChildren(el("div", { class: "card glass" },
      el("div", { class: "vt-card-head" },
        el("h2", {}, "Four-state Trust Report · " + res.request_id),
        badge(tr.overall_status, trustStateKind(tr.overall_status))),
      el("p", { class: "muted" }, tr.summary),
      el("h3", {}, "Permitted disclosed claims"),
      el("div", { class: "vt-table-wrap" },
        el("table", { class: "vt-table" },
          el("tr", {}, el("th", {}, "Field"), el("th", {}, "Value"), el("th", {}, "Trust label")),
          ...Object.entries(res.claims || {}).map(([k, c]) => el("tr", {},
            el("td", { class: "mono" }, k),
            el("td", {}, el("strong", {}, String(c.value))),
            el("td", {}, badge(trustLabelText(c.trust), statusKind(c.trust))))))),
      el("h3", {}, "Per-check verification ledger"),
      el("div", { class: "vt-table-wrap" },
        el("table", { class: "vt-table" },
          el("tr", {}, el("th", {}, "Check"), el("th", {}, "Result"), el("th", {}, "Explanation"), el("th", {}, "Evidence")),
          ...(tr.checks || []).map(c => el("tr", {},
            el("td", {}, el("strong", {}, c.check_name)),
            el("td", {}, badge(c.result, trustStateKind(c.result))),
            el("td", { class: "muted" }, c.explanation),
            el("td", { class: "mono muted" }, c.evidence_reference || "—")))))));
  };

  const parts = [head];

  if (isOwner) {
    const createBtn = el("button", { class: "btn accent" }, "Create opening");
    createBtn.onclick = withBusy(createBtn, "Creating…", guard(async () => {
      const r = await api("/api/org/openings", {
        method: "POST", token: t,
        body: {
          title: val("op-title"),
          document_type: val("op-dtype"),
          purpose: val("op-purpose"),
          requested_fields: val("op-fields").split(",").map(x => x.trim()).filter(Boolean)
        }
      });
      toast("Opening created: " + r.opening_code, "ok");
      render();
    }));

    const employees = await api("/api/org/employees", { token: t });
    const empOut = el("div", {});
    const addEmpBtn = el("button", { class: "btn secondary" }, "Add employee");
    addEmpBtn.onclick = withBusy(addEmpBtn, "Adding…", guard(async () => {
      const r = await api("/api/org/employees", {
        method: "POST", token: t,
        body: { employee_id: val("em-id"), password: document.getElementById("em-pw").value, org_role: val("em-role") }
      });
      toast("Employee added: " + r.employee_id, "ok");
      empOut.replaceChildren(el("div", { class: "vt-secret-box" },
        el("strong", {}, "Employee TOTP Secret (shown once): "),
        el("span", { class: "mono" }, r.totp_secret_base32)));
    }));

    parts.push(el("div", { class: "vt-bento-2" },
      el("div", { class: "card" },
        el("h2", {}, "Create opening (Owner)"),
        input("Title", "op-title", { placeholder: "e.g. Graduate Software Engineer 2026" }),
        el("div", { class: "row" },
          input("Document type", "op-dtype", { value: "academic_document" }),
          input("Purpose", "op-purpose", { value: "qualification_verification" })),
        input("Requested fields (comma-separated)", "op-fields", { value: "student_name, degree, university, graduation_year" }),
        createBtn),
      el("div", { class: "card" },
        el("h2", {}, "Team & permissions (Owner)"),
        el("div", { class: "row" },
          input("Employee User ID", "em-id", { placeholder: "acme-req1" }),
          el("div", {}, el("label", { for: "em-role" }, "Role"),
            el("select", { id: "em-role" },
              el("option", { value: "requester" }, "requester (can request & open)"),
              el("option", { value: "viewer" }, "viewer (read-only)")))),
        passwordInput("Employee password (10+ chars)", "em-pw", { placeholder: "Minimum 10 characters" }),
        addEmpBtn,
        empOut,
        employees.length ? el("div", { class: "vt-table-wrap", style: "margin-top:10px" },
          el("table", { class: "vt-table" },
            el("tr", {}, el("th", {}, "User"), el("th", {}, "Role"), el("th", {}, "Status"), el("th", {}, "")),
            ...employees.map(u => el("tr", {},
              el("td", { class: "mono" }, u.user_id),
              el("td", {}, badge(u.org_role, "accent")),
              el("td", {}, badge(u.active ? "active" : "disabled", u.active ? "ok" : "bad")),
              el("td", {}, u.org_role !== "owner" ? el("button", {
                class: "btn secondary sm",
                onclick: guard(async () => {
                  await api(`/api/org/employees/${encodeURIComponent(u.user_id)}/status`, {
                    method: "POST", token: t, body: { active: !u.active }
                  });
                  render();
                })
              }, u.active ? "Disable" : "Enable") : "—"))))) : null)));
  }

  parts.push(el("div", { class: "card" },
    el("h2", {}, "Your openings & student applications"),
    openings.length ? el("p", { class: "muted" }, "Active opening codes: " + openings.map(o => `${o.opening_code} (${o.title})`).join(" · ")) : null,
    apps.length
      ? el("div", { class: "vt-table-wrap" },
          el("table", { class: "vt-table" },
            el("tr", {}, ...["App ID", "Student", "Opening", "Document", "Status", "Action"].map(h => el("th", {}, h))),
            ...apps.map(a => el("tr", {},
              el("td", { class: "mono" }, a.application_id),
              el("td", {}, a.student_id),
              el("td", {}, a.opening_title, el("div", { class: "mono muted" }, a.opening_code)),
              el("td", { class: "mono" }, a.document_id),
              el("td", {}, badge(a.status, statusKind(a.status))),
              el("td", {}, (canRequest && a.status === "APPLIED")
                ? el("button", {
                    class: "btn accent sm",
                    onclick: guard(async () => {
                      const r = await api("/api/org/requests", { method: "POST", token: t, body: { application_id: a.application_id } });
                      toast("Request submitted: " + r.status, "ok");
                      render();
                    })
                  }, "Request verification")
                : el("span", { class: "muted" }, a.request_id || "Read-only"))))))
      : emptyState("No student applications yet", "Share an opening code with students so they can apply.", iconInbox(20))));

  parts.push(el("div", { class: "card" },
    el("h2", {}, "Disclosure requests & encrypted packages"),
    reqs.length
      ? el("div", { class: "vt-table-wrap" },
          el("table", { class: "vt-table" },
            el("tr", {}, ...["Request ID", "Student", "Purpose", "Status", "Delivery", "Action"].map(h => el("th", {}, h))),
            ...reqs.map(r => el("tr", {},
              el("td", { class: "mono" }, r.request_id),
              el("td", {}, r.student_id),
              el("td", {}, r.purpose.replaceAll("_", " ")),
              el("td", {}, badge(r.status, statusKind(r.status))),
              el("td", {}, r.delivery_mode === "image" ? badge("PNG Stego", "privacy") : badge("Normal", "")),
              el("td", {}, r.status === "RELEASED"
                ? el("div", { style: "display:flex;gap:6px;flex-wrap:wrap" },
                    el("button", {
                      class: "btn accent sm",
                      onclick: guard(async () => {
                        const out = await api(`/api/org/packages/${encodeURIComponent(r.request_id)}/open`, { method: "POST", token: t });
                        renderTrustModalOrBox(out);
                        toast("Package verified: " + out.trust_report.overall_status, "ok");
                      })
                    }, "Open & verify"),
                    r.delivery_mode === "image"
                      ? el("button", {
                          class: "btn secondary sm",
                          onclick: guard(async () => {
                            const resp = await fetch(`/api/org/packages/${encodeURIComponent(r.request_id)}/stego`, { headers: { Authorization: "Bearer " + t } });
                            if (!resp.ok) throw new Error("Failed to download PNG");
                            const blob = await resp.blob();
                            const url = URL.createObjectURL(blob);
                            const a = document.createElement("a");
                            a.href = url; a.download = r.request_id + "-stego.png"; a.click();
                            URL.revokeObjectURL(url);
                          })
                        }, "Download PNG")
                      : null)
                : el("span", { class: "muted" }, "—"))))))
      : emptyState("No requests yet", "Submit a verification request from an application above.", iconDoc(20))));

  parts.push(trustOut);
  return [el("div", { class: "vt-workspace" }, ...parts)];
}

// ----------------------------------------- Public Verify Digital Content --
function publicVerifyView() {
  const out = el("div", {});
  const fileLabel = el("span", { class: "vt-dropzone-name" }, "No file selected (PNG, JPG, PDF)");
  const fileInp = el("input", {
    type: "file", id: "pub-file", accept: ".png,.jpg,.jpeg,.pdf",
    onchange: e => {
      const f = e.target.files[0];
      fileLabel.textContent = f ? `${f.name} (${Math.round(f.size / 1024)} KB)` : "No file selected";
    }
  });
  const verifyFileBtn = el("button", { class: "btn accent" }, "Inspect content & check registry");
  verifyFileBtn.onclick = withBusy(verifyFileBtn, "Inspecting…", guard(async () => {
    const f = fileInp.files[0];
    if (!f) throw new Error("Choose a PNG, JPG, or PDF file first.");
    const fd = new FormData();
    fd.append("file", f);
    const r = await api("/api/public/verify-content", { method: "POST", form: fd });
    out.replaceChildren(el("div", { class: "card glass" },
      el("div", { class: "vt-card-head" },
        el("h2", {}, "Digital content inspection result"),
        badge(r.registry_status, r.registry_status === "VERIFIED_HASH" ? "ok" : "warn")),
      el("div", { class: "vt-detail-list" },
        el("div", { class: "vt-detail-row" }, el("span", {}, "SHA-256 Digest"), el("span", { class: "mono" }, r.sha256)),
        el("div", { class: "vt-detail-row" }, el("span", {}, "Heuristic Assessment"), badge(r.heuristic_assessment, r.risk_score >= 0.3 ? "warn" : "ok")),
        el("div", { class: "vt-detail-row" }, el("span", {}, "Heuristic Risk Score"), el("span", { class: "mono" }, String(r.risk_score)))),
      (r.signals && r.signals.length) ? el("ul", {}, ...r.signals.map(s => el("li", {}, s))) : null,
      el("div", { class: "note info" }, r.limitation)));
  }));

  const rcOut = el("div", {});
  const rcBtn = el("button", { class: "btn secondary" }, "Verify receipt #");
  rcBtn.onclick = withBusy(rcBtn, "Checking…", guard(async () => {
    const num = val("pub-rc-num");
    if (!num) throw new Error("Enter a receipt number.");
    const r = await api("/api/public/verify-receipt/" + encodeURIComponent(num));
    rcOut.replaceChildren(el("div", { class: "note " + (r.status === "VERIFIED" ? "ok" : r.status === "NOT_REGISTERED" ? "info" : "bad") },
      el("strong", {}, `Receipt #${r.receipt_number}: ${r.status}`),
      r.policy_version ? ` · Policy v${r.policy_version} · Authenticity: ${r.authenticity_status}` : ""));
  }));

  return el("div", { class: "vt-workspace" },
    el("div", { class: "vt-welcome glass" },
      el("div", {},
        el("p", { class: "vt-label" }, "Public Verification · No Login Required"),
        el("h1", {}, "Verify Digital Content & Receipts"),
        el("p", {}, "Check SHA-256 registry status, inspect metadata/ELA tampering heuristics (referencing kriyam-tamperflow & Meta DFDC benchmarks), or verify a disclosure receipt number."))),
    el("div", { class: "vt-bento-2" },
      el("div", { class: "card" },
        el("h2", {}, "Verify digital content (PNG / JPG / PDF)"),
        el("label", { class: "vt-dropzone" }, iconDoc(24), el("strong", {}, "Click or drop file to inspect"), fileLabel, fileInp),
        verifyFileBtn),
      el("div", { class: "card" },
        el("h2", {}, "Verify disclosure receipt #"),
        input("Receipt number", "pub-rc-num", { type: "number", placeholder: "e.g. 1" }),
        rcBtn,
        rcOut)),
    out);
}

// --------------------------------------------------- Adaptive Shell & Nav --
function syncShellChrome() {
  const nav = document.getElementById("nav");
  const bottomNav = document.getElementById("bottomNav");
  const accountWrap = document.getElementById("accountWrap");
  const accountId = document.getElementById("accountId");
  const accountRole = document.getElementById("accountRole");
  const accountMenu = document.getElementById("accountMenu");

  let items;
  let activeKey;
  let onNav;

  if (state.view === "student" && state.student) {
    const pBadge = state.pendingCount && state.pendingCount > 0 ? String(state.pendingCount) : null;
    items = [
      ["dashboard", "Overview", null],
      ["documents", "Documents", null],
      ["openings", "Openings", null],
      ["requests", "Requests", pBadge],
      ["activity", "Activity", null]
    ];
    activeKey = state.sub;
    onNav = k => { state.sub = k; state.open = null; render(); };
  } else if (state.view === "admin" && state.admin) {
    items = [
      ["overview", "Overview", null],
      ["receivers", "Organisations", null],
      ["policies", "Policies", null],
      ["trust", "Issuers", null],
      ["audit", "Audit", null],
      ["security", "Security", null],
      ["trace", "Trace", null]
    ];
    activeKey = state.adminSub;
    onNav = k => { state.adminSub = k; render(); };
  } else {
    items = [
      ["home", "Home", null],
      ["student", "I Send: Student", null],
      ["issuer", "Issuer", null],
      ["admin", "Admin", null],
      ["org", "I Receive: Org", null],
      ["verify", "Public Verify", null]
    ];
    activeKey = state.view;
    onNav = k => { state.view = k; state.open = null; render(); };
  }

  const buildBtn = ([k, label, count]) =>
    el("button", {
      type: "button",
      class: "vt-nav-btn" + (activeKey === k ? " active" : ""),
      onclick: () => onNav(k)
    },
    label,
    count ? el("span", { class: "vt-nav-badge" }, count) : null);

  if (nav) nav.replaceChildren(...items.map(it => buildBtn(it)));
  if (bottomNav) bottomNav.replaceChildren(...items.map(it => buildBtn(it)));

  const signedIn = state.student || state.admin || state.issuer || state.org;
  if (accountWrap) {
    accountWrap.classList.toggle("is-hidden", !signedIn);
    if (signedIn) {
      let activeUser = state.student || state.admin || state.issuer || state.org;
      let roleLabel = "Student";
      if (state.view === "admin" && state.admin) { activeUser = state.admin; roleLabel = "Campus Admin"; }
      else if (state.view === "issuer" && state.issuer) { activeUser = state.issuer; roleLabel = "Campus Issuer"; }
      else if (state.view === "org" && state.org) { activeUser = state.org; roleLabel = "Org · " + state.org.org_role; }
      else if (state.student) { activeUser = state.student; roleLabel = "Student"; }
      else if (state.admin) { activeUser = state.admin; roleLabel = "Campus Admin"; }
      else if (state.issuer) { activeUser = state.issuer; roleLabel = "Campus Issuer"; }
      else if (state.org) { activeUser = state.org; roleLabel = "Org · " + state.org.org_role; }

      accountId.textContent = activeUser.id;
      accountRole.textContent = roleLabel;

      accountMenu.replaceChildren(
        el("div", { class: "vt-account-menu-head" },
          el("div", { class: "vt-account-menu-id" }, activeUser.id),
          el("div", { class: "vt-account-menu-sub" }, roleLabel + " session active")),
        el("button", { class: "vt-menu-item", onclick: () => { accountMenu.classList.remove("open"); state.view = "home"; render(); } }, "Two-Door Home"),
        state.student ? el("button", { class: "vt-menu-item", onclick: () => { accountMenu.classList.remove("open"); state.view = "student"; render(); } }, "Student workspace") : null,
        state.issuer ? el("button", { class: "vt-menu-item", onclick: () => { accountMenu.classList.remove("open"); state.view = "issuer"; render(); } }, "Campus Issuer workspace") : null,
        state.admin ? el("button", { class: "vt-menu-item", onclick: () => { accountMenu.classList.remove("open"); state.view = "admin"; render(); } }, "Campus Admin console") : null,
        state.org ? el("button", { class: "vt-menu-item", onclick: () => { accountMenu.classList.remove("open"); state.view = "org"; render(); } }, "Organisation workspace") : null,
        el("button", { class: "vt-menu-item", onclick: () => { accountMenu.classList.remove("open"); state.view = "receiver"; render(); } }, "Local Receiver Portal (:5001)"),
        el("button", {
          class: "vt-menu-item danger",
          onclick: guard(async () => {
            accountMenu.classList.remove("open");
            if (state.view === "admin" && state.admin) {
              await api("/api/admin/logout", { method: "POST", token: state.admin.token });
              state.admin = null;
            } else if (state.view === "issuer" && state.issuer) {
              await api("/api/issuer/logout", { method: "POST", token: state.issuer.token });
              state.issuer = null;
            } else if (state.view === "org" && state.org) {
              await api("/api/org/logout", { method: "POST", token: state.org.token });
              state.org = null;
            } else if (state.student) {
              await api("/api/student/logout", { method: "POST", token: state.student.token });
              state.student = null;
              state.pendingCount = null;
            }
            toast("Signed out", "ok");
            render();
          })
        }, "Sign out"));
    }
  }
}

async function render() {
  const seq = ++renderSeq;
  syncShellChrome();
  const app = document.getElementById("app");
  const isAsync = (state.view === "student" && state.student)
    || (state.view === "admin" && state.admin)
    || (state.view === "issuer" && state.issuer)
    || (state.view === "org" && state.org);
  if (isAsync) app.replaceChildren(loadingSkeleton());

  try {
    let nodes;
    if (state.view === "home") nodes = [landingView()];
    else if (state.view === "student") nodes = state.student ? await studentHome() : [studentAuthView()];
    else if (state.view === "issuer") nodes = state.issuer ? await issuerHome() : [issuerAuthView()];
    else if (state.view === "admin") nodes = state.admin ? await adminHome() : [adminAuthView()];
    else if (state.view === "org") nodes = state.org ? await orgHome() : [orgAuthView()];
    else if (state.view === "verify") nodes = [publicVerifyView()];
    else nodes = [receiverView()];
    if (seq !== renderSeq) return;
    app.replaceChildren(...nodes);
    syncShellChrome();
  } catch (e) {
    if (seq !== renderSeq) return;
    if (e.code === "UNAUTHENTICATED") {
      state.student = null;
      state.admin = null;
      state.issuer = null;
      state.org = null;
      state.pendingCount = null;
      toast("Session expired — please sign in again", "bad");
      return render();
    }
    app.replaceChildren(
      el("div", { class: "card" },
        el("div", { class: "note bad" }, e.message || "Failed to load view."),
        el("button", { class: "btn secondary", onclick: () => render() }, "Retry")));
  }
}

// Shell bindings
document.getElementById("brandLink").addEventListener("click", e => {
  e.preventDefault();
  state.view = "home";
  state.open = null;
  render();
});

const accountBtn = document.getElementById("accountBtn");
const accountMenu = document.getElementById("accountMenu");
if (accountBtn && accountMenu) {
  accountBtn.addEventListener("click", e => {
    e.stopPropagation();
    const isOpen = accountMenu.classList.toggle("open");
    accountBtn.setAttribute("aria-expanded", String(isOpen));
  });
  document.addEventListener("click", e => {
    if (!accountMenu.contains(e.target) && e.target !== accountBtn) {
      accountMenu.classList.remove("open");
      accountBtn.setAttribute("aria-expanded", "false");
    }
  });
}

render();
