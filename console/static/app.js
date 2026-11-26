// HCG UEM development console. Plain DOM, no dependencies, no inline code.
// Everything shown here is fetched from the HCG UEM API with the operator's
// own HCG Connect token; every action is authorized server-side.
"use strict";

const SECTIONS = [
  ["command", "Command Center"], ["registry", "Device Registry"], ["enrollment", "Enrollment Requests"],
  ["trust", "Trust Classifications"], ["profile", "Device Profiles"], ["groups", "Device Groups"],
  ["access", "Product Access"], ["posture", "Security Posture"], ["compliance", "Compliance Policies"],
  ["credentials", "Credential Management"], ["certificates", "Certificate Management", "planned"],
  ["sessions", "Session Management"], ["quarantine", "Quarantine Center"], ["revocation", "Revocation Center"],
  ["diagnostics", "Remote Diagnostics", "planned"], ["emergency", "Emergency Controls"], ["audit", "Audit Vault"],
  ["recovery", "Recovery Center"], ["platforms", "Platform Capability Registry"], ["ecosystem", "Ecosystem Integrations"],
  ["roadmap", "Development Roadmap"],
];

const store = {
  get(k) { try { return sessionStorage.getItem(k) || ""; } catch { return ""; } },
  set(k, v) { try { v ? sessionStorage.setItem(k, v) : sessionStorage.removeItem(k); } catch { /* storage unavailable */ } },
};

let token = store.get("hcg-uem-token");
let selectedDevice = store.get("hcg-uem-device");
const main = () => document.getElementById("main");

function el(tag, attrs, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") n.className = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else if (v !== undefined && v !== null && v !== false) n.setAttribute(k, v === true ? "" : String(v));
  }
  for (const k of kids.flat(Infinity)) {
    if (k === null || k === undefined || k === false) continue;
    n.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
  return n;
}

const badge = (s) => el("span", { class: "badge s-" + String(s || "").replace(/[^a-z_]/g, "") }, s || "—");
const when = (t) => (t ? new Date(t).toLocaleString() : "—");
const short = (s) => (s && s.length > 18 ? s.slice(0, 10) + "…" + s.slice(-4) : s || "—");

class ApiError extends Error {
  constructor(status, body) {
    super((body && body.error && body.error.message) || "HTTP " + status);
    this.status = status; this.body = body;
  }
}

async function api(method, path, body, ctx) {
  const headers = { Accept: "application/json" };
  if (token) headers.Authorization = "Bearer " + token;
  if (ctx) headers["HCG-UEM-Context"] = ctx;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const r = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), credentials: "omit" });
  let data = null;
  try { data = await r.json(); } catch { data = null; }
  if (!r.ok && !(path.endsWith("/verify") || path.endsWith("/introspect"))) throw new ApiError(r.status, data);
  return data;
}

function errorBox(e) {
  const reasons = (e.body && e.body.reasons) || [];
  return el("div", { class: "panel err", role: "alert" },
    el("strong", {}, (e.body && e.body.error && e.body.error.code) || "error"), ": ", e.message,
    reasons.length ? el("ul", {}, reasons.map((r) => el("li", {}, `${r.layer}/${r.code}: ${r.message}`))) : null);
}

function table(cols, rows, onRow) {
  return el("div", { class: "table-wrap" }, el("table", {},
    el("thead", {}, el("tr", {}, cols.map((c) => el("th", { scope: "col" }, c[0])))),
    el("tbody", {}, rows.length ? rows.map((r) => {
      const tr = el("tr", {}, cols.map((c) => el("td", { class: c[2] || "" }, c[1](r))));
      if (onRow) { tr.style.cursor = "pointer"; tr.addEventListener("click", () => onRow(r)); }
      return tr;
    }) : el("tr", {}, el("td", { colspan: cols.length, class: "muted" }, "Nothing here yet.")))));
}

// --- device-proof contexts ---------------------------------------------------

function withContext(op) {
  return new Promise((resolve) => {
    const dlg = document.getElementById("ctx-dialog");
    document.getElementById("ctx-op").textContent = op;
    const dev = document.getElementById("ctx-device");
    dev.value = store.get("hcg-uem-admin-device");
    document.getElementById("ctx-id").value = "";
    document.getElementById("ctx-challenge").textContent = "—";
    document.getElementById("ctx-issue").onclick = async () => {
      try {
        store.set("hcg-uem-admin-device", dev.value.trim());
        const ch = await api("POST", "/v1/device-auth/challenges", { deviceId: dev.value.trim(), operation: op });
        document.getElementById("ctx-challenge").textContent = ch.challengeId;
      } catch (e) { document.getElementById("ctx-challenge").textContent = "Error: " + e.message; }
    };
    dlg.onclose = () => resolve(dlg.returnValue === "ok" ? document.getElementById("ctx-id").value.trim() : "");
    dlg.showModal();
  });
}

async function act(op, fn, after) {
  const ctx = op ? await withContext(op) : "";
  if (op && !ctx) return;
  try {
    await fn(ctx);
    if (after) after(); else route();
  } catch (e) { main().prepend(errorBox(e)); }
}

// --- views -------------------------------------------------------------------

const views = {
  async command() {
    const [o, ap] = await Promise.all([api("GET", "/v1/admin/overview"), api("GET", "/v1/admin/approvals?status=pending")]);
    const card = (n, l) => el("div", { class: "card" }, el("div", { class: "n" }, n), el("div", { class: "l" }, l));
    return [
      el("h2", {}, "Command Center"),
      el("p", { class: "muted" }, `Environment ${o.environment} · version ${o.version} · security revision ${o.revision}`),
      el("div", { class: "cards" }, card(o.devices, "registered devices"), card(o.online, "online now (connectivity ≠ trust)"),
        card(o.pendingApprovals, "pending approvals"), card(o.activeRestrictions, "active emergency restrictions"),
        card(o.liveContexts, "live authorization contexts"), card(o.auditRecords, "audit records"),
        card(o.centralFeaturesMapped, "central features mapped")),
      el("h3", {}, "By lifecycle state"), el("p", {}, Object.entries(o.byState).map(([k, v]) => [badge(k), " ", v, "  "])),
      el("h3", {}, "By classification"), el("p", {}, Object.entries(o.byClassification).map(([k, v]) => [badge(k), " ", v, "  "])),
      el("h3", {}, "Pending approvals"), approvalsTable(ap.approvals),
    ];
  },
  async registry() {
    const d = await api("GET", "/v1/admin/devices");
    return [el("h2", {}, "Device Registry"), el("p", { class: "muted" }, "Lifecycle state and connectivity are separate: an offline device is not revoked; an online device is not trusted."),
      devicesTable(d.devices)];
  },
  async enrollment() {
    const [ap, codes] = await Promise.all([api("GET", "/v1/admin/approvals"), api("GET", "/v1/admin/enrollment-codes")]);
    const f = {};
    const field = (k, label, input) => el("label", {}, label, (f[k] = input));
    const out = el("pre", { class: "copy", hidden: true });
    return [
      el("h2", {}, "Enrollment Requests"),
      approvalsTable(ap.approvals.filter((a) => a.kind === "enrollment")),
      el("h3", {}, "Issue a one-time enrollment code"),
      el("div", { class: "panel" },
        el("div", { class: "grid2" },
          field("environment", "Environment", el("input", { value: "development" })),
          field("category", "Category", select(["computer", "mobile", "tablet", "server", "virtual_machine", "embedded", "iot", "robotics", "industrial", "hcg_hardware", "other"])),
          field("requestedClassification", "Requested classification", el("input", { value: "managed" })),
          field("intendedUser", "Intended user (HCG Connect subject)", el("input", {})),
          field("organization", "Organisation UUID", el("input", {})),
          field("ttlSeconds", "Lifetime (seconds, ≤ 3600)", el("input", { type: "number", value: 600 }))),
        el("div", { class: "row" }, el("button", { onclick: () => act("uem.admin.enrollment.manage", async (ctx) => {
          const body = { environment: f.environment.value, category: f.category.value, requestedClassification: f.requestedClassification.value,
            intendedUser: f.intendedUser.value || undefined, organization: f.organization.value || undefined, ttlSeconds: Number(f.ttlSeconds.value) };
          const r = await api("POST", "/v1/admin/enrollment-codes", body, ctx);
          out.hidden = false; out.textContent = `Code (shown once): ${r.code}\nExpires: ${when(r.expiresAt)}\nQR payload: ${r.qrPayload}`;
        }, () => {}) }, "Issue code")), out),
      el("h3", {}, "Codes"),
      table([["ID", (c) => el("code", {}, short(c.id))], ["Status", (c) => badge(c.status)], ["Classification", (c) => c.request.requestedClassification],
        ["Category", (c) => c.request.category], ["Expires", (c) => when(c.expiresAt)], ["Device", (c) => short(c.usedByDevice)],
        ["", (c) => c.status === "active" ? el("button", { class: "ghost", onclick: (ev) => { ev.stopPropagation(); act("uem.admin.enrollment.manage", (ctx) => api("DELETE", "/v1/admin/enrollment-codes/" + c.id, undefined, ctx)); } }, "Revoke") : ""]],
      codes.codes),
    ];
  },
  async trust() {
    const g = await api("GET", "/v1/admin/governance");
    const ed = el("textarea", { spellcheck: "false" }, JSON.stringify({ ...g.trustCatalog, revision: g.trustCatalog.revision + 1 }, null, 2));
    const reason = el("input", { placeholder: "Reason for the change" });
    return [el("h2", {}, "Trust Classifications"),
      el("p", { class: "muted" }, "A classification is an eligibility attribute, never an authorization grant. Policies list exact classifications; a higher tier never implies another."),
      table([["Tier", (c) => c.tier], ["Key", (c) => el("code", {}, c.key)], ["Name", (c) => c.name], ["Approval", (c) => c.requiresApproval ? `${c.minApprovals} independent` : "no"],
        ["Min key assurance", (c) => c.minKeyAssurance || "—"], ["VM / jailbroken / experimental", (c) => [c.allowVirtual, c.allowJailbroken, c.allowExperimental].map((b) => (b ? "yes" : "no")).join(" / ")],
        ["Posture ≤", (c) => c.maxPostureAge || "—"], ["Description", (c) => c.description, "wrap"]], g.trustCatalog.classifications),
      el("h3", {}, "Propose a catalog change (requires independent approval)"), ed, el("div", { class: "row" }, reason,
        el("button", { onclick: () => act("uem.admin.policy.manage", (ctx) => api("POST", "/v1/admin/governance/proposals", { kind: "trust_catalog_change", document: JSON.parse(ed.value), reason: reason.value }, ctx)) }, "Propose"))];
  },
  async profile() {
    if (!selectedDevice) return [el("h2", {}, "Device Profiles"), el("p", { class: "muted" }, "Select a device in the Device Registry.")];
    const d = await api("GET", "/v1/admin/devices/" + encodeURIComponent(selectedDevice));
    const kv = (k, v) => el("tr", {}, el("th", { scope: "row" }, k), el("td", { class: "wrap" }, v));
    const reason = el("input", { placeholder: "Reason (required)" });
    const cls = el("input", { placeholder: "classification key" });
    const t = (to, label, cl) => el("button", { class: cl || "ghost", onclick: () => act("uem.admin.devices.lifecycle", (ctx) =>
      api("POST", `/v1/admin/devices/${d.deviceId}/transition`, { to, reason: reason.value, confirm: (to === "revoked" || to === "retired") ? (prompt(`Type the Device ID to confirm ${to} (irreversible without approved recovery):`) || "") : undefined }, ctx)) }, label);
    return [el("h2", {}, d.displayName), el("p", {}, el("code", {}, d.deviceId), " ", badge(d.state), " ", badge(d.classification), " ", badge(d.compliance)),
      el("div", { class: "table-wrap" }, el("table", {}, el("tbody", {},
        kv("Category / platform", `${d.category} / ${d.platform || "—"}`), kv("Hardware", [d.manufacturer, d.model, d.hardwareRevision].filter(Boolean).join(" ") || "—"),
        kv("Operating system", `${d.os || "—"} ${d.osVersion || ""} ${d.architecture || ""}`), kv("Owner", d.owner || "—"), kv("Organisation", d.organization || "—"),
        kv("Groups", (d.groups || []).join(", ") || "—"), kv("Environment", d.environment), kv("Enrollment", `${d.enrollmentMethod} · ${when(d.enrolledAt)}`),
        kv("Flags", `virtual=${d.virtual} jailbroken=${d.jailbroken} experimental=${d.experimental}`),
        kv("Last authenticated / seen", `${when(d.lastAuthenticatedAt)} / ${when(d.lastSeenAt)}`), kv("Last posture", when(d.lastPostureAt)),
        kv("Supporting metadata (never proof)", JSON.stringify(d.supportingMetadata || {})), kv("Revision", d.revision)))),
      el("h3", {}, "Actions"), el("div", { class: "panel" }, reason, el("div", { class: "row" },
        t("suspended", "Suspend"), t("quarantined", "Quarantine"), t("active", "Reactivate"), t("retired", "Retire"), t("revoked", "Revoke", "danger"),
        el("button", { class: "ghost", onclick: () => act("uem.admin.recovery.manage", (ctx) => api("POST", `/v1/admin/devices/${d.deviceId}/recovery`, { reason: reason.value }, ctx)) }, "Request recovery")),
        el("div", { class: "row" }, cls, el("button", { class: "ghost", onclick: () => act("uem.admin.classification.propose", (ctx) =>
          api("POST", `/v1/admin/devices/${d.deviceId}/classification`, { classification: cls.value, reason: reason.value }, ctx)) }, "Propose classification"))),
      el("h3", {}, "Credentials"), credentialsTable(d),
      el("h3", {}, "Posture"), postureTable(d.posture || []),
      el("h3", {}, "Device permissions"), table([["Capability", (p) => el("code", {}, p.capability)], ["Product", (p) => p.product || "any"], ["Effect", (p) => badge(p.effect)],
        ["By", (p) => short(p.grantedBy)], ["Expires", (p) => when(p.expiresAt)], ["Reason", (p) => p.reason, "wrap"]], d.permissions || []),
      el("h3", {}, "Approval and lifecycle history"), table([["At", (h) => when(h.at)], ["From", (h) => badge(h.from)], ["To", (h) => badge(h.to)],
        ["Actor", (h) => `${h.actor.kind}:${short(h.actor.id)}`], ["Reason", (h) => h.reason, "wrap"], ["Evidence", (h) => el("code", {}, Object.values(h.evidence || {}).filter(Boolean).map(short).join(" "))]],
      (d.history || []).slice().reverse())];
  },
  async groups() {
    const d = await api("GET", "/v1/admin/devices");
    const groups = {};
    for (const x of d.devices) for (const g of x.groups || []) (groups[g] = groups[g] || []).push(x);
    return [el("h2", {}, "Device Groups"), el("p", { class: "muted" }, "Groups are assigned on each device profile; emergency restrictions can target a group."),
      table([["Group", (g) => el("code", {}, g[0])], ["Devices", (g) => g[1].length], ["Members", (g) => g[1].map((x) => x.displayName).join(", "), "wrap"]], Object.entries(groups))];
  },
  async access() {
    const g = await api("GET", "/v1/admin/governance");
    return [el("h2", {}, "Product Access"),
      el("p", { class: "muted" }, "Operations require the intersection of the central human permission (ERP App Access) and the device conditions below. Unmapped operations are refused."),
      table([["Operation", (r) => el("code", {}, r.operation)], ["Human", (r) => (r.requireHuman ? (r.requireCentral ? "central permission" : "signed in") : "—")],
        ["Central feature", (r) => { const f = g.centralFeatures[r.operation]; return f ? `${f.productId}/${f.featureKey}` : el("span", { class: "s-denied" }, "not mapped"); }],
        ["Device", (r) => (r.requireDevice ? (r.allowedClassifications && r.allowedClassifications.length ? r.allowedClassifications.join(" | ") : "any enrolled") : "—")],
        ["Online check", (r) => (r.onlineCheck ? "yes" : "no")], ["Context", (r) => r.contextTtl ? `${r.contextTtl}${r.singleUse ? " single-use" : ""}` : "—"],
        ["Step-up", (r) => (r.requireStepUp ? "required" : "—")], ["Description", (r) => r.description || "", "wrap"]], g.policies.rules)];
  },
  async posture() {
    const d = await api("GET", "/v1/admin/devices");
    return [el("h2", {}, "Security Posture"), el("p", { class: "muted" }, "Device-submitted posture is always self-reported. Open a profile to see provenance per observation."),
      table([["Device", (x) => x.displayName], ["Compliance", (x) => badge(x.compliance)], ["State", (x) => badge(x.state)], ["Key assurance", (x) => x.keyAssurance || "—"],
        ["Last seen", (x) => when(x.lastSeenAt)]], d.devices, openProfile)];
  },
  async compliance() {
    const g = await api("GET", "/v1/admin/governance");
    return [el("h2", {}, "Compliance Policies"), el("p", { class: "muted" }, `Revision ${g.compliance.revision}. Stale after ${Math.round(g.compliance.staleAfter / 3.6e12)} h.`),
      table([["Observation", (r) => el("code", {}, r.key)], ["Accepted status", (r) => (r.statuses || ["pass"]).join(", ")], ["Accepted sources", (r) => (r.sources || ["any"]).join(", ")]], g.compliance.requirements)];
  },
  async credentials() {
    const d = await api("GET", "/v1/admin/devices");
    const full = await Promise.all(d.devices.map((x) => api("GET", "/v1/admin/devices/" + x.deviceId)));
    const rows = full.flatMap((dev) => dev.credentials.map((c) => ({ ...c, dev })));
    return [el("h2", {}, "Credential Management"), el("p", { class: "muted" }, "Private keys never leave devices. HCG UEM stores public keys and fingerprints only. Keys are never reused, even after revocation."),
      table([["Device", (c) => c.dev.displayName], ["Credential", (c) => el("code", {}, short(c.id))], ["Status", (c) => badge(c.status)], ["Fingerprint", (c) => el("code", {}, short(c.fingerprint))],
        ["Claimed", (c) => c.claimedProtection], ["Assurance", (c) => c.assurance], ["Attestation", (c) => c.attestation], ["Expires", (c) => when(c.expiresAt)]], rows, (c) => openProfile(c.dev))];
  },
  async sessions() {
    const s = await api("GET", "/v1/admin/sessions");
    const subj = el("input", { placeholder: "subject or device ID" });
    return [el("h2", {}, "Session Management"), el("p", { class: "muted" }, "Live, short-lived HCG UEM authorization contexts. HCG Connect sessions themselves are managed by HCG Connect."),
      table([["Context", (x) => el("code", {}, short(x.contextId))], ["Subject", (x) => short(x.subject)], ["Device", (x) => short(x.deviceId)], ["Operation", (x) => el("code", {}, x.operation)],
        ["Expires", (x) => when(x.expiresAt)], ["Single use", (x) => (x.singleUse ? "yes" : "no")]], s.contexts),
      el("div", { class: "row" }, subj, el("button", { class: "danger", onclick: () => act("", () => api("POST", "/v1/admin/sessions/revoke",
        subj.value.startsWith("hcgd_") ? { deviceId: subj.value } : { subject: subj.value })) }, "Revoke contexts"))];
  },
  async quarantine() {
    const d = await api("GET", "/v1/admin/devices");
    return [el("h2", {}, "Quarantine Center"), el("p", { class: "muted" }, "Releasing a device from quarantine requires an independent approval."),
      devicesTable(d.devices.filter((x) => ["quarantined", "suspended", "credential_rotation_required"].includes(x.state)))];
  },
  async revocation() {
    const d = await api("GET", "/v1/admin/devices");
    return [el("h2", {}, "Revocation Center"), el("p", { class: "muted" }, "Revoked credentials never become valid again. Re-enrollment requires an approved recovery with a new key."),
      devicesTable(d.devices.filter((x) => ["revoked", "retired"].includes(x.state)))];
  },
  async emergency() {
    const r = await api("GET", "/v1/admin/restrictions");
    const scope = select(["all", "product", "operation", "classification", "device", "group", "organization"]);
    const target = el("input", { placeholder: "target (e.g. hcg-erp, sovereign, hcgd_…)" });
    const reason = el("input", { placeholder: "reason" });
    return [el("h2", {}, "Emergency Controls"), el("p", { class: "muted" }, "Restrictions only remove access and take effect on the next check. Lifting one requires a device proof."),
      el("div", { class: "panel" }, el("div", { class: "row" }, scope, target, reason, el("button", { class: "danger", onclick: () => act("", () =>
        api("POST", "/v1/admin/restrictions", { scope: scope.value, target: target.value, reason: reason.value })) }, "Activate restriction"))),
      table([["ID", (x) => el("code", {}, short(x.id))], ["Scope", (x) => x.scope], ["Target", (x) => x.target || "—"], ["Reason", (x) => x.reason, "wrap"],
        ["Activated", (x) => when(x.activatedAt)], ["Lifted", (x) => when(x.liftedAt)],
        ["", (x) => x.liftedAt ? "" : el("button", { class: "ghost", onclick: () => act("uem.admin.emergency.lift", (ctx) => api("POST", `/v1/admin/restrictions/${x.id}/lift`, { reason: prompt("Reason for lifting") || "" }, ctx)) }, "Lift")]],
      r.restrictions)];
  },
  async audit() {
    const [v, a] = await Promise.all([api("GET", "/v1/admin/audit/verify"), api("GET", "/v1/admin/audit?limit=300")]);
    return [el("h2", {}, "Audit Vault"),
      el("p", {}, v.valid ? el("span", { class: "ok" }, `Hash chain verified: ${v.records} records, head ${short(v.head)}`) : el("span", { class: "err" }, "Chain verification FAILED: " + v.error)),
      table([["#", (r) => r.seq], ["At", (r) => when(r.at)], ["Actor", (r) => `${r.actor.kind}:${short(r.actor.id)}`], ["Action", (r) => el("code", {}, r.action)],
        ["Target", (r) => short(r.target)], ["Outcome", (r) => badge(r.outcome)], ["Details", (r) => JSON.stringify(r.details || {}), "wrap"]], a.records.slice().reverse())];
  },
  async recovery() {
    const ap = await api("GET", "/v1/admin/approvals");
    return [el("h2", {}, "Recovery Center"), el("p", { class: "muted" }, "Recovery keeps the HCG Device ID, revokes every old credential, and enrolls a new key with a recovery code after independent approval."),
      approvalsTable(ap.approvals.filter((a) => ["recovery", "reactivation"].includes(a.kind)))];
  },
  async platforms() {
    const p = await api("GET", "/v1/capabilities/platforms");
    const caps = ["device_identity", "hardware_backed_keys", "attestation", "posture_reporting", "software_inventory", "configuration_management", "update_management", "remote_diagnostics", "mdm", "remote_lock_wipe"];
    return [el("h2", {}, "Platform Capability Registry"), el("p", { class: "muted" }, "What each platform can do. Platform support is never evidence about a specific device."),
      table([["Platform", (x) => x.name], ...caps.map((c) => [c.replaceAll("_", " "), (x) => el("span", { title: x.capabilities[c].notes, class: "s-" + x.capabilities[c].level }, x.capabilities[c].level.replaceAll("_", " "))]),
        ["HCG UEM status", (x) => x.uemStatus, "wrap"]], p.platforms)];
  },
  async ecosystem() {
    const rows = [
      ["HCG Connect", "Human identity (managed GoTrue OAuth 2.1 + PKCE)", "Consumed: ES256/JWKS verification. No HCG UEM client issued yet."],
      ["ERP App Access", "Human authorization (eco_check_access)", "Consumed via /api/public/ecosystem/v1/check with the caller's token. hcg.uem features proposed, not registered."],
      ["Executive Control Center", "Ultimate administrative authority", "Admin extension proposed (docs/ADMIN-CONTROL-CENTER.md); not applied."],
      ["HCG ERP", "Ownership, inventory, assignments", "No device/asset tables exist; owner/org reference HCG Connect subjects and eco organisations."],
      ["HCG AI Centre", "AI permissions", "No AI access to HCG UEM. Future analysis must go through a governed, least-privilege gateway."],
      ["HCG Sentinel", "Security monitoring, diagnostics", "Posture keys align with Sentinel checks; Sentinel reports remain self-reported device evidence."],
      ["HCG Nexus", "Device-level ecosystem management", "Jailbroken iOS: registrable for development only."],
      ["HCG Server", "Device Link, machine connectivity", "Same P-256 / SPKI-SHA-256 rules as hcg.devicelink/1; installation pairing stays in HCG Server."],
      ["HCG System Tester", "Hardware discovery", "hcg.systemtester.inventory/1 accepted only as supporting metadata (planned import)."],
    ];
    return [el("h2", {}, "Ecosystem Integrations"), table([["Product", (r) => r[0]], ["Responsibility", (r) => r[1], "wrap"], ["HCG UEM integration status", (r) => r[2], "wrap"]], rows)];
  },
  async roadmap() {
    const items = [
      ["0.1.0-dev", "Core service, registry, lifecycle, trust catalog, policy engine, enrollment codes, device proofs, contexts, posture, audit vault, development console, Go SDK."],
      ["0.2", "Founder approvals: register hcg.uem + features centrally, issue HCG UEM macOS client, ECC extension."],
      ["0.3", "macOS client release (Secure Enclave, posture), Sentinel/System Tester evidence import, PostgreSQL backend."],
      ["0.4", "Attestation providers (Android key attestation, Apple MDA via MDM, TPM), Windows/Linux clients."],
      ["later", "MDM provider interfaces, embedded provisioning, certificate distribution, remote diagnostics (separately authorized)."],
    ];
    return [el("h2", {}, "Development Roadmap"), table([["Milestone", (r) => el("strong", {}, r[0])], ["Scope", (r) => r[1], "wrap"]], items)];
  },
  certificates() { return planned("Certificate Management", "Device certificates and mutual TLS are evaluated in docs/DEVICE-AUTHENTICATION.md. 0.1.0-dev uses raw public-key credentials; no certificate authority exists yet."); },
  diagnostics() { return planned("Remote Diagnostics", "Remote diagnostics require a separately approved privileged component and are not implemented. Diagnostic reports from HCG products stay user-initiated (hcg.diagnostic-report/1)."); },
};

function planned(title, text) { return [el("h2", {}, title), el("p", {}, badge("planned")), el("p", { class: "muted" }, text)]; }

function select(opts) { return el("select", {}, opts.map((o) => el("option", { value: o }, o))); }

function openProfile(d) { selectedDevice = d.deviceId; store.set("hcg-uem-device", selectedDevice); location.hash = "#profile"; }

function devicesTable(list) {
  return table([["Name", (d) => d.displayName], ["Device ID", (d) => el("code", {}, short(d.deviceId))], ["State", (d) => badge(d.state)],
    ["Classification", (d) => badge(d.classification)], ["Connectivity", (d) => d.connectivity], ["Compliance", (d) => badge(d.compliance)],
    ["Key", (d) => d.keyAssurance || "—"], ["Platform", (d) => d.platform || d.category], ["Owner", (d) => short(d.owner)]], list, openProfile);
}

function approvalsTable(list) {
  const decide = (a, decision) => act("uem.admin.approvals.decide", (ctx) =>
    api("POST", `/v1/admin/approvals/${a.id}/decision`, { decision, note: prompt("Note (optional)") || "" }, ctx));
  return table([["Kind", (a) => a.kind], ["Summary", (a) => a.summary, "wrap"], ["Status", (a) => badge(a.status)], ["Requested by", (a) => short(a.requestedBy.id)],
    ["Votes", (a) => `${(a.votes || []).filter((v) => v.decision === "approve").length}/${a.requiredApprovals}`], ["Expires", (a) => when(a.expiresAt)],
    ["", (a) => a.status === "pending" ? el("span", {}, el("button", { onclick: (e) => { e.stopPropagation(); decide(a, "approve"); } }, "Approve"), " ",
      el("button", { class: "ghost", onclick: (e) => { e.stopPropagation(); decide(a, "reject"); } }, "Reject")) : ""]], list);
}

function credentialsTable(d) {
  const manage = (c, action) => act("uem.admin.credentials.manage", (ctx) => api("POST", `/v1/admin/devices/${d.deviceId}/credentials/${c.id}`,
    { action, reason: prompt("Reason") || "", confirm: action === "revoke" ? prompt("Type the credential ID to confirm revocation") || "" : undefined }, ctx));
  return table([["Credential", (c) => el("code", {}, short(c.id))], ["Status", (c) => badge(c.status)], ["Fingerprint", (c) => el("code", { title: c.fingerprint }, short(c.fingerprint))],
    ["Claimed", (c) => c.claimedProtection], ["Assurance", (c) => c.assurance], ["Attestation", (c) => c.attestation], ["Created", (c) => when(c.createdAt)], ["Expires", (c) => when(c.expiresAt)],
    ["", (c) => ["active", "pending"].includes(c.status) ? el("span", {}, el("button", { class: "ghost", onclick: () => manage(c, "confirm_hardware") }, "Confirm hardware"), " ",
      el("button", { class: "danger", onclick: () => manage(c, "revoke") }, "Revoke")) : ""]], d.credentials);
}

function postureTable(list) {
  return table([["Observation", (o) => el("code", {}, o.key)], ["Value", (o) => o.value || "—"], ["Status", (o) => badge(o.status)], ["Source", (o) => badge(o.source)],
    ["Observer", (o) => o.observer || "—"], ["Observed", (o) => when(o.observedAt)], ["Detail", (o) => o.detail || "", "wrap"]], list);
}

// --- shell --------------------------------------------------------------------

function renderNav(active) {
  const nav = document.getElementById("nav");
  nav.replaceChildren(...SECTIONS.map(([id, name, tag]) => el("a", { href: "#" + id, "aria-current": id === active ? "page" : null }, name, tag ? el("span", { class: "tag" }, tag) : null)));
}

async function route() {
  const id = (location.hash || "#command").slice(1);
  const view = views[id] ? id : "command";
  renderNav(view);
  const m = main();
  if (!token && !["platforms", "roadmap", "ecosystem", "certificates", "diagnostics"].includes(view)) {
    m.replaceChildren(el("p", { class: "muted" }, "Enter an HCG Connect access token to begin."));
    return;
  }
  m.replaceChildren(el("p", { class: "muted" }, "Loading…"));
  try {
    const nodes = await views[view]();
    m.replaceChildren(...[nodes].flat());
  } catch (e) {
    m.replaceChildren(errorBox(e));
  }
}

async function init() {
  try {
    const h = await api("GET", "/v1/health");
    document.getElementById("env-badge").textContent = `${h.environment} · ${h.version}`;
  } catch { document.getElementById("env-badge").textContent = "service unreachable"; }
  document.getElementById("token-form").addEventListener("submit", (e) => {
    e.preventDefault();
    token = document.getElementById("token").value.trim();
    store.set("hcg-uem-token", token);
    document.getElementById("token").value = "";
    route();
  });
  document.getElementById("signout").addEventListener("click", () => { token = ""; store.set("hcg-uem-token", ""); route(); });
  window.addEventListener("hashchange", route);
  route();
}

document.addEventListener("DOMContentLoaded", init);
