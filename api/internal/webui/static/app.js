(() => {
  "use strict";

  const state = {
    mode: sessionStorage.getItem("mc_auth_mode") || "apikey",
    secret: sessionStorage.getItem("mc_auth_secret") || "",
    activeView: "overview",
    selectedDomain: "",
    mailboxes: [],
    domains: [],
    savedDestinations: [],
    selectedAliasDests: [],
    logAbort: null,
  };

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function toast(msg, isErr = false) {
    const el = document.createElement("div");
    el.className = "toast" + (isErr ? " toast-err" : "");
    el.textContent = msg;
    $("#toast-container").appendChild(el);
    setTimeout(() => el.remove(), 3500);
  }

  function authHeaders(extra = {}) {
    const h = { ...extra };
    if (state.mode === "jwt") {
      h["Authorization"] = `Bearer ${state.secret}`;
    } else {
      h["X-API-Key"] = state.secret;
    }
    return h;
  }

  async function api(method, path, body = null) {
    const opts = { method, headers: authHeaders() };
    if (body !== null) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    const resp = await fetch("/api/v1" + path, opts);
    if (resp.status === 401) {
      showAuth("Session expired or invalid credentials.");
      throw new Error("Unauthorized");
    }
    if (resp.status === 204) return null;
    const text = await resp.text();
    let data = {};
    try { data = text ? JSON.parse(text) : {}; } catch { data = { raw: text }; }
    if (!resp.ok) {
      throw new Error(data.message || data.code || `HTTP ${resp.status}`);
    }
    return data;
  }

  function fmtBytes(bytes) {
    if (!bytes) return "0 B";
    const units = ["B", "KB", "MB", "GB", "TB"];
    let i = 0, v = bytes;
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
    return `${v.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
  }

  function statusPill(status) {
    const s = String(status || "").toUpperCase();
    if (s === "PASS" || s === "RUNNING") return `<span class="pill pill-ok">${esc(s)}</span>`;
    if (s === "WARN" || s === "STARTING") return `<span class="pill pill-warn">${esc(s)}</span>`;
    if (!s) return `<span class="pill pill-muted">—</span>`;
    return `<span class="pill pill-err">${esc(s)}</span>`;
  }

  function showAuth(errMsg = "") {
    $("#auth-overlay").classList.remove("hidden");
    const errEl = $("#auth-error");
    if (errMsg) {
      errEl.textContent = errMsg;
      errEl.classList.remove("hidden");
    } else {
      errEl.classList.add("hidden");
    }
  }

  function hideAuth() {
    $("#auth-overlay").classList.add("hidden");
  }

  // Navigation
  const viewTitles = {
    overview: "Overview",
    domains: "Domains & DNS",
    mailboxes: "Mailboxes",
    routing: "Forwarders & Routing",
    autoresponder: "Auto-Responder & Sieve",
    shares: "Shared Mailboxes",
    security: "Queue & Fail2ban",
    ssl: "SSL / TLS Certificate",
    access: "Access, 2FA & Tokens",
    logs: "Live Logs & Audit",
  };

  function closeSidebar() {
    $("#sidebar").classList.remove("open");
    $("#sidebar-backdrop").classList.add("hidden");
  }

  function openSidebar() {
    $("#sidebar").classList.add("open");
    $("#sidebar-backdrop").classList.remove("hidden");
  }

  function switchView(name) {
    state.activeView = name;
    $$(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.view === name));
    $$(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${name}`));
    $("#view-title").textContent = viewTitles[name] || name;
    closeSidebar();
    loadCurrentView();
  }

  async function loadCurrentView() {
    if (!state.secret) return;
    try {
      switch (state.activeView) {
        case "overview": await loadOverview(); break;
        case "domains": await loadDomains(); break;
        case "mailboxes": await loadMailboxes(); break;
        case "routing": await loadRouting(); break;
        case "autoresponder": await loadAutoResponderView(); break;
        case "shares": await loadShares(); break;
        case "security": await loadSecurity(); break;
        case "ssl": await loadSSL(); break;
        case "access": await loadAccess(); break;
        case "logs": await loadAudit(); break;
      }
    } catch (e) {
      if (e.message !== "Unauthorized") toast(e.message, true);
    }
  }

  // Overview
  async function loadOverview() {
    $("#api-base-url").textContent = `${window.location.origin}/api/v1`;
    const [status, svcs, summary] = await Promise.all([
      api("GET", "/system/status"),
      api("GET", "/system/services").catch(() => ({ services: [] })),
      api("GET", "/system/summary?range=today").catch(() => ({ delivered: 0 })),
    ]);

    $("#sidebar-fqdn").textContent = status.fqdn || "mailserver";
    $("#stat-domains").textContent = status.domains_count ?? 0;
    $("#stat-mailboxes").textContent = status.mailboxes_count ?? 0;
    $("#stat-aliases").textContent = status.aliases_count ?? 0;
    $("#stat-delivered").textContent = summary.delivered ?? 0;

    if (status.webmail_url) {
      $("#open-webmail-link").href = status.webmail_url;
    }

    const pill = $("#health-pill");
    pill.textContent = status.dms_healthy ? "DMS Healthy" : "DMS Offline / Unreachable";
    pill.className = "pill " + (status.dms_healthy ? "pill-ok" : "pill-err");

    const rows = (svcs.services || []).map(
      (s) => `<tr><td class="mono">${esc(s.name)}</td><td>${statusPill(s.state)}</td><td class="muted">${esc(s.detail || "")}</td></tr>`
    );
    $("#services-tbody").innerHTML = rows.length ? rows.join("") : `<tr><td colspan="3" class="muted">No service data available.</td></tr>`;
  }

  // Domains & DNS
  async function loadDomains() {
    const data = await api("GET", "/domains");
    const list = data.domains || [];
    $("#domains-tbody").innerHTML = list.length
      ? list.map((d) => `
        <tr>
          <td class="mono"><strong>${esc(d.domain)}</strong></td>
          <td>${d.mailbox_count}${d.max_mailboxes ? ` / ${d.max_mailboxes}` : ""}</td>
          <td>${d.alias_count}</td>
          <td>${esc(d.default_quota || "—")}</td>
          <td class="mono">${esc(d.dkim_selector || "mail")}</td>
          <td>
            <div class="btn-group">
              <button class="btn btn-secondary btn-sm" data-dns-domain="${esc(d.domain)}">DNS &amp; DKIM</button>
              <button class="btn btn-danger btn-sm" data-del-domain="${esc(d.domain)}">Delete</button>
            </div>
          </td>
        </tr>`).join("")
      : `<tr><td colspan="6" class="muted">No domains added yet. Add your first domain above.</td></tr>`;
  }

  async function loadDomainDNS(domain, verifyResults = null) {
    state.selectedDomain = domain;
    $("#dns-domain-label").textContent = domain;
    $("#dns-panel").classList.remove("hidden");

    const data = await api("GET", `/domains/${encodeURIComponent(domain)}/dns`);
    const verifyMap = new Map();
    if (verifyResults) {
      for (const r of verifyResults.results || []) {
        verifyMap.set(`${r.type}:${r.host}:${r.purpose}`, r);
      }
      const b = $("#dns-verify-banner");
      b.classList.remove("hidden", "banner-ok", "banner-warn", "banner-err");
      const cls = verifyResults.overall_status === "PASS" ? "banner-ok" : verifyResults.overall_status === "WARN" ? "banner-warn" : "banner-err";
      b.classList.add(cls);
      b.textContent = `Live DNS Verification: ${verifyResults.overall_status} (checked ${new Date(verifyResults.checked_at).toLocaleTimeString()})`;
    } else {
      $("#dns-verify-banner").classList.add("hidden");
    }

    $("#dns-tbody").innerHTML = (data.records || []).map((rec) => {
      const vr = verifyMap.get(`${rec.type}:${rec.host}:${rec.purpose}`);
      const statusHtml = vr ? `${statusPill(vr.status)}${vr.hint ? `<div class="muted" style="font-size:11.5px;margin-top:4px;">${esc(vr.hint)}</div>` : ""}` : statusPill("");
      const val = rec.priority ? `${rec.priority} ${rec.value}` : rec.value;
      return `
        <tr>
          <td>${esc(rec.purpose)}</td>
          <td class="mono">${esc(rec.type)}</td>
          <td class="mono">${esc(rec.host)}</td>
          <td class="wrap-val">${esc(val)}</td>
          <td>${statusHtml}</td>
          <td><button class="btn btn-secondary btn-sm" data-copy="${esc(rec.value)}">Copy</button></td>
        </tr>`;
    }).join("");
  }

  // Mailboxes
  async function loadMailboxes() {
    const [mbData, domData] = await Promise.all([
      api("GET", "/mailboxes"),
      api("GET", "/domains").catch(() => ({ domains: [] })),
    ]);
    state.mailboxes = mbData.mailboxes || [];
    state.domains = domData.domains || [];
    populateMailboxDomainSelect();
    renderMailboxes();
  }

  function populateMailboxDomainSelect() {
    const sel = $("#mb-domain");
    if (!sel) return;
    const prev = sel.value;
    const domainNames = new Set((state.domains || []).map((d) => d.domain));
    for (const m of state.mailboxes || []) {
      if (m.domain) domainNames.add(m.domain);
    }
    const sorted = Array.from(domainNames).sort();
    if (!sorted.length) {
      sel.innerHTML = `<option value="">Add a domain first…</option>`;
      return;
    }
    sel.innerHTML = sorted.map((d) => `<option value="${esc(d)}">${esc(d)}</option>`).join("");
    if (prev && sorted.includes(prev)) {
      sel.value = prev;
    }
    const matched = (state.domains || []).find((d) => d.domain === sel.value);
    if (matched?.default_quota && $("#mb-quota")) {
      $("#mb-quota").value = matched.default_quota;
    }
  }

  function generateStrongPassword(length = 16) {
    const lower = "abcdefghijkmnopqrstuvwxyz";
    const upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    const digits = "23456789";
    const symbols = "!@#$%^&*-_+=";
    const all = lower + upper + digits + symbols;
    const pick = (chars) => {
      const buf = new Uint32Array(1);
      window.crypto.getRandomValues(buf);
      return chars[buf[0] % chars.length];
    };
    const out = [pick(lower), pick(upper), pick(digits), pick(symbols)];
    while (out.length < length) out.push(pick(all));
    // Fisher-Yates shuffle
    for (let i = out.length - 1; i > 0; i--) {
      const buf = new Uint32Array(1);
      window.crypto.getRandomValues(buf);
      const j = buf[0] % (i + 1);
      [out[i], out[j]] = [out[j], out[i]];
    }
    return out.join("");
  }

  function renderMailboxes() {
    const q = ($("#mailbox-filter").value || "").toLowerCase().trim();
    const list = state.mailboxes.filter((m) => !q || m.email.includes(q) || m.domain.includes(q));
    $("#mailboxes-tbody").innerHTML = list.length
      ? list.map((m) => {
          const rest = [];
          if (m.restrictions?.send_blocked) rest.push(`<span class="pill pill-err">Send blocked</span>`);
          if (m.restrictions?.receive_blocked) rest.push(`<span class="pill pill-err">Receive blocked</span>`);
          if (!rest.length) rest.push(`<span class="pill pill-ok">Active</span>`);
          return `
            <tr>
              <td class="mono"><strong>${esc(m.email)}</strong></td>
              <td>${esc(fmtBytes(m.quota_used_bytes))} / ${esc(m.quota_limit || "Unlimited")}</td>
              <td>${rest.join(" ")}</td>
              <td>${m.autoresponder_enabled ? `<span class="pill pill-warn">On</span>` : `<span class="muted">Off</span>`}</td>
              <td>
                <div class="btn-group">
                  <button class="btn btn-secondary btn-sm" data-mb-webmail="${esc(m.email)}">Webmail</button>
                  <button class="btn btn-secondary btn-sm" data-mb-pass="${esc(m.email)}">Password</button>
                  <button class="btn btn-secondary btn-sm" data-mb-quota="${esc(m.email)}">Quota</button>
                  <button class="btn btn-secondary btn-sm" data-mb-ar="${esc(m.email)}">Auto-Reply</button>
                  <button class="btn btn-danger btn-sm" data-mb-del="${esc(m.email)}">Delete</button>
                </div>
              </td>
            </tr>`;
        }).join("")
      : `<tr><td colspan="5" class="muted">No mailboxes found.</td></tr>`;
  }

  // Routing (Aliases, Catch-All, Saved Destinations & Relays)
  function populateDomainDropdown(selectEl, domainNames) {
    if (!selectEl) return;
    const prev = selectEl.value;
    if (!domainNames.length) {
      selectEl.innerHTML = `<option value="">Add a domain first…</option>`;
      return;
    }
    selectEl.innerHTML = domainNames.map((d) => `<option value="${esc(d)}">${esc(d)}</option>`).join("");
    if (prev && domainNames.includes(prev)) selectEl.value = prev;
  }

  function populateDestinationPicker(selectEl) {
    if (!selectEl) return;
    const mailboxes = (state.mailboxes || []).map((m) => m.email).sort();
    const saved = (state.savedDestinations || []).slice().sort((a, b) => a.email.localeCompare(b.email));

    let html = `<option value="">Choose destination…</option>`;
    if (mailboxes.length) {
      html += `<optgroup label="Mailboxes">` +
        mailboxes.map((e) => `<option value="${esc(e)}">${esc(e)}</option>`).join("") +
        `</optgroup>`;
    }
    if (saved.length) {
      html += `<optgroup label="Saved Destinations">` +
        saved.map((d) => `<option value="${esc(d.email)}">${esc(d.email)}${d.label ? ` (${esc(d.label)})` : ""}</option>`).join("") +
        `</optgroup>`;
    }
    selectEl.innerHTML = html;
  }

  function renderAliasDestChips() {
    const box = $("#alias-dest-chips");
    if (!box) return;
    box.innerHTML = state.selectedAliasDests.map((email) => `
      <span class="chip">${esc(email)}<button type="button" data-remove-chip="${esc(email)}" aria-label="Remove">&times;</button></span>
    `).join("");
  }

  function addAliasDestinations(rawList) {
    for (const raw of rawList) {
      const email = String(raw || "").trim().toLowerCase();
      if (email && !state.selectedAliasDests.includes(email)) {
        state.selectedAliasDests.push(email);
      }
    }
    renderAliasDestChips();
  }

  async function loadRouting() {
    const [alData, relData, domData, mbData, destData] = await Promise.all([
      api("GET", "/aliases"),
      api("GET", "/relays").catch(() => ({ relays: [] })),
      api("GET", "/domains").catch(() => ({ domains: [] })),
      api("GET", "/mailboxes").catch(() => ({ mailboxes: [] })),
      api("GET", "/destinations").catch(() => ({ destinations: [] })),
    ]);

    state.domains = domData.domains || [];
    state.mailboxes = mbData.mailboxes || [];
    state.savedDestinations = destData.destinations || [];

    const domainSet = new Set(state.domains.map((d) => d.domain));
    for (const m of state.mailboxes) {
      if (m.domain) domainSet.add(m.domain);
    }
    const sortedDomains = Array.from(domainSet).sort();

    populateDomainDropdown($("#alias-domain"), sortedDomains);
    populateDomainDropdown($("#catchall-domain"), sortedDomains);
    populateDomainDropdown($("#relay-domain"), sortedDomains);
    populateDestinationPicker($("#alias-dest-picker"));
    populateDestinationPicker($("#catchall-dest-picker"));
    renderAliasDestChips();

    // Saved Destinations table
    $("#saved-dests-tbody").innerHTML = state.savedDestinations.length
      ? state.savedDestinations.map((d) => `
        <tr>
          <td class="mono"><strong>${esc(d.email)}</strong></td>
          <td class="muted">${esc(d.label || "—")}</td>
          <td><button class="btn btn-danger btn-sm" data-del-saved-dest="${d.id}">Remove</button></td>
        </tr>`).join("")
      : `<tr><td colspan="3" class="muted">No saved destinations yet. Add external emails above for quick selection.</td></tr>`;

    const aliases = alData.aliases || [];
    $("#aliases-tbody").innerHTML = aliases.length
      ? aliases.map((a) => {
          const src = a.Source || a.source;
          const dests = a.Destinations || a.destinations || [];
          const isCatch = !!(a.IsCatchAll || a.is_catchall);
          const destChips = isCatch
            ? `<span class="mono">${esc(dests.join(", "))}</span>`
            : `<div class="chip-list">` + dests.map((d) => `
                <span class="chip">${esc(d)}<button type="button" title="Remove destination" data-del-alias-src="${esc(src)}" data-del-alias-dst="${esc(d)}">&times;</button></span>
              `).join("") + `</div>`;
          return `
            <tr>
              <td class="mono"><strong>${esc(src)}</strong></td>
              <td>${destChips}</td>
              <td>${isCatch ? `<span class="pill pill-warn">Catch-All</span>` : `Alias / Forwarder`}</td>
              <td>${isCatch
                ? `<button class="btn btn-danger btn-sm" data-del-catchall="${esc(src.replace(/^@/, ""))}">Remove</button>`
                : `<button class="btn btn-danger btn-sm" data-del-alias-all="${esc(src)}" data-del-alias-dests="${esc(JSON.stringify(dests))}">Delete All</button>`
              }</td>
            </tr>`;
        }).join("")
      : `<tr><td colspan="4" class="muted">No aliases or forwarders configured.</td></tr>`;

    const relays = relData.relays || [];
    $("#relays-tbody").innerHTML = relays.length
      ? relays.map((r) => `
        <tr>
          <td class="mono">${esc(r.domain)}</td>
          <td class="mono">${esc(r.target)}</td>
          <td><button class="btn btn-danger btn-sm" data-del-relay="${esc(r.domain)}">Remove</button></td>
        </tr>`).join("")
      : `<tr><td colspan="3" class="muted">No external SMTP relays configured.</td></tr>`;
  }

  // Auto-Responder & Sieve View
  async function loadAutoResponderView(preselectEmail = "") {
    const [mbData, destData] = await Promise.all([
      api("GET", "/mailboxes").catch(() => ({ mailboxes: [] })),
      api("GET", "/destinations").catch(() => ({ destinations: [] })),
    ]);
    state.mailboxes = mbData.mailboxes || [];
    state.savedDestinations = destData.destinations || [];

    const sel = $("#ar-email");
    const prev = preselectEmail || sel.value;
    const emails = state.mailboxes.map((m) => m.email).sort();
    if (!emails.length) {
      sel.innerHTML = `<option value="">Create a mailbox first…</option>`;
    } else {
      sel.innerHTML = emails.map((e) => `<option value="${esc(e)}">${esc(e)}</option>`).join("");
      if (prev && emails.includes(prev)) sel.value = prev;
    }

    populateDestinationPicker($("#ar-forward-picker"));

    if (sel.value) {
      await loadMailboxAutoResponderAndSieve(sel.value);
    }
    await loadGlobalSieveScript();
  }

  async function loadMailboxAutoResponderAndSieve(email) {
    if (!email) return;
    try {
      const [cfg, sieveRes] = await Promise.all([
        api("GET", `/mailboxes/${encodeURIComponent(email)}/autoresponder`),
        api("GET", `/mailboxes/${encodeURIComponent(email)}/sieve`).catch(() => ({ script: "" })),
      ]);
      $("#ar-enabled").checked = !!cfg.enabled;
      $("#ar-subject").value = cfg.subject || "";
      $("#ar-days").value = cfg.days || 1;
      $("#ar-start").value = cfg.start_date || "";
      $("#ar-end").value = cfg.end_date || "";
      $("#ar-body").value = cfg.body || "";
      $("#ar-forward").value = cfg.forward_to || "";
      $("#ar-keep-copy").checked = cfg.keep_copy !== false;
      $("#sieve-mailbox-script").value = sieveRes.script || "";

      const pill = $("#ar-status-pill");
      pill.textContent = cfg.enabled ? `Auto-Reply ON (${email})` : `Auto-Reply Off (${email})`;
      pill.className = "pill " + (cfg.enabled ? "pill-ok" : "pill-muted");
    } catch (err) { toast(err.message, true); }
  }

  async function loadGlobalSieveScript() {
    const pos = $("#sieve-global-pos").value || "before";
    try {
      const res = await api("GET", `/sieve/global/${pos}`);
      $("#sieve-global-script").value = res.script || "";
    } catch {
      $("#sieve-global-script").value = "";
    }
  }

  // Shared Mailboxes
  const sharePresets = {
    readonly: ["lookup", "read"],
    read_seen: ["lookup", "read", "write-seen"],
    collab: ["lookup", "read", "write-seen", "write", "insert", "post", "expunge"],
    admin: ["lookup", "read", "write-seen", "write", "insert", "post", "expunge", "create", "delete", "admin"],
  };

  function applySharePreset(presetKey) {
    const set = new Set(sharePresets[presetKey] || sharePresets.read_seen);
    $$('#share-rights-checks input[name="right"]').forEach((cb) => {
      cb.checked = set.has(cb.value);
    });
  }

  async function loadShares() {
    const [shareData, mbData] = await Promise.all([
      api("GET", "/shares"),
      api("GET", "/mailboxes").catch(() => ({ mailboxes: [] })),
    ]);
    state.mailboxes = mbData.mailboxes || [];
    const emails = state.mailboxes.map((m) => m.email).sort();

    const fillMbSelect = (sel, emptyLabel) => {
      if (!sel) return;
      const prev = sel.value;
      if (!emails.length) {
        sel.innerHTML = `<option value="">${emptyLabel}</option>`;
        return;
      }
      sel.innerHTML = emails.map((e) => `<option value="${esc(e)}">${esc(e)}</option>`).join("");
      if (prev && emails.includes(prev)) sel.value = prev;
    };
    fillMbSelect($("#share-owner"), "Create a mailbox first…");
    fillMbSelect($("#share-user"), "Create a mailbox first…");
    if (emails.length > 1 && $("#share-owner").value === $("#share-user").value) {
      $("#share-user").value = emails.find((e) => e !== $("#share-owner").value) || emails[0];
    }

    const list = shareData.shares || [];
    $("#shares-tbody").innerHTML = list.length
      ? list.map((s) => `
        <tr>
          <td class="mono"><strong>${esc(s.owner)}</strong></td>
          <td class="mono">${esc(s.mailbox)}</td>
          <td class="mono">${esc(s.user)}</td>
          <td><div class="chip-list">${(s.rights || []).map((r) => `<span class="chip">${esc(r)}</span>`).join("")}</div></td>
          <td><button class="btn btn-danger btn-sm" data-del-share="${esc(JSON.stringify(s))}">Revoke</button></td>
        </tr>`).join("")
      : `<tr><td colspan="5" class="muted">No shared mailboxes configured.</td></tr>`;
  }

  // Security (Queue & Fail2ban)
  function parseBannedIPs(rawOutput) {
    const out = [];
    const ipRe = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
    let currentJail = "fail2ban";
    for (const line of String(rawOutput || "").split("\n")) {
      const jailMatch = line.match(/Banned in\s+([a-zA-Z0-9_-]+)|Status for the jail:\s*([a-zA-Z0-9_-]+)/i);
      if (jailMatch) {
        currentJail = jailMatch[1] || jailMatch[2] || currentJail;
      }
      if (/banned|ip list/i.test(line) || /^\s*(?:\d{1,3}\.){3}\d{1,3}/.test(line)) {
        const matches = line.match(ipRe) || [];
        for (const ip of matches) {
          if (!out.some((x) => x.ip === ip && x.jail === currentJail)) {
            out.push({ ip, jail: currentJail });
          }
        }
      }
    }
    return out;
  }

  async function loadSecurity() {
    const [qData, f2b] = await Promise.all([
      api("GET", "/queue").catch(() => ({ queue: [] })),
      api("GET", "/fail2ban").catch(() => ({ exit_code: 1, output: "Fail2ban unavailable" })),
    ]);

    const queue = qData.queue || [];
    const qPill = $("#queue-count-pill");
    qPill.textContent = `${queue.length} queued`;
    qPill.className = "pill " + (queue.length === 0 ? "pill-ok" : "pill-warn");

    $("#queue-tbody").innerHTML = queue.length
      ? queue.map((q) => {
          const recips = (q.recipients || []).map((r) => r.address).filter(Boolean).join(", ");
          const reason = q.recipients?.[0]?.delay_reason || "";
          const sizeStr = q.message_size ? fmtBytes(Number(q.message_size)) : "";
          return `
            <tr>
              <td class="mono"><strong>${esc(q.queue_id)}</strong></td>
              <td>${statusPill(q.queue_name === "active" ? "RUNNING" : q.queue_name)}</td>
              <td class="mono">${esc(q.sender || "—")}</td>
              <td class="mono">${esc(recips || "—")}</td>
              <td class="muted">${esc([sizeStr, reason].filter(Boolean).join(" — ") || "—")}</td>
              <td><button class="btn btn-danger btn-sm" data-del-queue="${esc(q.queue_id)}">Delete</button></td>
            </tr>`;
        }).join("")
      : `<tr><td colspan="6" class="muted">Mail queue is empty.</td></tr>`;

    const f2bText = f2b.output || "No Fail2ban output.";
    $("#f2b-output").textContent = f2bText;
    const f2bRunning = f2b.exit_code === 0 && !/not running/i.test(f2bText);
    const f2bPill = $("#f2b-status-pill");
    f2bPill.textContent = f2bRunning ? "Fail2ban Active" : "Not Running";
    f2bPill.className = "pill " + (f2bRunning ? "pill-ok" : "pill-err");

    const banned = parseBannedIPs(f2bText);
    $("#f2b-banned-tbody").innerHTML = banned.length
      ? banned.map((b) => `
        <tr>
          <td class="mono"><button type="button" class="btn btn-ghost btn-sm mono" data-inspect-ip="${esc(b.ip)}" title="Click to inspect PTR, organization, WHOIS &amp; route">${esc(b.ip)}</button></td>
          <td class="mono">${esc(b.jail)}</td>
          <td>
            <div class="btn-group">
              <button class="btn btn-secondary btn-sm" data-inspect-ip="${esc(b.ip)}">Inspect</button>
              <button class="btn btn-secondary btn-sm" data-quick-unban="${esc(b.ip)}">Unban</button>
            </div>
          </td>
        </tr>`).join("")
      : `<tr><td colspan="3" class="muted">No banned IPs detected.</td></tr>`;
  }

  // SSL / TLS Certificate Manager
  async function loadSSL() {
    const data = await api("GET", "/system/ssl");
    const pill = $("#ssl-status-pill");
    if (data.configured && data.key_matches && data.dms_active_tls) {
      pill.textContent = data.is_self_signed ? "TLS Active (Self-Signed)" : `TLS Active (${data.days_remaining}d left)`;
      pill.className = "pill " + (data.is_self_signed ? "pill-warn" : "pill-ok");
    } else if (data.configured) {
      pill.textContent = "Cert Present — DMS Reload Needed";
      pill.className = "pill pill-warn";
    } else {
      pill.textContent = "Not Configured";
      pill.className = "pill pill-err";
    }

    const warn = $("#ssl-warning-banner");
    if (data.warning) {
      warn.textContent = data.warning;
      warn.classList.remove("hidden");
    } else {
      warn.classList.add("hidden");
    }

    $("#ssl-info-tbody").innerHTML = `
      <tr><th style="width:200px;">Subject (CN)</th><td class="mono">${esc(data.subject || "—")}</td></tr>
      <tr><th>Issuer</th><td class="mono">${esc(data.issuer || "—")}</td></tr>
      <tr><th>SAN Domains</th><td class="mono">${esc((data.sans || []).join(", ") || "—")}</td></tr>
      <tr><th>Expires</th><td class="mono">${data.not_after ? `${esc(new Date(data.not_after).toLocaleString())} (${data.days_remaining} days left)` : "—"}</td></tr>
      <tr><th>Key Pair Match</th><td>${data.key_matches ? `<span class="pill pill-ok">Valid</span>` : `<span class="pill pill-err">No</span>`}</td></tr>
      <tr><th>Postfix TLS Level</th><td class="mono">${esc(data.postfix_tls_level || "unknown")}</td></tr>
      <tr><th>Postfix Chain Files</th><td class="mono">${esc(data.postfix_tls_chain || "—")}</td></tr>
    `;
  }

  // Access, TOTP 2FA, App Users & Special API Tokens
  async function loadAccess() {
    const [me, usersData, tokData] = await Promise.all([
      api("GET", "/auth/me"),
      api("GET", "/auth/users").catch(() => ({ users: [] })),
      api("GET", "/auth/tokens").catch(() => ({ tokens: [] })),
    ]);

    const pill = $("#totp-status-pill");
    if (!me.is_admin_user) {
      pill.textContent = "Sign in with username/password to manage 2FA";
      pill.className = "pill pill-muted";
      $("#totp-setup-controls").classList.add("hidden");
      $("#totp-disable-form").classList.add("hidden");
    } else if (me.totp_enabled) {
      pill.textContent = "TOTP 2FA Enabled";
      pill.className = "pill pill-ok";
      $("#totp-setup-controls").classList.add("hidden");
      $("#totp-setup-box").classList.add("hidden");
      $("#totp-disable-form").classList.remove("hidden");
    } else {
      pill.textContent = "Not Enabled";
      pill.className = "pill pill-warn";
      $("#totp-setup-controls").classList.remove("hidden");
      $("#totp-disable-form").classList.add("hidden");
    }

    const users = usersData.users || [];
    $("#users-tbody").innerHTML = users.length
      ? users.map((u) => `
        <tr>
          <td class="mono"><strong>${esc(u.username)}</strong></td>
          <td>${esc(u.role)}</td>
          <td class="mono">${esc((u.allowed_domains || []).join(", ") || "All")}</td>
          <td>${u.totp_enabled ? `<span class="pill pill-ok">Enabled</span>` : `<span class="muted">Off</span>`}</td>
          <td>${u.active ? `<span class="pill pill-ok">Active</span>` : `<span class="pill pill-err">Disabled</span>`}</td>
          <td class="mono">${u.last_login_at ? esc(new Date(u.last_login_at).toLocaleString()) : "Never"}</td>
          <td>
            <div class="btn-group">
              <button class="btn btn-secondary btn-sm" data-u-pass="${u.id}" data-u-name="${esc(u.username)}">Password</button>
              <button class="btn btn-secondary btn-sm" data-u-toggle="${u.id}" data-u-active="${u.active}">${u.active ? "Disable" : "Enable"}</button>
              ${u.totp_enabled ? `<button class="btn btn-secondary btn-sm" data-u-reset-2fa="${u.id}" data-u-name="${esc(u.username)}">Reset 2FA</button>` : ""}
              <button class="btn btn-danger btn-sm" data-u-del="${u.id}" data-u-name="${esc(u.username)}">Delete</button>
            </div>
          </td>
        </tr>`).join("")
      : `<tr><td colspan="7" class="muted">No app users found.</td></tr>`;

    const tokens = tokData.tokens || [];
    $("#tokens-tbody").innerHTML = tokens.length
      ? tokens.map((t) => `
        <tr>
          <td class="mono"><strong>${esc(t.name)}</strong></td>
          <td>${esc(t.role)}</td>
          <td class="mono">${esc((t.allowed_domains || []).join(", ") || "All")}</td>
          <td class="mono">${esc(new Date(t.created_at).toLocaleDateString())}</td>
          <td class="mono">${t.last_used_at ? esc(new Date(t.last_used_at).toLocaleString()) : "Never"}</td>
          <td><button class="btn btn-danger btn-sm" data-del-token="${t.id}">Revoke</button></td>
        </tr>`).join("")
      : `<tr><td colspan="6" class="muted">No special API tokens generated yet.</td></tr>`;
  }

  // Audit & Live SSE Logs
  async function loadAudit() {
    const data = await api("GET", "/audit-logs?limit=50");
    const list = data.audit_logs || [];
    $("#audit-tbody").innerHTML = list.length
      ? list.map((a) => `
        <tr>
          <td class="mono">${esc(new Date(a.created_at).toLocaleString())}</td>
          <td class="mono">${esc(a.actor)}</td>
          <td><strong>${esc(a.action)}</strong></td>
          <td class="mono">${esc(a.target)}</td>
          <td>${a.status_code < 400 ? `<span class="pill pill-ok">${a.status_code}</span>` : `<span class="pill pill-err">${a.status_code}</span>`}</td>
          <td class="mono">${esc(a.ip)}</td>
        </tr>`).join("")
      : `<tr><td colspan="6" class="muted">No audit events recorded yet.</td></tr>`;
  }

  async function toggleLogStream() {
    const btn = $("#log-toggle-btn");
    const term = $("#log-terminal");
    if (state.logAbort) {
      state.logAbort.abort();
      state.logAbort = null;
      btn.textContent = "Start Stream";
      return;
    }

    const params = new URLSearchParams({ lines: "80" });
    if ($("#log-service").value.trim()) params.set("service", $("#log-service").value.trim());
    if ($("#log-query").value.trim()) params.set("query", $("#log-query").value.trim());

    state.logAbort = new AbortController();
    btn.textContent = "Stop Stream";
    term.textContent = "";

    try {
      const resp = await fetch(`/api/v1/system/logs/stream?${params}`, {
        headers: authHeaders(),
        signal: state.logAbort.signal,
      });
      if (!resp.ok) throw new Error(`Log stream failed (${resp.status})`);
      const reader = resp.body.getReader();
      const dec = new TextDecoder();
      let buf = "";
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        const parts = buf.split("\n\n");
        buf = parts.pop() || "";
        for (const chunk of parts) {
          if (chunk.startsWith("data: ")) {
            try {
              const obj = JSON.parse(chunk.slice(6));
              term.textContent += (obj.line || "") + "\n";
              term.scrollTop = term.scrollHeight;
            } catch { /* ignore malformed chunk */ }
          }
        }
      }
    } catch (e) {
      if (e.name !== "AbortError") toast(e.message, true);
    } finally {
      state.logAbort = null;
      btn.textContent = "Start Stream";
    }
  }

  // Auth Tabs & Login Event Listeners
  $$(".auth-tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      $$(".auth-tab").forEach((t) => t.classList.toggle("active", t === tab));
      const isPass = tab.dataset.authTab === "password";
      $("#auth-password-form").classList.toggle("hidden", !isPass);
      $("#auth-token-form").classList.toggle("hidden", isPass);
    });
  });

  $("#auth-password-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const errEl = $("#auth-error");
    errEl.classList.add("hidden");
    try {
      const resp = await fetch("/api/v1/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: $("#login-username").value.trim(),
          password: $("#login-password").value,
          totp_code: $("#login-totp").value.trim(),
        }),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        if (data.code === "totp_required") {
          $("#login-totp-wrap").classList.remove("hidden");
          $("#login-totp").focus();
        }
        errEl.textContent = data.message || `Login failed (${resp.status})`;
        errEl.classList.remove("hidden");
        return;
      }
      state.mode = "jwt";
      state.secret = data.access_token;
      sessionStorage.setItem("mc_auth_mode", state.mode);
      sessionStorage.setItem("mc_auth_secret", state.secret);
      $("#login-password").value = "";
      $("#login-totp").value = "";
      hideAuth();
      loadCurrentView();
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    }
  });

  $("#auth-token-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const errEl = $("#auth-token-error");
    errEl.classList.add("hidden");
    state.mode = $("#auth-mode").value;
    state.secret = $("#auth-secret").value.trim();
    try {
      await api("GET", "/system/status");
      sessionStorage.setItem("mc_auth_mode", state.mode);
      sessionStorage.setItem("mc_auth_secret", state.secret);
      hideAuth();
      loadCurrentView();
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    }
  });

  // TOTP, App Users & Token Generator Events
  $("#totp-start-btn").addEventListener("click", async () => {
    try {
      const res = await api("POST", "/auth/totp/setup");
      $("#totp-secret-val").textContent = res.secret;
      $("#totp-uri-val").textContent = res.otpauth_uri;
      if (res.qr_data_url) {
        $("#totp-qr-img").src = res.qr_data_url;
      }
      $("#totp-setup-box").classList.remove("hidden");
    } catch (err) { toast(err.message, true); }
  });

  $("#new-user-gen-pass").addEventListener("click", () => {
    const pw = generateStrongPassword(16);
    const inp = $("#new-user-pass");
    inp.value = pw;
    inp.type = "text";
    navigator.clipboard?.writeText(pw).catch(() => {});
    toast("User password generated & copied");
  });

  $("#create-user-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const domains = String(fd.get("allowed_domains") || "").split(",").map((s) => s.trim()).filter(Boolean);
    try {
      await api("POST", "/auth/users", {
        username: String(fd.get("username")).trim(),
        password: String(fd.get("password")),
        role: String(fd.get("role")),
        allowed_domains: domains,
      });
      e.target.reset();
      $("#new-user-pass").type = "password";
      toast("App user created");
      loadAccess();
    } catch (err) { toast(err.message, true); }
  });

  $("#users-tbody").addEventListener("click", async (e) => {
    const btn = e.target.closest("button");
    if (!btn) return;
    try {
      if (btn.dataset.uPass) {
        const pw = prompt(`New password for ${btn.dataset.uName} (min 8 chars):`);
        if (!pw) return;
        await api("PATCH", `/auth/users/${btn.dataset.uPass}`, { password: pw });
        toast("User password updated");
      } else if (btn.dataset.uToggle) {
        const nextActive = btn.dataset.uActive !== "true";
        await api("PATCH", `/auth/users/${btn.dataset.uToggle}`, { active: nextActive });
        toast(nextActive ? "User enabled" : "User disabled");
        loadAccess();
      } else if (btn.dataset.uReset2fa) {
        if (!confirm(`Reset TOTP 2FA for ${btn.dataset.uName}?`)) return;
        await api("PATCH", `/auth/users/${btn.dataset.uReset2fa}`, { reset_totp: true });
        toast("User 2FA reset");
        loadAccess();
      } else if (btn.dataset.uDel) {
        if (!confirm(`Delete app user ${btn.dataset.uName}?`)) return;
        await api("DELETE", `/auth/users/${btn.dataset.uDel}`);
        toast("User deleted");
        loadAccess();
      }
    } catch (err) { toast(err.message, true); }
  });

  $("#copy-totp-secret").addEventListener("click", () => {
    navigator.clipboard.writeText($("#totp-secret-val").textContent);
    toast("TOTP secret copied");
  });

  $("#copy-totp-uri").addEventListener("click", () => {
    navigator.clipboard.writeText($("#totp-uri-val").textContent);
    toast("otpauth:// URI copied");
  });

  $("#totp-verify-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("POST", "/auth/totp/verify", { code: $("#totp-verify-code").value.trim() });
      $("#totp-verify-code").value = "";
      toast("TOTP 2FA enabled");
      loadAccess();
    } catch (err) { toast(err.message, true); }
  });

  $("#totp-disable-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("POST", "/auth/totp/disable", {
        password: $("#totp-disable-pass").value,
        code: $("#totp-disable-code").value.trim(),
      });
      e.target.reset();
      toast("TOTP 2FA disabled");
      loadAccess();
    } catch (err) { toast(err.message, true); }
  });

  $("#create-token-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const domains = String(fd.get("allowed_domains") || "").split(",").map((s) => s.trim()).filter(Boolean);
    try {
      const res = await api("POST", "/auth/tokens", {
        name: String(fd.get("name")).trim(),
        role: String(fd.get("role")),
        allowed_domains: domains,
      });
      e.target.reset();
      $("#new-token-val").textContent = res.token;
      $("#new-token-banner").classList.remove("hidden");
      toast("Special API token generated");
      loadAccess();
    } catch (err) { toast(err.message, true); }
  });

  $("#copy-new-token").addEventListener("click", () => {
    navigator.clipboard.writeText($("#new-token-val").textContent);
    toast("Special token copied");
  });

  $("#tokens-tbody").addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-del-token]");
    if (!btn) return;
    if (!confirm("Revoke this API token immediately?")) return;
    try {
      await api("DELETE", `/auth/tokens/${btn.dataset.delToken}`);
      toast("Token revoked");
      loadAccess();
    } catch (err) { toast(err.message, true); }
  });

  $("#sign-out-btn").addEventListener("click", () => {
    sessionStorage.removeItem("mc_auth_secret");
    state.secret = "";
    showAuth();
  });

  $("#main-nav").addEventListener("click", (e) => {
    const btn = e.target.closest(".nav-item");
    if (btn) switchView(btn.dataset.view);
  });

  $("#menu-toggle").addEventListener("click", () => {
    if ($("#sidebar").classList.contains("open")) closeSidebar();
    else openSidebar();
  });
  $("#sidebar-close").addEventListener("click", closeSidebar);
  $("#sidebar-backdrop").addEventListener("click", closeSidebar);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      closeSidebar();
      closeModal();
    }
  });
  $("#refresh-btn").addEventListener("click", loadCurrentView);
  $("#mailbox-filter").addEventListener("input", renderMailboxes);

  $("#copy-api-url").addEventListener("click", () => {
    navigator.clipboard.writeText($("#api-base-url").textContent);
    toast("API base URL copied");
  });

  // Create domain
  $("#create-domain-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      const domain = String(fd.get("domain")).trim();
      await api("POST", "/domains", {
        domain,
        max_mailboxes: Number(fd.get("max_mailboxes") || 0),
        default_quota: String(fd.get("default_quota") || "2G"),
        dkim_selector: String(fd.get("dkim_selector") || "mail"),
        generate_dkim: true,
      });
      e.target.reset();
      toast(`Domain ${domain} added`);
      await loadDomains();
      await loadDomainDNS(domain);
    } catch (err) { toast(err.message, true); }
  });

  // Domain table clicks
  $("#domains-tbody").addEventListener("click", async (e) => {
    const dnsBtn = e.target.closest("[data-dns-domain]");
    if (dnsBtn) return loadDomainDNS(dnsBtn.dataset.dnsDomain);

    const delBtn = e.target.closest("[data-del-domain]");
    if (delBtn) {
      const d = delBtn.dataset.delDomain;
      if (!confirm(`Delete domain ${d}?`)) return;
      try {
        await api("DELETE", `/domains/${encodeURIComponent(d)}`);
        toast(`Deleted ${d}`);
        loadDomains();
      } catch (err) { toast(err.message, true); }
    }
  });

  $("#verify-dns-btn").addEventListener("click", async () => {
    if (!state.selectedDomain) return;
    try {
      const report = await api("POST", `/domains/${encodeURIComponent(state.selectedDomain)}/dns/verify`);
      await loadDomainDNS(state.selectedDomain, report);
      toast(`DNS check: ${report.overall_status}`);
    } catch (err) { toast(err.message, true); }
  });

  $("#rotate-dkim-btn").addEventListener("click", async () => {
    if (!state.selectedDomain) return;
    const selector = prompt("Enter new DKIM selector (e.g. mail2027):", `mail${new Date().getFullYear()}`);
    if (!selector) return;
    try {
      await api("POST", `/domains/${encodeURIComponent(state.selectedDomain)}/dkim/rotate`, { selector });
      toast(`Rotated DKIM selector to ${selector}`);
      await loadDomainDNS(state.selectedDomain);
    } catch (err) { toast(err.message, true); }
  });

  $("#dns-tbody").addEventListener("click", (e) => {
    const btn = e.target.closest("[data-copy]");
    if (btn) {
      navigator.clipboard.writeText(btn.dataset.copy);
      toast("DNS value copied");
    }
  });

  // Mailbox domain change -> apply domain default quota
  $("#mb-domain").addEventListener("change", () => {
    const matched = (state.domains || []).find((d) => d.domain === $("#mb-domain").value);
    if (matched?.default_quota) {
      $("#mb-quota").value = matched.default_quota;
    }
  });

  // Password show/hide, generate, and copy controls
  $("#mb-toggle-pass").addEventListener("click", () => {
    const inp = $("#mb-password");
    const showing = inp.type === "text";
    inp.type = showing ? "password" : "text";
    $("#mb-toggle-pass").textContent = showing ? "Show" : "Hide";
  });

  $("#mb-gen-pass").addEventListener("click", () => {
    const pw = generateStrongPassword(16);
    const inp = $("#mb-password");
    inp.value = pw;
    inp.type = "text";
    $("#mb-toggle-pass").textContent = "Hide";
    navigator.clipboard?.writeText(pw).catch(() => {});
    toast("Strong password generated & copied");
  });

  $("#mb-copy-pass").addEventListener("click", () => {
    const pw = $("#mb-password").value;
    if (!pw) return toast("Enter or generate a password first", true);
    navigator.clipboard?.writeText(pw);
    toast("Password copied");
  });

  // Create mailbox
  $("#create-mailbox-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const localRaw = $("#mb-local").value.trim().toLowerCase();
    const localPart = localRaw.includes("@") ? localRaw.split("@")[0] : localRaw;
    const domain = $("#mb-domain").value.trim().toLowerCase();
    if (!localPart || !domain) {
      return toast("Enter a username and select a domain", true);
    }
    const email = `${localPart}@${domain}`;
    try {
      await api("POST", "/mailboxes", {
        email,
        password: $("#mb-password").value,
        quota: $("#mb-quota").value.trim(),
      });
      $("#mb-local").value = "";
      $("#mb-password").value = "";
      $("#mb-password").type = "password";
      $("#mb-toggle-pass").textContent = "Show";
      toast(`Mailbox ${email} created`);
      loadMailboxes();
    } catch (err) { toast(err.message, true); }
  });

  // In-page Action Modal helper (replaces browser prompt/confirm for reliable UX)
  function openModal(title, htmlContent) {
    $("#modal-title").textContent = title;
    $("#modal-body").innerHTML = htmlContent;
    $("#action-modal").classList.remove("hidden");
  }
  function closeModal() {
    $("#action-modal").classList.add("hidden");
    $("#modal-body").innerHTML = "";
  }
  $("#modal-close-btn").addEventListener("click", closeModal);
  $("#action-modal").addEventListener("click", (e) => {
    if (e.target.id === "action-modal") closeModal();
  });

  // Mailbox row actions
  $("#mailboxes-tbody").addEventListener("click", async (e) => {
    const t = e.target.closest("button");
    if (!t) return;
    try {
      if (t.dataset.mbWebmail) {
        const res = await api("POST", "/webmail/sso-token", { email: t.dataset.mbWebmail });
        window.open(res.webmail_url, "_blank", "noopener");
      } else if (t.dataset.mbPass) {
        const email = t.dataset.mbPass;
        openModal(`Change Password — ${email}`, `
          <form id="modal-pass-form" class="form-stack">
            <label class="field">
              <span>New password (min 8 characters)</span>
              <div class="input-group">
                <input id="modal-new-pass" type="password" minlength="8" placeholder="Enter new password" required style="flex:1;" />
                <button type="button" id="modal-toggle-pass" class="btn btn-secondary btn-sm">Show</button>
                <button type="button" id="modal-gen-pass" class="btn btn-secondary btn-sm">Generate</button>
              </div>
            </label>
            <div class="btn-group">
              <button type="submit" class="btn btn-primary">Update Password</button>
              <button type="button" class="btn btn-secondary" id="modal-cancel-btn">Cancel</button>
            </div>
          </form>
        `);
        $("#modal-cancel-btn").addEventListener("click", closeModal);
        $("#modal-toggle-pass").addEventListener("click", () => {
          const inp = $("#modal-new-pass");
          const showing = inp.type === "text";
          inp.type = showing ? "password" : "text";
          $("#modal-toggle-pass").textContent = showing ? "Show" : "Hide";
        });
        $("#modal-gen-pass").addEventListener("click", () => {
          const pw = generateStrongPassword(16);
          const inp = $("#modal-new-pass");
          inp.value = pw;
          inp.type = "text";
          $("#modal-toggle-pass").textContent = "Hide";
          navigator.clipboard?.writeText(pw).catch(() => {});
          toast("Password generated & copied");
        });
        $("#modal-pass-form").addEventListener("submit", async (ev) => {
          ev.preventDefault();
          try {
            await api("PATCH", `/mailboxes/${encodeURIComponent(email)}/password`, {
              password: $("#modal-new-pass").value,
            });
            closeModal();
            toast(`Password updated for ${email}`);
          } catch (err) { toast(err.message, true); }
        });
      } else if (t.dataset.mbQuota) {
        const email = t.dataset.mbQuota;
        openModal(`Update Quota — ${email}`, `
          <form id="modal-quota-form" class="form-stack">
            <label class="field">
              <span>Quota limit (e.g. 500M, 2G, 10G, or 0 for unlimited)</span>
              <input id="modal-new-quota" type="text" value="2G" required />
            </label>
            <div class="btn-group">
              <button type="submit" class="btn btn-primary">Save Quota</button>
              <button type="button" class="btn btn-secondary" id="modal-cancel-btn">Cancel</button>
            </div>
          </form>
        `);
        $("#modal-cancel-btn").addEventListener("click", closeModal);
        $("#modal-quota-form").addEventListener("submit", async (ev) => {
          ev.preventDefault();
          try {
            await api("PUT", `/mailboxes/${encodeURIComponent(email)}/quota`, {
              quota: $("#modal-new-quota").value.trim(),
            });
            closeModal();
            toast(`Quota updated for ${email}`);
            loadMailboxes();
          } catch (err) { toast(err.message, true); }
        });
      } else if (t.dataset.mbAr) {
        const targetEmail = t.dataset.mbAr;
        switchView("autoresponder");
        loadAutoResponderView(targetEmail);
      } else if (t.dataset.mbDel) {
        const email = t.dataset.mbDel;
        openModal(`Delete Mailbox — ${email}`, `
          <form id="modal-del-form" class="form-stack">
            <p class="muted" style="margin:0;">Are you sure you want to delete <strong class="mono">${esc(email)}</strong>?</p>
            <label class="checkbox-field">
              <input id="modal-purge-data" type="checkbox" />
              <span>Also permanently delete stored mail files (<code>/var/mail</code>)</span>
            </label>
            <div class="btn-group">
              <button type="submit" class="btn btn-danger">Delete Mailbox</button>
              <button type="button" class="btn btn-secondary" id="modal-cancel-btn">Cancel</button>
            </div>
          </form>
        `);
        $("#modal-cancel-btn").addEventListener("click", closeModal);
        $("#modal-del-form").addEventListener("submit", async (ev) => {
          ev.preventDefault();
          const purge = $("#modal-purge-data").checked ? "?purge_data=true" : "";
          try {
            await api("DELETE", `/mailboxes/${encodeURIComponent(email)}${purge}`);
            closeModal();
            toast(`Mailbox ${email} deleted`);
            loadMailboxes();
          } catch (err) { toast(err.message, true); }
        });
      }
    } catch (err) { toast(err.message, true); }
  });

  // Routing forms (Alias/Forwarder with Domain Dropdown + Pick/Type Destinations, Catch-All, Saved Destinations)
  $("#alias-dest-pick-add").addEventListener("click", () => {
    const val = $("#alias-dest-picker").value;
    if (!val) return;
    addAliasDestinations([val]);
    $("#alias-dest-picker").value = "";
  });

  $("#alias-dest-type-add").addEventListener("click", () => {
    const raw = $("#alias-dest-input").value;
    if (!raw.trim()) return;
    addAliasDestinations(raw.split(","));
    $("#alias-dest-input").value = "";
  });

  $("#alias-dest-chips").addEventListener("click", (e) => {
    const btn = e.target.closest("[data-remove-chip]");
    if (!btn) return;
    state.selectedAliasDests = state.selectedAliasDests.filter((d) => d !== btn.dataset.removeChip);
    renderAliasDestChips();
  });

  $("#create-alias-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const localRaw = $("#alias-local").value.trim().toLowerCase();
    const localPart = localRaw.includes("@") ? localRaw.split("@")[0] : localRaw;
    const domain = $("#alias-domain").value.trim().toLowerCase();
    if (!localPart || !domain) return toast("Enter source username and select a domain", true);

    // Include any destinations still typed in the text input
    const typedRaw = $("#alias-dest-input").value.trim();
    if (typedRaw) addAliasDestinations(typedRaw.split(","));
    if (!state.selectedAliasDests.length) return toast("Add at least one destination address", true);

    const source = `${localPart}@${domain}`;
    const dests = state.selectedAliasDests.slice();
    const shouldSave = $("#alias-save-new-dests").checked;

    try {
      await api("POST", "/aliases", { source, destinations: dests });

      // Optionally save new external destinations into reusable directory
      if (shouldSave) {
        const known = new Set([
          ...(state.mailboxes || []).map((m) => m.email),
          ...(state.savedDestinations || []).map((d) => d.email),
        ]);
        for (const d of dests) {
          if (!known.has(d)) {
            await api("POST", "/destinations", { email: d, label: "Forwarder" }).catch(() => {});
          }
        }
      }

      $("#alias-local").value = "";
      $("#alias-dest-input").value = "";
      state.selectedAliasDests = [];
      renderAliasDestChips();
      toast(`Forwarder ${source} created`);
      loadRouting();
    } catch (err) { toast(err.message, true); }
  });

  $("#catchall-dest-picker").addEventListener("change", () => {
    const val = $("#catchall-dest-picker").value;
    if (val) $("#catchall-dest-input").value = val;
  });

  $("#catchall-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const dom = $("#catchall-domain").value.trim().toLowerCase();
    const dest = $("#catchall-dest-input").value.trim().toLowerCase();
    if (!dom || !dest) return toast("Select a domain and destination", true);
    try {
      await api("PUT", `/domains/${encodeURIComponent(dom)}/catchall`, { destination: dest });
      toast(`Catch-all saved for ${dom}`);
      loadRouting();
    } catch (err) { toast(err.message, true); }
  });

  $("#delete-catchall-btn").addEventListener("click", async () => {
    const dom = $("#catchall-domain").value.trim().toLowerCase();
    if (!dom) return toast("Select a domain first", true);
    try {
      await api("DELETE", `/domains/${encodeURIComponent(dom)}/catchall`);
      toast(`Catch-all removed for ${dom}`);
      loadRouting();
    } catch (err) { toast(err.message, true); }
  });

  $("#create-dest-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("POST", "/destinations", {
        email: $("#new-dest-email").value.trim(),
        label: $("#new-dest-label").value.trim(),
      });
      e.target.reset();
      toast("Destination saved");
      loadRouting();
    } catch (err) { toast(err.message, true); }
  });

  $("#saved-dests-tbody").addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-del-saved-dest]");
    if (!btn) return;
    try {
      await api("DELETE", `/destinations/${btn.dataset.delSavedDest}`);
      toast("Saved destination removed");
      loadRouting();
    } catch (err) { toast(err.message, true); }
  });

  $("#aliases-tbody").addEventListener("click", async (e) => {
    const ca = e.target.closest("[data-del-catchall]");
    if (ca) {
      await api("DELETE", `/domains/${encodeURIComponent(ca.dataset.delCatchall)}/catchall`);
      toast("Catch-all removed");
      return loadRouting();
    }
    const al = e.target.closest("[data-del-alias-src]");
    if (al) {
      await api("DELETE", "/aliases", { source: al.dataset.delAliasSrc, destination: al.dataset.delAliasDst });
      toast("Destination removed");
      return loadRouting();
    }
    const allBtn = e.target.closest("[data-del-alias-all]");
    if (allBtn) {
      const src = allBtn.dataset.delAliasAll;
      const dests = JSON.parse(allBtn.dataset.delAliasDests || "[]");
      for (const dst of dests) {
        await api("DELETE", "/aliases", { source: src, destination: dst });
      }
      toast(`Deleted forwarder ${src}`);
      loadRouting();
    }
  });

  $("#create-relay-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api("POST", "/relays", {
        domain: String(fd.get("domain")).trim(),
        host: String(fd.get("host")).trim(),
        port: Number(fd.get("port") || 587),
        username: String(fd.get("username") || "").trim(),
        password: String(fd.get("password") || ""),
      });
      e.target.reset();
      toast("Relay saved");
      loadRouting();
    } catch (err) { toast(err.message, true); }
  });

  $("#relays-tbody").addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-del-relay]");
    if (!btn) return;
    await api("DELETE", `/relays/${encodeURIComponent(btn.dataset.delRelay)}`);
    toast("Relay removed");
    loadRouting();
  });

  // Auto-responder & Sieve handlers
  $("#ar-email").addEventListener("change", () => {
    const email = $("#ar-email").value.trim();
    if (email) loadMailboxAutoResponderAndSieve(email);
  });

  $("#ar-load-btn").addEventListener("click", () => {
    const email = $("#ar-email").value.trim();
    if (!email) return toast("Select a mailbox first", true);
    loadMailboxAutoResponderAndSieve(email).then(() => toast(`Reloaded settings for ${email}`));
  });

  $("#ar-forward-picker").addEventListener("change", () => {
    const val = $("#ar-forward-picker").value;
    if (val) $("#ar-forward").value = val;
  });

  $("#ar-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const email = $("#ar-email").value.trim();
    if (!email) return toast("Select a mailbox first", true);
    try {
      await api("PUT", `/mailboxes/${encodeURIComponent(email)}/autoresponder`, {
        enabled: $("#ar-enabled").checked,
        subject: $("#ar-subject").value.trim(),
        body: $("#ar-body").value,
        days: Number($("#ar-days").value || 1),
        start_date: $("#ar-start").value || "",
        end_date: $("#ar-end").value || "",
        forward_to: $("#ar-forward").value.trim(),
        keep_copy: $("#ar-keep-copy").checked,
      });
      toast(`Auto-responder saved for ${email}`);
      loadMailboxAutoResponderAndSieve(email);
    } catch (err) { toast(err.message, true); }
  });

  $("#sieve-mailbox-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const email = $("#ar-email").value.trim();
    if (!email) return toast("Select a mailbox first", true);
    try {
      await api("PUT", `/mailboxes/${encodeURIComponent(email)}/sieve`, {
        script: $("#sieve-mailbox-script").value,
      });
      toast(`Sieve script compiled & saved for ${email}`);
    } catch (err) { toast(err.message, true); }
  });

  $("#sieve-mailbox-clear").addEventListener("click", async () => {
    const email = $("#ar-email").value.trim();
    if (!email) return toast("Select a mailbox first", true);
    try {
      await api("PUT", `/mailboxes/${encodeURIComponent(email)}/sieve`, { script: "" });
      $("#sieve-mailbox-script").value = "";
      toast(`Sieve script removed for ${email}`);
      loadMailboxAutoResponderAndSieve(email);
    } catch (err) { toast(err.message, true); }
  });

  $("#sieve-global-pos").addEventListener("change", loadGlobalSieveScript);
  $("#sieve-global-reload").addEventListener("click", () => {
    loadGlobalSieveScript().then(() => toast("Global Sieve script reloaded"));
  });

  $("#sieve-global-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const pos = $("#sieve-global-pos").value || "before";
    try {
      await api("PUT", `/sieve/global/${pos}`, { script: $("#sieve-global-script").value });
      toast(`Global ${pos} Sieve rule saved`);
    } catch (err) { toast(err.message, true); }
  });

  // Shares
  $("#share-rights-preset").addEventListener("change", () => {
    applySharePreset($("#share-rights-preset").value);
  });

  $("#create-share-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const owner = $("#share-owner").value.trim();
    const user = $("#share-user").value.trim();
    const mailbox = $("#share-mailbox").value.trim();
    const rights = $$('#share-rights-checks input[name="right"]:checked').map((cb) => cb.value);
    if (!owner || !user) return toast("Select both owner and recipient mailboxes", true);
    if (owner === user) return toast("Owner and recipient must be different mailboxes", true);
    if (!rights.length) return toast("Select at least one ACL right", true);
    try {
      await api("POST", "/shares", { owner, mailbox, user, rights });
      toast(`Shared ${owner} (${mailbox}) with ${user}`);
      loadShares();
    } catch (err) { toast(err.message, true); }
  });

  $("#shares-tbody").addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-del-share]");
    if (!btn) return;
    const s = JSON.parse(btn.dataset.delShare);
    await api("DELETE", "/shares", { owner: s.owner, mailbox: s.mailbox, user: s.user });
    toast("Share revoked");
    loadShares();
  });

  // Queue & Fail2ban
  $("#refresh-queue-btn").addEventListener("click", () => {
    loadSecurity().then(() => toast("Queue & Fail2ban refreshed"));
  });

  $("#flush-queue-btn").addEventListener("click", async () => {
    try {
      await api("POST", "/queue/flush");
      toast("Queue flushed");
      loadSecurity();
    } catch (err) { toast(err.message, true); }
  });

  async function openIPInspectorModal(ip) {
    const cleanIP = String(ip || "").trim().split("/")[0];
    if (!cleanIP) return toast("Enter a valid IP address to inspect", true);

    openModal(`IP Intelligence — ${cleanIP}`, `<p class="muted">Querying PTR, RDAP / WHOIS organization details…</p>`);
    try {
      const info = await api("GET", `/fail2ban/inspect/${encodeURIComponent(cleanIP)}`);
      const ptrText = (info.ptr && info.ptr.length) ? info.ptr.join(", ") : "None (no Reverse DNS)";
      const fwdText = (info.forward_ips && info.forward_ips.length) ? info.forward_ips.join(", ") : "—";
      const statusText = (info.status && info.status.length) ? info.status.join(", ") : "—";

      $("#modal-body").innerHTML = `
        <div class="table-wrap" style="margin-bottom:12px;">
          <table>
            <tbody>
              <tr><th style="width:140px;">IP Address</th><td class="mono"><strong>${esc(info.ip)}</strong> ${info.is_private ? `<span class="pill pill-muted">Private</span>` : ""}</td></tr>
              <tr><th>PTR / Domain</th><td class="mono">${esc(ptrText)}</td></tr>
              <tr><th>Forward DNS</th><td class="mono">${esc(fwdText)}</td></tr>
              <tr><th>Company / Org</th><td><strong>${esc(info.organization || "Unknown")}</strong></td></tr>
              <tr><th>Network Name</th><td class="mono">${esc(info.network_name || "—")}</td></tr>
              <tr><th>CIDR / Range</th><td class="mono">${esc(info.range || "—")}</td></tr>
              <tr><th>Country</th><td>${esc(info.country || "—")}</td></tr>
              <tr><th>Abuse Contact</th><td class="mono">${esc(info.abuse_email || "—")}</td></tr>
              <tr><th>Registry Status</th><td class="muted">${esc(statusText)}</td></tr>
            </tbody>
          </table>
        </div>
        ${info.rdap_error ? `<div class="banner banner-warn">RDAP note: ${esc(info.rdap_error)}</div>` : ""}
        <div class="btn-group" style="margin-bottom:10px;">
          <button type="button" id="modal-trace-btn" class="btn btn-primary btn-sm">Trace Route</button>
          <button type="button" data-modal-f2b="ban" class="btn btn-danger btn-sm">Ban IP</button>
          <button type="button" data-modal-f2b="unban" class="btn btn-secondary btn-sm">Unban IP</button>
          <button type="button" data-modal-f2b="ignore" class="btn btn-secondary btn-sm">Whitelist</button>
        </div>
        <pre id="modal-trace-output" class="terminal-box hidden"></pre>
      `;

      $("#modal-trace-btn").addEventListener("click", async () => {
        const btn = $("#modal-trace-btn");
        const box = $("#modal-trace-output");
        btn.disabled = true;
        btn.textContent = "Tracing…";
        box.classList.remove("hidden");
        box.textContent = `Running route trace to ${info.ip} (up to 15 hops)…`;
        try {
          const traced = await api("GET", `/fail2ban/inspect/${encodeURIComponent(info.ip)}?trace=true`);
          box.textContent = traced.trace_route || traced.trace_error || "No route trace output returned.";
        } catch (err) {
          box.textContent = "Trace failed: " + err.message;
        } finally {
          btn.disabled = false;
          btn.textContent = "Trace Route";
        }
      });

      $("#modal-body").addEventListener("click", async (ev) => {
        const fBtn = ev.target.closest("[data-modal-f2b]");
        if (!fBtn) return;
        try {
          await api("POST", `/fail2ban/${fBtn.dataset.modalF2b}`, { ip: info.ip });
          toast(`Fail2ban ${fBtn.dataset.modalF2b} applied to ${info.ip}`);
          loadSecurity();
        } catch (err) { toast(err.message, true); }
      });
    } catch (err) {
      $("#modal-body").innerHTML = `<div class="form-error">${esc(err.message)}</div>`;
    }
  }

  $("#f2b-inspect-btn").addEventListener("click", () => {
    openIPInspectorModal($("#f2b-ip").value);
  });

  $("#f2b-banned-tbody").addEventListener("click", async (e) => {
    const inspectBtn = e.target.closest("[data-inspect-ip]");
    if (inspectBtn) {
      return openIPInspectorModal(inspectBtn.dataset.inspectIp);
    }
    const btn = e.target.closest("[data-quick-unban]");
    if (!btn) return;
    try {
      await api("POST", "/fail2ban/unban", { ip: btn.dataset.quickUnban });
      toast(`Unbanned ${btn.dataset.quickUnban}`);
      loadSecurity();
    } catch (err) { toast(err.message, true); }
  });

  $("#queue-tbody").addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-del-queue]");
    if (!btn) return;
    await api("DELETE", `/queue/${encodeURIComponent(btn.dataset.delQueue)}`);
    toast("Queued message deleted");
    loadSecurity();
  });

  $("#f2b-form").addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-f2b]");
    if (!btn) return;
    const ip = $("#f2b-ip").value.trim();
    if (!ip) return toast("Enter an IP or CIDR", true);
    try {
      await api("POST", `/fail2ban/${btn.dataset.f2b}`, { ip });
      toast(`Fail2ban ${btn.dataset.f2b} applied to ${ip}`);
      loadSecurity();
    } catch (err) { toast(err.message, true); }
  });

  // SSL Upload & Self-Signed Generation
  $("#ssl-upload-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("POST", "/system/ssl/upload", {
        fullchain_pem: $("#ssl-fullchain").value,
        privkey_pem: $("#ssl-privkey").value,
      });
      e.target.reset();
      toast("SSL certificate saved — DMS will reload TLS automatically");
      loadSSL();
    } catch (err) { toast(err.message, true); }
  });

  $("#ssl-selfsigned-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const extra = $("#ssl-extra-domains").value.split(",").map((s) => s.trim()).filter(Boolean);
    try {
      await api("POST", "/system/ssl/generate-self-signed", {
        domains: extra,
        days: Number($("#ssl-days").value || 365),
      });
      toast("Self-signed TLS certificate generated");
      loadSSL();
    } catch (err) { toast(err.message, true); }
  });

  // Logs
  $("#log-toggle-btn").addEventListener("click", toggleLogStream);
  $("#log-clear-btn").addEventListener("click", () => { $("#log-terminal").textContent = ""; });

  // Bootstrap
  if (!state.secret) {
    showAuth();
  } else {
    hideAuth();
    loadOverview().catch(() => {});
  }
})();
