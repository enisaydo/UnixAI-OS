/*
 * Trinity - API katmanı
 * Tüm backend çağrıları buradan geçer.
 */
const Settings = (() => {
  const KEY = "unixai.settings";
  const defaults = { userName: "" };
  let cache;
  const load = () => {
    if (cache) return cache;
    try { cache = { ...defaults, ...JSON.parse(localStorage.getItem(KEY) || "{}") }; }
    catch { cache = { ...defaults }; }
    return cache;
  };
  return {
    get: load,
    save(values) {
      cache = { ...load(), ...values };
      try { localStorage.setItem(KEY, JSON.stringify(cache)); } catch {}
      return cache;
    },
  };
})();

const Api = (() => {
  async function request(path, { method = "GET", body } = {}) {
    const s = Settings.get();
    const headers = { "Content-Type": "application/json" };
    if (s.userName) headers["X-UnixAI-User"] = encodeURIComponent(s.userName); // token raporlarında "kim" bilgisi
    const res = await fetch("/api" + path, { method, headers, body: body ? JSON.stringify(body) : undefined });
    const text = await res.text();
    let data;
    try { data = text ? JSON.parse(text) : {}; } catch { data = { raw: text }; }
    // Oturum düştüyse giriş ekranını göster
    if (res.status === 401 && data.authRequired && !path.startsWith("/auth/")) window.dispatchEvent(new Event("unixai:auth-required"));
    if (!res.ok) throw Object.assign(new Error(data.error || `HTTP ${res.status}`), { status: res.status, data });
    return data;
  }
  const qs = (q) => new URLSearchParams(Object.entries(q).filter(([, v]) => v)).toString();
  const enc = encodeURIComponent;

  return {
    health: (deep = false) => request(deep ? "/health?deep=1" : "/health"),
    me: () => request("/auth/me"),
    login: (username, password) => request("/auth/login", { method: "POST", body: { username, password } }),
    logout: () => request("/auth/logout", { method: "POST", body: {} }),

    overview: () => request("/overview"),
    servers: () => request("/servers"),
    saveServer: (server, original) => request("/servers", { method: "POST", body: { server, original } }),
    deleteServer: (name) => request(`/servers/${enc(name)}`, { method: "DELETE", body: {} }),
    importServers: (text) => request("/servers/import", { method: "POST", body: { text } }),
    testServer: (name, server) => request(`/servers/${enc(name)}/test`, { method: "POST", body: { server } }),
    snapshot: (name, run) => request(`/servers/${enc(name)}/snapshot${run ? `?run=${enc(run)}` : ""}`),
    raw: (name, run) => request(`/servers/${enc(name)}/raw${run ? `?run=${enc(run)}` : ""}`),
    serverHistory: (name) => request(`/servers/${enc(name)}/history`),

    runs: () => request("/runs"),
    run: (id) => request(`/runs/${enc(id)}`),
    startRun: (body) => request("/runs", { method: "POST", body }),
    collected: () => request("/collected"),

    chat: ({ messages, context }) => request("/chat", { method: "POST", body: { messages, context } }),
    agentSettings: () => request("/agent/settings"),
    saveAgentSettings: (s) => request("/agent/settings", { method: "POST", body: s }),
    tasks: (q = {}) => request(`/morpheus/tasks?${qs(q)}`),
    tracing: () => request("/tracing/status"),
    conversations: () => request("/agent/conversations"),
    conversation: (id) => request(`/agent/conversations/${enc(id)}`),
    mcpServer: () => request("/mcp/server"),
    createMcpToken: (name, readonly) => request("/mcp/tokens", { method: "POST", body: { name, readonly } }),
    deleteMcpToken: (id) => request(`/mcp/tokens/${enc(id)}`, { method: "DELETE", body: {} }),
    saveMcpOrigins: (allowedOrigins) => request("/mcp/origins", { method: "POST", body: { allowedOrigins } }),
    mcpConnections: () => request("/mcp/connections"),
    saveMcpConnection: (c) => request("/mcp/connections", { method: "POST", body: c }),
    deleteMcpConnection: (id) => request(`/mcp/connections/${enc(id)}`, { method: "DELETE", body: {} }),
    testMcpConnection: (id) => request(`/mcp/connections/${enc(id)}/test`, { method: "POST", body: {} }),

    morpheus: () => request("/integrations/morpheus"),
    saveMorpheus: (m) => request("/integrations/morpheus", { method: "POST", body: m }),
    testMorpheus: () => request("/integrations/morpheus/test", { method: "POST", body: {} }),
    remediations: (server) => request(`/remediations${server ? `?server=${enc(server)}` : ""}`),
    sendRemediation: (server, actionIndex, run) => request("/remediations", { method: "POST", body: { server, actionIndex, run } }),
    remediation: (id) => request(`/remediations/${enc(id)}`),
    remDecide: (id, action, body = {}) => request(`/remediations/${enc(id)}/${action}`, { method: "POST", body }),
    approvals: () => request("/approvals"),
    satellite: () => request("/integrations/satellite"),
    saveSatellite: (c) => request("/integrations/satellite", { method: "POST", body: c }),
    testSatellite: () => request("/integrations/satellite/test", { method: "POST", body: {} }),
    notify: () => request("/integrations/notify"),
    report: (days = 30) => request(`/report?days=${days}`),
    saveNotify: (c) => request("/integrations/notify", { method: "POST", body: c }),
    testNotify: (channel) => request("/integrations/notify/test", { method: "POST", body: { channel } }),
    satSummary: (refresh = false) => request(`/satellite/summary${refresh ? "?refresh=1" : ""}`),
    cveAnalyze: (cve, verify = true) => request("/cve/analyze", { method: "POST", body: { cve, verify } }),
    cveReports: () => request("/cve/reports"),
    cveReport: (id) => request(`/cve/reports/${enc(id)}`),
    cveSend: (id, host) => request(`/cve/reports/${enc(id)}/send`, { method: "POST", body: { host } }),
    vulns: () => request("/vulns"),
    vulnScan: (verify = true) => request("/vulns/scan", { method: "POST", body: { verify } }),
    vulnBag: (key) => request(`/vulns/${enc(key)}`),
    vulnBagScan: (key, verify = true) => request(`/vulns/${enc(key)}/scan`, { method: "POST", body: { verify } }),
    vulnBagSend: (key, severities, advisories) => request(`/vulns/${enc(key)}/send`, { method: "POST", body: { severities, advisories } }),
    erratum: (adv, server, refresh = false) => request(`/errata/${enc(adv)}?${new URLSearchParams({ ...(server ? { server } : {}), ...(refresh ? { refresh: "1" } : {}) })}`),
    shields: () => request("/shields"),
    shield: (id) => request(`/shields/${enc(id)}`),
    shieldGenerate: (server, advisory, mode) => request("/shields", { method: "POST", body: { server, advisory, mode } }),
    shieldUpdate: (id, body) => request(`/shields/${enc(id)}`, { method: "POST", body }),
    shieldDeploy: (id, mode) => request(`/shields/${enc(id)}/deploy`, { method: "POST", body: { mode } }),
    shieldRemove: (id) => request(`/shields/${enc(id)}/remove`, { method: "POST", body: {} }),
    shieldMark: (id, status) => request(`/shields/${enc(id)}/mark`, { method: "POST", body: { status } }),
    shieldDelete: (id) => request(`/shields/${enc(id)}`, { method: "DELETE" }),
    shieldAuto: () => request("/shields/auto", { method: "POST", body: {} }),
    shieldCfg: () => request("/integrations/shield"),
    saveShieldCfg: (c) => request("/integrations/shield", { method: "POST", body: c }),
    connection: () => request("/connection"),
    saveConnection: (c) => request("/connection", { method: "POST", body: c }),
    testConnection: (step) => request("/connection/test", { method: "POST", body: { step } }),
    settings: () => request("/settings"),
    saveSettings: (s) => request("/settings", { method: "POST", body: s }),
    prompts: () => request("/prompts"),
    savePrompts: (system) => request("/prompts", { method: "POST", body: { system } }),

    logs: () => request("/logs?limit=200"),
    audit: (q = {}) => request(`/audit?${qs(q)}`),
    a2a: (q = {}) => request(`/a2a?${qs(q)}`),
    oplogs: () => request("/oplogs"),
    oplog: (cat, q = {}) => request(`/oplogs/${enc(cat)}?${qs(q)}`),
    a2aItem: (id) => request(`/a2a/${enc(id)}`),
    log: (id) => request(`/logs/${enc(id)}`),
    usage: (q = {}) => request(`/usage?${qs(q)}`),
    usageToday: () => request("/usage/today"),
    limits: () => request("/limits"),
    saveLimits: (l) => request("/limits", { method: "POST", body: l }),
  };
})();

const API_CONTRACT = `GET  /api/health[?deep=1]        → { status, mode: "genai"|"demo", genai, auth, scheduler }
GET  /api/overview               → { servers[]: { name, host, tags, latest: { score, status, summary, headline, p1 } }, fleet, lastRun }
GET  /api/servers                → { servers[], defaults (SSH), sshKey }
POST /api/servers                ← { server: { name, host, port?, user?, keyFile?, tags[], enabled }, original? }
POST /api/servers/import         ← { text: "ad adres [kullanıcı] [port]\\n…" }
DELETE /api/servers/:name
POST /api/servers/:name/test     → { ok, output | error }          (SSH bağlantı testi)
GET  /api/servers/:name/snapshot[?run=]  → { metrics, findings, analysis, headline, previous }
GET  /api/servers/:name/raw[?run=]       → { sections: { <bölüm>: "<ham çıktı>" } }
GET  /api/servers/:name/history  → [{ runId, time, score, status, headline }]
GET  /api/runs                   → Run[]
GET  /api/runs/:id               → Run
POST /api/runs                   ← { mode: "collect"|"reanalyze"|"demo", servers?: string[], ai?: boolean }  → 202 Run
GET  /api/collected              → { sections[], servers[]: { name, sectionLines: { <bölüm>: satır } } }
POST /api/chat                   ← { messages: {role, content}[], context?: { server } | { fleet: true } } → { reply }
GET|POST /api/integrations/morpheus   ← { url, token, targetField: name|host, autoSend, autoSendPriority }  (MorpheusAI köprüsü)
POST /api/remediations           ← { server, actionIndex }  → MorpheusAI'de standartlara uygun düzeltme playbook'u
GET|POST /api/integrations/satellite  ← { url, user, password, organization, staleDays, insecureTls }  (Red Hat Satellite)
POST /api/cve/analyze            ← { cve, verify? }  → etki raporu: errata (RHSA), host'lar ve durumları
GET  /api/cve/reports[/:id]      POST /api/cve/reports/:id/send ← { host }  → MorpheusAI playbook'u   GET /api/satellite/summary
GET  /api/vulns                  → sunucu bazında zafiyet torbaları (özet, en yaygın CVE'ler)   POST /api/vulns/scan ← { verify? }
GET  /api/vulns/:sunucu          POST /api/vulns/:sunucu/scan   POST /api/vulns/:sunucu/send ← { severities[] | advisories[] }  → MorpheusAI playbook'u
GET  /api/report?days=30         → yönetim raporu (filo sağlığı, trend, P1, zafiyetler, otomasyon)
GET  /api/integrations/notify   POST /api/integrations/notify   POST /api/integrations/notify/test ← { channel? }  → Teams/Slack/webhook/e-posta
GET  /api/shields                POST /api/shields ← { server, advisory, mode? }  → sunucuya özel eBPF kalkanı (taslak)
GET  /api/shields/:id[/script?what=remove]   POST /api/shields/:id ← { mode, enabled[] }   POST /api/shields/:id/(deploy|remove|mark)
POST /api/shields/auto           GET|POST /api/integrations/shield
GET  /api/errata/:RHSA?server=&refresh=1 → errata içeriği (açıklama, çözüm, CVE, Bugzilla, paketler) + sunucuda kapatma adımları
GET  /api/remediations[?server=] → gönderilen düzeltmeler ve MorpheusAI'deki güncel durum
     Servisler arası / MCP: Authorization: Bearer <UNIXAI_API_TOKEN>
POST /mcp                        ← MCP (Streamable HTTP, JSON-RPC: initialize, tools/list, tools/call)  Authorization: Bearer <MCP token>
POST /api/chat                   ← { messages, context? }  → ajan: { reply, trace[], conversationId, mode }
GET  /api/agent/conversations[/:id]   GET|POST /api/agent/settings   GET /api/mcp/server
POST /api/mcp/tokens  ← { name, readonly }  → { token } (bir kez)     POST /api/mcp/origins ← { allowedOrigins[] }
GET|POST /api/mcp/connections   POST /api/mcp/connections/:id/test   POST /api/servers/:name/diagnostic ← { check, params }
GET  /api/audit?from=&to=&user=&q=&failed=1  → işlem kayıtları (kim, ne zaman, ne yaptı, sonuç)
GET  /api/connection             → GenAI bağlantısı (gizli alanlar maskeli)
POST /api/connection             ← { tms: { url, method, body, headers[] }, chat: { url, model, modelField, headers[], bodyExtra }, insecureTls, timeoutMs }
POST /api/connection/test        ← { step: "token"|"chat" }   → { token: { ok }, chat?: { ok, reply } }
GET  /api/settings / POST        ← { ssh, schedule, analysis, thresholds }
GET  /api/prompts / POST         ← { system }
GET  /api/usage?from=&to=&user=&kind=   GET /api/usage/today   GET|POST /api/limits
GET  /api/logs                   GET /api/logs/:id   (GenAI istek/cevapları, gizli alanlar maskeli)

Akış:  Ayarlar'daki Token URL ──(body+header)──▶ token ──▶ Chat URL (Authorization: Bearer <token>, model, messages)
Run = { id, trigger: manual|schedule|reanalyze|demo, status: running|done|partial|failed, ai, servers[]: { name, collect, analysis, score, status, error } }`;
