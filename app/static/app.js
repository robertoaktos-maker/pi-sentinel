/* Pi-Sentinel v3 — Light Mode Network Monitoring UI Controller */

const state = {
  view: "overview",
  ip: window.location.hostname || "192.168.0.102",
  authUser: "",
  authRole: "",
  totpEnabled: false,
  lastSuccessTs: 0,
  overview: null,
  events: [],
  eventFilter: "all",
  selectedEventId: null,
  lanDevices: [],
  lanFilter: "all",
  arpStatus: null,
  chartMode: "wan24",
  wanSla24: null,
  wanSla7d: null,
  dnsData: null,
  dnsServices: null,
  dnsFilter: "recent",
  wifiAps: [],
  wifiStatus: {},
  wifiFilter: "all",
  usbData: null,
  cameras: [],
  camLiveTimers: {},
  aiHistory: [],
};

const VALID_VIEWS = ["overview", "lan", "dns", "wifi", "usb", "cameras", "soc", "ai", "settings"];

const DEFAULT_MODELS = {
  gemini: "gemini-3.5-flash-lite",
  groq: "llama-3.3-70b-versatile",
  openai: "gpt-4o-mini",
  ollama: "llama3.2",
  none: "",
};

/* ==================== UTILITIES ==================== */
function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (m) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[m]));
}

/* Safe JS-string-inside-HTML-attribute escaper (blocks Stored XSS in onclick="fn('...')" even from rogue Wi-Fi SSIDs/hostnames) */
function escJsAttr(s) {
  return String(s ?? "")
    .replace(/\\/g, "\\\\")
    .replace(/'/g, "\\u0027")
    .replace(/"/g, "\\u0022")
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026")
    .replace(/\r/g, "\\u000d")
    .replace(/\n/g, "\\u000a")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
}

function fmtClock(ts) {
  if (!ts) return "--:--";
  return new Date(ts * 1000).toLocaleTimeString("pt-BR", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function fmtShortTime(ts) {
  if (!ts) return "--:--";
  const d = new Date(ts * 1000);
  const now = new Date();
  const sameDay = d.toDateString() === now.toDateString();
  if (sameDay) {
    return d.toLocaleTimeString("pt-BR", { hour: "2-digit", minute: "2-digit" });
  }
  return d.toLocaleString("pt-BR", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
}

function fmtUptime(sec) {
  if (!sec) return "--";
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

function toast(msg, kind = "") {
  const stack = document.getElementById("toast-stack");
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.textContent = msg;
  stack.appendChild(el);
  setTimeout(() => {
    el.remove();
  }, 3400);
}

function showGlobalNotice(message, critical = false) {
  const box = document.getElementById("global-notice");
  const txt = document.getElementById("global-notice-text");
  const lastStr = state.lastSuccessTs
    ? ` Última atualização bem-sucedida às ${fmtClock(state.lastSuccessTs)}.`
    : "";
  txt.textContent = `${message}${lastStr}`;
  box.className = `notice-banner visible ${critical ? "crit" : ""}`;
}

function clearGlobalNotice() {
  document.getElementById("global-notice").className = "notice-banner";
}

async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...opts,
  });
  if (res.status === 401 && !path.startsWith("/api/auth/")) {
    window.location.href = "/login";
    throw new Error("Sessão expirada");
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.detail || data.text || `Erro HTTP ${res.status}`);
  }
  return data;
}

async function logoutSession() {
  try { await fetch("/api/auth/logout", { method: "POST" }); } catch (e) {}
  window.location.href = "/login";
}

/* Safe Lightweight Markdown Renderer */
function renderMarkdown(raw) {
  const safe = esc(raw || "");
  const lines = safe.split("\n");
  let html = "";
  let inUl = false;
  let inOl = false;
  let inCode = false;

  const closeLists = () => {
    if (inUl) { html += "</ul>"; inUl = false; }
    if (inOl) { html += "</ol>"; inOl = false; }
  };

  const inlineFmt = (t) =>
    t
      .replace(/`([^`]+)`/g, "<code>$1</code>")
      .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
      .replace(/\*([^*]+)\*/g, "<em>$1</em>");

  for (const line of lines) {
    if (line.trim().startsWith("```")) {
      closeLists();
      if (!inCode) { html += "<pre><code>"; inCode = true; }
      else { html += "</code></pre>"; inCode = false; }
      continue;
    }
    if (inCode) { html += line + "\n"; continue; }

    const t = line.trim();
    if (!t) { closeLists(); continue; }

    const h = t.match(/^(#{1,3})\s+(.*)$/);
    if (h) {
      closeLists();
      html += `<h${h[1].length}>${inlineFmt(h[2])}</h${h[1].length}>`;
      continue;
    }
    const ul = t.match(/^[-*•]\s+(.*)$/);
    if (ul) {
      if (inOl) { html += "</ol>"; inOl = false; }
      if (!inUl) { html += "<ul>"; inUl = true; }
      html += `<li>${inlineFmt(ul[1])}</li>`;
      continue;
    }
    const ol = t.match(/^\d+[.)]\s+(.*)$/);
    if (ol) {
      if (inUl) { html += "</ul>"; inUl = false; }
      if (!inOl) { html += "<ol>"; inOl = true; }
      html += `<li>${inlineFmt(ol[1])}</li>`;
      continue;
    }
    closeLists();
    html += `<p>${inlineFmt(t)}</p>`;
  }
  closeLists();
  if (inCode) html += "</code></pre>";
  return `<div class="md">${html}</div>`;
}

/* ==================== SEVERITY / STATUS LABELS ==================== */
function severityBadge(sev) {
  switch (sev) {
    case "critical": return '<span class="badge badge-crit">Crítico</span>';
    case "high":
    case "medium": return '<span class="badge badge-warn">Atenção</span>';
    case "ok": return '<span class="badge badge-ok">Operacional</span>';
    default: return '<span class="badge badge-neutral">Informativo</span>';
  }
}

const CAT_LABELS = {
  disponibilidade: "Disponibilidade",
  seguranca: "Segurança",
  inventario: "Inventário",
};
const CONF_LABELS = {
  observado: "Observado",
  suspeito: "Suspeito",
  confirmado: "Confirmado",
};
const SIT_LABELS = {
  em_analise: "Em análise",
  em_correcao: "Em correção",
  resolvido: "Resolvido",
  inconclusivo: "Inconclusivo",
};

function categoryBadge(cat) {
  const lbl = CAT_LABELS[cat] || cat || "Sistema";
  if (cat === "seguranca") return `<span class="badge badge-crit">${esc(lbl)}</span>`;
  if (cat === "disponibilidade") return `<span class="badge badge-warn">${esc(lbl)}</span>`;
  return `<span class="badge badge-neutral">${esc(lbl)}</span>`;
}

function confidenceBadge(conf) {
  const lbl = CONF_LABELS[conf] || conf || "Observado";
  if (conf === "confirmado") return `<span class="badge badge-primary">${esc(lbl)}</span>`;
  if (conf === "suspeito") return `<span class="badge badge-warn">${esc(lbl)}</span>`;
  return `<span class="badge badge-neutral">${esc(lbl)}</span>`;
}

function situationBadge(sit, fallbackStatus) {
  const s = sit || (fallbackStatus === "resolved" ? "resolvido" : "em_analise");
  const lbl = SIT_LABELS[s] || s;
  if (s === "resolvido") return `<span class="badge badge-ok">${esc(lbl)}</span>`;
  if (s === "em_correcao") return `<span class="badge badge-primary">${esc(lbl)}</span>`;
  if (s === "inconclusivo") return `<span class="badge badge-neutral">${esc(lbl)}</span>`;
  return `<span class="badge badge-warn">${esc(lbl)}</span>`;
}

function eventStatusBadge(status, situation) {
  return situationBadge(situation, status);
}

function eventOriginLabel(kind) {
  switch (kind) {
    case "device_new":
    case "device_offline":
    case "device_online": return "Rede LAN";
    case "wifi_alert": return "Radar Wi-Fi";
    case "dns_block":
    case "dns_suspicious": return "DNS";
    case "service_down":
    case "service_up":
    case "wan_ip_change":
    case "system_reboot":
    case "hardware_alert": return "Serviços / Pi";
    case "usb_mount":
    case "usb_unmount": return "Armazenamento";
    case "honeypot_hit": return "Honeypot";
    case "arp_spoof": return "ARP / MITM";
    case "auth_bruteforce": return "Acesso / SSH";
    default: return "Sistema";
  }
}

function normalizeEventTitle(e) {
  return e.title || "Evento";
}

/* ==================== NAVIGATION ==================== */
function toggleSidebar(open) {
  document.getElementById("sidebar").classList.toggle("open", open);
  document.getElementById("sidebar-overlay").classList.toggle("open", open);
}

function navigate(view) {
  if (view === "timeline") view = "overview";
  if (!VALID_VIEWS.includes(view)) view = "overview";
  state.view = view;
  window.location.hash = view;
  toggleSidebar(false);

  document.querySelectorAll(".view").forEach((el) => el.classList.remove("active"));
  document.getElementById(`view-${view}`).classList.add("active");
  document.querySelectorAll(".nav-item[data-view]").forEach((btn) => {
    const isCurrent = btn.dataset.view === view;
    btn.classList.toggle("active", isCurrent);
    btn.setAttribute("aria-current", isCurrent ? "page" : "false");
  });

  if (view !== "cameras") stopAllCameraLive();
  if (view === "overview") refreshOverview();
  if (view === "lan") loadLan();
  if (view === "dns") loadDns();
  if (view === "wifi") loadWifi();
  if (view === "usb") loadUsb();
  if (view === "cameras") loadCameras();
  if (view === "soc") loadSocCenter();
  if (view === "ai") { renderAiHistory(); loadAiEvidence(); }
  if (view === "settings") loadSettings();
  window.SentinelAvatar?.onNavigate(view);
}

function refreshCurrentView() {
  navigate(state.view);
}

/* ==================== DETAIL SIDE PANEL & MODAL ==================== */
let _lastFocusEl = null;

function openDetail(title, bodyHtml) {
  _lastFocusEl = document.activeElement;
  document.getElementById("drawer-title").textContent = title;
  document.getElementById("drawer-body").innerHTML = bodyHtml;
  document.getElementById("drawer-backdrop").classList.add("open");
  const drawer = document.getElementById("detail-drawer");
  drawer.classList.add("open");
  const firstBtn = drawer.querySelector("button, input, a");
  if (firstBtn) firstBtn.focus();
}

function closeDetail() {
  document.getElementById("drawer-backdrop").classList.remove("open");
  document.getElementById("detail-drawer").classList.remove("open");
  state.selectedEventId = null;
  document.querySelectorAll("tbody tr.selected").forEach((r) => r.classList.remove("selected"));
  if (_lastFocusEl && typeof _lastFocusEl.focus === "function") {
    _lastFocusEl.focus();
  }
}

let _modalConfirmFn = null;
function openModal({ title, body, extraHtml = "", confirmLabel = "Confirmar", danger = false, onConfirm }) {
  document.getElementById("modal-title").textContent = title;
  document.getElementById("modal-body").textContent = body;
  document.getElementById("modal-extra").innerHTML = extraHtml;
  const btn = document.getElementById("modal-confirm-btn");
  btn.textContent = confirmLabel;
  btn.className = danger ? "btn btn-danger" : "btn btn-primary";
  _modalConfirmFn = onConfirm;
  btn.onclick = async () => {
    btn.disabled = true;
    try {
      if (_modalConfirmFn) await _modalConfirmFn();
      closeModal();
    } finally {
      btn.disabled = false;
    }
  };
  document.getElementById("modal-backdrop").classList.add("open");
}

function closeModal() {
  document.getElementById("modal-backdrop").classList.remove("open");
}

document.addEventListener("keydown", (ev) => {
  if (ev.key === "Escape") {
    closeModal();
    closeDetail();
    toggleSidebar(false);
  }
});

/* ==================== 1. VISÃO GERAL ==================== */
async function refreshOverview() {
  try {
    const slaHours = state.chartMode === "wan7d" ? 168 : 24;
    const [ov, tl, sla] = await Promise.all([
      api("/api/overview"),
      api("/api/timeline?limit=80"),
      api(`/api/wan/sla?hours=${slaHours}`).catch(() => null),
    ]);
    if (ov && ov.ui_build && _UI_BUILD_META && ov.ui_build !== _UI_BUILD_META) {
      _triggerUiAutoReload(ov.ui_build);
      return;
    }
    state.overview = ov;
    refreshRemediationGuide(false);
    refreshPiHealthChart(false);
    state.events = tl.events || [];
    if (sla) {
      if (slaHours === 168) state.wanSla7d = sla;
      else state.wanSla24 = sla;
    }
    state.lastSuccessTs = Math.floor(Date.now() / 1000);
    clearGlobalNotice();
    renderOverview(ov);
    renderEventsTable();
  } catch (e) {
    showGlobalNotice("Falha ao atualizar a Visão geral.", true);
    document.getElementById("ov-monitor-badge").className = "badge badge-crit";
    document.getElementById("ov-monitor-badge").textContent = "Indisponível";
    document.getElementById("mobile-status-badge").className = "badge badge-crit";
    document.getElementById("mobile-status-badge").textContent = "Indisponível";
  }
}

function renderOverview(d) {
  const sys = d.system || {};
  const stark = d.stark || {};
  const posture = d.posture || {};
  const counts = d.counts || {};
  const svcs = stark.services || {};
  const ip = sys.ip || state.ip;
  state.ip = ip;

  // Sidebar & External links
  document.getElementById("sb-host").textContent = ip;
  document.getElementById("sb-temp").textContent = `${sys.temp_c ?? "--"}°C`;
  const sbClk = document.getElementById("sb-clock");
  if (sbClk) {
    const mhz = sys.cpu_clock_mhz != null ? `${sys.cpu_clock_mhz} MHz` : "--";
    const vlt = sys.core_volts != null ? `${Number(sys.core_volts).toFixed(2)}V` : "--";
    sbClk.textContent = `${mhz} • ${vlt}`;
  }
  document.getElementById("sb-ram").textContent = `${sys.mem_used_mb || 0}/${sys.mem_total_mb || 0} MB`;
  document.getElementById("nav-ext-files").href = `http://${ip}:${d.filebrowser_port}`;
  document.getElementById("nav-ext-adguard").href = `http://${ip}:${d.adguard.port}`;
  const deskLink = document.getElementById("nav-ext-desk");
  if (deskLink && d.desk_url_token) {
    deskLink.href = `/desk?token=${encodeURIComponent(d.desk_url_token)}`;
  }

  document.getElementById("nav-cnt-lan").textContent = counts.lan_devices ?? 0;
  document.getElementById("nav-cnt-dns").textContent = (d.adguard?.stats?.num_dns_queries ?? 0).toLocaleString("pt-BR");
  document.getElementById("nav-cnt-wifi").textContent = counts.wifi_aps ?? 0;
  document.getElementById("nav-cnt-usb").textContent = counts.usb_mounts ?? 0;
  const navCam = document.getElementById("nav-cnt-cameras");
  if (navCam) navCam.textContent = counts.cameras ?? 0;

  const openCount = state.events.filter((e) => e.status !== "resolved").length;
  const navAl = document.getElementById("nav-cnt-alerts");
  navAl.textContent = openCount > 0 ? String(openCount) : "";
  navAl.className = openCount > 0 ? "nav-count has-alert" : "nav-count";

  // Header status & timestamp
  const svcList = Object.values(svcs);
  const svcOnline = svcList.filter((s) => s.ok).length;
  const svcTotal = svcList.length || 4;
  const hasDown = svcOnline < svcTotal;

  const monBadge = document.getElementById("ov-monitor-badge");
  const mobBadge = document.getElementById("mobile-status-badge");
  if (hasDown || posture.level === "critical") {
    monBadge.className = mobBadge.className = "badge badge-crit";
    monBadge.textContent = mobBadge.textContent = hasDown ? "Crítico — serviço indisponível" : "Crítico";
  } else if (openCount > 0 || posture.level === "warning") {
    monBadge.className = mobBadge.className = "badge badge-warn";
    monBadge.textContent = mobBadge.textContent = "Atenção";
  } else {
    monBadge.className = mobBadge.className = "badge badge-ok";
    monBadge.textContent = mobBadge.textContent = "Operacional";
  }

  document.getElementById("ov-last-update").textContent = `Atualizado às ${fmtClock(state.lastSuccessTs)}`;
  const wd = stark.watchdog || {};
  document.getElementById("ov-watchdog-meta").textContent = wd.online
    ? `Monitor externo (${wd.host || "PC"}) ativo há ${wd.last_seen_sec}s`
    : "";

  // Compact Status Strip
  document.getElementById("strip-services").textContent = `${svcOnline}/${svcTotal}`;
  const sb = document.getElementById("strip-services-badge");
  sb.className = hasDown ? "badge badge-crit" : "badge badge-ok";
  sb.textContent = hasDown ? "Indisponível" : "Operacional";
  document.getElementById("strip-services-sub").textContent = hasDown
    ? svcList.filter((s) => !s.ok).map((s) => s.name).join(", ")
    : "DNS, Wi-Fi, FileBrowser e Samba";

  document.getElementById("strip-lan").textContent = counts.lan_devices ?? 0;
  const lb = document.getElementById("strip-lan-badge");
  const unknownLan = counts.lan_untrusted ?? 0;
  lb.className = unknownLan > 0 ? "badge badge-warn" : "badge badge-ok";
  lb.textContent = unknownLan > 0 ? `${unknownLan} pendente(s)` : "Verificados";
  document.getElementById("strip-lan-sub").textContent = "Dispositivos observados na LAN";

  document.getElementById("strip-alerts").textContent = openCount;
  const ab = document.getElementById("strip-alerts-badge");
  ab.className = openCount > 0 ? "badge badge-warn" : "badge badge-ok";
  ab.textContent = openCount > 0 ? "Revisar" : "Sem pendências";
  document.getElementById("strip-alerts-sub").textContent = `${state.events.length} registro(s) no histórico`;

  document.getElementById("strip-wifi").textContent = counts.wifi_aps ?? 0;
  const wb = document.getElementById("strip-wifi-badge");
  const wMode = d.wids?.mode || "offline";
  wb.className = wMode === "monitor" ? "badge badge-ok" : wMode === "scan_fallback" ? "badge badge-warn" : "badge badge-crit";
  wb.textContent = wMode === "monitor" ? "Monitor" : wMode === "scan_fallback" ? "Varredura" : "Indisponível";
  document.getElementById("strip-wifi-sub").textContent = d.wids?.current_channel
    ? `Canal ${d.wids.current_channel} • ${d.wids.frames_seen || 0} frames`
    : "Interface wlan1";

  // Single ice-blue focal point rule:
  // If real hourly DNS activity series exists (sum > 0), render Activity Chart with #EAF1FF -> #F0FAFF fill;
  // otherwise omit chart and apply ice-blue highlight to the compact status strip.
  const series = (d.adguard?.stats?.series_24h || []).map(Number);
  const blockedSeries = (d.adguard?.stats?.blocked_24h || []).map(Number);
  const seriesSum = series.reduce((acc, v) => acc + v, 0);
  const chartPanel = document.getElementById("ov-activity-panel");
  const statusStrip = document.getElementById("ov-status-strip");
  renderOverviewChart(d, statusStrip, chartPanel);
  renderSpeedAndPublicIpBar(d.internet_quality || {});

  // Compact Pi Health
  document.getElementById("ov-pi-uptime").textContent = `Ativo há ${fmtUptime(sys.uptime_sec)}`;
  const ramPct = sys.mem_total_mb ? Math.round((sys.mem_used_mb / sys.mem_total_mb) * 100) : 0;
  document.getElementById("ov-ram-pct").textContent = `${ramPct}%`;
  document.getElementById("ov-ram-detail").textContent = `${sys.mem_used_mb || 0} / ${sys.mem_total_mb || 0} MB`;
  const ramM = document.getElementById("ov-ram-meter");
  ramM.className = `meter ${ramPct > 80 ? "crit" : ramPct > 65 ? "warn" : "ok"}`;
  ramM.firstElementChild.style.width = `${ramPct}%`;

  const temp = sys.temp_c || 0;
  const tempPct = Math.min(100, Math.round((temp / 85) * 100));
  document.getElementById("ov-temp-val").textContent = `${sys.temp_c ?? "--"}°C`;
  document.getElementById("ov-load-detail").textContent = `Carga ${sys.load_1m ?? "--"}`;
  const tempM = document.getElementById("ov-temp-meter");
  tempM.className = `meter ${temp >= 75 ? "crit" : temp >= 65 ? "warn" : "ok"}`;
  tempM.firstElementChild.style.width = `${tempPct}%`;

  const diskUsedPct = sys.disk_total_gb
    ? Math.round(((sys.disk_total_gb - sys.disk_free_gb) / sys.disk_total_gb) * 100)
    : 0;
  document.getElementById("ov-disk-free").textContent = `${sys.disk_free_gb ?? "--"} GB`;
  document.getElementById("ov-disk-detail").textContent = `livres de ${sys.disk_total_gb ?? "--"} GB`;
  document.getElementById("ov-disk-meter").firstElementChild.style.width = `${diskUsedPct}%`;

  let powerPill = "";
  if (sys.cpu_clock_mhz != null) {
    const clkCls = sys.throttled_now ? "badge-crit" : "badge-ok";
    const clkMax = sys.cpu_clock_max_mhz || 1200;
    powerPill += `<span class="badge ${clkCls} mono">Clock CPU: ${sys.cpu_clock_mhz}/${clkMax} MHz${sys.throttled_now ? " (Reduzido)" : " (OK)"}</span>`;
  }
  if (sys.core_volts != null) {
    powerPill += `<span class="badge ${sys.undervoltage_now ? "badge-crit" : "badge-ok"} mono">Tensão Core: ${Number(sys.core_volts).toFixed(4)}V</span>`;
  }
  if (sys.undervoltage_now) {
    powerPill += `<span class="badge badge-crit" title="vcgencmd get_throttled=${esc(sys.throttled_hex)}">Energia 5V: Subtensão ativa (${esc(sys.throttled_hex)})</span>`;
  } else if (sys.undervoltage_past) {
    powerPill += `<span class="badge badge-warn" title="vcgencmd get_throttled=${esc(sys.throttled_hex)}">Energia 5V: Subtensão desde o boot (${esc(sys.throttled_hex)})</span>`;
  } else if (sys.throttled_hex) {
    powerPill += `<span class="badge badge-ok">Energia 5V: Normal (${esc(sys.throttled_hex)})</span>`;
  }

  let extraPills = powerPill;
  const wan = d.wan || {};
  if (wan.code) {
    const wanCls = wan.code === "all_ok" ? "badge-ok" : "badge-crit";
    const wanTxt = wan.code === "all_ok"
      ? `Internet (WAN): ${wan.wan_ms ?? "--"} ms`
      : wan.label;
    extraPills += `<span class="badge ${wanCls}">${esc(wanTxt)}</span>`;
  }
  const hp = d.honeypot || {};
  if (hp.enabled && (hp.active_ports || []).length) {
    extraPills += `<span class="badge ${hp.hits_24h > 0 ? "badge-crit" : "badge-ok"}">Honeypot: ${hp.active_ports.join(",")} (${hp.hits_24h || 0})</span>`;
  }
  const arp = d.arp_guard || {};
  if (arp.enabled) {
    extraPills += `<span class="badge ${arp.gateway_ok ? "badge-ok" : "badge-crit"}">ARP Guard: ${esc(arp.status_label || "Ativo")}</span>`;
  }
  const tgb = d.telegram_bot || {};
  if (tgb.running) {
    extraPills += `<span class="badge badge-ok">Bot Telegram: ${tgb.bot_username ? "@" + esc(tgb.bot_username) : "Ativo"}</span>`;
  }
  const ts = d.tailscale || {};
  if (ts.connected && ts.ip) {
    extraPills += `<span class="badge badge-primary mono">Tailscale: ${esc(ts.ip)}</span>`;
  }

  document.getElementById("ov-services-inline").innerHTML = svcList.map((s) =>
    `<span class="badge ${s.ok ? "badge-ok" : "badge-crit"}">${esc(s.name)}: ${s.ok ? "Operacional" : "Indisponível"}</span>`
  ).join("") + extraPills;

  // Secondary Posture Score
  document.getElementById("ov-posture-score").textContent = `${posture.score ?? "--"}/100`;
  document.getElementById("ov-posture-summary").textContent = posture.summary || "Critérios indisponíveis";
  const pb = document.getElementById("ov-posture-badge");
  if (posture.level === "critical") {
    pb.className = "badge badge-crit"; pb.textContent = "Crítico";
  } else if (posture.level === "warning") {
    pb.className = "badge badge-warn"; pb.textContent = "Atenção";
  } else {
    pb.className = "badge badge-ok"; pb.textContent = "Operacional";
  }

  const aiSum = stark.ai_summary || {};
  const briefNote = document.getElementById("ov-posture-brief-note");
  if (aiSum.text) {
    briefNote.style.display = "flex";
    briefNote.style.alignItems = "center";
    briefNote.innerHTML = `<img class="agent-avatar-sm" src="/static/agent-avatar.jpg?v=6.1" alt="Agente Pi-Sentinel" /><span class="cell-secondary">Último parecer do Gemini (${esc(aiSum.model || "Gemini")}) às ${fmtShortTime(aiSum.ts)}.</span> <button class="btn btn-sm" type="button" onclick="openCachedBriefing()">Ler briefing</button>`;
  } else {
    briefNote.style.display = "none";
  }
  window.SentinelAvatar?.syncFromOverview(d);
}

async function setActivityChartMode(mode, btn) {
  state.chartMode = mode;
  document.querySelectorAll("#ov-chart-tabs .filter-btn").forEach((b) => b.classList.remove("active"));
  if (btn) btn.classList.add("active");
  if (mode === "wan24" && !state.wanSla24) {
    state.wanSla24 = await api("/api/wan/sla?hours=24").catch(() => null);
  } else if (mode === "wan7d" && !state.wanSla7d) {
    state.wanSla7d = await api("/api/wan/sla?hours=168").catch(() => null);
  }
  if (state.overview) {
    renderOverviewChart(
      state.overview,
      document.getElementById("ov-status-strip"),
      document.getElementById("ov-activity-panel"),
    );
  }
}

function renderOverviewChart(d, statusStrip, chartPanel) {
  if (state.chartMode === "dns24") {
    const series = (d.adguard?.stats?.series_24h || []).map(Number);
    const blockedSeries = (d.adguard?.stats?.blocked_24h || []).map(Number);
    const seriesSum = series.reduce((acc, v) => acc + v, 0);
    if (d.adguard?.online && series.length >= 2 && seriesSum > 0) {
      statusStrip.classList.remove("ice-highlight");
      chartPanel.style.display = "block";
      document.getElementById("ov-chart-axis").innerHTML = "<span>24h atrás</span><span>12h atrás</span><span>Agora</span>";
      renderActivityChart(series, blockedSeries);
    } else {
      chartPanel.style.display = "block";
      document.getElementById("ov-chart-summary").innerHTML = `<span class="cell-secondary">Sem série horária de DNS disponível</span>`;
      document.getElementById("ov-activity-svg").innerHTML = "";
    }
    return;
  }

  const sla = state.chartMode === "wan7d" ? state.wanSla7d : state.wanSla24;
  const ptsData = sla?.series || [];
  if (ptsData.length >= 2) {
    statusStrip.classList.remove("ice-highlight");
    chartPanel.style.display = "block";
    document.getElementById("ov-chart-axis").innerHTML =
      state.chartMode === "wan7d"
        ? "<span>7 dias atrás</span><span>3,5 dias</span><span>Agora</span>"
        : "<span>24h atrás</span><span>12h atrás</span><span>Agora</span>";
    renderWanSlaChart(sla);
  } else {
    // Fallback to DNS chart if WAN still has < 2 samples
    const series = (d.adguard?.stats?.series_24h || []).map(Number);
    const blockedSeries = (d.adguard?.stats?.blocked_24h || []).map(Number);
    if (d.adguard?.online && series.length >= 2 && series.reduce((a, b) => a + b, 0) > 0) {
      statusStrip.classList.remove("ice-highlight");
      chartPanel.style.display = "block";
      renderActivityChart(series, blockedSeries);
    } else {
      chartPanel.style.display = "none";
      statusStrip.classList.add("ice-highlight");
    }
  }
}

function renderWanSlaChart(sla) {
  const svg = document.getElementById("ov-activity-svg");
  const ptsData = sla.series || [];
  const wanPct = sla.wan_uptime_pct != null ? `${sla.wan_uptime_pct}%` : "--";
  const dnsPct = sla.dns_uptime_pct != null ? `${sla.dns_uptime_pct}%` : "--";
  const avgMs = sla.avg_wan_ms != null ? `${sla.avg_wan_ms} ms` : "--";
  const p95Ms = sla.p95_wan_ms != null ? `${sla.p95_wan_ms} ms` : "--";
  document.getElementById("ov-chart-summary").innerHTML =
    `<span>SLA WAN: <strong class="tnum">${wanPct}</strong></span>` +
    `<span>SLA DNS: <strong class="tnum">${dnsPct}</strong></span>` +
    `<span>Média: <strong class="tnum">${avgMs}</strong></span>` +
    `<span>P95: <strong class="tnum">${p95Ms}</strong></span>` +
    `<span>Quedas: <strong class="tnum">${sla.outage_count ?? 0}</strong></span>`;

  const W = 600;
  const H = 150;
  const padTop = 16;
  const padBot = 10;
  const vals = ptsData.map((p) => (p.wan_ms != null ? Number(p.wan_ms) : 0));
  const maxVal = Math.max(20, ...vals);
  const stepX = W / Math.max(1, ptsData.length - 1);

  const pts = ptsData.map((p, i) => {
    const x = +(i * stepX).toFixed(1);
    const v = p.wan_ms != null ? Number(p.wan_ms) : 0;
    const y = +(padTop + (H - padTop - padBot) * (1 - v / maxVal)).toFixed(1);
    return [x, y, p.wan_ok && p.dns_ok];
  });

  const linePath = pts.map((p, i) => `${i === 0 ? "M" : "L"}${p[0]},${p[1]}`).join(" ");
  const areaPath = `${linePath} L${W},${H} L0,${H} Z`;
  const gridY = [0.25, 0.5, 0.75].map((f) => +(padTop + (H - padTop - padBot) * f).toFixed(1));
  const outageBars = pts
    .filter((p) => !p[2])
    .map((p) => `<rect x="${Math.max(0, p[0] - 3)}" y="0" width="6" height="${H}" fill="#FDECEF" />`)
    .join("");

  svg.innerHTML = `
    <defs>
      <linearGradient id="iceActivityFill" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="#EAF1FF" stop-opacity="1" />
        <stop offset="100%" stop-color="#F0FAFF" stop-opacity="0.35" />
      </linearGradient>
    </defs>
    ${outageBars}
    ${gridY.map((y) => `<line x1="0" y1="${y}" x2="${W}" y2="${y}" stroke="#DCE4F0" stroke-width="1" />`).join("")}
    <path d="${areaPath}" fill="url(#iceActivityFill)" />
    <path d="${linePath}" fill="none" stroke="#2454E6" stroke-width="2" vector-effect="non-scaling-stroke" />
  `;
}

function renderSpeedAndPublicIpBar(iq) {
  const bar = document.getElementById("ov-speed-pub-bar");
  if (!bar) return;
  const pub = iq.public_ip || {};
  const sp = iq.latest || {};
  const parts = [];
  if (pub.ip) {
    parts.push(`<span>IP público: <strong class="mono">${esc(pub.ip)}</strong>${pub.isp ? ` <span class="cell-secondary">(${esc(pub.isp)})</span>` : ""}</span>`);
  }
  if (sp.download_mbps != null) {
    parts.push(`<span>Download: <strong class="tnum">${sp.download_mbps} Mbps</strong></span>`);
    parts.push(`<span>Upload: <strong class="tnum">${sp.upload_mbps ?? "--"} Mbps</strong></span>`);
    parts.push(`<span>Ping: <strong class="tnum">${sp.ping_ms ?? "--"} ms</strong></span>`);
    if (sp.server) parts.push(`<span class="badge ${String(sp.server).includes("Gbps") ? "badge-ok" : "badge-neutral"}">${esc(String(sp.server).replace("Cloudflare Edge ", ""))}</span>`);
    parts.push(`<span class="cell-secondary mono">${fmtShortTime(sp.ts)}</span>`);
  } else {
    parts.push(`<span class="cell-secondary">Velocidade ainda não medida (Ethernet Pi 3 até 100 Mbps).</span>`);
  }
  bar.innerHTML = parts.join("");
}

async function runSpeedtestNow() {
  const btn = document.getElementById("btn-speedtest-now");
  if (btn) { btn.disabled = true; btn.textContent = "Medindo (~6s)..."; }
  window.SentinelAvatar?.setSpeedtestRunning();
  try {
    const r = await api("/api/wan/speedtest", { method: "POST" });
    const res = r.result || {};
    window.SentinelAvatar?.setSpeedtestResult(res);
    toast(`Velocidade: ${res.download_mbps} Mbps down / ${res.upload_mbps} Mbps up (${res.ping_ms} ms).`, "ok");
    await refreshOverview();
  } catch (err) {
    window.SentinelAvatar?.setSpeedtestError(err.message);
    toast(err.message, "err");
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = "Testar velocidade"; }
  }
}

function renderActivityChart(series, blocked) {
  const svg = document.getElementById("ov-activity-svg");
  const totalQ = series.reduce((a, b) => a + b, 0);
  const totalB = blocked.reduce((a, b) => a + b, 0);
  const peak = Math.max(...series);
  document.getElementById("ov-chart-summary").innerHTML =
    `<span>Total 24h: <strong class="tnum">${totalQ}</strong></span>` +
    `<span>Bloqueadas: <strong class="tnum">${totalB}</strong></span>` +
    `<span>Pico/hora: <strong class="tnum">${peak}</strong></span>`;

  const W = 600;
  const H = 150;
  const padTop = 14;
  const padBot = 10;
  const maxVal = Math.max(1, peak);
  const stepX = W / Math.max(1, series.length - 1);

  const pts = series.map((v, i) => {
    const x = +(i * stepX).toFixed(1);
    const y = +(padTop + (H - padTop - padBot) * (1 - v / maxVal)).toFixed(1);
    return [x, y];
  });

  const linePath = pts.map((p, i) => `${i === 0 ? "M" : "L"}${p[0]},${p[1]}`).join(" ");
  const areaPath = `${linePath} L${W},${H} L0,${H} Z`;
  const gridY = [0.25, 0.5, 0.75].map((f) => +(padTop + (H - padTop - padBot) * f).toFixed(1));

  svg.innerHTML = `
    <defs>
      <linearGradient id="iceActivityFill" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="#EAF1FF" stop-opacity="1" />
        <stop offset="100%" stop-color="#F0FAFF" stop-opacity="0.35" />
      </linearGradient>
    </defs>
    ${gridY.map((y) => `<line x1="0" y1="${y}" x2="${W}" y2="${y}" stroke="#DCE4F0" stroke-width="1" />`).join("")}
    <path d="${areaPath}" fill="url(#iceActivityFill)" />
    <path d="${linePath}" fill="none" stroke="#2454E6" stroke-width="2" vector-effect="non-scaling-stroke" />
  `;
}

function setEventFilter(kind, btn) {
  state.eventFilter = kind;
  document.querySelectorAll("#ov-event-filters .filter-btn").forEach((b) => b.classList.remove("active"));
  if (btn) btn.classList.add("active");
  renderEventsTable();
}

function renderEventsTable() {
  const q = (document.getElementById("ov-event-search")?.value || "").toLowerCase().trim();
  const list = state.events.filter((e) => {
    if (state.eventFilter === "dns" && !["dns_block", "dns_suspicious"].includes(e.kind)) return false;
    else if (state.eventFilter === "service" && !["service_down", "service_up", "system_reboot", "hardware_alert"].includes(e.kind)) return false;
    else if (state.eventFilter === "security" && !["honeypot_hit", "arp_spoof", "auth_bruteforce"].includes(e.kind)) return false;
    else if (state.eventFilter === "usb" && !["usb_mount", "usb_unmount"].includes(e.kind)) return false;
    else if (state.eventFilter === "device_new" && !["device_new", "device_offline", "device_online"].includes(e.kind)) return false;
    else if (!["all", "dns", "service", "security", "usb", "device_new"].includes(state.eventFilter) && e.kind !== state.eventFilter) return false;

    if (q) {
      const hay = `${normalizeEventTitle(e)} ${eventOriginLabel(e.kind)} ${JSON.stringify(e.evidence || {})}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  document.getElementById("ov-events-count").textContent = `${list.length} evento(s)`;
  const tb = document.getElementById("ov-events-tbody");
  if (!list.length) {
    tb.innerHTML = `<tr><td colspan="5"><div class="state-box"><strong>Nenhum evento registrado</strong>Nenhum registro corresponde ao filtro atual.</div></td></tr>`;
    return;
  }

  tb.innerHTML = list.map((e) => {
    const selected = state.selectedEventId === e.id ? "selected" : "";
    const catLbl = CAT_LABELS[e.category] || eventOriginLabel(e.kind);
    return `
      <tr class="clickable ${selected}" tabindex="0" onclick="openEventDetail(${e.id})" onkeydown="if(event.key==='Enter'||event.key===' '){event.preventDefault();openEventDetail(${e.id});}">
        <td class="mono nowrap">${fmtShortTime(e.ts)}</td>
        <td>
          <div class="cell-primary">${esc(normalizeEventTitle(e))}</div>
          ${e.question ? `<div class="cell-secondary">${esc(e.question)}</div>` : ""}
        </td>
        <td class="col-hide-sm nowrap">${esc(catLbl)}</td>
        <td class="nowrap">${severityBadge(e.severity)}</td>
        <td class="nowrap">${eventStatusBadge(e.status, e.situation)}</td>
      </tr>`;
  }).join("");
}

function renderDiagnosisBlock(diag, aiExp) {
  if (!diag || (!diag.finding && !diag.last_verification)) return "";
  const missing = (diag.missing_sources || []).map((m) => `
    <tr>
      <th>${esc(m.source)}</th>
      <td><div>${esc(m.reason)}</div><div class="cell-secondary" style="margin-top:3px;">Como obter: ${esc(m.how_to_obtain)}</div></td>
    </tr>`).join("");

  const bssids = (diag.observed_bssids || []).map((b) => `
    <tr>
      <td class="mono">${esc(b.bssid)}</td>
      <td class="mono">${b.canal || "—"} (${esc(b.banda || "")})</td>
      <td>${esc(b.seguranca || "")}</td>
      <td>${esc(b.no_inventario || "")}</td>
    </tr>`).join("");

  const logs = diag.checks?.unit?.logs || [];
  const logsHtml = logs.length
    ? `<pre class="mono" style="background:var(--surface-subtle);border:1px solid var(--border);border-radius:6px;padding:8px;overflow-x:auto;font-size:12px;max-height:150px;">${esc(logs.join("\n"))}</pre>`
    : "";

  const beforeAfterHtml = (diag.before_test && diag.after_test)
    ? `<table class="kv-table" style="margin-top:8px;"><tbody>
        <tr><th>Antes (${esc(diag.before_test.tested_from || "")})</th><td class="mono">${esc(diag.before_test.when || "")} — ${esc(diag.before_test.unit_state || "")} | ${esc(diag.before_test.dns_result || "")}</td></tr>
        <tr><th>Depois (${esc(diag.after_test.tested_from || "")})</th><td class="mono">${esc(diag.after_test.when || "")} — ${esc(diag.after_test.unit_state || "")} | ${esc(diag.after_test.dns_result || "")}</td></tr>
      </tbody></table>`
    : "";

  return `
    <div class="detail-block">
      <h3>Achado</h3>
      <p>${esc(diag.finding || "")}</p>
      ${beforeAfterHtml}
    </div>
    ${bssids ? `
    <div class="detail-block">
      <h3>BSSIDs observados x Inventário</h3>
      <table class="kv-table">
        <thead><tr><th>BSSID</th><th>Canal</th><th>Segurança</th><th>Inventário</th></tr></thead>
        <tbody>${bssids}</tbody>
      </table>
    </div>` : ""}
    ${logsHtml ? `<div class="detail-block"><h3>Logs coletados (AdGuardHome)</h3>${logsHtml}</div>` : ""}
    <div class="detail-block">
      <h3>Próxima ação</h3>
      <p>${esc(diag.next_action || "")}</p>
    </div>
    <div class="detail-block">
      <h3>Resultado da última verificação</h3>
      <p class="mono" style="font-size:12.5px;">${esc(diag.last_verification || "")}</p>
    </div>
    ${missing ? `
    <div class="detail-block">
      <h3>Fontes indisponíveis ou desatualizadas</h3>
      <table class="kv-table"><tbody>${missing}</tbody></table>
    </div>` : ""}
    ${aiExp && aiExp.text ? `
    <div class="detail-block">
      <h3>Parecer do Gemini (${esc(aiExp.model || "Gemini")})</h3>
      <div class="ai-entry">${renderMarkdown(aiExp.text)}</div>
    </div>` : ""}`;
}

function openEventDetail(eventId, extraDiag = null, aiExp = null) {
  const e = state.events.find((item) => item.id === eventId);
  if (!e) return;
  state.selectedEventId = eventId;
  renderEventsTable();

  const diag = extraDiag || (e.last_check_result && Object.keys(e.last_check_result).length ? e.last_check_result : null);
  const evEntries = Object.entries(e.evidence || {}).filter(([, v]) => v !== "" && v !== null && v !== undefined);
  const evidenceHtml = evEntries.length
    ? `<table class="kv-table"><tbody>${evEntries.map(([k, v]) => `<tr><th>${esc(k)}</th><td class="mono">${esc(v)}</td></tr>`).join("")}</tbody></table>`
    : `<div class="cell-secondary">Sem evidências estruturadas adicionais.</div>`;

  let actionsHtml = `
    <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px;">
      <button class="btn btn-primary" type="button" id="btn-run-investigate" onclick="investigateEvent(${e.id})">Investigar</button>
    </div>`;

  if (e.entity_type === "lan_device" && e.entity_id) {
    const mac = e.entity_id;
    actionsHtml += `
      <div class="drawer-actions">
        <div class="inline-form">
          <input class="input" id="drawer-dev-name" type="text" placeholder="Nome do dispositivo (ex.: Tomada sala)" aria-label="Nome do dispositivo" />
          <button class="btn" type="button" onclick="drawerRenameDevice(${e.id}, '${escJsAttr(mac)}', 1)">Reconhecer e salvar</button>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button class="btn" type="button" onclick="drawerTrustDevice(${e.id}, '${escJsAttr(mac)}', 1)">Marcar como reconhecido</button>
          <button class="btn btn-danger" type="button" onclick="drawerSetEventStatus(${e.id}, 'investigating')">Manter em investigação</button>
        </div>
        <div class="cell-secondary">Qualquer isolamento deve ser feito explicitamente no roteador após confirmar o MAC no registro atual.</div>
      </div>`;
  } else if (e.entity_type === "wifi_ap" && e.entity_id) {
    const bssid = e.entity_id;
    const ssid = (e.evidence && e.evidence.ssid) || "";
    actionsHtml += `
      <div class="drawer-actions">
        <div class="inline-form">
          <select class="select" id="drawer-wifi-role" aria-label="Tipo de ponto de acesso" style="max-width:130px;">
            <option value="roteador">Roteador</option>
            <option value="mesh">Mesh</option>
            <option value="repetidor">Repetidor</option>
            <option value="outro">Outro</option>
          </select>
          <input class="input" id="drawer-wifi-apname" type="text" placeholder="Identificação (ex.: Roteador principal)" aria-label="Identificação do ponto de acesso" />
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button class="btn" type="button" onclick="registerWifiFromDrawer('${escJsAttr(bssid)}', '${escJsAttr(ssid)}')">Cadastrar BSSID no inventário</button>
          ${diag?.can_confirm_impersonation ? `<button class="btn btn-danger" type="button" onclick="promptConfirmImpersonation(${e.id})">Confirmar imitação de rede</button>` : ""}
        </div>
      </div>`;
  } else if (e.entity_type === "service" && (e.entity_id === "adguard_dns" || (e.title || "").toLowerCase().includes("adguard"))) {
    const showRestart = diag ? Boolean(diag.can_restart_adguard) : (e.situation !== "resolvido");
    actionsHtml += `
      <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
        ${showRestart ? `<button class="btn btn-danger" type="button" onclick="confirmRestartAdguard(${e.id})">Reiniciar AdGuard</button>` : ""}
        ${diag?.restart_blocked_reason ? `<span class="cell-secondary">${esc(diag.restart_blocked_reason)}</span>` : ""}
      </div>`;
  } else if (e.entity_type === "domain" && e.entity_id) {
    actionsHtml += `
      <div style="display:flex;gap:8px;flex-wrap:wrap;">
        <button class="btn btn-danger" type="button" onclick="blockDomain('${escJsAttr(e.entity_id)}')">Bloquear domínio</button>
        ${e.status !== "resolved" ? `<button class="btn" type="button" onclick="drawerSetEventStatus(${e.id}, 'resolved')">Marcar como resolvido</button>` : ""}
      </div>`;
  } else if (e.status !== "resolved") {
    actionsHtml += `<button class="btn" type="button" onclick="drawerSetEventStatus(${e.id}, 'resolved')">Marcar como resolvido</button>`;
  }

  const bodyHtml = `
    <div class="detail-block">
      <h3>Classificação e observado</h3>
      <div class="cell-primary" style="font-size:15px;margin-bottom:8px;">${esc(normalizeEventTitle(e))}</div>
      <table class="kv-table"><tbody>
        <tr><th>Categoria</th><td>${categoryBadge(e.category)}</td></tr>
        <tr><th>Confiança</th><td>${confidenceBadge(e.confidence)}</td></tr>
        <tr><th>Situação</th><td>${situationBadge(e.situation, e.status)}</td></tr>
        <tr><th>Impacto</th><td>${esc(e.impact || "Sem evidência de impacto operacional")}</td></tr>
        <tr><th>Sensor</th><td class="mono">${esc(e.sensor || eventOriginLabel(e.kind))}</td></tr>
        <tr><th>Quando</th><td class="mono">${new Date(e.ts * 1000).toLocaleString("pt-BR")}</td></tr>
      </tbody></table>
    </div>

    <div class="detail-block">
      <h3>Evidência</h3>
      ${evidenceHtml}
    </div>

    <div id="drawer-diag-slot">${renderDiagnosisBlock(diag, aiExp)}</div>

    <div class="detail-block">
      <h3>Ações</h3>
      ${actionsHtml}
    </div>`;

  openDetail("Detalhe do evento", bodyHtml);
}

async function investigateEvent(eventId) {
  const btn = document.getElementById("btn-run-investigate");
  if (btn) { btn.disabled = true; btn.textContent = "Executando diagnósticos..."; }
  try {
    const r = await api(`/api/events/${eventId}/investigate`, {
      method: "POST",
      body: JSON.stringify({ explain: true }),
    });
    if (r.event) {
      const idx = state.events.findIndex((x) => x.id === eventId);
      if (idx >= 0) state.events[idx] = r.event;
    }
    openEventDetail(eventId, r.diagnosis, r.ai_explanation);
    refreshOverview();
    toast("Diagnóstico de leitura concluído.", "ok");
  } catch (err) {
    toast(err.message, "err");
    if (btn) { btn.disabled = false; btn.textContent = "Investigar"; }
  }
}

function confirmRestartAdguard(eventId) {
  openModal({
    title: "Confirmar reinício do AdGuard Home",
    body: "Esta ação autorizada executa 'systemctl restart AdGuardHome.service' e pode interromper brevemente o serviço de DNS na rede. O sistema registrará testes de DNS antes e depois da ação.",
    confirmLabel: "Reiniciar AdGuard",
    danger: true,
    onConfirm: async () => {
      try {
        const r = await api("/api/actions/restart-adguard", {
          method: "POST",
          body: JSON.stringify({ event_id: eventId, confirmed: true }),
        });
        toast(r.ok ? "AdGuard reiniciado e DNS validado." : "AdGuard reiniciado, mas DNS ainda falha.", r.ok ? "ok" : "err");
        await refreshOverview();
        if (state.view === "dns") loadDns();
        openDetail("Resultado da ação: Reiniciar AdGuard", renderDiagnosisBlock({
          ...r.diagnosis,
          before_test: r.before_test,
          after_test: r.after_test,
        }, null));
      } catch (err) {
        toast(err.message, "err");
      }
    },
  });
}

async function diagnoseDnsFromTab() {
  toast("Executando diagnóstico de leitura do AdGuard e porta 53...");
  try {
    const ev = state.events.find((e) => e.entity_id === "adguard_dns") || null;
    if (ev) {
      const r = await api(`/api/events/${ev.id}/investigate`, { method: "POST", body: JSON.stringify({ explain: true }) });
      openDetail("Diagnóstico DNS (AdGuard Home)", renderDiagnosisBlock(r.diagnosis, r.ai_explanation));
    } else {
      const brf = await api("/api/stark/briefing", { method: "POST" });
      openDetail("Diagnóstico DNS (AdGuard Home)", renderDiagnosisBlock(brf.live_adguard, null));
    }
    loadDns();
  } catch (err) {
    toast(err.message, "err");
  }
}

async function registerWifiFromDrawer(bssid, ssid) {
  const role = document.getElementById("drawer-wifi-role")?.value || "roteador";
  const apName = (document.getElementById("drawer-wifi-apname")?.value || "").trim() || `${role} (${ssid})`;
  const ap = state.wifiAps.find((a) => a.bssid === bssid);
  try {
    await api("/api/wifi/inventory", {
      method: "POST",
      body: JSON.stringify({
        bssid,
        ssid: ssid || ap?.ssid || "",
        ap_role: role,
        ap_name: apName,
        band: ap?.band || "5 GHz",
        expected_security: ap?.encryption || "WPA2",
      }),
    });
    toast("BSSID cadastrado no inventário legítimo.", "ok");
    closeDetail();
    refreshOverview();
    if (state.view === "wifi") loadWifi();
  } catch (err) {
    toast(err.message, "err");
  }
}

function promptConfirmImpersonation(eventId) {
  openModal({
    title: "Confirmar imitação de rede",
    body: "A confirmação exige evidência adicional verificada pelo operador (ex.: divergência de segurança confirmada no local, ausência do BSSID no roteador/mesh, clientes desconectados).",
    extraHtml: `<div class="field"><label for="imp-ev-note">Evidência adicional</label><input class="input" id="imp-ev-note" placeholder="Descreva a evidência confirmada" /></div>`,
    confirmLabel: "Confirmar imitação",
    danger: true,
    onConfirm: async () => {
      const note = (document.getElementById("imp-ev-note")?.value || "").trim();
      await api(`/api/wifi/events/${eventId}/confirm-impersonation`, {
        method: "POST",
        body: JSON.stringify({ evidence_note: note }),
      });
      toast("Imitação confirmada com evidência registrada.", "ok");
      closeDetail();
      refreshOverview();
    },
  });
}

async function drawerRenameDevice(eventId, mac, trustVal) {
  const name = (document.getElementById("drawer-dev-name")?.value || "").trim();
  try {
    await api(`/api/lan/devices/${encodeURIComponent(mac)}/trust`, {
      method: "POST",
      body: JSON.stringify({ trusted: trustVal, notes: name }),
    });
    await api(`/api/timeline/${eventId}/status`, {
      method: "POST",
      body: JSON.stringify({ status: "resolved" }),
    });
    toast("Dispositivo atualizado.", "ok");
    closeDetail();
    refreshOverview();
  } catch (err) {
    toast(err.message, "err");
  }
}

async function drawerTrustDevice(eventId, mac, trustVal) {
  try {
    await api(`/api/lan/devices/${encodeURIComponent(mac)}/trust`, {
      method: "POST",
      body: JSON.stringify({ trusted: trustVal }),
    });
    await api(`/api/timeline/${eventId}/status`, {
      method: "POST",
      body: JSON.stringify({ status: "resolved" }),
    });
    toast("Dispositivo marcado como confiável.", "ok");
    closeDetail();
    refreshOverview();
  } catch (err) {
    toast(err.message, "err");
  }
}

async function drawerSetEventStatus(eventId, status) {
  try {
    await api(`/api/timeline/${eventId}/status`, {
      method: "POST",
      body: JSON.stringify({ status }),
    });
    toast(status === "investigating" ? "Marcado para investigação." : "Evento resolvido.", "ok");
    closeDetail();
    refreshOverview();
  } catch (err) {
    toast(err.message, "err");
  }
}

function openPostureDetail() {
  const p = state.overview?.posture;
  if (!p) return;
  const rows = (p.checklist || []).map((c) => `
    <tr>
      <th>${c.ok ? '<span class="badge badge-ok">Atendido</span>' : '<span class="badge badge-warn">Pendente</span>'}</th>
      <td>
        <div>${esc(c.label)}</div>
        ${!c.ok && c.action ? `<button class="btn btn-sm" style="margin-top:6px;" type="button" onclick="closeDetail();navigate('${escJsAttr(c.action)}')">Abrir módulo</button>` : ""}
      </td>
    </tr>`).join("");

  openDetail("Critérios do score de postura", `
    <div class="detail-block">
      <h3>Nota atual</h3>
      <div class="posture-num">${p.score}/100</div>
      <p style="margin-top:4px;color:var(--text-secondary);">${esc(p.summary)}</p>
    </div>
    <div class="detail-block">
      <h3>Critérios avaliados</h3>
      <table class="kv-table"><tbody>${rows}</tbody></table>
    </div>`);
}

function openCachedBriefing() {
  const ai = state.overview?.stark?.ai_summary;
  if (!ai || !ai.text) return;
  openDetail("Briefing IA", `
    <div class="detail-block">
      <div class="ai-entry-author" style="margin-bottom:8px;">
        <img class="agent-avatar-sm" src="/static/agent-avatar.jpg?v=6.1" alt="Agente Pi-Sentinel" />
        <h3 style="margin:0;">Parecer do Gemini (${esc(ai.model || "Gemini")})</h3>
      </div>
      <div class="cell-secondary mono" style="margin-bottom:10px;">Gerado às ${fmtShortTime(ai.ts)}</div>
      ${renderMarkdown(ai.text)}
    </div>
    <div class="detail-block">
      <h3>Continuar análise</h3>
      <button class="btn btn-primary" type="button" onclick="closeDetail();navigate('ai')">Abrir Analista IA</button>
    </div>`);
}

async function runBriefingFromOverview() {
  const btn = document.getElementById("btn-ov-briefing");
  btn.disabled = true;
  btn.textContent = "Gerando briefing...";
  window.SentinelAvatar?.setAnalyzing("Gerando Briefing IA...", "Correlacionando eventos, LAN, DNS, Radar Wi-Fi e saúde do Pi...");
  try {
    const r = await api("/api/stark/briefing", { method: "POST" });
    window.SentinelAvatar?.setAnalysisResult(!!r.ok, r.text, r.model);
    if (!r.ok) {
      toast(r.text || "Falha ao gerar briefing.", "err");
      return;
    }
    state.aiHistory.push({
      role: "ai",
      label: `Parecer do Gemini (${r.model || "Gemini"})`,
      ts: Math.floor(Date.now() / 1000),
      text: r.text,
    });
    await refreshOverview();
    openDetail("Briefing IA", `
      <div class="detail-block">
        <div class="ai-entry-author" style="margin-bottom:8px;">
          <img class="agent-avatar-sm" src="/static/agent-avatar.jpg?v=6.1" alt="Agente Pi-Sentinel" />
          <h3 style="margin:0;">Parecer do Gemini (${esc(r.model || "Gemini")})</h3>
        </div>
        ${renderMarkdown(r.text)}
      </div>
      <div class="detail-block">
        <h3>Resumo observado</h3>
        <div class="cell-secondary">${esc(r.changes?.headline || "")}</div>
        <div style="margin-top:10px;">
          <button class="btn" type="button" onclick="closeDetail();navigate('ai')">Abrir no Analista IA</button>
        </div>
      </div>`);
  } catch (err) {
    toast(err.message, "err");
  } finally {
    btn.disabled = false;
    btn.textContent = "Briefing IA";
  }
}

/* ==================== 2. REDE LAN ==================== */
async function loadLan() {
  try {
    const [d, hp, arp, va] = await Promise.all([
      api("/api/lan/devices"),
      api("/api/honeypot").catch(() => null),
      api("/api/security/arp").catch(() => null),
      api("/api/security/vuln-audit").catch(() => null),
    ]);
    state.lanDevices = d.devices || [];
    state.arpStatus = arp;
    const onlineCnt = d.online_count ?? state.lanDevices.filter((x) => x.online).length;
    document.getElementById("lan-meta-count").textContent = `🟢 ${onlineCnt} online agora • ${state.lanDevices.length} conhecidos`;
    const scanMethod = d.scan_stats?.method ? ` (${d.scan_stats.method} • ${d.scan_stats.duration_sec ?? "--"}s)` : "";
    document.getElementById("lan-meta-scan").textContent = d.last_scan
      ? `Última varredura às ${fmtClock(d.last_scan)}${scanMethod}`
      : "Varredura pendente";
    renderLanTable();
    if (d.quarantine) renderQuarantinePanel(d.quarantine);
    if (hp) renderHoneypotPanel(hp);
    if (arp) renderArpPanel(arp);
    if (va) renderVulnAuditPanel(va.latest || null, Boolean(va.running));
  } catch (err) {
    showGlobalNotice("Falha ao carregar dispositivos da Rede LAN.");
  }
}

function renderArpPanel(arp) {
  const b = document.getElementById("arp-status-badge");
  const info = document.getElementById("arp-gw-info");
  const btn = document.getElementById("btn-arp-approve");
  if (b) {
    b.className = !arp.enabled ? "badge badge-neutral" : arp.gateway_ok ? "badge badge-ok" : "badge badge-crit";
    b.textContent = arp.status_label || (arp.gateway_ok ? "Íntegro" : "Divergente");
  }
  if (info) {
    const macTxt = arp.baseline_mac || arp.current_gateway_mac || "—";
    info.textContent = `Gateway ${arp.gateway_ip || "192.168.0.1"} • MAC ${macTxt}`;
  }
  if (btn) {
    btn.style.display = arp.enabled && !arp.gateway_ok ? "inline-flex" : "none";
  }
}

async function approveGatewayMac() {
  try {
    const r = await api("/api/security/arp/approve-gateway", { method: "POST" });
    toast(r.message || "MAC do gateway aprovado.", "ok");
    loadLan();
    refreshOverview();
  } catch (err) {
    toast(err.message, "err");
  }
}

async function toggleLanWatch(mac, watch) {
  try {
    await api(`/api/lan/devices/${encodeURIComponent(mac)}/watch`, {
      method: "POST",
      body: JSON.stringify({ watch: Boolean(watch) }),
    });
    toast(watch ? "Dispositivo adicionado ao vigia de quedas." : "Vigia de quedas removido.", "ok");
    loadLan();
  } catch (err) {
    toast(err.message, "err");
  }
}

async function sendWol(mac) {
  try {
    const r = await api(`/api/lan/wol/${encodeURIComponent(mac)}`, { method: "POST" });
    toast(r.message || "Pacote Wake-on-LAN enviado.", "ok");
  } catch (err) {
    toast(err.message, "err");
  }
}

async function sendWolDefault() {
  try {
    const r = await api("/api/lan/wol", { method: "POST" });
    toast(r.message || "Pacote Wake-on-LAN enviado para o PC.", "ok");
  } catch (err) {
    toast(err.message, "err");
  }
}

function renderHoneypotPanel(hp) {
  const st = hp.status || {};
  const badge = document.getElementById("hp-status-badge");
  if (badge) {
    badge.className = st.enabled && (st.active_ports || []).length ? "badge badge-ok" : "badge badge-neutral";
    badge.textContent = st.enabled && (st.active_ports || []).length
      ? `Ativo (${st.active_ports.join(", ")})`
      : "Desativado";
  }
  const tb = document.getElementById("hp-tbody");
  if (!tb) return;
  const hits = hp.hits || [];
  if (!hits.length) {
    tb.innerHTML = `<tr><td colspan="5"><div class="state-box">Nenhuma conexão capturada nas portas iscas (2222, 2323, 8088).</div></td></tr>`;
    return;
  }
  tb.innerHTML = hits.slice(0, 20).map((h) => `
    <tr>
      <td class="mono nowrap">${fmtShortTime(h.ts)}</td>
      <td class="mono">${esc(h.src_ip)}</td>
      <td class="col-hide-sm"><span class="mono">${esc(h.mac || "—")}</span> <span class="cell-secondary">${esc(h.vendor || "")}</span></td>
      <td class="num mono">${h.port} (${esc(h.service)})</td>
      <td class="mono">${esc(h.payload)}</td>
    </tr>`).join("");
}

async function testHoneypotNow() {
  try {
    const r = await api("/api/honeypot/test", { method: "POST" });
    toast(r.message || "Teste do Honeypot concluído.", "ok");
    loadLan();
    refreshOverview();
  } catch (err) {
    toast(err.message, "err");
  }
}

const DEVICE_TYPE_LABELS = {
  router: "Roteador / Mesh",
  alexa: "Alexa (Echo)",
  firetv: "Fire TV",
  smart_plug: "Adaptador / IoT Smart",
  camera_ip: "Câmera IP",
  smart_tv: "Smart TV / Streaming",
  console: "Videogame",
  phone: "Celular / Tablet",
  pc: "PC / Notebook",
  printer: "Impressora",
  nas_server: "Servidor / Pi",
  unknown: "Não classificado",
};

function deviceTypeBadge(dtype) {
  const lbl = DEVICE_TYPE_LABELS[dtype] || "";
  if (!lbl || dtype === "unknown") return "";
  const cls = ["alexa", "firetv", "console", "smart_tv"].includes(dtype)
    ? "badge-primary"
    : dtype === "camera_ip"
      ? "badge-warn"
      : "badge-neutral";
  return `<span class="badge ${cls}">${esc(lbl)}</span>`;
}

async function identifyLanNow() {
  const btn = document.getElementById("btn-lan-identify");
  if (btn) { btn.disabled = true; btn.textContent = "Identificando (~4s)..."; }
  try {
    const r = await api("/api/lan/identify", { method: "POST" });
    state.lanDevices = r.devices || state.lanDevices;
    renderLanTable();
    toast(`${r.classified || 0} dispositivo(s) analisados (SSDP, mDNS, NetBIOS, Portas e DNS).`, "ok");
  } catch (err) {
    toast(err.message, "err");
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = "Identificar aparelhos"; }
  }
}

function setLanFilter(filter, btn) {
  state.lanFilter = filter;
  document.querySelectorAll("#lan-filters .filter-btn").forEach((b) => b.classList.remove("active"));
  if (btn) btn.classList.add("active");
  renderLanTable();
}

function renderLanTable() {
  const q = (document.getElementById("lan-search")?.value || "").toLowerCase().trim();
  const list = state.lanDevices.filter((dev) => {
    const tv = Number(dev.trusted);
    const dt = dev.device_type || "unknown";
    if (state.lanFilter === "online" && !dev.online) return false;
    if (state.lanFilter === "trusted" && tv !== 1) return false;
    if (state.lanFilter === "untrusted" && tv === 1) return false;
    if (state.lanFilter === "quarantined" && !dev.quarantined) return false;
    if (state.lanFilter === "investigating" && tv !== -1) return false;
    if (state.lanFilter === "watched" && !Number(dev.watch_critical)) return false;
    if (state.lanFilter === "amazon" && !["alexa", "firetv"].includes(dt)) return false;
    if (state.lanFilter === "smart_plug" && dt !== "smart_plug") return false;
    if (state.lanFilter === "camera_ip" && dt !== "camera_ip") return false;
    if (state.lanFilter === "phone" && dt !== "phone") return false;
    if (state.lanFilter === "compute_media" && !["pc", "smart_tv", "console", "nas_server", "router", "printer"].includes(dt)) return false;
    if (q) {
      const hay = `${dev.notes} ${dev.hostname} ${dev.ip} ${dev.mac} ${dev.vendor} ${dev.device_type} ${dev.device_brand} ${dev.device_model} ${DEVICE_TYPE_LABELS[dt] || ""}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const tb = document.getElementById("lan-tbody");
  if (!list.length) {
    tb.innerHTML = `<tr><td colspan="6"><div class="state-box"><strong>Nenhum dispositivo encontrado</strong>Ajuste o filtro ou execute uma nova varredura.</div></td></tr>`;
    return;
  }

  tb.innerHTML = list.map((dev) => {
    const tv = Number(dev.trusted);
    const hasName = Boolean(dev.notes);
    const hasModel = Boolean(dev.device_model);
    const hasHost = Boolean(dev.hostname && dev.hostname !== dev.ip);
    const title = hasName ? dev.notes : hasModel ? dev.device_model : hasHost ? dev.hostname : `Dispositivo ${dev.ip}`;
    const trustBadge = tv === 1
      ? '<span class="badge badge-ok">Confiável</span>'
      : tv === -1
        ? '<span class="badge badge-crit">Em investigação</span>'
        : '<span class="badge badge-warn">Desconhecido</span>';

    const watched = Boolean(Number(dev.watch_critical));
    const watchBadge = watched ? ' <span class="badge badge-primary">Vigiado</span>' : "";
    const qInfo = dev.quarantine_info || null;
    const isQuar = Boolean(dev.quarantined);
    const qHits = qInfo && Number(qInfo.portal_hits) > 0 ? ` • aviso ${qInfo.portal_hits}x` : "";
    const quarBadge = isQuar ? ` <span class="badge badge-crit">🔒 Quarentena${qHits}</span>` : "";
    const typeBadge = deviceTypeBadge(dev.device_type || "unknown");
    const onlineBadge = dev.online
      ? '<span class="badge badge-ok" title="Respondeu ao vivo na última varredura ARP/mDNS">🟢 Online</span>'
      : '<span class="badge badge-neutral" title="Não respondeu na última varredura ativa">⚪ Offline</span>';
    const privBadge = dev.is_private_mac
      ? ' <span class="badge badge-info" title="Usa Endereço Wi-Fi Privado (MAC aleatório). No iPhone, mude Endereço Wi-Fi Privado para Fixo ou Desativado na rede de casa para acompanhar sempre pelo MAC.">MAC Privado</span>'
      : "";
    const brandDisplay = dev.device_brand || dev.vendor || "—";
    return `
      <tr class="clickable" style="${dev.online ? "" : "opacity:0.72;"}" tabindex="0" onclick="openLanDeviceDetail('${escJsAttr(dev.mac)}')" onkeydown="if(event.key==='Enter'){openLanDeviceDetail('${escJsAttr(dev.mac)}');}">
        <td>
          <div class="cell-primary">${esc(title)}${watchBadge}${quarBadge}</div>
          <div style="margin-top:3px;display:flex;gap:6px;align-items:center;flex-wrap:wrap;">
            ${onlineBadge}
            ${typeBadge}${privBadge}
            ${dev.device_brand ? `<span class="cell-secondary" style="font-size:12px;">${esc(dev.device_brand)}</span>` : ""}
          </div>
        </td>
        <td class="mono">${esc(dev.ip)}</td>
        <td class="mono col-hide-sm">${esc(dev.mac)}</td>
        <td class="col-hide-sm" style="max-width:195px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${esc(dev.fingerprint_evidence || dev.vendor || "")}">${esc(brandDisplay)}</td>
        <td>${trustBadge}</td>
        <td class="num" onclick="event.stopPropagation()">
          <div class="row-actions">
            <button class="btn btn-sm" type="button" onclick="promptRenameLanDevice('${escJsAttr(dev.mac)}', ${tv}, '${escJsAttr(dev.notes || "")}')">Renomear</button>
            <button class="btn btn-sm ${watched ? "btn-primary" : ""}" type="button" onclick="toggleLanWatch('${escJsAttr(dev.mac)}', ${!watched})" title="Alertar no Telegram se este aparelho ficar offline">${watched ? "Vigiando" : "Vigiar"}</button>
            <button class="btn btn-sm" type="button" onclick="sendWol('${escJsAttr(dev.mac)}')" title="Enviar Wake-on-LAN">WoL</button>
            ${isQuar
              ? `<button class="btn btn-sm btn-primary" type="button" onclick="toggleQuarantineDevice('${escJsAttr(dev.mac)}', '${escJsAttr(dev.ip)}', false)" title="Liberar do bloqueio UFW e DNS">✅ Liberar</button>`
              : (tv !== 1
                  ? `<button class="btn btn-sm btn-danger" type="button" onclick="toggleQuarantineDevice('${escJsAttr(dev.mac)}', '${escJsAttr(dev.ip)}', true)" title="Bloquear no Pi (UFW) + exibir tela de aviso no navegador (AdGuard DNS)">🔒 Quarentena</button>`
                  : "")
            }
            <button class="btn btn-sm ${tv === 1 ? "" : "btn-primary"}" type="button" onclick="toggleLanTrust('${escJsAttr(dev.mac)}', ${tv === 1 ? 0 : 1})">
              ${tv === 1 ? "Desmarcar" : "Confiável"}
            </button>
          </div>
        </td>
      </tr>`;
  }).join("");
}

function openLanDeviceDetail(mac) {
  const dev = state.lanDevices.find((d) => d.mac === mac);
  if (!dev) return;
  const tv = Number(dev.trusted);
  const trustLabel = tv === 1 ? "Confiável" : tv === -1 ? "Em investigação" : "Desconhecido";

  openDetail("Detalhe do dispositivo", `
    <div class="detail-block">
      <h3>Observado</h3>
      <div class="cell-primary" style="font-size:15px;">${esc(dev.notes || dev.hostname || dev.ip)}</div>
      <div style="margin-top:6px;">
        <span class="badge ${tv === 1 ? "badge-ok" : tv === -1 ? "badge-crit" : "badge-warn"}">${trustLabel}</span>
      </div>
    </div>
    <div class="detail-block">
      <h3>Evidência</h3>
      <table class="kv-table"><tbody>
        <tr><th>Tipo identificado</th><td>${deviceTypeBadge(dev.device_type || "unknown") || '<span class="badge badge-neutral">Não classificado</span>'} ${dev.fingerprint_confidence ? `<span class="cell-secondary" style="margin-left:6px;">(confiança: ${esc(dev.fingerprint_confidence)})</span>` : ""}</td></tr>
        <tr><th>Marca / Modelo</th><td>${esc(dev.device_brand || "—")}${dev.device_model ? ` • <strong>${esc(dev.device_model)}</strong>` : ""}</td></tr>
        <tr><th>Sinais lidos</th><td class="cell-secondary">${esc(dev.fingerprint_evidence || "Clique em Identificar aparelhos na aba Rede LAN.")}</td></tr>
        <tr><th>IP</th><td class="mono">${esc(dev.ip)}</td></tr>
        <tr><th>MAC</th><td class="mono">${esc(dev.mac)}</td></tr>
        <tr><th>Fabricante (OUI)</th><td>${esc(dev.vendor || "Desconhecido")}</td></tr>
        <tr><th>Hostname</th><td class="mono">${esc(dev.hostname || "—")}</td></tr>
        <tr><th>Primeira detecção</th><td class="mono">${fmtShortTime(dev.first_seen)}</td></tr>
        <tr><th>Última atividade</th><td class="mono">${fmtShortTime(dev.last_seen)}</td></tr>
      </tbody></table>
    </div>
    <div class="detail-block">
      <h3>Ações</h3>
      <div class="drawer-actions">
        <div class="inline-form">
          <input class="input" id="lan-detail-name" type="text" value="${esc(dev.notes || "")}" placeholder="Nome do aparelho" aria-label="Nome do aparelho" />
          <button class="btn btn-primary" type="button" onclick="saveLanNameFromDetail('${escJsAttr(dev.mac)}', ${tv})">Salvar nome</button>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button class="btn" type="button" onclick="toggleLanTrust('${escJsAttr(dev.mac)}', 1);closeDetail();">Marcar como confiável</button>
          <button class="btn btn-danger" type="button" onclick="toggleLanTrust('${escJsAttr(dev.mac)}', -1);closeDetail();">Marcar para investigar</button>
        </div>
      </div>
    </div>
    <div class="detail-block">
      <h3>🔒 Quarentena &amp; Contenção</h3>
      <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:8px;">
        ${dev.quarantined
          ? `<button class="btn btn-sm btn-primary" type="button" onclick="toggleQuarantineDevice('${escJsAttr(dev.mac)}', '${escJsAttr(dev.ip)}', false);closeDetail();">✅ Liberar da Quarentena</button>`
          : `<button class="btn btn-sm btn-danger" type="button" onclick="toggleQuarantineDevice('${escJsAttr(dev.mac)}', '${escJsAttr(dev.ip)}', true);closeDetail();">🔒 Colocar em Quarentena (UFW + Aviso)</button>`
        }
        <button class="btn btn-sm" type="button" onclick="copyMacToClipboard('${escJsAttr(dev.mac)}')">📋 Copiar MAC</button>
        <a class="btn btn-sm" href="http://192.168.0.1" target="_blank" rel="noopener">Roteador (Filtro MAC)</a>
      </div>
      <div class="cell-secondary" style="font-size:12px;">
        ${dev.quarantined
          ? `<strong>Em quarentena ativa.</strong> Motivo: ${esc(dev.quarantine_info?.reason || "Quarentena manual")}. Visualizações do aviso: <strong>${Number(dev.quarantine_info?.portal_hits || 0)}</strong>.`
          : "Bloqueia acesso aos serviços do Raspberry Pi (UFW) e redireciona o DNS no AdGuard para exibir o aviso do Pi-Sentinel pedindo contato com o administrador."
        }
      </div>
    </div>
    <div class="detail-block">
      <h3>🔎 Raio-X Profundo &amp; DNS do IP</h3>
      <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px;">
        <button class="btn btn-sm btn-primary" type="button" id="btn-deep-xray" onclick="runDeepXray('${escJsAttr(dev.mac)}', false)">🔎 Raio-X + DNS</button>
        <button class="btn btn-sm" type="button" id="btn-deep-xray-ai" onclick="runDeepXray('${escJsAttr(dev.mac)}', true)">🧠 Dossiê Forense IA</button>
      </div>
      <div id="lan-xray-out" class="cell-secondary">Analisa TTL/sistema, MAC aleatório, portas assinatura, domínios DNS no AdGuard e histórico do Honeypot.</div>
    </div>
    <div class="detail-block">
      <h3>Auditoria de portas TCP (LAN)</h3>
      <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px;">
        <button class="btn btn-sm btn-primary" type="button" id="btn-port-audit" onclick="runPortAudit('${escJsAttr(dev.mac)}', false)">Auditar portas</button>
        <button class="btn btn-sm" type="button" id="btn-port-audit-ai" onclick="runPortAudit('${escJsAttr(dev.mac)}', true)">Auditar + Parecer IA</button>
      </div>
      <div id="lan-port-audit-out" class="cell-secondary">Verifica 17 portas comuns (SSH, Telnet, FTP, HTTP, SMB, RTSP, RDP, VNC) apenas na LAN.</div>
    </div>`);
}

async function runPortAudit(mac, explain) {
  const out = document.getElementById("lan-port-audit-out");
  const b1 = document.getElementById("btn-port-audit");
  const b2 = document.getElementById("btn-port-audit-ai");
  if (b1) b1.disabled = true;
  if (b2) b2.disabled = true;
  if (out) out.innerHTML = `<span class="badge badge-neutral">Verificando 17 portas TCP na LAN...</span>`;
  try {
    const r = await api(`/api/lan/devices/${encodeURIComponent(mac)}/audit`, {
      method: "POST",
      body: JSON.stringify({ explain: Boolean(explain) }),
    });
    const expCls = r.exposure === "critico" || r.exposure === "alto" ? "badge-crit" : r.exposure === "atencao" ? "badge-warn" : "badge-ok";
    const rows = (r.open_ports || []).map((p) => {
      const rCls = p.risk === "critical" || p.risk === "high" ? "badge-crit" : p.risk === "warn" ? "badge-warn" : "badge-ok";
      return `<tr><th class="mono">${p.port} (${esc(p.service)})</th><td><span class="badge ${rCls}">${esc(p.risk)}</span> ${esc(p.note)}${p.banner ? `<div class="mono cell-secondary" style="margin-top:3px;">Banner: ${esc(p.banner)}</div>` : ""}</td></tr>`;
    }).join("");
    const aiHtml = r.ai_explanation?.ok
      ? `<div class="ai-entry ai" style="margin-top:10px;"><div class="ai-entry-meta"><span class="ai-entry-author"><img class="agent-avatar-sm" src="/static/agent-avatar.jpg?v=6.1" alt="Agente" /><strong>Parecer do Gemini</strong></span></div>${renderMarkdown(r.ai_explanation.text)}</div>`
      : "";
    if (out) {
      out.innerHTML = `
        <div style="margin-bottom:8px;display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
          <span class="badge ${expCls}">Risco: ${esc(r.exposure)}</span>
          <span>${esc(r.summary)}</span>
          <span class="mono cell-secondary">(${r.duration_ms} ms)</span>
        </div>
        ${rows ? `<table class="kv-table"><tbody>${rows}</tbody></table>` : ""}
        ${aiHtml}`;
    }
  } catch (err) {
    if (out) out.innerHTML = `<span class="badge badge-crit">${esc(err.message)}</span>`;
  } finally {
    if (b1) b1.disabled = false;
    if (b2) b2.disabled = false;
  }
}

async function saveLanNameFromDetail(mac, curTrust) {
  const notes = (document.getElementById("lan-detail-name")?.value || "").trim();
  await api(`/api/lan/devices/${encodeURIComponent(mac)}/trust`, {
    method: "POST",
    body: JSON.stringify({ trusted: curTrust, notes }),
  });
  toast("Nome salvo.", "ok");
  closeDetail();
  loadLan();
}

function promptRenameLanDevice(mac, trustVal, currentName) {
  openModal({
    title: "Renomear dispositivo",
    body: `Defina um nome para o endereço MAC ${mac}.`,
    extraHtml: `<div class="field"><label for="modal-rename-in">Nome</label><input class="input" id="modal-rename-in" value="${esc(currentName)}" placeholder="Ex.: Roteador, TV Sala" /></div>`,
    confirmLabel: "Salvar nome",
    onConfirm: async () => {
      const notes = (document.getElementById("modal-rename-in")?.value || "").trim();
      await api(`/api/lan/devices/${encodeURIComponent(mac)}/trust`, {
        method: "POST",
        body: JSON.stringify({ trusted: trustVal, notes }),
      });
      toast("Dispositivo renomeado.", "ok");
      loadLan();
      refreshOverview();
    },
  });
  setTimeout(() => document.getElementById("modal-rename-in")?.focus(), 40);
}

async function toggleLanTrust(mac, trustVal) {
  try {
    await api(`/api/lan/devices/${encodeURIComponent(mac)}/trust`, {
      method: "POST",
      body: JSON.stringify({ trusted: trustVal }),
    });
    toast("Estado de confiança atualizado.", "ok");
    loadLan();
    refreshOverview();
  } catch (err) {
    toast(err.message, "err");
  }
}

async function scanLanNow() {
  const btn = document.getElementById("btn-lan-scan-now");
  if (btn) { btn.disabled = true; btn.textContent = "📡 Varrendo (ARP + mDNS)..."; }
  toast("Executando varredura ativa real (mDNS + ARP + arping + IPv4)...");
  try {
    const r = await api("/api/lan/scan", { method: "POST" });
    const st = r.stats || {};
    const chg = (r.ip_changes || []).length;
    const msg = `📡 Varredura real (${st.duration_sec ?? "--"}s): ${r.online_count ?? "--"} online agora de ${r.count ?? "--"} conhecidos${chg > 0 ? ` • ${chg} IP(s) atualizado(s) pelo MAC!` : ""}.`;
    toast(msg, "ok");
    loadLan();
    refreshOverview();
  } catch (err) {
    toast(err.message, "err");
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = "📡 Escanear rede agora"; }
  }
}

/* ==================== 3. DNS ==================== */
async function loadDns() {
  document.getElementById("dns-ext-link").href = `http://${state.ip}:3000`;
  try {
    const [d, svcs, focus, rules, dohGuard] = await Promise.all([
      api("/api/dns/events"),
      api("/api/dns/services").catch(() => null),
      api("/api/dns/focus").catch(() => null),
      api("/api/dns/rules").catch(() => null),
      api("/api/dns/doh-guard").catch(() => null),
    ]);
    state.dnsData = d;
    state.dnsServices = svcs;
    state.dnsRules = rules;
    state.dnsDohGuard = dohGuard;
    const st = d.stats || {};
    const total = st.num_dns_queries || 0;
    const blocked = st.num_blocked_filtering || 0;
    const rate = total ? ((blocked / total) * 100).toFixed(1) : "0.0";

    const badge = document.getElementById("dns-status-badge");
    badge.className = d.online ? "badge badge-ok" : "badge badge-crit";
    badge.textContent = d.online ? "Operacional" : "Serviço indisponível";
    document.getElementById("dns-meta-summary").textContent = d.online
      ? "AdGuard Home respondendo na porta 53"
      : "AdGuard Home sem resposta";

    document.getElementById("dns-stat-total").textContent = total.toLocaleString("pt-BR");
    document.getElementById("dns-stat-blocked").textContent = blocked.toLocaleString("pt-BR");
    document.getElementById("dns-stat-rate").textContent = `${rate}%`;
    document.getElementById("dns-stat-suspicious").textContent = (d.events || []).length;
    renderDnsServices();
    renderDnsFocus(focus);
    renderDohBypassGuard(dohGuard);
    renderDnsAnomalies(d.anomalies || []);
    renderDnsCustomRules(rules);
    renderDnsTable();
  } catch (err) {
    showGlobalNotice("Falha ao consultar dados de DNS.");
  }
}

function renderDnsFocus(focus) {
  const st = document.getElementById("dns-focus-status");
  const cancelBtn = document.getElementById("btn-focus-cancel");
  if (!st) return;
  if (focus && focus.active && (focus.timers || []).length) {
    const t = focus.timers[0];
    st.innerHTML = `<span class="badge badge-warn">Modo Foco ativo</span> Até <strong class="mono">${esc(t.expires_label)}</strong> (faltam ${t.remaining_min} min) • ${esc((t.service_ids || []).join(", "))}`;
    if (cancelBtn) cancelBtn.style.display = "inline-flex";
  } else {
    st.innerHTML = `<span class="cell-secondary">Modo Foco (temporizador): desativado — bloqueia redes sociais/vídeos e libera sozinho ao fim do tempo.</span>`;
    if (cancelBtn) cancelBtn.style.display = "none";
  }
}

async function startFocusTimer(minutes) {
  try {
    const r = await api("/api/dns/focus", {
      method: "POST",
      body: JSON.stringify({ minutes, label: `Modo Foco (${minutes} min)` }),
    });
    toast(r.message || "Modo Foco ativado.", "ok");
    loadDns();
  } catch (err) {
    toast(err.message, "err");
  }
}

async function cancelFocusTimer() {
  try {
    const r = await api("/api/dns/focus/cancel", { method: "POST" });
    toast(r.message || "Modo Foco encerrado.", "ok");
    loadDns();
  } catch (err) {
    toast(err.message, "err");
  }
}

function renderDohBypassGuard(st) {
  const badge = document.getElementById("dns-doh-badge");
  const btn = document.getElementById("btn-doh-guard-toggle");
  if (!badge || !btn) return;
  const on = Boolean(st && st.enabled);
  const rulesCnt = Number((st && st.rules_count) || 0);
  badge.className = on ? "badge badge-ok" : "badge badge-neutral";
  badge.textContent = on ? `ATIVO (${rulesCnt.toLocaleString("pt-BR")} servidores bloqueados)` : "DESATIVADO";
  btn.dataset.enabled = on ? "1" : "0";
  btn.className = on ? "btn btn-sm btn-danger" : "btn btn-sm btn-primary";
  btn.textContent = on ? "🔓 Desativar Anti-Bypass" : "🔒 Ativar Anti-Bypass";
}

async function toggleDohBypassGuard() {
  const btn = document.getElementById("btn-doh-guard-toggle");
  if (!btn) return;
  const currentlyOn = btn.dataset.enabled === "1";
  const next = !currentlyOn;
  btn.disabled = true;
  btn.textContent = next ? "Ativando..." : "Desativando...";
  try {
    const r = await api("/api/dns/doh-guard", {
      method: "POST",
      body: JSON.stringify({ enabled: next }),
    });
    state.dnsDohGuard = r;
    renderDohBypassGuard(r);
    toast(
      next
        ? `🔒 Anti-Bypass DNS ATIVADO (${(r.rules_count || 0).toLocaleString("pt-BR")} servidores DoH/DoT bloqueados)!`
        : "🔓 Anti-Bypass DNS desativado.",
      "ok"
    );
  } catch (err) {
    toast(err.message, "err");
    renderDohBypassGuard(state.dnsDohGuard);
  } finally {
    btn.disabled = false;
  }
}

function renderDnsServices() {
  const grid = document.getElementById("dns-services-grid");
  const cnt = document.getElementById("dns-services-count");
  if (!grid) return;
  const ds = state.dnsServices;
  if (!ds || !ds.online) {
    grid.innerHTML = `<span class="cell-secondary">AdGuard Home indisponível para gerenciar serviços.</span>`;
    if (cnt) cnt.textContent = "—";
    return;
  }
  const blockedSet = new Set(ds.blocked_ids || []);
  if (cnt) cnt.textContent = `${blockedSet.size} bloqueado(s)`;
  grid.innerHTML = (ds.services || []).map((svc) => {
    const isBlocked = blockedSet.has(svc.id);
    return `<button class="service-toggle-btn ${isBlocked ? "blocked" : ""}" type="button" onclick="toggleBlockedService('${escJsAttr(svc.id)}')">
      <span class="service-toggle-dot"></span>
      <span>${esc(svc.name)}</span>
      <span class="cell-secondary" style="font-size:11px;">${isBlocked ? "Bloqueado" : "Liberado"}</span>
    </button>`;
  }).join("");
}

async function toggleBlockedService(id) {
  const ds = state.dnsServices;
  if (!ds) return;
  const set = new Set(ds.blocked_ids || []);
  const willBlock = !set.has(id);
  if (willBlock) set.add(id);
  else set.delete(id);
  try {
    const r = await api("/api/dns/services", {
      method: "POST",
      body: JSON.stringify({ ids: Array.from(set) }),
    });
    state.dnsServices.blocked_ids = r.blocked_ids || Array.from(set);
    renderDnsServices();
    toast(willBlock ? `Serviço ${id} bloqueado no AdGuard.` : `Serviço ${id} liberado no AdGuard.`, "ok");
  } catch (err) {
    toast(err.message, "err");
  }
}

function renderDnsAnomalies(list) {
  const panel = document.getElementById("dns-anomalies-panel");
  const body = document.getElementById("dns-anomalies-body");
  const cnt = document.getElementById("dns-anom-count");
  if (!panel || !body) return;
  if (!list.length) {
    panel.style.display = "none";
    return;
  }
  panel.style.display = "block";
  if (cnt) cnt.textContent = `${list.length} anomalia(s)`;
  body.innerHTML = `<table class="kv-table"><tbody>${list.map((a) => `
    <tr>
      <th><div class="cell-primary">${esc(a.device)}</div><div class="mono cell-secondary">${esc(a.client)}</div></th>
      <td>
        <div><strong>${esc(a.summary)}</strong></div>
        <div class="cell-secondary mono" style="margin-top:4px;">Top: ${esc((a.top_domains || []).join(", "))}</div>
      </td>
    </tr>`).join("")}</tbody></table>`;
}

function setDnsFilter(filter, btn) {
  state.dnsFilter = filter;
  document.querySelectorAll("#dns-filters .filter-btn").forEach((b) => b.classList.remove("active"));
  if (btn) btn.classList.add("active");
  renderDnsTable();
}

function renderDnsTable() {
  const d = state.dnsData;
  const tb = document.getElementById("dns-tbody");
  if (!d) return;
  if (!d.online) {
    tb.innerHTML = `<tr><td colspan="4"><div class="state-box"><strong>Serviço DNS indisponível</strong>Não foi possível consultar o AdGuard Home.</div></td></tr>`;
    return;
  }

  const q = (document.getElementById("dns-search")?.value || "").toLowerCase().trim();
  let rows = [];

  if (state.dnsFilter === "suspicious") {
    rows = (d.events || []).map((ev) => ({
      domain: ev.domain,
      client: ev.client,
      blocked: Boolean(ev.blocked),
      label: ev.blocked ? "Consulta DNS bloqueada" : "Sinal suspeito",
      badgeClass: ev.blocked ? "badge-crit" : "badge-warn",
      detail: `Pontuação ${Number(ev.score || 0).toFixed(1)}/10 — ${ev.reason || "Heurística de domínio"}`,
    }));
  } else {
    rows = (d.recent_queries || []).map((item) => ({
      domain: item.domain,
      client: item.client,
      blocked: Boolean(item.blocked),
      label: item.blocked ? "Consulta DNS bloqueada" : "Permitida",
      badgeClass: item.blocked ? "badge-crit" : "badge-ok",
      detail: item.reason ? `Regra: ${item.reason}` : `Tipo ${item.type || "A"}`,
    }));
    if (state.dnsFilter === "blocked") {
      rows = rows.filter((r) => r.blocked);
    }
  }

  if (q) {
    rows = rows.filter((r) => `${r.domain} ${r.client} ${r.detail}`.toLowerCase().includes(q));
  }

  if (!rows.length) {
    tb.innerHTML = `<tr><td colspan="4"><div class="state-box"><strong>Nenhuma consulta encontrada</strong>Sem registros DNS para o filtro selecionado.</div></td></tr>`;
    return;
  }

  tb.innerHTML = rows.slice(0, 40).map((r) => `
    <tr>
      <td class="mono">${esc(r.domain)}</td>
      <td class="mono col-hide-sm">${esc(r.client)}</td>
      <td>
        <span class="badge ${r.badgeClass}">${esc(r.label)}</span>
        <div class="cell-secondary">${esc(r.detail)}</div>
      </td>
      <td class="num" style="white-space:nowrap;">
        ${r.blocked
          ? `<button class="btn btn-sm btn-primary" type="button" onclick="allowDomain('${escJsAttr(r.domain)}')" title="Adicionar à lista de sites liberados (Whitelist)">✅ Liberar</button>`
          : `<button class="btn btn-sm btn-danger" type="button" onclick="blockDomain('${escJsAttr(r.domain)}')">Bloquear</button>`}
      </td>
    </tr>`).join("");
}

function renderDnsCustomRules(rules) {
  const bar = document.getElementById("dns-custom-rules-bar");
  if (!bar) return;
  const allowed = (rules && Array.isArray(rules.allowed)) ? rules.allowed : [];
  const blocked = (rules && Array.isArray(rules.blocked)) ? rules.blocked : [];
  if (!allowed.length && !blocked.length) {
    bar.style.display = "none";
    bar.innerHTML = "";
    return;
  }
  bar.style.display = "block";
  const chips = [
    ...allowed.map((x) => `<span class="badge badge-ok" style="display:inline-flex;align-items:center;gap:6px;margin:2px 4px 2px 0;">✅ ${esc(x.domain)} <button type="button" onclick="removeCustomDnsRule('${escJsAttr(x.rule)}','${escJsAttr(x.domain)}')" style="background:none;border:none;color:inherit;cursor:pointer;font-weight:700;padding:0 2px;" title="Remover regra">✕</button></span>`),
    ...blocked.map((x) => `<span class="badge badge-crit" style="display:inline-flex;align-items:center;gap:6px;margin:2px 4px 2px 0;">🚫 ${esc(x.domain)} <button type="button" onclick="removeCustomDnsRule('${escJsAttr(x.rule)}','${escJsAttr(x.domain)}')" style="background:none;border:none;color:inherit;cursor:pointer;font-weight:700;padding:0 2px;" title="Remover bloqueio">✕</button></span>`),
  ].join("");
  bar.innerHTML = `<div style="font-size:12px;font-weight:600;margin-bottom:5px;color:var(--text-secondary);">Regras manuais ativas (Whitelist &amp; Bloqueios):</div><div>${chips}</div>`;
}

async function allowDomain(dom) {
  const input = document.getElementById("dns-block-input");
  const target = (dom || input?.value || "").trim().toLowerCase();
  if (!target) {
    toast("Informe um domínio para liberar (ex.: s.click.aliexpress.com).", "err");
    return;
  }
  try {
    const r = await api("/api/dns/allow", { method: "POST", body: JSON.stringify({ domain: target }) });
    toast(`✅ Site liberado na Whitelist: ${r.domain || target}`, "ok");
    if (input && !dom) input.value = "";
    if (r.rules) renderDnsCustomRules(r.rules);
    loadDns();
    refreshOverview();
  } catch (err) {
    toast(err.message, "err");
  }
}

async function removeCustomDnsRule(rule, label) {
  try {
    const r = await api("/api/dns/allow", { method: "POST", body: JSON.stringify({ domain: rule, remove: true }) });
    toast(`Regra removida para ${label || rule}.`, "ok");
    if (r.rules) renderDnsCustomRules(r.rules);
    loadDns();
  } catch (err) {
    toast(err.message, "err");
  }
}

async function blockDomain(dom) {
  const input = document.getElementById("dns-block-input");
  const target = (dom || input?.value || "").trim().toLowerCase();
  if (!target) {
    toast("Informe um domínio para bloquear.", "err");
    return;
  }
  try {
    const r = await api("/api/dns/block", { method: "POST", body: JSON.stringify({ domain: target }) });
    toast(`Consulta DNS bloqueada: ${r.rule}`, "ok");
    if (input && !dom) input.value = "";
    loadDns();
    refreshOverview();
  } catch (err) {
    toast(err.message, "err");
  }
}

/* ==================== 4. RADAR WI-FI ==================== */
async function loadWifi() {
  try {
    const d = await api("/api/wifi/aps");
    state.wifiAps = d.aps || [];
    state.wifiStatus = d.status || {};
    renderWifiInventoryTable(d.inventory || []);

    const mode = state.wifiStatus.mode || "offline";
    const badge = document.getElementById("wifi-mode-badge");
    badge.className = mode === "monitor" ? "badge badge-ok" : mode === "scan_fallback" ? "badge badge-warn" : "badge badge-crit";
    badge.textContent = mode === "monitor" ? "Modo monitor ativo" : mode === "scan_fallback" ? "Modo varredura" : "Interface indisponível";

    document.getElementById("wifi-meta-info").textContent =
      `${state.wifiStatus.interface || "wlan1"} • Canal ${state.wifiStatus.current_channel || "—"} • ${state.wifiStatus.frames_seen || 0} frames • ${state.wifiStatus.deauth_events_total || 0} deauths`;
    renderWifiTable();
  } catch (err) {
    showGlobalNotice("Falha ao carregar dados do Radar Wi-Fi.");
  }
}

function renderWifiInventoryTable(inventory) {
  const cnt = document.getElementById("wifi-inv-count");
  if (cnt) cnt.textContent = `${inventory.length} cadastrado(s)`;
  const tb = document.getElementById("wifi-inv-tbody");
  if (!tb) return;
  if (!inventory.length) {
    tb.innerHTML = `<tr><td colspan="6"><div class="state-box"><strong>Inventário Wi-Fi vazio</strong>Cadastre os BSSIDs legítimos do roteador, repetidor ou mesh clicando em "Cadastrar no inventário" na tabela abaixo.</div></td></tr>`;
    return;
  }
  tb.innerHTML = inventory.map((inv) => `
    <tr>
      <td class="cell-primary">${esc(inv.ssid)}</td>
      <td class="mono">${esc(inv.bssid)}</td>
      <td>${esc(inv.ap_name || inv.ap_role)} <span class="badge badge-neutral">${esc(inv.ap_role)}</span></td>
      <td>${esc(inv.band || "—")}</td>
      <td class="col-hide-sm">${esc(inv.expected_security || "—")}</td>
      <td class="num"><button class="btn btn-sm btn-danger" type="button" onclick="deleteWifiInventory('${escJsAttr(inv.bssid)}')">Remover</button></td>
    </tr>`).join("");
}

async function deleteWifiInventory(bssid) {
  try {
    await api(`/api/wifi/inventory/${encodeURIComponent(bssid)}`, { method: "DELETE" });
    toast("BSSID removido do inventário.", "ok");
    loadWifi();
    refreshOverview();
  } catch (err) {
    toast(err.message, "err");
  }
}

function setWifiFilter(filter, btn) {
  state.wifiFilter = filter;
  document.querySelectorAll("#wifi-filters .filter-btn").forEach((b) => b.classList.remove("active"));
  if (btn) btn.classList.add("active");
  renderWifiTable();
}

function renderWifiTable() {
  const q = (document.getElementById("wifi-search")?.value || "").toLowerCase().trim();
  const list = state.wifiAps.filter((ap) => {
    if (state.wifiFilter === "trusted" && !ap.trusted) return false;
    if (state.wifiFilter === "24" && ap.band !== "2.4 GHz") return false;
    if (state.wifiFilter === "5" && ap.band !== "5 GHz") return false;
    if (state.wifiFilter === "insecure" && !["Aberta", "WEP", "WPA"].includes(ap.encryption)) return false;
    if (q) {
      const hay = `${ap.ssid} ${ap.bssid} ${ap.channel} ${ap.band} ${ap.encryption}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  }).sort((a, b) => (a.channel || 999) - (b.channel || 999) || (b.rssi || -100) - (a.rssi || -100));

  const tb = document.getElementById("wifi-tbody");
  if (!list.length) {
    tb.innerHTML = `<tr><td colspan="7"><div class="state-box"><strong>Nenhuma rede Wi-Fi observada</strong>Nenhuma rede corresponde ao filtro selecionado.</div></td></tr>`;
    return;
  }

  tb.innerHTML = list.map((ap) => {
    const enc = ap.encryption || "Desconhecida";
    const secClass = enc.includes("WPA3") ? "badge-ok" : enc.includes("WPA2") ? "badge-primary" : (enc === "Aberta" || enc === "WEP") ? "badge-crit" : "badge-warn";
    return `
      <tr class="clickable" tabindex="0" onclick="openWifiDetail('${escJsAttr(ap.bssid)}')" onkeydown="if(event.key==='Enter'){openWifiDetail('${escJsAttr(ap.bssid)}');}">
        <td>
          <div class="cell-primary">${esc(ap.ssid)}</div>
          ${ap.in_inventory ? `<span class="badge badge-ok" style="margin-top:3px;">Inventário (${esc(ap.inventory_role || "cadastrado")})</span>` : (ap.trusted ? '<span class="badge badge-neutral" style="margin-top:3px;">Fora do inventário</span>' : "")}
        </td>
        <td class="mono col-hide-sm">${esc(ap.bssid)}</td>
        <td class="num mono">${ap.channel || "—"}</td>
        <td>${esc(ap.band || "—")}</td>
        <td class="num mono">${ap.rssi} dBm</td>
        <td><span class="badge ${secClass}">${esc(enc)}</span></td>
        <td class="num" onclick="event.stopPropagation()">
          <button class="btn btn-sm ${ap.in_inventory ? "" : "btn-primary"}" type="button" onclick="toggleWifiTrust('${escJsAttr(ap.bssid)}', ${!ap.in_inventory})">
            ${ap.in_inventory ? "Remover" : "Cadastrar no inventário"}
          </button>
        </td>
      </tr>`;
  }).join("");
}

function openWifiDetail(bssid) {
  const ap = state.wifiAps.find((a) => a.bssid === bssid);
  if (!ap) return;
  openDetail("Detalhe da rede Wi-Fi", `
    <div class="detail-block">
      <h3>Observado</h3>
      <div class="cell-primary" style="font-size:15px;">${esc(ap.ssid)}</div>
      <div style="margin-top:6px;">
        <span class="badge ${ap.trusted ? "badge-ok" : "badge-neutral"}">${ap.trusted ? "Proteção Evil Twin ativa" : "Rede observada"}</span>
      </div>
    </div>
    <div class="detail-block">
      <h3>Evidência</h3>
      <table class="kv-table"><tbody>
        <tr><th>BSSID</th><td class="mono">${esc(ap.bssid)}</td></tr>
        <tr><th>Canal</th><td class="mono">${ap.channel || "—"}</td></tr>
        <tr><th>Banda</th><td>${esc(ap.band || "—")}</td></tr>
        <tr><th>Sinal (RSSI)</th><td class="mono">${ap.rssi} dBm</td></tr>
        <tr><th>Segurança</th><td>${esc(ap.encryption)}</td></tr>
        <tr><th>Beacons registrados</th><td class="mono">${ap.beacons || 0}</td></tr>
        <tr><th>Última detecção</th><td class="mono">${fmtShortTime(ap.last_seen)}</td></tr>
      </tbody></table>
    </div>
    <div class="detail-block">
      <h3>Ações</h3>
      <button class="btn ${ap.trusted ? "" : "btn-primary"}" type="button" onclick="toggleWifiTrust('${escJsAttr(ap.bssid)}', ${!ap.trusted});closeDetail();">
        ${ap.trusted ? "Remover da lista confiável" : "Marcar como rede confiável"}
      </button>
    </div>`);
}

async function toggleWifiTrust(bssid, trusted) {
  try {
    await api(`/api/wifi/aps/${encodeURIComponent(bssid)}/trust`, {
      method: "POST",
      body: JSON.stringify({ trusted }),
    });
    toast(trusted ? "Rede marcada como confiável." : "Rede removida da lista confiável.", "ok");
    loadWifi();
    refreshOverview();
  } catch (err) {
    toast(err.message, "err");
  }
}

/* ==================== 5. ARMAZENAMENTO ==================== */
async function loadUsb() {
  try {
    const d = await api("/api/usb");
    state.usbData = d;
    const webUrl = `http://${d.ip}:${d.filebrowser_port}`;
    document.getElementById("usb-fb-link").href = webUrl;
    document.getElementById("usb-smb-meta").textContent = d.smb_path;

    const pw = document.getElementById("usb-power-warning");
    if (pw) {
      if (d.undervoltage_now) {
        pw.className = "notice-banner visible crit";
        pw.innerHTML = `<span><strong>Subtensão ativa detectada (${esc(d.throttled_hex)}).</strong> A alimentação atual do Pi 3 pode impedir o reconhecimento de pen drives ou HDs externos. Remova teclado/mouse USB e use fonte 5V/2,5A–3A (ou hub USB com fonte externa para HD mecânico).</span>`;
      } else {
        pw.className = "notice-banner";
        pw.innerHTML = "";
      }
    }

    const mounts = d.mounts || [];
    const unmounted = d.unmounted || [];
    const bus = d.bus_devices || [];

    document.getElementById("usb-count-label").textContent = mounts.length
      ? `${mounts.length} unidade(s) montada(s)`
      : "Armazenamento indisponível";

    const tb = document.getElementById("usb-tbody");
    if (!mounts.length) {
      tb.innerHTML = `<tr><td colspan="5"><div class="state-box"><strong>Armazenamento indisponível</strong>Nenhuma unidade USB está montada em /srv/usb no momento. Conecte um pen drive ou HD externo e clique em "Reescanear USB".</div></td></tr>`;
    } else {
      tb.innerHTML = mounts.map((m) => `
        <tr>
          <td>
            <div class="cell-primary">${esc(m.name)}</div>
            <div class="cell-secondary mono">${esc(m.mountpoint)}</div>
          </td>
          <td class="mono col-hide-sm">${esc(m.device)} (${esc(m.fstype)})</td>
          <td class="num">
            <div class="mono">${m.used_gb} / ${m.total_gb} GB</div>
            <div class="cell-secondary">${m.free_gb} GB livres (${m.used_pct}%)</div>
          </td>
          <td>
            <span class="badge ${m.readonly ? "badge-warn" : "badge-ok"}">${m.readonly ? "Somente leitura" : "Operacional"}</span>
          </td>
          <td class="num">
            <div class="row-actions">
              <a class="btn btn-sm" href="${webUrl}/files/${encodeURIComponent(m.name)}" target="_blank" rel="noopener">Abrir</a>
              <button class="btn btn-sm btn-danger" type="button" onclick="confirmEjectUsb('${escJsAttr(m.name)}')">Ejetar com segurança</button>
            </div>
          </td>
        </tr>`).join("");
    }

    const unmPanel = document.getElementById("usb-unmounted-panel");
    const unmTb = document.getElementById("usb-unmounted-tbody");
    if (unmounted.length) {
      unmPanel.style.display = "block";
      unmTb.innerHTML = unmounted.map((u) => `
        <tr>
          <td class="mono">${esc(u.path)}</td>
          <td>${esc(u.model)}${u.label ? ` (${esc(u.label)})` : ""}</td>
          <td class="mono">${esc(u.fstype)}</td>
          <td class="num mono">${esc(u.size)}</td>
          <td class="num"><button class="btn btn-sm btn-primary" type="button" onclick="mountUsbNow('${escJsAttr(u.name)}')">Montar agora</button></td>
        </tr>`).join("");
    } else {
      unmPanel.style.display = "none";
    }

    document.getElementById("usb-bus-count").textContent = `${bus.length} periférico(s)`;
    document.getElementById("usb-bus-list").innerHTML = bus.length
      ? `<div style="display:flex;gap:8px;flex-wrap:wrap;">${bus.map((b) => `<span class="badge badge-neutral">${esc(b)}</span>`).join("")}</div>`
      : `<div class="cell-secondary">Nenhum periférico externo detectado no barramento USB.</div>`;

    loadBackups();
  } catch (err) {
    showGlobalNotice("Falha ao consultar unidades USB.");
  }
}

async function loadBackups() {
  try {
    const d = await api("/api/backups");
    const lbl = document.getElementById("bak-target-label");
    if (lbl) lbl.textContent = `Destino: ${d.target_location} (retém ${d.retention})`;
    const tb = document.getElementById("bak-tbody");
    if (!tb) return;
    const list = d.backups || [];
    if (!list.length) {
      tb.innerHTML = `<tr><td colspan="5"><div class="state-box">Nenhum backup criado ainda. Clique em "Fazer backup agora" para gravar a primeira cópia no pi_nas.</div></td></tr>`;
      return;
    }
    tb.innerHTML = list.map((b) => `
      <tr>
        <td class="mono">${esc(b.filename)}</td>
        <td>${esc(b.location)}</td>
        <td class="num mono">${b.size_kb} KB</td>
        <td class="num mono">${fmtShortTime(b.ts)}</td>
        <td class="num"><a class="btn btn-sm" href="/api/backups/${encodeURIComponent(b.filename)}/download">Baixar</a></td>
      </tr>`).join("");
  } catch (err) {
    console.error(err);
  }
}

async function runBackupNow() {
  const btn = document.getElementById("btn-bak-now");
  if (btn) { btn.disabled = true; btn.textContent = "Salvando backup..."; }
  try {
    const r = await api("/api/backups/now", { method: "POST" });
    toast(`Backup salvo em ${r.location}: ${r.filename} (${r.size_kb} KB).`, "ok");
    loadBackups();
    refreshOverview();
  } catch (err) {
    toast(err.message, "err");
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = "Fazer backup agora"; }
  }
}

async function rescanUsbNow() {
  const btn = document.getElementById("btn-usb-rescan");
  if (btn) { btn.disabled = true; btn.textContent = "Reescaneando..."; }
  try {
    const r = await api("/api/usb/rescan", { method: "POST" });
    toast(r.message || "Varredura USB concluída.", r.mounts?.length ? "ok" : "");
    loadUsb();
    refreshOverview();
  } catch (err) {
    toast(err.message, "err");
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = "Reescanear USB"; }
  }
}

async function mountUsbNow(devname) {
  try {
    const r = await api(`/api/usb/mount/${encodeURIComponent(devname)}`, { method: "POST" });
    toast(r.message || "Unidade montada.", "ok");
    loadUsb();
    refreshOverview();
  } catch (err) {
    toast(err.message, "err");
  }
}

function copySmbPath() {
  const path = document.getElementById("usb-smb-meta").textContent;
  navigator.clipboard?.writeText(path)
    .then(() => toast(`Caminho copiado: ${path}`, "ok"))
    .catch(() => toast(path));
}

function confirmEjectUsb(name) {
  openModal({
    title: "Ejetar unidade com segurança",
    body: `Desmontar "${name}" antes de remover o cabo USB?`,
    confirmLabel: "Ejetar com segurança",
    danger: true,
    onConfirm: async () => {
      try {
        const r = await api(`/api/usb/${encodeURIComponent(name)}/eject`, { method: "POST" });
        toast(r.message || "Unidade desmontada.", "ok");
        loadUsb();
        refreshOverview();
      } catch (err) {
        toast(err.message, "err");
      }
    },
  });
}

/* ==================== 5B. CÂMERAS IP (RTSP) ==================== */
function stopAllCameraLive() {
  for (const id of Object.keys(state.camLiveTimers)) {
    clearInterval(state.camLiveTimers[id]);
    delete state.camLiveTimers[id];
  }
}

async function loadCameras() {
  try {
    const d = await api("/api/cameras");
    state.cameras = d.cameras || [];
    document.getElementById("cam-meta-count").textContent = `${state.cameras.length} câmera(s)`;
    const navCam = document.getElementById("nav-cnt-cameras");
    if (navCam) navCam.textContent = state.cameras.length;
    const needsPw = state.cameras.some((c) => !c.has_password);
    const help = document.getElementById("cam-help-banner");
    if (help) help.style.display = needsPw ? "block" : "none";
    renderCameras();
  } catch (err) {
    showGlobalNotice("Falha ao carregar câmeras IP.");
  }
}

function renderCameras() {
  const grid = document.getElementById("cameras-grid");
  if (!grid) return;
  if (!state.cameras.length) {
    grid.innerHTML = `<div class="panel"><div class="panel-body"><div class="state-box"><strong>Nenhuma câmera cadastrada</strong>Clique em "Adicionar câmera" para vincular uma câmera RTSP da LAN.</div></div></div>`;
    return;
  }
  grid.innerHTML = state.cameras.map((c) => {
    const liveOn = Boolean(state.camLiveTimers[c.id]);
    const stCls = !c.enabled ? "badge-neutral" : !c.rtsp_reachable ? "badge-crit" : c.has_password ? "badge-ok" : "badge-warn";
    const stTxt = !c.enabled ? "Desativada" : !c.rtsp_reachable ? "Offline (554)" : c.has_password ? "RTSP pronto" : "Sem senha RTSP";
    return `
      <section class="panel" id="cam-card-${c.id}">
        <div class="panel-head">
          <div>
            <h2 class="section-title">${esc(c.name)}</h2>
            <div class="cell-secondary mono">${esc(c.ip)}:${c.port}${esc(c.rtsp_path)}</div>
          </div>
          <span class="badge ${stCls}" id="cam-st-${c.id}">${stTxt}</span>
        </div>
        <div class="panel-body">
          <div class="cam-frame" id="cam-frame-${c.id}">
            <span id="cam-msg-${c.id}">${c.has_password ? "Clique em Atualizar para carregar a imagem." : "Porta RTSP 554 ativa. Clique em Configurar para informar a senha RTSP da câmera."}</span>
          </div>
          <div class="cam-actions">
            <button class="btn btn-sm btn-primary" type="button" onclick="refreshCameraFrame(${c.id}, true)">Atualizar</button>
            <button class="btn btn-sm ${liveOn ? "btn-danger" : ""}" type="button" id="btn-cam-live-${c.id}" onclick="toggleCameraLive(${c.id})">${liveOn ? "Parar ao vivo" : "Ao vivo (2s)"}</button>
            <button class="btn btn-sm" type="button" onclick="analyzeCameraWithAi(${c.id})">Analisar IA</button>
            <button class="btn btn-sm" type="button" onclick="sendCameraToTelegram(${c.id})">Enviar Telegram</button>
            <button class="btn btn-sm" type="button" onclick="openCameraModal(${c.id})">Configurar</button>
          </div>
        </div>
      </section>`;
  }).join("");

  state.cameras.forEach((c) => {
    if (c.enabled && c.rtsp_reachable && c.has_password) {
      refreshCameraFrame(c.id, false);
    }
  });
}

async function refreshCameraFrame(camId, force = true) {
  const frame = document.getElementById(`cam-frame-${camId}`);
  const st = document.getElementById(`cam-st-${camId}`);
  if (!frame) return;
  try {
    const resp = await fetch(`/api/cameras/${camId}/snapshot?force=${force ? 1 : 0}&t=${Date.now()}`);
    if (!resp.ok) {
      const errData = await resp.json().catch(() => ({}));
      const msg = errData.detail || `Erro HTTP ${resp.status}`;
      frame.innerHTML = `<span style="max-width:90%;">${esc(msg)}</span>`;
      if (st) { st.className = "badge badge-warn"; st.textContent = resp.status === 401 ? "Senha RTSP" : "Erro RTSP"; }
      return;
    }
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    let img = frame.querySelector("img");
    if (!img) {
      frame.innerHTML = "";
      img = document.createElement("img");
      img.alt = `Imagem da câmera ${camId}`;
      frame.appendChild(img);
    } else if (img.dataset.blobUrl) {
      URL.revokeObjectURL(img.dataset.blobUrl);
    }
    img.dataset.blobUrl = url;
    img.src = url;
    if (st) { st.className = "badge badge-ok"; st.textContent = `Online • ${fmtClock(Math.floor(Date.now() / 1000))}`; }
  } catch (err) {
    frame.innerHTML = `<span>Falha de comunicação ao carregar quadro.</span>`;
  }
}

function refreshAllCameraFrames() {
  state.cameras.forEach((c) => {
    if (c.enabled) refreshCameraFrame(c.id, true);
  });
}

function toggleCameraLive(camId) {
  const btn = document.getElementById(`btn-cam-live-${camId}`);
  if (state.camLiveTimers[camId]) {
    clearInterval(state.camLiveTimers[camId]);
    delete state.camLiveTimers[camId];
    if (btn) { btn.className = "btn btn-sm"; btn.textContent = "Ao vivo (2s)"; }
    return;
  }
  refreshCameraFrame(camId, true);
  state.camLiveTimers[camId] = setInterval(() => {
    if (state.view !== "cameras") { stopAllCameraLive(); return; }
    refreshCameraFrame(camId, true);
  }, 2500);
  if (btn) { btn.className = "btn btn-sm btn-danger"; btn.textContent = "Parar ao vivo"; }
}

async function analyzeCameraWithAi(camId) {
  const cam = state.cameras.find((c) => c.id === camId);
  window.SentinelAvatar?.setCameraAnalyzing(cam?.name || "Câmera");
  openDetail(`Análise visual — ${cam?.name || "Câmera"}`, `<div class="state-box">Capturando quadro ao vivo e enviando para o Gemini...</div>`);
  try {
    const r = await api(`/api/cameras/${camId}/analyze`, { method: "POST", body: JSON.stringify({}) });
    window.SentinelAvatar?.setAnalysisResult(true, r.text, r.model || "Gemini Vision");
    openDetail(`Análise visual — ${r.camera || cam?.name || "Câmera"}`, `
      <div class="detail-block">
        <div class="ai-entry-author" style="margin-bottom:8px;">
          <img class="agent-avatar-sm" src="/static/agent-avatar.jpg?v=6.1" alt="Agente Pi-Sentinel" />
          <h3 style="margin:0;">Parecer visual do Gemini (${esc(r.model || "Gemini")})</h3>
        </div>
        <img src="/api/cameras/${camId}/snapshot?t=${Date.now()}" alt="Quadro analisado" style="width:100%;border-radius:6px;border:1px solid var(--border);margin-bottom:10px;" />
        ${renderMarkdown(r.text || "Sem descrição.")}
      </div>`);
  } catch (err) {
    openDetail(`Análise visual — ${cam?.name || "Câmera"}`, `<div class="state-box"><span class="badge badge-crit">${esc(err.message)}</span></div>`);
  }
}

async function sendCameraToTelegram(camId) {
  toast("Capturando e enviando foto no Telegram...");
  try {
    const r = await api(`/api/cameras/${camId}/telegram`, { method: "POST" });
    toast(r.message || "Foto enviada no Telegram.", "ok");
  } catch (err) {
    toast(err.message, "err");
  }
}

function openCameraModal(camId) {
  const cam = camId ? state.cameras.find((c) => c.id === camId) : null;
  openModal({
    title: cam ? `Configurar ${cam.name}` : "Adicionar câmera IP (RTSP)",
    body: "Informe os dados de acesso RTSP da câmera na rede local.",
    extraHtml: `
      <div class="field-grid">
        <div class="field full"><label>Nome</label><input class="input" id="cm-name" value="${esc(cam?.name || "")}" placeholder="Ex.: Câmera Quintal" /></div>
        <div class="field"><label>IP na LAN</label><input class="input mono" id="cm-ip" value="${esc(cam?.ip || "192.168.0.")}" /></div>
        <div class="field"><label>Porta RTSP</label><input class="input mono" id="cm-port" type="number" value="${cam?.port || 554}" /></div>
        <div class="field full"><label>Caminho RTSP</label><input class="input mono" id="cm-path" value="${esc(cam?.rtsp_path || "/onvif1")}" placeholder="/onvif1 (HD) ou /onvif2 (SD)" /></div>
        <div class="field"><label>Usuário RTSP</label><input class="input" id="cm-user" value="${esc(cam?.username || "admin")}" /></div>
        <div class="field"><label>Senha RTSP</label><input class="input" id="cm-pass" type="password" value="${esc(cam?.password || "")}" placeholder="Senha RTSP do app Yoosee" /></div>
        ${cam ? `<div class="field full"><button class="btn btn-sm btn-danger" type="button" onclick="deleteCameraNow(${cam.id})">Remover câmera</button></div>` : ""}
      </div>`,
    confirmLabel: "Salvar câmera",
    onConfirm: async () => {
      await api("/api/cameras", {
        method: "POST",
        body: JSON.stringify({
          id: cam?.id || null,
          name: document.getElementById("cm-name").value.trim(),
          ip: document.getElementById("cm-ip").value.trim(),
          port: Number(document.getElementById("cm-port").value) || 554,
          rtsp_path: document.getElementById("cm-path").value.trim() || "/onvif1",
          username: document.getElementById("cm-user").value.trim(),
          password: document.getElementById("cm-pass").value,
          enabled: true,
        }),
      });
      toast("Câmera salva.", "ok");
      loadCameras();
    },
  });
}

async function deleteCameraNow(camId) {
  await api(`/api/cameras/${camId}`, { method: "DELETE" });
  closeModal();
  toast("Câmera removida.", "ok");
  loadCameras();
}

/* ==================== 6. ANALISTA IA ==================== */
async function loadAiEvidence() {
  try {
    const [ov, ch] = await Promise.all([
      api("/api/overview"),
      api("/api/stark/changes"),
    ]);
    const badge = document.getElementById("ai-provider-badge");
    badge.className = ov.ai_configured ? "badge badge-ok" : "badge badge-warn";
    badge.textContent = ov.ai_configured ? "Operacional" : "Não configurado";
    document.getElementById("ai-model-meta").textContent = ov.ai_configured
      ? `${ov.ai_provider.toUpperCase()} • ${ov.ai_model || "padrão"}`
      : "Configure um provedor em Configurações";

    if (ch.ai_summary?.text && !state.aiHistory.length) {
      state.aiHistory.push({
        role: "ai",
        label: `Parecer do Gemini (${ch.ai_summary.model || "Gemini"})`,
        ts: ch.ai_summary.ts,
        text: ch.ai_summary.text,
      });
      renderAiHistory();
    }

    const svcs = Object.values(ch.services || {});
    const evs = (ch.evidence || []).slice(0, 6);
    const acts = (ch.actions_history || []).slice(0, 4);
    document.getElementById("ai-evidence-box").innerHTML = `
      <div class="detail-block" style="margin-bottom:14px;">
        <h3>Resumo factual (24h)</h3>
        <div style="font-weight:600;margin-bottom:8px;">${esc(ch.headline || "Sem alterações")}</div>
        <div style="display:flex;gap:6px;flex-wrap:wrap;">
          ${svcs.map((s) => `<span class="badge ${s.ok ? "badge-ok" : "badge-crit"}">${esc(s.name)}: ${s.ok ? "Operacional" : "Indisponível"}</span>`).join("")}
        </div>
      </div>
      <div class="detail-block" style="margin-bottom:14px;">
        <h3>Últimas evidências</h3>
        ${evs.length
          ? `<table class="kv-table"><tbody>${evs.map((e) => `<tr><th class="mono">${fmtShortTime(e.ts)}</th><td><div>${esc(normalizeEventTitle(e))}</div><div class="cell-secondary">${esc(CAT_LABELS[e.category] || "")} • ${esc(CONF_LABELS[e.confidence] || "")} • ${esc(SIT_LABELS[e.situation] || "")}</div></td></tr>`).join("")}</tbody></table>`
          : `<div class="cell-secondary">Nenhum evento recente registrado.</div>`}
      </div>
      ${acts.length ? `
      <div class="detail-block">
        <h3>Ações autorizadas (Antes / Depois)</h3>
        <table class="kv-table"><tbody>${acts.map((a) => `<tr><th class="mono">${fmtShortTime(a.ts)}</th><td><div><strong>${esc(a.action_name)}</strong> (${esc(a.status)})</div><div class="cell-secondary">${esc(a.summary)}</div></td></tr>`).join("")}</tbody></table>
      </div>` : ""}`;
  } catch (err) {
    document.getElementById("ai-evidence-box").innerHTML = `<div class="state-box">Falha ao carregar evidências.</div>`;
  }
}

function renderAiHistory() {
  const box = document.getElementById("ai-history");
  if (!state.aiHistory.length) {
    box.innerHTML = `<div class="state-box"><strong>Nenhuma análise nesta sessão</strong>Envie uma pergunta ou clique em "Gerar briefing" para obter o parecer do Gemini sobre os dados observados.</div>`;
    return;
  }
  box.innerHTML = state.aiHistory.map((item) => `
    <article class="ai-entry ${item.role}">
      <div class="ai-entry-meta">
        <span class="ai-entry-author">
          ${item.role === "ai" ? '<img class="agent-avatar-sm" src="/static/agent-avatar.jpg?v=6.1" alt="Agente Pi-Sentinel" />' : ""}
          <strong>${esc(item.label)}</strong>
        </span>
        <span class="mono">${fmtShortTime(item.ts)}</span>
      </div>
      ${item.role === "ai" ? renderMarkdown(item.text) : `<p>${esc(item.text)}</p>`}
    </article>`).join("");
  box.scrollTop = box.scrollHeight;
}

function clearAiHistory() {
  state.aiHistory = [];
  renderAiHistory();
}

function askPreset(text) {
  document.getElementById("ai-prompt-input").value = text;
  sendAiQuestion();
}

async function sendAiQuestion() {
  const inp = document.getElementById("ai-prompt-input");
  const btn = document.getElementById("btn-ai-send");
  const prompt = inp.value.trim();
  if (!prompt) return;

  inp.value = "";
  btn.disabled = true;
  state.aiHistory.push({ role: "user", label: "Consulta", ts: Math.floor(Date.now() / 1000), text: prompt });
  state.aiHistory.push({ role: "ai", label: "Processando parecer...", ts: Math.floor(Date.now() / 1000), text: "Consultando o modelo configurado..." });
  renderAiHistory();
  window.SentinelAvatar?.setAnalyzing("Consultando Analista IA...", prompt.slice(0, 120));

  try {
    const r = await api("/api/ai/ask", { method: "POST", body: JSON.stringify({ prompt }) });
    window.SentinelAvatar?.setAnalysisResult(!!r.ok, r.text, r.model || r.provider);
    const providerTitle = r.provider === "gemini" ? "Parecer do Gemini" : `Parecer (${(r.provider || "IA").toUpperCase()})`;
    state.aiHistory[state.aiHistory.length - 1] = {
      role: "ai",
      label: r.ok ? `${providerTitle} (${r.model || ""})` : "Falha na análise",
      ts: Math.floor(Date.now() / 1000),
      text: r.text || "Sem resposta.",
    };
  } catch (err) {
    state.aiHistory[state.aiHistory.length - 1] = {
      role: "ai",
      label: "Falha na análise",
      ts: Math.floor(Date.now() / 1000),
      text: err.message,
    };
  } finally {
    btn.disabled = false;
    renderAiHistory();
  }
}

async function runBriefingInAiView() {
  const btn = document.getElementById("btn-ai-briefing");
  btn.disabled = true;
  btn.textContent = "Gerando...";
  window.SentinelAvatar?.setAnalyzing("Gerando Briefing IA...", "Compilando análise completa de segurança e desempenho...");
  try {
    const r = await api("/api/stark/briefing", { method: "POST" });
    window.SentinelAvatar?.setAnalysisResult(!!r.ok, r.text, r.model);
    state.aiHistory.push({
      role: "ai",
      label: r.ok ? `Parecer do Gemini (${r.model || "Gemini"}) — Briefing` : "Falha no briefing",
      ts: Math.floor(Date.now() / 1000),
      text: r.text || "Sem resposta.",
    });
    renderAiHistory();
    loadAiEvidence();
    toast(r.ok ? "Briefing gerado." : "Falha ao gerar briefing.", r.ok ? "ok" : "err");
  } catch (err) {
    toast(err.message, "err");
  } finally {
    btn.disabled = false;
    btn.textContent = "Gerar briefing";
  }
}

/* ==================== 7. CONFIGURAÇÕES ==================== */
function onProviderChange() {
  const p = document.getElementById("cfg-ai_provider").value;
  document.getElementById("cfg-ollama-wrap").style.display = p === "ollama" ? "flex" : "none";
  const mdl = document.getElementById("cfg-ai_model");
  if (!mdl.value || Object.values(DEFAULT_MODELS).includes(mdl.value)) {
    mdl.value = DEFAULT_MODELS[p] || "";
  }
}

function onAlexaProviderChange() {
  const p = document.getElementById("cfg-alexa_provider")?.value || "voicemonkey";
  const isWh = p === "webhook";
  const w1 = document.getElementById("cfg-alexa-vm-tok-wrap");
  const w2 = document.getElementById("cfg-alexa-vm-dev-wrap");
  const w3 = document.getElementById("cfg-alexa-wh-wrap");
  if (w1) w1.style.display = isWh ? "none" : "flex";
  if (w2) w2.style.display = isWh ? "none" : "flex";
  if (w3) w3.style.display = isWh ? "flex" : "none";
}

async function speakAlexaNow() {
  const inp = document.getElementById("alexa-speak-input");
  const btn = document.getElementById("btn-alexa-speak");
  const text = (inp?.value || "").trim() || "Pi-Sentinel operacional. Teste de voz concluído com sucesso.";
  if (btn) { btn.disabled = true; btn.textContent = "Enviando..."; }
  try {
    const r = await api("/api/alexa/speak", { method: "POST", body: JSON.stringify({ text }) });
    toast(r.message || "Mensagem enviada para a Alexa.", "ok");
  } catch (err) {
    toast(err.message, "err");
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = "Falar agora"; }
  }
}

async function loadSettings() {
  try {
    const [s, ts, sec, alx] = await Promise.all([
      api("/api/settings").catch(() => null),
      api("/api/tailscale").catch(() => null),
      api("/api/system/security").catch(() => null),
      api("/api/alexa/status").catch(() => null),
    ]);
    if (s) {
      const fields = [
        "ai_provider", "ai_model", "ai_api_key", "ollama_url",
        "telegram_bot_token", "telegram_chat_id",
        "daily_report_enabled", "daily_report_time", "telegram_bot_interactive",
        "wol_default_name", "wol_default_mac", "temp_alert_c", "disk_alert_pct", "arp_guard_enabled",
        "speedtest_auto_enabled", "speedtest_min_dl_mbps",
        "alexa_enabled", "alexa_provider", "alexa_token", "alexa_device", "alexa_webhook_url",
        "alexa_speak_alerts", "alexa_quiet_start", "alexa_quiet_end",
        "auth_enabled", "honeypot_enabled",
        "adguard_user", "adguard_pass", "adguard_url",
        "wifi_interface", "deauth_threshold",
      ];
      for (const f of fields) {
        const el = document.getElementById(`cfg-${f}`);
        if (el && s[f] !== undefined) {
          el.value = typeof s[f] === "boolean" ? String(s[f]) : s[f];
        }
      }
      const deskInp = document.getElementById("cfg-desk-url");
      if (deskInp && s.desk_token) {
        deskInp.value = `${window.location.protocol}//${window.location.host}/desk?token=${s.desk_token}`;
      }
      onProviderChange();
      onAlexaProviderChange();
    }
    const alxBadge = document.getElementById("cfg-alexa-badge");
    if (alxBadge && alx) {
      alxBadge.className = alx.enabled && alx.configured ? "badge badge-ok" : alx.configured ? "badge badge-warn" : "badge badge-neutral";
      alxBadge.textContent = alx.enabled && alx.configured
        ? (alx.quiet_now ? "Ativa (silêncio noturno)" : "Ativa")
        : alx.configured ? "Configurada (desativada)" : "Não configurado";
    }
    if (ts) renderTailscaleBox(ts);
    if (sec) renderSystemSecurityBox(sec);
    await loadSocGovernance();
  } catch (err) {
    showGlobalNotice("Falha ao carregar configurações.");
  }
}

async function loadSystemSecurity(force = false) {
  const btn = document.getElementById("btn-chk-updates");
  if (btn && force) { btn.disabled = true; btn.textContent = "Verificando..."; }
  try {
    const sec = await api(`/api/system/security?refresh=${force ? 1 : 0}`);
    renderSystemSecurityBox(sec);
    if (force) toast("Auditoria de segurança e atualizações concluída.", "ok");
  } catch (err) {
    toast(err.message, "err");
  } finally {
    if (btn && force) { btn.disabled = false; btn.textContent = "Verificar agora"; }
  }
}

function renderSystemSecurityBox(sec) {
  const tgHint = document.getElementById("cfg-tg-bot-status");
  const tb = sec.telegram_bot || {};
  if (tgHint) {
    tgHint.textContent = tb.running
      ? `Ativo (${tb.bot_username ? "@" + tb.bot_username : "bot conectado"}) • ${tb.commands_handled || 0} comando(s) processados.`
      : tb.configured ? "Iniciando ou pausado." : "Configure Token e Chat ID para ativar comandos.";
  }

  const box = document.getElementById("cfg-sec-updates-box");
  if (!box) return;
  const lg = sec.login_guard || {};
  const ssh = sec.ssh_recent_fails || {};
  const sshTotal = Object.values(ssh).reduce((a, b) => a + Number(b), 0);
  const up = sec.updates || {};
  const agBadge = up.adguard_update_available
    ? `<span class="badge badge-warn">Atualização disponível (${esc(up.adguard_installed)} → ${esc(up.adguard_latest)})</span>`
    : `<span class="badge badge-ok">Atualizado (${esc(up.adguard_installed)})</span>`;
  const aptBadge = (up.apt_upgradable || 0) > 0
    ? `<span class="badge ${up.apt_security > 0 ? "badge-warn" : "badge-neutral"}">${up.apt_upgradable} pacote(s) (${up.apt_security || 0} segurança)</span>`
    : `<span class="badge badge-ok">Sistema em dia</span>`;

  box.innerHTML = `
    <table class="kv-table"><tbody>
      <tr><th>Proteção de login (:8000)</th><td><span class="badge badge-ok">Ativa</span> Máx. ${lg.max_attempts || 5} tentativas → bloqueio ${lg.lock_minutes || 15} min (${lg.locked_count || 0} IP bloqueado agora)</td></tr>
      <tr><th>Monitor SSH (porta 22)</th><td><span class="badge ${sshTotal >= 5 ? "badge-crit" : "badge-ok"}">${sshTotal} falha(s) nos últimos 10 min</span></td></tr>
      <tr><th>Pacotes Debian (apt)</th><td>${aptBadge}${up.apt_sample?.length ? `<div class="cell-secondary mono" style="margin-top:4px;">${esc(up.apt_sample.join(", "))}</div>` : ""}</td></tr>
      <tr><th>AdGuard Home</th><td>${agBadge}</td></tr>
    </tbody></table>`;
}

function renderTailscaleBox(ts) {
  const box = document.getElementById("cfg-ts-box");
  if (!box) return;
  if (!ts.installed) {
    box.innerHTML = `<span class="badge badge-warn">Não instalado</span>`;
    return;
  }
  if (ts.connected) {
    box.innerHTML = `
      <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:8px;">
        <span class="badge badge-ok">Conectado</span>
        <span class="mono">IP Tailnet: <strong>${esc(ts.ip)}</strong></span>
        ${ts.dns_name ? `<span class="mono">(${esc(ts.dns_name)})</span>` : ""}
      </div>
      <div class="cell-secondary">Acesse de fora de casa (4G): <code class="mono">${window.location.protocol}//${esc(ts.ip)}:8000</code> (Painel) e <code class="mono">http://${esc(ts.ip)}:8080</code> (pi_nas).</div>`;
  } else if (ts.auth_url) {
    box.innerHTML = `
      <div style="margin-bottom:8px;"><span class="badge badge-warn">Aguardando autenticação</span></div>
      <p style="margin-bottom:8px;">Abra o link abaixo para vincular este Raspberry Pi à sua conta Tailscale:</p>
      <a class="btn btn-primary btn-sm" href="${esc(ts.auth_url)}" target="_blank" rel="noopener">Autenticar no Tailscale</a>
      <div class="cell-secondary mono" style="margin-top:6px;word-break:break-all;">${esc(ts.auth_url)}</div>`;
  } else {
    box.innerHTML = `
      <div><span class="badge badge-neutral">Instalado (${esc(ts.backend_state)})</span></div>
      <div class="cell-secondary" style="margin-top:6px;">Clique em "Gerar link de login" para conectar à sua conta gratuita Tailscale e acessar o Pi pelo 4G sem abrir portas no roteador.</div>`;
  }
}

async function startTailscaleLogin() {
  const btn = document.getElementById("btn-ts-login");
  if (btn) { btn.disabled = true; btn.textContent = "Gerando link..."; }
  try {
    const r = await api("/api/tailscale/login", { method: "POST" });
    renderTailscaleBox(r);
    toast(r.connected ? "Tailscale já está conectado." : "Link de autenticação gerado.", "ok");
  } catch (err) {
    toast(err.message, "err");
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = "Gerar link de login"; }
  }
}

function copyDeskUrl() {
  const val = document.getElementById("cfg-desk-url")?.value || "";
  if (!val) return;
  navigator.clipboard?.writeText(val).then(() => toast("Link da Tela de mesa copiado.", "ok")).catch(() => toast(val));
}

async function changePanelPassword() {
  const cur = document.getElementById("pw-cur")?.value || "";
  const nw = document.getElementById("pw-new")?.value || "";
  if (!cur || !nw) { toast("Preencha a senha atual e a nova senha.", "err"); return; }
  try {
    const r = await api("/api/auth/password", {
      method: "POST",
      body: JSON.stringify({ current_password: cur, new_password: nw }),
    });
    document.getElementById("pw-cur").value = "";
    document.getElementById("pw-new").value = "";
    toast(r.message || "Senha alterada.", "ok");
  } catch (err) {
    toast(err.message, "err");
  }
}

async function runDailyReportNow() {
  const btn = document.getElementById("btn-daily-now");
  const out = document.getElementById("cfg-tg-test-out");
  if (btn) { btn.disabled = true; btn.textContent = "Gerando..."; }
  if (out) { out.style.display = "block"; out.innerHTML = `<span class="badge badge-neutral">Gerando relatório diário com Gemini...</span>`; }
  try {
    const r = await api("/api/reports/daily-now", { method: "POST" });
    const tgTxt = r.telegram_sent ? "Enviado no Telegram." : `Telegram não enviado (${r.telegram_error || "não configurado"}).`;
    if (out) out.innerHTML = `<div class="ai-entry"><div class="ai-entry-meta"><strong>Relatório diário (${esc(r.model || "Gemini")})</strong><span>${esc(tgTxt)}</span></div>${renderMarkdown(r.text || "")}</div>`;
    toast("Relatório diário gerado.", "ok");
  } catch (err) {
    if (out) out.innerHTML = `<span class="badge badge-crit">${esc(err.message)}</span>`;
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = "Gerar agora"; }
  }
}

async function saveSettings() {
  const fields = [
    "ai_provider", "ai_model", "ai_api_key", "ollama_url",
    "telegram_bot_token", "telegram_chat_id",
    "daily_report_enabled", "daily_report_time", "telegram_bot_interactive",
    "wol_default_name", "wol_default_mac", "temp_alert_c", "disk_alert_pct", "arp_guard_enabled",
    "speedtest_auto_enabled", "speedtest_min_dl_mbps",
    "alexa_enabled", "alexa_provider", "alexa_token", "alexa_device", "alexa_webhook_url",
    "alexa_speak_alerts", "alexa_quiet_start", "alexa_quiet_end",
    "auth_enabled", "honeypot_enabled",
    "adguard_user", "adguard_pass", "adguard_url",
    "wifi_interface", "deauth_threshold",
  ];
  const boolFields = new Set(["daily_report_enabled", "telegram_bot_interactive", "arp_guard_enabled", "speedtest_auto_enabled", "alexa_enabled", "alexa_speak_alerts", "auth_enabled", "honeypot_enabled"]);
  const payload = {};
  for (const f of fields) {
    const el = document.getElementById(`cfg-${f}`);
    if (!el) continue;
    if (boolFields.has(f)) payload[f] = el.value === "true";
    else payload[f] = el.type === "number" ? Number(el.value) : el.value;
  }
  try {
    await api("/api/settings", { method: "POST", body: JSON.stringify(payload) });
    toast("Configurações salvas.", "ok");
    refreshOverview();
  } catch (err) {
    toast(err.message, "err");
  }
}

async function testAiConnection() {
  const out = document.getElementById("cfg-ai-test-out");
  out.style.display = "block";
  out.innerHTML = `<span class="badge badge-neutral">Testando conexão...</span>`;
  try {
    const r = await api("/api/ai/ask", {
      method: "POST",
      body: JSON.stringify({ prompt: "Responda em uma frase curta confirmando a conexão e o total de dispositivos LAN observados." }),
    });
    out.innerHTML = `<div class="ai-entry"><div class="ai-entry-meta"><strong>${r.ok ? `Conexão operacional (${esc(r.model || r.provider)})` : "Falha na conexão"}</strong></div>${renderMarkdown(r.text || "")}</div>`;
  } catch (err) {
    out.innerHTML = `<span class="badge badge-crit">${esc(err.message)}</span>`;
  }
}

async function testTelegram() {
  const out = document.getElementById("cfg-tg-test-out");
  const btn = document.getElementById("btn-tg-test");
  btn.disabled = true;
  out.style.display = "block";
  out.innerHTML = `<span class="badge badge-neutral">Enviando teste...</span>`;
  try {
    const r = await api("/api/telegram/test", { method: "POST" });
    out.innerHTML = `<span class="badge badge-ok">${esc(r.message || "Teste enviado.")}</span>`;
    toast("Teste do Telegram enviado.", "ok");
  } catch (err) {
    out.innerHTML = `<span class="badge badge-warn">${esc(err.message)}</span>`;
  } finally {
    btn.disabled = false;
  }
}

/* ==================== INIT ==================== */
const _UI_BUILD_META = (document.querySelector('meta[name="pi-ui-build"]') || {}).content || "";
function _triggerUiAutoReload(targetBuild) {
  try {
    const key = "pi_sentinel_reloaded_build";
    const stamp = String(targetBuild || "sw-update");
    if (sessionStorage.getItem(key) === stamp) return;
    sessionStorage.setItem(key, stamp);
    window.location.reload();
  } catch (_) {
    window.location.reload();
  }
}
if ("serviceWorker" in navigator) {
  let _swHadController = Boolean(navigator.serviceWorker.controller);
  navigator.serviceWorker.addEventListener("controllerchange", () => {
    if (_swHadController) _triggerUiAutoReload("sw-v13");
    _swHadController = true;
  });
  navigator.serviceWorker.addEventListener("message", (ev) => {
    if (ev && ev.data && ev.data.type === "PI_SENTINEL_UPDATE") {
      _triggerUiAutoReload(ev.data.cache || "sw-update");
    }
  });
  navigator.serviceWorker.register("/sw.js", { updateViaCache: "none" })
    .then((reg) => { try { reg.update(); } catch (_) {} })
    .catch(() => {});
}
const initialHash = (window.location.hash || "#overview").replace("#", "");
loadAuthIdentity();
navigate(VALID_VIEWS.includes(initialHash) ? initialHash : "overview");
setInterval(() => {
  if (state.view === "overview") refreshOverview();
}, 15000);


/* ==================== QUARANTINE, X-RAY & GHOST CLEANUP ==================== */
function renderQuarantinePanel(q) {
  if (!q) return;
  const pb = document.getElementById("quar-portal-badge");
  const cb = document.getElementById("quar-count-badge");
  const autoEl = document.getElementById("quar-auto-hp");
  const msgEl = document.getElementById("quar-msg-input");
  const prevEl = document.getElementById("quar-preview-link");
  const rtEl = document.getElementById("quar-router-link");
  if (pb) {
    pb.className = q.portal_running ? "badge badge-ok" : "badge badge-warn";
    pb.textContent = q.portal_running ? `Portal Ativo :${q.portal_port || 80}` : "Portal Offline";
  }
  if (cb) {
    const n = Number(q.active_count || 0);
    cb.className = n > 0 ? "badge badge-crit" : "badge badge-neutral";
    cb.textContent = `${n} em quarentena`;
  }
  if (autoEl) autoEl.checked = Boolean(q.auto_honeypot);
  if (msgEl && document.activeElement !== msgEl) msgEl.value = q.message || "";
  if (prevEl && q.portal_preview_url) prevEl.href = q.portal_preview_url;
  if (rtEl && q.router_url) rtEl.href = q.router_url;
}

async function saveQuarantineConfig(silentToggle) {
  const msg = (document.getElementById("quar-msg-input")?.value || "").trim();
  const autoHp = Boolean(document.getElementById("quar-auto-hp")?.checked);
  try {
    const r = await api("/api/quarantine/config", {
      method: "POST",
      body: JSON.stringify({ message: msg, auto_honeypot: autoHp }),
    });
    if (r.quarantine) renderQuarantinePanel(r.quarantine);
    toast(silentToggle ? `Auto-Quarentena Honeypot ${autoHp ? "ativada" : "desativada"}.` : "Mensagem de quarentena salva!", "ok");
  } catch (err) {
    toast(err.message, "err");
  }
}

async function toggleQuarantineDevice(mac, ip, enable) {
  const exec = async () => {
    try {
      const r = await api(`/api/lan/devices/${encodeURIComponent(mac)}/quarantine`, {
        method: "POST",
        body: JSON.stringify({
          quarantine: Boolean(enable),
          ip: ip || "",
          reason: enable ? "Bloqueado manualmente pelo Pi-Sentinel (Quarentena)" : "Liberado pelo operador",
        }),
      });
      toast(
        enable
          ? `🔒 Quarentena ativada para ${r.ip}! UFW e aviso DNS ativos.`
          : `✅ Quarentena removida para ${r.ip || mac}.`,
        enable ? "warn" : "ok"
      );
      if (window.SentinelAvatar && typeof window.SentinelAvatar.notifyQuarantine === "function") {
        window.SentinelAvatar.notifyQuarantine(r.ip || ip, Boolean(enable));
      }
      loadLan();
      refreshOverview();
    } catch (err) {
      toast(err.message, "err");
    }
  };

  if (enable) {
    openModal({
      title: "Colocar IP em Quarentena?",
      body: `O IP ${ip} (${mac}) será bloqueado nos serviços do Raspberry Pi (UFW) e terá o DNS redirecionado (AdGuard) para a página de aviso do Pi-Sentinel pedindo contato com o administrador.`,
      confirmLabel: "🔒 Ativar Quarentena",
      danger: true,
      onConfirm: exec,
    });
  } else {
    await exec();
  }
}

function copyMacToClipboard(mac) {
  const txt = (mac || "").toUpperCase();
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(txt).then(
      () => toast(`MAC ${txt} copiado! Cole no Filtro MAC do roteador 192.168.0.1.`, "ok"),
      () => toast(`MAC: ${txt}`, "ok")
    );
  } else {
    toast(`MAC: ${txt}`, "ok");
  }
}

async function runDeepXray(mac, explain) {
  const out = document.getElementById("lan-xray-out");
  const b1 = document.getElementById("btn-deep-xray");
  const b2 = document.getElementById("btn-deep-xray-ai");
  if (b1) b1.disabled = true;
  if (b2) b2.disabled = true;
  if (out) out.innerHTML = `<span class="badge badge-neutral">${explain ? "Executando Raio-X + Dossiê Gemini..." : "Executando Raio-X profundo + consulta DNS..."}</span>`;
  if (explain && window.SentinelAvatar?.setAnalyzing) {
    window.SentinelAvatar.setAnalyzing("Montando dossiê forense...", `Analisando pistas de rede e DNS de ${mac}...`);
  }
  try {
    const r = await api(`/api/lan/devices/${encodeURIComponent(mac)}/xray`, {
      method: "POST",
      body: JSON.stringify({ explain: Boolean(explain) }),
    });
    const cluesHtml = (r.clues || []).map((c) => `<li>${esc(c)}</li>`).join("");
    const domsHtml = (r.recent_domains || []).length
      ? `<div style="margin-top:8px;"><strong>Últimos domínios DNS (AdGuard):</strong><div style="display:flex;gap:5px;flex-wrap:wrap;margin-top:4px;">${r.recent_domains.map((d) => `<span class="badge badge-neutral mono">${esc(d.domain)} (${d.hits})</span>`).join("")}</div></div>`
      : "";
    const sigsHtml = (r.open_signatures || []).length
      ? `<div style="margin-top:8px;"><strong>Portas assinatura:</strong> ${r.open_signatures.map((s) => `<span class="badge badge-warn mono">${s.port} ${esc(s.service)}${s.detail ? " • " + esc(s.detail) : ""}</span>`).join(" ")}</div>`
      : "";
    const aiHtml = r.ai_explanation?.ok
      ? `<div class="ai-entry ai" style="margin-top:10px;"><div class="ai-entry-meta"><span class="ai-entry-author"><img class="agent-avatar-sm" src="/static/agent-avatar.jpg?v=6.1" alt="Agente" /><strong>Dossiê Forense Gemini</strong></span></div>${renderMarkdown(r.ai_explanation.text)}</div>`
      : "";
    if (out) {
      out.innerHTML = `
        <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:8px;">
          <span class="badge ${r.reachable ? "badge-ok" : "badge-neutral"}">${r.reachable ? `Online (${r.rtt_ms ?? "?"} ms)` : "Offline / Sem ping"}</span>
          <span class="badge ${r.is_private_mac ? "badge-warn" : "badge-ok"}">${r.is_private_mac ? "MAC Privado/Aleatório" : "MAC de Fábrica"}</span>
          ${r.honeypot_hits_count > 0 ? `<span class="badge badge-crit">Honeypot: ${r.honeypot_hits_count} hit(s)</span>` : ""}
          <span class="mono cell-secondary" style="font-size:11px;">${r.duration_ms} ms</span>
        </div>
        <table class="kv-table"><tbody>
          <tr><th>Sistema (TTL)</th><td>${esc(r.os_guess || "—")}</td></tr>
          ${r.netbios_name ? `<tr><th>NetBIOS</th><td class="mono">${esc(r.netbios_name)}</td></tr>` : ""}
          ${r.rdns ? `<tr><th>rDNS</th><td class="mono">${esc(r.rdns)}</td></tr>` : ""}
          ${(r.brand_clues || []).length ? `<tr><th>Pistas de Marca</th><td><strong>${esc(r.brand_clues.join(", "))}</strong></td></tr>` : ""}
        </tbody></table>
        ${cluesHtml ? `<ul style="margin:8px 0 0 18px;font-size:12.5px;">${cluesHtml}</ul>` : ""}
        ${sigsHtml}
        ${domsHtml}
        ${aiHtml}`;
    }
    if (explain && window.SentinelAvatar?.setAnalysisResult) {
      window.SentinelAvatar.setAnalysisResult(Boolean(r.ai_explanation?.ok), r.ai_explanation?.text || "Raio-X concluído.", "Gemini");
    }
  } catch (err) {
    if (out) out.innerHTML = `<span class="badge badge-crit">${esc(err.message)}</span>`;
  } finally {
    if (b1) b1.disabled = false;
    if (b2) b2.disabled = false;
  }
}

async function purgeLanGhosts() {
  openModal({
    title: "Limpar dispositivos fantasmas offline?",
    body: "Remove da tabela LAN apenas dispositivos NÃO confiáveis que estão offline há mais de 24 horas (e que não estão em quarentena).",
    confirmLabel: "🧹 Limpar fantasmas",
    onConfirm: async () => {
      try {
        const r = await api("/api/lan/devices/purge-ghosts", {
          method: "POST",
          body: JSON.stringify({ max_age_hours: 24 }),
        });
        toast(
          r.removed_count > 0
            ? `${r.removed_count} dispositivo(s) fantasma(s) removido(s).`
            : "Nenhum fantasma offline (>24h) encontrado.",
          "ok"
        );
        loadLan();
        refreshOverview();
      } catch (err) {
        toast(err.message, "err");
      }
    },
  });
}


/* ==================== HOME VULNERABILITY & UPNP AUDITOR ==================== */
function renderVulnAuditPanel(rep, isRunning) {
  const bOv = document.getElementById("vuln-overall-badge");
  const bSc = document.getElementById("vuln-score-badge");
  const bUp = document.getElementById("vuln-upnp-badge");
  const tsEl = document.getElementById("vuln-last-ts");
  const body = document.getElementById("vuln-audit-body");
  const btn = document.getElementById("btn-run-vuln-audit");
  if (btn) {
    btn.disabled = Boolean(isRunning);
    btn.textContent = isRunning ? "Auditando rede..." : "🔍 Auditar casa agora";
  }
  if (!rep) return;

  const rCls = rep.overall_risk === "critico" || rep.overall_risk === "alto"
    ? "badge-crit"
    : rep.overall_risk === "atencao"
      ? "badge-warn"
      : "badge-ok";
  if (bOv) {
    bOv.className = `badge ${rCls}`;
    bOv.textContent = `Risco: ${(rep.overall_risk || "seguro").toUpperCase()}`;
  }
  if (bSc) {
    bSc.className = `badge ${rCls}`;
    bSc.textContent = `Score ${rep.house_score ?? "--"}/100`;
  }
  const up = rep.upnp || {};
  const uCls = up.risk === "critico" ? "badge-crit" : up.risk === "atencao" ? "badge-warn" : "badge-ok";
  if (bUp) {
    bUp.className = `badge ${uCls}`;
    bUp.textContent = up.upnp_igd_detected
      ? `UPnP: Ligado (${up.mappings_count || 0} porta${up.mappings_count === 1 ? "" : "s"})`
      : "UPnP: Desativado";
  }
  if (tsEl) {
    tsEl.textContent = `Última auditoria: ${rep.ts_label || "--"} (${rep.duration_sec ?? "?"}s • ${rep.counts?.scanned || 0} hosts)`;
  }
  if (!body) return;

  const mapRows = (up.mappings || []).map((m) => `
    <tr>
      <td class="mono">${esc(m.protocol)} :${m.external_port} → ${esc(m.internal_client)}:${m.internal_port}</td>
      <td>${esc(m.description)}</td>
      <td><span class="badge ${m.risky ? "badge-crit" : "badge-warn"}">${m.risky ? "Sensível" : "Ativo"}</span></td>
    </tr>`).join("");

  const riskyDevs = (rep.devices || []).filter((d) => d.risk_level !== "seguro" || (d.open_ports || []).length > 0);
  const devRows = riskyDevs.slice(0, 12).map((d) => {
    const dc = d.risk_level === "critico" || d.risk_level === "alto"
      ? "badge-crit"
      : d.risk_level === "atencao"
        ? "badge-warn"
        : "badge-ok";
    const portsTxt = (d.open_ports || []).map((p) => `${p.port}/${p.service}`).join(", ") || "Nenhuma";
    const notes = (d.findings || []).join(" • ") || "Portas padrão de LAN";
    return `
      <tr>
        <td><strong>${esc(d.name)}</strong><div class="mono cell-secondary" style="font-size:11px;">${esc(d.ip)}</div></td>
        <td><span class="badge ${dc}">${esc(d.risk_level)} (${d.score}/100)</span></td>
        <td class="mono" style="font-size:12px;">${esc(portsTxt)}</td>
        <td class="cell-secondary" style="font-size:12px;">${esc(notes)}</td>
      </tr>`;
  }).join("");

  body.innerHTML = `
    <div style="margin-bottom:10px;font-size:13px;">
      <strong>Roteador UPnP (${esc(up.gateway_ip || "192.168.0.1")}):</strong> ${esc(up.summary || "—")}
      <div class="cell-secondary" style="font-size:12px;margin-top:2px;">${esc(up.recommendation || "")}</div>
    </div>
    ${mapRows ? `
      <div style="margin-bottom:10px;">
        <div style="font-weight:600;font-size:12px;margin-bottom:4px;">Portas expostas via UPnP no roteador:</div>
        <table class="data-table"><thead><tr><th>Mapeamento</th><th>Descrição</th><th>Status</th></tr></thead><tbody>${mapRows}</tbody></table>
      </div>` : ""}
    ${devRows ? `
      <div class="table-wrap">
        <table class="data-table">
          <thead><tr><th>Dispositivo</th><th>Risco</th><th>Portas abertas</th><th>Achados / Orientação</th></tr></thead>
          <tbody>${devRows}</tbody>
        </table>
      </div>` : `<div class="badge badge-ok">Nenhum aparelho com portas de risco encontradas na rede local!</div>`}
  `;
}

async function runHomeVulnAudit() {
  const btn = document.getElementById("btn-run-vuln-audit");
  if (btn) {
    btn.disabled = true;
    btn.textContent = "Auditando rede...";
  }
  if (window.SentinelAvatar?.setAnalyzing) {
    window.SentinelAvatar.setAnalyzing("Auditando vulnerabilidades da casa...", "Checando UPnP do roteador, PCs, câmeras IP e IoT...");
  }
  try {
    const rep = await api("/api/security/vuln-audit", { method: "POST" });
    renderVulnAuditPanel(rep, false);
    toast(`Auditoria concluída: Score ${rep.house_score}/100 (${rep.counts?.scanned || 0} dispositivos).`, rep.overall_risk === "critico" ? "err" : "ok");
    if (window.SentinelAvatar?.setAnalysisResult) {
      window.SentinelAvatar.setAnalysisResult(
        true,
        `Auditoria concluída! Score de segurança da casa: ${rep.house_score} de 100. UPnP: ${rep.upnp?.summary || "verificado"}.`,
        "Auditor LAN"
      );
    }
  } catch (err) {
    toast(err.message, "err");
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = "🔍 Auditar casa agora";
    }
  }
}


/* ==================== PI_SENTINEL_AVATAR_ACTION_HOOKS (REAL ACTIONS -> LIVE AVATAR) ==================== */
(function wireRealAvatarActions() {
  function wrapAsync(fnName, startPose, startTitle, startDetail, doneTitleFn, donePose) {
    const orig = window[fnName];
    if (typeof orig !== "function") return;
    window[fnName] = async function (...args) {
      const av = window.SentinelAvatar;
      if (av && typeof av.runAction === "function") {
        av.runAction(startPose, startTitle, typeof startDetail === "function" ? startDetail(...args) : startDetail);
      }
      try {
        const res = await orig.apply(this, args);
        if (av && typeof av.finishAction === "function") {
          const msg = typeof doneTitleFn === "function" ? doneTitleFn(res, ...args) : doneTitleFn;
          av.finishAction(true, msg || "Ação concluída!", "Operação executada com sucesso pelo Pi-Sentinel.", { pose: donePose || "success" });
        }
        return res;
      } catch (err) {
        if (av && typeof av.finishAction === "function") {
          av.finishAction(false, "Falha na ação", err?.message || "Verifique os logs do serviço.", { pose: "warning" });
        }
        throw err;
      }
    };
  }

  wrapAsync("scanLanNow", "analyzing", "Escaneando rede LAN...", "Varrendo ARP e dispositivos ativos na rede local...", "Varredura LAN concluída!");
  wrapAsync("identifyLanNow", "analyzing", "Identificando aparelhos...", "Consultando SSDP, mDNS, NetBIOS, OUI e DNS...", "Identificação de aparelhos concluída!");
  wrapAsync("sendWol", "analyzing", "Enviando Wake-on-LAN...", "Disparando pacote mágico na rede local...", "Pacote Wake-on-LAN enviado!");
  wrapAsync("sendWolDefault", "analyzing", "Ligando PC via WoL...", "Enviando pacote mágico Wake-on-LAN...", "Comando de ligar PC enviado!");
  wrapAsync("runPortAudit", "analyzing", "Auditando 17 portas TCP...", "Verificando exposição de portas na LAN...", "Auditoria de portas concluída!");
  wrapAsync("runDeepXray", "analyzing", "Executando Raio-X profundo...", "Analisando TTL, MAC, portas e histórico DNS...", "Raio-X do dispositivo pronto!");
  wrapAsync("blockDomain", "anomaly", "Bloqueando domínio DNS...", (d) => `Adicionando ${d || "domínio"} às regras do AdGuard Home...`, (r, d) => `Domínio ${d || ""} bloqueado!`, "anomaly");
  wrapAsync("allowDomain", "analyzing", "Liberando site na Whitelist...", (d) => `Adicionando ${d || "site"} às exceções do AdGuard Home...`, (r, d) => `Site ${d || ""} liberado!`, "success");
  wrapAsync("startFocusTimer", "analyzing", "Ativando Modo Foco...", (m) => `Bloqueando distrações por ${m || 60} minutos no AdGuard...`, "Modo Foco ativado!");
  wrapAsync("cancelFocusTimer", "analyzing", "Desativando Modo Foco...", "Restaurando acesso normal aos serviços...", "Modo Foco encerrado!");
  wrapAsync("runBackupNow", "analyzing", "Executando backup...", "Gravando banco e configurações no NAS USB...", "Backup concluído com sucesso!");
  wrapAsync("rescanUsbNow", "analyzing", "Verificando unidades USB...", "Reescaneando discos e montagens no Raspberry Pi...", "Unidades USB verificadas!");
  wrapAsync("toggleLanTrust", "analyzing", "Atualizando confiança LAN...", "Gravando status do dispositivo no banco...", (r, mac, tv) => (Number(tv) === 1 ? "Dispositivo marcado como confiável!" : "Status de investigação atualizado!"), "success");
})();


/* ==================== GUIDED REMEDIATION CENTER (v3.2) ==================== */
let _remLastFetchTs = 0;

async function refreshRemediationGuide(force = false) {
  const now = Date.now();
  if (!force && now - _remLastFetchTs < 8000) return;
  _remLastFetchTs = now;
  const listEl = document.getElementById("rem-problems-list");
  if (!listEl) return;
  try {
    const g = await api("/api/remediation");
    renderRemediationGuide(g);
  } catch (err) {
    listEl.innerHTML = `<div class="rem-loading">Não foi possível carregar o guia: ${esc(err.message)}</div>`;
  }
}

function renderRemediationGuide(g) {
  const badge = document.getElementById("rem-count-badge");
  const scoreBadge = document.getElementById("rem-score-badge");
  const fill = document.getElementById("rem-progress-fill");
  const lbl = document.getElementById("rem-progress-label");
  const listEl = document.getElementById("rem-problems-list");
  const tipsEl = document.getElementById("rem-tips-list");
  const autoBtn = document.getElementById("btn-rem-autofix");
  if (!g || !listEl) return;

  const total = Number(g.total_problems || 0);
  const pct = Number(g.readiness_percent ?? (total === 0 ? 100 : 50));
  const score = Number(g.house_score ?? 100);
  const autoCnt = Number(g.auto_fixable_count || 0);

  if (badge) {
    if (total === 0) {
      badge.className = "badge badge-ok";
      badge.textContent = "✅ 0 problemas!";
    } else if (g.critical_count > 0) {
      badge.className = "badge badge-danger";
      badge.textContent = `${total} pendente(s) • ${g.critical_count} crítico(s)`;
    } else {
      badge.className = "badge badge-warn";
      badge.textContent = `${total} pendente(s)`;
    }
  }
  if (scoreBadge) {
    scoreBadge.className = score >= 85 ? "badge badge-ok" : score >= 65 ? "badge badge-warn" : "badge badge-danger";
    scoreBadge.textContent = `Score: ${score}/100`;
  }
  if (fill) fill.style.width = `${Math.max(4, Math.min(100, pct))}%`;
  if (lbl) lbl.textContent = `${pct}%`;
  if (autoBtn) {
    autoBtn.style.display = "";
    autoBtn.textContent = autoCnt > 0 ? `🛠️ Reparar Tudo Agora (${autoCnt})` : "🛠️ Reparar Tudo Agora";
  }
  renderAutoHealerBadge(g.auto_healer || state.overview?.auto_healer);

  const problems = Array.isArray(g.problems) ? g.problems : [];
  const dismissedCnt = Number(g.dismissed_count || 0);
  const restoreHtml = dismissedCnt > 0
    ? `<div style="margin-top:10px;text-align:right;"><button class="btn btn-sm" type="button" onclick="runRemediationAction('restore_dismissed', {}, this)">🔔 Restaurar ${dismissedCnt} aviso(s) silenciado(s)</button></div>`
    : "";
  if (!problems.length) {
    listEl.innerHTML = `<div class="rem-zeroed">✅ Rede 100% zerada! Nenhum problema crítico, serviço parado, alerta pendente ou aparelho em quarentena. Score da casa: ${score}/100.</div>${restoreHtml}`;
  } else {
    const sevMap = {
      critical: { lbl: "CRÍTICO", cls: "badge-danger" },
      high: { lbl: "ALTO", cls: "badge-warn" },
      medium: { lbl: "ATENÇÃO", cls: "badge-info" },
      info: { lbl: "INFO", cls: "badge-neutral" },
    };
    listEl.innerHTML = problems.map((p, idx) => {
      const sv = sevMap[p.severity] || sevMap.medium;
      const stepsHtml = (p.steps || []).map((s) => `<li>${esc(s)}</li>`).join("");
      const actsHtml = (p.actions || []).map((a) => {
        const cls = a.style === "success" ? "rem-btn-success" : a.style === "primary" ? "rem-btn-primary" : "";
        return `<button class="btn btn-sm ${cls}" type="button" onclick='runRemediationAction(${JSON.stringify(a.kind)}, ${JSON.stringify(a.payload || {})}, this)'>${esc(a.label)}</button>`;
      }).join("");
      return `
        <article class="rem-card sev-${esc(p.severity || "medium")}">
          <div class="rem-card-top">
            <span class="badge ${sv.cls}">${sv.lbl}</span>
            <span class="badge badge-neutral">${esc(p.category || "Rede")}</span>
            <span class="rem-card-title">${idx + 1}. ${esc(p.title)}</span>
          </div>
          <div class="rem-card-why">${esc(p.why || "")}</div>
          ${stepsHtml ? `<ol class="rem-steps">${stepsHtml}</ol>` : ""}
          ${actsHtml ? `<div class="rem-actions">${actsHtml}</div>` : ""}
        </article>`;
    }).join("") + restoreHtml;
  }

  if (tipsEl) {
    const tips = Array.isArray(g.tips) ? g.tips : [];
    tipsEl.innerHTML = tips.map((t) => {
      const st = (t.steps || []).map((s) => `<li>${esc(s)}</li>`).join("");
      return `
        <div class="rem-card">
          <div class="rem-card-top">
            <span class="badge badge-info">${esc(t.category || "Dica")}</span>
            <span class="rem-card-title">${esc(t.title)}</span>
          </div>
          <div class="rem-card-why">${esc(t.why || "")}</div>
          ${st ? `<ol class="rem-steps">${st}</ol>` : ""}
        </div>`;
    }).join("");
  }
}

async function runRemediationAction(kind, payload = {}, btnEl = null) {
  const av = window.SentinelAvatar;
  if (kind === "open_cameras") {
    navigate("cameras");
    return;
  }
  if (kind === "xray_mac" && payload && payload.mac) {
    if (typeof runDeepXray === "function") return runDeepXray(payload.mac);
    navigate("lan");
    return;
  }

  const origText = btnEl ? btnEl.textContent : "";
  if (btnEl) { btnEl.disabled = true; btnEl.textContent = "Executando..."; }

  try {
    let res = null;
    if (kind === "auto_fix") {
      if (av && av.runAction) av.runAction("analyzing", "Reparando sistema agora...", "Verificando e reparando serviços, DNS, NAS USB, câmeras, alertas e auditoria...", { speak: "Iniciando reparo real completo no Raspberry Pi." });
      res = await api("/api/auto-heal/run", { method: "POST" });
      renderRepairReport(res);
      if (av && av.finishAction) av.finishAction(!!res.ok, res.fixed_count > 0 ? `Reparo concluído (${res.fixed_count} correção)` : "Sistema verificado e saudável", res.summary || "Reparo real concluído.", { pose: res.ok ? "success" : "warning", speak: res.summary || "Reparo concluído." });
    } else if (kind === "auto_heal") {
      if (av && av.runAction) av.runAction("analyzing", "Auto-Reparo em andamento", "Verificando e reparando serviços, DNS, firewall e NAS USB...", { speak: "Executando reparo completo." });
      res = await api("/api/auto-heal/run", { method: "POST" });
      renderRepairReport(res);
      if (av && av.finishAction) av.finishAction(!!res.ok, "Reparo concluído", res.summary || "Serviços recuperados.", { pose: res.ok ? "success" : "warning", speak: res.summary || "Reparo concluído." });
    } else if (kind === "vuln_audit") {
      if (av && av.runAction) av.runAction("analyzing", "Re-auditando vulnerabilidades", "Verificando UPnP do roteador e portas críticas na rede...", { speak: "Re-auditando a segurança da sua rede." });
      res = await api("/api/security/vuln-audit", { method: "POST" });
      const sc = Number(res.house_score ?? 0);
      if (av && av.finishAction) av.finishAction(sc >= 85, `Auditoria: Score ${sc}/100`, `Risco geral: ${res.overall_risk || "--"}.`, { pose: sc >= 85 ? "success" : "warning", speak: `Auditoria concluída. Pontuação da casa: ${sc} de 100.` });
    } else if (kind === "optimize_dns") {
      if (av && av.runAction) av.runAction("analyzing", "Otimizando DNS AdGuard", "Aplicando Cloudflare Security São Paulo + cache 16 MB...", { speak: "Otimizando velocidade do DNS." });
      res = await api("/api/remediation/optimize-dns", { method: "POST" });
      if (av && av.finishAction) av.finishAction(true, "DNS Otimizado", res.summary || "DNS acelerado.", { pose: "success", speak: "DNS otimizado com sucesso." });
    } else if (kind === "ack_alerts") {
      if (av && av.runAction) av.runAction("analyzing", "Zerando alertas antigos", "Limpando alertas e eventos resolvidos...", { speak: "Zerando alertas antigos do painel." });
      res = await api("/api/remediation/ack-alerts", { method: "POST" });
      if (av && av.finishAction) av.finishAction(true, "Alertas zerados", res.summary || "Alertas limpos.", { pose: "success", speak: "Alertas antigos zerados com sucesso." });
    } else if (kind === "dismiss_item" && payload && payload.item_id) {
      res = await api("/api/remediation/dismiss", { method: "POST", body: JSON.stringify({ item_id: payload.item_id, days: payload.days || 7 }) });
      toast(res.summary || "Aviso silenciado por 7 dias.", "ok");
      if (av && av.finishAction) av.finishAction(true, "Aviso silenciado", res.summary || "Aviso físico ocultado por 7 dias.", { pose: "success", speak: "Aviso silenciado no painel." });
    } else if (kind === "restore_dismissed") {
      res = await api("/api/remediation/restore-dismissed", { method: "POST" });
      toast(res.summary || "Avisos restaurados.", "ok");
    } else if (kind === "release_ip" && payload) {
      if (av && av.runAction) av.runAction("analyzing", `Liberando ${payload.ip || "aparelho"}`, "Removendo regras de quarentena UFW e DNS...", { speak: `Liberando o dispositivo ${payload.ip || ""} da quarentena.` });
      res = await api("/api/lan/quarantine/release", { method: "POST", body: JSON.stringify({ ip: payload.ip || "", mac: payload.mac || "" }) });
      if (av && av.finishAction) av.finishAction(true, "Aparelho liberado", `${payload.ip || payload.mac} liberado da quarentena.`, { pose: "success", speak: `Dispositivo ${payload.ip || ""} liberado com sucesso.` });
    }
    if (res && res.guide) {
      renderRemediationGuide(res.guide);
    } else {
      await refreshRemediationGuide(true);
    }
    await refreshOverview();
  } catch (err) {
    if (av && av.finishAction) av.finishAction(false, "Falha na ação", err.message || "Erro ao executar correção.", { pose: "warning" });
    showGlobalNotice(`Erro ao executar correção: ${err.message}`);
  } finally {
    if (btnEl) { btnEl.disabled = false; btnEl.textContent = origText; }
  }
}

function renderAutoHealerBadge(ah) {
  const btn = document.getElementById("btn-autoheal-toggle");
  const sub = document.getElementById("rem-subtitle");
  if (!btn || !ah) return;
  const on = Boolean(ah.enabled);
  const mins = Math.max(1, Math.round((ah.interval_sec || 180) / 60));
  btn.className = on ? "badge badge-ok" : "badge badge-neutral";
  btn.textContent = on ? `🤖 Auto-Cura: ATIVA (${mins} min)` : "🤖 Auto-Cura: PAUSADA";
  btn.dataset.enabled = on ? "1" : "0";
  if (sub && ah.last_run_ts) {
    sub.textContent = on
      ? `Piloto Automático ativo (${mins} min) • Última checagem: ${ah.last_run_label} • ${ah.total_fixes || 0} reparo(s) automático(s) desde o boot.`
      : `Piloto Automático pausado • Clique em "Reparar Tudo Agora" para consertar sob demanda.`;
  }
}

async function toggleAutoHealer() {
  const btn = document.getElementById("btn-autoheal-toggle");
  if (!btn) return;
  const cur = btn.dataset.enabled !== "0";
  btn.disabled = true;
  try {
    const r = await api("/api/auto-heal/config", {
      method: "POST",
      body: JSON.stringify({ enabled: !cur }),
    });
    renderAutoHealerBadge(r.auto_healer);
    toast(!cur ? "🤖 Piloto Automático de Auto-Cura ATIVADO!" : "🤖 Piloto Automático pausado (botão manual continua ativo).", "ok");
  } catch (err) {
    toast(err.message, "err");
  } finally {
    btn.disabled = false;
  }
}

function renderRepairReport(res) {
  const box = document.getElementById("rem-repair-report");
  if (!box || !res) return;
  const steps = Array.isArray(res.steps) ? res.steps : [];
  const rows = steps.map((st) => {
    const ic = st.status === "fixed" ? "🛠️" : st.status === "ok" ? "✅" : "⚠️";
    const col = st.status === "fixed" ? "#059669" : st.status === "warn" ? "#dc2626" : "inherit";
    return `<div style="margin:2px 0;color:${col};">${ic} <strong>${esc(st.item)}:</strong> ${esc(st.detail)}</div>`;
  }).join("");
  box.style.display = "block";
  box.style.borderColor = res.ok ? "rgba(16,185,129,0.45)" : "rgba(245,158,11,0.5)";
  box.style.background = res.ok ? "rgba(16,185,129,0.07)" : "rgba(245,158,11,0.08)";
  box.innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:6px;">
      <strong>${res.fixed_count > 0 ? `🛠️ Relatório de Reparo Real (${res.fixed_count} correção aplicada)` : "✅ Verificação Real Concluída (0 erros)"}</strong>
      <button type="button" class="btn btn-sm" onclick="document.getElementById('rem-repair-report').style.display='none'">Fechar</button>
    </div>
    <div style="margin-bottom:6px;">${esc(res.summary || "")}</div>
    <div style="padding-left:6px;border-left:2px solid rgba(56,189,248,0.4);">${rows}</div>
  `;
}

/* ==================== PI 3B HEALTH & 5V POWER 24H CHART (v3.6) ==================== */
let _piHealthHours = 24;
let _piHealthLastFetch = 0;

function setPiHealthHours(hours, btn) {
  _piHealthHours = Number(hours || 24);
  document.querySelectorAll("#pi-health-tabs .filter-btn").forEach((b) => b.classList.remove("active"));
  if (btn) btn.classList.add("active");
  refreshPiHealthChart(true);
}

async function refreshPiHealthChart(force = false) {
  const now = Date.now();
  if (!force && now - _piHealthLastFetch < 25000) return;
  _piHealthLastFetch = now;
  const svg = document.getElementById("ov-pi-health-svg");
  if (!svg) return;
  try {
    const data = await api(`/api/system/health-history?hours=${_piHealthHours}`);
    renderPiHealthChart(data);
  } catch (_) {}
}

async function samplePiHealthNow() {
  const btn = document.getElementById("btn-pi-sample-now");
  if (btn) { btn.disabled = true; btn.textContent = "Medindo..."; }
  try {
    const data = await api(`/api/system/health-sample?hours=${_piHealthHours}`, { method: "POST" });
    _piHealthLastFetch = Date.now();
    renderPiHealthChart(data);
    const cur = data.current || {};
    const hex = cur.throttled_hex || "0x0";
    toast(`⚡ Medido: ${cur.temp_c ?? "--"}°C • RAM ${cur.mem_used_mb ?? "--"}/${cur.mem_total_mb ?? "--"} MB • ${cur.undervoltage_now ? "Subtensão (" + hex + ")" : "5V Normalizado"}`, cur.undervoltage_now ? "err" : "ok");
    refreshRemediationGuide(true);
    refreshOverview();
  } catch (err) {
    toast(err.message, "err");
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = "⚡ Medir Agora"; }
  }
}

async function clearOutageErrorsNow() {
  const btn = document.getElementById("btn-pi-clear-outages");
  if (btn) { btn.disabled = true; btn.textContent = "Limpando..."; }
  try {
    const r = await api("/api/system/outages/clear", { method: "POST" });
    const c = r.cleared || {};
    toast(`Erros apagados: ${c.alerts_deleted || 0} alerta(s), ${c.timeline_deleted || 0} evento(s) e ${c.power_samples_deleted || 0} amostra(s).`, "ok");
    await refreshOverview();
    if (typeof loadPiHealthHistory === "function") await loadPiHealthHistory(state.piHealthHours || 24);
  } catch (err) {
    toast(err.message || "Falha ao apagar erros.", "err");
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = "🧹 Apagar Erros"; }
  }
}

function renderPiHealthChart(data) {
  const svg = document.getElementById("ov-pi-health-svg");
  const badge = document.getElementById("pi-power-badge");
  const kpis = document.getElementById("pi-health-kpis");
  const sumTxt = document.getElementById("pi-health-summary-txt");
  const verdictEl = document.getElementById("pi-power-verdict-line");
  const axis = document.getElementById("ov-pi-health-axis");
  if (!svg || !data) return;

  const cur = data.current || {};
  const sm = data.summary || {};
  const samples = Array.isArray(data.samples) ? data.samples : [];

  if (badge) {
    const isCrit = Boolean(cur.undervoltage_now) || sm.power_level === "crit";
    badge.className = isCrit ? "badge badge-crit" : "badge badge-ok";
    badge.textContent = isCrit
      ? `⚠️ Subtensão ATIVA (${sm.throttled_hex || "0x50005"})`
      : "⚡ 5V Normalizado";
  }
  if (verdictEl) verdictEl.textContent = sm.power_verdict || "";
  if (sumTxt) sumTxt.textContent = `${sm.total_samples || 0} amostra(s) • Janela ${data.hours || 24}h`;

  const ramPctNow = cur.mem_total_mb ? Math.round((cur.mem_used_mb / cur.mem_total_mb) * 100) : 0;
  if (kpis) {
    const uvActive = Boolean(cur.undervoltage_now);
    const uvPast = Boolean(cur.undervoltage_past);
    const thNow = Boolean(cur.throttled_now);
    const clkNow = cur.cpu_clock_mhz != null ? `${cur.cpu_clock_mhz}/${cur.cpu_clock_max_mhz || 1200} MHz` : "--";
    const voltNow = cur.core_volts != null ? `${Number(cur.core_volts).toFixed(4)}V` : "--";
    const pwrCls = uvActive ? "badge-crit" : uvPast ? "badge-warn" : "badge-ok";
    const pwrLbl = uvActive ? "Subtensão ATIVA (<4.63V)" : uvPast ? `Histórico (${cur.throttled_hex || "0x50000"})` : "Normal (5V OK)";
    kpis.innerHTML = `
      <span class="badge ${thNow ? "badge-crit" : "badge-ok"} mono">⚡ Clock CPU: <strong>${clkNow}</strong> ${thNow ? "(Throttled)" : "(OK)"}</span>
      <span class="badge ${uvActive ? "badge-crit" : "badge-ok"} mono">🔋 Tensão Core: <strong>${voltNow}</strong></span>
      <span class="badge ${pwrCls}">🔌 Linha 5V: <strong>${pwrLbl}</strong></span>
      <span class="badge badge-neutral">🌡️ Temp: <strong>${cur.temp_c ?? "--"}°C</strong> (mín ${sm.min_temp ?? "--"}° / máx ${sm.max_temp ?? "--"}°)</span>
      <span class="badge badge-neutral">🧠 RAM: <strong>${cur.mem_used_mb ?? "--"}/${cur.mem_total_mb ?? "--"} MB (${ramPctNow}%)</strong></span>
      <span class="badge badge-neutral">⚙️ Carga: <strong>${cur.load_1m ?? "--"}</strong></span>
    `;
  }

  if (!samples.length) {
    svg.innerHTML = `<text x="300" y="80" text-anchor="middle" fill="#94a3b8" font-size="13">Aguardando primeira amostra de saúde do Pi...</text>`;
    return;
  }

  const W = 600, H = 155, padL = 34, padR = 12, padT = 14, padB = 16;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;
  const n = samples.length;
  const xAt = (i) => (n === 1 ? padL + plotW / 2 : padL + (i / (n - 1)) * plotW);
  const yTemp = (t) => padT + plotH * (1 - Math.max(0, Math.min(1, ((Number(t || 40) - 20) / 65))));
  const yRam = (pct) => padT + plotH * (1 - Math.max(0, Math.min(1, Number(pct || 0) / 100)));

  let out = "";
  [20, 40, 60, 80].forEach((pct) => {
    const y = padT + plotH * (1 - pct / 100);
    const tLbl = Math.round(20 + (pct / 100) * 65);
    out += `<line x1="${padL}" y1="${y.toFixed(1)}" x2="${W - padR}" y2="${y.toFixed(1)}" stroke="rgba(148,163,184,0.18)" stroke-dasharray="3 3" />`;
    out += `<text x="2" y="${(y + 3.5).toFixed(1)}" fill="#94a3b8" font-size="9.5" font-family="monospace">${tLbl}°</text>`;
  });

  const barW = Math.max(4, plotW / Math.max(n, 24));
  samples.forEach((s, i) => {
    if (s.undervoltage_now) {
      const cx = xAt(i);
      out += `<rect x="${(cx - barW / 2).toFixed(1)}" y="${padT}" width="${barW.toFixed(1)}" height="${plotH}" fill="rgba(239,68,68,0.28)"><title>⚠️ Subtensão 5V (${esc(s.throttled_hex)}) às ${fmtShortTime(s.ts)}</title></rect>`;
    }
  });

  const ramPts = samples.map((s, i) => {
    const rp = s.ram_total_mb ? (s.ram_used_mb / s.ram_total_mb) * 100 : 0;
    return `${xAt(i).toFixed(1)},${yRam(rp).toFixed(1)}`;
  });
  if (n > 1) {
    const areaRam = `${xAt(0).toFixed(1)},${(padT + plotH).toFixed(1)} ${ramPts.join(" ")} ${xAt(n - 1).toFixed(1)},${(padT + plotH).toFixed(1)}`;
    out += `<polygon points="${areaRam}" fill="rgba(56,189,248,0.12)" />`;
    out += `<polyline fill="none" stroke="#38bdf8" stroke-width="2" points="${ramPts.join(" ")}" />`;
  }

  const tempPts = samples.map((s, i) => `${xAt(i).toFixed(1)},${yTemp(s.temp_c).toFixed(1)}`);
  if (n > 1) {
    out += `<polyline fill="none" stroke="#f97316" stroke-width="2.4" stroke-linejoin="round" points="${tempPts.join(" ")}" />`;
  }

  const stride = Math.max(1, Math.ceil(n / 40));
  for (let i = 0; i < n; i += stride) {
    const s = samples[i];
    const rp = s.ram_total_mb ? Math.round((s.ram_used_mb / s.ram_total_mb) * 100) : 0;
    const tip = `${fmtShortTime(s.ts)} • Temp: ${s.temp_c ?? "--"}°C • RAM: ${s.ram_used_mb}/${s.ram_total_mb} MB (${rp}%) • Energia: ${s.throttled_hex}${s.undervoltage_now ? " ⚠️ SUBTENSÃO" : ""}`;
    out += `<circle cx="${xAt(i).toFixed(1)}" cy="${yTemp(s.temp_c).toFixed(1)}" r="${s.undervoltage_now ? 4.2 : 3}" fill="${s.undervoltage_now ? "#ef4444" : "#f97316"}"><title>${esc(tip)}</title></circle>`;
  }
  const last = samples[n - 1];
  const lastRp = last.ram_total_mb ? Math.round((last.ram_used_mb / last.ram_total_mb) * 100) : 0;
  out += `<circle cx="${xAt(n - 1).toFixed(1)}" cy="${yRam(lastRp).toFixed(1)}" r="3.5" fill="#38bdf8"><title>RAM atual: ${last.ram_used_mb}/${last.ram_total_mb} MB (${lastRp}%)</title></circle>`;
  out += `<circle cx="${xAt(n - 1).toFixed(1)}" cy="${yTemp(last.temp_c).toFixed(1)}" r="4.2" fill="#f97316" stroke="#fff" stroke-width="1.2"><title>Temp atual: ${last.temp_c}°C • ${last.throttled_hex}</title></circle>`;

  svg.innerHTML = out;

  if (axis && samples.length >= 1) {
    const firstTs = samples[0].ts;
    const midTs = samples[Math.floor(samples.length / 2)].ts;
    const lastTs = samples[samples.length - 1].ts;
    axis.innerHTML = `<span>${esc(fmtClock(firstTs))}</span><span>${esc(fmtClock(midTs))}</span><span>${esc(fmtClock(lastTs))} (Agora)</span>`;
  }
}

/* ==================== SOC GOVERNANCE (RBAC, 2FA TOTP, SESSIONS & AUDIT LOG) ==================== */

async function loadAuthIdentity() {
  try {
    const me = await api("/api/auth/me");
    state.authUser = me.username || "";
    state.authRole = me.role || "";
    state.totpEnabled = Boolean(me.totp_enabled);
    const el = document.getElementById("sb-user");
    if (el) {
      el.textContent = state.authUser ? `${state.authUser} (${state.authRole || "user"})` : "--";
    }
    const badge = document.getElementById("soc-totp-badge");
    if (badge) {
      badge.className = state.totpEnabled ? "badge badge-ok" : "badge badge-warn";
      badge.textContent = state.totpEnabled ? "2FA: Ativo" : "2FA: Desativado";
    }
    const disBtn = document.getElementById("btn-totp-disable-toggle");
    if (disBtn) disBtn.style.display = state.totpEnabled ? "inline-flex" : "none";
    return me;
  } catch (e) {
    return null;
  }
}

async function loadSocGovernance() {
  const me = await loadAuthIdentity();
  const role = me?.role || state.authRole || "";

  // Active sessions (all authenticated users)
  try {
    const sr = await api("/api/auth/sessions");
    const tbody = document.getElementById("soc-sessions-tbody");
    if (tbody) {
      const list = sr.sessions || [];
      if (!list.length) {
        tbody.innerHTML = `<tr><td colspan="5" class="cell-secondary">Nenhuma sessão ativa registrada.</td></tr>`;
      } else {
        tbody.innerHTML = list.map((s) => `
          <tr>
            <td class="mono">${esc(s.username)}${s.is_current ? ' <span class="badge badge-ok">Atual</span>' : ""}</td>
            <td><span class="badge badge-neutral">${esc(s.role)}</span></td>
            <td class="mono">${esc(s.ip || "--")}</td>
            <td class="mono">${esc(fmtShortTime(s.last_seen_at))}</td>
            <td><button class="btn btn-sm" type="button" onclick="revokeActiveSession('${escJsAttr(s.jti)}')">Revogar</button></td>
          </tr>
        `).join("");
      }
    }
  } catch (_) {}

  // Users / RBAC (admin only)
  const usersPanel = document.getElementById("panel-soc-users");
  if (usersPanel) {
    if (role === "admin") {
      usersPanel.style.display = "block";
      try {
        const ur = await api("/api/users");
        const users = ur.users || [];
        const cnt = document.getElementById("soc-users-count");
        if (cnt) cnt.textContent = `${users.length} usuário(s)`;
        const tbody = document.getElementById("soc-users-tbody");
        if (tbody) {
          tbody.innerHTML = users.map((u) => `
            <tr>
              <td class="mono"><strong>${esc(u.username)}</strong></td>
              <td><span class="badge badge-neutral">${esc(u.role)}</span></td>
              <td>${u.totp_enabled ? '<span class="badge badge-ok">Ativo</span>' : '<span class="badge badge-neutral">Off</span>'}</td>
              <td>${u.disabled ? '<span class="badge badge-crit">Desativado</span>' : '<span class="badge badge-ok">Ativo</span>'}</td>
              <td class="mono">${u.last_login_at ? esc(fmtShortTime(u.last_login_at)) : "Nunca"}</td>
              <td>
                <div style="display:flex;gap:6px;flex-wrap:wrap;">
                  <button class="btn btn-sm" type="button" onclick="toggleSocUserDisabled('${escJsAttr(u.username)}', ${!u.disabled})">${u.disabled ? "Reativar" : "Desativar"}</button>
                  ${u.username !== state.authUser ? `<button class="btn btn-sm" type="button" onclick="deleteSocUser('${escJsAttr(u.username)}')">Excluir</button>` : ""}
                </div>
              </td>
            </tr>
          `).join("");
        }
      } catch (_) {}
    } else {
      usersPanel.style.display = "none";
    }
  }

  // Immutable Audit Log (analyst & admin)
  const auditPanel = document.getElementById("panel-soc-audit");
  if (auditPanel) {
    if (role === "admin" || role === "analyst") {
      auditPanel.style.display = "block";
      try {
        const ar = await api("/api/audit?limit=40");
        renderAuditChainBadge(ar.chain);
        const tbody = document.getElementById("soc-audit-tbody");
        const rows = ar.entries || [];
        if (tbody) {
          if (!rows.length) {
            tbody.innerHTML = `<tr><td colspan="7" class="cell-secondary">Nenhum evento de auditoria ainda.</td></tr>`;
          } else {
            tbody.innerHTML = rows.map((e) => {
              const stCls = e.status === "ok" ? "badge-ok" : e.status === "denied" ? "badge-crit" : "badge-warn";
              return `
                <tr>
                  <td class="mono">${esc(fmtShortTime(e.ts))}</td>
                  <td class="mono">${esc(e.actor)} <span class="cell-secondary">(${esc(e.role || "-")})</span></td>
                  <td class="mono">${esc(e.action)}</td>
                  <td class="mono">${esc(e.target || "--")}</td>
                  <td class="mono">${esc(e.ip || "--")}</td>
                  <td><span class="badge ${stCls}">${esc(e.status)}</span></td>
                  <td class="mono cell-secondary" title="${esc(e.entry_hash)}">${esc((e.entry_hash || "").slice(0, 10))}…</td>
                </tr>
              `;
            }).join("");
          }
        }
      } catch (_) {}
    } else {
      auditPanel.style.display = "none";
    }
  }
}

function renderAuditChainBadge(chain) {
  const b = document.getElementById("soc-audit-badge");
  if (!b || !chain) return;
  if (chain.ok) {
    b.className = "badge badge-ok";
    b.textContent = `Cadeia SHA-256 íntegra (${chain.total} registros)`;
  } else {
    b.className = "badge badge-crit";
    b.textContent = `ALERTA: Cadeia violada no ID #${chain.first_broken_id}`;
  }
}

async function verifyAuditChainNow() {
  try {
    const chain = await api("/api/audit/verify");
    renderAuditChainBadge(chain);
    toast(chain.ok ? `Integridade verificada: ${chain.total} registros íntegros.` : `Falha de integridade no registro #${chain.first_broken_id}: ${chain.reason}`, chain.ok ? "ok" : "err");
  } catch (err) {
    toast(err.message, "err");
  }
}

async function startTotpSetup() {
  try {
    const r = await api("/api/auth/totp/setup", { method: "POST" });
    document.getElementById("soc-totp-secret").textContent = r.secret || "";
    document.getElementById("soc-totp-uri").textContent = r.otpauth_uri || "";
    document.getElementById("soc-totp-setup-box").style.display = "block";
    document.getElementById("soc-totp-disable-box").style.display = "none";
    toast("Chave 2FA gerada. Confirme com o código do aplicativo autenticador.", "ok");
  } catch (err) {
    toast(err.message, "err");
  }
}

async function enableTotpNow() {
  const code = document.getElementById("soc-totp-code")?.value.trim() || "";
  if (!code) { toast("Digite o código de 6 dígitos.", "err"); return; }
  try {
    await api("/api/auth/totp/enable", { method: "POST", body: JSON.stringify({ code }) });
    document.getElementById("soc-totp-code").value = "";
    document.getElementById("soc-totp-setup-box").style.display = "none";
    toast("2FA (TOTP) ativado com sucesso!", "ok");
    await loadSocGovernance();
  } catch (err) {
    toast(err.message, "err");
  }
}

function toggleTotpDisableBox() {
  const el = document.getElementById("soc-totp-disable-box");
  if (!el) return;
  el.style.display = el.style.display === "none" ? "block" : "none";
}

async function disableTotpNow() {
  const password = document.getElementById("soc-totp-dis-pw")?.value || "";
  const code = document.getElementById("soc-totp-dis-code")?.value.trim() || "";
  if (!password || !code) { toast("Informe a senha atual e o código 2FA.", "err"); return; }
  try {
    await api("/api/auth/totp/disable", { method: "POST", body: JSON.stringify({ password, code }) });
    document.getElementById("soc-totp-dis-pw").value = "";
    document.getElementById("soc-totp-dis-code").value = "";
    document.getElementById("soc-totp-disable-box").style.display = "none";
    toast("2FA desativado.", "ok");
    await loadSocGovernance();
  } catch (err) {
    toast(err.message, "err");
  }
}

async function revokeActiveSession(jti) {
  try {
    await api(`/api/auth/sessions/${encodeURIComponent(jti)}`, { method: "DELETE" });
    toast("Sessão revogada.", "ok");
    await loadSocGovernance();
  } catch (err) {
    toast(err.message, "err");
  }
}

async function createSocUser() {
  const username = document.getElementById("soc-new-u")?.value.trim() || "";
  const role = document.getElementById("soc-new-r")?.value || "analyst";
  const password = document.getElementById("soc-new-p")?.value || "";
  if (!username || !password) { toast("Preencha usuário e senha forte.", "err"); return; }
  try {
    await api("/api/users", { method: "POST", body: JSON.stringify({ username, role, password }) });
    document.getElementById("soc-new-u").value = "";
    document.getElementById("soc-new-p").value = "";
    toast(`Usuário '${username}' (${role}) criado.`, "ok");
    await loadSocGovernance();
  } catch (err) {
    toast(err.message, "err");
  }
}

async function toggleSocUserDisabled(username, disabled) {
  try {
    await api(`/api/users/${encodeURIComponent(username)}`, {
      method: "PATCH",
      body: JSON.stringify({ disabled }),
    });
    toast(disabled ? `Usuário '${username}' desativado.` : `Usuário '${username}' reativado.`, "ok");
    await loadSocGovernance();
  } catch (err) {
    toast(err.message, "err");
  }
}

async function deleteSocUser(username) {
  if (!confirm(`Excluir permanentemente o usuário '${username}'?`)) return;
  try {
    await api(`/api/users/${encodeURIComponent(username)}`, { method: "DELETE" });
    toast(`Usuário '${username}' excluído.`, "ok");
    await loadSocGovernance();
  } catch (err) {
    toast(err.message, "err");
  }
}

/* ==================== SOC CENTER (CASES, MITRE ATT&CK, KPIs & SIEM) ==================== */

function fmtDurationSec(sec) {
  const s = Number(sec || 0);
  if (!s) return "--";
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.round(s / 60)} min`;
  return `${(s / 3600).toFixed(1)} h`;
}

const CASE_STATUS_LABELS = {
  new: ["Novo", "badge-crit"],
  triaging: ["Triagem", "badge-warn"],
  contained: ["Contido", "badge-neutral"],
  resolved: ["Resolvido", "badge-ok"],
  false_positive: ["Falso Positivo", "badge-neutral"],
};

async function loadSocCenter() {
  const filter = document.getElementById("soc-case-filter")?.value || "";
  try {
    const [ov, siem] = await Promise.all([
      api(filter ? `/api/soc/cases?status=${encodeURIComponent(filter)}` : "/api/soc/overview"),
      api("/api/siem/events?limit=50").catch(() => ({ events: [], syslog: null })),
    ]);
    const m = ov.metrics || {};
    const cases = ov.cases || [];
    const syslog = ov.syslog || siem.syslog || {};

    const navCnt = document.getElementById("nav-cnt-soc");
    if (navCnt) navCnt.textContent = String(m.open_cases || 0);
    const kOpen = document.getElementById("soc-kpi-open");
    if (kOpen) kOpen.textContent = String(m.open_cases || 0);
    const kCrit = document.getElementById("soc-kpi-crit");
    if (kCrit) kCrit.textContent = `${m.critical_open || 0} críticos • ${m.high_open || 0} altos`;
    const kMttd = document.getElementById("soc-kpi-mttd");
    if (kMttd) kMttd.textContent = fmtDurationSec(m.mttd_sec);
    const kMttr = document.getElementById("soc-kpi-mttr");
    if (kMttr) kMttr.textContent = fmtDurationSec(m.mttr_sec);
    const kTp = document.getElementById("soc-kpi-tp");
    if (kTp) kTp.textContent = `Taxa VP: ${m.true_positive_rate_pct ?? 100}% (${m.resolved_true_positive || 0} VP / ${m.resolved_false_positive || 0} FP)`;
    const kSiem = document.getElementById("soc-kpi-siem");
    if (kSiem) kSiem.textContent = String(m.siem_events_24h || 0);
    const kSys = document.getElementById("soc-kpi-syslog");
    if (kSys) kSys.textContent = syslog.running ? `Syslog UDP :${syslog.port} ativo` : `Syslog UDP inativo`;

    const sysBadge = document.getElementById("soc-syslog-badge");
    if (sysBadge) {
      sysBadge.className = syslog.running ? "badge badge-ok" : "badge badge-warn";
      sysBadge.textContent = syslog.running
        ? `Syslog UDP :${syslog.port} (${syslog.received_count || 0} rx)`
        : "Syslog desativado";
    }

    const topEl = document.getElementById("soc-top-mitre");
    if (topEl) {
      const tops = m.top_mitre || [];
      topEl.innerHTML = tops.length
        ? tops.map((t) => `<span class="badge badge-neutral mono" title="${esc(t.name)}">${esc(t.id)} · ${esc(t.name)} (${t.count})</span>`).join("")
        : `<span class="cell-secondary">Nenhuma técnica MITRE ATT&CK correlacionada ainda.</span>`;
    }

    const cBody = document.getElementById("soc-cases-tbody");
    if (cBody) {
      if (!cases.length) {
        cBody.innerHTML = `<tr><td colspan="7" class="cell-secondary">Nenhum caso SOC neste filtro. Use "Correlacionar agora" ou "Testar Syslog" para ver o motor em ação.</td></tr>`;
      } else {
        cBody.innerHTML = cases.map((c) => {
          const [stLbl, stCls] = CASE_STATUS_LABELS[c.status] || [c.status, "badge-neutral"];
          const rCls = c.risk_score >= 75 ? "badge-crit" : c.risk_score >= 45 ? "badge-warn" : "badge-neutral";
          const mitreBadges = (c.mitre_techniques || [])
            .map((t) => `<span class="badge badge-neutral mono" title="${esc(t.name || "")}">${esc(t.id || "")}</span>`)
            .join(" ");
          return `
            <tr>
              <td>
                <a href="#" onclick="openSocCaseDetail(${c.id});return false;" style="color:var(--text);font-weight:600;text-decoration:none;">#${c.id} · ${esc(c.title)}</a>
                <div class="cell-secondary">${c.event_count || 1} evento(s) • ${esc(fmtShortTime(c.updated_at))}</div>
              </td>
              <td class="mono">${esc(c.entity_id || "--")}</td>
              <td><span class="badge ${rCls} mono">${c.risk_score}/100</span></td>
              <td>${mitreBadges || "--"}</td>
              <td class="mono cell-secondary">${esc((c.sensors || []).join(", "))}</td>
              <td><span class="badge ${stCls}">${esc(stLbl)}</span></td>
              <td>
                <div style="display:flex;gap:4px;flex-wrap:wrap;">
                  <button class="btn btn-sm" type="button" onclick="analyzeSocCaseWithAi(${c.id})">🤖 IA</button>
                  ${c.status === "new" ? `<button class="btn btn-sm" type="button" onclick="setSocCaseStatus(${c.id},'triaging')">Triar</button>` : ""}
                  ${c.status !== "contained" && c.status !== "resolved" && c.status !== "false_positive" ? `<button class="btn btn-sm" type="button" onclick="containSocCaseWithAi(${c.id})">🔒 Conter</button>` : ""}
                  ${c.status !== "resolved" ? `<button class="btn btn-sm" type="button" onclick="setSocCaseStatus(${c.id},'resolved')">Resolver</button>` : ""}
                  ${c.status !== "false_positive" ? `<button class="btn btn-sm" type="button" onclick="setSocCaseStatus(${c.id},'false_positive')">FP</button>` : ""}
                </div>
              </td>
            </tr>
          `;
        }).join("");
      }
    }

    const sBody = document.getElementById("soc-siem-tbody");
    if (sBody) {
      const evs = siem.events || [];
      if (!evs.length) {
        sBody.innerHTML = `<tr><td colspan="6" class="cell-secondary">Nenhum evento SIEM recebido ainda. Aponte o Syslog do roteador para UDP :${syslog.port || 1514} ou ative o Micro-Agente no PC Windows.</td></tr>`;
      } else {
        sBody.innerHTML = evs.map((e) => {
          const sevCls = e.severity === "critical" ? "badge-crit" : (e.severity === "high" || e.severity === "warn") ? "badge-warn" : "badge-neutral";
          return `
            <tr>
              <td class="mono">${esc(fmtShortTime(e.ts))}</td>
              <td><span class="badge badge-neutral">${esc(e.source_type)}</span></td>
              <td class="mono">${esc(e.source_host || e.source_ip || "--")}</td>
              <td><span class="badge ${sevCls}">${esc(e.severity)}</span></td>
              <td class="mono">${e.mitre_id ? `<span class="badge badge-neutral">${esc(e.mitre_id)}</span>` : "--"}</td>
              <td>${esc(e.message)}</td>
            </tr>
          `;
        }).join("");
      }
    }
  } catch (err) {
    toast(err.message || "Falha ao carregar Centro SOC.", "err");
  }
}

async function openSocCaseDetail(caseId) {
  try {
    const c = await api(`/api/soc/cases/${caseId}`);
    const evHtml = (c.events || []).map((e) => `
      <div style="padding:8px;border:1px solid var(--border);border-radius:var(--radius-sm);margin-bottom:6px;">
        <div style="display:flex;justify-content:space-between;gap:8px;font-size:12px;">
          <strong class="mono">${esc(e.sensor)} · ${esc(e.mitre_id || e.kind)}</strong>
          <span class="cell-secondary mono">${esc(fmtShortTime(e.ts))}</span>
        </div>
        <div style="margin-top:4px;font-size:13px;">${esc(e.title)}</div>
      </div>
    `).join("") || `<div class="cell-secondary">Sem eventos vinculados.</div>`;
    const body = `
      <div style="display:flex;flex-direction:column;gap:12px;">
        <div>
          <div class="cell-secondary">Entidade / Risco / Responsável</div>
          <div class="mono" style="margin-top:4px;">${esc(c.entity_id)} • Risco ${c.risk_score}/100 • ${esc(c.assignee || "Não atribuído")}</div>
        </div>
        <div>
          <label for="soc-case-notes">Notas do Analista</label>
          <textarea class="input" id="soc-case-notes" rows="3" style="width:100%;margin-top:4px;">${esc(c.notes || "")}</textarea>
          <button class="btn btn-primary btn-sm" type="button" style="margin-top:6px;" onclick="saveSocCaseNotes(${c.id})">Salvar nota</button>
        </div>
        <div>
          <div class="cell-secondary" style="margin-bottom:6px;">Evidências Correlacionadas (${(c.events || []).length})</div>
          ${evHtml}
        </div>
      </div>
    `;
    openDetail(`Caso SOC #${c.id}`, body);
  } catch (err) {
    toast(err.message, "err");
  }
}

async function saveSocCaseNotes(caseId) {
  const notes = document.getElementById("soc-case-notes")?.value || "";
  try {
    await api(`/api/soc/cases/${caseId}`, { method: "PATCH", body: JSON.stringify({ notes }) });
    toast("Nota do caso salva.", "ok");
    await loadSocCenter();
  } catch (err) {
    toast(err.message, "err");
  }
}

async function setSocCaseStatus(caseId, status) {
  try {
    await api(`/api/soc/cases/${caseId}`, { method: "PATCH", body: JSON.stringify({ status }) });
    toast(`Caso #${caseId} atualizado para '${status}'.`, "ok");
    await loadSocCenter();
  } catch (err) {
    toast(err.message, "err");
  }
}

async function correlateSocNow() {
  try {
    const r = await api("/api/soc/correlate", { method: "POST" });
    toast(`Correlação executada (${r.processed || 0} eventos analisados).`, "ok");
    await loadSocCenter();
  } catch (err) {
    toast(err.message, "err");
  }
}

async function sendTestSyslog() {
  try {
    await api("/api/siem/syslog/test", { method: "POST", body: JSON.stringify({}) });
    toast("Evento Syslog de teste ingerido e correlacionado!", "ok");
    await loadSocCenter();
  } catch (err) {
    toast(err.message, "err");
  }
}

function runSocAiSweep() {
  if (window.SentinelAvatar && window.SentinelAvatar.openActionsHub && window.SentinelAvatar.runCommand) {
    window.SentinelAvatar.openActionsHub("varredura soc");
    window.SentinelAvatar.runCommand("varredura soc");
  }
}

async function analyzeSocCaseWithAi(caseId) {
  window.SentinelAvatar?.setAnalyzing(`Analisando Caso SOC #${caseId}`, "IA correlacionando evidências e técnicas MITRE ATT&CK...");
  openDetail(`Análise IA — Caso SOC #${caseId}`, `<div class="cell-secondary">Consultando IA para gerar dossiê forense MITRE ATT&CK e plano de contenção...</div>`);
  try {
    const r = await api(`/api/soc/cases/${caseId}/analyze`, { method: "POST" });
    window.SentinelAvatar?.setAnalysisResult(Boolean(r.ok), r.text || "", r.model || r.provider || "Gemini");
    const html = `
      <div style="display:flex;flex-direction:column;gap:12px;">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
          <span class="badge ${r.ok ? "badge-ok" : "badge-warn"}">Modelo: ${esc(r.model || r.provider || "IA")}</span>
          <button class="btn btn-sm" type="button" onclick="containSocCaseWithAi(${caseId})">🔒 Conter Caso (Quarentena L2)</button>
        </div>
        <div class="ai-entry">${renderMarkdown(r.text || "Sem parecer.")}</div>
      </div>
    `;
    openDetail(`Dossiê IA — Caso SOC #${caseId}`, html);
    await loadSocCenter();
  } catch (err) {
    window.SentinelAvatar?.setAnalysisResult(false, err.message || "Falha na análise IA");
    openDetail(`Análise IA — Caso SOC #${caseId}`, `<div class="badge badge-crit">${esc(err.message || "Falha na análise")}</div>`);
  }
}

function containSocCaseWithAi(caseId) {
  if (window.SentinelAvatar && window.SentinelAvatar.openActionsHub && window.SentinelAvatar.runCommand) {
    const cmd = `conter caso ${caseId}`;
    window.SentinelAvatar.openActionsHub(cmd);
    window.SentinelAvatar.runCommand(cmd);
  }
}
