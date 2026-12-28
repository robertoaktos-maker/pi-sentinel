/* Pi-Sentinel Interactive Animated Avatar Controller (v2.0)
 * 7 state-reactive anime poses (incl. camera vision), pt-BR speech synthesis,
 * fullscreen toggle for Painel de Mesa, live Gigabit speedtest & AI/anomaly narration.
 */
(function () {
  "use strict";

  const AVATAR_VER = "2.0";
  const STATES = {
    idle: {
      img: `/static/avatars/avatar-idle.jpg?v=${AVATAR_VER}`,
      label: "Vigilante",
      icon: "OK",
      hint: "Toque",
    },
    analyzing: {
      img: `/static/avatars/avatar-analyzing.jpg?v=${AVATAR_VER}`,
      label: "Analisando IA",
      icon: "IA",
      hint: "Scan",
    },
    camera: {
      img: `/static/avatars/avatar-camera.jpg?v=${AVATAR_VER}`,
      label: "Visão Câmera",
      icon: "CAM",
      hint: "Visão",
    },
    speedtest: {
      img: `/static/avatars/avatar-speedtest.jpg?v=${AVATAR_VER}`,
      label: "Teste Turbo",
      icon: "⚡",
      hint: "Turbo",
    },
    warning: {
      img: `/static/avatars/avatar-warning.jpg?v=${AVATAR_VER}`,
      label: "Atenção",
      icon: "!",
      hint: "Radar",
    },
    anomaly: {
      img: `/static/avatars/avatar-anomaly.jpg?v=${AVATAR_VER}`,
      label: "Anomalia",
      icon: "!!",
      hint: "Defesa",
    },
    success: {
      img: `/static/avatars/avatar-success.jpg?v=${AVATAR_VER}`,
      label: "Concluído",
      icon: "✓",
      hint: "Show",
    },
  };

  let currentState = "idle";
  let currentHeadline = "Pi-Sentinel em vigilância";
  let currentText = "Monitorando LAN, DNS, Radar Wi-Fi e saúde do Raspberry Pi em tempo real.";
  let lockedUntil = 0;
  let lockedTimer = null;
  let demoTimer = null;
  let demoActive = false;
  let typeTimer = null;
  let lastOverview = null;
  let tapIndex = 0;
  let dockBubbleOpen = false;
  let dockAutoHideTimer = null;
  let voiceEnabled = false;
  try {
    const saved = localStorage.getItem("sa_voice_enabled");
    voiceEnabled = saved === null ? true : saved === "1";
  } catch (e) {
    voiceEnabled = true;
  }

  function escHtml(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function preloadImages() {
    Object.keys(STATES).forEach((k) => {
      const im = new Image();
      im.src = STATES[k].img;
    });
  }

  /* ==================== VOZ PT-BR (WEB SPEECH API) ==================== */
  function cleanSpeechText(raw) {
    return String(raw || "")
      .replace(/↓/g, "download ")
      .replace(/↑/g, "upload ")
      .replace(/Mbps/gi, "megas")
      .replace(/\bms\b/g, "milissegundos")
      .replace(/°C/g, " graus")
      .replace(/•/g, ", ")
      .replace(/[#*_>`|]/g, " ")
      .replace(/\s+/g, " ")
      .trim()
      .slice(0, 260);
  }

  function speakText(raw, force) {
    if (!force && !voiceEnabled) return;
    if (typeof window.speechSynthesis === "undefined") return;
    const text = cleanSpeechText(raw);
    if (!text) return;
    try {
      window.speechSynthesis.cancel();
      const utt = new SpeechSynthesisUtterance(text);
      utt.lang = "pt-BR";
      utt.rate = 1.06;
      utt.pitch = 1.0;
      const voices = window.speechSynthesis.getVoices ? window.speechSynthesis.getVoices() : [];
      const ptBr =
        voices.find((v) => /^pt[-_]BR/i.test(v.lang)) ||
        voices.find((v) => /^pt/i.test(v.lang));
      if (ptBr) utt.voice = ptBr;
      const stage = document.getElementById("sentinel-avatar-stage");
      utt.onstart = () => stage && stage.classList.add("sa-speaking");
      utt.onend = utt.onerror = () => stage && stage.classList.remove("sa-speaking");
      window.speechSynthesis.speak(utt);
    } catch (e) {}
  }

  function updateVoiceButton() {
    const btn = document.getElementById("sa-btn-voice");
    if (!btn) return;
    btn.textContent = voiceEnabled ? "🔊 Voz" : "🔇 Mudo";
    btn.classList.toggle("sa-btn-on", voiceEnabled);
  }

  function toggleVoice() {
    voiceEnabled = !voiceEnabled;
    try {
      localStorage.setItem("sa_voice_enabled", voiceEnabled ? "1" : "0");
    } catch (e) {}
    updateVoiceButton();
    if (voiceEnabled) {
      speakText("Voz do Pi-Sentinel ativada!", true);
    } else if (typeof window.speechSynthesis !== "undefined") {
      try {
        window.speechSynthesis.cancel();
      } catch (e) {}
    }
  }

  function toggleFullscreen() {
    const doc = document;
    const el = doc.documentElement;
    const isFs = !!(doc.fullscreenElement || doc.webkitFullscreenElement);
    try {
      if (!isFs) {
        if (el.requestFullscreen) el.requestFullscreen();
        else if (el.webkitRequestFullscreen) el.webkitRequestFullscreen();
      } else {
        if (doc.exitFullscreen) doc.exitFullscreen();
        else if (doc.webkitExitFullscreen) doc.webkitExitFullscreen();
      }
    } catch (e) {}
  }

  function updateFullscreenButton() {
    const btn = document.getElementById("sa-btn-fs");
    if (!btn) return;
    const isFs = !!(document.fullscreenElement || document.webkitFullscreenElement);
    btn.textContent = isFs ? "✕ Sair" : "⛶ Tela cheia";
    btn.classList.toggle("sa-btn-on", isFs);
  }

  /* ==================== BUILD UI ==================== */
  function buildStageHtml() {
    const imgs = Object.keys(STATES)
      .map(
        (k) =>
          `<img class="sa-img${k === "idle" ? " active" : ""}" data-sa-pose="${k}" src="${STATES[k].img}" alt="Avatar Pi-Sentinel (${STATES[k].label})" />`
      )
      .join("");

    return `
      <section class="sa-stage" id="sentinel-avatar-stage" data-state="idle" aria-label="Assistente Interativo Pi-Sentinel">
        <button class="sa-portrait-btn" id="sa-portrait-btn" type="button" title="Toque para interagir com o Agente Pi-Sentinel">
          <span class="sa-hud-ring" aria-hidden="true"></span>
          <span class="sa-hud-ring-2" aria-hidden="true"></span>
          <span class="sa-portrait-frame">
            ${imgs}
            <span class="sa-scan-beam" aria-hidden="true"></span>
            <span class="sa-speed-gleam" aria-hidden="true"></span>
            <span class="sa-alert-flash" aria-hidden="true"></span>
          </span>
          <span class="sa-tap-hint" id="sa-tap-hint">Toque</span>
        </button>

        <div class="sa-body">
          <div class="sa-top-row">
            <span class="sa-state-pill" id="sa-state-pill">
              <span class="sa-state-dot" aria-hidden="true"></span>
              <span id="sa-state-label">Vigilante</span>
            </span>
            <div class="sa-meta-chips" id="sa-meta-chips">
              <span class="sa-chip">Pi 3B</span>
            </div>
          </div>

          <div class="sa-headline" id="sa-headline">Pi-Sentinel em vigilância</div>
          <div class="sa-speech-text" id="sa-speech-text">Conectando à telemetria ao vivo da rede...</div>

          <div class="sa-progress-wrap" id="sa-progress-wrap" aria-hidden="true">
            <div class="sa-progress-bar"></div>
          </div>

          <div class="sa-actions">
            <button class="sa-btn sa-btn-accent" type="button" id="sa-btn-briefing">Briefing IA</button>
            <button class="sa-btn" type="button" id="sa-btn-speed">Testar velocidade</button>
            <button class="sa-btn" type="button" id="sa-btn-ask">Perguntar IA</button>
            <button class="sa-btn" type="button" id="sa-btn-read-ai" style="display:none;">Ver análise</button>
            <button class="sa-btn sa-btn-ai-act" type="button" id="sa-btn-actions" title="Executar ações reais com IA: corrigir erros, bloquear IP, auditar rede">⚡ Ações IA</button>
            <button class="sa-btn" type="button" id="sa-btn-voice" title="Ativar/desativar voz do avatar">🔊 Voz</button>
            <button class="sa-btn" type="button" id="sa-btn-fs" title="Alternar modo tela cheia">⛶ Tela cheia</button>
          </div>
        </div>
      </section>
    `;
  }

  function buildDockHtml() {
    const imgs = Object.keys(STATES)
      .map(
        (k) =>
          `<img class="sa-img${k === "idle" ? " active" : ""}" data-sa-pose="${k}" src="${STATES[k].img}" alt="Avatar Pi-Sentinel" />`
      )
      .join("");

    return `
      <div class="sa-dock hidden" id="sentinel-avatar-dock" data-state="idle">
        <div class="sa-dock-bubble" id="sa-dock-bubble">
          <div class="sa-dock-bubble-title">
            <span id="sa-dock-title">Vigilante</span>
            <button type="button" id="sa-dock-close" style="background:none;border:none;color:#94a3b8;cursor:pointer;font-size:14px;line-height:1;">✕</button>
          </div>
          <div id="sa-dock-text">Monitorando sua rede em tempo real.</div>
          <div class="sa-dock-bubble-actions">
            <button class="sa-btn sa-btn-ai-act" type="button" id="sa-dock-actions">⚡ Ações IA</button>
            <button class="sa-btn sa-btn-accent" type="button" id="sa-dock-briefing">Briefing IA</button>
            <button class="sa-btn" type="button" id="sa-dock-speed">Velocidade</button>
            <button class="sa-btn" type="button" id="sa-dock-home">Visão geral</button>
          </div>
        </div>
        <button class="sa-dock-btn" id="sa-dock-btn" type="button" title="Agente Pi-Sentinel">
          <span class="sa-hud-ring" aria-hidden="true"></span>
          <span class="sa-dock-frame">${imgs}</span>
          <span class="sa-dock-badge" id="sa-dock-badge">OK</span>
        </button>
      </div>
    `;
  }

  function mountUi() {
    if (document.getElementById("sentinel-avatar-stage")) return;
    const ovView = document.getElementById("view-overview");
    if (ovView) {
      ovView.insertAdjacentHTML("afterbegin", buildStageHtml());
    } else {
      const statusStrip = document.getElementById("ov-status-strip");
      if (statusStrip && statusStrip.parentNode) {
        statusStrip.insertAdjacentHTML("beforebegin", buildStageHtml());
      }
    }
    document.body.insertAdjacentHTML("beforeend", buildDockHtml());

    const bind = (id, fn) => {
      const el = document.getElementById(id);
      if (el) el.addEventListener("click", fn);
    };

    bind("sa-portrait-btn", () => reactTap());
    bind("sa-btn-briefing", () => {
      stopDemo();
      if (typeof window.runBriefingFromOverview === "function") window.runBriefingFromOverview();
    });
    bind("sa-btn-speed", () => {
      stopDemo();
      if (typeof window.runSpeedtestNow === "function") window.runSpeedtestNow();
    });
    bind("sa-btn-ask", () => {
      stopDemo();
      if (typeof window.navigate === "function") window.navigate("ai");
      setTimeout(() => {
        const inp = document.getElementById("ai-prompt-input");
        if (inp) inp.focus();
      }, 120);
    });
    bind("sa-btn-read-ai", () => {
      if (typeof window.openCachedBriefing === "function") window.openCachedBriefing();
      else if (typeof window.navigate === "function") window.navigate("ai");
    });
    bind("sa-btn-actions", () => openActionsHub());
    bind("sa-dock-actions", () => { setDockBubble(false); openActionsHub(); });
    bind("sa-btn-voice", () => toggleVoice());
    bind("sa-btn-fs", () => toggleFullscreen());

    bind("sa-dock-btn", () => {
      triggerTapAnim(document.getElementById("sa-dock-btn"));
      setDockBubble(!dockBubbleOpen);
    });
    bind("sa-dock-close", () => setDockBubble(false));
    bind("sa-dock-briefing", () => {
      setDockBubble(false);
      if (typeof window.runBriefingFromOverview === "function") window.runBriefingFromOverview();
    });
    bind("sa-dock-speed", () => {
      setDockBubble(false);
      if (typeof window.runSpeedtestNow === "function") window.runSpeedtestNow();
    });
    bind("sa-dock-home", () => {
      setDockBubble(false);
      if (typeof window.navigate === "function") window.navigate("overview");
    });

    document.addEventListener("fullscreenchange", updateFullscreenButton);
    document.addEventListener("webkitfullscreenchange", updateFullscreenButton);
    updateVoiceButton();
    updateFullscreenButton();
    syncViewVisibility();
  }

  function triggerTapAnim(el) {
    if (!el) return;
    el.classList.remove("sa-tapped");
    void el.offsetWidth;
    el.classList.add("sa-tapped");
    setTimeout(() => el.classList.remove("sa-tapped"), 480);
  }

  function setDockBubble(open, autoHideMs) {
    dockBubbleOpen = !!open;
    const b = document.getElementById("sa-dock-bubble");
    if (!b) return;
    b.classList.toggle("open", dockBubbleOpen);
    if (dockAutoHideTimer) {
      clearTimeout(dockAutoHideTimer);
      dockAutoHideTimer = null;
    }
    if (dockBubbleOpen && autoHideMs > 0) {
      dockAutoHideTimer = setTimeout(() => setDockBubble(false), autoHideMs);
    }
  }

  function typeText(el, fullText) {
    if (!el) return;
    if (typeTimer) {
      clearInterval(typeTimer);
      typeTimer = null;
    }
    const clean = String(fullText || "").trim();
    if (!clean || clean.length < 18) {
      el.textContent = clean;
      return;
    }
    let pos = 0;
    const step = Math.max(3, Math.ceil(clean.length / 24));
    el.textContent = "";
    typeTimer = setInterval(() => {
      pos += step;
      if (pos >= clean.length) {
        el.textContent = clean;
        clearInterval(typeTimer);
        typeTimer = null;
      } else {
        el.textContent = clean.slice(0, pos) + "▍";
      }
    }, 24);
  }

  function applyVisualState(mode, headline, detail, opts) {
    const o = opts || {};
    const key = STATES[mode] ? mode : "idle";
    const info = STATES[key];
    currentState = key;
    currentHeadline = headline || info.label;
    currentText = detail || "";

    const stage = document.getElementById("sentinel-avatar-stage");
    const dock = document.getElementById("sentinel-avatar-dock");
    if (stage) {
      stage.setAttribute("data-state", key);
      stage.querySelectorAll(".sa-img").forEach((img) => {
        img.classList.toggle("active", img.getAttribute("data-sa-pose") === key);
      });
    }
    if (dock) {
      dock.setAttribute("data-state", key);
      dock.querySelectorAll(".sa-img").forEach((img) => {
        img.classList.toggle("active", img.getAttribute("data-sa-pose") === key);
      });
    }

    const lbl = document.getElementById("sa-state-label");
    if (lbl) lbl.textContent = o.badgeLabel || info.label;
    const hint = document.getElementById("sa-tap-hint");
    if (hint) hint.textContent = info.hint;
    const hl = document.getElementById("sa-headline");
    if (hl) hl.textContent = currentHeadline;

    const sp = document.getElementById("sa-speech-text");
    if (o.instant) {
      if (typeTimer) {
        clearInterval(typeTimer);
        typeTimer = null;
      }
      if (sp) sp.textContent = currentText;
    } else {
      typeText(sp, currentText);
    }

    const prog = document.getElementById("sa-progress-wrap");
    if (prog) prog.classList.toggle("visible", !!o.busy);

    const dTitle = document.getElementById("sa-dock-title");
    if (dTitle) dTitle.textContent = `${info.label} • ${currentHeadline}`;
    const dText = document.getElementById("sa-dock-text");
    if (dText) dText.textContent = currentText;
    const dBadge = document.getElementById("sa-dock-badge");
    if (dBadge) dBadge.textContent = info.icon;

    const aiAvatar = document.querySelector("#view-ai .agent-avatar");
    if (aiAvatar) {
      aiAvatar.src = info.img;
      aiAvatar.classList.toggle("sa-ai-thinking", key === "analyzing" || key === "camera");
    }

    if (o.speak) {
      speakText(typeof o.speak === "string" ? o.speak : `${currentHeadline}. ${currentText}`);
    }

    const actImg = document.getElementById("sa-act-avatar-img");
    if (actImg) actImg.src = info.img;
    const actModal = document.getElementById("sa-act-modal-box");
    if (actModal) actModal.setAttribute("data-state", key);

    if (o.notifyDock && dock) {
      const stageEl = document.getElementById("sentinel-avatar-stage");
      const stageRect = stageEl ? stageEl.getBoundingClientRect() : null;
      const stageVisible = Boolean(
        stageEl &&
        document.getElementById("view-overview")?.classList.contains("active") &&
        stageRect &&
        stageRect.bottom > 80 &&
        stageRect.top < window.innerHeight - 60
      );
      if (!stageVisible) {
        dock.classList.remove("hidden");
        const dockBtn = document.getElementById("sa-dock-btn");
        if (dockBtn) triggerTapAnim(dockBtn);
        setDockBubble(true, o.dockMs || 8500);
      }
    }
  }

  function setState(mode, headline, detail, opts) {
    const o = opts || {};
    if (lockedTimer) {
      clearTimeout(lockedTimer);
      lockedTimer = null;
    }
    if (o.lockMs && o.lockMs > 0) {
      lockedUntil = Date.now() + o.lockMs;
      lockedTimer = setTimeout(() => {
        lockedUntil = 0;
        if (lastOverview && !demoActive) syncFromOverview(lastOverview, true);
      }, o.lockMs);
    } else if (o.lock) {
      lockedUntil = Date.now() + 120000;
    } else {
      lockedUntil = 0;
    }
    applyVisualState(mode, headline, detail, o);
  }

  function extractShortSummary(markdownText) {
    if (!markdownText) return "";
    const cleaned = String(markdownText)
      .replace(/```[\s\S]*?```/g, " ")
      .replace(/[#*_>`]/g, "")
      .replace(/\s+/g, " ")
      .trim();
    if (cleaned.length <= 185) return cleaned;
    return cleaned.slice(0, 182).trim() + "...";
  }

  function getServiceList(d) {
    const raw = (d && d.stark && d.stark.services) || (d && d.services) || [];
    return Array.isArray(raw) ? raw : Object.values(raw);
  }

  function updateChips(d) {
    const box = document.getElementById("sa-meta-chips");
    if (!box || !d) return;
    const sys = d.system || {};
    const svcList = getServiceList(d);
    const svcOnline = svcList.filter((s) => s && s.ok).length;
    const svcTotal = svcList.length;
    const sp = (d.internet_quality || {}).latest || {};
    const chips = [];
    if (svcTotal) chips.push(`Serviços ${svcOnline}/${svcTotal}`);
    if (sys.temp_c != null) chips.push(`${sys.temp_c}°C`);
    chips.push(sys.undervoltage_now ? `⚠️ 5V Baixo (${sys.throttled_hex || "0x50005"})` : "⚡ 5V OK");
    if (sp.download_mbps != null) chips.push(`↓${sp.download_mbps} Mbps`);
    box.innerHTML = chips.map((c) => `<span class="sa-chip">${escHtml(c)}</span>`).join("");

    const aiSum = (d.stark || {}).ai_summary || {};
    const readBtn = document.getElementById("sa-btn-read-ai");
    if (readBtn) readBtn.style.display = aiSum.text ? "" : "none";
  }

  function syncFromOverview(d, force) {
    if (!d) return;
    lastOverview = d;
    updateChips(d);

    if (demoActive) return;
    if (!force && Date.now() < lockedUntil) return;

    const stark = d.stark || {};
    const posture = d.posture || stark.posture || {};
    const sys = d.system || {};
    const svcList = getServiceList(d);
    const downSvcs = svcList.filter((s) => s && !s.ok).map((s) => s.name);
    const counts = d.counts || {};
    const hp = d.honeypot || {};
    const arp = d.arp_guard || {};
    const wan = d.wan || {};
    const wids = d.wids || {};
    const aiSum = stark.ai_summary || {};
    const evs = stark.evidence || [];

    const criticalReasons = [];
    if (downSvcs.length) criticalReasons.push(`Serviço indisponível: ${downSvcs.join(", ")}`);
    if (arp.enabled && arp.gateway_ok === false) criticalReasons.push("Conflito ARP detectado no roteador!");
    if (hp.enabled && (hp.hits_24h || 0) > 0) criticalReasons.push(`Honeypot acionado (${hp.hits_24h} tentativa(s) em 24h)`);
    if (wan.code && wan.code !== "all_ok") criticalReasons.push(`Internet: ${wan.label || wan.code}`);

    const critEvent = evs.find((e) => e.severity === "critical" && e.situation !== "resolvido" && e.status !== "resolved");
    if (critEvent && !criticalReasons.length) criticalReasons.push(critEvent.title);

    if (criticalReasons.length > 0 || posture.level === "critical") {
      const msg = criticalReasons.length
        ? criticalReasons.join(" • ")
        : (posture.summary || "Anomalia crítica detectada na rede.");
      const isNewCrit = currentState !== "anomaly";
      applyVisualState("anomaly", "Anomalia detectada — modo defesa", msg, {
        instant: !isNewCrit && currentText === msg,
        notifyDock: isNewCrit,
        speak: isNewCrit ? `Atenção! Anomalia crítica detectada. ${msg}` : false,
      });
      return;
    }

    const warnReasons = [];
    const openAlerts = Number(counts.alerts_unack ?? counts.timeline_open ?? 0);
    if (openAlerts > 0) warnReasons.push(`${openAlerts} alerta(s) aberto(s)`);
    if ((counts.lan_investigating || 0) > 0) warnReasons.push(`${counts.lan_investigating} aparelho(s) em investigação`);
    if (sys.temp_c && sys.temp_c >= 70) warnReasons.push(`Temperatura alta no Pi (${sys.temp_c}°C)`);
    if (sys.undervoltage_now) warnReasons.push(`Tensão baixa na fonte 5V (${sys.throttled_hex}) — aviso físico`);
    if (wids.mode === "scan_fallback") warnReasons.push("Radar Wi-Fi em modo varredura");

    if (warnReasons.length > 0 || posture.level === "warning") {
      const msg = warnReasons.length
        ? warnReasons.join(" • ")
        : (posture.summary || "Pontos de atenção na rede local.");
      applyVisualState("warning", "Atenção na rede — investigando", msg, {
        instant: currentState === "warning" && currentText === msg,
      });
      return;
    }

    let msg = "";
    if (aiSum.text && aiSum.ts && Date.now() / 1000 - aiSum.ts < 3600) {
      msg = `Parecer IA: ${extractShortSummary(aiSum.text)}`;
    } else {
      const lanCount = counts.lan_devices ?? 0;
      const apCount = counts.wifi_aps ?? 0;
      const wTxt = wids.mode === "monitor" ? `Radar Wi-Fi ativo (canal ${wids.current_channel || "--"}, ${apCount} APs)` : "LAN sob vigilância";
      const wanTxt = wan.wan_ms != null ? `Internet ${wan.wan_ms} ms` : "WAN estável";
      msg = `Tudo sob controle! ${lanCount} aparelhos na LAN • ${wTxt} • ${wanTxt}.`;
    }

    applyVisualState("idle", `Rede protegida • Nota ${posture.score ?? "--"}/100`, msg, {
      instant: currentState === "idle" && currentText === msg,
    });
  }

  function reactTap() {
    stopDemo();
    triggerTapAnim(document.getElementById("sa-portrait-btn"));

    if (!lastOverview) {
      setState("idle", "Pi-Sentinel pronto!", "Toque em Briefing IA ou Testar velocidade para começar.", { lockMs: 5000, speak: true });
      return;
    }

    const d = lastOverview;
    const sys = d.system || {};
    const counts = d.counts || {};
    const wids = d.wids || {};
    const sp = (d.internet_quality || {}).latest || {};
    const aiSum = (d.stark || {}).ai_summary || {};
    const usb = d.usb || [];

    const insights = [
      {
        mode: "idle",
        title: "Saúde do Raspberry Pi 3B",
        text: `Temperatura em ${sys.temp_c ?? "--"}°C, carga ${sys.load_1m ?? "--"}, RAM ${sys.mem_used_mb ?? "--"}/${sys.mem_total_mb ?? "--"} MB e energia ${sys.throttled_hex || "0x0"}!`,
      },
      {
        mode: wids.mode === "monitor" ? "idle" : "warning",
        title: "Radar Wi-Fi Passivo (WIDS)",
        text: wids.mode === "monitor"
          ? `Monitorando ${counts.wifi_aps ?? 0} redes no ar (canal ${wids.current_channel || "--"}, ${wids.frames_seen || 0} frames capturados).`
          : "Adaptador wlan1 fora do modo monitor no momento.",
      },
      {
        mode: sp.download_mbps ? "success" : "speedtest",
        title: "Velocidade da Internet",
        text: sp.download_mbps
          ? `Último teste: ↓ ${sp.download_mbps} Mbps • ↑ ${sp.upload_mbps} Mbps • Ping ${sp.ping_ms} ms (${sp.server || "Cloudflare"}).`
          : "Ainda não medimos a velocidade agora. Toque em 'Testar velocidade' para disparar o modo turbo!",
      },
      {
        mode: "camera",
        title: "Câmeras IP com Visão Gemini",
        text: `${counts.cameras ?? 0} câmera(s) configurada(s). Abra a aba Câmeras para visão ao vivo e análise visual por IA!`,
      },
      {
        mode: usb.length ? "success" : "warning",
        title: "Armazenamento NAS USB",
        text: usb.length
          ? `${usb[0].name} montado em ${usb[0].mode} com ${usb[0].free_gb} GB livres de ${usb[0].total_gb} GB.`
          : "Nenhum pendrive/HD USB montado no momento.",
      },
    ];

    if (aiSum.text) {
      insights.unshift({
        mode: "analyzing",
        title: `Última análise (${aiSum.model || "Gemini"})`,
        text: extractShortSummary(aiSum.text),
      });
    }

    const pick = insights[tapIndex % insights.length];
    tapIndex += 1;
    setState(pick.mode, pick.title, pick.text, { lockMs: 7500, speak: pick.text });
  }

  function stopDemo() {
    demoActive = false;
    if (demoTimer) {
      clearTimeout(demoTimer);
      demoTimer = null;
    }
  }

  function toggleDemo() {
    if (demoActive) {
      stopDemo();
      if (lastOverview) syncFromOverview(lastOverview, true);
      return;
    }
    demoActive = true;

    const seq = [
      { mode: "idle", title: "1/7 • Modo Vigilante", text: "Tudo calmo na rede. Fico observando LAN, DNS, Wi-Fi e o Pi 3B 24 horas por dia." },
      { mode: "analyzing", title: "2/7 • Analisando com IA", text: "Ativo os hologramas de dados quando gero um Briefing IA ou respondo suas perguntas!", busy: true },
      { mode: "camera", title: "3/7 • Visão de Câmeras", text: "Ativo o visor holográfico quando analiso suas câmeras IP com o Gemini Vision!", busy: true },
      { mode: "speedtest", title: "4/7 • Modo Turbo (500 Mbps)", text: "No teste de velocidade, aciono o PC Gigabit em Gigabit para medir seus 500 megas reais!", busy: true },
      { mode: "warning", title: "5/7 • Modo Atenção (Radar)", text: "Se entrar um aparelho desconhecido ou a temperatura subir, ativo o radar âmbar." },
      { mode: "anomaly", title: "6/7 • Modo Defesa (Anomalia)", text: "Em ataques Deauth, Evil Twin, queda de serviço ou conflito ARP, levanto o escudo vermelho!" },
      { mode: "success", title: "7/7 • Missão Cumprida!", text: "Teste aprovado ou incidente resolvido — pronto para a próxima missão!" },
    ];

    let idx = 0;
    function next() {
      if (!demoActive) return;
      if (idx >= seq.length) {
        stopDemo();
        if (lastOverview) syncFromOverview(lastOverview, true);
        return;
      }
      const step = seq[idx++];
      applyVisualState(step.mode, step.title, step.text, { busy: !!step.busy });
      demoTimer = setTimeout(next, 2600);
    }
    next();
  }

  function syncViewVisibility() {
    const dock = document.getElementById("sentinel-avatar-dock");
    if (!dock) return;
    const ov = document.getElementById("view-overview");
    const isOverview = ov && ov.classList.contains("active");
    dock.classList.toggle("hidden", !!isOverview);
    if (isOverview) setDockBubble(false);
  }

  function ensureActionsModal() {
    if (document.getElementById("sa-actions-backdrop")) return;
    const html = `
      <div class="sa-act-backdrop" id="sa-actions-backdrop" role="dialog" aria-modal="true" aria-label="Central de Ações IA">
        <div class="sa-act-modal" id="sa-act-modal-box" data-state="idle">
          <div class="sa-act-head">
            <div class="sa-act-avatar">
              <img id="sa-act-avatar-img" src="${STATES.idle.img}" alt="Avatar Pi-Sentinel" />
            </div>
            <div>
              <div class="sa-act-title">⚡ Central de Ações IA — Pi-Sentinel</div>
              <div class="sa-act-sub" id="sa-act-status">Solicite uma ação real em português ou escolha um comando rápido abaixo.</div>
            </div>
            <button type="button" class="sa-act-close" id="sa-act-close" aria-label="Fechar">✕</button>
          </div>

          <form class="sa-act-form" id="sa-act-form">
            <input class="sa-act-input" id="sa-act-input" type="text" placeholder="Ex.: varredura soc | analisar caso | analisar siem | bloquear ip 192.168.0.25" autocomplete="off" />
            <button class="sa-act-run-btn" id="sa-act-submit" type="submit">⚡ Executar</button>
          </form>

          <div class="sa-act-grid">
            <button type="button" class="sa-act-chip heal" data-cmd="varredura soc">🛡️ Varredura & Análise SOC (IA)</button>
            <button type="button" class="sa-act-chip" data-cmd="analisar caso">🧠 Analisar Casos SOC (IA)</button>
            <button type="button" class="sa-act-chip" data-cmd="analisar siem">📡 Analisar SIEM / Syslog (IA)</button>
            <button type="button" class="sa-act-chip" data-cmd="verificar auditoria">🔐 Verificar Audit SHA-256</button>
            <button type="button" class="sa-act-chip" data-cmd="checar arp e honeypot">🎯 Checar ARP & Honeypot</button>
            <button type="button" class="sa-act-chip heal" data-cmd="corrigir erros">🛠️ Corrigir erros (Auto-Reparo)</button>
            <button type="button" class="sa-act-chip" data-cmd="apagar erros de queda">🧹 Apagar Erros de Queda</button>
            <button type="button" class="sa-act-chip danger" id="sa-act-toggle-ipbox">🔒 Bloquear IP (Quarentena)</button>
            <button type="button" class="sa-act-chip" data-cmd="liberar todos">✅ Liberar Quarentena</button>
            <button type="button" class="sa-act-chip" data-cmd="auditar vulnerabilidades">🔍 Auditar Casa (UPnP)</button>
            <button type="button" class="sa-act-chip" data-cmd="escanear rede">📡 Escanear Rede LAN</button>
            <button type="button" class="sa-act-chip" data-cmd="testar velocidade">⚡ Speedtest Gigabit</button>
            <button type="button" class="sa-act-chip" data-cmd="fazer backup">💾 Backup Agora</button>
          </div>

          <div class="sa-act-ip-box" id="sa-act-ip-box">
            <div style="font-size:12.5px;font-weight:700;color:#fca5a5;margin-bottom:6px;">Selecione um dispositivo ou digite o IP para colocar em Quarentena (UFW + Portal de Aviso):</div>
            <div style="display:flex;gap:8px;flex-wrap:wrap;">
              <select class="sa-act-input" id="sa-act-ip-select" style="flex:1;min-width:190px;">
                <option value="">Carregando dispositivos LAN...</option>
              </select>
              <input class="sa-act-input" id="sa-act-ip-custom" type="text" placeholder="ou IP (ex.: 192.168.0.25)" style="width:170px;flex:0 1 170px;" />
              <button type="button" class="sa-act-run-btn" id="sa-act-ip-go" style="background:linear-gradient(135deg,#ef4444,#f97316);color:#fff;">🔒 Bloquear</button>
            </div>
          </div>

          <div class="sa-act-out" id="sa-act-out">
            Pronto para agir! Escolha uma ação rápida ou digite um pedido acima — o Avatar acompanha e executa tudo em tempo real.
          </div>
        </div>
      </div>`;
    document.body.insertAdjacentHTML("beforeend", html);

    const bd = document.getElementById("sa-actions-backdrop");
    const closeBtn = document.getElementById("sa-act-close");
    if (closeBtn) closeBtn.addEventListener("click", () => bd.classList.remove("open"));
    if (bd) bd.addEventListener("click", (e) => { if (e.target === bd) bd.classList.remove("open"); });

    const form = document.getElementById("sa-act-form");
    if (form) {
      form.addEventListener("submit", (e) => {
        e.preventDefault();
        const val = (document.getElementById("sa-act-input")?.value || "").trim();
        if (val) runAiActionCommand(val);
      });
    }

    document.querySelectorAll(".sa-act-chip[data-cmd]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const cmd = btn.getAttribute("data-cmd");
        const inp = document.getElementById("sa-act-input");
        if (inp) inp.value = cmd;
        runAiActionCommand(cmd);
      });
    });

    const toggleIpBtn = document.getElementById("sa-act-toggle-ipbox");
    if (toggleIpBtn) {
      toggleIpBtn.addEventListener("click", () => {
        const box = document.getElementById("sa-act-ip-box");
        if (!box) return;
        box.classList.toggle("open");
        if (box.classList.contains("open")) populateActionIpPicker();
      });
    }

    const ipGo = document.getElementById("sa-act-ip-go");
    if (ipGo) {
      ipGo.addEventListener("click", () => {
        const custom = (document.getElementById("sa-act-ip-custom")?.value || "").trim();
        const picked = (document.getElementById("sa-act-ip-select")?.value || "").trim();
        const target = custom || picked;
        if (!target) return;
        const cmd = `bloquear ip ${target}`;
        const inp = document.getElementById("sa-act-input");
        if (inp) inp.value = cmd;
        runAiActionCommand(cmd);
      });
    }
  }

  async function populateActionIpPicker() {
    const sel = document.getElementById("sa-act-ip-select");
    if (!sel) return;
    try {
      const r = await fetch("/api/lan/devices", { credentials: "same-origin" });
      const d = await r.json();
      const devs = (d.devices || []).slice().sort((a, b) => Number(a.trusted) - Number(b.trusted));
      const opts = ['<option value="">— Escolha um aparelho da rede —</option>'];
      devs.forEach((dev) => {
        if (!dev.ip) return;
        const tag = dev.quarantined ? "🔒 EM QUARENTENA" : (Number(dev.trusted) === 1 ? "Confiável" : "⚠️ Suspeito/Desconhecido");
        const name = dev.notes || dev.hostname || dev.vendor || dev.ip;
        opts.push(`<option value="${dev.ip}">${dev.ip} — ${String(name).slice(0, 28)} (${tag})</option>`);
      });
      sel.innerHTML = opts.join("");
    } catch (_) {
      sel.innerHTML = '<option value="">Digite o IP ao lado</option>';
    }
  }

  function escapeActHtml(s) {
    return String(s || "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  function escapeJsAttr(s) {
    return String(s || "")
      .replace(/\\/g, "\\\\")
      .replace(/'/g, "\\u0027")
      .replace(/"/g, "\\u0022")
      .replace(/</g, "\\u003c")
      .replace(/>/g, "\\u003e")
      .replace(/&/g, "\\u0026")
      .replace(/\r/g, "\\u000d")
      .replace(/\n/g, "\\u000a");
  }

  async function runAiActionCommand(command) {
    ensureActionsModal();
    const out = document.getElementById("sa-act-out");
    const statusEl = document.getElementById("sa-act-status");
    const submitBtn = document.getElementById("sa-act-submit");
    const low = String(command || "").toLowerCase();
    const poseStart = low.includes("velocidade") || low.includes("speedtest")
      ? "speedtest"
      : (low.includes("camera") || low.includes("câmera"))
        ? "camera"
        : (low.includes("bloquear") || low.includes("quarentena"))
          ? "anomaly"
          : "analyzing";

    if (submitBtn) submitBtn.disabled = true;
    if (statusEl) statusEl.textContent = `Executando: "${command}"...`;
    if (out) out.innerHTML = `<div style="color:#7dd3fc;font-weight:600;">⚡ Pi-Sentinel executando "${escapeActHtml(command)}"...</div>`;

    setState(poseStart, `Executando: ${command}`, "Agente Pi-Sentinel operando em tempo real...", {
      lock: true,
      busy: true,
      notifyDock: true,
      dockMs: 15000,
    });

    try {
      const resp = await fetch("/api/ai/execute", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ command }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data.detail || "Falha ao executar comando.");
      }

      const finalPose = data.avatar_pose || (data.ok ? "success" : "warning");
      const spoken = data.spoken_summary || data.reply || "Ação concluída.";
      setState(
        finalPose,
        data.ok ? "Ação concluída pelo Pi-Sentinel!" : "Ação concluída com alertas",
        spoken,
        { lockMs: 14000, notifyDock: true, dockMs: 10000, speak: spoken }
      );
      if (statusEl) statusEl.textContent = `Concluído em ${data.duration_ms || 0} ms ${data.ai_used ? "• via Gemini IA" : "• execução direta"}`;

      const rows = (data.results || []).map((r) => {
        const icon = r.ok ? "✅" : "⚠️";
        let extra = "";
        if (r.action === "auto_heal" && r.data && Array.isArray(r.data.steps)) {
          extra = `<div style="margin-top:6px;padding-left:10px;border-left:2px solid rgba(56,189,248,0.35);">` +
            r.data.steps.map((st) => {
              const ic = st.status === "fixed" ? "🛠️" : st.status === "ok" ? "✅" : "⚠️";
              return `<div style="font-size:12px;color:#94a3b8;margin:2px 0;">${ic} <strong>${escapeActHtml(st.item)}:</strong> ${escapeActHtml(st.detail)}</div>`;
            }).join("") + `</div>`;
        }
        if (r.action === "quarantine_ip" && r.ok && r.data && r.data.ip) {
          extra = `<div style="margin-top:6px;"><button type="button" class="sa-act-chip" onclick="window.SentinelAvatar.runCommand('liberar ${escapeJsAttr(r.data.ip)}')">✅ Desfazer / Liberar ${escapeActHtml(r.data.ip)}</button></div>`;
        }
        if (r.ai_analysis) {
          const mdHtml = typeof window.renderMarkdown === "function"
            ? window.renderMarkdown(r.ai_analysis)
            : `<div style="white-space:pre-wrap;">${escapeActHtml(r.ai_analysis)}</div>`;
          const mdlTag = r.ai_model ? `<div style="font-size:11px;color:#7dd3fc;margin-bottom:4px;">🤖 Parecer IA (${escapeActHtml(r.ai_model)})</div>` : "";
          extra += `<div style="margin-top:8px;padding:10px;border-radius:8px;background:rgba(15,23,42,0.55);border:1px solid rgba(56,189,248,0.28);font-size:12.5px;line-height:1.5;color:#e2e8f0;">${mdlTag}${mdHtml}</div>`;
        }
        return `<div class="sa-act-step"><span>${icon}</span><div style="flex:1;"><div>${escapeActHtml(r.summary)}</div>${extra}</div></div>`;
      }).join("");

      if (out) {
        out.innerHTML = rows || `<div>${escapeActHtml(data.reply || "Concluído.")}</div>`;
      }

      // Refresh live views cleanly
      if (typeof window.refreshOverview === "function") window.refreshOverview();
      if (typeof window.refreshRemediationGuide === "function") window.refreshRemediationGuide(true);
      if (window.state && window.state.view === "lan" && typeof window.loadLan === "function") window.loadLan();
      if (window.state && window.state.view === "dns" && typeof window.loadDns === "function") window.loadDns();
      if (window.state && window.state.view === "usb" && typeof window.loadUsb === "function") window.loadUsb();
      if (window.state && window.state.view === "soc" && typeof window.loadSocCenter === "function") window.loadSocCenter();
    } catch (err) {
      const msg = err && err.message ? err.message : "Erro ao executar comando.";
      setState("warning", "Ação não concluída", msg, { lockMs: 9000, notifyDock: true, dockMs: 8000, speak: msg });
      if (statusEl) statusEl.textContent = "Falha na execução.";
      if (out) out.innerHTML = `<div style="color:#fca5a5;">⚠️ ${escapeActHtml(msg)}</div>`;
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }
  }

  function openActionsHub(prefillCmd) {
    ensureActionsModal();
    const bd = document.getElementById("sa-actions-backdrop");
    const img = document.getElementById("sa-act-avatar-img");
    if (img && STATES[currentState]) img.src = STATES[currentState].img;
    if (bd) bd.classList.add("open");
    const inp = document.getElementById("sa-act-input");
    if (inp) {
      if (prefillCmd) inp.value = prefillCmd;
      setTimeout(() => inp.focus(), 80);
    }
  }

  function runAction(pose, headline, detail, opts) {
    stopDemo();
    const o = Object.assign({ lock: true, busy: true, notifyDock: true, dockMs: 14000 }, opts || {});
    setState(pose || "analyzing", headline || "Executando ação...", detail || "Pi-Sentinel em operação...", o);
  }

  function finishAction(ok, headline, detail, opts) {
    const o = Object.assign(
      { lockMs: 10000, notifyDock: true, dockMs: 8500, speak: detail || headline },
      opts || {}
    );
    const pose = o.pose || (ok ? "success" : "warning");
    setState(pose, headline || (ok ? "Concluído!" : "Atenção"), detail || "", o);
  }

  window.SentinelAvatar = {
    init() {
      preloadImages();
      mountUi();
    },
    syncFromOverview(d) {
      syncFromOverview(d, false);
    },
    onNavigate() {
      syncViewVisibility();
    },
    setSpeedtestRunning() {
      stopDemo();
      const wdOnline = !!(lastOverview && lastOverview.stark && lastOverview.stark.watchdog && lastOverview.stark.watchdog.online);
      const via = wdOnline ? "via PC Gigabit Gigabit (1 Gbps)" : "via Raspberry Pi 3 (fallback 100M)";
      setState(
        "speedtest",
        "Medindo velocidade da internet...",
        `Modo turbo ativado ${via}! Medindo latência, download e upload...`,
        { lock: true, busy: true, notifyDock: true, dockMs: 14000, speak: `Iniciando teste de velocidade ${via}.` }
      );
    },
    setSpeedtestResult(res) {
      const dl = res && res.download_mbps != null ? res.download_mbps : "--";
      const ul = res && res.upload_mbps != null ? res.upload_mbps : "--";
      const ping = res && res.ping_ms != null ? res.ping_ms : "--";
      const srv = (res && res.server) ? String(res.server).replace("Cloudflare Edge ", "") : "";
      const isGb = srv.includes("Gbps");
      const low = typeof dl === "number" && (isGb ? dl < 250 : dl < 40);
      setState(
        low ? "warning" : "success",
        low ? `Velocidade abaixo do esperado (↓ ${dl} Mbps)` : `Velocidade medida: ↓ ${dl} Mbps!`,
        `Download: ${dl} Mbps • Upload: ${ul} Mbps • Ping: ${ping} ms${srv ? " • " + srv : ""}.`,
        {
          lockMs: 16000,
          notifyDock: true,
          dockMs: 10000,
          speak: `Teste concluído! Download ${dl} megas, upload ${ul} megas, ping ${ping} milissegundos.`,
        }
      );
    },
    setSpeedtestError(msg) {
      setState(
        "anomaly",
        "Falha no teste de velocidade",
        msg || "Não consegui concluir a medição agora. Verifique a conexão WAN.",
        { lockMs: 10000, notifyDock: true, dockMs: 8000, speak: "Falha no teste de velocidade." }
      );
    },
    setCameraAnalyzing(camName) {
      stopDemo();
      setState(
        "camera",
        `Visão IA — ${camName || "Câmera"}`,
        "Capturando quadro ao vivo e inspecionando a cena com o Gemini Vision...",
        { lock: true, busy: true, notifyDock: true, dockMs: 15000, speak: `Analisando ${camName || "a câmera"} ao vivo.` }
      );
    },
    setAnalyzing(title, detail) {
      stopDemo();
      setState(
        "analyzing",
        title || "Analisando telemetria com IA...",
        detail || "Cruzando dados de LAN, DNS, Radar Wi-Fi e logs do Raspberry Pi...",
        { lock: true, busy: true, notifyDock: true, dockMs: 12000 }
      );
    },
    setAnalysisResult(ok, text, model) {
      if (!ok) {
        setState(
          "warning",
          "Falha ao consultar a IA",
          extractShortSummary(text) || "Verifique a chave de API em Configurações.",
          { lockMs: 10000, notifyDock: true, dockMs: 8000 }
        );
        return;
      }
      const short = extractShortSummary(text) || "Parecer concluído! Clique em 'Ver análise' para ler completo.";
      setState(
        "success",
        `Análise pronta (${model || "Gemini"})`,
        short,
        { lockMs: 16000, notifyDock: true, dockMs: 10000, speak: `Análise pronta. ${short}` }
      );
    },
    notifyQuarantine(ip, active) {
      stopDemo();
      if (active) {
        setState(
          "anomaly",
          `🔒 Quarentena ativada: ${ip || "IP suspeito"}`,
          "Acesso ao Pi bloqueado e aviso do Pi-Sentinel (contato com o administrador) ativo no DNS/Portal.",
          {
            lockMs: 14000,
            notifyDock: true,
            dockMs: 10000,
            speak: `Quarentena ativada para o IP ${ip || "suspeito"}. O aviso do Pi-Sentinel pedindo contato com o administrador já está ativo.`,
          }
        );
      } else {
        setState(
          "success",
          `✅ Dispositivo liberado: ${ip || "IP"}`,
          "Regras de quarentena removidas do firewall UFW e do AdGuard Home.",
          {
            lockMs: 10000,
            notifyDock: true,
            dockMs: 7000,
            speak: `Quarentena removida para o IP ${ip || "selecionado"}. Acesso restaurado.`,
          }
        );
      }
    },
    runAction,
    finishAction,
    openActionsHub,
    runCommand: runAiActionCommand,
    setState,
    reactTap,
    toggleVoice,
    toggleFullscreen,
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => window.SentinelAvatar.init());
  } else {
    window.SentinelAvatar.init();
  }
})();
