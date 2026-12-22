(function () {
  "use strict";

  const state = {
    enabled: false,
    busy: false,
    statusState: "off",
    statusText: "Выключено",
    gameVpnEnabled: false,
    gameVpnRoutes: [],
    serverCount: 0,
    servers: [],
    strategy: "general (ALT11)",
    youtubeWsMode: "ws-disorder",
    strategies: ["general (ALT11)"],
    autoSelectStrategy: true,
    autostart: false,
    proxyAntigravity: false,
    antigravityUnlock: false,
    antigravityProtect: false,
    antigravity: null,
    customDomains: [],
    themeMode: "dark",
    effectiveTheme: "dark",
    windowOpacity: 0.94,
    pendingUpdate: null,
    testerMode: "fast",
    testerRunning: false,
    testerResults: [],
    selectedStrategyResult: null,
    updating: false,
    visible: true,
    currentView: "view-main",
    settingsTab: "tab-general",
    trafficHistory: new Array(24).fill(0),
    domainEditMode: false,
  };

  const els = {};
  let telemetryTimer = null;

  function $(id) {
    return document.getElementById(id);
  }

  function cacheElements() {
    const ids = [
      "version-tag",
      "globe-btn",
      "globe-canvas",
      "globe-core-label",
      "status-pill",
      "status-dot",
      "status-text",
      "globe-hint",
      "route-zapret",
      "route-proxy",
      "route-cs2",
      "strat-chip",
      "srv-chip",
      "min-btn",
      "close-btn",
      "update-banner",
      "sub-kicker",
      "sub-input",
      "sub-paste-btn",
      "sub-reveal-btn",
      "sub-refresh-btn",
      "sub-caption",
      "tile-zapret",
      "zapret-tile-dot",
      "zapret-arc-marker",
      "tile-zapret-val",
      "tile-zapret-sub",
      "tile-proxy",
      "tile-proxy-speed",
      "tile-proxy-val",
      "tile-proxy-sub",
      "spark-line",
      "spark-area",
      "open-domains-btn",
      "domains-badge",
      "open-settings-btn",
      "strategy-select",
      "strategy-select-trigger",
      "strategy-select-label",
      "strategy-dropdown",
      "chk-autoselect",
      "yt-ws-seg",
      "yt-ws-hint",
      "tester-mode-seg",
      "tester-progress-fill",
      "tester-status",
      "tester-results",
      "tester-start-btn",
      "tester-start-icon",
      "tester-start-label",
      "tester-apply-btn",
      "proxy-view-speed",
      "proxy-view-total",
      "proxy-balance-note",
      "proxy-servers-list",
      "proxy-refresh-btn",
      "proxy-domains-btn",
      "settings-tabs",
      "chk-autostart",
      "chk-ag",
      "chk-ag-unlock",
      "chk-ag-protect",
      "ag-status-desc",
      "ag-restart-btn",
      "ag-rollback-btn",
      "tg-btn",
      "set-version-lbl",
      "set-update-btn",
      "open-logs-btn",
      "happ-status-lbl",
      "kill-happ-btn",
      "set-cs2-btn",
      "set-cs2-input",
      "set-cs2-paste-btn",
      "set-cs2-sub",
      "theme-seg",
      "opacity-seg",
      "dom-add-input",
      "dom-add-btn",
      "dom-add-status",
      "dom-list-kicker",
      "dom-edit-mode-btn",
      "dom-chips-wrap",
      "dom-raw-wrap",
      "domains-textarea",
      "dom-save-btn",
      "upd-back-btn",
      "upd-title",
      "upd-size",
      "upd-versions",
      "upd-notes",
      "upd-progress-fill",
      "upd-status",
      "upd-later-btn",
      "upd-start-btn",
      "toast-container",
    ];
    for (const id of ids) {
      els[id] = $(id);
    }
  }

  function hasApi() {
    return Boolean(window.pywebview && window.pywebview.api);
  }

  async function callApi(method, ...args) {
    if (!hasApi()) return null;
    try {
      return await window.pywebview.api[method](...args);
    } catch (err) {
      showToast("Ошибка: " + (err && err.message ? err.message : String(err)));
      return null;
    }
  }

  function showToast(message) {
    if (!message || !els["toast-container"]) return;
    const node = document.createElement("div");
    node.className = "toast";
    node.textContent = String(message);
    els["toast-container"].appendChild(node);
    setTimeout(() => {
      node.style.opacity = "0";
      node.style.transition = "opacity 180ms ease";
      setTimeout(() => node.remove(), 200);
    }, 3400);
  }

  function shortStrategy(name) {
    const s = String(name || "").trim();
    if (s.startsWith("general (") && s.endsWith(")")) {
      return s.slice("general (".length, -1).trim() || s;
    }
    return s || "Zapret";
  }

  function formatSpeed(bps) {
    const v = Math.max(0, Number(bps) || 0);
    if (v < 1024) return `${Math.round(v)} B/s`;
    if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB/s`;
    return `${(v / (1024 * 1024)).toFixed(2)} MB/s`;
  }

  function formatMegabytes(bytes) {
    const mb = Math.max(0, Number(bytes) || 0) / (1024 * 1024);
    if (mb < 100) return `${mb.toFixed(1)} МБ`;
    return `${Math.round(mb)} МБ`;
  }

  /* ==================== 60fps Orbital Globe Renderer ==================== */
  class GlobeRenderer {
    constructor(canvas) {
      this.canvas = canvas;
      this.ctx = canvas.getContext("2d");
      this.angle = 0;
      this.ringAngle = 0;
      this.curSpeed = 0.22;
      this.curGlow = 0.2;
      this.curReticle = 0;
      this.hovered = false;
      this.rafId = null;
      this.lastTs = 0;
      this.palette = { rgb: "244,244,246" };
    }

    setTheme(effectiveTheme) {
      this.palette = effectiveTheme === "light" ? { rgb: "18,18,21" } : { rgb: "244,244,246" };
    }

    start() {
      if (this.rafId !== null) return;
      this.lastTs = performance.now();
      const tick = (now) => {
        if (!state.visible) {
          this.rafId = null;
          return;
        }
        const dt = Math.min(0.05, Math.max(0.001, (now - this.lastTs) / 1000));
        this.lastTs = now;
        this.render(dt, now / 1000);
        this.rafId = requestAnimationFrame(tick);
      };
      this.rafId = requestAnimationFrame(tick);
    }

    stop() {
      if (this.rafId !== null) {
        cancelAnimationFrame(this.rafId);
        this.rafId = null;
      }
    }

    render(dt, timeSec) {
      const ctx = this.ctx;
      const w = this.canvas.width;
      const h = this.canvas.height;
      const cx = w / 2;
      const cy = h / 2;
      const r = w * 0.34;
      const rgb = this.palette.rgb;

      const isOn = state.enabled && state.statusState === "on";
      const isBusy = state.statusState === "busy" || state.busy;
      const isTun = isOn && state.gameVpnEnabled;

      const targetSpeed = isBusy ? 2.2 : isTun ? 0.85 : isOn ? 0.56 : this.hovered ? 0.34 : 0.16;
      const targetGlow = isBusy ? 0.72 : isOn ? 0.88 : this.hovered ? 0.45 : 0.22;
      const targetReticle = isTun ? 1.0 : 0.0;

      this.curSpeed += (targetSpeed - this.curSpeed) * Math.min(1, dt * 6);
      this.curGlow += (targetGlow - this.curGlow) * Math.min(1, dt * 5);
      this.curReticle += (targetReticle - this.curReticle) * Math.min(1, dt * 7);

      this.angle += dt * this.curSpeed;
      this.ringAngle += dt * (this.curSpeed * 1.45);

      ctx.clearRect(0, 0, w, h);

      // Soft ambient pulse ring
      const pulse = isOn ? Math.sin(timeSec * 2.2) * 3.5 : 0;
      const grad = ctx.createRadialGradient(cx, cy, r * 0.2, cx, cy, r * 1.42 + pulse);
      grad.addColorStop(0, `rgba(${rgb}, ${0.1 * this.curGlow})`);
      grad.addColorStop(0.6, `rgba(${rgb}, ${0.03 * this.curGlow})`);
      grad.addColorStop(1, `rgba(${rgb}, 0)`);
      ctx.fillStyle = grad;
      ctx.beginPath();
      ctx.arc(cx, cy, r * 1.45, 0, Math.PI * 2);
      ctx.fill();

      // Concentric HUD outer horizon ring
      ctx.save();
      ctx.strokeStyle = `rgba(${rgb}, ${0.12 + 0.14 * this.curGlow})`;
      ctx.lineWidth = 1.4;
      if (isBusy) {
        ctx.setLineDash([8, 8]);
        ctx.lineDashOffset = -timeSec * 36;
      }
      ctx.beginPath();
      ctx.arc(cx, cy, r * 1.24 + pulse * 0.4, 0, Math.PI * 2);
      ctx.stroke();
      ctx.restore();

      // Outer wireframe circle
      ctx.strokeStyle = `rgba(${rgb}, ${0.26 + 0.46 * this.curGlow})`;
      ctx.lineWidth = isOn ? 2.2 : 1.5;
      ctx.beginPath();
      ctx.arc(cx, cy, r, 0, Math.PI * 2);
      ctx.stroke();

      // Latitude ellipses
      for (const latFactor of [-0.54, 0, 0.54]) {
        const yOff = latFactor * r;
        const rx = Math.sqrt(Math.max(0, r * r - yOff * yOff));
        const ry = rx * 0.22;
        ctx.strokeStyle = `rgba(${rgb}, ${(latFactor === 0 ? 0.28 : 0.14) * (0.5 + this.curGlow)})`;
        ctx.lineWidth = latFactor === 0 ? 1.5 : 1.1;
        ctx.beginPath();
        ctx.ellipse(cx, cy + yOff, rx, ry, 0, 0, Math.PI * 2);
        ctx.stroke();
      }

      // Rotating meridian arcs
      for (let i = 0; i < 4; i++) {
        const phi = this.angle + (i * Math.PI) / 4;
        const tiltRx = Math.abs(Math.cos(phi)) * r;
        const frontAlpha = (0.14 + 0.28 * Math.abs(Math.sin(phi))) * (0.45 + 0.65 * this.curGlow);
        ctx.strokeStyle = `rgba(${rgb}, ${frontAlpha})`;
        ctx.lineWidth = 1.25;
        ctx.beginPath();
        ctx.ellipse(cx, cy, Math.max(2, tiltRx), r, 0, 0, Math.PI * 2);
        ctx.stroke();
      }

      // Tilted orbital ring + satellite marker
      ctx.save();
      ctx.translate(cx, cy);
      ctx.rotate(-0.42 + Math.sin(timeSec * 0.5) * 0.05);
      const orbitRx = r * 1.28;
      const orbitRy = r * 0.34;
      ctx.strokeStyle = `rgba(${rgb}, ${0.18 + 0.34 * this.curGlow})`;
      ctx.lineWidth = 1.4;
      ctx.beginPath();
      ctx.ellipse(0, 0, orbitRx, orbitRy, 0, 0, Math.PI * 2);
      ctx.stroke();

      const satX = Math.cos(this.ringAngle) * orbitRx;
      const satY = Math.sin(this.ringAngle) * orbitRy;
      ctx.fillStyle = `rgba(${rgb}, ${0.4 + 0.6 * this.curGlow})`;
      ctx.beginPath();
      ctx.arc(satX, satY, isOn ? 4.4 : 3.1, 0, Math.PI * 2);
      ctx.fill();
      ctx.restore();

      // TUN targeting reticle corners (appears smoothly in CS2 TUN mode)
      if (this.curReticle > 0.02) {
        const pad = r * 1.32;
        const len = 16;
        ctx.strokeStyle = `rgba(${rgb}, ${0.75 * this.curReticle})`;
        ctx.lineWidth = 2;
        for (const [sx, sy] of [
          [-1, -1],
          [1, -1],
          [-1, 1],
          [1, 1],
        ]) {
          const x = cx + sx * pad;
          const y = cy + sy * pad;
          ctx.beginPath();
          ctx.moveTo(x - sx * len, y);
          ctx.lineTo(x, y);
          ctx.lineTo(x, y - sy * len);
          ctx.stroke();
        }
      }
    }
  }

  let globe = null;

  /* ==================== UI Rendering Helpers ==================== */
  function navigateTo(viewId) {
    closeDropdown();
    state.currentView = viewId;
    document.querySelectorAll(".view").forEach((el) => {
      el.classList.toggle("is-active", el.id === viewId);
    });
  }

  function switchSettingsTab(tabId) {
    state.settingsTab = tabId;
    if (els["settings-tabs"]) {
      els["settings-tabs"].querySelectorAll("button").forEach((btn) => {
        btn.classList.toggle("is-selected", btn.getAttribute("data-tab") === tabId);
      });
    }
    document.querySelectorAll(".settings-tab-panel").forEach((panel) => {
      panel.classList.toggle("is-active", panel.id === tabId);
    });
  }

  function applyThemeVisual(effectiveTheme) {
    state.effectiveTheme = effectiveTheme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", state.effectiveTheme);
    if (globe) {
      globe.setTheme(state.effectiveTheme);
    }
    syncSegmented(els["theme-seg"], state.themeMode);
  }

  function syncSegmented(container, value) {
    if (!container) return;
    const strVal = String(value);
    container.querySelectorAll("button").forEach((btn) => {
      const btnVal = btn.getAttribute("data-value");
      const match =
        btnVal === strVal ||
        (!Number.isNaN(Number(btnVal)) &&
          !Number.isNaN(Number(strVal)) &&
          Math.abs(Number(btnVal) - Number(strVal)) < 0.015);
      btn.classList.toggle("is-selected", match);
    });
  }

  function updatePastePillVisibility() {
    const empty = !els["sub-input"].value.trim();
    els["sub-paste-btn"].classList.toggle("is-hidden", !empty);
  }

  function renderStrategyDropdown() {
    const menu = els["strategy-dropdown"];
    menu.textContent = "";
    const list = state.strategies.length ? state.strategies : [state.strategy];
    for (const name of list) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "select-option" + (name === state.strategy ? " is-selected" : "");
      btn.textContent = name;
      btn.addEventListener("click", async () => {
        closeDropdown();
        state.strategy = name;
        syncStatusUI();
        await callApi("set_strategy", name);
      });
      menu.appendChild(btn);
    }
    els["strategy-select-label"].textContent = state.strategy;
  }

  function closeDropdown() {
    if (els["strategy-select"]) {
      els["strategy-select"].classList.remove("is-open");
    }
  }

  function renderProxyServers() {
    const box = els["proxy-servers-list"];
    box.textContent = "";

    const list = Array.isArray(state.servers) ? state.servers : [];
    if (!list.length) {
      els["proxy-balance-note"].textContent = "НЕ ЗАДАНО";
      const empty = document.createElement("div");
      empty.className = "dom-empty";
      empty.textContent =
        "Серверы не загружены. Добавьте подписку на главном экране и нажмите обновить.";
      box.appendChild(empty);
      return;
    }

    els["proxy-balance-note"].textContent =
      list.length > 1 ? "АВТОПЕРЕКЛЮЧЕНИЕ" : "1 УЗЕЛ";

    for (const srv of list) {
      const row = document.createElement("div");
      row.className = "server-item";

      const left = document.createElement("div");
      left.className = "server-item-left";

      const idxSpan = document.createElement("span");
      idxSpan.className = "server-idx mono";
      idxSpan.textContent = String(srv.index || "").padStart(2, "0");

      const nameSpan = document.createElement("span");
      nameSpan.className = "server-name";
      nameSpan.textContent = srv.name || "Server";

      left.appendChild(idxSpan);
      left.appendChild(nameSpan);

      const chips = document.createElement("div");
      chips.className = "server-chips";

      for (const chipText of [srv.transport, srv.security, `:${srv.port || 443}`]) {
        if (!chipText || chipText === "NONE") continue;
        const ch = document.createElement("span");
        ch.className = "server-meta-chip";
        ch.textContent = chipText;
        chips.appendChild(ch);
      }

      row.appendChild(left);
      row.appendChild(chips);
      box.appendChild(row);
    }
  }

  function updateSparkline(bps, sessionBytes) {
    state.trafficHistory.push(Math.max(0, Number(bps) || 0));
    if (state.trafficHistory.length > 24) {
      state.trafficHistory.shift();
    }

    const peak = Math.max(8192, ...state.trafficHistory);
    const width = 140;
    const height = 38;
    const topPad = 4;
    const botPad = 3;
    const usableH = height - topPad - botPad;
    const count = state.trafficHistory.length;

    const coords = state.trafficHistory.map((val, idx) => {
      const x = (idx / Math.max(1, count - 1)) * width;
      const norm = Math.min(1, val / peak);
      const y = height - botPad - norm * usableH;
      return [x.toFixed(1), y.toFixed(1)];
    });

    const pts = coords.map((p) => p.join(",")).join(" ");
    els["spark-line"].setAttribute("points", pts);
    els["spark-area"].setAttribute(
      "d",
      `M0,${height} L${coords.map((p) => `${p[0]},${p[1]}`).join(" L")} L${width},${height} Z`
    );

    const speedTxt = formatSpeed(bps);
    const totalTxt = formatMegabytes(sessionBytes);
    els["tile-proxy-speed"].textContent = speedTxt;
    els["tile-proxy-val"].textContent = totalTxt;
    els["proxy-view-speed"].textContent = speedTxt;
    els["proxy-view-total"].textContent = totalTxt;

    if (!state.enabled) {
      els["tile-proxy-sub"].textContent =
        state.serverCount > 0 ? `${state.serverCount} серв. · серверы и статистика` : "Серверы не добавлены";
    } else if (state.serverCount === 0) {
      els["tile-proxy-sub"].textContent = "Прокси не настроен";
    } else {
      els["tile-proxy-sub"].textContent = `За сессию · ${state.serverCount} серв.`;
    }
  }

  function setTesterStartButtonState(running, disabled) {
    const icon = els["tester-start-icon"];
    const lbl = els["tester-start-label"];
    els["tester-start-btn"].disabled = Boolean(disabled);
    if (running) {
      icon.innerHTML = '<rect x="3.5" y="3.5" width="9" height="9" rx="1.4" fill="currentColor"/>';
      lbl.textContent = "Стоп";
    } else {
      icon.innerHTML = '<path d="M5 3.2L12.5 8 5 12.8V3.2Z" fill="currentColor"/>';
      lbl.textContent = "Запустить";
    }
  }

  function syncStatusUI() {
    const isOn = state.enabled && state.statusState === "on";
    const isBusy = state.statusState === "busy" || state.busy;
    const isTun = isOn && state.gameVpnEnabled;

    // Globe core label & hints
    els["globe-btn"].disabled = Boolean(isBusy);
    els["globe-core-label"].textContent = isBusy ? "SYNC" : isTun ? "TUN" : isOn ? "ON" : "OFF";
    els["globe-hint"].textContent = isBusy
      ? "Применение конфигурации..."
      : isOn
      ? "Нажмите на сферу, чтобы выключить"
      : "Нажмите на сферу, чтобы включить";

    els["status-pill"].classList.toggle("is-on", isOn);
    els["status-pill"].classList.toggle("is-busy", Boolean(isBusy && !isOn));
    els["status-pill"].classList.toggle("is-active", isOn);
    els["status-text"].textContent = state.statusText || (isOn ? "Работает" : "Выключено");

    // Route indicators
    els["route-zapret"].classList.toggle("is-live", isOn);
    els["route-proxy"].classList.toggle("is-live", isOn && state.serverCount > 0);
    els["route-cs2"].classList.toggle("is-live", isTun);

    // Header chips & Bento tiles
    const shortStrat = shortStrategy(state.strategy);
    els["strat-chip"].textContent = shortStrat;
    els["srv-chip"].textContent = `${state.serverCount} СЕРВ.`;
    els["tile-zapret-val"].textContent = shortStrat;
    els["zapret-tile-dot"].classList.toggle("is-on", isOn);
    els["tile-zapret-sub"].textContent = isOn ? "Обход активен · настроить" : "Стратегия и подбор";

    if (els["zapret-arc-marker"]) {
      els["zapret-arc-marker"].setAttribute("cx", isOn ? "90" : "60");
      els["zapret-arc-marker"].setAttribute("cy", isOn ? "18" : "13");
    }

    // Subscription card cleaner kicker & caption
    if (state.serverCount > 0) {
      els["sub-kicker"].textContent = `ПОДПИСКА · ${state.serverCount} СЕРВ.`;
      els["sub-caption"].textContent = "Автопереключение серверов активно";
    } else if (els["sub-input"].value.trim()) {
      els["sub-kicker"].textContent = "ПОДПИСКА";
      els["sub-caption"].textContent = "Нажмите Обновить или сферу, чтобы загрузить серверы";
    } else {
      els["sub-kicker"].textContent = "ПОДПИСКА";
      els["sub-caption"].textContent = "Добавьте ссылку 3x-ui / vless:// — или заработает только Zapret";
    }

    // CS2 controls (Settings -> CS2 / VPN)
    const cs2Btn = els["set-cs2-btn"];
    cs2Btn.textContent = state.gameVpnEnabled ? "CS2: ВКЛ" : "CS2: ВЫКЛ";
    cs2Btn.classList.toggle("is-on", state.gameVpnEnabled);
    cs2Btn.disabled = Boolean(isBusy);

    let cs2Sub = "Пусто = весь TUN, или вставьте connect IP:port";
    if (state.gameVpnEnabled) {
      if (state.gameVpnRoutes.length > 0) {
        const preview = state.gameVpnRoutes.slice(0, 2).join(", ");
        const extra = state.gameVpnRoutes.length > 2 ? ` (+${state.gameVpnRoutes.length - 2})` : "";
        cs2Sub = `TUN: ${preview}${extra} (FACEIT AC напрямую)`;
      } else {
        cs2Sub = "TUN активен · весь игровой трафик (UDP/TCP)";
      }
    }
    els["set-cs2-sub"].textContent = cs2Sub;

    // Domains count badge
    const domCnt = state.customDomains.length;
    els["domains-badge"].textContent = String(domCnt);
    els["domains-badge"].classList.toggle("is-hidden", domCnt === 0);

    // Strategy select label
    els["strategy-select-label"].textContent = state.strategy;

    // Update banner & settings button
    if (state.pendingUpdate) {
      els["update-banner"].textContent = `Доступно обновление v${state.pendingUpdate.version} — Нажмите, чтобы обновить`;
      els["update-banner"].classList.remove("is-hidden");
      els["set-update-btn"].textContent = `Обновить до v${state.pendingUpdate.version}`;
    } else {
      els["update-banner"].classList.add("is-hidden");
      els["set-update-btn"].textContent = "Проверить обновления";
    }
  }

  function syncHappStatusUI(happObj) {
    if (!els["happ-status-lbl"]) return;
    const isRunning = Boolean(happObj && happObj.running);
    els["happ-status-lbl"].textContent = isRunning ? "Службы Happ · активен" : "Службы Happ · выкл.";
  }

  function hydrateInitialState(data) {
    if (!data) return;
    state.enabled = Boolean(data.enabled);
    state.statusState = data.status_state || "off";
    state.statusText = data.status_text || "Выключено";
    state.gameVpnEnabled = Boolean(data.game_vpn_enabled);
    state.gameVpnRoutes = Array.isArray(data.game_vpn_routes) ? data.game_vpn_routes : [];
    state.serverCount = Number(data.server_count) || 0;
    state.servers = Array.isArray(data.servers) ? data.servers : [];
    state.strategy = data.strategy || "general (ALT11)";
    state.youtubeWsMode = data.youtube_ws_mode || "ws-disorder";
    state.strategies = Array.isArray(data.strategies) && data.strategies.length ? data.strategies : [state.strategy];
    state.autoSelectStrategy = Boolean(data.auto_select_strategy);
    state.autostart = Boolean(data.autostart);
    state.proxyAntigravity = Boolean(data.proxy_antigravity);
    state.antigravityUnlock = Boolean(data.antigravity_unlock);
    state.antigravityProtect = Boolean(data.antigravity_protect);
    state.antigravity = data.antigravity && typeof data.antigravity === "object" ? data.antigravity : null;
    state.customDomains = Array.isArray(data.custom_domains) ? data.custom_domains : [];
    state.themeMode = data.theme_mode || "dark";
    state.windowOpacity = Number(data.window_opacity) || 0.94;
    state.pendingUpdate = data.pending_update || null;

    if (data.version) {
      els["version-tag"].textContent = `v${data.version}`;
      els["set-version-lbl"].textContent = `Версия v${data.version}`;
    }

    els["sub-input"].value = data.subscription_url || "";
    updatePastePillVisibility();

    els["set-cs2-input"].value = data.game_vpn_targets || "";
    els["chk-autostart"].checked = state.autostart;
    els["chk-ag"].checked = state.proxyAntigravity;
    els["chk-ag-unlock"].checked = state.antigravityUnlock;
    els["chk-ag-protect"].checked = state.antigravityProtect;
    els["chk-autoselect"].checked = state.autoSelectStrategy;
    renderAntigravityStatus();

    applyThemeVisual(data.effective_theme || "dark");
    syncSegmented(els["opacity-seg"], state.windowOpacity);
    syncSegmented(els["yt-ws-seg"], state.youtubeWsMode);
    renderStrategyDropdown();
    renderProxyServers();
    renderDomainChips();
    setDomainEditMode(false);
    syncStatusUI();
    syncHappStatusUI(data.happ);
    updateSparkline(0, 0);

    if (state.pendingUpdate) {
      populateUpdateView(state.pendingUpdate);
    }
  }

  function populateUpdateView(rel) {
    if (!rel) return;
    state.pendingUpdate = rel;
    els["upd-title"].textContent = `Доступна v${rel.version}`;
    els["upd-size"].textContent = rel.size_bytes ? `${(rel.size_bytes / (1024 * 1024)).toFixed(1)} МБ` : "";
    els["upd-versions"].textContent = `Установлена: v${els["version-tag"].textContent.replace(/^v/, "")}  ->  Новая: v${rel.version}`;
    els["upd-notes"].textContent = rel.notes || "Улучшения интерфейса, маршрутизации и стабильности.";
    els["upd-progress-fill"].style.width = "0%";
    els["upd-status"].textContent = "Все настройки, подписка и домены сохранятся.";
    els["upd-start-btn"].disabled = false;
    els["upd-start-btn"].textContent = "Обновить";
    els["upd-later-btn"].disabled = false;
    els["upd-later-btn"].textContent = "Позже";
    syncStatusUI();
  }

  /* ==================== Custom Domains ==================== */
  function syncDomainsTextarea() {
    els["domains-textarea"].value =
      state.customDomains.join("\n") + (state.customDomains.length ? "\n" : "");
  }

  function setDomainEditMode(isRaw) {
    state.domainEditMode = Boolean(isRaw);
    els["dom-edit-mode-btn"].classList.toggle("is-active", state.domainEditMode);
    els["dom-edit-mode-btn"].textContent = state.domainEditMode ? "Список" : "Текст";
    els["dom-chips-wrap"].classList.toggle("is-hidden", state.domainEditMode);
    els["dom-raw-wrap"].classList.toggle("is-hidden", !state.domainEditMode);
    if (state.domainEditMode) {
      syncDomainsTextarea();
      els["domains-textarea"].focus();
    }
  }

  function renderDomainChips() {
    const wrap = els["dom-chips-wrap"];
    wrap.textContent = "";
    const list = Array.isArray(state.customDomains) ? state.customDomains : [];
    els["dom-list-kicker"].textContent = `ВАШ СПИСОК (${list.length})`;
    syncDomainsTextarea();

    if (!list.length) {
      const empty = document.createElement("div");
      empty.className = "dom-empty";
      empty.textContent = "Пока пусто. Введите сервис сверху или добавьте списком через «Текст».";
      wrap.appendChild(empty);
      return;
    }

    const svgNs = "http://www.w3.org/2000/svg";
    for (const dom of list) {
      const chip = document.createElement("span");
      chip.className = "dom-chip";

      const label = document.createElement("span");
      label.className = "dom-chip-label mono";
      label.textContent = dom;
      label.title = dom;

      const rmBtn = document.createElement("button");
      rmBtn.type = "button";
      rmBtn.className = "dom-chip-remove";
      rmBtn.title = `Удалить ${dom}`;
      rmBtn.setAttribute("aria-label", `Удалить ${dom}`);

      const svg = document.createElementNS(svgNs, "svg");
      svg.setAttribute("viewBox", "0 0 12 12");
      svg.setAttribute("width", "10");
      svg.setAttribute("height", "10");
      svg.setAttribute("aria-hidden", "true");
      const path = document.createElementNS(svgNs, "path");
      path.setAttribute("d", "M3 3l6 6M9 3L3 9");
      path.setAttribute("fill", "none");
      path.setAttribute("stroke", "currentColor");
      path.setAttribute("stroke-width", "1.6");
      path.setAttribute("stroke-linecap", "round");
      svg.appendChild(path);
      rmBtn.appendChild(svg);

      rmBtn.addEventListener("click", async () => {
        rmBtn.disabled = true;
        const res = await callApi("remove_custom_domain", dom);
        if (res && res.ok) {
          state.customDomains = res.domains || [];
          renderDomainChips();
          syncStatusUI();
          els["dom-add-status"].textContent = `Удалён: ${dom}`;
        } else {
          rmBtn.disabled = false;
          if (res && res.error) showToast(res.error);
        }
      });

      chip.appendChild(label);
      chip.appendChild(rmBtn);
      wrap.appendChild(chip);
    }
  }

  /* ==================== Strategy Tester ==================== */
  function renderTesterResults() {
    const box = els["tester-results"];
    box.textContent = "";
    if (!state.testerResults.length) {
      const empty = document.createElement("div");
      empty.className = "dom-empty";
      empty.textContent = state.testerRunning ? "Идёт проверка..." : "Результаты появятся здесь во время проверки";
      box.appendChild(empty);
      return;
    }

    state.testerResults.forEach((res, idx) => {
      const row = document.createElement("button");
      row.type = "button";
      row.className = "tester-row" + (res.strategy === state.selectedStrategyResult ? " is-selected" : "");

      let badgeLabel = "FAIL";
      let badgeClass = "tester-badge";
      let infoText = `${res.strategy} · ошибка запуска`;

      if (!res.start_error) {
        if (idx === 0 && res.yt_passed === res.yt_total && res.dc_passed === res.dc_total) {
          badgeLabel = "BEST";
          badgeClass = "tester-badge is-best";
        } else if (res.yt_passed > 0 && res.dc_passed > 0) {
          badgeLabel = "OK";
          badgeClass = "tester-badge is-ok";
        } else if (res.passed > 0) {
          badgeLabel = "PART";
          badgeClass = "tester-badge";
        }
        infoText = `${res.strategy} · YT ${res.yt_passed}/${res.yt_total} · DC ${res.dc_passed}/${res.dc_total}`;
      }

      const mainWrap = document.createElement("span");
      mainWrap.className = "tester-row-main";

      const badgeSpan = document.createElement("span");
      badgeSpan.className = badgeClass;
      badgeSpan.textContent = badgeLabel;

      const textSpan = document.createElement("span");
      textSpan.className = "tester-row-name";
      textSpan.textContent = infoText;

      mainWrap.appendChild(badgeSpan);
      mainWrap.appendChild(textSpan);

      const latSpan = document.createElement("span");
      latSpan.className = "tester-row-lat";
      latSpan.textContent = !res.start_error && res.avg_latency_ms < 9000 ? `${Math.round(res.avg_latency_ms)} ms` : "—";

      row.appendChild(mainWrap);
      row.appendChild(latSpan);
      row.addEventListener("click", () => {
        state.selectedStrategyResult = res.strategy;
        els["tester-apply-btn"].disabled = state.testerRunning || Boolean(res.start_error);
        renderTesterResults();
      });
      box.appendChild(row);
    });
  }

  function renderAntigravityStatus() {
    const desc = els["ag-status-desc"];
    if (!desc) return;
    const ag = state.antigravity;
    if (!ag || typeof ag !== "object") {
      desc.textContent = "Разблокировка входа и защита от ошибки 400 для Antigravity IDE.";
      return;
    }
    const summary = String(ag.summary || ag.patch_summary || "").trim();
    const warning = String(ag.warning || "").trim();
    let text = summary || "Разблокировка и защита выключены";
    if (warning) text += ` · Внимание: ${warning}`;
    desc.textContent = text;
  }

  /* ==================== Telemetry Polling ==================== */
  function startTelemetryLoop() {
    if (telemetryTimer !== null) return;
    telemetryTimer = setInterval(async () => {
      if (!state.visible || !hasApi()) return;
      const snap = await callApi("get_telemetry");
      if (!snap) return;
      updateSparkline(snap.proxy_bps || 0, snap.proxy_session_bytes || 0);
      if (snap.antigravity && typeof snap.antigravity === "object") {
        state.antigravity = snap.antigravity;
        renderAntigravityStatus();
      }
      if (snap.enabled !== state.enabled || snap.status_text !== state.statusText) {
        state.enabled = Boolean(snap.enabled);
        state.statusState = snap.status_state || "off";
        state.statusText = snap.status_text || state.statusText;
        state.gameVpnEnabled = Boolean(snap.game_vpn_enabled);
        state.serverCount = Number(snap.server_count) || 0;
        syncStatusUI();
      }
    }, 1000);
  }

  /* ==================== Event Bindings ==================== */
  function bindEvents() {
    // Globe toggle button
    els["globe-btn"].addEventListener("mouseenter", () => {
      if (globe) globe.hovered = true;
    });
    els["globe-btn"].addEventListener("mouseleave", () => {
      if (globe) globe.hovered = false;
    });
    els["globe-btn"].addEventListener("click", async () => {
      if (state.busy) return;
      state.busy = true;
      syncStatusUI();
      const res = await callApi("toggle_power", els["sub-input"].value.trim(), state.strategy);
      if (res && res.ok === false) {
        state.busy = false;
        syncStatusUI();
        if (res.error) showToast(res.error);
      }
    });

    // Window controls
    els["min-btn"].addEventListener("click", () => callApi("minimize_window"));
    els["close-btn"].addEventListener("click", () => callApi("hide_to_tray"));

    // Navigation & back buttons
    function openDomainsView() {
      renderDomainChips();
      setDomainEditMode(false);
      els["dom-add-status"].textContent =
        "Введите сервис или сайт — связанные домены добавятся и сохранятся сразу.";
      navigateTo("view-domains");
      setTimeout(() => els["dom-add-input"].focus(), 60);
    }

    els["open-settings-btn"].addEventListener("click", () => {
      navigateTo("view-settings");
      callApi("get_happ_status").then((res) => {
        if (res && res.ok) syncHappStatusUI(res);
      });
    });
    els["open-domains-btn"].addEventListener("click", openDomainsView);
    els["tile-zapret"].addEventListener("click", () => navigateTo("view-zapret"));
    els["tile-proxy"].addEventListener("click", () => {
      renderProxyServers();
      navigateTo("view-proxy");
    });
    els["proxy-domains-btn"].addEventListener("click", openDomainsView);
    els["update-banner"].addEventListener("click", () => {
      if (state.pendingUpdate) populateUpdateView(state.pendingUpdate);
      navigateTo("view-update");
    });

    document.querySelectorAll("[data-back]").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (btn.id === "upd-later-btn" && state.updating) {
          callApi("cancel_update_download");
          state.updating = false;
        }
        navigateTo(btn.getAttribute("data-back"));
      });
    });

    // Settings tabs
    els["settings-tabs"].querySelectorAll("button").forEach((btn) => {
      btn.addEventListener("click", () => switchSettingsTab(btn.getAttribute("data-tab")));
    });

    // Subscription controls
    els["sub-input"].addEventListener("input", updatePastePillVisibility);
    els["sub-input"].addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        ev.preventDefault();
        els["sub-refresh-btn"].click();
      }
    });
    els["sub-reveal-btn"].addEventListener("click", () => {
      const hidden = els["sub-input"].type === "password";
      els["sub-input"].type = hidden ? "text" : "password";
      els["sub-reveal-btn"].classList.toggle("is-toggled", hidden);
    });
    els["sub-paste-btn"].addEventListener("click", async () => {
      els["sub-refresh-btn"].disabled = true;
      els["sub-caption"].textContent = "Чтение буфера и загрузка подписки...";
      const res = await callApi("paste_and_refresh_subscription");
      if (!res || !res.ok) {
        els["sub-refresh-btn"].disabled = false;
        syncStatusUI();
        if (res && res.error) showToast(res.error);
      } else if (res.text) {
        els["sub-input"].value = res.text;
        updatePastePillVisibility();
      }
    });

    async function triggerSubRefresh() {
      els["sub-refresh-btn"].disabled = true;
      els["proxy-refresh-btn"].disabled = true;
      els["sub-caption"].textContent = "Загрузка подписки...";
      const res = await callApi("refresh_subscription", els["sub-input"].value.trim());
      if (res && res.ok === false) {
        els["sub-refresh-btn"].disabled = false;
        els["proxy-refresh-btn"].disabled = false;
        syncStatusUI();
        if (res.error) showToast(res.error);
      }
    }
    els["sub-refresh-btn"].addEventListener("click", triggerSubRefresh);
    els["proxy-refresh-btn"].addEventListener("click", triggerSubRefresh);

    // CS2 controls in Settings
    els["set-cs2-paste-btn"].addEventListener("click", async () => {
      const clip = await callApi("get_clipboard");
      if (clip) {
        els["set-cs2-input"].value = clip;
        showToast("Адрес сервера вставлен");
      }
    });

    els["set-cs2-btn"].addEventListener("click", async () => {
      if (state.busy) return;
      state.busy = true;
      syncStatusUI();
      const targetText = els["set-cs2-input"].value.trim();
      const res = await callApi("toggle_game_vpn", targetText, els["sub-input"].value.trim());
      if (res && res.ok === false) {
        state.busy = false;
        syncStatusUI();
        if (res.error) showToast(res.error);
      }
    });

    // Settings controls
    els["theme-seg"].querySelectorAll("button").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const mode = btn.getAttribute("data-value");
        const res = await callApi("set_theme_mode", mode);
        if (res && res.ok) {
          state.themeMode = res.theme_mode;
          applyThemeVisual(res.effective_theme);
        }
      });
    });

    els["opacity-seg"].querySelectorAll("button").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const val = Number(btn.getAttribute("data-value"));
        const res = await callApi("set_window_opacity", val);
        if (res && res.ok) {
          state.windowOpacity = res.opacity;
          syncSegmented(els["opacity-seg"], state.windowOpacity);
        }
      });
    });

    els["chk-autostart"].addEventListener("change", async (e) => {
      const want = e.target.checked;
      const res = await callApi("set_autostart", want);
      if (!res || !res.ok) {
        e.target.checked = !want;
        if (res && res.error) showToast(res.error);
      } else {
        state.autostart = want;
      }
    });

    els["chk-ag"].addEventListener("change", async (e) => {
      const want = e.target.checked;
      const res = await callApi("set_proxy_antigravity", want);
      if (!res || !res.ok) {
        e.target.checked = !want;
        if (res && res.error) showToast(res.error);
      } else {
        state.proxyAntigravity = want;
        if (want) {
          showToast("Antigravity включён. Если IDE уже открыта — перезапустите её один раз.");
        }
      }
    });

    els["chk-ag-unlock"].addEventListener("change", async (e) => {
      const want = e.target.checked;
      const res = await callApi("set_antigravity_unlock", want);
      if (!res || !res.ok) {
        e.target.checked = !want;
        if (res && res.error) showToast(res.error);
      } else {
        state.antigravityUnlock = want;
        if (want) {
          showToast("Разблокировка Antigravity включена: патч применится автоматически.");
        }
      }
    });

    els["chk-ag-protect"].addEventListener("change", async (e) => {
      const want = e.target.checked;
      const res = await callApi("set_antigravity_protect", want);
      if (!res || !res.ok) {
        e.target.checked = !want;
        if (res && res.error) showToast(res.error);
      } else {
        state.antigravityProtect = want;
        if (want) {
          showToast("Защита от ошибки 400 Antigravity включена.");
        }
      }
    });

    els["ag-restart-btn"].addEventListener("click", async () => {
      els["ag-restart-btn"].disabled = true;
      const res = await callApi("restart_antigravity");
      els["ag-restart-btn"].disabled = false;
      if (!res || !res.ok) {
        if (res && res.error) showToast(res.error);
      } else {
        showToast("Antigravity перезапущена.");
      }
    });

    els["ag-rollback-btn"].addEventListener("click", async () => {
      els["ag-rollback-btn"].disabled = true;
      const res = await callApi("revert_antigravity_patch");
      els["ag-rollback-btn"].disabled = false;
      if (!res || !res.ok) {
        if (res && res.error) showToast(res.error);
        return;
      }
      state.antigravityUnlock = false;
      els["chk-ag-unlock"].checked = false;
      showToast((res && res.summary) || "Патч Antigravity откачен.");
    });

    els["chk-autoselect"].addEventListener("change", async (e) => {
      const want = e.target.checked;
      const res = await callApi("set_auto_select_strategy", want);
      if (!res || !res.ok) {
        e.target.checked = !want;
      } else {
        state.autoSelectStrategy = want;
      }
    });

    els["yt-ws-seg"].querySelectorAll("button").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const mode = btn.getAttribute("data-value");
        const prev = state.youtubeWsMode;
        syncSegmented(els["yt-ws-seg"], mode);
        const res = await callApi("set_youtube_ws_mode", mode);
        if (res && res.ok) {
          state.youtubeWsMode = res.youtube_ws_mode || mode;
          syncSegmented(els["yt-ws-seg"], state.youtubeWsMode);
          showToast(`Режим видео YouTube: ${btn.textContent.trim()}`);
        } else {
          syncSegmented(els["yt-ws-seg"], prev);
          if (res && res.error) showToast(res.error);
        }
      });
    });

    els["tg-btn"].addEventListener("click", async () => {
      const res = await callApi("connect_telegram");
      if (res && !res.ok && res.error) showToast(res.error);
    });

    els["open-logs-btn"].addEventListener("click", () => callApi("open_logs_folder"));

    els["kill-happ-btn"].addEventListener("click", async () => {
      els["kill-happ-btn"].disabled = true;
      els["kill-happ-btn"].textContent = "Остановка...";
      const res = await callApi("kill_happ");
      els["kill-happ-btn"].disabled = false;
      els["kill-happ-btn"].textContent = "Остановить Happ";
      if (!res || !res.ok) {
        if (res && res.error) showToast(res.error);
        return;
      }
      if (res.happ) syncHappStatusUI(res.happ);
      const stopped = []
        .concat(Array.isArray(res.stopped_services) ? res.stopped_services : [])
        .concat(Array.isArray(res.killed_processes) ? res.killed_processes : []);
      if (stopped.length > 0) {
        showToast(`Happ остановлен: ${stopped.join(", ")}`);
      } else {
        showToast("Службы и процессы Happ не запущены.");
      }
    });

    els["set-update-btn"].addEventListener("click", async () => {
      if (state.pendingUpdate) {
        populateUpdateView(state.pendingUpdate);
        navigateTo("view-update");
        return;
      }
      els["set-update-btn"].disabled = true;
      els["set-update-btn"].textContent = "Проверка...";
      await callApi("check_updates_manual");
    });

    // Custom strategy dropdown in Zapret view
    els["strategy-select-trigger"].addEventListener("click", (ev) => {
      ev.stopPropagation();
      els["strategy-select"].classList.toggle("is-open");
    });
    document.addEventListener("click", (ev) => {
      if (!els["strategy-select"].contains(ev.target)) {
        closeDropdown();
      }
    });

    // Domains view (1-click service add + removable pills + optional raw text mode)
    async function handleOneClickAddDomain() {
      const query = els["dom-add-input"].value.trim();
      if (!query) {
        els["dom-add-status"].textContent = "Введите сервис (notion, figma) или адрес сайта.";
        els["dom-add-input"].focus();
        return;
      }
      els["dom-add-btn"].disabled = true;
      els["dom-add-input"].disabled = true;
      els["dom-add-status"].textContent = "Поиск доменов и сохранение...";
      const res = await callApi("add_service_domains", query);
      els["dom-add-btn"].disabled = false;
      els["dom-add-input"].disabled = false;

      if (!res || !res.ok) {
        els["dom-add-status"].textContent = (res && res.error) || "Не удалось добавить домены.";
        if (res && res.error) showToast(res.error);
        return;
      }

      if (Array.isArray(res.domains)) {
        state.customDomains = res.domains;
      }
      renderDomainChips();
      syncStatusUI();
      els["dom-add-input"].value = "";

      const added = Array.isArray(res.added) ? res.added : [];
      const already = Array.isArray(res.already_present) ? res.already_present : [];
      if (added.length > 0) {
        const preview = added.slice(0, 3).join(", ") + (added.length > 3 ? ` +${added.length - 3}` : "");
        els["dom-add-status"].textContent = `Добавлено (${added.length}): ${preview}`;
        showToast(`Добавлено доменов: ${added.length}`);
      } else if (already.length > 0) {
        const preview = already.slice(0, 3).join(", ");
        els["dom-add-status"].textContent = `Уже настроено и активно (${already.length}): ${preview}`;
      } else if (res.warning) {
        els["dom-add-status"].textContent = res.warning;
      } else {
        els["dom-add-status"].textContent =
          "Новых доменов не найдено. Укажите точный адрес (site.com) или нажмите «Текст».";
      }
    }

    els["dom-add-input"].addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        ev.preventDefault();
        handleOneClickAddDomain();
      }
    });
    els["dom-add-btn"].addEventListener("click", handleOneClickAddDomain);

    els["dom-edit-mode-btn"].addEventListener("click", () => {
      setDomainEditMode(!state.domainEditMode);
    });

    els["dom-save-btn"].addEventListener("click", async () => {
      const lines = els["domains-textarea"].value
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await callApi("save_custom_domains", lines);
      if (res && res.ok) {
        state.customDomains = res.domains || [];
        renderDomainChips();
        setDomainEditMode(false);
        syncStatusUI();
        els["dom-add-status"].textContent = `Список сохранён (${state.customDomains.length} шт.).`;
        showToast(`Домены обновлены (${state.customDomains.length} шт.)`);
      } else if (res && res.error) {
        showToast(res.error);
      }
    });

    // Strategy tester controls
    els["tester-mode-seg"].querySelectorAll("button").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (state.testerRunning) return;
        state.testerMode = btn.getAttribute("data-value");
        syncSegmented(els["tester-mode-seg"], state.testerMode);
      });
    });

    els["tester-start-btn"].addEventListener("click", async () => {
      if (state.testerRunning) {
        setTesterStartButtonState(true, true);
        els["tester-status"].textContent = "Остановка проверки...";
        await callApi("stop_benchmark");
        return;
      }
      state.testerRunning = true;
      state.testerResults = [];
      state.selectedStrategyResult = null;
      els["tester-progress-fill"].style.width = "2%";
      els["tester-status"].textContent = "Запуск проверки стратегий...";
      els["tester-apply-btn"].disabled = true;
      setTesterStartButtonState(true, false);
      renderTesterResults();

      const res = await callApi("start_benchmark", state.testerMode);
      if (res && res.ok === false) {
        state.testerRunning = false;
        setTesterStartButtonState(false, false);
        els["tester-status"].textContent = res.error || "Ошибка запуска";
        if (res.error) showToast(res.error);
      }
    });

    els["tester-apply-btn"].addEventListener("click", async () => {
      if (!state.selectedStrategyResult || state.testerRunning) return;
      const chosen = state.selectedStrategyResult;
      const res = await callApi("set_strategy", chosen);
      if (res && res.ok) {
        state.strategy = chosen;
        renderStrategyDropdown();
        syncStatusUI();
        showToast(`Выбрана стратегия: ${chosen}`);
      }
    });

    // Updater view
    els["upd-start-btn"].addEventListener("click", async () => {
      if (state.updating) return;
      state.updating = true;
      els["upd-start-btn"].disabled = true;
      els["upd-start-btn"].textContent = "Загрузка...";
      els["upd-later-btn"].textContent = "Отмена";
      els["upd-back-btn"].disabled = true;
      els["upd-status"].textContent = "Подключение к GitHub Releases...";
      await callApi("start_update_download");
    });

    // Keyboard ergonomics
    document.addEventListener("keydown", (ev) => {
      if (ev.key !== "Escape") return;
      if (els["strategy-select"].classList.contains("is-open")) {
        closeDropdown();
        return;
      }
      if (state.currentView !== "view-main") {
        navigateTo("view-main");
      }
    });
  }

  /* ==================== Python -> JS Event Bridge ==================== */
  window.__ergoEvent = function (evt) {
    if (!evt || !evt.type) return;
    switch (evt.type) {
      case "status": {
        state.statusState = evt.state || "off";
        state.statusText = evt.text || "";
        if (typeof evt.enabled === "boolean") state.enabled = evt.enabled;
        if (typeof evt.busy === "boolean") state.busy = evt.busy;
        if (typeof evt.game_vpn_enabled === "boolean") state.gameVpnEnabled = evt.game_vpn_enabled;
        if (Array.isArray(evt.game_vpn_routes)) state.gameVpnRoutes = evt.game_vpn_routes;
        if (evt.strategy) {
          state.strategy = evt.strategy;
          renderStrategyDropdown();
        }
        if (typeof evt.server_count === "number") state.serverCount = evt.server_count;
        if (Array.isArray(evt.servers)) {
          state.servers = evt.servers;
          renderProxyServers();
        }
        syncStatusUI();
        break;
      }
      case "initialized": {
        if (Array.isArray(evt.strategies) && evt.strategies.length) {
          state.strategies = evt.strategies;
        }
        if (evt.strategy) state.strategy = evt.strategy;
        renderStrategyDropdown();
        syncStatusUI();
        break;
      }
      case "subscription_refreshed": {
        els["sub-refresh-btn"].disabled = false;
        els["proxy-refresh-btn"].disabled = false;
        if (evt.error) {
          els["sub-caption"].textContent = `Ошибка: ${evt.error}`;
          showToast(evt.error);
        } else {
          state.serverCount = Number(evt.count) || 0;
          if (Array.isArray(evt.servers)) {
            state.servers = evt.servers;
            renderProxyServers();
          }
          syncStatusUI();
          if (state.serverCount === 0) showToast("Подписка очищена");
        }
        break;
      }
      case "update_check_done": {
        els["set-update-btn"].disabled = false;
        if (evt.error) {
          els["set-update-btn"].textContent = "Проверить обновления";
          if (!evt.silent) showToast(`Не удалось проверить: ${evt.error}`);
        } else if (!evt.release) {
          els["set-update-btn"].textContent = "Проверить обновления";
          if (!evt.silent) showToast("У вас установлена актуальная версия");
        } else {
          populateUpdateView(evt.release);
          if (!evt.silent || state.visible) {
            navigateTo("view-update");
          }
        }
        break;
      }
      case "update_progress": {
        const doneMb = ((evt.downloaded || 0) / (1024 * 1024)).toFixed(1);
        if (evt.total > 0) {
          const pct = Math.min(100, Math.round((evt.downloaded / evt.total) * 100));
          const totMb = (evt.total / (1024 * 1024)).toFixed(1);
          els["upd-progress-fill"].style.width = `${pct}%`;
          els["upd-status"].textContent = `Скачивание: ${doneMb} / ${totMb} МБ (${pct}%)`;
        } else {
          els["upd-status"].textContent = `Скачивание: ${doneMb} МБ...`;
        }
        break;
      }
      case "update_ready": {
        els["upd-progress-fill"].style.width = "100%";
        els["upd-status"].textContent = "SHA-256 подтверждён. Установка обновления и перезапуск...";
        els["upd-later-btn"].disabled = true;
        break;
      }
      case "update_error": {
        state.updating = false;
        els["upd-back-btn"].disabled = false;
        els["upd-start-btn"].disabled = false;
        els["upd-start-btn"].textContent = "Обновить";
        els["upd-later-btn"].disabled = false;
        els["upd-later-btn"].textContent = "Позже";
        els["upd-progress-fill"].style.width = "0%";
        if (evt.error && !evt.cancelled) {
          els["upd-status"].textContent = `Ошибка: ${evt.error}`;
          showToast(evt.error);
        } else {
          els["upd-status"].textContent = "Загрузка отменена.";
        }
        break;
      }
      case "benchmark_progress": {
        const pct = Math.round(((evt.index - (evt.result ? 0 : 1)) / Math.max(1, evt.total)) * 100);
        els["tester-progress-fill"].style.width = `${Math.max(3, pct)}%`;
        if (!evt.result) {
          els["tester-status"].textContent = `[${evt.index}/${evt.total}] Проверка ${evt.strategy}...`;
        } else {
          state.testerResults = evt.ranked || state.testerResults;
          if (state.testerResults.length && !state.testerResults[0].start_error) {
            state.selectedStrategyResult = state.testerResults[0].strategy;
          }
          renderTesterResults();
        }
        break;
      }
      case "benchmark_done": {
        state.testerRunning = false;
        setTesterStartButtonState(false, false);
        if (evt.error) {
          els["tester-status"].textContent = `Ошибка: ${evt.error}`;
          showToast(evt.error);
          break;
        }
        if (Array.isArray(evt.ranked)) {
          state.testerResults = evt.ranked;
          if (evt.ranked.length && !evt.ranked[0].start_error) {
            state.selectedStrategyResult = evt.ranked[0].strategy;
          }
          renderTesterResults();
        }
        els["tester-apply-btn"].disabled = !state.selectedStrategyResult;
        if (evt.cancelled) {
          els["tester-status"].textContent = "Проверка остановлена.";
        } else if (state.testerResults.length) {
          const best = state.testerResults[0];
          els["tester-status"].textContent =
            `Лучшая: ${best.strategy} (YT ${best.yt_passed}/${best.yt_total}, DC ${best.dc_passed}/${best.dc_total})`;
          els["tester-progress-fill"].style.width = "100%";
        } else {
          els["tester-status"].textContent = "Стратегии не найдены.";
        }
        break;
      }
      case "navigate": {
        if (evt.view === "view-domains") {
          renderDomainChips();
          setDomainEditMode(false);
        }
        if (evt.view) navigateTo(evt.view);
        break;
      }
      case "visibility": {
        state.visible = evt.visible !== false;
        if (globe) {
          if (state.visible) globe.start();
          else globe.stop();
        }
        break;
      }
      case "toast": {
        showToast(evt.message);
        break;
      }
    }
  };

  async function initApp() {
    cacheElements();
    globe = new GlobeRenderer(els["globe-canvas"]);
    globe.setTheme(state.effectiveTheme);
    globe.start();
    bindEvents();
    startTelemetryLoop();

    const initial = await callApi("get_initial_state");
    if (initial) {
      hydrateInitialState(initial);
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    if (hasApi()) {
      initApp();
    } else {
      window.addEventListener("pywebviewready", initApp, { once: true });
    }
  });
})();
