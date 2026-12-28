(() => {
  const { invoke } = window.__TAURI__.core;
  const { listen } = window.__TAURI__.event;
  const { getCurrentWindow } = window.__TAURI__.window;
  const appWindow = getCurrentWindow();

  const state = {
    config: {
      backend: "win_api",
      refresh_mode: "auto",
      refresh_interval_ms: 1000,
      theme: "system",
      language: "en",
      minimize_to_tray: false,
      watch_notifications: true,
      group_by_process: false,
    },
    systemTheme: { is_dark: true, accent_hex: "#60cdff", is_windows_11: true },
    isElevated: false,
    etwActive: false,
    snapshot: null,
    activeTab: "listening",
    protoFilter: "all",
    searchQuery: "",
    sortKey: "port",
    sortDir: "asc",
    selectedEntryId: null,
    selectedPid: null,
    selectedPort: null,
    inspectorOpen: true,
    inspectorDetails: null,
    collapsedGroups: new Set(),
    watchRules: [],
    watchEvents: [],
    pendingKill: null,
    history: {
      listening: [],
      established: [],
      timewait: [],
      special: [],
    },
  };

  // ---------------- i18n ----------------
  function t(key) {
    const lang = state.config.language || "en";
    const dict = window.PORTEYE_I18N[lang] || window.PORTEYE_I18N.en;
    return dict[key] ?? window.PORTEYE_I18N.en[key] ?? key;
  }

  function applyTranslations() {
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      el.textContent = t(el.dataset.i18n);
    });
    document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
      el.placeholder = t(el.dataset.i18nPlaceholder);
    });
    updateChromeLabels();
    renderWatchView();
  }

  // ---------------- Theme & Windows Accent ----------------
  function hexToRgba(hex, alpha) {
    const clean = (hex || "#60cdff").replace("#", "");
    const num = parseInt(clean.length === 6 ? clean : "60cdff", 16);
    const r = (num >> 16) & 255;
    const g = (num >> 8) & 255;
    const b = num & 255;
    return `rgba(${r}, ${g}, ${b}, ${alpha})`;
  }

  function applyTheme() {
    const pref = state.config.theme || "system";
    const isDark =
      pref === "system" ? state.systemTheme.is_dark : pref === "dark";
    document.documentElement.setAttribute("data-theme", isDark ? "dark" : "light");

    const accent = state.systemTheme.accent_hex || "#60cdff";
    const root = document.documentElement.style;
    root.setProperty("--accent", accent);
    root.setProperty("--accent-hover", accent);
    root.setProperty("--accent-soft", hexToRgba(accent, isDark ? 0.16 : 0.12));
    root.setProperty("--accent-border", hexToRgba(accent, isDark ? 0.42 : 0.35));

    const swatch = document.getElementById("accent-swatch");
    if (swatch) swatch.style.background = accent;
  }

  // ---------------- Toast ----------------
  function showToast(msg, kind = "info") {
    const container = document.getElementById("toast-container");
    const div = document.createElement("div");
    div.className = `toast ${kind}`;
    div.textContent = msg;
    container.appendChild(div);
    setTimeout(() => {
      div.style.opacity = "0";
      div.style.transition = "opacity 0.25s";
      setTimeout(() => div.remove(), 260);
    }, 3200);
  }

  function showBanner(msg, showAdminBtn = false) {
    const b = document.getElementById("global-banner");
    document.getElementById("global-banner-text").textContent = msg;
    document
      .getElementById("btn-banner-admin")
      .classList.toggle("hidden", !showAdminBtn || state.isElevated);
    b.classList.remove("hidden");
  }

  // ---------------- Sparkline SVG ----------------
  function pushHistory(key, val) {
    const arr = state.history[key];
    arr.push(val);
    if (arr.length > 26) arr.shift();
  }

  function renderSparkline(svgId, values, strokeColor) {
    const svg = document.getElementById(svgId);
    if (!svg || values.length === 0) return;
    const w = 120;
    const h = 32;
    const max = Math.max(...values, 1);
    const min = Math.min(...values, 0);
    const span = Math.max(max - min, 1);
    const pts = values.map((v, i) => {
      const x = values.length === 1 ? w : (i / (values.length - 1)) * w;
      const y = h - 3 - ((v - min) / span) * (h - 7);
      return [x.toFixed(1), y.toFixed(1)];
    });
    const linePath = pts.map((p, i) => `${i === 0 ? "M" : "L"}${p[0]},${p[1]}`).join(" ");
    const areaPath = `${linePath} L${w},${h} L0,${h} Z`;
    svg.innerHTML = `
      <path d="${areaPath}" fill="${strokeColor}" fill-opacity="0.14"></path>
      <path d="${linePath}" fill="none" stroke="${strokeColor}" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"></path>
    `;
  }

  // ---------------- Formatters ----------------
  function formatInterval(ms) {
    return ms >= 1000 ? `${ms / 1000}s` : `${ms}ms`;
  }

  function formatBytes(bytes) {
    if (!bytes) return "0 MB";
    const mb = bytes / (1024 * 1024);
    if (mb >= 1024) return `${(mb / 1024).toFixed(2)} GB`;
    return `${mb.toFixed(1)} MB`;
  }

  function escapeHtml(s) {
    return String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function formatTag(tag) {
    const labels = {
      wsl: "WSL",
      docker: "Docker",
      http_sys: "HTTP.sys",
      system: "System",
      critical: "Critical",
      dev_server: "Dev",
      database: "DB",
      time_wait: "TIME_WAIT",
    };
    return labels[tag] || tag;
  }

  function contextPreview(entry) {
    if (entry.cwd) {
      const parts = entry.cwd.split(/[\\/]/).filter(Boolean);
      const tail = parts.slice(-2).join("/");
      if (entry.cmdline) {
        const shortCmd = entry.cmdline.length > 52 ? entry.cmdline.slice(0, 52) + "…" : entry.cmdline;
        return `${tail}  ·  ${shortCmd}`;
      }
      return entry.cwd;
    }
    if (entry.cmdline) return entry.cmdline;
    if (entry.exe_path) return entry.exe_path;
    return entry.remote_addr ? `→ ${entry.remote_addr}:${entry.remote_port || ""}` : "—";
  }

  // ---------------- Chrome / Statusbar Updates ----------------
  function updateChromeLabels() {
    const isAuto = state.config.refresh_mode === "auto";
    const intervalStr = formatInterval(state.config.refresh_interval_ms);
    const modeLabel = isAuto
      ? `${t("auto_short")} ${intervalStr}`
      : t("manual_short");

    document.getElementById("refresh-mode-label").textContent = modeLabel;
    document.getElementById("status-refresh-text").textContent = isAuto
      ? `${t("auto_short")} · ${intervalStr}`
      : t("manual_short");

    const dot = document.getElementById("refresh-dot");
    dot.className = "status-dot";
    if (isAuto) {
      dot.classList.add(state.etwActive ? "etw" : "live");
    }

    const backendShort =
      state.config.backend === "native"
        ? "Native"
        : state.config.backend === "win_api_etw"
        ? state.etwActive
          ? "WinAPI + ETW"
          : "WinAPI (ETW off)"
        : "WinAPI";
    document.getElementById("backend-badge-label").textContent = backendShort;
    document.getElementById("status-backend-text").textContent = backendShort;

    const privText = state.isElevated ? t("priv_admin") : t("priv_standard");
    const privBtn = document.getElementById("status-priv-btn");
    document.getElementById("status-priv-text").textContent = privText;
    privBtn.classList.toggle("admin", state.isElevated);
    privBtn.title = state.isElevated ? privText : t("restart_as_admin");

    document.getElementById("settings-priv-status").textContent = privText;
    const settingsAdminBtn = document.getElementById("btn-settings-admin");
    settingsAdminBtn.disabled = state.isElevated;
    settingsAdminBtn.classList.toggle("hidden", state.isElevated);

    document
      .getElementById("btn-group-toggle")
      .classList.toggle("active", state.config.group_by_process);
    document
      .getElementById("btn-inspector-toggle")
      .classList.toggle("active", state.inspectorOpen);
    document
      .getElementById("inspector-panel")
      .classList.toggle("hidden", !state.inspectorOpen);
  }

  // ---------------- Filtering & Sorting ----------------
  function getFilteredEntries() {
    if (!state.snapshot) return [];
    let list = state.snapshot.entries;

    if (state.activeTab === "listening") {
      list = list.filter((e) => e.state === "LISTEN" || e.state === "BOUND");
    } else if (state.activeTab === "time_wait") {
      list = list.filter((e) => e.state === "TIME_WAIT");
    }

    if (state.protoFilter !== "all") {
      list = list.filter((e) => e.protocol === state.protoFilter);
    }

    const q = state.searchQuery.trim().toLowerCase();
    if (q) {
      list = list.filter((e) => {
        return (
          String(e.local_port).includes(q) ||
          String(e.pid).includes(q) ||
          (e.process_name && e.process_name.toLowerCase().includes(q)) ||
          (e.local_addr && e.local_addr.toLowerCase().includes(q)) ||
          (e.cmdline && e.cmdline.toLowerCase().includes(q)) ||
          (e.cwd && e.cwd.toLowerCase().includes(q)) ||
          (e.tags && e.tags.some((tg) => tg.toLowerCase().includes(q)))
        );
      });
    }

    const dir = state.sortDir === "asc" ? 1 : -1;
    const sorted = [...list].sort((a, b) => {
      switch (state.sortKey) {
        case "port":
          return (a.local_port - b.local_port) * dir;
        case "protocol":
          return a.protocol.localeCompare(b.protocol) * dir;
        case "local_addr":
          return a.local_addr.localeCompare(b.local_addr) * dir;
        case "process_name":
          return a.process_name.localeCompare(b.process_name) * dir;
        case "pid":
          return (a.pid - b.pid) * dir;
        case "state":
          return a.state.localeCompare(b.state) * dir;
        default:
          return 0;
      }
    });
    return sorted;
  }

  // ---------------- Render Snapshot ----------------
  function renderSnapshot(snap) {
    state.snapshot = snap;
    state.etwActive = snap.etw_active;

    const s = snap.summary;
    document.getElementById("badge-listening").textContent = s.listening_count;
    document.getElementById("badge-timewait").textContent = s.time_wait_count;
    document.getElementById("badge-all").textContent = s.total_entries;

    document.getElementById("metric-listening-val").textContent = s.listening_count;
    document.getElementById("metric-listening-sub").textContent = `${s.tcp_listening} TCP · ${s.udp_bound} UDP`;
    document.getElementById("metric-established-val").textContent = s.established_count;
    document.getElementById("metric-total-sub").textContent = `${s.total_entries} ${t("total_unit")}`;
    document.getElementById("metric-timewait-val").textContent = s.time_wait_count;
    document.getElementById("metric-conflicts-sub").textContent = `${s.conflict_ports.length} ${t("conflicts_unit")}`;
    const specialCount = s.docker_wsl_count + s.http_sys_count;
    document.getElementById("metric-special-val").textContent = specialCount;
    document.getElementById("metric-httpsys-sub").textContent = `${s.http_sys_count} HTTP.sys`;

    pushHistory("listening", s.listening_count);
    pushHistory("established", s.established_count);
    pushHistory("timewait", s.time_wait_count);
    pushHistory("special", specialCount);

    const accent = state.systemTheme.accent_hex || "#60cdff";
    renderSparkline("spark-listening", state.history.listening, accent);
    renderSparkline("spark-established", state.history.established, "#7aa2ff");
    renderSparkline("spark-timewait", state.history.timewait, "#f5b942");
    renderSparkline("spark-special", state.history.special, "#5dd895");

    const ts = new Date(snap.timestamp_ms || Date.now());
    document.getElementById("status-updated").textContent = ts.toLocaleTimeString();

    updateChromeLabels();
    renderTable();
  }

  function renderRowHtml(e, addedSet, conflictSet) {
    const isSelected = state.selectedEntryId === e.id;
    const isAdded = addedSet.has(e.id);
    const isConflict = conflictSet.has(e.local_port);
    const visibleTags = (e.tags || []).filter((tg) => tg !== "critical").slice(0, 2);
    const tagsHtml = visibleTags
      .map((tg) => `<span class="tag-badge ${tg}">${formatTag(tg)}</span>`)
      .join("");
    const stateClass = e.state.toLowerCase();

    return `
      <tr data-id="${escapeHtml(e.id)}" data-pid="${e.pid}" data-port="${e.local_port}" class="${isSelected ? "selected" : ""} ${isAdded ? "row-added" : ""}">
        <td><span class="port-num ${isConflict ? "conflict" : ""}">${e.local_port}</span></td>
        <td><span class="proto-pill ${e.protocol.toLowerCase()}">${e.protocol}</span></td>
        <td class="mono">${escapeHtml(e.local_addr)}</td>
        <td>
          <div class="proc-cell">
            <span class="proc-name-text" title="${escapeHtml(e.process_name)}">${escapeHtml(e.process_name)}</span>
            ${tagsHtml}
          </div>
        </td>
        <td class="mono">${e.pid}</td>
        <td><span class="state-pill ${stateClass}">${e.state}</span></td>
        <td class="context-text" title="${escapeHtml(e.cmdline || e.cwd || "")}">${escapeHtml(contextPreview(e))}</td>
        <td>
          <div class="row-actions">
            <button class="row-act-btn watch" data-act="watch" data-port="${e.local_port}" title="${t("action_watch_port")}">👁</button>
            <button class="row-act-btn kill" data-act="kill" data-pid="${e.pid}" data-port="${e.local_port}" title="${t("action_kill")}">✕</button>
          </div>
        </td>
      </tr>
    `;
  }

  function renderTable() {
    const tbody = document.getElementById("ports-tbody");
    const emptyEl = document.getElementById("empty-state");
    const entries = getFilteredEntries();

    document.getElementById("status-counts").textContent = `${entries.length} ${t("ports_unit")}`;

    if (entries.length === 0) {
      tbody.innerHTML = "";
      emptyEl.classList.remove("hidden");
      return;
    }
    emptyEl.classList.add("hidden");

    const addedSet = new Set(state.snapshot?.added_ids || []);
    const conflictSet = new Set(state.snapshot?.summary?.conflict_ports || []);

    // Update sort arrows
    document.querySelectorAll(".port-table thead th.sortable").forEach((th) => {
      th.classList.remove("sort-asc", "sort-desc");
      if (th.dataset.sort === state.sortKey) {
        th.classList.add(state.sortDir === "asc" ? "sort-asc" : "sort-desc");
      }
    });

    if (!state.config.group_by_process) {
      tbody.innerHTML = entries
        .map((e) => renderRowHtml(e, addedSet, conflictSet))
        .join("");
      return;
    }

    // Grouped by Process (Argus-style collapsible process groups)
    const groups = new Map();
    for (const e of entries) {
      const key = `${e.process_name}::${e.pid}`;
      if (!groups.has(key)) groups.set(key, { name: e.process_name, pid: e.pid, items: [] });
      groups.get(key).items.push(e);
    }

    let html = "";
    for (const [gKey, group] of groups.entries()) {
      const collapsed = state.collapsedGroups.has(gKey);
      const portsPreview = group.items
        .slice(0, 5)
        .map((x) => x.local_port)
        .join(", ");
      html += `
        <tr class="group-row" data-group="${escapeHtml(gKey)}">
          <td colspan="8">
            <span class="group-chevron">${collapsed ? "▸" : "▾"}</span>
            ${escapeHtml(group.name)}
            <span class="mono" style="color:var(--text-muted);margin-left:6px;">PID ${group.pid}</span>
            <span class="tab-count" style="margin-left:8px;">${group.items.length}</span>
            <span class="mono" style="color:var(--text-muted);margin-left:8px;font-weight:400;">:${portsPreview}${group.items.length > 5 ? "…" : ""}</span>
          </td>
        </tr>
      `;
      if (!collapsed) {
        html += group.items
          .map((e) => renderRowHtml(e, addedSet, conflictSet))
          .join("");
      }
    }
    tbody.innerHTML = html;
  }

  // ---------------- Right Inspector ----------------
  async function selectEntry(entryId, pid, port) {
    state.selectedEntryId = entryId;
    state.selectedPid = pid;
    state.selectedPort = port;
    if (!state.inspectorOpen) {
      state.inspectorOpen = true;
      updateChromeLabels();
    }
    renderTable();

    try {
      const details = await invoke("inspect_pid", { pid });
      state.inspectorDetails = details;
      renderInspector(details);
    } catch (err) {
      showToast(String(err), "error");
    }
  }

  function clearInspector() {
    state.selectedEntryId = null;
    state.selectedPid = null;
    state.selectedPort = null;
    state.inspectorDetails = null;
    document.getElementById("inspector-empty").classList.remove("hidden");
    document.getElementById("inspector-content").classList.add("hidden");
    renderTable();
  }

  function renderInspector(d) {
    document.getElementById("inspector-empty").classList.add("hidden");
    document.getElementById("inspector-content").classList.remove("hidden");

    document.getElementById("insp-name").textContent = d.name;
    document.getElementById("insp-pid").textContent = `PID ${d.pid}`;
    document.getElementById("insp-tags").innerHTML = (d.tags || [])
      .map((tg) => `<span class="tag-badge ${tg}">${formatTag(tg)}</span>`)
      .join("");

    document
      .getElementById("insp-critical-alert")
      .classList.toggle("hidden", !d.is_critical_system);

    const disableKill = d.pid === 0 || d.pid === 4;
    document.getElementById("btn-insp-kill").disabled = disableKill;
    document.getElementById("btn-insp-kill-tree").disabled = disableKill;
    document.getElementById("btn-insp-folder").disabled = !(d.cwd || d.exe_path);

    document.getElementById("insp-mem").textContent = formatBytes(d.memory_bytes);
    document.getElementById("insp-cpu").textContent = `${(d.cpu_usage || 0).toFixed(1)}%`;
    document.getElementById("insp-parent").textContent = d.parent_pid
      ? `${d.parent_name || "PID"} (${d.parent_pid})`
      : "—";

    document.getElementById("insp-cwd").textContent = d.cwd || "—";
    document.getElementById("insp-exe").textContent = d.exe_path || "—";
    document.getElementById("insp-cmdline").textContent = d.cmdline || "—";

    const uniquePorts = [];
    const seen = new Set();
    for (const p of d.ports || []) {
      const k = `${p.protocol}:${p.local_port}`;
      if (!seen.has(k)) {
        seen.add(k);
        uniquePorts.push(p);
      }
    }
    document.getElementById("insp-ports-count").textContent = uniquePorts.length;
    document.getElementById("insp-ports-list").innerHTML = uniquePorts
      .map((p) => `<span class="port-chip">${p.protocol} :${p.local_port}</span>`)
      .join("");

    const children = d.children || [];
    document.getElementById("insp-children-count").textContent = children.length;
    document.getElementById("insp-children-list").innerHTML =
      children.length === 0
        ? `<div class="empty-sub" style="font-size:11.5px;color:var(--text-muted);">${t("no_children")}</div>`
        : children
            .map(
              (c) => `
          <div class="child-item">
            <span>${escapeHtml(c.name)}</span>
            <span class="mono" style="color:var(--text-muted);">PID ${c.pid}</span>
          </div>`
            )
            .join("");
  }

  // ---------------- Kill Confirmation Modal (EVERY kill) ----------------
  function openKillModal(pid, defaultMode = "single") {
    if (pid === 0 || pid === 4) {
      showToast("Cannot terminate Windows kernel process (PID 0/4).", "error");
      return;
    }

    const entries = (state.snapshot?.entries || []).filter((e) => e.pid === pid);
    const name =
      state.inspectorDetails?.pid === pid
        ? state.inspectorDetails.name
        : entries[0]?.process_name || `PID ${pid}`;
    const isCritical =
      state.inspectorDetails?.pid === pid
        ? state.inspectorDetails.is_critical_system
        : entries.some((e) => e.is_critical_system);
    const ports = [...new Set(entries.map((e) => `${e.protocol}:${e.local_port}`))];

    state.pendingKill = { pid, name, isCritical };

    document.getElementById("km-proc").textContent = name;
    document.getElementById("km-pid").textContent = String(pid);
    document.getElementById("km-ports").textContent =
      ports.length > 0 ? ports.slice(0, 8).join(", ") : "—";
    document
      .getElementById("kill-modal-critical")
      .classList.toggle("hidden", !isCritical);

    document
      .querySelectorAll('input[name="kill-mode"]')
      .forEach((r) => (r.checked = r.value === defaultMode));

    document.getElementById("kill-modal").classList.remove("hidden");
  }

  function closeKillModal() {
    state.pendingKill = null;
    document.getElementById("kill-modal").classList.add("hidden");
  }

  async function confirmKill() {
    if (!state.pendingKill) return;
    const { pid } = state.pendingKill;
    const selectedMode =
      document.querySelector('input[name="kill-mode"]:checked')?.value || "single";
    closeKillModal();

    try {
      const report = await invoke("kill_process", { pid, mode: selectedMode });
      showToast(
        `${t("killed_toast")} ${report.killed_pids.join(", ")}`,
        "success"
      );
      if (state.selectedPid === pid) clearInspector();
    } catch (err) {
      showToast(String(err), "error");
    }
  }

  // ---------------- Watch View ----------------
  function renderWatchView() {
    document.getElementById("badge-watch").textContent = state.watchRules.filter(
      (r) => r.enabled
    ).length;

    const rulesEl = document.getElementById("watch-rules-list");
    if (state.watchRules.length === 0) {
      rulesEl.innerHTML = `<div class="empty-sub" style="font-size:12px;color:var(--text-muted);padding:10px 0;">${t("watch_empty_rules")}</div>`;
    } else {
      const condMap = {
        when_freed: t("cond_when_freed"),
        when_occupied: t("cond_when_occupied"),
        any_change: t("cond_any_change"),
      };
      rulesEl.innerHTML = state.watchRules
        .map(
          (r) => `
        <div class="watch-item">
          <div class="watch-item-main">
            <div>
              <span class="watch-item-port">:${r.port}</span>
              ${r.label ? `<span style="margin-left:8px;font-weight:500;">${escapeHtml(r.label)}</span>` : ""}
            </div>
            <div class="watch-item-meta">${condMap[r.condition] || r.condition}</div>
          </div>
          <div class="watch-item-actions">
            <label class="fluent-switch">
              <input type="checkbox" data-watch-toggle="${escapeHtml(r.id)}" ${r.enabled ? "checked" : ""} />
              <span class="slider"></span>
            </label>
            <button class="btn-small" data-watch-del="${escapeHtml(r.id)}">${t("remove")}</button>
          </div>
        </div>`
        )
        .join("");
    }

    const eventsEl = document.getElementById("watch-events-list");
    if (state.watchEvents.length === 0) {
      eventsEl.innerHTML = `<div class="empty-sub" style="font-size:12px;color:var(--text-muted);padding:10px 0;">${t("watch_empty_events")}</div>`;
    } else {
      eventsEl.innerHTML = state.watchEvents
        .map(
          (ev) => `
        <div class="event-item">
          <div class="event-head">
            <span class="mono" style="color:var(--accent);">Port ${ev.port}</span>
            <span>${new Date(ev.timestamp_ms).toLocaleTimeString()}</span>
          </div>
          <div class="event-msg">${escapeHtml(ev.message)}</div>
        </div>`
        )
        .join("");
    }
  }

  async function quickAddWatch(port, label = null) {
    try {
      state.watchRules = await invoke("add_watch_rule", {
        port,
        condition: "when_freed",
        label,
      });
      renderWatchView();
      showToast(`${t("watch_added_toast")} ${port}`, "success");
    } catch (err) {
      showToast(String(err), "error");
    }
  }

  // ---------------- Config Sync ----------------
  function syncSettingsForm() {
    document.getElementById("cfg-backend").value = state.config.backend;
    document.getElementById("cfg-refresh-mode").value = state.config.refresh_mode;
    document.getElementById("cfg-interval").value = String(state.config.refresh_interval_ms);
    document.getElementById("cfg-theme").value = state.config.theme;
    document.getElementById("cfg-language").value = state.config.language;
    document.getElementById("cfg-tray").checked = !!state.config.minimize_to_tray;
    document.getElementById("cfg-notif").checked = !!state.config.watch_notifications;
  }

  async function saveConfigPatch(patch) {
    const next = { ...state.config, ...patch };
    try {
      const res = await invoke("update_config", { newConfig: next });
      state.config = res.config;
      state.etwActive = res.etw_active;
      applyTheme();
      applyTranslations();
      syncSettingsForm();
      renderTable();
      if (res.warning) {
        showBanner(res.warning, true);
      } else {
        document.getElementById("global-banner").classList.add("hidden");
      }
    } catch (err) {
      showToast(String(err), "error");
    }
  }

  // ---------------- Tabs ----------------
  function switchTab(tab) {
    state.activeTab = tab;
    document.querySelectorAll(".nav-tab").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === tab);
    });

    const isPorts = tab === "listening" || tab === "time_wait" || tab === "all";
    document.getElementById("view-ports").classList.toggle("hidden", !isPorts);
    document.getElementById("ports-toolbar-controls").classList.toggle("hidden", !isPorts);
    document.getElementById("view-watch").classList.toggle("hidden", tab !== "watch");
    document.getElementById("view-settings").classList.toggle("hidden", tab !== "settings");

    if (isPorts) renderTable();
    if (tab === "watch") renderWatchView();
    if (tab === "settings") syncSettingsForm();
  }

  // ---------------- Manual Scan ----------------
  async function triggerManualScan() {
    const icon = document.getElementById("refresh-icon");
    icon.classList.remove("spinning");
    void icon.offsetWidth;
    icon.classList.add("spinning");
    try {
      const snap = await invoke("scan_now");
      renderSnapshot(snap);
    } catch (err) {
      showToast(String(err), "error");
    }
  }

  // ---------------- Event Wiring ----------------
  function wireEvents() {
    // Window caption buttons
    document.getElementById("win-min").addEventListener("click", () => appWindow.minimize());
    document.getElementById("win-max").addEventListener("click", () => appWindow.toggleMaximize());
    document.getElementById("win-close").addEventListener("click", () => appWindow.close());

    // Titlebar controls
    document.getElementById("btn-refresh-now").addEventListener("click", triggerManualScan);
    const toggleRefreshMode = () => {
      const nextMode = state.config.refresh_mode === "auto" ? "manual" : "auto";
      saveConfigPatch({ refresh_mode: nextMode });
    };
    document.getElementById("btn-refresh-mode").addEventListener("click", toggleRefreshMode);
    document.getElementById("status-refresh-btn").addEventListener("click", toggleRefreshMode);
    document.getElementById("btn-backend-badge").addEventListener("click", () => switchTab("settings"));

    // Search
    const searchInput = document.getElementById("search-input");
    const clearBtn = document.getElementById("btn-search-clear");
    searchInput.addEventListener("input", () => {
      state.searchQuery = searchInput.value;
      clearBtn.classList.toggle("hidden", !state.searchQuery);
      if (state.activeTab === "watch" || state.activeTab === "settings") {
        switchTab("listening");
      } else {
        renderTable();
      }
    });
    clearBtn.addEventListener("click", () => {
      searchInput.value = "";
      state.searchQuery = "";
      clearBtn.classList.add("hidden");
      renderTable();
    });

    // Tabs
    document.querySelectorAll(".nav-tab").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    // Protocol filter
    document.querySelectorAll(".seg-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.protoFilter = btn.dataset.proto;
        document.querySelectorAll(".seg-btn").forEach((b) => b.classList.toggle("active", b === btn));
        renderTable();
      });
    });

    // Group toggle & Inspector toggle
    document.getElementById("btn-group-toggle").addEventListener("click", () => {
      saveConfigPatch({ group_by_process: !state.config.group_by_process });
    });
    document.getElementById("btn-inspector-toggle").addEventListener("click", () => {
      state.inspectorOpen = !state.inspectorOpen;
      updateChromeLabels();
    });

    // Sortable headers
    document.querySelectorAll(".port-table thead th.sortable").forEach((th) => {
      th.addEventListener("click", () => {
        const key = th.dataset.sort;
        if (state.sortKey === key) {
          state.sortDir = state.sortDir === "asc" ? "desc" : "asc";
        } else {
          state.sortKey = key;
          state.sortDir = "asc";
        }
        renderTable();
      });
    });

    // Table clicks (delegated)
    document.getElementById("ports-tbody").addEventListener("click", (ev) => {
      const actBtn = ev.target.closest("[data-act]");
      if (actBtn) {
        ev.stopPropagation();
        const act = actBtn.dataset.act;
        if (act === "kill") {
          openKillModal(Number(actBtn.dataset.pid), "single");
        } else if (act === "watch") {
          quickAddWatch(Number(actBtn.dataset.port));
        }
        return;
      }

      const groupRow = ev.target.closest("tr.group-row");
      if (groupRow) {
        const key = groupRow.dataset.group;
        if (state.collapsedGroups.has(key)) state.collapsedGroups.delete(key);
        else state.collapsedGroups.add(key);
        renderTable();
        return;
      }

      const row = ev.target.closest("tr[data-id]");
      if (row) {
        selectEntry(row.dataset.id, Number(row.dataset.pid), Number(row.dataset.port));
      }
    });

    // Inspector actions
    document.getElementById("btn-insp-close").addEventListener("click", clearInspector);
    document.getElementById("btn-insp-kill").addEventListener("click", () => {
      if (state.selectedPid) openKillModal(state.selectedPid, "single");
    });
    document.getElementById("btn-insp-kill-tree").addEventListener("click", () => {
      if (state.selectedPid) openKillModal(state.selectedPid, "tree");
    });
    document.getElementById("btn-insp-folder").addEventListener("click", async () => {
      const target = state.inspectorDetails?.cwd || state.inspectorDetails?.exe_path;
      if (!target) return;
      try {
        await invoke("open_process_folder", { path: target });
      } catch (err) {
        showToast(String(err), "error");
      }
    });
    document.getElementById("btn-insp-watch").addEventListener("click", () => {
      if (state.selectedPort) {
        quickAddWatch(state.selectedPort, state.inspectorDetails?.name || null);
      }
    });

    // Copy buttons
    document.querySelectorAll(".copy-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const el = document.getElementById(btn.dataset.copyTarget);
        if (!el || el.textContent === "—") return;
        try {
          await navigator.clipboard.writeText(el.textContent);
          showToast(t("copied"), "success");
        } catch {}
      });
    });

    // Kill modal
    document.getElementById("km-cancel").addEventListener("click", closeKillModal);
    document.getElementById("km-confirm").addEventListener("click", confirmKill);
    document.getElementById("kill-modal").addEventListener("click", (ev) => {
      if (ev.target.id === "kill-modal") closeKillModal();
    });

    // Watch form & lists
    document.getElementById("watch-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const port = Number(document.getElementById("watch-port").value);
      const condition = document.getElementById("watch-condition").value;
      const label = document.getElementById("watch-label").value.trim() || null;
      if (!port || port < 1 || port > 65535) return;
      try {
        state.watchRules = await invoke("add_watch_rule", { port, condition, label });
        document.getElementById("watch-port").value = "";
        document.getElementById("watch-label").value = "";
        renderWatchView();
        showToast(`${t("watch_added_toast")} ${port}`, "success");
      } catch (err) {
        showToast(String(err), "error");
      }
    });

    document.getElementById("watch-rules-list").addEventListener("click", async (ev) => {
      const del = ev.target.closest("[data-watch-del]");
      if (del) {
        state.watchRules = await invoke("remove_watch_rule", { id: del.dataset.watchDel });
        renderWatchView();
      }
    });
    document.getElementById("watch-rules-list").addEventListener("change", async (ev) => {
      const toggle = ev.target.closest("[data-watch-toggle]");
      if (toggle) {
        state.watchRules = await invoke("toggle_watch_rule", {
          id: toggle.dataset.watchToggle,
          enabled: toggle.checked,
        });
        renderWatchView();
      }
    });
    document.getElementById("btn-clear-events").addEventListener("click", async () => {
      await invoke("clear_watch_events");
      state.watchEvents = [];
      renderWatchView();
    });

    // Settings controls
    document.getElementById("cfg-backend").addEventListener("change", (e) => {
      saveConfigPatch({ backend: e.target.value });
    });
    document.getElementById("cfg-refresh-mode").addEventListener("change", (e) => {
      saveConfigPatch({ refresh_mode: e.target.value });
    });
    document.getElementById("cfg-interval").addEventListener("change", (e) => {
      saveConfigPatch({ refresh_interval_ms: Number(e.target.value) });
    });
    document.getElementById("cfg-theme").addEventListener("change", (e) => {
      saveConfigPatch({ theme: e.target.value });
    });
    document.getElementById("cfg-language").addEventListener("change", (e) => {
      saveConfigPatch({ language: e.target.value });
    });
    document.getElementById("cfg-tray").addEventListener("change", (e) => {
      saveConfigPatch({ minimize_to_tray: e.target.checked });
    });
    document.getElementById("cfg-notif").addEventListener("change", (e) => {
      saveConfigPatch({ watch_notifications: e.target.checked });
    });

    // Elevation buttons
    const triggerAdmin = async () => {
      if (state.isElevated) return;
      try {
        await invoke("relaunch_as_admin");
      } catch (err) {
        showToast(String(err), "error");
      }
    };
    document.getElementById("status-priv-btn").addEventListener("click", triggerAdmin);
    document.getElementById("btn-settings-admin").addEventListener("click", triggerAdmin);
    document.getElementById("btn-banner-admin").addEventListener("click", triggerAdmin);
    document.getElementById("btn-banner-close").addEventListener("click", () => {
      document.getElementById("global-banner").classList.add("hidden");
    });

    // Global keyboard shortcuts
    window.addEventListener("keydown", (ev) => {
      if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "f") {
        ev.preventDefault();
        searchInput.focus();
        searchInput.select();
      } else if (ev.key === "F5") {
        ev.preventDefault();
        triggerManualScan();
      } else if (ev.key === "Escape") {
        if (!document.getElementById("kill-modal").classList.contains("hidden")) {
          closeKillModal();
        } else if (document.activeElement === searchInput && searchInput.value) {
          searchInput.value = "";
          state.searchQuery = "";
          clearBtn.classList.add("hidden");
          renderTable();
        } else if (state.selectedEntryId) {
          clearInspector();
        }
      }
    });
  }

  // ---------------- Bootstrap ----------------
  async function init() {
    wireEvents();

    try {
      const boot = await invoke("get_bootstrap_info");
      state.config = boot.config;
      state.systemTheme = boot.system_theme;
      state.isElevated = boot.is_elevated;
      state.etwActive = boot.etw_active;
      state.watchRules = boot.watch_rules || [];
      state.watchEvents = boot.watch_events || [];

      applyTheme();
      applyTranslations();
      syncSettingsForm();
      renderSnapshot(boot.initial_snapshot);
      renderWatchView();

      if (boot.etw_warning) {
        showBanner(boot.etw_warning, true);
      }
    } catch (err) {
      showToast(`Bootstrap error: ${err}`, "error");
    }

    await listen("porteye://snapshot", (ev) => {
      if (ev.payload) renderSnapshot(ev.payload);
    });

    await listen("porteye://watch-event", (ev) => {
      if (ev.payload) {
        state.watchEvents.unshift(ev.payload);
        state.watchEvents = state.watchEvents.slice(0, 200);
        renderWatchView();
        showToast(ev.payload.message, "info");
      }
    });

    // React to live Windows Dark/Light theme switches
    window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", async () => {
      try {
        state.systemTheme = await invoke("get_os_theme");
        applyTheme();
      } catch {}
    });
  }

  document.addEventListener("DOMContentLoaded", init);
})();
