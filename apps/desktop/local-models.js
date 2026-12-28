"use strict";
(() => {
  const byId = id => document.getElementById(id);
  const root = byId("local-models-section");
  if (!root) return;

  let state = {
    models_dir: "",
    llama_server_path: "",
    gpus: [],
    models: [],
    mmprojs: [],
    drafts: [],
    saved_configs: {},
    active: null,
  };
  let selectedModel = null;
  let lastPlan = null;
  let planSeq = 0;
  let planAbort = null;
  let loadSeq = 0;
  let hasLoadedOnce = false;
  let loadInFlight = false;

  async function api(path, method = "GET", payload = null, options = {}) {
    if (typeof callConnector === "function") {
      return callConnector(path, method === "POST" ? (payload ?? {}) : undefined, options);
    }
    const opts = { method, headers: {}, signal: options.signal };
    if (payload !== null) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(payload);
    }
    const resp = await fetch(path, opts);
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    return data;
  }

  function isAbortError(err) {
    return err?.name === "AbortError";
  }

  function fmtGb(bytes) {
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }

  function setSelectValueIfPresent(select, value) {
    if (!select) return;
    if (!value) {
      select.value = "";
      return;
    }
    if ([...select.options].some(o => o.value === value)) {
      select.value = value;
    }
  }

  function clearPlanUI() {
    planSeq++;
    if (planAbort) {
      planAbort.abort();
      planAbort = null;
    }
    lastPlan = null;
    const meter = byId("lm-vram-meter");
    if (meter) {
      meter.max = 100;
      meter.value = 0;
    }
    const label = byId("lm-vram-label");
    if (label) label.textContent = "Select a model to calculate VRAM fit.";
    const warn = byId("lm-warnings");
    if (warn) warn.replaceChildren();
    const cmd = byId("lm-cmd-preview");
    if (cmd) cmd.textContent = "";
    const startBtn = byId("lm-start");
    if (startBtn) startBtn.disabled = true;
    const autoFitBtn = byId("lm-autofit");
    if (autoFitBtn) autoFitBtn.disabled = true;
  }

  function currentConfig() {
    const gpuIndices = [...root.querySelectorAll('input[name="lm-gpu"]:checked')].map(el => Number(el.value));
    const nCpuRaw = byId("lm-n-cpu-moe").value.trim();
    const extraRaw = byId("lm-extra-args").value.trim();
    return {
      model_path: selectedModel ? selectedModel.path : "",
      backend: byId("lm-backend").value,
      gpu_indices: gpuIndices,
      split_mode: byId("lm-split-mode").value,
      tensor_split: byId("lm-tensor-split").value.trim() || null,
      gpu_layers: byId("lm-gpu-layers").value.trim() || "all",
      n_cpu_moe: nCpuRaw ? Number(nCpuRaw) : null,
      ctx_size: Number(byId("lm-ctx-size").value) || 32768,
      cache_type_k: byId("lm-kv-k").value,
      cache_type_v: byId("lm-kv-v").value,
      flash_attn: byId("lm-flash-attn").checked,
      ctx_checkpoints: Number(byId("lm-checkpoints").value) || 4,
      parallel: Number(byId("lm-parallel").value) || 1,
      batch_size: Number(byId("lm-batch").value) || 1024,
      ubatch_size: Number(byId("lm-ubatch").value) || 512,
      mmproj_path: byId("lm-mmproj").value || null,
      mmproj_offload_gpu: byId("lm-mmproj-gpu").checked,
      draft_path: byId("lm-draft").value || null,
      port: Number(byId("lm-port").value) || 19190,
      extra_args: extraRaw ? extraRaw.split(/\s+/).filter(Boolean) : [],
      reasoning_format: byId("lm-reasoning-format")?.value || "auto",
      thinking_mode: byId("lm-thinking-mode")?.value || "model_auto",
      thinking_default: byId("lm-thinking-default")?.value || "high",
      thinking_medium_pct: Number(byId("lm-thinking-med")?.value) || 20,
      thinking_high_pct: Number(byId("lm-thinking-high")?.value) || 30,
      thinking_max_pct: Number(byId("lm-thinking-max")?.value) || 50,
    };
  }

  function applyConfig(cfg) {
    if (!cfg) return;
    byId("lm-backend").value = cfg.backend || "auto";
    byId("lm-split-mode").value = cfg.split_mode || "layer";
    byId("lm-tensor-split").value = cfg.tensor_split || "";
    byId("lm-gpu-layers").value = cfg.gpu_layers ?? "all";
    byId("lm-n-cpu-moe").value = cfg.n_cpu_moe != null ? String(cfg.n_cpu_moe) : "";
    byId("lm-ctx-size").value = String(cfg.ctx_size || 32768);
    byId("lm-kv-k").value = cfg.cache_type_k || "q8_0";
    byId("lm-kv-v").value = cfg.cache_type_v || "q8_0";
    byId("lm-flash-attn").checked = cfg.flash_attn !== false;
    byId("lm-checkpoints").value = String(cfg.ctx_checkpoints ?? 4);
    byId("lm-parallel").value = String(cfg.parallel || 1);
    byId("lm-batch").value = String(cfg.batch_size || 1024);
    byId("lm-ubatch").value = String(cfg.ubatch_size || 512);
    setSelectValueIfPresent(byId("lm-mmproj"), cfg.mmproj_path || "");
    byId("lm-mmproj-gpu").checked = !!cfg.mmproj_offload_gpu;
    setSelectValueIfPresent(byId("lm-draft"), cfg.draft_path || "");
    byId("lm-port").value = String(cfg.port || 19190);
    byId("lm-extra-args").value = (cfg.extra_args || []).join(" ");
    if (byId("lm-reasoning-format")) byId("lm-reasoning-format").value = cfg.reasoning_format || "auto";
    if (byId("lm-thinking-mode")) byId("lm-thinking-mode").value = cfg.thinking_mode || "model_auto";
    if (byId("lm-thinking-default")) byId("lm-thinking-default").value = cfg.thinking_default || "high";
    if (byId("lm-thinking-med")) byId("lm-thinking-med").value = String(cfg.thinking_medium_pct ?? 20);
    if (byId("lm-thinking-high")) byId("lm-thinking-high").value = String(cfg.thinking_high_pct ?? 30);
    if (byId("lm-thinking-max")) byId("lm-thinking-max").value = String(cfg.thinking_max_pct ?? 50);
    const selectedSet = new Set(cfg.gpu_indices || []);
    const hasDiscrete = state.gpus.some(g => g.vram_mib >= 2048);
    root.querySelectorAll('input[name="lm-gpu"]').forEach(el => {
      const idx = Number(el.value);
      const gpu = state.gpus.find(g => g.index === idx);
      el.checked = selectedSet.size === 0
        ? (!hasDiscrete || (gpu?.vram_mib ?? 0) >= 2048)
        : selectedSet.has(idx);
    });
  }

  function syncChatThinkingControl(plan) {
    const select = byId("thinking-effort");
    if (!select || !plan) return;
    const med = plan.medium_pct ?? 20;
    const high = plan.high_pct ?? 30;
    const max = plan.max_pct ?? 50;
    const prev = select.value;

    if (plan.effective_mode === "none" || (plan.detected_mode === "none" && plan.reasoning_format === "none")) {
      select.replaceChildren(new Option("Standard · No thinking", "medium"));
      select.value = "medium";
      select.disabled = true;
      select.title = "Selected model has no thinking mode";
      return;
    }

    select.disabled = false;
    if (plan.effective_mode === "off") {
      select.replaceChildren(
        new Option("Thinking · Off", "medium"),
        new Option(`Medium · ${med}%`, "medium"),
        new Option(`High · ${high}%`, "high"),
        new Option(`Max · ${max}%`, "xhigh"),
      );
      select.value = "medium";
      select.title = "Thinking is off (--reasoning-budget 0)";
      return;
    }

    if (plan.detected_mode === "reasoning_effort") {
      select.replaceChildren(
        new Option("Effort · Low", "medium"),
        new Option("Effort · Medium", "high"),
        new Option("Effort · High", "xhigh"),
      );
      select.value = ["medium", "high", "xhigh"].includes(prev) ? prev : "high";
      select.title = "Reasoning effort passed to model template";
      return;
    }

    const defKey = plan.default_effort === "max" ? "xhigh" : (plan.default_effort === "medium" ? "medium" : "high");
    const defLabel = plan.default_effort === "max" ? `Max · ${max}%` : (plan.default_effort === "medium" ? `Medium · ${med}%` : `High · ${high}%`);
    const opts = [];
    if (plan.effective_mode === "model_auto") {
      opts.push(new Option(`Auto (${defLabel})`, defKey));
    }
    opts.push(
      new Option(`Medium · ${med}%`, "medium"),
      new Option(`High · ${high}%`, "high"),
      new Option(`Max · ${max}%`, "xhigh"),
    );
    select.replaceChildren(...opts);
    select.value = [...select.options].some(o => o.value === prev) ? prev : defKey;
    select.title = plan.effective_mode === "model_auto"
      ? "Model auto-allocates thinking per step using your per-model budgets"
      : "Fixed thinking budget share";
  }
  window.syncChatThinkingControl = syncChatThinkingControl;

  function thinkingBadgeText(cap) {
    if (!cap || cap.mode === "none") return "Standard";
    if (cap.mode === "toggleable_think") return "Thinking · <think> toggle";
    if (cap.mode === "always_think") return "Thinking · <think>";
    if (cap.mode === "reasoning_effort") return "Thinking · effort";
    return "Thinking";
  }

  function updateThinkingControlsForModel(model) {
    const isEffort = Boolean(model && model.thinking?.mode === "reasoning_effort");
    root.querySelectorAll(".lm-budget-field").forEach(field => {
      field.hidden = isEffort;
      const input = field.querySelector("input");
      if (input) input.disabled = isEffort;
    });
    const note = byId("lm-thinking-effort-note");
    if (note) note.hidden = !isEffort;
  }

  function updateDetectedThinkingBanner(model) {
    const badge = byId("lm-thinking-detected");
    const saveBtn = byId("lm-save-thinking");
    updateThinkingControlsForModel(model);
    if (!badge) return;
    if (!model) {
      badge.textContent = "Select a model to detect thinking";
      badge.className = "lm-badge";
      if (saveBtn) saveBtn.disabled = true;
      return;
    }
    if (saveBtn) saveBtn.disabled = false;
    const cap = model.thinking || { mode: "none", detected_signals: [] };
    const sigs = (cap.detected_signals || []).join(", ");
    if (cap.mode === "none") {
      badge.textContent = "Auto-detected: Standard (no thinking)";
      badge.className = "lm-badge";
    } else {
      badge.textContent = `Auto-detected: ${thinkingBadgeText(cap)}${sigs ? ` (${sigs})` : ""}`;
      badge.className = "lm-badge thinking";
    }
  }

  function renderActive() {
    const pill = byId("lm-active-status");
    const stopBtn = byId("lm-stop");
    if (state.active) {
      pill.textContent = `Running (${state.active.backend.toUpperCase()}) · ${state.active.endpoint} · PID ${state.active.pid}`;
      pill.classList.add("running");
      stopBtn.disabled = false;
    } else {
      pill.textContent = "Server stopped";
      pill.classList.remove("running");
      stopBtn.disabled = true;
    }
  }

  function renderGpus(preserveChecked = false) {
    const box = byId("lm-gpu-list");
    if (!state.gpus.length) {
      box.textContent = "No discrete GPUs reported yet (CPU fallback available).";
      return;
    }
    const existing = box.querySelectorAll('input[name="lm-gpu"]');
    const prevChecked = preserveChecked && existing.length > 0
      ? new Set([...box.querySelectorAll('input[name="lm-gpu"]:checked')].map(el => Number(el.value)))
      : null;
    const hasDiscrete = state.gpus.some(g => g.vram_mib >= 2048);
    box.replaceChildren(...state.gpus.map(g => {
      const lbl = document.createElement("label");
      lbl.className = "lm-gpu-chip";
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.name = "lm-gpu";
      cb.value = String(g.index);
      cb.checked = prevChecked ? prevChecked.has(g.index) : (!hasDiscrete || g.vram_mib >= 2048);
      cb.addEventListener("change", () => refreshPlan(false));
      const text = document.createElement("span");
      const vramGb = g.vram_mib ? `${(g.vram_mib / 1024).toFixed(1)} GB` : "? GB";
      text.textContent = `GPU ${g.index}: ${g.name} (${g.recommended_backend.toUpperCase()} · ${vramGb})`;
      lbl.append(cb, text);
      return lbl;
    }));
  }

  function renderModels() {
    const list = byId("lm-models-list");
    if (!state.models.length) {
      list.innerHTML = '<p class="muted">No .gguf models found. Drop .gguf files into your models folder and click Scan.</p>';
    } else {
      list.replaceChildren(...state.models.map(m => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "lm-model-item" + (selectedModel?.path === m.path ? " selected" : "");
        btn.title = m.path || m.file_name || "";
        const title = document.createElement("span");
        title.className = "lm-model-title";
        title.textContent = m.name || m.file_name;
        btn.append(title);
        if (m.file_name && m.name && m.name.trim().toLowerCase() !== m.file_name.trim().toLowerCase()) {
          const fileSub = document.createElement("span");
          fileSub.className = "lm-model-filename";
          fileSub.textContent = m.file_name;
          fileSub.title = m.file_name;
          btn.append(fileSub);
        }
        const badges = document.createElement("div");
        badges.className = "lm-badges";
        const kind = document.createElement("span");
        kind.className = "lm-badge " + m.model_kind;
        kind.textContent = m.model_kind === "moe"
          ? `MoE · ${m.expert_count || "?"}E/${m.expert_used_count || "?"}A`
          : `Dense · ${m.block_count || "?"}L`;
        const quant = document.createElement("span");
        quant.className = "lm-badge";
        quant.textContent = m.quantization;
        const sz = document.createElement("span");
        sz.className = "lm-badge";
        sz.textContent = fmtGb(m.file_size_bytes);
        const ctx = document.createElement("span");
        ctx.className = "lm-badge";
        ctx.textContent = m.context_length ? `max ${Math.round(m.context_length / 1024)}k` : "ctx ?";
        const think = document.createElement("span");
        think.className = "lm-badge" + (m.thinking?.mode && m.thinking.mode !== "none" ? " thinking" : "");
        think.textContent = thinkingBadgeText(m.thinking);
        badges.append(kind, quant, sz, ctx, think);
        btn.append(badges);
        btn.addEventListener("click", () => {
          const isSameModel = selectedModel?.path === m.path;
          selectedModel = m;
          const saved = state.saved_configs?.[m.path];
          if (!isSameModel) {
            if (saved) applyConfig(saved);
            else {
              byId("lm-n-cpu-moe").value = "";
              byId("lm-mmproj").value = "";
              byId("lm-draft").value = "";
            }
          }
          byId("lm-moe-field").hidden = m.model_kind !== "moe";
          byId("lm-autofit").disabled = false;
          updateDetectedThinkingBanner(m);
          renderModels();
          refreshPlan(false);
        });
        return btn;
      }));
    }

    const mmSel = byId("lm-mmproj");
    const prevMm = mmSel.value;
    mmSel.replaceChildren(new Option("None", ""), ...state.mmprojs.map(m => new Option(`${m.file_name} (${fmtGb(m.file_size_bytes)})`, m.path)));
    setSelectValueIfPresent(mmSel, prevMm);

    const drSel = byId("lm-draft");
    const prevDr = drSel.value;
    drSel.replaceChildren(new Option("None", ""), ...state.drafts.map(m => new Option(`${m.file_name} (${fmtGb(m.file_size_bytes)})`, m.path)));
    setSelectValueIfPresent(drSel, prevDr);
  }

  function renderPlan(plan) {
    lastPlan = plan;
    if (!plan) return;
    const meter = byId("lm-vram-meter");
    const label = byId("lm-vram-label");
    if (plan.available_vram_mib > 0) {
      meter.max = plan.available_vram_mib;
      meter.value = Math.min(plan.estimated_vram_mib, plan.available_vram_mib);
      label.textContent = `Est. VRAM: ${(plan.estimated_vram_mib / 1024).toFixed(2)} / ${(plan.available_vram_mib / 1024).toFixed(2)} GB (Weights ${(plan.weights_mib / 1024).toFixed(1)} · KV ${(plan.kv_cache_mib / 1024).toFixed(2)} · Overhead ${(plan.overhead_mib / 1024).toFixed(1)}) — ${plan.fits_in_vram ? "Fits" : "Overflow"}`;
    } else {
      meter.max = 100;
      meter.value = 0;
      label.textContent = `Backend: ${plan.resolved_backend.toUpperCase()} · Weights ${(plan.weights_mib / 1024).toFixed(1)} GB · KV ${(plan.kv_cache_mib / 1024).toFixed(2)} GB`;
    }
    const warn = byId("lm-warnings");
    warn.replaceChildren(...(plan.warnings || []).map(w => {
      const li = document.createElement("li");
      li.textContent = w;
      return li;
    }));
    const envPrefix = Object.entries(plan.env || {}).map(([k, v]) => `${k}=${v}`).join(" ");
    const bin = byId("lm-server-bin").value.trim() || "llama-server";
    byId("lm-cmd-preview").textContent = `${envPrefix ? envPrefix + " " : ""}${bin} ${plan.arguments.join(" ")}`;
    byId("lm-start").disabled = !selectedModel;
    byId("lm-autofit").disabled = !selectedModel;
    if (plan.resolved_thinking && !isPodConnected()) syncChatThinkingControl(plan.resolved_thinking);
  }

  async function refreshPlan(autoFit = false) {
    if (!selectedModel) {
      clearPlanUI();
      return;
    }
    const seq = ++planSeq;
    const requestedModelPath = selectedModel.path;
    if (planAbort) planAbort.abort();
    const controller = new AbortController();
    planAbort = controller;
    try {
      const res = await api(
        "/api/local-models/plan",
        "POST",
        { config: currentConfig(), auto_fit: autoFit },
        { signal: controller.signal },
      );
      if (seq !== planSeq || selectedModel?.path !== requestedModelPath) return;
      if (autoFit && res.plan?.effective_config) applyConfig(res.plan.effective_config);
      renderPlan(res.plan);
      byId("lm-message").textContent = "";
    } catch (err) {
      if (isAbortError(err) || seq !== planSeq) return;
      byId("lm-message").textContent = err.message;
    } finally {
      if (planAbort === controller) planAbort = null;
    }
  }

  async function refreshStatusOnly() {
    const seq = loadSeq;
    try {
      const data = await api("/api/local-models");
      if (seq !== loadSeq) return;
      state.active = data.active || null;
      if (data.active_thinking !== undefined) state.active_thinking = data.active_thinking;
      if (data.saved_configs) state.saved_configs = data.saved_configs;
      renderActive();
      if (state.active_thinking && !selectedModel && !isPodConnected()) syncChatThinkingControl(state.active_thinking);
    } catch {
      // Preserve in-progress user selections on transient status refresh failures.
    }
  }

  async function load(scan = false) {
    const seq = ++loadSeq;
    const scanBtn = byId("lm-scan");
    const origLabel = scanBtn.dataset.label || scanBtn.textContent || "Scan models";
    if (scan) {
      scanBtn.dataset.label = origLabel;
      scanBtn.disabled = true;
      scanBtn.textContent = "Scanning…";
      byId("lm-message").textContent = "Scanning models folder…";
    }
    loadInFlight = true;
    try {
      const data = scan
        ? await api("/api/local-models/scan", "POST", {
            models_dir: byId("lm-models-dir").value.trim(),
            llama_server_path: byId("lm-server-bin").value.trim(),
          })
        : await api("/api/local-models");
      if (seq !== loadSeq) return;
      const wasLoaded = hasLoadedOnce;
      state = data;
      hasLoadedOnce = true;
      byId("lm-models-dir").value = data.models_dir || "";
      byId("lm-server-bin").value = data.llama_server_path || "";
      const prevPath = selectedModel?.path || null;
      const stillPresent = selectedModel ? state.models.find(m => m.path === selectedModel.path) : null;
      selectedModel = stillPresent
        || state.models.find(m => m.path === state.selected_model_path)
        || state.models[0]
        || null;
      renderGpus(wasLoaded);
      renderModels();
      renderActive();
      byId("lm-moe-field").hidden = !selectedModel || selectedModel.model_kind !== "moe";
      if (!selectedModel) {
        clearPlanUI();
        if (scan) byId("lm-message").textContent = "No .gguf models found in folder.";
      } else {
        byId("lm-autofit").disabled = false;
        const selectionChanged = selectedModel.path !== prevPath;
        if (selectionChanged || !prevPath) {
          const saved = state.saved_configs?.[selectedModel.path];
          if (saved) applyConfig(saved);
          else if (selectionChanged) byId("lm-n-cpu-moe").value = "";
        }
        renderModels();
        if (scan) byId("lm-message").textContent = "";
      }
      updateDetectedThinkingBanner(selectedModel);
      if (state.active_thinking && !selectedModel && !isPodConnected()) syncChatThinkingControl(state.active_thinking);
      if (selectedModel) await refreshPlan(false);
    } catch (err) {
      if (seq !== loadSeq) return;
      byId("lm-message").textContent = `Local model manager unavailable: ${err.message}`;
    } finally {
      if (seq === loadSeq) loadInFlight = false;
      if (scan && seq === loadSeq) {
        scanBtn.disabled = false;
        scanBtn.textContent = scanBtn.dataset.label || "Scan models";
      }
    }
  }

  byId("lm-scan").addEventListener("click", () => load(true));
  byId("lm-autofit").addEventListener("click", () => refreshPlan(true));
  byId("lm-save-thinking")?.addEventListener("click", async () => {
    if (!selectedModel) return;
    const cfg = currentConfig();
    const isEffortModel = selectedModel.thinking?.mode === "reasoning_effort";
    if (!isEffortModel && !(cfg.thinking_medium_pct <= cfg.thinking_high_pct && cfg.thinking_high_pct <= cfg.thinking_max_pct)) {
      byId("lm-message").textContent = "Use Medium ≤ High ≤ Max for thinking budgets.";
      return;
    }
    planSeq++;
    if (planAbort) {
      planAbort.abort();
      planAbort = null;
    }
    try {
      const res = await api("/api/local-models/save-thinking", "POST", { config: cfg });
      if (res.plan) {
        applyConfig(res.plan.effective_config);
        renderPlan(res.plan);
      }
      if (res.active_thinking && !isPodConnected()) syncChatThinkingControl(res.active_thinking);
      byId("lm-message").textContent = isPodConnected()
        ? "Saved per-model thinking (connected Pod controls Chat dropdown)."
        : "Synced per-model thinking & budgets to Chat.";
    } catch (err) {
      byId("lm-message").textContent = err.message;
    }
  });
  byId("lm-start").addEventListener("click", async () => {
    if (!selectedModel) return;
    byId("lm-message").textContent = "Starting local llama-server...";
    try {
      const res = await api("/api/local-models/start", "POST", {
        config: currentConfig(),
        llama_server_path: byId("lm-server-bin").value.trim(),
        auto_fit: false,
      });
      state.active = res.active;
      renderActive();
      renderPlan(res.plan);
      await refreshMainConnector();
      renderPodState({ connected: false, active: null }, false);
      if (res.plan?.resolved_thinking) syncChatThinkingControl(res.plan.resolved_thinking);
      byId("lm-message").textContent = `Started on ${res.active.endpoint}`;
    } catch (err) {
      byId("lm-message").textContent = err.message;
    }
  });
  byId("lm-stop").addEventListener("click", async () => {
    try {
      await api("/api/local-models/stop", "POST", {});
      state.active = null;
      renderActive();
      await refreshMainConnector();
      byId("lm-message").textContent = "Stopped local llama-server.";
    } catch (err) {
      byId("lm-message").textContent = err.message;
    }
  });

  ["lm-backend", "lm-split-mode", "lm-tensor-split", "lm-gpu-layers", "lm-n-cpu-moe", "lm-ctx-size", "lm-kv-k", "lm-kv-v", "lm-flash-attn", "lm-checkpoints", "lm-parallel", "lm-batch", "lm-ubatch", "lm-mmproj", "lm-mmproj-gpu", "lm-draft", "lm-port", "lm-extra-args", "lm-reasoning-format", "lm-thinking-mode", "lm-thinking-default", "lm-thinking-med", "lm-thinking-high", "lm-thinking-max"].forEach(id => {
    const el = byId(id);
    if (el) el.addEventListener("change", () => refreshPlan(false));
  });

  byId("hardware-tab")?.addEventListener("click", () => {
    if (hasLoadedOnce) refreshStatusOnly();
    else triggerInitialLoad();
    if (podSection) {
      if (podLoadedOnce) loadPod(false);
      else if (typeof connector !== "undefined" && connector && !podLoadInFlight) loadPod(true);
      if (podKeysLoadedOnce) loadPodKeys(false);
      else if (typeof connector !== "undefined" && connector && !podKeysLoadInFlight) loadPodKeys(true);
    }
  });

  // Remote GPU Pod (Clore.ai / RunPod / Vast.ai) wiring.
  const podSection = byId("remote-pod-section");
  let podLoadedOnce = false;
  let podLoadInFlight = false;
  let podKeysLoadedOnce = false;
  let podKeysLoadInFlight = false;
  let podKeys = [];
  let preferredPodKeyId = "";
  let activePod = null;
  let podSetupPollTimer = null;
  let podSetupCheckedOnce = false;

  function isPodConnected() {
    return Boolean(activePod) || (typeof connector !== "undefined" && Boolean(connector?.pod_connected));
  }

  function displayVaultDir(raw) {
    if (typeof raw !== "string") return "";
    if (raw.startsWith("\\\\?\\UNC\\")) return "\\\\" + raw.slice(8);
    if (raw.startsWith("\\\\?\\")) return raw.slice(4);
    return raw;
  }

  function podSshFieldsPayload() {
    const selectedKeyId = byId("pod-ssh-key-id")?.value || "";
    return {
      ssh_command: byId("pod-ssh-cmd")?.value.trim() || null,
      ssh_user: byId("pod-ssh-user")?.value.trim() || "",
      ssh_host: byId("pod-ssh-host")?.value.trim() || "",
      ssh_port: Number(byId("pod-ssh-port")?.value) || 22,
      ssh_key_id: selectedKeyId || null,
      ssh_key_path: selectedKeyId ? null : (byId("pod-ssh-key")?.value.trim() || null),
      remote_port: Number(byId("pod-remote-port")?.value) || 8080,
      local_port: byId("pod-local-port")?.value.trim() === "" ? 19191 : Number(byId("pod-local-port").value),
    };
  }

  function updatePodSetupPlaceholder() {
    const src = byId("pod-setup-source")?.value || "hf_repo";
    const input = byId("pod-setup-model");
    if (!input) return;
    if (src === "hf_repo") input.placeholder = "unsloth/Qwen3-8B-GGUF:Q4_K_M";
    else if (src === "model_url") input.placeholder = "https://huggingface.co/.../model.gguf";
    else input.placeholder = "/workspace/models/model.gguf";
  }

  function renderPodProbeResult(data) {
    const box = byId("pod-probe-result");
    if (!box) return;
    const grid = document.createElement("div");
    grid.className = "pod-probe-grid";

    const addItem = (label, value) => {
      const span = document.createElement("span");
      span.className = "pod-probe-item";
      span.textContent = `${label}: `;
      const strong = document.createElement("strong");
      strong.textContent = value;
      span.append(strong);
      grid.append(span);
    };

    const gpus = Array.isArray(data?.gpus) ? data.gpus : [];
    const gpuText = gpus.length
      ? gpus.map(g => {
          if (typeof g === "string") return g;
          const total = g.vram_total_mib ?? g.vram_mib;
          const free = g.vram_free_mib;
          const vram = total != null
            ? (free != null ? ` (${(free / 1024).toFixed(1)} / ${(total / 1024).toFixed(1)} GB free)` : ` (${(total / 1024).toFixed(1)} GB)`)
            : "";
          return `${g.name || "GPU"}${vram}`;
        }).join(", ")
      : "None reported";
    addItem("GPUs", gpuText);

    const ramTotal = data?.ram_total_mib ?? data?.ram?.total_mib;
    const ramAvail = data?.ram_avail_mib ?? data?.ram?.avail_mib;
    if (ramTotal != null || ramAvail != null) {
      const totStr = ramTotal != null ? `${(ramTotal / 1024).toFixed(1)} GB` : "?";
      const avStr = ramAvail != null ? `${(ramAvail / 1024).toFixed(1)} GB free` : "";
      addItem("RAM", avStr ? `${avStr} / ${totStr}` : totStr);
    }

    const diskRoot = data?.disk_root_free_gib ?? data?.disk_free_gib ?? data?.root_disk_free_gib ?? data?.disk?.root_free_gib;
    const diskWs = data?.disk_workspace_free_gib ?? data?.workspace_disk_free_gib ?? data?.disk?.workspace_free_gib;
    const diskParts = [];
    if (diskRoot != null) diskParts.push(`/ ${Number(diskRoot).toFixed(1)} GB free`);
    if (diskWs != null) diskParts.push(`/workspace ${Number(diskWs).toFixed(1)} GB free`);
    if (diskParts.length) addItem("Disk", diskParts.join(" · "));

    const llamaPath = data?.llama_server_path ?? data?.llama_server;
    addItem("llama-server", llamaPath ? String(llamaPath) : "Not installed");

    const healthOk = data?.health_ok ?? data?.server_ready ?? data?.health;
    addItem("Endpoint health", healthOk === true || healthOk === "ok" ? "Ready" : "Not running");

    box.replaceChildren(grid);

    const files = Array.isArray(data?.gguf_files)
      ? data.gguf_files
      : (Array.isArray(data?.models) ? data.models : []);
    if (files.length) {
      const row = document.createElement("div");
      row.className = "pod-gguf-pills";
      const lbl = document.createElement("span");
      lbl.className = "muted";
      lbl.textContent = "Remote .gguf files:";
      row.append(lbl);
      files.forEach(entry => {
        const path = typeof entry === "string" ? entry : (entry?.path || "");
        if (!path) return;
        const pill = document.createElement("button");
        pill.type = "button";
        pill.className = "pod-gguf-pill";
        const size = typeof entry === "object" && entry?.size_bytes ? ` (${fmtGb(entry.size_bytes)})` : "";
        pill.textContent = `${path}${size}`;
        pill.title = `Use ${path}`;
        pill.addEventListener("click", () => {
          const srcSel = byId("pod-setup-source");
          const modelInput = byId("pod-setup-model");
          const setupBox = byId("pod-setup-box");
          if (srcSel) srcSel.value = "remote_path";
          updatePodSetupPlaceholder();
          if (modelInput) modelInput.value = path;
          if (setupBox) setupBox.open = true;
          const status = byId("pod-setup-status");
          if (status) {
            status.hidden = false;
            status.className = "lm-status-pill";
            status.textContent = "Selected remote model";
          }
        });
        row.append(pill);
      });
      box.append(row);
    }
    box.hidden = false;
  }

  function stopPodSetupPolling() {
    if (podSetupPollTimer) {
      clearTimeout(podSetupPollTimer);
      podSetupPollTimer = null;
    }
  }

  function renderPodSetupStatus(data) {
    const status = byId("pod-setup-status");
    const logEl = byId("pod-setup-log");
    const runBtn = byId("pod-setup-run");
    const phase = data?.phase || "idle";
    const activePhases = new Set(["uploading_script", "installing_runtime", "starting_model", "connecting"]);
    const isRunning = activePhases.has(phase);

    if (runBtn) {
      runBtn.disabled = isRunning;
      runBtn.textContent = isRunning ? "Setting up…" : "Setup & Start on Pod";
    }

    if (status) {
      const labels = {
        idle: "Idle",
        uploading_script: "Uploading setup script…",
        installing_runtime: "Installing / building llama-server…",
        starting_model: "Downloading & starting model…",
        connecting: "Connecting SSH tunnel…",
        ready: "Ready & connected",
        failed: data?.error ? `Failed: ${data.error}` : "Failed",
      };
      status.hidden = phase === "idle" && !data?.log_tail && !data?.error;
      status.textContent = labels[phase] || phase;
      status.className = "lm-status-pill"
        + (phase === "ready" ? " running" : phase === "failed" ? " error" : "");
    }

    if (logEl) {
      const rawTail = data?.log_tail;
      const tailText = Array.isArray(rawTail) ? rawTail.join("\n") : (typeof rawTail === "string" ? rawTail : "");
      if (tailText) {
        logEl.textContent = tailText;
        logEl.hidden = false;
        logEl.scrollTop = logEl.scrollHeight;
      } else if (phase === "idle") {
        logEl.hidden = true;
      }
    }

    if (isRunning) {
      const setupBox = byId("pod-setup-box");
      if (setupBox) setupBox.open = true;
    }
    return { phase, isRunning };
  }

  async function pollPodSetup(notifyOnReady = true) {
    stopPodSetupPolling();
    if (typeof connector === "undefined" || !connector) return;
    try {
      const data = await api("/api/pod/setup");
      podSetupCheckedOnce = true;
      const { phase, isRunning } = renderPodSetupStatus(data);
      if (isRunning) {
        podSetupPollTimer = setTimeout(() => pollPodSetup(true), 2000);
      } else if (phase === "ready" && notifyOnReady) {
        await loadPod(false);
        await refreshMainConnector();
      }
    } catch {
      // Stop polling cleanly on transient unavailable endpoint errors.
    }
  }

  function updatePodModeFields() {
    if (!podSection) return;
    const mode = byId("pod-mode")?.value || "ssh_tunnel";
    const sshFields = byId("pod-ssh-fields");
    const urlFields = byId("pod-url-fields");
    if (sshFields) sshFields.hidden = mode !== "ssh_tunnel";
    if (urlFields) urlFields.hidden = mode !== "direct_url";
  }

  function parseSshCommand(raw) {
    const text = (raw || "").trim();
    if (!text) return null;
    if (/^ssh:\/\//i.test(text)) {
      try {
        const u = new URL(text);
        return {
          user: u.username ? decodeURIComponent(u.username) : "",
          host: u.hostname || "",
          port: u.port ? Number(u.port) : 22,
          key: "",
        };
      } catch {
        return null;
      }
    }
    const tokens = [];
    const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
    let m;
    while ((m = re.exec(text)) !== null) {
      tokens.push(m[1] ?? m[2] ?? m[3]);
    }
    if (!tokens.length) return null;
    let i = tokens[0].toLowerCase().replace(/^.*[\\/]/, "").replace(/\.exe$/, "") === "ssh" ? 1 : 0;
    let user = "";
    let host = "";
    let port = null;
    let key = "";
    const optsWithArg = new Set(["-p", "-i", "-l", "-o", "-J", "-L", "-R", "-D", "-F", "-c", "-m", "-b", "-E", "-S", "-w", "-W"]);
    while (i < tokens.length) {
      const tok = tokens[i];
      if (tok === "-p" && i + 1 < tokens.length) {
        const p = Number(tokens[++i]);
        if (Number.isInteger(p) && p >= 1 && p <= 65535) port = p;
      } else if (/^-p\d+$/.test(tok)) {
        const p = Number(tok.slice(2));
        if (Number.isInteger(p) && p >= 1 && p <= 65535) port = p;
      } else if (tok === "-l" && i + 1 < tokens.length) {
        user = tokens[++i];
      } else if (tok === "-i" && i + 1 < tokens.length) {
        key = tokens[++i];
      } else if (optsWithArg.has(tok) && i + 1 < tokens.length) {
        i++;
      } else if (!tok.startsWith("-") && !host) {
        const at = tok.indexOf("@");
        if (at > 0 && at < tok.length - 1) {
          user = user || tok.slice(0, at);
          host = tok.slice(at + 1);
        } else {
          host = tok;
        }
      }
      i++;
    }
    if (!user && !host && port === null && !key) return null;
    return { user, host, port, key };
  }

  function renderPodState(data, applyInputs = false) {
    if (!podSection) return;
    const active = data?.active ?? (data?.connected ? data : null);
    const cfg = data?.config ?? data?.saved_config ?? data ?? null;
    const pill = byId("pod-status-pill");
    const disconnectBtn = byId("pod-disconnect");
    const detectedBox = byId("pod-detected-info");
    const modelEl = byId("pod-detected-model");
    const ctxEl = byId("pod-detected-ctx");
    const thinkEl = byId("pod-detected-thinking");

    if (applyInputs && cfg) {
      if (cfg.mode && byId("pod-mode")) byId("pod-mode").value = cfg.mode;
      if (cfg.ssh_user != null && byId("pod-ssh-user")) byId("pod-ssh-user").value = cfg.ssh_user;
      if (cfg.ssh_host != null && byId("pod-ssh-host")) byId("pod-ssh-host").value = cfg.ssh_host;
      if (cfg.ssh_port != null && byId("pod-ssh-port")) byId("pod-ssh-port").value = String(cfg.ssh_port);
      if (cfg.ssh_key_path != null && byId("pod-ssh-key")) byId("pod-ssh-key").value = cfg.ssh_key_path;
      if (cfg.ssh_key_id != null) {
        preferredPodKeyId = cfg.ssh_key_id || "";
        const sel = byId("pod-ssh-key-id");
        if (sel && (!preferredPodKeyId || [...sel.options].some(o => o.value === preferredPodKeyId))) {
          sel.value = preferredPodKeyId;
          syncManualKeyInputDisabled();
        }
      }
      if (cfg.remote_port != null && byId("pod-remote-port")) byId("pod-remote-port").value = String(cfg.remote_port);
      if (cfg.local_port != null && byId("pod-local-port")) byId("pod-local-port").value = String(cfg.local_port);
      if (cfg.base_url != null && byId("pod-base-url")) byId("pod-base-url").value = cfg.base_url;
      updatePodModeFields();
    }

    const apiKeyInput = byId("pod-api-key");
    if (apiKeyInput) {
      apiKeyInput.placeholder = data?.has_api_key || active?.has_api_key
        ? "API key set (re-enter to change)"
        : "Bearer token (never saved to disk)";
    }

    if (active) {
      activePod = active;
      const modeTag = active.mode === "direct_url" ? "URL" : "SSH";
      const modelName = active.model_name || active.active_model_name || "";
      pill.textContent = modelName ? `Connected (${modeTag} · ${modelName})` : `Connected (${modeTag})`;
      pill.classList.add("running");
      if (disconnectBtn) disconnectBtn.disabled = false;
      if (detectedBox) detectedBox.hidden = false;
      if (modelEl) modelEl.textContent = modelName || "Unknown model";
      const ctx = active.ctx_size ?? active.context_length;
      if (ctxEl) ctxEl.textContent = ctx ? `${Math.round(ctx / 1024)}k (${ctx})` : "—";
      if (thinkEl) {
        const cap = active.thinking || (active.resolved_thinking ? { mode: active.resolved_thinking.detected_mode } : null);
        thinkEl.textContent = thinkingBadgeText(cap);
        thinkEl.className = "lm-badge" + (cap?.mode && cap.mode !== "none" ? " thinking" : "");
      }
      const resolvedThinking = active.resolved_thinking || data?.active_thinking;
      if (resolvedThinking) syncChatThinkingControl(resolvedThinking);
    } else {
      const wasConnected = Boolean(activePod);
      activePod = null;
      pill.textContent = "Disconnected";
      pill.classList.remove("running");
      if (disconnectBtn) disconnectBtn.disabled = true;
      if (detectedBox) detectedBox.hidden = true;
      if (wasConnected && !isPodConnected()) {
        const fallbackThinking = lastPlan?.resolved_thinking || state.active_thinking;
        if (fallbackThinking) syncChatThinkingControl(fallbackThinking);
      }
    }
  }

  async function refreshMainConnector() {
    if (typeof connect === "function" && typeof pairingKey === "string" && pairingKey.length > 0) {
      try {
        await connect(pairingKey);
      } catch {
        // Polling in connector.js will retry.
      }
    }
  }

  function syncManualKeyInputDisabled() {
    const sel = byId("pod-ssh-key-id");
    const manual = byId("pod-ssh-key");
    if (!manual) return;
    manual.disabled = Boolean(sel && sel.value);
  }

  async function copyText(text) {
    if (!text) return false;
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch {
      // Fallback below.
    }
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch {
      ok = false;
    }
    ta.remove();
    return ok;
  }

  function showCreatedPublicKey(pubKey) {
    const box = byId("pod-key-created-box");
    const pre = byId("pod-key-created-pub");
    if (!box || !pre) return;
    if (pubKey) {
      pre.textContent = pubKey;
      box.hidden = false;
    } else {
      pre.textContent = "";
      box.hidden = true;
    }
  }

  function renderPodKeys(data, applyVaultDir = false) {
    if (!podSection) return;
    if (applyVaultDir && typeof data?.vault_dir === "string" && byId("pod-key-vault-dir")) {
      byId("pod-key-vault-dir").value = displayVaultDir(data.vault_dir);
    }
    podKeys = Array.isArray(data?.keys) ? data.keys : [];

    const sel = byId("pod-ssh-key-id");
    if (sel) {
      const prev = sel.value || preferredPodKeyId;
      sel.replaceChildren(
        new Option("Use manual key path / ssh-agent", ""),
        ...podKeys.map(k => new Option(`${k.name}${k.fingerprint ? ` (${k.fingerprint})` : ""}`, k.id)),
      );
      if (prev && [...sel.options].some(o => o.value === prev)) {
        sel.value = prev;
        preferredPodKeyId = "";
      }
      syncManualKeyInputDisabled();
    }

    const list = byId("pod-keys-list");
    if (!list) return;
    if (!podKeys.length) {
      list.innerHTML = '<p class="muted" style="font-size:12px;margin:0;">No saved vault keys yet.</p>';
      return;
    }
    list.replaceChildren(...podKeys.map(k => {
      const row = document.createElement("div");
      row.className = "pod-key-row";
      const meta = document.createElement("div");
      meta.className = "pod-key-meta";
      const name = document.createElement("strong");
      name.textContent = k.name || k.id;
      const fp = document.createElement("code");
      fp.textContent = k.fingerprint || k.id;
      fp.title = k.fingerprint || "";
      meta.append(name, fp);

      const actions = document.createElement("div");
      actions.className = "pod-key-actions";
      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "button quiet";
      copyBtn.textContent = "Copy Public Key";
      copyBtn.addEventListener("click", async () => {
        const ok = await copyText(k.public_key || "");
        const msg = byId("pod-keys-message");
        if (msg) msg.textContent = ok ? `Copied public key for ${k.name || k.id}.` : "Copy failed — use the public key readout above.";
        if (!ok && k.public_key) showCreatedPublicKey(k.public_key);
      });
      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "button quiet";
      delBtn.textContent = "Delete";
      delBtn.addEventListener("click", async () => {
        delBtn.disabled = true;
        const msg = byId("pod-keys-message");
        try {
          const res = await api("/api/pod/keys", "POST", { action: "remove", id: k.id });
          if (sel && sel.value === k.id) sel.value = "";
          if (preferredPodKeyId === k.id) preferredPodKeyId = "";
          renderPodKeys(res, false);
          const createdPre = byId("pod-key-created-pub");
          if (createdPre && k.public_key && createdPre.textContent === k.public_key) showCreatedPublicKey("");
          if (msg) msg.textContent = `Deleted vault key ${k.name || k.id}.`;
        } catch (err) {
          if (msg) msg.textContent = err.message;
          delBtn.disabled = false;
        }
      });
      actions.append(copyBtn, delBtn);
      row.append(meta, actions);
      return row;
    }));
  }

  async function loadPodKeys(applyVaultDir = false) {
    if (!podSection || podKeysLoadInFlight) return;
    if (typeof connector === "undefined" || !connector) return;
    podKeysLoadInFlight = true;
    try {
      const data = await api("/api/pod/keys");
      podKeysLoadedOnce = true;
      renderPodKeys(data, applyVaultDir);
    } catch {
      // Keep current vault controls intact on transient errors.
    } finally {
      podKeysLoadInFlight = false;
    }
  }

  async function loadPod(applyInputs = false) {
    if (!podSection || podLoadInFlight) return;
    if (typeof connector === "undefined" || !connector) return;
    podLoadInFlight = true;
    try {
      const data = await api("/api/pod");
      podLoadedOnce = true;
      renderPodState(data, applyInputs);
    } catch {
      // Keep current pod controls intact on transient errors.
    } finally {
      podLoadInFlight = false;
    }
  }

  if (podSection) {
    updatePodModeFields();
    byId("pod-mode")?.addEventListener("change", updatePodModeFields);
    byId("pod-ssh-key-id")?.addEventListener("change", syncManualKeyInputDisabled);
    byId("pod-setup-source")?.addEventListener("change", updatePodSetupPlaceholder);
    updatePodSetupPlaceholder();
    byId("pod-probe")?.addEventListener("click", async () => {
      const btn = byId("pod-probe");
      const msg = byId("pod-probe-message");
      const origLabel = btn.dataset.label || btn.textContent || "Probe Pod";
      btn.dataset.label = origLabel;
      btn.disabled = true;
      btn.textContent = "Probing…";
      if (msg) msg.textContent = "Probing remote pod over SSH…";
      try {
        const res = await api("/api/pod/probe", "POST", podSshFieldsPayload());
        renderPodProbeResult(res);
        if (msg) msg.textContent = "Probe complete.";
      } catch (err) {
        if (msg) msg.textContent = err.message;
      } finally {
        btn.disabled = false;
        btn.textContent = btn.dataset.label || "Probe Pod";
      }
    });
    byId("pod-setup-run")?.addEventListener("click", async () => {
      const btn = byId("pod-setup-run");
      const status = byId("pod-setup-status");
      const modelValue = byId("pod-setup-model")?.value.trim() || "";
      if (!modelValue) {
        if (status) {
          status.hidden = false;
          status.className = "lm-status-pill error";
          status.textContent = "Enter a model repo, URL, or remote path.";
        }
        return;
      }
      const ssh = podSshFieldsPayload();
      const kv = byId("pod-setup-kv")?.value || "q8_0";
      const payload = {
        ...ssh,
        model_source: byId("pod-setup-source")?.value || "hf_repo",
        model_value: modelValue,
        ctx_size: Number(byId("pod-setup-ctx")?.value) || 32768,
        kv_k: kv,
        kv_v: kv,
        reasoning_format: "auto",
        auto_connect: true,
      };
      stopPodSetupPolling();
      btn.disabled = true;
      btn.textContent = "Setting up…";
      if (status) {
        status.hidden = false;
        status.className = "lm-status-pill";
        status.textContent = "Starting remote setup…";
      }
      try {
        const res = await api("/api/pod/setup", "POST", payload);
        const { phase, isRunning } = renderPodSetupStatus(res);
        if (isRunning) {
          podSetupPollTimer = setTimeout(() => pollPodSetup(true), 2000);
        } else if (phase === "ready") {
          await loadPod(false);
          await refreshMainConnector();
        }
      } catch (err) {
        btn.disabled = false;
        btn.textContent = "Setup & Start on Pod";
        if (status) {
          status.hidden = false;
          status.className = "lm-status-pill error";
          status.textContent = err.message;
        }
      }
    });
    byId("pod-ssh-cmd")?.addEventListener("input", event => {
      const parsed = parseSshCommand(event.target.value);
      if (!parsed) return;
      if (parsed.user && byId("pod-ssh-user")) byId("pod-ssh-user").value = parsed.user;
      if (parsed.host && byId("pod-ssh-host")) byId("pod-ssh-host").value = parsed.host;
      if (parsed.port != null && byId("pod-ssh-port")) byId("pod-ssh-port").value = String(parsed.port);
      if (parsed.key && byId("pod-ssh-key")) {
        byId("pod-ssh-key").value = parsed.key;
        const sel = byId("pod-ssh-key-id");
        if (sel) sel.value = "";
        syncManualKeyInputDisabled();
      }
    });
    byId("pod-key-vault-save")?.addEventListener("click", async () => {
      const btn = byId("pod-key-vault-save");
      const msg = byId("pod-keys-message");
      const vaultDir = byId("pod-key-vault-dir")?.value.trim() || "";
      btn.disabled = true;
      try {
        const res = await api("/api/pod/keys", "POST", { action: "set_vault_dir", vault_dir: vaultDir });
        renderPodKeys(res, true);
        if (msg) msg.textContent = "Updated local encrypted key vault folder.";
      } catch (err) {
        if (msg) msg.textContent = err.message;
      } finally {
        btn.disabled = false;
      }
    });
    byId("pod-key-create")?.addEventListener("click", async () => {
      const btn = byId("pod-key-create");
      const msg = byId("pod-keys-message");
      const nameInput = byId("pod-key-name");
      const name = nameInput?.value.trim() || "";
      if (!name) {
        if (msg) msg.textContent = "Enter a name for the new Ed25519 key.";
        return;
      }
      const prevIds = new Set(podKeys.map(k => k.id));
      btn.disabled = true;
      try {
        const res = await api("/api/pod/keys", "POST", { action: "create", name });
        const created = res?.key || res?.created || (Array.isArray(res?.keys) ? res.keys.find(k => !prevIds.has(k.id)) : null);
        if (created?.id) preferredPodKeyId = created.id;
        renderPodKeys(res, false);
        if (created?.id && byId("pod-ssh-key-id")) {
          byId("pod-ssh-key-id").value = created.id;
          syncManualKeyInputDisabled();
        }
        if (created?.public_key) showCreatedPublicKey(created.public_key);
        if (nameInput) nameInput.value = "";
        if (msg) msg.textContent = `Created encrypted Ed25519 key "${created?.name || name}".`;
      } catch (err) {
        if (msg) msg.textContent = err.message;
      } finally {
        btn.disabled = false;
      }
    });
    byId("pod-key-created-copy")?.addEventListener("click", async () => {
      const pub = byId("pod-key-created-pub")?.textContent || "";
      const ok = await copyText(pub);
      const msg = byId("pod-keys-message");
      if (msg) msg.textContent = ok ? "Copied public key to clipboard." : "Select and copy the public key text above.";
    });
    byId("pod-key-import")?.addEventListener("click", async () => {
      const btn = byId("pod-key-import");
      const msg = byId("pod-keys-message");
      const nameInput = byId("pod-key-import-name");
      const pemInput = byId("pod-key-import-pem");
      const pathInput = byId("pod-key-import-path");
      const name = nameInput?.value.trim() || "";
      const pem = pemInput?.value || "";
      const keyPath = pathInput?.value.trim() || "";
      if (!name) {
        if (msg) msg.textContent = "Enter a name for the imported key.";
        return;
      }
      if (!pem.trim() && !keyPath) {
        if (msg) msg.textContent = "Paste a private key PEM or enter a local private key file path.";
        return;
      }
      const prevIds = new Set(podKeys.map(k => k.id));
      const payload = { action: "import", name };
      if (pem.trim()) payload.private_key_pem = pem;
      else payload.private_key_path = keyPath;
      btn.disabled = true;
      try {
        const res = await api("/api/pod/keys", "POST", payload);
        const imported = res?.key || res?.created || (Array.isArray(res?.keys) ? res.keys.find(k => !prevIds.has(k.id)) : null);
        if (imported?.id) preferredPodKeyId = imported.id;
        renderPodKeys(res, false);
        if (imported?.id && byId("pod-ssh-key-id")) {
          byId("pod-ssh-key-id").value = imported.id;
          syncManualKeyInputDisabled();
        }
        if (imported?.public_key) showCreatedPublicKey(imported.public_key);
        if (nameInput) nameInput.value = "";
        if (pathInput) pathInput.value = "";
        if (msg) msg.textContent = `Imported encrypted key "${imported?.name || name}".`;
      } catch (err) {
        if (msg) msg.textContent = err.message;
      } finally {
        if (pemInput) pemInput.value = "";
        btn.disabled = false;
      }
    });
    byId("pod-connect")?.addEventListener("click", async () => {
      const connectBtn = byId("pod-connect");
      const msg = byId("pod-message");
      const mode = byId("pod-mode")?.value || "ssh_tunnel";
      const origLabel = connectBtn.dataset.label || connectBtn.textContent || "Connect Pod";
      connectBtn.dataset.label = origLabel;
      connectBtn.disabled = true;
      connectBtn.textContent = "Connecting…";
      if (msg) msg.textContent = "Connecting to remote GPU pod…";
      const payload = mode === "direct_url"
        ? {
            mode: "direct_url",
            base_url: byId("pod-base-url").value.trim(),
            api_key: byId("pod-api-key").value || null,
          }
        : {
            mode: "ssh_tunnel",
            ...podSshFieldsPayload(),
          };
      try {
        const res = await api("/api/pod/connect", "POST", payload);
        if (byId("pod-api-key")) byId("pod-api-key").value = "";
        renderPodState(res, false);
        const active = res?.active ?? (res?.connected ? res : null);
        if (msg) msg.textContent = active?.model_name ? `Connected to ${active.model_name}.` : "Connected to remote GPU pod.";
        await refreshMainConnector();
      } catch (err) {
        if (msg) msg.textContent = err.message;
      } finally {
        connectBtn.disabled = false;
        connectBtn.textContent = connectBtn.dataset.label || "Connect Pod";
      }
    });
    byId("pod-disconnect")?.addEventListener("click", async () => {
      const disconnectBtn = byId("pod-disconnect");
      const msg = byId("pod-message");
      disconnectBtn.disabled = true;
      try {
        const res = await api("/api/pod/disconnect", "POST", {});
        renderPodState(res || { active: null }, false);
        if (msg) msg.textContent = "Disconnected remote GPU pod.";
        await refreshMainConnector();
      } catch (err) {
        if (msg) msg.textContent = err.message;
        disconnectBtn.disabled = false;
      }
    });
  }

  function triggerInitialLoad() {
    if (typeof connector === "undefined" || !connector) return;
    if (!hasLoadedOnce && !loadInFlight) load(false);
    if (podSection && !podLoadedOnce && !podLoadInFlight) loadPod(true);
    if (podSection && !podKeysLoadedOnce && !podKeysLoadInFlight) loadPodKeys(true);
    if (podSection && !podSetupCheckedOnce) pollPodSetup(false);
  }

  document.addEventListener("desktop-connector-changed", triggerInitialLoad);
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", triggerInitialLoad, { once: true });
  } else {
    queueMicrotask(triggerInitialLoad);
  }
})();
