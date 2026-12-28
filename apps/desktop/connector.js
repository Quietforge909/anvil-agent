"use strict";

const connectorHosted = location.protocol !== "file:";
const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(location.hostname);
let pairingKey = "";
let connector = null;
let scan = null;
let nativeModelSettings = null;
let nativeModelSettingsRefresh = null;
let nativeModelAdmissionSignature = "";
let nativeModelAdmissionRefresh = null;
let observedTask = null;
let pendingSend = null;
let pendingStop = null;
let pollPending = false;
const deletedHostIds = new Set();

const profileForm = byId("profile-form");
const gpuPicker = byId("connector-gpu");
const profilePicker = byId("connector-profile");
const vramCap = byId("connector-vram");
const ramCap = byId("connector-ram");
const receipt = byId("connector-receipt");
const savedProfile = byId("connector-saved-profile");
const chatProfile = byId("connector-chat-profile");

if (connectorHosted) {
  const fragment = new URLSearchParams(location.hash.slice(1));
  pairingKey = fragment.get("connect") ?? sessionStorage.getItem("local-ai-pairing") ?? "";
  if (fragment.has("connect")) history.replaceState(null, "", location.pathname + location.search);
}

async function callConnector(path, body, options = {}) {
  const response = await desktopFetch(path, {
    method: body ? "POST" : "GET",
    headers: { Authorization: "Bearer " + pairingKey, "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
    cache: "no-store",
    signal: options.signal,
  });
  const result = await response.json();
  if (!response.ok) throw Object.assign(new Error(result.error), { status: response.status });
  return result;
}

function drawConnection() {
  const mode = DeviceSession.active ? "Paired workspace" : loopback ? "This PC" : "Remote workspace";
  const host = connector?.tool_host ?? "WSL";
  const podTag = connector?.pod_connected
    ? ` · Pod (${connector.pod_mode === "direct_url" ? "URL" : "SSH"}${connector.active_model_name ? ": " + connector.active_model_name : ""})`
    : "";
  byId("desktop-connection-label").textContent = connector ? mode + " · " + host + podTag : "UI preview";
  byId("desktop-connection-label").title = connector
    ? "Execution device: " + (connector.execution_host_id || host) + " · Tools run in " + host
      + (connector.pod_connected ? " · Remote GPU Pod connected" + (connector.active_model_name ? ": " + connector.active_model_name : "") : "")
    : "";
  byId("connector-mode").textContent = connector ? mode + " · " + host + " connected" + podTag : "Disconnected";
  byId("pair-form").hidden = !connectorHosted || Boolean(connector);
  byId("connection-actions").hidden = !connector;
  byId("copy-pairing-key").hidden = !loopback;
  const remote = byId("remote-connector");
  remote.hidden = !loopback || !connector?.remote_url;
  if (!remote.hidden) remote.href = connector.remote_url;
  if (!connectorHosted) receipt.textContent = "Open the Local AI launcher to connect to this device’s tools and your selected model.";
}

function addHostChats(rows, deleted = []) {
  for (const id of deleted) deletedHostIds.add(id);
  removeChatRecords(state.chats.filter(chat => deletedHostIds.has(chat.hostId)).map(chat => chat.id));
  let changed = false;
  for (const row of rows) {
    if (deletedHostIds.has(row.id)) continue;
    updateSidebarRunning(row.id, row.running === true);
    const projectKey = connector?.native_desktop && row.project !== "General"
      ? nativeProjectKey(connector.execution_host_id, row.project) : row.project;
    const existing = state.chats.find(chat => chat.hostId === row.id);
    if (existing) {
      if (row.agent_id && existing.agentId !== row.agent_id) {existing.agentId = row.agent_id;changed = true;}
      if ((!existing.hostName || existing.hostName === "New chat") && row.name && existing.hostName !== row.name) {existing.hostName = row.name;changed = true;}
      const scope = row.memory_project ?? row.project ?? existing.memoryProject ?? existing.project;
      const managedProject = projects.has(projectKey) ? projectKey : "General";
      if (existing.project !== managedProject) {existing.project = managedProject;changed = true;}
      if (existing.memoryProject !== scope) {existing.memoryProject = scope;changed = true;}
      if (connector?.native_desktop) {
        if (existing.executionRoot !== row.execution_project_root || existing.executionProjectName !== row.execution_project_name || existing.activitySequence !== row.activity_sequence) changed = true;
        existing.executionRoot = row.execution_project_root;
        existing.executionProjectName = row.execution_project_name;
        existing.activitySequence = row.activity_sequence;
        existing.executionHostId = row.execution_host_id;
      }
      if (row.connection_id) {
        if (existing.connectionId !== row.connection_id || existing.connectionName !== row.connection_name) changed = true;
        existing.connectionId = row.connection_id;
        existing.connectionName = row.connection_name;
      }
      if (existing.activityMs !== row.activity_ms || existing.createdMs !== row.created_ms) {
        existing.activityMs = row.activity_ms;
        existing.createdMs = row.created_ms;
        changed = true;
      }
      continue;
    }
    state.chats.push({ id: row.id, hostId: row.id, hostName: row.name, project: projects.has(projectKey) ? projectKey : "General", memoryProject: row.memory_project ?? row.project, draft: "", example: false, createdMs: row.created_ms, activityMs: row.activity_ms, activitySequence:row.activity_sequence, executionRoot:row.execution_project_root, executionProjectName:row.execution_project_name, executionHostId:row.execution_host_id, connectionId: row.connection_id, connectionName: row.connection_name, agentId: row.agent_id });
    changed = true;
  }
  if (changed) {
    saveState();
    renderChats();
  }
}

async function deleteHostChats(ids, includeFiles) {
  if (!connector) throw new Error("Connect to the host before deleting saved chats.");
  const busy = [];
  for (let offset = 0; offset < ids.length; offset += 250) {
    const result = await callConnector("/api/chats/delete", {
      chat_ids: ids.slice(offset, offset + 250), include_files: includeFiles,
    });
    addHostChats([], result.deleted);
    const missing = new Set(result.missing);
    removeChatRecords(state.chats.filter(chat => missing.has(chat.hostId)).map(chat => chat.id));
    busy.push(...result.busy);
  }
  return { busy };
}

async function connect(key) {
  pairingKey = key;
  try {
    connector = await callConnector("/api/connector");
    nativeModelSettings = null;
    nativeModelAdmissionSignature = "";
    if (connector.native_desktop) {
      try { await refreshNativeModelSettings(); }
      catch (error) { receipt.textContent = `Model settings unavailable: ${error.message}`; }
    }
    sessionStorage.setItem("local-ai-pairing", key);
    if (connector.native_desktop) mergeNativeProjects(connector.projects, connector.execution_host_id);
    addHostChats(connector.chats, connector.deleted_chats);
    if (connector.native_desktop) restoreNativeProjectView();
    drawConnection();
    document.dispatchEvent(new Event("desktop-connector-changed"));
    receipt.textContent = connector.native_desktop && !nativeModelSettings ? "Saved model settings are unavailable. Existing chats keep their selection." : connector.settings || connector.native_chat_ready ? "" : "Scan the host and choose a GPU and profile.";
    drawProfilesSummary();
    renderConversation(currentChat(), null);
    byId("refresh-hardware").disabled = false;
    if (!byId("hardware-view").hidden) refreshHardwareMonitor();
    refreshVisibleSettings();
    await refreshTask();
  } catch (error) {
    runningSidebarChats.clear(); refreshSidebarRunning();
    connector = null;
    pairingKey = "";
    sessionStorage.removeItem("local-ai-pairing");
    receipt.textContent = error.message || "The WSL connector could not be reached.";
    drawConnection();
    drawProfilesSummary();
    refreshVisibleSettings();
    renderConversation(currentChat(), null);
  }
}

function nativeModelChoice(id = nativeModelSettings?.selection?.variant_id) {
  return nativeModelSettings?.catalog?.find(choice => choice.id === id);
}
function nativeModelLabel(choice) {
  const label = `${choice.model.profile_id} · ${choice.model.context_tokens.toLocaleString()} context · ${choice.execution_agent_id}`;
  const duplicates = (nativeModelSettings?.catalog ?? []).filter(other => other.model.profile_id === choice.model.profile_id
    && other.model.context_tokens === choice.model.context_tokens && other.execution_agent_id === choice.execution_agent_id);
  if (duplicates.length < 2) return label;
  const saved = typeof connectionInventory === "undefined" ? null
    : connectionInventory?.connections?.find(connection => connection.id === choice.connection_id);
  const connection = saved?.name || choice.connection_name || choice.connection_id || "Saved connection";
  const sameConnection = duplicates.some(other => other.id !== choice.id && other.connection_id === choice.connection_id
    && other.available === choice.available);
  return `${label} · ${connection}${sameConnection ? " · " + choice.id.slice(0, 6) : ""}`;
}
function applyNativeModelSettings() {
  if (!connector?.native_desktop || !nativeModelSettings) return;
  const choice = nativeModelChoice();
  connector.settings = choice ? {profile: choice.model.profile_id, profile_name: choice.model.profile_id,
    context_target: choice.model.context_tokens, variant_id: choice.id, native_selection: true,
    revision: nativeModelSettings.selection.revision} : null;
}
async function refreshNativeModelSettings() {
  if (nativeModelSettingsRefresh) return nativeModelSettingsRefresh;
  nativeModelSettingsRefresh = (async () => {
    const result = await callConnector("/api/settings");
    if (!Array.isArray(result.catalog) || !(result.selection === null || (result.selection && typeof result.selection === "object"))) throw new Error("The model profile catalog is unavailable.");
    nativeModelSettings = result;
    applyNativeModelSettings();
    return result;
  })();
  try { return await nativeModelSettingsRefresh; }
  finally { nativeModelSettingsRefresh = null; }
}
function nativeAdmissionSignature(inventory) {
  const stable = rows => [...(rows || [])].sort((a,b)=>String(a.id).localeCompare(String(b.id)));
  let slots = {}; try { slots = JSON.parse(window.AgentSlots?.signature || '{}'); } catch { /* No current slot observation. */ }
  return JSON.stringify([connector?.execution_host_id,
    stable(connector?.native_agents).map(a=>[a.id,a.connection_id,a.model,a.configured,a.verified]),
    stable(inventory?.connections).map(c=>[c.id,c.can_chat,c.job?.id,c.job?.state,c.job?.status,c.job?.phase]),
    stable(slots.agents).map(a=>[a.id,a.connection_id,a.config_hash,a.enabled,a.verified]),
    stable(slots.jobs).map(j=>[j.id,j.agent_id,j.phase,j.status,j.state])]);
}
async function refreshNativeModelSettingsForAdmission(inventory) {
  if (!connector?.native_desktop) return;
  if (nativeModelAdmissionRefresh) {await nativeModelAdmissionRefresh;return refreshNativeModelSettingsForAdmission(inventory);}
  const signature=nativeAdmissionSignature(inventory);
  if (signature===nativeModelAdmissionSignature) return;
  nativeModelAdmissionSignature=signature;
  nativeModelAdmissionRefresh=(async()=>{
    try {
      await refreshNativeModelSettings();
      // Keep edits made while the metadata request was in flight, including
      // an unavailable selection. A passive refresh never saves or takes over.
      const preferred=profilePicker.value;
      const preserve=byId('profile-save-state')?.dataset.state==='dirty';
      renderProfiles(preserve ? preferred : nativeModelSettings?.selection?.variant_id);
      if (preserve && preferred && ![...profilePicker.options].some(option=>option.value===preferred)) {
        const missing=new Option('Unsaved selection · unavailable',preferred);missing.disabled=true;profilePicker.add(missing);profilePicker.value=preferred;byId('save-profile').disabled=true;
      }
      drawProfilesSummary();
      if (['The model profile catalog is unavailable.','Saved model settings are unavailable. Existing chats keep their selection.'].includes(receipt.textContent)) receipt.textContent='';
      if(typeof drawConnectionChoice==='function')drawConnectionChoice();
      if(typeof renderConversation==='function')renderConversation(currentChat(),observedTask);
    } catch(error) { /* Retain existing settings and unsaved edits; retry only on a new admission observation. */ }
  })();
  try {await nativeModelAdmissionRefresh;}finally{nativeModelAdmissionRefresh=null;}
}
function currentGpu() {
  return scan?.gpus.find(gpu => gpu.id === gpuPicker.value);
}

function renderProfiles(preferred) {
  const native = Boolean(connector?.native_desktop);
  gpuPicker.disabled = native;
  for (const field of [ramCap, vramCap]) if (field.closest("label")) field.closest("label").hidden = native;
  byId("save-profile").textContent = native ? "Save for new chats" : "Fit and save profile";
  if (native) {
    profilePicker.replaceChildren();
    for (const choice of nativeModelSettings?.catalog ?? []) { const option = new Option(nativeModelLabel(choice) + (choice.available ? "" : " · setup required"), choice.id); option.disabled = !choice.available; profilePicker.add(option); }
    if (!profilePicker.options.length) profilePicker.add(new Option("No configured model profiles", ""));
    profilePicker.value = nativeModelSettings?.catalog?.some(choice => choice.id === preferred) ? preferred : nativeModelSettings?.selection?.variant_id ?? "";
    byId("save-profile").disabled = !nativeModelChoice(profilePicker.value)?.available;
    byId("connector-hardware").textContent = "Choose a saved model profile. Saving applies to new chats; existing chats keep their current selection.";
    return;
  }
  const gpu = currentGpu();
  profilePicker.replaceChildren();
  if (!gpu?.profiles.length) profilePicker.add(new Option("No compatible saved profile", ""));
  for (const profile of gpu?.profiles ?? []) {
    const option = new Option(profile.name + (profile.installed ? "" : " · runtime missing"), profile.id);
    option.disabled = !profile.installed;
    profilePicker.add(option);
  }
  const preferredOption = [...profilePicker.options].find(item => item.value === preferred && !item.disabled);
  const selection = preferredOption ?? [...profilePicker.options].find(item => item.value && !item.disabled);
  if (selection) profilePicker.value = selection.value;
  byId("save-profile").disabled = !selection;
  byId("connector-hardware").textContent = gpu
    ? `${gpu.free_mib ?? "—"} / ${gpu.vram_mib ?? "—"} MiB GPU memory free · ${scan.ram_free_mib ?? "—"} / ${scan.ram_mib ?? "—"} MiB ${scan.execution_os === "windows" ? "Windows" : "WSL"} RAM available`
    : scan.execution_os === "windows" ? "No GPU was detected by this Windows desktop." : "No supported GPU was detected by the WSL host.";
}

function drawProfilesSummary() {
  if (connector?.native_desktop) {
    const choice = nativeModelChoice();
    savedProfile.hidden = !choice;
    savedProfile.textContent = choice ? `${nativeModelSettings.selection.revision ? "Saved for new chats" : "Startup default"} · ${nativeModelLabel(choice)}` : "";
    const pinned = observedTask?.id === currentChat()?.hostId && observedTask?.native_agent_selection;
    chatProfile.hidden = !pinned?.model;
    chatProfile.textContent = pinned?.model ? `This chat · ${pinned.model.profile_id} · ${pinned.model.context_tokens.toLocaleString()} pinned context` : "";
    const facts = byId("profile-facts");
    if (facts) facts.textContent = choice ? "Saved profile · runtime, cache and tool settings preserved" : "No model profile selected";
    return;
  }
  const settings = connector?.settings;
  savedProfile.hidden = !settings;
  const context = settings?.context_target ?? settings?.context_ceiling;
  savedProfile.textContent = settings ? [
    "Saved for new chats",
    settings.profile_name, settings.kv && settings.kv + " KV", settings.speculation,
    Number.isFinite(context) && context.toLocaleString() + " target context",
    Number.isFinite(settings.vram_cap_mib) ?
      settings.vram_cap_mib.toLocaleString() + " MiB VRAM allowance" : "Auto VRAM allowance",
    Number.isFinite(settings.host_cache_mib) && settings.host_cache_mib.toLocaleString() + " MiB fitted host cache",
  ].filter(Boolean).join(" · ") : "";
  const actual = connector && observedTask?.id === currentChat()?.hostId && observedTask?.context_tokens;
  chatProfile.hidden = !actual;
  chatProfile.textContent = actual ? "This chat · " + actual.toLocaleString() + " context" : "";
  const facts = byId("profile-facts");
  if (facts) facts.textContent = settings ? [Number.isFinite(context) && context.toLocaleString() + " context tokens", settings.kv && settings.kv + " KV", settings.speculation].filter(Boolean).join(" · ") : "";
}

function profileSaveState(text, state = "saved") {
  const status = byId("profile-save-state");
  status.textContent = text;
  status.dataset.state = state;
}
profileForm.addEventListener("input", () => profileSaveState("Unsaved changes", "dirty"));
profileForm.addEventListener("change", () => profileSaveState("Unsaved changes", "dirty"));

async function scanHardware() {
  try {
    scan = await callConnector("/api/hardware");
    if (connector.native_desktop) await refreshNativeModelSettings();
    const settings = connector.settings;
    const previous = gpuPicker.value || settings?.gpu;
    gpuPicker.replaceChildren();
    for (const gpu of scan.gpus) gpuPicker.add(new Option(gpu.name, gpu.id));
    const wanted = scan.gpus.find(gpu => gpu.id === previous) ??
      scan.gpus.find(gpu => gpu.profiles.some(profile => profile.installed)) ?? scan.gpus[0];
    if (wanted) gpuPicker.value = wanted.id;
    ramCap.value = settings?.ram_cap_mib ?? "";
    vramCap.value = settings?.vram_cap_mib ?? "";
    renderProfiles(connector.native_desktop ? nativeModelSettings?.selection?.variant_id : settings?.profile);
    profileForm.hidden = false;
    profileSaveState(settings ? "Saved profile" : "Choose and save a profile", settings ? "saved" : "dirty");
  } catch (error) {
    receipt.textContent = error.message;
  }
}

byId("pair-form").addEventListener("submit", event => {
  event.preventDefault();
  const field = byId("pair-key");
  const key = field.value.trim();
  field.value = "";
  connect(key);
});
byId("scan-hardware").addEventListener("click", scanHardware);
gpuPicker.addEventListener("change", () => renderProfiles());
byId("copy-pairing-key").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(pairingKey);
    receipt.textContent = "Pairing key copied. Enter it in Connector on your other device.";
  } catch {
    receipt.textContent = "The browser could not copy the pairing key.";
  }
});
profileForm.addEventListener("submit", async event => {
  event.preventDefault();
  const button = byId("save-profile");
  button.disabled = true;
  profileSaveState("Saving…", "saving");
  receipt.textContent = connector?.native_desktop ? "Saving the model selection…" : "Fitting and saving profile…";
  try {
    if (connector.native_desktop) {
      if (!nativeModelSettings?.selection || !nativeModelChoice(profilePicker.value)?.available) throw new Error("Select a verified native model variant.");
      const response = await callConnector("/api/settings", {variant_id: profilePicker.value,
        logical_agent_id: nativeModelSettings.selection.logical_agent_id, revision: nativeModelSettings.selection.revision});
      if (response.saved !== true) throw new Error("The host did not confirm this model selection.");
      nativeModelSettings.selection = response.selection;
      applyNativeModelSettings();
    } else connector.settings = await callConnector("/api/settings", {
      gpu: gpuPicker.value, profile: profilePicker.value, ram_cap_mib: ramCap.value === "" ? null : ramCap.valueAsNumber,
      vram_cap_mib: vramCap.value === "" ? null : vramCap.valueAsNumber,
    });
    drawProfilesSummary();
    receipt.textContent = "Profile saved. It applies when you send the first message in a new chat.";
    profileSaveState("Saved · applies to new chats");
    renderConversation(currentChat(), observedTask);
  } catch (error) {
    receipt.textContent = "Profile could not be saved. " + error.message;
    profileSaveState("Not saved · try again", "error");
  } finally {
    button.disabled = false;
  }
});

function workForTool(tool, category) {
  if (typeof tool !== "string") return null;
  if (/^memory\.compact(?:[.@#]|$)/.test(tool)) return ["compacting", "Compacting context"];
  if (/^research\.notes(?:[.@#]|$)/.test(tool)) return ["research-note", "Saving research notes"];
  if (tool.startsWith("artifact.")) return ["transfer", "Handling artifacts"];
  if (/^file\.(patch|write)(?:[.@#]|$)/.test(tool)) return ["typing", "Working with files"];
  if (/^(file\.read|document\.read|project\.(map|context|instructions))(?:[.@#]|$)/.test(tool)) return ["reading", "Reading"];
  if (/^skill(?:[.@#]|$)/.test(tool)) return ["skill", "Using a skill"];
  if (tool.startsWith("catalog.")) return ["searching", "Finding tools"];
  if (/^project\.(search|explore)(?:[.@#]|$)/.test(tool)) return ["searching", "Searching the project"];
  if (tool.startsWith("browser.")) return ["browsing", "Using the AI Browser"];
  if (tool.startsWith("research.")) return ["web-research", "Researching web sources"];
  if (/^(process\.|terminal\.)/.test(tool)) return ["running", "Running a command"];
  return null;
}

function animationFor(task) {
  if (!task) return ["idle", "Idle"];
  if (task.phase === "error" || task.phase === "failed") return ["attention", "Task needs attention"];
  if (task.phase === "complete") return ["complete", "Finished"];
  if (task.phase === "stopped") return ["idle", "Stopped"];
  if (task.phase === "stopping") return ["idle", "Stopping"];
  if (task.phase === "waiting_model") return ["thinking", "Waiting for model output"];
  if (task.phase === "starting") return ["running", "Starting the full platform"];
  if (task.phase === "thinking") return ["thinking", "Thinking"];
  if (task.phase === "compacting") return ["compacting", "Compacting context"];
  if (task.phase === "tool" && task.active_tool) {
    return workForTool(task.active_tool) ?? ["running", "Using " + task.active_tool];
  }
  return [task.active ? "thinking" : "idle", task.active ? "Working" : "Idle"];
}

let displayedWork = { chat: null, receipt: null, motion: null, until: 0 };

const activityOutcomes = [
  ["success", "✓", new Set(["passed", "read", "listed", "observed", "results_found", "retrieved",
    "captured", "unchanged", "exited", "completed", "finished", "settled", "checklist_submitted",
    "published", "semantic_published", "semantic_fallback_published"])],
  ["failure", "×", new Set(["failed", "denied", "rejected", "blocked", "http_error", "exit_nonzero",
    "signalled", "timed_out", "quarantined", "indexing_failed", "search_unavailable", "semantic_rejected"])],
  ["partial", "◐", new Set(["partial", "partial_read", "partial_results", "partial_failure",
    "mixed_results", "captions_unavailable"])],
  ["running", "●", new Set(["running", "queued", "indexing", "cancellation_requested", "staged"])],
];

async function downloadChatFile(chat, id, name, button, status, section = "files") {
  button.disabled = true;
  status.textContent = "";
  try {
    const response = await desktopFetch("/api/chat/" + chat + "/" + section + "/" + encodeURIComponent(id), {
      headers: { Authorization: "Bearer " + pairingKey }, cache: "no-store",
    });
    if (!response.ok) {
      let detail;
      try { detail = await response.json(); } catch { /* A proxy may return an empty error body. */ }
      throw new Error(typeof detail?.error === "string" ? detail.error : "The saved file is not available yet.");
    }
    const url = URL.createObjectURL(await response.blob());
    const link = document.createElement("a");
    link.href = url;
    link.download = name;
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 30000);
  } catch (error) {
    status.textContent = error.message;
  } finally {
    button.disabled = false;
  }
}

let filePreviewRequest = 0;
let filePreviewUrl = null;
const filePreview = document.createElement("dialog");
filePreview.className = "file-preview";
filePreview.setAttribute("aria-label", "File preview");
document.body.append(filePreview);
filePreview.addEventListener("close", () => {
  if (filePreview.open) return;
  filePreviewRequest++;
  if (filePreviewUrl) URL.revokeObjectURL(filePreviewUrl);
  filePreviewUrl = null;
  filePreview.replaceChildren();
});

function expandTextResult(title, text) {
  filePreviewRequest++;
  if (filePreviewUrl) URL.revokeObjectURL(filePreviewUrl);
  filePreviewUrl = null;
  filePreview.replaceChildren();
  const header = document.createElement("header");
  const heading = document.createElement("strong");
  heading.textContent = title;
  const close = document.createElement("button");
  close.type = "button";
  close.className = "button quiet";
  close.textContent = "Close";
  close.addEventListener("click", () => filePreview.close());
  header.append(heading, close);
  const body = document.createElement("div");
  body.className = "file-preview-body";
  const pre = document.createElement("pre");
  pre.textContent = text;
  body.append(pre);
  filePreview.append(header, body);
  if (!filePreview.open) filePreview.showModal();
}

async function previewChatFile(chat, file) {
  const request = ++filePreviewRequest;
  if (filePreviewUrl) URL.revokeObjectURL(filePreviewUrl);
  filePreviewUrl = null;
  filePreview.replaceChildren();
  const header = document.createElement("header");
  const title = document.createElement("strong");
  title.textContent = file.path || file.name;
  const close = document.createElement("button");
  close.type = "button";
  close.className = "button quiet";
  close.textContent = "Close";
  close.addEventListener("click", () => filePreview.close());
  header.append(title, close);
  const body = document.createElement("div");
  body.className = "file-preview-body";
  body.textContent = "Loading preview…";
  const status = document.createElement("p");
  status.setAttribute("role", "status");
  const footer = document.createElement("footer");
  const download = document.createElement("button");
  download.className = "button quiet";
  download.textContent = "Download";
  download.addEventListener("click", () => downloadChatFile(chat, file.id, (file.name || file.path).split("/").at(-1),
    download, status, file.attachment ? "attachments" : "files"));
  footer.append(status, download);
  filePreview.append(header, body, footer);
  if (!filePreview.open) filePreview.showModal();
  try {
    const section = file.attachment ? "attachments" : "files";
    const response = await desktopFetch("/api/chat/" + chat + "/" + section + "/" + encodeURIComponent(file.id), {
      headers: {Authorization: "Bearer " + pairingKey}, cache: "no-store"
    });
    if (!response.ok) throw new Error("Could not load this file. Close and reopen to retry.");
    const reader = response.body.getReader();
    const chunks = [];
    let size = 0;
    const limit = 8 * 1024 * 1024;
    while (true) {
      const next = await reader.read();
      if (next.done) break;
      if (request !== filePreviewRequest) {
        await reader.cancel();
        return;
      }
      size += next.value.length;
      if (size > limit) {
        await reader.cancel();
        throw new Error("This file exceeds the 8 MiB preview limit. Use Download to open it.");
      }
      chunks.push(next.value);
    }
    if (request !== filePreviewRequest || !filePreview.open) return;
    const blob = new Blob(chunks);
    const name = (file.name || file.path || "").toLowerCase();
    body.replaceChildren();
    if (/\.(png|jpe?g|gif|webp)$/.test(name)) {
      const image = document.createElement("img");
      filePreviewUrl = URL.createObjectURL(blob);
      image.src = filePreviewUrl;
      image.alt = file.path || file.name;
      image.onerror = () => { body.textContent = "Image preview unavailable. Use Download."; };
      body.append(image);
    } else if (/\.(txt|md|json|jsonl|csv|log|py|rs|js|ts|tsx|jsx|html|css|yaml|yml|toml|xml|svg|sh|ps1|cmd|c|h|cpp|sql|gd|ini)$/.test(name) ||
               /^text\//.test(response.headers.get("Content-Type") || "")) {
      const text = await blob.text();
      if (request !== filePreviewRequest) return;
      const pre = document.createElement("pre");
      pre.textContent = text.slice(0, 200000);
      body.append(pre);
      if (text.length > 200000) status.textContent = "Preview shortened to 200,000 characters. Download contains the retained file.";
    } else {
      body.textContent = "Preview is available for images, source code and text files. Download this file to open it in its application.";
    }
  } catch (error) {
    if (request === filePreviewRequest) body.textContent = error.message;
  }
}

function fileButton(chat, file, status) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "button quiet";
  button.textContent = "Download";
  button.setAttribute("aria-label", "Download " + file.path);
  button.addEventListener("click", () =>
    downloadChatFile(chat, file.id, (file.name || file.path || "download").split("/").at(-1), button, status,
      file.attachment ? "attachments" : "files"));
  return button;
}

const nativeFileInventories = new Map();
function nativeFileInventory(chat, task) {
  const key = (connector?.execution_host_id || "native-host") + ":" + chat;
  let page = nativeFileInventories.get(key);
  if (!page) {
    page = { files: [], cursor: null, hasOlder: false, head: null, loading: false };
    nativeFileInventories.set(key, page);
  }
  const incoming = Array.isArray(task?.files) ? task.files : [];
  const head = JSON.stringify([incoming.map(file => file.id), task?.files_cursor, task?.files_has_older]);
  if (head !== page.head) {
    page.head = head;
    page.cursor = task?.files_cursor;
    page.hasOlder = task?.files_has_older === true;
    page.files = [...new Map([...incoming, ...page.files].map(file => [file.id, file])).values()];
  }
  return page;
}
async function loadOlderNativeFiles(chat, task, redraw, button, status) {
  const page = nativeFileInventory(chat, task);
  if (page.loading || !page.hasOlder || !page.cursor) return;
  page.loading = true;
  button.disabled = true;
  const head = page.head, cursor = page.cursor;
  try {
    const older = await callConnector("/api/chat/" + encodeURIComponent(chat) + "/files?before=" + encodeURIComponent(cursor));
    page.files = [...new Map([...page.files, ...(older.files || [])].map(file => [file.id, file])).values()];
    if (head === page.head) {
      page.cursor = older.files_cursor;
      page.hasOlder = older.files_has_older === true;
    }
    redraw();
  } catch (error) {
    status.textContent = error.message;
  } finally {
    page.loading = false;
    button.disabled = false;
  }
}
function drawChatFiles(task) {
  const list = byId("chat-files-list");
  const page = connector?.native_desktop && task?.id ? nativeFileInventory(task.id, task) : null;
  const files = [
    ...(task?.attachments ?? []).map(file => ({ ...file, attachment: true })),
    ...(page?.files ?? task?.files ?? []),
  ];
  const key = JSON.stringify([task?.id ?? null, files, page?.cursor, page?.hasOlder]);
  if (list.dataset.files === key) return;
  list.dataset.files = key;
  list.dataset.chatId = task?.id || "";
  const status = byId("file-download-status");
  status.textContent = "";
  byId("chat-files-empty").hidden = files.length > 0 || page?.hasOlder === true;
  const transcript = byId("download-chat");
  transcript.hidden = !task?.id || Boolean(task?.local_chat_bridge);
  transcript.onclick = task
    ? () => downloadChatFile(task.id, "transcript", "Chat.md", transcript, status)
    : null;
  list.replaceChildren(...files.map(file => {
    const row = document.createElement("li");
    const name = document.createElement("span");
    name.textContent = file.attachment ? file.name : file.path;
    const preview = document.createElement("button");
    preview.type = "button";
    preview.className = "file-preview-link";
    preview.textContent = name.textContent;
    preview.title = "Preview " + name.textContent;
    preview.addEventListener("click", () => previewChatFile(task.id, file));
    row.append(mediaIcon(attachmentKind(file)), preview, fileButton(task.id, file, status));
    return row;
  }));
  if (page?.hasOlder) {
    const row = document.createElement("li"), more = document.createElement("button");
    more.type = "button"; more.className = "button quiet"; more.textContent = "Load older files";
    more.addEventListener("click", () => loadOlderNativeFiles(task.id, task, () => {
      if (list.dataset.chatId === task.id) drawChatFiles(task);
    }, more, status));
    row.append(more); list.append(row);
  }
  if (task?.files_error) status.textContent = task.files_error;
}

function renderActivityDetail(body, detail, chat) {
  body.replaceChildren();
  if (detail.fields.length) {
    const fields = document.createElement("dl");
    for (const { label, value } of detail.fields) {
      const key = document.createElement("dt");
      const item = document.createElement("dd");
      key.textContent = label;
      item.textContent = value;
      fields.append(key, item);
    }
    body.append(fields);
  }
  if (detail.sources.length) {
    const sources = document.createElement("ul");
    sources.className = "activity-sources";
    sources.setAttribute("aria-label", "Sources");
    for (const source of detail.sources) {
      if (!/^https?:\/\//i.test(source.url)) continue;
      const row = document.createElement("li");
      const link = document.createElement("a");
      link.href = source.url;
      link.textContent = source.title;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      const address = document.createElement("span");
      address.textContent = source.url;
      row.append(link, address);
      sources.append(row);
    }
    if (sources.childElementCount) body.append(sources);
  }
  for (const excerpt of [detail.excerpt, ...(detail.excerpts ?? [])].filter(Boolean)) {
    const holder=excerpt.collapsed?document.createElement('details'):body;
    if(excerpt.collapsed){const summary=document.createElement('summary');summary.textContent=excerpt.label;holder.append(summary);body.append(holder);}
    const label = document.createElement("p");
    const code = document.createElement("pre");
    label.textContent = excerpt.label;
    code.textContent = excerpt.text;
    if (excerpt.label === "Diff") {
      code.replaceChildren();
      for (const line of excerpt.text.split("\n")) {
        const row = document.createElement("span");
        row.className = line.startsWith("+") ? "diff-added" : line.startsWith("-") ? "diff-removed" : "diff-context";
        row.textContent = line + "\n";
        code.append(row);
      }
    }
    const expand = document.createElement("button");
    expand.type = "button";
    expand.className = "button quiet";
    expand.textContent = "Expand";
    expand.setAttribute("aria-label", "Expand " + excerpt.label);
    expand.addEventListener("click", () => expandTextResult(excerpt.label, excerpt.text));
    holder.append(label, expand, code);
  }
  for (const stream of detail.streams ?? []) {
    const section=document.createElement('section'),label=document.createElement('strong'),pre=document.createElement('pre'),note=document.createElement('p');
    section.className='process-stream';label.textContent=stream.label;pre.textContent=stream.text || (stream.available?'No output captured.':'Output was not retained for this result.');
    const notes=[];if(Number.isFinite(stream.total_bytes))notes.push(stream.total_bytes.toLocaleString()+' bytes produced');if(stream.capture_truncated)notes.push('Capture shortened; retained log contains only captured bytes');if(stream.preview_truncated)notes.push('Preview shortened');note.textContent=notes.join(' · ');note.className='muted';section.append(label,pre);if(note.textContent)section.append(note);
    if(stream.download && Number.isInteger(detail.ordinal)){
      const download=document.createElement('button');download.type='button';download.className='button quiet';download.textContent='Download retained '+stream.name;
      download.addEventListener('click',async()=>{download.disabled=true;try{const response=await desktopFetch('/api/chat/'+chat+'/activity/'+detail.ordinal+'/'+stream.name,{headers:{Authorization:'Bearer '+pairingKey},cache:'no-store'});if(!response.ok)throw new Error('Log download failed');const url=URL.createObjectURL(await response.blob()),link=document.createElement('a');link.href=url;link.download=stream.name+'-'+detail.ordinal+'.log';link.click();setTimeout(()=>URL.revokeObjectURL(url),30000);}catch(e){note.textContent=e.message;}finally{download.disabled=false;}});section.append(download);
    }
    body.append(section);
  }
  if (detail.files?.length) {
    const status = document.createElement("p");
    status.className = "file-download-status";
    status.setAttribute("role", "status");
    for (const file of detail.files) body.append(fileButton(chat, file, status));
    body.append(status);
  }
  if (!body.childElementCount) body.textContent = "No additional detail was recorded.";
}

function activityRow(entry, chat, key) {
  const [tone, symbol] = activityOutcomes.find(([, , statuses]) => statuses.has(entry.status))
    ?? ["neutral", "•"];
  const item = document.createElement("li");
  item.dataset.outcome = tone;
  item.dataset.receipt = key;
  const disclosure = document.createElement("details");
  const summary = document.createElement("summary");
  const icon = document.createElement("span");
  icon.className = "activity-symbol";
  icon.setAttribute("aria-hidden", "true");
  icon.textContent = symbol;
  const tool = document.createElement("span");
  tool.className = "activity-tool";
  tool.textContent = ({'research.notes':'Research note'})[entry.tool] || entry.tool;
  const category = trackingKind(entry.tool);
  if (entry.tool) {
    const glyph = document.createElement("span");
    setTrackingIcon(glyph, category, "static");
    tool.prepend(glyph);
  }
  summary.append(icon, tool);
  if (entry.status) {
    const status = document.createElement("span");
    status.className = "activity-outcome";
    status.textContent = entry.tool==='process.job' && entry.ordinal!=null && entry.status==='running'
      ? 'Observed running' : entry.status.replaceAll("_", " ");
    summary.append(status);
  }
  const body = document.createElement("div");
  body.className = "activity-detail";
  disclosure.append(summary, body);
  item.append(disclosure);
  let loading = false;
  let loaded = false;
  let refreshTimer;
  let detailSignature;
  async function loadDetail() {
    if (!disclosure.open || loading || (loaded && entry.tool !== 'communication.send')) return;
    if (entry.ordinal == null) {
      body.textContent = "This tool is running. Its receipt and details appear when it returns.";
      return;
    }
    loading = true;
    if(!loaded)body.textContent = "Loading details…";
    try {
      const detail = await callConnector("/api/chat/" + chat + "/activity/" + entry.ordinal);
      const nextSignature=JSON.stringify(detail);
      if(nextSignature!==detailSignature){renderActivityDetail(body, detail, chat);detailSignature=nextSignature;}
      loaded = true;
      if(detail.refreshable && disclosure.open && disclosure.isConnected)refreshTimer=setTimeout(()=>{if(disclosure.open&&disclosure.isConnected&&!document.hidden)loadDetail();},5000);
    } catch (error) {
      body.textContent = error.message;
    } finally {
      loading = false;
    }
  }
  disclosure.addEventListener("toggle",()=>{
    clearTimeout(refreshTimer);
    if(disclosure.open)loadDetail();
  });
  return item;
}

const reduceMascotMotion = matchMedia("(prefers-reduced-motion: reduce)");
const syncDesktopVisibility = () =>
  document.documentElement.toggleAttribute("data-desktop-inactive", document.hidden);
document.addEventListener("visibilitychange", syncDesktopVisibility);
syncDesktopVisibility();

function switchMascotPose(mascot, pose) {
  if (mascot.id === "work-mascot" && typeof setOfficeActivity === "function") {
    setOfficeActivity(pose);
    return;
  }
  const current = mascot.querySelector(".mascot-frame");
  if (current) current.dataset.motion = pose;
}

function refreshNativeWorkActivity(task, activity) {
  if (!connector?.native_desktop || !task?.id) return null;
  let feed = activity.nativeFeed;
  if (feed?.chat !== task.id) {
    feed = {chat:task.id, events:new Map(), older:new Map(), pending:false,
      loaded:false, lastRequest:-Infinity, signature:null, before:null, hasOlder:false, error:null};
    activity.nativeFeed = feed;
  }
  const now = performance.now();
  // The normal projection is preferred. The native read fallback is only
  // needed when no retained actions were attached (for example after restart).
  const projected = retainedToolActivity(task);
  if (projected.length && !task.activity_error) {
    feed.events = new Map(projected.map(row => [row.ordinal,row]));
    if (!feed.older.size && task.work_history) {
      feed.before = task.work_history.before;
      feed.hasOlder = Boolean(task.work_history.has_older);
    }
    feed.loaded = true;
    feed.error = null;
    return feed;
  }
  const signature = JSON.stringify([task.history_revision, task.activity_sequence,
    task.native_worker?.last_model_turn, task.phase, task.active_tool]);
  const delay = task.active ? 1800 : 5000;
  if (feed.pending || now - feed.lastRequest < delay ||
      (feed.loaded && feed.signature === signature && !feed.error && now - feed.lastRequest < 15000)) return feed;
  feed.pending = true;
  feed.lastRequest = now;
  callConnector("/api/native/activity", {action:"history",chat_id:task.id,before:null,limit:100})
    .then(page => {
      if (activity.nativeFeed !== feed || currentChat()?.hostId !== task.id) return;
      if (!Array.isArray(page.events) || page.events.length > 100) throw new Error("Invalid tool activity page.");
      if (feed.generation && feed.generation !== page.generation) feed.older.clear();
      feed.generation = page.generation;
      feed.events = new Map(page.events.filter(row => ["tool", "compaction"].includes(row.kind)).map(row => [row.ordinal,row]));
      feed.before = feed.older.size ? feed.before : page.before;
      feed.hasOlder = feed.older.size ? feed.hasOlder : Boolean(page.has_older);
      feed.loaded = true;
      feed.signature = signature;
      feed.error = null;
    })
    .catch(error => {
      if (activity.nativeFeed === feed) feed.error = error.message || "Tool tracking is temporarily unavailable.";
    })
    .finally(() => {
      feed.pending = false;
      if (activity.nativeFeed === feed && currentChat()?.hostId === task.id) drawWork(observedTask?.id === task.id ? observedTask : task);
    });
  return feed;
}

function drawWork(task) {
  const [animation, label] = animationFor(task);
  const chat = task?.id ?? null;
  const toolActivity = retainedToolActivity(task);
  const latest = toolActivity.at(-1);
  const receipt = latest?.ordinal ?? null;
  const now = performance.now();
  if (displayedWork.chat !== chat || ["idle", "attention"].includes(animation)) {
    displayedWork = { chat, receipt, motion: null, until: 0 };
  } else if (latest && displayedWork.receipt !== receipt) {
    // Fast tools can finish between polls. Show their motion briefly while
    // keeping the live status label on the phase the runner actually reports.
    const motion = workForTool(latest.tool, latest.category)?.[0];
    displayedWork = { chat, receipt, motion, until: now + 1600 };
  }
  const motion = ["thinking", "complete"].includes(animation) && displayedWork.until > now
    ? displayedWork.motion ?? animation
    : animation;
  switchMascotPose(byId("work-mascot"), motion);
  const appBar = document.querySelector(".app-bar");
  appBar.dataset.activity = motion === "attention" ? "idle" : motion;
  const avatar = ["queued", "starting"].includes(task?.phase)
    ? "notice" : {
      idle: "idle", attention: "attention", complete: "complete", thinking: "thinking", typing: "typing",
      compacting: "compacting", "web-research": "web-research",
      "research-note": "research-note", transfer: "transfer", searching: "searching",
      browsing: "web-research", desktop: "running", running: "running",
    }[motion] ?? "attentive";
  switchMascotPose(byId("toolbar-mascot"), avatar);
  const status = byId("work-state");
  if (status.textContent !== label) status.textContent = label;
  status.dataset.phase = task?.phase ?? "idle";
  const workError = byId("work-error");
  const errorText = task?.error ?? "";
  if (workError.textContent !== errorText) workError.textContent = errorText;
  workError.hidden = !errorText;
  const activity = byId("live-work-activity");
  const nativeFeed = refreshNativeWorkActivity(task, activity);
  let trackingStatus = byId("work-tracking-status");
  if (!trackingStatus) {
    trackingStatus = document.createElement("p");
    trackingStatus.id = "work-tracking-status";
    trackingStatus.className = "work-tracking-status";
    trackingStatus.setAttribute("role", "status");
    activity.before(trackingStatus);
  }
  trackingStatus.textContent = nativeFeed?.error
    ? "Tool tracking temporarily unavailable · saved actions are kept below."
    : nativeFeed && !nativeFeed.loaded ? "Loading tool actions…" : "";
  trackingStatus.hidden = !trackingStatus.textContent;
  const work = [...(task?.messages ?? [])].reverse().find(row => row.role === "work")?.work;
  const historyKey = chat + "/" + (work?.request_id ?? "");
  if (activity.historyKey !== historyKey) {
    activity.historyKey = historyKey;
    activity.earlierEntries = new Map();
    activity.earlierCursor = work?.before;
    activity.hasEarlier = Boolean(work?.has_older);
  }
  let earlierButton = byId("work-earlier-actions");
  if (!earlierButton) {
    earlierButton = document.createElement("button");
    earlierButton.id = "work-earlier-actions";
    earlierButton.className = "button quiet";
    earlierButton.textContent = "Earlier actions";
    activity.after(earlierButton);
  }
  earlierButton.hidden = nativeFeed ? !nativeFeed.hasOlder : !activity.hasEarlier;
  earlierButton.onclick = async () => {
    if (earlierButton.disabled || (!nativeFeed && !work?.request_id)) return;
    earlierButton.disabled = true;
    try {
      if (nativeFeed) {
        const page = await callConnector("/api/native/activity", {action:"history",chat_id:chat,before:nativeFeed.before,limit:100});
        if (activity.nativeFeed !== nativeFeed || page.generation !== nativeFeed.generation) return;
        for (const event of page.events) if (["tool", "compaction"].includes(event.kind)) nativeFeed.older.set(event.ordinal,event);
        nativeFeed.before = page.before;
        nativeFeed.hasOlder = Boolean(page.has_older);
        drawWork(observedTask?.id === chat ? observedTask : task);
        return;
      }
      const query = activity.earlierCursor ? "?" + new URLSearchParams({before: activity.earlierCursor}) : "";
      const page = await callConnector(`/api/chat/${chat}/work/${work.request_id}${query}`);
      if (activity.historyKey !== historyKey) return;
      for (const event of page.events) if (event.kind === "tool") activity.earlierEntries.set(event.ordinal, event);
      activity.earlierCursor = page.before;
      activity.hasEarlier = page.has_older;
      drawWork(task);
    } catch (error) {
      earlierButton.textContent = error.message + " · Retry";
    } finally { earlierButton.disabled = false; }
  };
  const merged = new Map(activity.earlierEntries);
  for (const event of nativeFeed?.older.values() ?? []) merged.set(event.ordinal,event);
  for (const event of nativeFeed?.events.values() ?? []) merged.set(event.ordinal,event);
  for (const event of toolActivity) merged.set(event.ordinal, event);
  const entries = [...merged.values()].sort((a, b) => b.ordinal - a.ordinal);
  if (task?.active_tool && task.phase === "tool") entries.unshift({ordinal:null,tool:task.active_tool,status:"running"});
  const key = JSON.stringify([chat, entries]);
  if (activity.dataset.entries === key) return;
  const retained = activity.dataset.chat === chat
    ? new Map([...activity.children].map(row => [row.dataset.receipt, row]))
    : new Map();
  activity.dataset.chat = chat ?? "";
  activity.dataset.entries = key;
  const focus = document.activeElement;
  const hadFocus = activity.contains(focus);
  activity.replaceChildren(...entries.map(entry => {
    const receiptKey = JSON.stringify([entry.ordinal, entry.tool, entry.status]);
    return retained.get(receiptKey) ?? activityRow(entry, chat, receiptKey);
  }));
  if (hadFocus && activity.contains(focus)) focus.focus({ preventScroll: true });
}

function renderConversation(chat, task) {
  if (!chat) return;
  const view = byId("connected-chat");
  const scroll = byId("chat-scroll");
  const followLatest = chatAtLatest();
  view.hidden = !connector || !task;
  byId("example-chat").hidden = connector || !chat.example;
  byId("example-work").hidden = connector || !chat.example;
  byId("idle-work").hidden = Boolean(connector || chat.example);
  byId("connected-work").hidden = !connector;
  byId("empty-chat").hidden = Boolean(task || (!connector && chat.example));
  if (connector) drawWork(task);
  drawChatHistory(chat, task);
  syncChatWorkState(task);
  observeChatStream(task);
  drawChatFiles(task);
  if (typeof drawAttachments === "function") drawAttachments(chat, task);
  const progress = byId("chat-progress");
  progress.dataset.phase = task?.phase ?? "queued";
  const thinkingSelect = byId("thinking-effort");
  const desiredThinking = chat.thinkingEffort === "max" ? "xhigh" : (chat.thinkingEffort ?? connector?.native_default_thinking ?? "xhigh");
  if ([...thinkingSelect.options].some(o => o.value === desiredThinking)) {
    thinkingSelect.value = desiredThinking;
  }
  const submitting = Boolean(pendingSend && pendingSend === chat.pendingMessage?.id);
  const stopping = (pendingStop !== null && pendingStop === chat.hostId) || task?.phase === "stopping";
  const busy = submitting || stopping ||
    ["queued", "starting", "thinking", "waiting_model", "working", "tool", "compacting"].includes(task?.phase);
  const progressLabel = {
    queued: "Waiting for Local AI",
    starting: "Starting the model",
    thinking: "Generating response",
    waiting_model: "Waiting for model output",
    working: "Working on your message",
    tool: "Using tools",
    compacting: "Updating context",
  }[task?.phase] ?? "Sending message";
  const label = byId("chat-progress-label");
  const statusLabel = stopping ? "Stopping" : progressLabel;
  if (label.textContent !== statusLabel) label.textContent = statusLabel;
  const hideProgress = !connector || !busy;
  const progressChanged = progress.hidden !== hideProgress;
  progress.hidden = hideProgress;
  view.setAttribute("aria-busy", String(busy));
  byId("goal-option").hidden = !connector;
  if (typeof renderGoalControl === "function") renderGoalControl(chat, task);
  byId("create-durable-goal").checked = Boolean(chat.createGoal);
  byId("resume-task").hidden = !connector || !task?.can_resume;
  const stopButton = byId("stop-task");
  stopButton.hidden = !connector || !(task?.can_stop || stopping);
  stopButton.disabled = Boolean(stopping || submitting);
  if (typeof setComposerAction === "function") setComposerAction(stopButton, "stop", stopping ? "Stopping…" : "Stop");
  const send = byId("send-message");
  const agentAvailability=window.AgentSlots?.availability(chat, task) ?? {allowed:true};
  const sendBlocked = Boolean(!(connector?.settings || connector?.native_chat_ready) || stopping ||
    pendingSend || !agentAvailability.allowed || (typeof attachmentsBlockingSend === "function" && attachmentsBlockingSend(chat)));
  send.disabled = sendBlocked || (task ? promptSendMode(task) === "blocked" : connector?.runner_ready === false);
  send.hidden = false;
  renderPromptQueue(chat, task);
  byId("queue-message").hidden = !task?.can_queue;
  byId("queue-message").disabled = Boolean(stopping || pendingSend ||
    (typeof attachmentsBlockingSend === "function" && attachmentsBlockingSend(chat)) || !task?.can_queue);
  if (connector) {
    byId("connector-status").textContent = task?.error || agentAvailability.message || (
      !(connector.settings || connector.native_chat_ready) ? "Choose a GPU and profile in Settings → Connector." :
      !task && connector.runner_ready === false ? "Preparing the full desktop runner." :
      task?.phase === "stopped" ? (task.can_resume ? "Stopped · Resume from the last checkpoint." :
        "Stopped · The chat was saved before a recovery checkpoint was available.") :
      task ? "" : connector.pod_connected ? `Connected · Remote GPU Pod${connector.active_model_name ? " (" + connector.active_model_name + ")" : ""}.` : "Connected · The controller retains this chat.");
  }
  if (followLatest && progressChanged) scroll.scrollTop = scroll.scrollHeight;
  document.dispatchEvent(new CustomEvent("desktop-chat-rendered"));
}

async function refreshTask() {
  if (!connector || pollPending) return;
  const chat = currentChat();
  if (!chat?.hostId || pendingStop === chat.hostId) return;
  pollPending = true;
  try {
    const task = await callConnector("/api/chat/" + chat.hostId);
    if (currentChat() === chat && pendingStop !== chat.hostId) {
      updateSidebarRunning(chat.hostId, task.active === true);
      observedTask = task;
      if (task.native_desktop) chat.nativeAgentSelection = task.native_agent_selection;
      if (typeof recoverStagedAttachments === "function") recoverStagedAttachments(chat, task);
      if(task.agent_config){chat.agentHash=task.agent_config.config_hash;chat.agentConfig=task.agent_config;}
      renderConversation(chat, task);
      drawProfilesSummary();
    }
  } catch (error) {
    if (currentChat() === chat && error.status !== 404) {
      updateSidebarRunning(chat.hostId, false);
      trackingUnavailable(chat.hostId);
      byId("connector-status").textContent = error.message;
    }
  } finally {
    pollPending = false;
  }
}

byId("message-form").addEventListener("submit", async event => {
  event.preventDefault();
  const chat = currentChat();
  const prompt = byId("chat-draft").value.trim();
  const queued = event.submitter?.id === "queue-message";
  const resume = !queued && promptSendMode(observedTask) === "resume";
  if (!chat || !prompt || byId(queued ? "queue-message" : "send-message").disabled) return;
  chat.hostId ??= crypto.randomUUID();
  chat.hostName ??= prompt.slice(0, 60);
  const createGoal = Boolean(firstMessageGoalEligible(observedTask) && chat.createGoal);
  const thinkingEffort = chat.thinkingEffort ?? connector?.native_default_thinking ?? "xhigh";
  const attachments = typeof stagedAttachments === "function" ? stagedAttachments(chat).map(file => file.id) : [];
  const previous = chat.pendingMessage;
  const sameRequest = previous?.prompt === prompt && Boolean(previous.queued) === queued && previous.createGoal === createGoal &&
    previous.thinkingEffort === thinkingEffort && JSON.stringify(previous.attachments ?? []) === JSON.stringify(attachments);
  const requestId = sameRequest ? previous.id : crypto.randomUUID();
  chat.pendingMessage = { id: requestId, prompt, createGoal, thinkingEffort, attachments, queued };
  saveState();
  pendingSend = requestId;
  renderConversation(chat, observedTask);
  try {
    const result = await callConnector(queued ? "/api/prompt-queue" : "/api/messages",
      { action: "add", id: requestId, chat_id: chat.hostId, request_id: requestId, name: chat.hostName, project: chat.memoryProject ?? chat.project ?? "General", ...(connector?.native_desktop ? {project_id:projects.get(chat.project)?.nativeId ?? null, execution_host_id:connector.execution_host_id} : {}), text: prompt, create_goal: createGoal, thinking_effort: thinkingEffort, attachments, connection_id: chat.connectionId, agent_id: chat.agentId, resume });
    if (result.agent_id) {chat.agentId=result.agent_id;chat.agentAuto=false;chat.agentHash=result.agent_config?.config_hash;chat.agentConfig=result.agent_config;}
    if (result.history_pending && observedTask?.id === result.id) result.messages = observedTask.messages;
    if (typeof clearSentAttachments === "function") clearSentAttachments(chat);
    chat.draft = "";
    touchChat(chat);
    delete chat.pendingMessage;
    delete chat.createGoal;
    pendingSend = null;
    if (chat === currentChat()) {
      byId("chat-draft").value = "";
      observedTask = result;
      renderConversation(chat, result);
    }
    saveState();
    renderChats();
  } catch (error) {
    pendingSend = null;
    if (chat === currentChat()) {
      renderConversation(chat, observedTask);
      byId("connector-status").textContent = error.message;
    }
  }
});

byId("thinking-effort").addEventListener("change", event => {
  const chat = currentChat();
  if (!chat) return;
  chat.thinkingEffort = event.target.value;
  saveState();
});

function firstMessageGoalEligible(task) {
  if (!task) return true;
  return task.native_desktop === true && task.phase === "stopped" &&
    task.can_send === true && task.can_queue === false &&
    !task.native_core_bound && !task.durable_goal && !(task.messages || []).length &&
    !task.worker_attached && !task.native_launch_preparing && !task.goals_error &&
    !(task.prompt_queue || []).some(item => item.state === "queued" || item.state === "dispatching");
}

byId("create-durable-goal").addEventListener("change", event => {
  const chat = currentChat();
  if (chat) chat.createGoal = event.target.checked;
  saveState();
});

byId("stop-task").addEventListener("click", async () => {
  const chat = currentChat();
  if (!chat?.hostId || !observedTask?.can_stop || pendingStop) return;
  pendingStop = chat.hostId;
  renderConversation(chat, observedTask);
  let failure;
  try {
    const stopped = await callConnector("/api/stop", { chat_id: chat.hostId });
    if (chat === currentChat()) observedTask = stopped;
  } catch (error) {
    failure = error.message;
  } finally {
    pendingStop = null;
    if (chat === currentChat()) {
      renderConversation(chat, observedTask);
      drawProfilesSummary();
      if (failure) byId("connector-status").textContent = failure;
    }
  }
});

byId("resume-task").addEventListener("click", async () => {
  const chat = currentChat();
  if (!chat?.hostId) return;
  const button = byId("resume-task");
  button.disabled = true;
  try {
    const resumed = await callConnector("/api/resume", { chat_id: chat.hostId });
    if (chat === currentChat()) {
      observedTask = resumed;
      renderConversation(chat, resumed);
    }
  } catch (error) {
    byId("connector-status").textContent = error.message;
  } finally {
    button.disabled = false;
  }
});

let memoryAction = null;
let memoryBusy = false;
let memoryRefreshPending = false;

function memoryButton(label, action, entry, danger = false) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = danger ? "button danger" : "button quiet";
  button.textContent = label;
  button.addEventListener("click", () => openMemoryEditor(action, entry));
  return button;
}

function renderMemory({ saved, suggestions }) {
  const entries = (rows, suggested) => rows.map(entry => {
    const row = document.createElement("li");
    row.className = "settings-row";
    const info = document.createElement("div");
    const text = document.createElement("strong");
    text.textContent = entry.text;
    const source = document.createElement("p");
    source.className = "muted";
    source.textContent = suggested ? "From " + entry.chat :
      [new Date(entry.saved_at_ms).toLocaleDateString(), entry.kind ? `${entry.id} · revision ${entry.revision}` : ""].filter(Boolean).join(" · ");
    info.append(text, source);
    if (entry.sources?.length || entry.source) {
      const detail = document.createElement("details");
      const summary = document.createElement("summary");summary.textContent = "Source and revision";
      const content = document.createElement("pre");content.textContent = JSON.stringify({ sources: entry.sources ?? [], provenance: entry.source }, null, 2);
      detail.append(summary, content);info.append(detail);
    }
    const actions = document.createElement("div");
    actions.className = "memory-actions";
    if (suggested) {
      actions.append(memoryButton("Review", "approve", entry), memoryButton("Dismiss", "dismiss", entry));
    } else {
      actions.append(memoryButton("Edit", "edit", entry), memoryButton("Forget", "forget", entry, true));
    }
    row.append(info, actions);
    return row;
  });
  byId("saved-memory").replaceChildren(...entries(saved, false));
  byId("suggested-memory").replaceChildren(...entries(suggestions, true));
  byId("memory-suggestions").hidden = !suggestions.length;
  byId("memory-status").textContent = saved.length ? "" : "No memories saved.";
  byId("add-memory").disabled = false;
}

function memoryProjectForSelectedDesktop(id) {
  if (!connector?.native_desktop) return id;
  const project = projects.get(id);
  if (project?.nativeHost && project.nativeHost !== connector.execution_host_id) throw new Error("Choose a project on the selected desktop.");
  return project?.nativeId ?? id;
}

async function refreshOwnerMemory() {
  if (!connector) return;
  if (memoryBusy) { memoryRefreshPending = true; return; }
  memoryRefreshPending = false;
  memoryBusy = true;
  try {
    const shared = Boolean(connector.shared_memory_available);
    byId("memory-library-controls").hidden = !shared;
    const kind = byId("memory-kind").value;
    const previous = byId("memory-project").value || currentChat()?.project || currentChat()?.memoryProject || "General";
    const registeredScopes = new Map([...projects].filter(([, item]) => item.memoryProject && item.nativeHost === connector.execution_host_id).map(([id, item]) => [item.memoryProject, id]));
    const selected = registeredScopes.get(previous) ?? previous;
    const choices = new Map([...projects].filter(([, item]) => !connector.native_desktop || item.nativeHost === connector.execution_host_id || item.id === "General").map(([id, item]) => [id, item.name]));
    for (const [id, name] of Object.entries(state.memoryScopes)) {
      if (!choices.has(id) && !registeredScopes.has(id)) choices.set(id, name + " · unlinked scope");
    }
    // A retained memory scope is not an owner-created project. Keep it accessible
    // for review/edit/forget without manufacturing a project or deleting facts.
    for (const chat of state.chats) {
      const scope = chat.memoryProject;
      if (scope && !choices.has(scope) && !registeredScopes.has(scope)) choices.set(scope, scope + " · saved chat scope");
    }
    choices.set(selected, choices.get(selected) ?? (selected === "General" ? selected : selected + " · unlinked scope"));
    byId("memory-project").replaceChildren(...[...choices].map(([id, name]) => new Option(name, id, false, id === selected)));
    byId("memory-project-label").hidden = kind === "personal";
    byId("memory-scope-note").textContent = kind === "personal" ? "About me · Shared by this owner's chats and models. Relevant facts are supplied automatically." :
      kind === "core" ? "Always-visible rules · Shared by models working in this project. Compact core: 4 KiB; changes stay in the tail until compaction." :
      kind === "knowledge" ? "Knowledge · Reusable source-linked findings for this project. Repetition alone is not proof." :
      "Project rules · Retrieved by ID, keywords or meaning when relevant to this project.";
    const memoryProject = kind === "personal" ? "General" : memoryProjectForSelectedDesktop(selected);
    renderMemory(await callConnector(shared ? "/api/library?kind=" + kind + "&project=" + encodeURIComponent(memoryProject) : "/api/memory"));
  } catch (error) {
    byId("memory-status").textContent = error.message;
    byId("add-memory").disabled = true;
  } finally {
    memoryBusy = false;
    if (memoryRefreshPending) refreshOwnerMemory();
  }
}

let skillsRequest = 0;
let draftReview = null;

const comparisonForm = byId("skill-comparison-form");
const comparisonInputs = ["Validation 1", "Validation 2", "Holdout 1", "Holdout 2"].map(label => {
  const group = document.createElement("fieldset");
  const legend = document.createElement("legend");
  legend.textContent = label;
  const prompt = document.createElement("textarea");
  const expected = document.createElement("textarea");
  for (const [input, title, limit] of [[prompt, "Task prompt", 8000], [expected, "Exact expected reply", 2000]]) {
    const field = document.createElement("label");
    field.textContent = title;
    input.maxLength = limit;
    input.required = true;
    field.append(input);
    group.append(field);
  }
  group.prepend(legend);
  comparisonForm.append(group);
  return { prompt, expected };
});
const queueComparison = document.createElement("button");
queueComparison.type = "submit";
queueComparison.className = "button";
queueComparison.textContent = "Queue comparison";
comparisonForm.append(queueComparison);

let comparisonPoll;
function renderSkillComparison(draft, request) {
  clearTimeout(comparisonPoll);
  const section = byId("skill-comparison");
  section.hidden = !draft.baseline || !connector?.skill_revision_available;
  if (section.hidden) return;
  const comparison = draft.comparison;
  const active = comparison?.phase === "queued" || comparison?.phase === "running";
  const { version, candidate_version: candidate } = draft.baseline;
  const runs = comparison?.cases.flatMap(row => [row.reference, row.candidate])
    .filter(row => row.observation).length ?? 0;
  const result = comparison?.result;
  const status = byId("skill-comparison-status");
  const states = {
    queued: "Queued for the selected model.",
    running: "Running the paired cases.",
    needs_attention: comparison?.error,
    complete: result?.recommendation.recommend_candidate
      ? "Candidate passed the comparison." : "Installed version remains recommended.",
  };
  status.textContent = [`Version ${version} → ${candidate}`, comparison ? `${runs}/8 runs` : "",
    states[comparison?.phase]].filter(Boolean).join(" · ");
  byId("skill-comparison-input").hidden = draft.state !== "review" || active;
  byId("resume-skill-comparison").hidden = comparison?.phase !== "needs_attention";
  const panel = byId("skill-comparison-results");
  const open = new Set([...panel.querySelectorAll("details[open]")].map(item => item.dataset.case));
  panel.replaceChildren();
  if (result) {
    const reasons = document.createElement("p");
    reasons.className = "muted";
    reasons.textContent = result.recommendation.reasons.join(" · ");
    if (reasons.textContent) panel.append(reasons);
  }
  for (const row of comparison?.cases ?? []) {
    const details = document.createElement("details");
    details.dataset.case = row.id;
    details.open = open.has(row.id);
    const summary = document.createElement("summary");
    summary.textContent = row.id.replace("-", " ");
    details.append(summary);
    for (const [key, label] of [["reference", `Installed ${version}`], ["candidate", `Candidate ${candidate}`]]) {
      const run = row[key].observation?.run;
      const score = result?.comparison[key].cases[row.id]?.score;
      const heading = document.createElement("p");
      heading.className = "muted";
      heading.textContent = run
        ? `${label} · ${score == null ? "Finished" : score === 1000 ? "Pass" : "Fail"} · ${Math.round(run.elapsed_ms / 1000)} s · ${run.input_tokens.toLocaleString()} input tokens · ${run.tool_argument_errors} tool rejections`
        : `${label} · Pending`;
      details.append(heading);
      if (run) {
        const answer = document.createElement("pre");
        answer.className = "skill-draft-text";
        answer.textContent = run.answer || "The final turn had no reply.";
        details.append(answer);
      }
    }
    panel.append(details);
  }
  if (active) comparisonPoll = setTimeout(() => {
    if (draftReview === draft && request === skillsRequest && !byId("settings-skills-panel").hidden) {
      openSkillDraft(draft.chatId, draft.name, request);
    }
  }, 4000);
}

comparisonForm.addEventListener("submit", async event => {
  event.preventDefault();
  const draft = draftReview;
  if (!draft || draft.state !== "review") return;
  queueComparison.disabled = true;
  try {
    await callConnector("/api/skill-drafts/compare", {
      chat_id: draft.chatId, name: draft.name, revision: draft.revision,
      cases: comparisonInputs.map(({prompt, expected}) => ({prompt: prompt.value, expected: expected.value})),
    });
    if (draftReview === draft) {
      byId("skill-comparison-input").open = false;
      await openSkillDraft(draft.chatId, draft.name, skillsRequest);
    }
  } catch (error) {
    if (draftReview === draft) byId("skill-comparison-status").textContent = error.message;
  } finally {
    queueComparison.disabled = false;
  }
});

byId("resume-skill-comparison").addEventListener("click", async event => {
  const draft = draftReview;
  if (draft?.comparison?.phase !== "needs_attention") return;
  const button = event.currentTarget;
  button.disabled = true;
  try {
    await callConnector("/api/skill-drafts/compare/resume", {id: draft.comparison.id});
    if (draftReview === draft) await openSkillDraft(draft.chatId, draft.name, skillsRequest);
  } catch (error) {
    if (draftReview === draft) byId("skill-comparison-status").textContent = error.message;
  } finally {
    button.disabled = false;
  }
});

async function openSkillDraft(chatId, name, request) {
  const status = byId("skill-draft-status");
  try {
    const draft = await callConnector(`/api/chat/${chatId}/skill-drafts?name=${encodeURIComponent(name)}`);
    if (request !== skillsRequest) return;
    const sameDraft = draftReview?.chatId === chatId && draftReview?.name === name;
    if (!sameDraft) comparisonForm.reset();
    draftReview = { chatId, ...draft };
    renderSkillComparison(draftReview, request);
    byId("skill-draft-name").textContent = draft.name;
    byId("skill-draft-diff").textContent = draft.diff || "The draft matches its template.";
    byId("skill-draft-text").textContent = draft.text;
    byId("publish-skill-draft").hidden = draft.state !== "review" ||
      (draft.baseline && draft.qualified?.revision !== draft.revision);
    byId("skill-draft-review").hidden = false;
    status.textContent = draft.state === "editing" ? "Ask the AI to submit this draft when it is ready." : "";
  } catch (error) {
    if (request === skillsRequest) status.textContent = error.message;
  }
}

async function refreshSkillDrafts(chat, request) {
  clearTimeout(comparisonPoll);
  const panel = byId("skill-builder-panel");
  panel.hidden = !connector?.skill_builder_available || !chat?.hostId;
  draftReview = null;
  byId("skill-draft-review").hidden = true;
  const list = byId("skill-draft-list");
  list.replaceChildren();
  if (panel.hidden) return;
  const status = byId("skill-draft-status");
  try {
    const { drafts } = await callConnector(`/api/chat/${chat.hostId}/skill-drafts`);
    if (request !== skillsRequest) return;
    status.textContent = drafts.length ? "" : "Ask the AI to build a skill in this chat.";
    list.replaceChildren(...drafts.map(draft => {
      const row = document.createElement("li");
      row.className = "settings-row";
      const button = document.createElement("button");
      button.type = "button";
      button.className = "button quiet";
      button.textContent = draft.name;
      button.addEventListener("click", () => openSkillDraft(chat.hostId, draft.name, request));
      const label = document.createElement("span");
      label.className = "muted";
      label.textContent = { editing: "Editing", review: "Ready for review", published: "Published" }[draft.state];
      row.append(button, label);
      return row;
    }));
  } catch (error) {
    if (request === skillsRequest) status.textContent = error.message;
  }
}

byId("refresh-skill-drafts").addEventListener("click", refreshSkills);
byId("publish-skill-draft").addEventListener("click", async event => {
  const draft = draftReview;
  if (!draft || draft.state !== "review") return;
  const button = event.currentTarget;
  button.disabled = true;
  try {
    const result = await callConnector("/api/skill-drafts/publish", {
      chat_id: draft.chatId, name: draft.name, revision: draft.revision,
    });
    if (draftReview !== draft) return;
    await refreshSkills();
    if (currentChat()?.hostId === draft.chatId) {
      byId("skill-draft-status").textContent = `Published ${result.name} ${result.version}.`;
    }
  } catch (error) {
    if (draftReview === draft) byId("skill-draft-status").textContent = error.message;
  } finally {
    button.disabled = false;
  }
});

function renderSkills(catalog, thisChat) {
  const scope = thisChat ? "This chat" : "New chats";
  const runner = catalog.runner ? " · Runner " + catalog.runner.slice(0, 8) : "";
  const state = !catalog.catalog_available ? " · Catalog unavailable" :
    catalog.skills.length ? "" : " · No skills available";
  byId("skills-status").textContent = scope + runner + state;
  byId("skills-list").replaceChildren(...catalog.skills.map(skill => {
    const row = document.createElement("li");
    row.className = "settings-row";
    const details = document.createElement("div");
    const name = document.createElement("strong");
    name.textContent = skill.name;
    details.append(name);
    for (const line of [skill.description, skill.versions.length > 1 ?
      "Versions: " + skill.versions.join(", ") : "", skill.access]) {
      if (!line) continue;
      const text = document.createElement("p");
      text.className = "muted";
      text.textContent = line;
      details.append(text);
    }
    const version = document.createElement("span");
    version.className = "muted";
    version.textContent = "Default " + skill.default_version;
    const actions = document.createElement("div");
    actions.append(version);
    const chat = currentChat();
    if (!thisChat && chat?.hostId && skill.revisable && connector?.skill_revision_available) {
      const fork = document.createElement("button");
      fork.className = "button quiet";
      fork.type = "button";
      fork.textContent = "Fork to this chat";
      fork.addEventListener("click", async () => {
        fork.disabled = true;
        try {
          await callConnector("/api/skill-drafts/fork", {
            chat_id: chat.hostId, name: skill.name, version: skill.default_version,
          });
          if (currentChat()?.hostId === chat.hostId) {
            await refreshSkills();
            await openSkillDraft(chat.hostId, skill.name, skillsRequest);
          }
        } catch (error) {
          byId("skill-draft-status").textContent = error.message;
        } finally {
          fork.disabled = false;
        }
      });
      actions.append(fork);
    }
    row.append(details, actions);
    return row;
  }));
}

async function refreshSkills() {
  const request = ++skillsRequest;
  const selector = byId("skills-scope");
  const chat = currentChat();
  const drafts = refreshSkillDrafts(chat, request);
  selector.hidden = !connector || !chat?.hostId;
  const thisChat = !selector.hidden && selector.value === "chat";
  const status = byId("skills-status");
  byId("skills-list").replaceChildren();
  if (!connector) {
    status.textContent = "Connect to the host to see available skills.";
    return;
  }
  status.textContent = "Loading skills…";
  try {
    const url = thisChat ? "/api/chat/" + chat.hostId + "/skills" : "/api/skills";
    const catalog = await callConnector(url);
    if (request === skillsRequest) renderSkills(catalog, thisChat);
  } catch (error) {
    if (request === skillsRequest) status.textContent = error.message || "Could not load the skill catalog.";
  }
  await drafts;
}


function informationRows(id, rows) {
  const list = byId("information-" + id);
  list.replaceChildren(...rows.map(([label, value]) => {
    const row = document.createElement("div");
    row.className = "settings-row";
    const term = document.createElement("dt");
    const detail = document.createElement("dd");
    term.textContent = label;
    detail.textContent = value ?? "—";
    row.append(term, detail);
    return row;
  }));
}

let informationRequest = 0;
async function refreshInformation() {
  const status = byId("information-status");
  const request = ++informationRequest;
  if (!connector) {
    status.textContent = "Connect to the host to view platform information.";
    for (const group of ["platform", "profile", "devices"]) informationRows(group, []);
    byId("information-profile-scope").textContent = "";
    return;
  }
  status.textContent = "Loading information…";
  try {
    const chat = currentChat()?.hostId;
    const { platform, profile, devices } = await callConnector(
      "/api/information" + (chat ? "?chat_id=" + encodeURIComponent(chat) : ""));
    if (request !== informationRequest) return;
    const count = value => Number.isFinite(value) ? value.toLocaleString() : null;
    const mib = value => Number.isFinite(value) ? count(value) + " MiB" : null;
    const gib = value => Number.isFinite(value) ? (value / 1024).toLocaleString(
      undefined, { maximumFractionDigits: 1 }) + " GiB" : null;
    const kv = (k, v) => k && v ? (k === v ? k : `K ${k} / V ${v}`) : null;
    informationRows("platform", [
      ["Checkpoint", platform.milestone],
      ["Platform version", platform.version],
      ["Desktop revision", platform.desktop_revision],
      ["Runner for new chats", platform.runner_revision],
      ...(platform.chat_revision ? [["Chat release revision", platform.chat_revision]] : []),
    ]);
    byId("information-profile-scope").textContent = profile.scope;
    informationRows("profile", [
      ["Profile", profile.name],
      ["Model", profile.model],
      ["Weight quantization", profile.quantization],
      ["Inference runtime", profile.runtime],
      ["Inference GPU", profile.device],
      ["Context target", count(profile.context_target)],
      ...(profile.context_actual == null ? [] : [["Measured context", count(profile.context_actual)]]),
      ["Batch size", count(profile.batch)],
      ["Microbatch size", count(profile.microbatch)],
      ["Prefix checkpoint interval", count(profile.checkpoint_step)],
      ["Main KV cache", kv(profile.kv_k, profile.kv_v)],
      ["Draft KV cache", kv(profile.draft_k, profile.draft_v)],
      ["Speculative decoding", profile.speculation],
      ["Draft depth", count(profile.draft_depth)],
      ["Host cache", mib(profile.host_cache_mib)],
      ["VRAM reserve", mib(profile.vram_reserve_mib)],
    ]);
    informationRows("devices", [
      ["CPU", devices.cpu],
      [devices.execution_os === "windows" ? "Windows logical CPUs" : "WSL logical CPUs", count(devices.logical_cpus)],
      ...devices.gpus.map((gpu, index) => [
        devices.gpus.length > 1 ? "GPU " + (index + 1) : "GPU",
        [gpu.name, gpu.architecture, gib(gpu.vram_mib)].filter(Boolean).join(" · "),
      ]),
      ["Windows RAM", gib(devices.windows_ram_mib)],
      ...(devices.execution_os === "windows" ? [["Windows storage", gib(devices.windows_disk_mib)]] : [
        ["WSL RAM", gib(devices.wsl_ram_mib)],
        ["WSL storage", gib(devices.wsl_disk_mib)],
      ]),
    ]);
    status.textContent = "";
  } catch (error) {
    if (request === informationRequest) status.textContent = error.message;
  }
}

function refreshVisibleSettings() {
  if (byId("settings-page").hidden) return;
  if (!byId("settings-information-panel").hidden) refreshInformation();
  else if (!byId("settings-skills-panel").hidden) refreshSkills();
  else if (!byId("settings-memory-panel").hidden) refreshOwnerMemory();
}

function openMemoryEditor(action, entry = null) {
  if (memoryBusy) return;
  memoryAction = { action, entry };
  const titled = {
    save: ["Add memory", "Save memory"], edit: ["Edit memory", "Save changes"],
    approve: ["Review suggestion", "Approve and save"],
    forget: ["Forget memory?", "Forget"], dismiss: ["Dismiss suggestion?", "Dismiss"],
  }[action];
  const confirmOnly = action === "forget" || action === "dismiss";
  const shared = Boolean(connector?.shared_memory_available);
  const kind = byId("memory-kind").value;
  byId("memory-text").maxLength = shared ? 6000 : 600;
  byId("memory-text-label").textContent = byId("memory-kind").selectedOptions[0].textContent;
  byId("memory-sources-label").hidden = !shared || kind !== "knowledge" || confirmOnly;
  byId("memory-sources").value = (entry?.sources ?? []).join("\n");
  byId("memory-dialog-title").textContent = titled[0];
  byId("save-memory").textContent = titled[1];
  byId("save-memory").className = action === "forget" ? "button danger" : "button primary";
  byId("memory-text-label").hidden = confirmOnly;
  const text = byId("memory-text");
  text.hidden = confirmOnly;
  text.disabled = confirmOnly;
  text.value = confirmOnly ? "" : entry?.text ?? "";
  byId("memory-confirmation").hidden = !confirmOnly;
  byId("memory-confirmation").textContent = confirmOnly ? entry.text : "";
  byId("memory-error").hidden = true;
  byId("memory-dialog").showModal();
  if (!confirmOnly) text.focus();
}

byId("open-settings").addEventListener("click", refreshVisibleSettings);
document.addEventListener("desktop-tab-changed", event => {
  if (event.detail.startsWith("settings-")) {
    refreshVisibleSettings();
  }
});
byId("refresh-information").addEventListener("click", refreshInformation);
byId("skills-scope").addEventListener("change", refreshSkills);
byId("add-memory").addEventListener("click", () => openMemoryEditor("save"));
byId("memory-kind").addEventListener("change", refreshOwnerMemory);
byId("memory-project").addEventListener("change", refreshOwnerMemory);
byId("memory-form").addEventListener("submit", async event => {
  event.preventDefault();
  if (!memoryAction || memoryBusy) return;
  const { action, entry } = memoryAction;
  const request = { action };
  if (connector?.shared_memory_available) {
    Object.assign(request, {kind: byId("memory-kind").value, project: byId("memory-project").value || "General", request_id: crypto.randomUUID()});
    if (request.kind === "knowledge" && ["save", "edit"].includes(action)) request.sources = byId("memory-sources").value.split("\n").map(line => line.trim()).filter(Boolean);
  }
  if (["save", "edit", "approve"].includes(action)) request.text = byId("memory-text").value.trim();
  if (["edit", "forget"].includes(action)) Object.assign(request, { id: entry.id, revision: entry.revision });
  if (["approve", "dismiss"].includes(action)) request.suggestion_id = entry.id;
  const button = byId("save-memory");
  memoryBusy = button.disabled = true;
  try {
    if (connector?.native_desktop) request.project = request.kind === "personal" ? "General" : memoryProjectForSelectedDesktop(request.project);
    renderMemory(await callConnector(connector?.shared_memory_available ? "/api/library" : "/api/memory", request));
    byId("memory-dialog").close();
    byId("add-memory").focus();
  } catch (error) {
    const message = byId("memory-error");
    message.textContent = error.message;
    message.hidden = false;
  } finally {
    memoryBusy = button.disabled = false;
    if (memoryRefreshPending) refreshOwnerMemory();
  }
});

document.addEventListener("desktop-chat-changed", event => {
  observedTask = null;
  drawProfilesSummary();
  renderConversation(event.detail, null);
  if (!byId("settings-page").hidden && !byId("settings-skills-panel").hidden) refreshSkills();
  refreshTask();
});
desktopReady.then(async () => {
  drawConnection();
  if (connectorHosted && (pairingKey || DeviceSession.active)) {
    await DeviceSession.ready;
    connect(pairingKey);
  }
});
document.addEventListener("desktop-backend-restored", async () => {
  if (connectorHosted && (pairingKey || DeviceSession.active)) await connect(pairingKey);
});
setInterval(refreshTask, 1800);
setInterval(async () => {
  if (!connector || document.hidden) return;
  try {
    const latest = await callConnector("/api/connector");
    const connChanged = connector.pod_connected !== latest.pod_connected ||
      connector.pod_mode !== latest.pod_mode ||
      connector.active_model_name !== latest.active_model_name;
    const redraw = connChanged || connector.runner_ready !== latest.runner_ready || connector.native_chat_ready !== latest.native_chat_ready ||
      connector.native_default_agent_id !== latest.native_default_agent_id || connector.native_connection_id !== latest.native_connection_id ||
      JSON.stringify(connector.native_agents) !== JSON.stringify(latest.native_agents) ||
      Boolean(connector.settings) !== Boolean(latest.native_desktop ? nativeModelChoice() : latest.settings);
    connector = latest;
    if (connChanged) drawConnection();
    await refreshNativeModelSettingsForAdmission(typeof connectionInventory === "undefined" ? null : connectionInventory);
    applyNativeModelSettings();
    if (latest.native_desktop) mergeNativeProjects(latest.projects, latest.execution_host_id);
    addHostChats(latest.chats, latest.deleted_chats);
    if (latest.native_desktop) restoreNativeProjectView();
    drawProfilesSummary();
    if (redraw) renderConversation(currentChat(), observedTask);
  } catch {
    runningSidebarChats.clear(); refreshSidebarRunning();
    // Keep the paired session and retry when the connector becomes reachable.
  }
}, 10000);
