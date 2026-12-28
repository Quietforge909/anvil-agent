"use strict";

const byId = (id) => document.getElementById(id);
const storageKey = "local-ai-desktop-preview-v1";
const projects = new Map([
  ["General", { id: "General", name: "General" }],
]);
const starters = [
  { id: "general-preview", project: "General", draft: "", example: false },
];
const examples = [];

let saved = null;
try {
  saved = JSON.parse(localStorage.getItem(storageKey));
} catch {
  // The interface can still run in a browser that blocks file storage.
}
const state = {
  project: typeof saved?.project === "string" ? saved.project : "General",
  chats: Array.isArray(saved?.chats) ? saved.chats.filter(chat => !(chat.example === true && !chat.hostId && !String(chat.draft || "").trim())) : starters,
  selectedChats: saved?.selectedChats ?? { General: starters[0].id },
  schedules: Array.isArray(saved?.schedules) ? saved.schedules.filter(schedule =>
    !examples.some(example => Object.keys(example).every(key => example[key] === schedule?.[key]))) : [],
  workWidth: Number.isFinite(saved?.workWidth) ? saved.workWidth : 360,
  workCollapsed: typeof saved?.workCollapsed === "boolean" ? saved.workCollapsed : matchMedia("(max-width:639px)").matches,
  startupView: saved?.startupView === "hardware" ? "hardware" : "main",
  startupProject: typeof saved?.startupProject === "string" ? saved.startupProject : "",
  defaultConnectionId: typeof saved?.defaultConnectionId === "string" ? saved.defaultConnectionId : "",
  memoryScopes: saved?.memoryScopes && typeof saved.memoryScopes === "object" ? saved.memoryScopes : {},
  reconnectDrafts: Array.isArray(saved?.reconnectDrafts) ? saved.reconnectDrafts : [],
  reconnectView: saved?.reconnectView || null,
  defaultAgentId: typeof saved?.defaultAgentId === "string" ? saved.defaultAgentId : "",
};
let mainPage = "chat";
let pendingNativeProjectView = typeof saved?.project === "string" && saved.project.startsWith("native:") ? saved.project : null;
let clientDraftClock = Math.max(Date.now(), ...state.chats.map(chat => Number(chat.draftEditedAt) || 0));
const locallyEditedClientDrafts = new Set();
let locallyEditedClientView = false;
document.addEventListener("click", event => {
  if (event.isTrusted && event.target.closest('[role="tab"], [data-chat], [data-project]')) { locallyEditedClientView = true; state.reconnectView = null; }
}, true);
let saveTimer;
let dragStart = null;
let selectingChats = false;
const selectedChatIds = new Set();
let deletingChatIds = [];
let deletingChats = false;

const projectList = byId("project-list");
const projectDialog = byId("project-dialog");
const projectForm = byId("project-form");
let projectEditor = null;
let projectSaving = false;
const draft = byId("chat-draft");
const chatPage = byId("chat-page");
const divider = byId("work-divider");
const announcement = byId("announcement");
const deleteChatDialog = byId("delete-chat-dialog");
const deleteChatForm = byId("delete-chat-form");

function saveState() {
  try {
    localStorage.setItem(storageKey, JSON.stringify(state));
    document.dispatchEvent(new Event("desktop-client-state-changed"));
  } catch {
    byId("connector-status").textContent = "Controller disconnected · Browser storage unavailable";
    announcement.textContent = "Browser storage unavailable. Changes are kept for this session.";
    return false;
  }
  return true;
}

function selectTab(selected, focus = false) {
  const tabs = selected.closest('[role="tablist"]').querySelectorAll('[role="tab"]');
  for (const tab of tabs) {
    const active = tab === selected;
    tab.setAttribute("aria-selected", String(active));
    tab.tabIndex = active ? 0 : -1;
    byId(tab.getAttribute("aria-controls")).hidden = !active;
  }
  if (focus) selected.focus();
  if (selected.id === "settings-devices-tab" && window.DeviceManagement) {
    window.DeviceManagement.mount(byId("settings-devices-panel"));
    window.DeviceManagement.refresh();
  }
  if (selected.id === "settings-storage-tab" && window.StorageManagement) {
    window.StorageManagement.mount(byId("settings-storage-panel"));
    window.StorageManagement.refresh();
  }
  document.dispatchEvent(new CustomEvent("desktop-tab-changed", { detail: selected.id }));
}

for (const group of document.querySelectorAll('[role="tablist"]')) {
  const tabs = [...group.querySelectorAll('[role="tab"]')];
  for (const [index, tab] of tabs.entries()) {
    tab.addEventListener("click", () => selectTab(tab));
    tab.addEventListener("keydown", (event) => {
      let nextIndex;
      switch (event.key) {
        case "ArrowLeft": nextIndex = (index - 1 + tabs.length) % tabs.length; break;
        case "ArrowRight": nextIndex = (index + 1) % tabs.length; break;
        case "ArrowUp":
          if (group.getAttribute("aria-orientation") !== "vertical") return;
          nextIndex = (index - 1 + tabs.length) % tabs.length; break;
        case "ArrowDown":
          if (group.getAttribute("aria-orientation") !== "vertical") return;
          nextIndex = (index + 1) % tabs.length; break;
        case "Home": nextIndex = 0; break;
        case "End": nextIndex = tabs.length - 1; break;
        default: return;
      }
      event.preventDefault();
      selectTab(tabs[nextIndex], true);
    });
  }
}

function showPage(page) {
  mainPage = page;
  byId("main-view").dataset.page = page;
  chatPage.hidden = page !== "chat";
  byId("schedule-page").hidden = page !== "schedules";
  byId("settings-page").hidden = page !== "settings";
  setCurrent(byId("open-schedules"), page === "schedules");
  setCurrent(byId("open-settings"), page === "settings");
  for (const button of projectList.querySelectorAll("[data-project]")) {
    setCurrent(button, page === "chat" && button.dataset.project === state.project);
  }
  renderChats();
}

function setCurrent(button, active) {
  if (active) button.setAttribute("aria-current", "page");
  else button.removeAttribute("aria-current");
}

function projectName(id) {
  return projects.get(id)?.name ?? "Unavailable project";
}

function projectOptions(select, fallbackLabel = "") {
  select.replaceChildren();
  if (fallbackLabel) select.add(new Option(fallbackLabel, ""));
  for (const project of projects.values()) if (window.connectorProjectVisible?.(project) !== false) select.add(new Option(project.name, project.id));
}

// Runtime indicators come only from current host observations, never saved UI state.
const runningSidebarChats = new Set();
function sidebarRunning(chat) { return runningSidebarChats.has(chat.hostId || chat.id); }
function updateSidebarRunning(id, running) {
  const before = runningSidebarChats.has(id);
  if (running) runningSidebarChats.add(id); else runningSidebarChats.delete(id);
  if (before !== Boolean(running)) refreshSidebarRunning();
}
function appendRunningBadge(row, count, project = false) {
  const badge = document.createElement("span");
  badge.className = "sidebar-running"; badge.dataset.runningBadge = "true";
  const name = project ? `${count} running chat${count === 1 ? "" : "s"}` : "Chat running";
  badge.title = name; badge.setAttribute("role", "img"); badge.setAttribute("aria-label", name);
  const pixels = document.createElement("span");
  pixels.className = "sidebar-running-pixels"; pixels.setAttribute("aria-hidden", "true"); badge.append(pixels);
  if (project) { const number = document.createElement("span"); number.textContent = String(count); number.setAttribute("aria-hidden", "true"); badge.append(number); }
  row.append(badge);
}
function refreshSidebarRunning() {
  for (const row of projectList.querySelectorAll("[data-project]")) {
    row.querySelector("[data-running-badge]")?.remove();
    const count = state.chats.filter(chat => chat.project === row.dataset.project && sidebarRunning(chat)).length;
    if (count) appendRunningBadge(row, count, true);
  }
  for (const row of byId("recent-chats").querySelectorAll("[data-chat]")) {
    row.querySelector("[data-running-badge]")?.remove();
    const chat = state.chats.find(chat => chat.id === row.dataset.chat);
    if (chat && sidebarRunning(chat)) appendRunningBadge(row, 1);
  }
}

function renderProjectList() {
  projectList.replaceChildren();
  for (const project of projects.values()) {
    if (window.connectorProjectVisible?.(project) === false) continue;
    const row = document.createElement("button");
    row.type = "button";
    row.className = "nav-row";
    row.dataset.project = project.id;
    const icon = document.createElement("span");
    icon.className = project.id === "General" ? "icon chat-icon" : "icon folder";
    icon.setAttribute("aria-hidden", "true");
    const label = document.createElement("span");
    label.className = "project-label";
    label.textContent = project.name;
    row.append(icon, label);
    setCurrent(row, mainPage === "chat" && project.id === state.project);
    projectList.append(row);
  }
  refreshSidebarRunning();
}

function currentChat() {
  return state.chats.find((chat) => chat.id === state.selectedChats[state.project]);
}

function chatName(chat) {
  return chat.hostName ?? (chat.example ? "Workspace overview" : chat.draft.trim().split("\n")[0].slice(0, 30) || "New chat");
}

function refreshChatSelection() {
  const controls = [...byId("recent-chats").querySelectorAll("[data-select-chat]")];
  let checked = 0;
  for (const control of controls) {
    control.checked = selectedChatIds.has(control.dataset.selectChat);
    if (control.checked) checked++;
  }
  const all = byId("select-all-chats");
  all.checked = checked > 0 && checked === controls.length;
  all.indeterminate = checked > 0 && checked < controls.length;
  const remove = byId("delete-selected-chats");
  byId('continue-selected-agents').disabled=checked===0;
  remove.disabled = checked === 0;
  remove.textContent = checked ? `Delete (${checked})` : "Delete";
}

function chatActivity(chat) {
  return Math.max(Number(chat.sentAtMs) || 0, Number(chat.activityMs) || 0, Number(chat.createdMs) || 0);
}

function touchChat(chat) {
  chat.sentAtMs = Date.now();
}

function renderChats() {
  applyReconnectDrafts();
  applyReconnectView();
  const recent = byId("recent-chats");
  const items = state.chats.filter((chat) => chat.project === state.project)
    .sort((a, b) => a.executionHostId && a.executionHostId === b.executionHostId && a.activitySequence !== b.activitySequence
      ? (Number(b.activitySequence) || 0) - (Number(a.activitySequence) || 0) : chatActivity(b) - chatActivity(a));
  const select = byId("select-chats");
  select.textContent = selectingChats ? "Done" : "Select";
  select.setAttribute("aria-pressed", String(selectingChats));
  select.setAttribute("aria-label", selectingChats ? "Finish selecting chats" : "Select chats");
  select.disabled = !items.length;
  byId("chat-select-actions").hidden = !selectingChats || !items.length;
  recent.replaceChildren();
  for (const chat of items) {
    const entry = document.createElement("div");
    entry.className = "chat-entry";
    const name = chatName(chat);
    if (selectingChats) {
      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.dataset.selectChat = chat.id;
      checkbox.setAttribute("aria-label", "Select " + name);
      entry.append(checkbox);
    }
    const row = document.createElement("button");
    row.type = "button";
    row.className = "nav-row";
    row.dataset.chat = chat.id;
    row.title = name;
    const label = document.createElement("span");
    label.className = "chat-title";
    label.textContent = name;
    row.append(label);
    if (mainPage === "chat" && chat === currentChat()) row.setAttribute("aria-current", "page");
    entry.append(row);
    if (!selectingChats) {
      const menu = document.createElement("details");
      menu.className = "chat-menu";
      const summary = document.createElement("summary");
      summary.textContent = "⋯";
      summary.setAttribute("aria-label", "Actions for " + name);
      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "button danger";
      remove.dataset.deleteChat = chat.id;
      remove.textContent = "Delete chat";
      const team = document.createElement('button');team.type='button';team.className='button quiet';team.dataset.continueAgents=chat.id;team.textContent='Continue in Agents';
      const actions=document.createElement('div');actions.className='chat-menu-actions';actions.append(team,remove);menu.append(summary,actions);
      entry.append(menu);
    }
    recent.append(entry);
  }
  refreshChatSelection();
  refreshSidebarRunning();
}

function openChat(chat) {
  if (state.project !== chat.project) {
    selectingChats = false;
    selectedChatIds.clear();
  }
  state.project = chat.project;
  state.selectedChats[chat.project] = chat.id;
  const project = projects.get(chat.project);
  byId("chat-title").textContent = projectName(chat.project);
  const executionRoot = chat.executionRoot ?? project?.nativeRoot;
  byId("chat-folder").hidden = !(executionRoot || project?.handle);
  byId("chat-folder-name").textContent = executionRoot ? executionRoot.split(/[\\/]/).filter(Boolean).at(-1) ?? executionRoot : project?.handle?.name ?? "";
  byId("chat-folder-name").title = executionRoot ?? "";
  draft.value = chat.draft;
  byId("example-chat").hidden = !chat.example;
  byId("empty-chat").hidden = chat.example;
  byId("example-work").hidden = !chat.example;
  byId("idle-work").hidden = chat.example;
  showPage("chat");
  saveState();
  document.dispatchEvent(new CustomEvent("desktop-chat-changed", { detail: chat }));
}

function createChat(project) {
  const chat = { id: crypto.randomUUID(), project, draft: "", example: false, createdMs: Date.now() };
  state.chats.unshift(chat);
  openChat(chat);
  draft.focus();
}

function openProject(project) {
  const wanted = state.selectedChats[project];
  const chat = state.chats.find((item) => item.id === wanted && item.project === project)
    ?? state.chats.find((item) => item.project === project);
  if (chat) openChat(chat);
  else createChat(project);
}

projectList.addEventListener("click", (event) => {
  const row = event.target.closest("[data-project]");
  if (row) openProject(row.dataset.project);
});
byId("new-chat").addEventListener("click", () => createChat(state.project));
byId("select-chats").addEventListener("click", () => {
  selectingChats = !selectingChats;
  selectedChatIds.clear();
  renderChats();
});
byId("select-all-chats").addEventListener("change", (event) => {
  selectedChatIds.clear();
  if (event.target.checked) {
    for (const input of byId("recent-chats").querySelectorAll("[data-select-chat]")) {
      selectedChatIds.add(input.dataset.selectChat);
    }
  }
  refreshChatSelection();
});
byId("recent-chats").addEventListener("change", (event) => {
  const id = event.target.dataset.selectChat;
  if (!id) return;
  if (event.target.checked) selectedChatIds.add(id);
  else selectedChatIds.delete(id);
  refreshChatSelection();
});
byId("delete-selected-chats").addEventListener("click", () => confirmChatDeletion([...selectedChatIds]));
byId("recent-chats").addEventListener("click", (event) => {
  const team = event.target.closest('[data-continue-agents]');
  if(team){team.closest('details').open=false;TeamOffice.continueChats([team.dataset.continueAgents]).catch(e=>{byId('announcement').textContent=e.message;byId('connector-status').textContent=e.message;});return;}
  const remove = event.target.closest("[data-delete-chat]");
  if (remove) {
    remove.closest("details").open = false;
    confirmChatDeletion([remove.dataset.deleteChat]);
    return;
  }
  const row = event.target.closest("[data-chat]");
  if (!row) return;
  if (selectingChats) {
    const id = row.dataset.chat;
    if (selectedChatIds.has(id)) selectedChatIds.delete(id);
    else selectedChatIds.add(id);
    refreshChatSelection();
    return;
  }
  const chat = state.chats.find((item) => item.id === row.dataset.chat);
  if (chat) {
    openChat(chat);
    draft.focus();
  }
});

function confirmChatDeletion(ids) {
  const chats = state.chats.filter(chat => ids.includes(chat.id));
  if (!chats.length) return;
  deletingChatIds = chats.map(chat => chat.id);
  const hasSavedChats = chats.some(chat => chat.hostId);
  byId("delete-chat-title").textContent = chats.length === 1 ? "Delete chat?" : `Delete ${chats.length} chats?`;
  byId("delete-chat-description").textContent = chats.length === 1
    ? `“${chatName(chats[0])}” and its chat history will be removed.`
    : "The selected chats and their chat histories will be removed.";
  byId("delete-chat-active").hidden = !hasSavedChats;
  byId("delete-chat-files-option").hidden = !hasSavedChats;
  byId("delete-chat-error").hidden = true;
  deleteChatForm.reset();
  deleteChatDialog.showModal();
}

function removeChatRecords(ids) {
  const removed = new Set(ids);
  const remaining = state.chats.filter(chat => !removed.has(chat.id));
  if (remaining.length === state.chats.length) return;
  const currentRemoved = removed.has(currentChat()?.id);
  state.chats = remaining;
  for (const [project, id] of Object.entries(state.selectedChats)) {
    if (removed.has(id)) delete state.selectedChats[project];
  }
  for (const id of removed) selectedChatIds.delete(id);
  if (currentRemoved && mainPage === "chat") openProject(state.project);
  else {
    saveState();
    renderChats();
  }
}

deleteChatDialog.addEventListener("cancel", event => {
  if (deletingChats) event.preventDefault();
});
deleteChatForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (deletingChats) return;
  const chats = state.chats.filter(chat => deletingChatIds.includes(chat.id));
  const hostIds = chats.flatMap(chat => chat.hostId ? [chat.hostId] : []);
  const includeFiles = deleteChatForm.elements.include_files.checked;
  const error = byId("delete-chat-error");
  const buttons = [...deleteChatForm.querySelectorAll("button")];
  error.hidden = true;
  deletingChats = true;
  buttons.forEach(button => { button.disabled = true; });
  try {
    const result = hostIds.length ? await deleteHostChats(hostIds, includeFiles) : { busy: [] };
    removeChatRecords(chats.filter(chat => !chat.hostId).map(chat => chat.id));
    if (result.busy.length) {
      const busy = new Set(result.busy);
      deletingChatIds = chats.filter(chat => busy.has(chat.hostId)).map(chat => chat.id);
      byId("delete-chat-title").textContent = deletingChatIds.length === 1 ? "Delete running chat?" : `Delete ${deletingChatIds.length} running chats?`;
      const removed = chats.length - deletingChatIds.length;
      byId("delete-chat-description").textContent = removed
        ? `${removed} other ${removed === 1 ? "chat was" : "chats were"} removed.`
        : "Deletion is waiting for the selected chats to stop.";
      error.textContent = "Wait for the remaining chats to stop, then try again.";
      error.hidden = false;
      return;
    }
    selectingChats = false;
    selectedChatIds.clear();
    renderChats();
    deleteChatDialog.close();
    byId("new-chat").focus({ preventScroll: true });
    announcement.textContent = chats.length === 1 ? "Chat deleted." : `${chats.length} chats deleted.`;
  } catch (failure) {
    error.textContent = failure.message;
    error.hidden = false;
  } finally {
    deletingChats = false;
    buttons.forEach(button => { button.disabled = false; });
  }
});

draft.addEventListener("input", () => {
  const chat = currentChat();
  chat.draft = draft.value;
  chat.draftEditedAt = clientDraftClock = Math.max(Date.now(), clientDraftClock + 1);
  locallyEditedClientDrafts.add(chat.id);
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    saveTimer = undefined;
    saveState();
    renderChats();
  }, 240);
});
window.addEventListener("pagehide", () => {
  if (saveTimer) saveState();
});

function workLimit() {
  return Math.max(240, Math.min(540, chatPage.clientWidth - 385));
}

function renderWorkWidth() {
  if (!chatPage.clientWidth) return;
  const max = workLimit();
  const width = Math.min(max, Math.max(240, Math.round(state.workWidth)));
  chatPage.style.setProperty("--work-width", width + "px");
  divider.setAttribute("aria-valuemax", String(max));
  divider.setAttribute("aria-valuenow", String(width));
  divider.setAttribute("aria-valuetext", width + " pixels");
}

function setWorkCollapsed(collapsed, focus = false) {
  state.workCollapsed = collapsed;
  chatPage.classList.toggle("work-collapsed", collapsed);
  byId("work-panel").hidden = collapsed;
  divider.hidden = collapsed;
  byId("show-work").hidden = !collapsed;
  byId("show-work").setAttribute("aria-expanded", String(!collapsed));
  byId("show-work-preference").setAttribute("aria-checked", String(!collapsed));
  if (focus) (collapsed ? byId("show-work") : byId("hide-work")).focus();
}

function changeWorkWidth(width) {
  state.workWidth = Math.max(240, Math.min(workLimit(), width));
  renderWorkWidth();
}

divider.addEventListener("pointerdown", (event) => {
  if (event.button !== 0 || dragStart) return;
  dragStart = { x: event.clientX, width: byId("work-panel").offsetWidth, pointer: event.pointerId };
  divider.setPointerCapture(event.pointerId);
  event.preventDefault();
});
divider.addEventListener("pointermove", (event) => {
  if (dragStart?.pointer === event.pointerId) changeWorkWidth(dragStart.width + dragStart.x - event.clientX);
});
divider.addEventListener("lostpointercapture", () => {
  dragStart = null;
  saveState();
});
divider.addEventListener("keydown", (event) => {
  const width = Number(divider.getAttribute("aria-valuenow"));
  switch (event.key) {
    case "ArrowLeft": changeWorkWidth(width + 24); break;
    case "ArrowRight": changeWorkWidth(width - 24); break;
    case "Home": changeWorkWidth(240); break;
    case "End": changeWorkWidth(workLimit()); break;
    default: return;
  }
  event.preventDefault();
  saveState();
});

byId("hide-work").addEventListener("click", () => {
  setWorkCollapsed(true, true);
  saveState();
});
byId("show-work").addEventListener("click", () => {
  setWorkCollapsed(false, true);
  saveState();
});
new ResizeObserver(renderWorkWidth).observe(chatPage);

function renderSettings() {
  byId("startup-view").value = state.startupView;
  const startup = byId("startup-project");
  projectOptions(startup, "Last opened project");
  startup.value = projects.has(state.startupProject) ? state.startupProject : "";
  const list = byId("settings-projects");
  list.replaceChildren();
  for (const project of projects.values()) {
    if (project.id === "General") continue;
    const row = document.createElement("li");
    row.className = "settings-row";
    const summary = document.createElement("div");
    const name = document.createElement("strong");
    name.textContent = project.name;
    const folder = document.createElement("p");
    folder.className = "muted";
    folder.textContent = project.nativeRoot ?? (project.handle ? project.handle.name : "No folder selected");
    summary.append(name, folder);
    const edit = document.createElement("button");
    edit.type = "button";
    edit.className = "button quiet";
    edit.dataset.editProject = project.id;
    edit.textContent = project.handle || project.nativeRoot ? "Edit project" : "Set folder";
    edit.setAttribute("aria-label", edit.textContent + " for " + project.name);
    const actions = document.createElement("div");
    actions.className = "project-actions";
    const remove = document.createElement("button");
    remove.type = "button"; remove.className = "button quiet";
    remove.dataset.removeProject = project.id; remove.textContent = "Remove";
    remove.setAttribute("aria-label", "Remove project " + project.name);
    actions.append(edit, remove);
    row.append(summary, actions);
    list.append(row);
  }
}

byId("open-settings").addEventListener("click", () => {
  renderSettings();
  showPage("settings");
  byId("settings-title").focus();
});
byId("startup-view").addEventListener("change", (event) => {
  state.startupView = event.target.value;
  saveState();
});
byId("startup-project").addEventListener("change", (event) => {
  state.startupProject = event.target.value;
  saveState();
});
byId("show-work-preference").addEventListener("click", () => {
  setWorkCollapsed(!state.workCollapsed);
  saveState();
});

function setProjectError(message = "") {
  const error = byId("project-error");
  error.textContent = message;
  error.hidden = !message;
}

function openProjectEditor(project = null) {
  projectEditor = { id: project?.id, handle: project?.handle, nativeRoot:project?.nativeRoot, nativeId:project?.nativeId, revision:project?.revision };
  projectForm.reset();
  projectForm.elements.name.value = project?.name ?? "";
  byId("selected-folder").textContent = project?.nativeRoot ?? project?.handle?.name ?? "No folder selected";
  byId("native-project-path-label").hidden = !window.connectorNativeProjectMode();
  byId("native-project-path").value = project?.nativeRoot ?? "";
  byId("edit-project-title").textContent = project ? "Edit project" : "New project";
  byId("save-project").textContent = project ? "Save project" : "Create project";
  setProjectError();
  projectDialog.showModal();
  projectForm.elements.name.focus();
}

byId("new-project").addEventListener("click", () => openProjectEditor());
byId("settings-add-project").addEventListener("click", () => openProjectEditor());
byId("settings-projects").addEventListener("click", (event) => {
  const button = event.target.closest("[data-edit-project]");
  if (button) openProjectEditor(projects.get(button.dataset.editProject));
  const remove = event.target.closest("[data-remove-project]");
  if (remove) confirmRemoveProject(projects.get(remove.dataset.removeProject));
});
function confirmRemoveProject(project) {
  if (!project || project.id === "General") return;
  const dialog = document.createElement("dialog");
  dialog.setAttribute("aria-labelledby", "remove-project-title");
  const title = document.createElement("h2"); title.id = "remove-project-title";
  title.textContent = "Remove " + project.name + "?";
  const note = document.createElement("p"); note.className = "muted";
  note.textContent = "Remove this project from your sidebar. Chats move to General. Files and saved memory stay intact; its memory scope remains available in Memory.";
  if (project.nativeId) note.textContent = "Remove this project from the sidebar. Saved chats keep their original execution folder; files and memory stay intact.";
  const actions = document.createElement("div"); actions.className = "dialog-actions";
  const cancel = document.createElement("button"); cancel.type = "button"; cancel.className = "button quiet"; cancel.textContent = "Cancel";
  const remove = document.createElement("button"); remove.type = "button"; remove.className = "button danger"; remove.textContent = "Remove project";
  cancel.addEventListener("click", () => dialog.close());
  remove.addEventListener("click", async () => {
    remove.disabled = true;
    try {
      const selected = currentChat();
      const removingCurrent = state.project === project.id;
      if (project.nativeId) await callConnector("/api/native/owner", {action:"project_retire", id:project.nativeId, revision:project.revision});
      else await writeSavedProject({ id: project.id, name: project.name, removed: true });
      const memoryScope = project.memoryProject ?? project.nativeId ?? project.id;
      state.memoryScopes[memoryScope] = project.name;
      projects.delete(project.id);
      for (const chat of state.chats) if (chat.project === project.id) {
        chat.memoryProject ??= memoryScope; chat.project = "General";
      }
      if (removingCurrent) {
        state.project = "General";
        if (selected) state.selectedChats.General = selected.id;
        byId("chat-title").textContent = "General";
        byId("chat-folder").hidden = true;
      }
      if (state.startupProject === project.id) state.startupProject = "";
      saveState(); renderProjectList(); renderSettings(); renderChats();
      if (removingCurrent && selected && project.nativeId) openChat(selected);
      dialog.close();
    } catch { note.textContent = "Could not save this change. Your project is still present."; remove.disabled = false; }
  });
  actions.append(cancel, remove); dialog.append(title, note, actions); document.body.append(dialog);
  dialog.addEventListener("close", () => dialog.remove(), { once: true });
  dialog.showModal(); cancel.focus();
}
byId("pick-project-folder").addEventListener("click", async () => {
  setProjectError();
  if (window.connectorNativeProjectMode()) {
    const editor = projectEditor;
    try {
      const selected = await pickNativeProjectFolder(byId("native-project-path").value);
      if (!selected || !projectDialog.open || projectEditor !== editor) return;
      editor.nativeRoot = selected;
      byId("native-project-path").value = selected;
      byId("selected-folder").textContent = selected;
      if (!projectForm.elements.name.value.trim()) projectForm.elements.name.value = selected.split(/[\\/]/).filter(Boolean).at(-1).slice(0,80);
    } catch (error) { setProjectError(error.message); byId("native-project-path").focus(); }
    return;
  }
  if (typeof window.showDirectoryPicker !== "function") {
    setProjectError("Open Local AI with the Windows launcher to choose a folder in Edge.");
    return;
  }
  const editor = projectEditor;
  try {
    const options = { id: "project-folder", mode: "read" };
    if (editor.handle) options.startIn = editor.handle;
    const handle = await window.showDirectoryPicker(options);
    if (!projectDialog.open || projectEditor !== editor) return;
    editor.handle = handle;
    byId("selected-folder").textContent = handle.name;
    if (!projectForm.elements.name.value.trim()) {
      projectForm.elements.name.value = handle.name.slice(0, 80);
    }
  } catch (error) {
    if (projectDialog.open && projectEditor === editor && error.name !== "AbortError") {
      setProjectError("The folder picker could not open. Try again in Edge.");
    }
  }
});

projectForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (projectSaving) return;
  const name = projectForm.elements.name.value.trim();
  const { id, handle } = projectEditor;
  const otherProjects = [...projects.values()].filter((project) => project.id !== id);
  if (!name) return setProjectError("Enter a project name.");
  if (window.connectorNativeProjectMode()) {
    const path = byId("native-project-path").value.trim();
    if (!path) return setProjectError("Choose or enter the folder on this desktop.");
    projectSaving = true;
    byId("save-project").disabled = byId("pick-project-folder").disabled = true;
    try {
      const saved = await callConnector("/api/native/owner", projectEditor.nativeId
        ? {action:"project_update",id:projectEditor.nativeId,revision:projectEditor.revision,name,root:path}
        : {action:"project_create",id:crypto.randomUUID(),name,root:path});
      const latest = await callConnector("/api/connector");
      mergeNativeProjects(latest.projects, latest.execution_host_id);
      projectDialog.close();
      renderSettings(); renderChats();
      openProject(nativeProjectKey(saved.project.host_id,saved.project.id));
      announcement.textContent = projectEditor.nativeId ? "Project updated." : "Project created.";
    } catch (error) { setProjectError(error.message || "Could not save this native project."); }
    finally { projectSaving = false; byId("save-project").disabled = byId("pick-project-folder").disabled = false; }
    return;
  }
  if (!handle) return setProjectError("Choose a folder for this project.");
  if (otherProjects.some((project) => project.name.toLowerCase() === name.toLowerCase())) {
    return setProjectError("A project already uses that name.");
  }
  projectSaving = true;
  byId("save-project").disabled = true;
  byId("pick-project-folder").disabled = true;
  setProjectError();
  const project = { id: id ?? crypto.randomUUID(), name, handle };
  try {
    for (const other of otherProjects) {
      if (other.handle && await handle.isSameEntry(other.handle)) {
        setProjectError("That folder is already assigned to " + other.name + ".");
        return;
      }
    }
    await writeSavedProject(project);
  } catch {
    setProjectError("Could not save the folder on this PC. Check browser storage and try again.");
    return;
  } finally {
    projectSaving = false;
    byId("save-project").disabled = false;
    byId("pick-project-folder").disabled = false;
  }
  projects.set(project.id, project);
  projectDialog.close();
  renderProjectList();
  if (id) {
    renderSettings();
    byId("settings-projects").querySelector('[data-edit-project="' + project.id + '"]').focus();
  } else {
    openProject(project.id);
    draft.focus();
  }
  announcement.textContent = id ? "Project updated." : "Project created.";
});

projectDialog.addEventListener("cancel", (event) => {
  if (projectSaving) event.preventDefault();
});

for (const button of document.querySelectorAll("[data-close-dialog]")) {
  button.addEventListener("click", () => {
    const dialog = button.closest("dialog");
    if (dialog !== projectDialog || !projectSaving) dialog.close();
  });
}
async function initializeDesktop() {
  byId("new-project").disabled = true;
  try {
    for (const project of await loadSavedProjects()) {
      if (project.removed) {
        projects.delete(project.id); state.memoryScopes[project.id] = project.name;
      } else projects.set(project.id, project);
    }
  } catch {
    byId("project-status").textContent = "Saved folders are unavailable in this browser.";
  } finally {
    byId("new-project").disabled = false;
  }
  for (const chat of state.chats) if (!projects.has(chat.project) && !chat.project.startsWith("native:")) {
    chat.memoryProject ??= chat.project; chat.project = "General";
  }
  renderProjectList();
  const preferred = projects.has(state.startupProject) ? state.startupProject : state.project;
  openProject(projects.has(preferred) ? preferred : "General");
  setWorkCollapsed(state.workCollapsed);
  selectTab(byId(state.startupView + "-tab"));
}

const desktopReady = initializeDesktop();

byId("settings-back").addEventListener("click", () => showPage("chat"));

"use strict";
// Original 16px silhouettes. Presentation only: no host actions or model starts.
(() => {
  const svg = kind => {
    const aliases={studio:'office',calendar:'schedule',work:'job',roster:'list'};
    const n=PixelIcons.create(aliases[kind]||kind);n.classList.add('pixel-ui-icon');return n;
  };
  for (const [id,kind] of Object.entries({'main-tab':'chat','agents-tab':'studio','hardware-tab':'hardware','team-office-mode':'studio','team-list-mode':'roster','show-work':'work'})) {
    document.getElementById(id)?.prepend(svg(kind));
  }
  for (const [selector,kind] of [['.settings-icon','settings'],['#open-schedules .icon','calendar'],['#schedule-from-chat .icon','calendar'],['#new-chat .plus','plus'],['#new-project .plus','plus']]) {
    const n=document.querySelector(selector); if(n){n.replaceChildren(svg(kind));n.className='pixel-icon-slot';}
  }
  // Keep the existing accessible input label while refreshing its invitation.
  const draft=document.getElementById('chat-draft');
  if(draft) draft.placeholder='Ask, build, or explore an idea…';
  const heading=document.querySelector('.settings-page > .page-heading');
  if(heading){const label=document.createElement('span');label.className='settings-kicker';label.textContent='YOUR WORKSPACE';heading.prepend(label);}
  const tab=document.querySelector('#settings-connector-tab span');if(tab)tab.textContent='Connections';
  const h=document.querySelector('#settings-connector-panel .settings-section-heading h1');if(h)h.textContent='Connections & agents';
})();

byId('continue-selected-agents').addEventListener('click',()=>TeamOffice.continueChats([...selectedChatIds]).catch(e=>{byId('connector-status').textContent=e.message;}));

const focusChatButton = document.createElement("button");
focusChatButton.type = "button";
focusChatButton.className = "button quiet";
focusChatButton.textContent = "Focus";
focusChatButton.title = "Focus on chat";
focusChatButton.id = "focus-chat";
byId("show-work").before(focusChatButton);

function setChatFocus(enabled) {
  document.body.classList.toggle("focus-chat", enabled);
  focusChatButton.textContent = enabled ? "Exit focus" : "Focus";
  focusChatButton.setAttribute("aria-pressed", String(enabled));
  state.focusMode = enabled;
  saveState();
}
focusChatButton.addEventListener("click", () => setChatFocus(!state.focusMode));
setChatFocus(saved?.focusMode === true);
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && state.focusMode && !document.querySelector("dialog[open]")) {
    setChatFocus(false);
  }
  if (event.key === "Escape") {
    document.querySelectorAll(".chat-menu[open],.team-menu[open],.connection-menu[open]").forEach(menu => menu.open = false);
  }
});
document.addEventListener("click", event => {
  document.querySelectorAll(".chat-menu[open],.team-menu[open],.connection-menu[open]").forEach(menu => {
    if (!menu.contains(event.target)) menu.open = false;
  });
});

// Versioned UI-only transfer across an authenticated native origin change.
// No pairing keys, arbitrary browser storage, backend records or grants.
const clientStateMaximumBytes = 1024 * 1024;
function clientStateSize(value) { return new TextEncoder().encode(JSON.stringify(value)).length; }
function clientStateKeys(value, keys) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).some(key => !keys.includes(key))) throw new Error('Invalid client state fields');
}
function clientStateReference(value, maximum = 1024) {
  return typeof value === 'string' && value.length <= maximum && !value.includes('\0') && !['__proto__', 'prototype', 'constructor'].includes(value);
}
function validateReconnectDraft(entry) {
  clientStateKeys(entry, ['id', 'local_id', 'local_only', 'project', 'text', 'edited_at_ms']);
  if (!clientStateReference(entry.id, 256) || !entry.id || !clientStateReference(entry.local_id, 256) || !entry.local_id || typeof entry.local_only !== 'boolean' || !clientStateReference(entry.project) || typeof entry.text !== 'string' || new TextEncoder().encode(entry.text).length > 256 * 1024 || !Number.isSafeInteger(entry.edited_at_ms) || entry.edited_at_ms < 0) throw new Error('Invalid client draft');
  return {id:entry.id, local_id:entry.local_id, local_only:entry.local_only, project:entry.project, text:entry.text, edited_at_ms:entry.edited_at_ms};
}
function applyReconnectDrafts() {
  if (!Array.isArray(state.reconnectDrafts)) state.reconnectDrafts = [];
  const pending = [];
  for (const raw of state.reconnectDrafts) {
    let entry;
    try { entry = validateReconnectDraft(raw); } catch { continue; }
    let chat = state.chats.find(item => item.id === entry.local_id || item.hostId === entry.id || item.id === entry.id);
    if (!chat && entry.local_only && projects.has(entry.project)) {
      // A not-yet-sent local composer is UI state, not a backend chat creation.
      chat = {id:entry.local_id, project:entry.project, draft:'', example:false, createdMs:Date.now()};
      state.chats.push(chat);
    }
    if (!chat) { pending.push(entry); continue; }
    const edited = Number(chat.draftEditedAt) || 0;
    if (chat.draft === entry.text) { chat.draftEditedAt = Math.max(edited, entry.edited_at_ms); continue; }
    if (locallyEditedClientDrafts.has(chat.id) || (edited > entry.edited_at_ms || (edited === entry.edited_at_ms && (edited > 0 || chat.draft))) || (edited === 0 && chat.draft)) {
      // Retain the incoming alternative without replacing a newer/unknown edit.
      pending.push(entry); continue;
    }
    chat.draft = entry.text; chat.draftEditedAt = entry.edited_at_ms;
    clientDraftClock = Math.max(clientDraftClock, entry.edited_at_ms);
  }
  state.reconnectDrafts = pending;
}
function captureMainClientState() {
  const active = currentChat();
  if (active && active.draft !== draft.value) {
    active.draft = draft.value;
    active.draftEditedAt = clientDraftClock = Math.max(Date.now(), clientDraftClock + 1);
  }
  const entries = state.chats.filter(chat => chat === active || chat.draft || chat.draftEditedAt).map(chat => ({id:chat.hostId || chat.id, local_id:chat.id, local_only:!chat.hostId, project:chat.project, text:chat.draft || '', edited_at_ms:Number(chat.draftEditedAt) || 0}));
  for (const raw of state.reconnectDrafts) {
    const entry = validateReconnectDraft(raw);
    if (!entries.some(item => item.id === entry.id && item.text === entry.text && item.edited_at_ms === entry.edited_at_ms)) entries.push(entry);
  }
  if (entries.length > 512) throw new Error('Too many client drafts to transfer without loss');
  const selectedChats = Object.entries(state.selectedChats).map(([project,id]) => [project,state.chats.find(chat=>chat.id===id)?.hostId || id]);
  if (selectedChats.length > 512) throw new Error('Too many client selections to transfer without loss');
  saveState();
  return {drafts:entries, view:{project:state.project, selected_chats:selectedChats, page:mainPage, tab:document.querySelector('[role="tab"][aria-selected="true"]')?.id || '', work_width:state.workWidth, work_collapsed:state.workCollapsed, focus:!!state.focusMode}};
}
function validateMainClientState(value) {
  clientStateKeys(value, ['drafts', 'view']);
  if (!Array.isArray(value.drafts) || value.drafts.length > 512) throw new Error('Invalid client draft count');
  const drafts = value.drafts.map(validateReconnectDraft);
  const view = value.view;
  clientStateKeys(view, ['project','selected_chats','page','tab','work_width','work_collapsed','focus']);
  if (!clientStateReference(view.project) || !Array.isArray(view.selected_chats) || view.selected_chats.length > 512 || view.selected_chats.some(pair => !Array.isArray(pair) || pair.length !== 2 || !clientStateReference(pair[0]) || !clientStateReference(pair[1],256)) || !['chat','schedules','settings'].includes(view.page) || !clientStateReference(view.tab,256) || !Number.isFinite(view.work_width) || view.work_width < 240 || view.work_width > 540 || typeof view.work_collapsed !== 'boolean' || typeof view.focus !== 'boolean') throw new Error('Invalid client view');
  return {drafts, view};
}
function applyReconnectView() {
  if (!state.reconnectView || !window.LocalAiClientState || locallyEditedClientView) return;
  let view;
  try { view = validateMainClientState({drafts:[],view:state.reconnectView}).view; }
  catch { state.reconnectView = null; return; }
  if (!projects.has(view.project)) return;
  const wanted = view.selected_chats.find(([project]) => project === view.project)?.[1];
  const selected = state.chats.find(chat => chat.project === view.project && (chat.id === wanted || chat.hostId === wanted));
  if (wanted && !selected) return; // Metadata may still be arriving from Rust.
  state.reconnectView = null; // Clear before rendering to avoid recursive replay.
  for (const [project,id] of view.selected_chats) {
    const chat = state.chats.find(chat => chat.project === project && (chat.id === id || chat.hostId === id));
    if (projects.has(project) && chat) state.selectedChats[project] = chat.id;
  }
  state.project = view.project;
  state.workWidth = view.work_width; state.workCollapsed = view.work_collapsed;
  if (selected) openChat(selected);
  showPage(view.page); renderWorkWidth(); setWorkCollapsed(view.work_collapsed); setChatFocus(view.focus);
  const tab = byId(view.tab); if (tab?.getAttribute('role') === 'tab') selectTab(tab);
}
window.LocalAiClientState = Object.freeze({
  version:1,
  capture() {
    const packet = {version:1, main:captureMainClientState(), team:window.LocalAiTeamClientState?.capture() || null};
    if (clientStateSize(packet) > clientStateMaximumBytes) throw new Error('Client state exceeds its bounded transfer size');
    return packet;
  },
  restore(packet) {
    clientStateKeys(packet, ['version','main','team']);
    if (packet.version !== 1 || clientStateSize(packet) > clientStateMaximumBytes) throw new Error('Invalid client state version or size');
    const main = validateMainClientState(packet.main);
    if (packet.team !== null) {
      if (!window.LocalAiTeamClientState) throw new Error('Team client state is not ready');
      window.LocalAiTeamClientState.validate(packet.team);
    }
    // Validate the complete packet before changing any UI state.
    const combined = state.reconnectDrafts.map(validateReconnectDraft);
    for (const entry of main.drafts) if (!combined.some(item => item.id === entry.id && item.text === entry.text && item.edited_at_ms === entry.edited_at_ms)) combined.push(entry);
    if (combined.length > 512 || clientStateSize(combined) > clientStateMaximumBytes) throw new Error('Combined client drafts exceed the transfer bound');
    state.reconnectDrafts = combined;
    applyReconnectDrafts();
    if (!locallyEditedClientView) { state.reconnectView = main.view; applyReconnectView(); }
    if (packet.team !== null) window.LocalAiTeamClientState.restore(packet.team);
    const active = currentChat(); if (active) draft.value = active.draft;
    saveState(); renderChats(); renderProjectList();
    return {version:1, retained_drafts:main.drafts.length, pending_or_alternative_drafts:state.reconnectDrafts.length};
  },
});

applyReconnectView();
