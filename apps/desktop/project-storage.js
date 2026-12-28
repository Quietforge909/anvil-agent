"use strict";

let projectDatabase;

let nativeFolderSelection = null;
const nativeProjectSignatures = new Map();
if (window.chrome?.webview) window.chrome.webview.addEventListener("message", event => {
  const reply = event.data;
  if (reply?.kind !== "local-ai-folder-selection" || !nativeFolderSelection || reply.id !== nativeFolderSelection.id) return;
  const request = nativeFolderSelection;
  nativeFolderSelection = null;
  if (reply.error) request.reject(new Error(reply.error));
  else if (reply.path === null || typeof reply.path === "string") request.resolve(reply.path);
  else request.reject(new Error("Invalid folder selection."));
});

function pickNativeProjectFolder(initial) {
  if (!window.chrome?.webview) return Promise.reject(new Error("Enter the folder path on the selected desktop."));
  if (nativeFolderSelection) return Promise.reject(new Error("A folder dialog is already open."));
  return new Promise((resolve, reject) => {
    const id = crypto.randomUUID();
    nativeFolderSelection = {id, resolve, reject};
    try { window.chrome.webview.postMessage({action:"pick-project-folder", id, ...(initial ? {initial} : {})}); }
    catch (error) { nativeFolderSelection = null; reject(error); }
  });
}

function mergeNativeProjects(rows, hostId) {
  if (!Array.isArray(rows) || typeof hostId !== "string") throw new Error("Invalid native project metadata.");
  const signature = JSON.stringify(rows);
  if (nativeProjectSignatures.get(hostId) === signature) return;
  const retained = new Set();
  const incoming = [];
  for (const row of rows) {
    if (typeof row.id !== "string" || typeof row.name !== "string" || typeof row.root !== "string" || row.host_id !== hostId) throw new Error("Project belongs to another desktop.");
    // Names are presentation only; the selected host's stable ID owns binding.
    const key = nativeProjectKey(hostId, row.id);
    retained.add(key);
    incoming.push([key,{id:key, name:row.name, nativeId:row.id, nativeHost:hostId, nativeRoot:row.root, memoryProject:row.memory_project ?? null, revision:row.revision}]);
  }
  for (const [key,project] of incoming) projects.set(key,project);
  for (const [id, project] of projects) if (project.nativeHost === hostId && !retained.has(id)) projects.delete(id);
  nativeProjectSignatures.set(hostId,signature);
  renderProjectList();
}

function nativeProjectKey(hostId, projectId) {
  return "native:" + encodeURIComponent(hostId) + ":" + encodeURIComponent(projectId);
}

window.connectorNativeProjectMode = () => typeof connector !== "undefined" && connector?.native_desktop === true;
window.connectorProjectVisible = project => !window.connectorNativeProjectMode()
  || project.id === "General" || project.nativeHost === connector.execution_host_id;

function restoreNativeProjectView() {
  if (window.connectorNativeProjectMode() && state.project !== "General" && !state.project.startsWith("native:")
      && !window.connectorProjectVisible(projects.get(state.project) ?? {id:state.project})) {
    // Keep legacy browser drafts/projects in storage; they do not represent
    // registered folders on this selected native desktop.
    openProject("General");
  }
  if (pendingNativeProjectView && projects.has(pendingNativeProjectView) && !locallyEditedClientView) {
    const project = pendingNativeProjectView;
    pendingNativeProjectView = null;
    openProject(project);
  } else if (state.project.startsWith("native:") && !projects.has(state.project)) {
    const selected = currentChat();
    state.project = "General";
    if (selected) { selected.project = "General"; state.selectedChats.General = selected.id; openChat(selected); }
    else openProject("General");
  }
}

function openProjectDatabase() {
  if (!projectDatabase) {
    projectDatabase = new Promise((resolve, reject) => {
      const request = indexedDB.open("local-ai-desktop-projects", 1);
      request.onupgradeneeded = () => {
        request.result.createObjectStore("projects", { keyPath: "id" });
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
  }
  return projectDatabase;
}

async function loadSavedProjects() {
  const database = await openProjectDatabase();
  return new Promise((resolve, reject) => {
    const request = database.transaction("projects").objectStore("projects").getAll();
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

async function writeSavedProject(project) {
  const database = await openProjectDatabase();
  return new Promise((resolve, reject) => {
    const transaction = database.transaction("projects", "readwrite");
    transaction.oncomplete = () => resolve();
    transaction.onabort = () => reject(transaction.error);
    transaction.objectStore("projects").put(project);
  });
}
