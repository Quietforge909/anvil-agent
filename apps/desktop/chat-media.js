"use strict";

// Original 20px pixel glyphs. Geometry stays on the pixel grid at the native size.
const mediaGlyphs = {
  file: [["line", "M4 2h8v1h1v1h1v1h2v13H4z"], ["body", "M5 3h6v4h4v10H5z"], ["accent", "M11 3h1v1h1v1h1v1h-3z"], ["line", "M7 10h6v1H7zm0 3h5v1H7z"]],
  archive: [["line", "M2 5h16v13H2zM3 2h6v2h8v1H3z"], ["body", "M3 6h14v11H3z"], ["accent", "M9 5h2v2H9zm2 2h2v2h-2zM9 9h2v2H9zm2 2h2v2h-2zM9 13h4v3H9z"]],
  code: [["line", "M3 2h14v16H3z"], ["body", "M4 3h12v14H4z"], ["accent", "M7 7h2v1H8v1H7v2h1v1h1v1H7v-1H6v-1H5V9h1V8h1zm4 0h2v1h1v1h1v2h-1v1h-1v1h-2v-1h1v-1h1V9h-1V8h-1z"]],
  pdf: [["line", "M4 2h12v16H4z"], ["body", "M5 3h10v14H5z"], ["accent", "M3 8h14v6H3z"], ["body", "M6 9h3v3H7v1H6zm1 1v1h1v-1zm4-1h3v1h-2v1h2v1h-2v1h-1z"]],
  sheet: [["line", "M3 2h14v16H3z"], ["body", "M4 3h12v14H4z"], ["accent", "M5 5h10v3H5z"], ["line", "M5 10h4v2H5zm6 0h4v2h-4zm-6 4h4v1H5zm6 0h4v1h-4z"]],
  image: [["line", "M2 3h16v14H2z"], ["body", "M3 4h14v12H3z"], ["accent", "M12 6h3v3h-3z"], ["line", "M4 13h2v-2h2V9h2v2h2v2h2v2H4z"]],
  capture: [["line", "M1 1h5v1H2v4H1zm13 0h5v5h-1V2h-4zM1 14h1v4h4v1H1zm17 0h1v5h-5v-1h4zM4 4h12v10H4z"], ["body", "M5 5h10v8H5z"], ["accent", "M8 7h4v4H8zM7 15h6v1H7z"]],
  video: [["line", "M2 3h16v14H2z"], ["body", "M3 4h14v12H3z"], ["accent", "M8 6h2v1h2v1h2v3h-2v1h-2v1H8z"], ["line", "M3 5h1v2H3zm0 6h1v2H3zm13-6h1v2h-1zm0 6h1v2h-1z"]],
  audio: [["line", "M2 8h2v5H2zm4-3h2v11H6zm8 1h2v9h-2zm4 3h1v3h-1z"], ["accent", "M10 2h2v16h-2z"]],
};

function attachmentKind(file) {
  const extension = (file.name ?? file.path ?? "").split(".").at(-1).toLowerCase();
  if (/^(png|jpg|jpeg|gif|webp|bmp|avif)$/.test(extension)) return "image";
  if (/^(zip|7z|rar|tar|gz|bz2|xz|zst)$/.test(extension)) return "archive";
  if (/^(js|ts|jsx|tsx|rs|py|c|cpp|h|hpp|cs|java|html|css|json|yaml|yml|toml|sh|ps1|v|sv|vhd)$/.test(extension)) return "code";
  if (/^(csv|tsv|xls|xlsx|ods)$/.test(extension)) return "sheet";
  if (/^(mp4|webm|mov|mkv|avi)$/.test(extension)) return "video";
  if (/^(mp3|wav|ogg|flac|m4a|aac)$/.test(extension)) return "audio";
  return extension === "pdf" ? "pdf" : "file";
}

function mediaIcon(kind) {
  const ns = "http://www.w3.org/2000/svg";
  const icon = document.createElementNS(ns, "svg");
  icon.classList.add("media-icon");
  icon.dataset.kind = kind;
  icon.setAttribute("viewBox", "0 0 20 20");
  icon.setAttribute("aria-hidden", "true");
  icon.setAttribute("shape-rendering", "crispEdges");
  for (const [tone, geometry] of mediaGlyphs[kind] ?? mediaGlyphs.file) {
    const path = document.createElementNS(ns, "path");
    path.setAttribute("d", geometry);
    path.setAttribute("class", "pixel-" + tone);
    icon.append(path);
  }
  return icon;
}

const mediaLoads = new Map();
const captureDisclosureState = new Map();
const mediaObserver = new IntersectionObserver(entries => {
  for (const entry of entries) if (entry.isIntersecting) {
    mediaObserver.unobserve(entry.target);
    loadMedia(entry.target).catch(() => {});
  }
}, { rootMargin: "120px" });

async function loadMedia(node) {
  const state = mediaLoads.get(node);
  if (!state) throw new Error("This preview is no longer displayed.");
  if (state.pending) return state.pending;
  state.pending = (async () => {
    try {
      const response = await desktopFetch(state.endpoint, {
        headers: { Authorization: "Bearer " + pairingKey }, signal: state.controller.signal,
      });
      if (!response.ok) throw new Error("Preview unavailable. The original may still be downloadable.");
      const blob = await response.blob();
      if (!blob.type.startsWith("image/")) throw new Error("No image preview is available.");
      if (!mediaLoads.has(node)) throw new Error("This preview was closed.");
      state.blob = blob;
      state.url = URL.createObjectURL(blob);
      state.image.src = state.url;
      node.dataset.preview = "ready";
      return blob;
    } catch (error) {
      if (error.name !== "AbortError") {
        node.dataset.preview = "unavailable";
        state.image.hidden = true;
        state.placeholder.textContent = "Preview unavailable";
      }
      state.pending = null;
      throw error;
    }
  })();
  return state.pending;
}

// Release off-page history images and aborted requests when their cards leave
// the DOM. Reordering existing history nodes keeps their preview leases intact.
new MutationObserver(() => {
  for (const [node, state] of mediaLoads) if (!node.isConnected) {
    mediaObserver.unobserve(node);
    state.controller.abort();
    if (state.url) URL.revokeObjectURL(state.url);
    mediaLoads.delete(node);
  }
}).observe(document.body, { childList: true, subtree: true });

function mediaThumbnail(endpoint, label, large = false) {
  const node = document.createElement("span");
  node.className = large ? "media-thumbnail capture-thumbnail" : "media-thumbnail";
  const placeholder = document.createElement("span");
  placeholder.className = "media-placeholder";
  placeholder.append(mediaIcon(large ? "capture" : "image"));
  const image = document.createElement("img");
  image.alt = label;
  image.decoding = "async";
  node.append(placeholder, image);
  mediaLoads.set(node, { endpoint, image, placeholder, controller: new AbortController() });
  mediaObserver.observe(node);
  return node;
}

let mediaDialog;
function previewDialog() {
  if (mediaDialog) return mediaDialog;
  const dialog = document.createElement("dialog");
  dialog.className = "media-dialog";
  dialog.setAttribute("aria-labelledby", "media-preview-title");
  const heading = document.createElement("h2");
  heading.id = "media-preview-title";
  const status = document.createElement("p");
  status.className = "muted";
  status.setAttribute("role", "status");
  const image = document.createElement("img");
  const detail = document.createElement("div");
  detail.className = "media-tool-detail";
  const actions = document.createElement("div");
  actions.className = "dialog-actions";
  const download = document.createElement("button");
  download.type = "button"; download.className = "button quiet"; download.textContent = "Download";
  const tools = document.createElement("button");
  tools.type = "button"; tools.className = "button quiet"; tools.textContent = "Tool details";
  const close = document.createElement("button");
  close.type = "button"; close.className = "button primary"; close.textContent = "Close";
  close.autofocus = true; close.onclick = () => dialog.close();
  actions.append(download, tools, close);
  dialog.append(heading, status, image, detail, actions);
  dialog.addEventListener("close", () => {
    if (mediaDialog.url) URL.revokeObjectURL(mediaDialog.url);
    mediaDialog.url = null; image.removeAttribute("src"); detail.replaceChildren();
    mediaDialog.generation++;
  });
  document.body.append(dialog);
  mediaDialog = { dialog, heading, status, image, detail, download, tools, close, generation: 0 };
  return mediaDialog;
}

async function showMediaPreview(node, title, filename, chatId, ordinal = null, downloadFallback = null) {
  const view = previewDialog();
  if (view.url) URL.revokeObjectURL(view.url);
  const generation = ++view.generation;
  view.heading.textContent = title; view.status.textContent = "Loading preview…";
  view.image.hidden = true; view.image.alt = title; view.detail.replaceChildren();
  view.download.disabled = !downloadFallback; view.tools.hidden = ordinal == null;
  view.download.onclick = downloadFallback ? () => downloadFallback(view.download, view.status) : null;
  if (!view.dialog.open) view.dialog.showModal();
  view.tools.onclick = async () => {
    view.tools.disabled = true;
    try {
      const detail = await callConnector(`/api/chat/${chatId}/activity/${ordinal}`);
      if (generation === view.generation) renderActivityDetail(view.detail, detail, chatId);
    } catch (error) { if (generation === view.generation) view.detail.textContent = error.message; }
    finally { view.tools.disabled = false; }
  };
  try {
    const blob = await loadMedia(node);
    if (generation !== view.generation) return;
    view.url = URL.createObjectURL(blob); view.image.src = view.url; view.image.hidden = false;
    view.status.textContent = ""; view.download.disabled = false;
    view.download.onclick = () => {
      const anchor = document.createElement("a"); anchor.href = view.url; anchor.download = filename; anchor.click();
    };
  } catch (error) { if (generation === view.generation) view.status.textContent = error.message; }
}

function renderAttachmentCards(files, chatId) {
  const list = document.createElement("ul");
  list.className = "message-attachments media-attachments";
  list.setAttribute("aria-label", "Message attachments");
  for (const file of files) {
    const row = document.createElement("li"); row.className = "media-file";
    const button = document.createElement("button"); button.type = "button"; button.className = "media-file-button";
    const kind = attachmentKind(file);
    const thumbnail = kind === "image" && chatId ? mediaThumbnail(`/api/chat/${chatId}/attachments/${file.id}/preview`, file.name) : null;
    button.append(thumbnail ?? mediaIcon(kind));
    const info = document.createElement("span"); info.className = "media-file-info";
    const name = document.createElement("strong"); name.textContent = file.name; name.title = file.name;
    const metadata = document.createElement("small");
    metadata.textContent = `${kind === "archive" ? "Archive" : kind.charAt(0).toUpperCase() + kind.slice(1)} · ${attachmentSize(file.size ?? 0)}` +
      (Number.isFinite(file.duration_seconds) ? ` · ${Math.round(file.duration_seconds)}s` : "");
    info.append(name, metadata); button.append(info); row.append(button);
    const status = document.createElement("span"); status.className = "media-download-status"; status.setAttribute("role", "status");
    row.append(status);
    button.setAttribute("aria-label", (thumbnail ? "Preview " : "Download ") + file.name);
    button.onclick = () => thumbnail ? showMediaPreview(thumbnail, file.name, file.name, chatId, null,
      (button, status) => downloadChatFile(chatId, file.id, file.name, button, status, "attachments")) :
      downloadChatFile(chatId, file.id, file.name, button, status, "attachments");
    list.append(row);
  }
  return list;
}

function captureCard(capture, chatId) {
  const figure = document.createElement("figure"); figure.className = "capture-card";
  const label = capture.source === "desktop" ? "Desktop capture" : capture.source === "image" ? "Viewed image" : "Browser capture";
  const button = document.createElement("button"); button.type = "button"; button.className = "capture-open";
  button.setAttribute("aria-label", `Open ${label.toLowerCase()}: ${capture.title}`);
  const thumbnail = mediaThumbnail(`/api/chat/${chatId}/activity/${capture.ordinal}/image`, capture.title, true);
  button.append(thumbnail);
  const caption = document.createElement("figcaption");
  const origin = document.createElement("span"); origin.className = "capture-origin"; origin.append(mediaIcon("capture"), label);
  const title = document.createElement("strong"); title.textContent = capture.title;
  const location = document.createElement("span"); location.className = "capture-location";
  location.textContent = capture.location ?? ""; location.title = capture.location ?? "";
  caption.append(origin, title, location); figure.append(button, caption);
  button.onclick = () => showMediaPreview(thumbnail, `${label} · ${capture.title}`, `${capture.id}.${capture.media_type === "image/jpeg" ? "jpg" : "png"}`, chatId, capture.ordinal);
  return figure;
}

function renderCaptureGroup(item) {
  const node = document.createElement("article"); node.className = "message capture-message";
  const captures = item.captures ?? [];
  if (!captures.length) return node;
  const disclosure = document.createElement("details"); disclosure.className = "capture-disclosure";
  const heading = document.createElement("summary");
  heading.textContent = captures.length === 1 ? "Image captured" : `${captures.length} captured images`;
  const groupKey = `${item.chat_id}/${item.id}/all`;
  disclosure.open = captureDisclosureState.get(groupKey) !== false;
  disclosure.addEventListener("toggle", () => captureDisclosureState.set(groupKey, disclosure.open));
  disclosure.append(heading); node.append(disclosure);
  if (captures.length > 1) {
    const older = document.createElement("details"); older.className = "capture-older";
    const summary = document.createElement("summary"); summary.textContent = `${captures.length - 1} earlier ${captures.length === 2 ? "capture" : "captures"}`;
    const body = document.createElement("div"); body.className = "capture-history";
    older.append(summary, body);
    const key = `${item.chat_id}/${item.id}`;
    const draw = () => {
      captureDisclosureState.set(key, older.open);
      if (!older.open) body.replaceChildren();
      else if (!body.childElementCount) body.append(...captures.slice(0, -1).map(capture => captureCard(capture, item.chat_id)));
    };
    older.open = captureDisclosureState.get(key) === true;
    older.addEventListener("toggle", draw); draw(); disclosure.append(older);
  }
  disclosure.append(captureCard(captures.at(-1), item.chat_id));
  return node;
}
