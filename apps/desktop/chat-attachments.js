"use strict";

const attachmentPicker = byId("attachment-picker");
const attachmentTray = byId("attachment-tray");
const attachmentStatus = byId("attachment-status");
const draftUploads = new Map();
const imagePreviews = new Map();
const removingAttachments = new Map();
const nativeAttachmentChats = new WeakMap();

function prepareAttachmentChat(chat) {
  if (!connector?.native_desktop) return Promise.resolve();
  if (chat.executionHostId && chat.executionHostId !== connector.execution_host_id) return Promise.reject(new Error("Choose this chat’s execution desktop before uploading."));
  let pending = nativeAttachmentChats.get(chat);
  if (!pending) {
    pending = callConnector("/api/attachment-chat", {
      chat_id:chat.hostId, name:chat.hostName || "New chat",
      project_id:projects.get(chat.project)?.nativeId ?? null,
      agent_id:chat.agentId ?? connector.native_default_agent_id,
    });
    nativeAttachmentChats.set(chat, pending);
    pending.catch(() => { if (nativeAttachmentChats.get(chat) === pending) nativeAttachmentChats.delete(chat); });
  }
  return pending;
}

function attachmentUrl(chat, id) {
  return `/api/chat/${chat.hostId}/attachments/${id}`;
}

function availableAttachments(chat, task = observedTask) {
  if (!chat || !connector?.attachments_available) return false;
  return !task || task.id !== chat.hostId || Boolean(task.attachments_available);
}

function pendingUploads(chat) {
  return [...draftUploads.values()].filter(upload => upload.chat === chat);
}

function attachmentsBlockingSend(chat) {
  return pendingUploads(chat).length > 0 || [...removingAttachments.values()].includes(chat);
}

function stagedAttachments(chat) {
  return chat.pendingAttachments ?? [];
}

function recoverStagedAttachments(chat, task) {
  if (!task?.native_desktop || task.id !== chat.hostId || !Array.isArray(task.pending_attachments)
      || chat.pendingAttachments !== undefined || pendingUploads(chat).length || attachmentsBlockingSend(chat)) return;
  chat.pendingAttachments = task.pending_attachments;
  saveState();
}

function attachmentSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / 1024 ** 2).toFixed(1)} MiB`;
}

function releaseAttachmentPreview(id) {
  const preview = imagePreviews.get(id);
  if (preview) URL.revokeObjectURL(preview);
  imagePreviews.delete(id);
}

function refreshAttachmentComposer(chat) {
  if (chat === currentChat()) renderConversation(chat, observedTask);
}

function clearSentAttachments(chat) {
  for (const item of stagedAttachments(chat)) releaseAttachmentPreview(item.id);
  delete chat.pendingAttachments;
}

function makeAttachmentButton(text, label, callback) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "attachment-action";
  button.textContent = text;
  button.setAttribute("aria-label", label);
  button.addEventListener("click", callback);
  return button;
}

function drawAttachments(chat, task) {
  const enabled = availableAttachments(chat, task);
  const attach = byId("add-attachment");
  attach.hidden = !enabled;
  attach.disabled = Boolean(pendingSend);
  const uploading = pendingUploads(chat);
  const rows = [
    ...stagedAttachments(chat).map(file => ({ ...file, status: "ready" })),
    ...uploading.map(upload => ({
      id: upload.id, name: upload.file.name, size: upload.file.size,
      status: upload.error ? "failed" : "uploading", error: upload.error,
    })),
  ];
  const key = JSON.stringify([chat.id, rows, Boolean(pendingSend)]);
  if (attachmentTray.dataset.key === key) return;
  attachmentTray.dataset.key = key;
  attachmentTray.hidden = rows.length === 0;
  attachmentTray.replaceChildren(...rows.map(item => {
    const li = document.createElement("li");
    li.className = "attachment-chip";
    li.dataset.attachment = item.id;
    const preview = imagePreviews.get(item.id);
    if (preview) {
      const image = document.createElement("img");
      image.src = preview;
      image.alt = "";
      li.append(image);
    } else if (item.status === "ready" && attachmentKind(item) === "image" && chat.hostId) {
      li.append(mediaThumbnail(attachmentUrl(chat, item.id) + "/preview", item.name));
    } else {
      li.append(mediaIcon(attachmentKind(item)));
    }
    const info = document.createElement("span");
    info.className = "attachment-info";
    const name = document.createElement("strong");
    name.textContent = item.name;
    name.title = item.name;
    const state = document.createElement("small");
    state.textContent = item.error ?? (item.status === "uploading" ? "Uploading…" : attachmentSize(item.size));
    info.append(name, state);
    if (item.status === "uploading") {
      const bar = document.createElement("progress");
      bar.max = 100;
      if(!draftUploads.get(item.id)?.indeterminate)bar.value = draftUploads.get(item.id)?.progress ?? 0;
      bar.setAttribute("aria-label", "Uploading " + item.name);
      info.append(bar);
    }
    li.append(info);
    if (item.status === "failed") {
      li.append(makeAttachmentButton("Retry", "Retry " + item.name, () => {
        const upload = draftUploads.get(item.id);
        if (upload) sendAttachment(upload);
      }));
    }
    const remove = makeAttachmentButton("×", "Remove " + item.name, () => removeAttachment(chat, item, remove));
    remove.disabled = Boolean(pendingSend || removingAttachments.has(item.id));
    li.append(remove);
    return li;
  }));
}

async function sendAttachment(upload) {
  upload.error = null;
  upload.progress = 0;
  try {
    upload.preparation = prepareAttachmentChat(upload.chat);
    await upload.preparation;
  } catch (error) {
    if (draftUploads.get(upload.id) === upload) {
      upload.error = error.message;
      refreshAttachmentComposer(upload.chat);
    }
    return;
  }
  if (draftUploads.get(upload.id) !== upload) return;
  if(DeviceSession.active){
    const controller=new AbortController();upload.xhr={abort:()=>controller.abort()};upload.indeterminate=true;refreshAttachmentComposer(upload.chat);
    try{
      const response=await desktopFetch(attachmentUrl(upload.chat,upload.id)+"?name="+encodeURIComponent(upload.file.name),{method:'PUT',headers:{'Content-Type':'application/octet-stream'},body:upload.file,signal:controller.signal});
      const result=await response.json();if(response.status!==201)throw new Error(result.error||'Upload failed');
      if(draftUploads.get(upload.id)!==upload)return;
      draftUploads.delete(upload.id);upload.chat.pendingAttachments??=[];upload.chat.pendingAttachments.push(result);saveState();
    }catch(error){if(draftUploads.get(upload.id)===upload){upload.error=error.message;upload.xhr=null;}}
    finally{upload.indeterminate=false;refreshAttachmentComposer(upload.chat);}
    return;
  }
  const xhr = new XMLHttpRequest();
  upload.xhr = xhr;
  xhr.open("PUT", attachmentUrl(upload.chat, upload.id) + "?name=" + encodeURIComponent(upload.file.name));
  xhr.setRequestHeader("Authorization", "Bearer " + pairingKey);
  xhr.setRequestHeader("Content-Type", "application/octet-stream");
  xhr.upload.onprogress = event => {
    if (!event.lengthComputable) return;
    upload.progress = Math.floor(event.loaded / event.total * 100);
    const chip = attachmentTray.querySelector(`[data-attachment="${upload.id}"] progress`);
    if (chip) chip.value = upload.progress;
  };
  const failed = message => {
    if (draftUploads.get(upload.id) !== upload) return;
    upload.error = message;
    upload.xhr = null;
    refreshAttachmentComposer(upload.chat);
  };
  xhr.onerror = () => failed("Upload interrupted");
  xhr.onload = () => {
    if (draftUploads.get(upload.id) !== upload) return;
    let result;
    try { result = JSON.parse(xhr.responseText); } catch { result = {}; }
    if (xhr.status !== 201) return failed(result.error ?? "Upload failed");
    draftUploads.delete(upload.id);
    upload.chat.pendingAttachments ??= [];
    upload.chat.pendingAttachments.push(result);
    saveState();
    refreshAttachmentComposer(upload.chat);
  };
  refreshAttachmentComposer(upload.chat);
  xhr.send(upload.file);
}

function addAttachments(files) {
  const chat = currentChat();
  if (!availableAttachments(chat) || pendingSend || !files.length) return;
  chat.hostId ??= crypto.randomUUID();
  saveState();
  attachmentStatus.textContent = "";
  for (const file of files) {
    const upload = { chat, file, id: crypto.randomUUID(), progress: 0, error: null };
    if (file.size > 64 * 1024 ** 2) {
      attachmentStatus.textContent = file.name + " exceeds the 64 MiB attachment limit.";
      continue;
    }
    if (/^image\/(png|jpeg|gif|webp|bmp|avif)$/.test(file.type)) {
      imagePreviews.set(upload.id, URL.createObjectURL(file));
    }
    draftUploads.set(upload.id, upload);
    sendAttachment(upload);
  }
}

async function removeAttachment(chat, item, button) {
  button.disabled = true;
  removingAttachments.set(item.id, chat);
  const upload = draftUploads.get(item.id);
  if (upload) {
    draftUploads.delete(item.id);
    upload.xhr?.abort();
  }
  attachmentStatus.textContent = "";
  refreshAttachmentComposer(chat);
  try {
    // A cancellation during metadata preparation must reach the same chat
    // storage before a late upload can commit or be retried.
    if (upload?.preparation) await upload.preparation.catch(() => {});
    const response = await desktopFetch(attachmentUrl(chat, item.id), {
      method: "DELETE", headers: { Authorization: "Bearer " + pairingKey },
    });
    if (!response.ok && response.status !== 404) throw new Error("Could not remove the attachment.");
    chat.pendingAttachments = stagedAttachments(chat).filter(file => file.id !== item.id);
    releaseAttachmentPreview(item.id);
    saveState();
  } catch (error) {
    if (upload) {
      upload.error = "Remove failed";
      upload.xhr = null;
      draftUploads.set(item.id, upload);
    }
    attachmentStatus.textContent = error.message;
  } finally {
    removingAttachments.delete(item.id);
    delete attachmentTray.dataset.key;
    refreshAttachmentComposer(chat);
  }
}

byId("add-attachment").addEventListener("click", () => attachmentPicker.click());
attachmentPicker.addEventListener("change", () => {
  addAttachments([...attachmentPicker.files]);
  attachmentPicker.value = "";
});
byId("chat-draft").addEventListener("paste", event => {
  const files = [...(event.clipboardData?.files ?? [])];
  if (!files.length || !availableAttachments(currentChat()) || pendingSend) return;
  event.preventDefault();
  addAttachments(files);
});
const attachmentComposer = byId("message-form");
attachmentComposer.addEventListener("dragover", event => {
  if (!event.dataTransfer.types.includes("Files") || !availableAttachments(currentChat()) || pendingSend) return;
  event.preventDefault();
  attachmentComposer.classList.add("attachment-drop");
});
attachmentComposer.addEventListener("dragleave", event => {
  if (!attachmentComposer.contains(event.relatedTarget)) attachmentComposer.classList.remove("attachment-drop");
});
attachmentComposer.addEventListener("drop", event => {
  attachmentComposer.classList.remove("attachment-drop");
  if (!event.dataTransfer.files.length) return;
  event.preventDefault();
  addAttachments([...event.dataTransfer.files]);
});
