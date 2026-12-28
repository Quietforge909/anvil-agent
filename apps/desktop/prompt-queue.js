/* Owner-only FIFO. Pending entries never enter model context before dispatch. */
const queuePixelPaths = {
  queue: "M1 2h10v2H1zM1 6h8v2H1zM1 10h6v2H1zM11 7h2v4h3v2h-5z",
  edit: "M11 1h2v1h1v2h-1v1h-2V4h-1V2zM9 4h2v2h-1v1H9v1H8v1H7v1H6v1H5v1H2V9h1V8h1V7h1V6h1V5h1V4zM1 14h14v1H1z",
  remove: "M3 2h2v2h2v2h2V4h2V2h2v2h-2v2H9v2h2v2h2v2h-2v-2H9V8H7v2H5v2H3v-2h2V8h2V6H5V4H3z",
};
function queuePixelIcon(kind) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 16 16");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("shape-rendering", "crispEdges");
  const path = document.createElementNS(svg.namespaceURI, "path");
  path.setAttribute("fill", "currentColor");
  path.setAttribute("d", queuePixelPaths[kind]); svg.append(path);
  return svg;
}
function promptSendMode(task) {
  if (task?.can_send) return "send";
  if (task?.can_resume && !task.active) return "resume";
  return "blocked";
}
let queueViewKey = "";
let queueEditing = null;
let queueMutation = false;
let queueError = "";

async function changePromptQueue(chat, action, item, text) {
  if (queueMutation) return;
  queueMutation = true; queueError = "";
  try {
    const result = await callConnector("/api/prompt-queue", {
      chat_id: chat.hostId, action, ...(item ? {id: item.id, revision: item.revision} : {}),
      ...(text !== undefined ? {text} : {}),
    });
    queueEditing = null;
    if (currentChat() === chat) { observedTask = result; renderConversation(chat, result); }
  } catch (error) { queueError = error.message; }
  finally {
    queueMutation = false; queueViewKey = "";
    if (currentChat() === chat) renderPromptQueue(chat, observedTask);
  }
}
function renderPromptQueue(chat, task) {
  const send = byId("send-message");
  const action = promptSendMode(task);
  if (send.dataset.action !== action) {
    send.dataset.action = action;
    if (typeof setComposerAction === "function") setComposerAction(send, action === "resume" ? "resume" : "send", action === "resume" ? "Resume and send" : "Send now");
    send.title = action === "resume" ? "Save this prompt in order and resume this chat" : "Send to this chat at the next safe tool boundary";
  }
  const queue = byId("queue-message");
  if (typeof setComposerAction === "function") setComposerAction(queue, "queue", "Queue prompt");
  queue.title = "Save a prompt in this chat’s FIFO queue; received after a tool or response finishes";
  const panel = byId("prompt-queue");
  const items = task?.prompt_queue ?? [];
  if (queueEditing?.chatId !== chat.id) queueEditing = null;
  const key = JSON.stringify([chat.id, items, task?.prompt_queue_error, queueError, queueMutation]);
  if (key === queueViewKey) return;
  queueViewKey = key;
  const editingStillQueued = queueEditing && items.some(i => i.id === queueEditing.id && i.state === "queued" && i.revision === queueEditing.revision);
  // Do not rebuild a live editor on each task poll: preserve caret and unsaved text.
  if (editingStillQueued && panel.querySelector("textarea")) {
    panel.querySelectorAll("button").forEach(b => { b.disabled = queueMutation; });
    const error = panel.querySelector(".queue-local-error");
    if (error) { error.textContent = queueError; error.hidden = !queueError; }
    return;
  }
  if (queueEditing && !editingStillQueued) queueEditing = null;
  panel.replaceChildren(); panel.hidden = !items.length && !queueError;
  if (panel.hidden) return;
  const header = document.createElement("div"); header.className = "queue-heading";
  const heading = document.createElement("span");
  heading.append(queuePixelIcon("queue"), document.createTextNode(`Queued · ${items.length}`));
  const hint = document.createElement("small"); hint.textContent = ["stopped", "failed", "error"].includes(task?.phase)
    ? "Paused · resume the task to continue" : "Received in order after the current tool or response";
  header.append(heading, hint); panel.append(header);
  const list = document.createElement("ol"); list.className = "queue-list";
  for (const [index, item] of items.entries()) {
    const row = document.createElement("li"); row.className = "queue-row";
    const number = document.createElement("span"); number.className = "queue-number"; number.textContent = String(index + 1);
    const body = document.createElement("div"); body.className = "queue-content";
    if (queueEditing?.id === item.id) {
      const input = document.createElement("textarea"); input.value = item.prompt.text; input.rows = 3;
      input.setAttribute("aria-label", "Edit queued prompt"); input.maxLength = 32000;
      const actions = document.createElement("div"); actions.className = "queue-editor-actions";
      const save = document.createElement("button"); save.type = "button"; save.className = "button quiet"; save.textContent = "Save";
      save.onclick = () => { if (input.value.trim()) changePromptQueue(chat, "edit", item, input.value.trim()); };
      const cancel = document.createElement("button"); cancel.type = "button"; cancel.className = "button quiet"; cancel.textContent = "Cancel";
      cancel.onclick = () => { queueEditing = null; queueViewKey = ""; renderPromptQueue(chat, task); };
      actions.append(save, cancel); body.append(input, actions);
    } else {
      const text = document.createElement("p"); text.textContent = item.prompt.text; text.title = item.prompt.text;
      body.append(text);
      const count = item.prompt.attachments?.length ?? 0;
      if (count || item.state === "dispatching") {
        const detail = document.createElement("small");
        detail.textContent = item.state === "dispatching" ? "Sending…" : `${count} attachment${count === 1 ? "" : "s"}`;
        body.append(detail);
      }
    }
    row.append(number, body);
    if (item.state === "queued" && queueEditing?.id !== item.id) {
      for (const [kind, label, action] of [["edit", "Edit queued prompt", () => {
        queueEditing = {chatId:chat.id, id:item.id, revision:item.revision}; queueViewKey = "";
        renderPromptQueue(chat, task); panel.querySelector("textarea")?.focus();
      }], ["remove", "Remove queued prompt", () => changePromptQueue(chat, "remove", item)]]) {
        const button = document.createElement("button"); button.type = "button"; button.className = "queue-icon-button";
        button.setAttribute("aria-label", label); button.title = label; button.append(queuePixelIcon(kind));
        button.onclick = action; row.append(button);
      }
    }
    list.append(row);
  }
  panel.append(list);
  const error = document.createElement("p"); error.className = "queue-local-error"; error.setAttribute("role", "status");
  error.textContent = queueError; error.hidden = !queueError; panel.append(error);
  if (task?.prompt_queue_error) {
    const failure = document.createElement("p"); failure.className = "queue-dispatch-error";
    failure.textContent = "Queue paused: " + task.prompt_queue_error;
    const retry = document.createElement("button"); retry.type = "button"; retry.className = "button quiet"; retry.textContent = "Retry queue";
    retry.onclick = () => changePromptQueue(chat, "retry"); failure.append(" ", retry); panel.append(failure);
  }
  panel.querySelectorAll("button").forEach(b => { b.disabled = queueMutation; });
}
