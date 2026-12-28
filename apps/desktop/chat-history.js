"use strict";

const historyWindowSize = 150;
const historyScroll = byId("chat-scroll");
const historyView = byId("connected-chat");
const historyTimeline = byId("chat-timeline");
const historyPreview = byId("timeline-preview");
const historyStatus = byId("chat-history-status");
const olderMessages = byId("load-older-messages");
const newerMessages = byId("load-newer-messages");
const jumpToLatest = byId("jump-to-latest");
let displayedHistory = null;

// This is a positional presentation rule, not a claim about hidden reasoning:
// preserve the latest public response for each owner message, and let the owner
// expand earlier public updates. Captures, files and tool receipts keep theirs.
function earlierAssistantUpdates(rows, active = false) {
  const updates = new Set();
  let laterResponse = active;
  for (let i = rows.length - 1; i >= 0; i--) {
    const row = rows[i];
    if (row.role === "user") laterResponse = false;
    else if (row.role === "assistant" && String(row.text ?? "").trim()) {
      if (laterResponse) updates.add(row.id);
      laterResponse = true;
    }
  }
  return updates;
}

function hasNewerMessages(history) {
  return Boolean(history.latest.length && history.rows.at(-1)?.id !== history.latest.at(-1).id);
}

function chatAtLatest() {
  return Boolean(displayedHistory?.rows.length && !hasNewerMessages(displayedHistory) &&
    historyScroll.scrollHeight - historyScroll.clientHeight - historyScroll.scrollTop <= 40);
}

function visibleHistoryMessage() {
  const top = historyScroll.getBoundingClientRect().top;
  return Array.from(historyView.children).find(node => node.getBoundingClientRect().bottom > top);
}

function updateHistoryControls() {
  syncLiveReplyVisibility();
  const history = displayedHistory;
  olderMessages.hidden = !(history?.rows[0]?.position > 0);
  newerMessages.hidden = !history || !hasNewerMessages(history);
  olderMessages.disabled = newerMessages.disabled = Boolean(history?.loading);
  jumpToLatest.hidden = !history?.latest.length || chatAtLatest();
  const position = Number(visibleHistoryMessage()?.dataset.position ?? history?.rows[0]?.position ?? 0);
  let selected = historyTimeline.firstElementChild;
  for (const marker of historyTimeline.children) {
    if (Number(marker.dataset.position) <= position) selected = marker;
  }
  for (const marker of historyTimeline.children) {
    if (marker === selected) marker.setAttribute("aria-current", "location");
    else marker.removeAttribute("aria-current");
  }
}

function placeHistoryNode(node, offset = 12, expand = false) {
  const group = node?.closest(".work-update-group");
  if (group && !group.open) {
    if (expand) { group.open = true; openGroupedUpdates(group); }
    else node = group.closest(".work-update-group-message");
  }
  if (node) {
    const scrollTop = historyScroll.getBoundingClientRect().top;
    historyScroll.scrollTop += node.getBoundingClientRect().top - scrollTop - offset;
  }
}

function reconcileHistoryNodes(container, nodes) {
  const retained = new Set(nodes);
  for (const [index, node] of nodes.entries()) {
    const current = container.children[index];
    if (current !== node) container.insertBefore(node, current ?? null);
  }
  for (const node of [...container.children]) if (!retained.has(node)) node.remove();
}
function openGroupedUpdates(details) {
  if (!details.open) return;
  for (const child of details.querySelectorAll(".assistant-update-disclosure")) {
    const stamp = child.querySelector("summary .message-time");
    if (stamp && !child.parentElement.querySelector(":scope > .message-time")) child.before(stamp.cloneNode(true));
    child.open = true;
  }
}
function showHistoryRows(history, rows, { bottom = false, target = null } = {}) {
  const liveTail = history.active && rows.some(row => row.id === history.latest?.at(-1)?.id);
  const updates = earlierAssistantUpdates(rows, liveTail);
  const anchor = bottom || target ? null : visibleHistoryMessage();
  const offset = anchor ? anchor.getBoundingClientRect().top - historyScroll.getBoundingClientRect().top : 0;
  const kept = new Set(rows.map(row => row.id));
  for (const [id, rendered] of history.nodes) {
    if (!kept.has(id)) { rendered.node.remove(); history.nodes.delete(id); }
  }
  for (const row of rows) {
    let rendered = history.nodes.get(row.id);
    if (rendered?.role === "work" && row.role === "work") updateChatWork(rendered.node, row);
    const mediaSignature = JSON.stringify([row.media_revision, row.attachments ?? [], row.captures ?? []]);
    const presentation = updates.has(row.id) ? "work_update" : "response";
    if (!rendered || rendered.text !== row.text || rendered.role !== row.role || rendered.presentation !== presentation || rendered.mediaSignature !== mediaSignature || rendered.createdMs !== row.created_ms) {
      const node = renderChatMessage({...row, presentation});
      node.dataset.messageId = row.id;
      rendered?.node.replaceWith(node);
      rendered = { node, text: row.text, role: row.role, presentation, mediaSignature, createdMs: row.created_ms };
      history.nodes.set(row.id, rendered);
    }
    rendered.node.dataset.position = row.position;
  }
  history.workGroups ??= new Map();
  const layout = [], used = new Set();
  let pending = [];
  const flush = () => {
    if (!pending.length) return;
    const id = pending[0].id; used.add(id);
    let group = history.workGroups.get(id);
    if (!group) {
      const node = document.createElement("article"); node.className = "message assistant-copy work-update-group-message";
      const details = document.createElement("details"); details.className = "work-update-group";
      const summary = document.createElement("summary"), label = document.createElement("span"), count = document.createElement("span"), body = document.createElement("div");
      count.className = "work-update-group-count"; body.className = "work-update-group-body";
      summary.append(label, count); details.append(summary, body); node.append(details);
      details.addEventListener("toggle", () => openGroupedUpdates(details));
      group = {node, details, label, count, body}; history.workGroups.set(id, group);
    }
    group.node.dataset.messageId = id; group.node.dataset.position = pending[0].position;
    const working = Boolean(liveTail && pending.some(row => row.id === rows.at(-1)?.id));
    group.label.textContent = working ? "Working…" : "Work details";
    group.details.classList.toggle("is-working", working);
    const count = pending.filter(row => row.role === "assistant").length;
    const actions = pending.reduce((sum,row)=>sum+Number(row.work?.tool_count||0),0);
    const saves = pending.filter(row=>row.role==='compaction').length;
    group.count.textContent = [count?`${count} update${count===1?'':'s'}`:'',
      actions?`${actions} action${actions===1?'':'s'}`:'',
      saves?`${saves} context save${saves===1?'':'s'}`:''].filter(Boolean).join(' · ')||'Actions';
    reconcileHistoryNodes(group.body, pending.map(row => history.nodes.get(row.id).node));
    openGroupedUpdates(group.details);
    layout.push(group.node); pending = [];
  };
  for (const row of rows) {
    // Captures and attachment cards retain their visible place in the conversation.
    const media = row.captures?.length || row.attachments?.length;
    if (!media && (updates.has(row.id) || row.role === "work" || row.role === "compaction")) pending.push(row);
    else { flush(); layout.push(history.nodes.get(row.id).node); }
  }
  flush();
  reconcileHistoryNodes(historyView, layout);
  for (const [id, group] of history.workGroups) if (!used.has(id)) { group.node.remove(); history.workGroups.delete(id); }
  history.rows = rows;
  if (history.native) updateTimeline(nativeTimelineMarks(rows));
  updateHistoryControls();
  if (bottom) historyScroll.scrollTop = historyScroll.scrollHeight;
  else if (target) placeHistoryNode(history.nodes.get(target)?.node, 12, true);
  else if (anchor) placeHistoryNode(history.nodes.get(anchor.dataset.messageId)?.node, offset);
  updateHistoryControls();
}

function mergeHistoryRows(first, second) {
  const rows = new Map(first.map(row => [row.id, row]));
  for (const row of second) rows.set(row.id, row);
  return Array.from(rows.values()).sort((a, b) => a.position - b.position);
}

function nativeTimelineMarks(rows) {
  const marks = [];
  let current;
  for (const row of rows) {
    if (row.role === "user") {
      current = {id: row.id, position: row.position, count: 1,
        prompt: row.text.trim().slice(0, 160) || "Attached prompt", reply: ""};
      marks.push(current);
    } else if (current && row.role === "assistant" && row.text.trim()) {
      current.reply = row.text.trim().slice(0, 220);
    }
  }
  return marks;
}

function updateTimeline(marks) {
  const signature = JSON.stringify(marks);
  if (historyTimeline.dataset.marks === signature) return;
  historyTimeline.dataset.marks = signature;
  historyPreview.hidden = true;
  const focusedId = historyTimeline.contains(document.activeElement) ? document.activeElement.dataset.id : null;
  historyTimeline.replaceChildren(...marks.map(mark => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "timeline-mark";
    button.dataset.id = mark.id;
    button.dataset.position = mark.position;
    const group = mark.count > 1 ? `${mark.count} prompts starting with ` : "";
    button.setAttribute("aria-label", group + mark.prompt);
    const preview = () => {
      const title = document.createElement("strong");
      title.textContent = group + mark.prompt;
      const reply = document.createElement("p");
      reply.textContent = mark.reply;
      historyPreview.replaceChildren(title);
      if (mark.reply) historyPreview.append(reply);
      historyPreview.hidden = false;
      const offset = button.getBoundingClientRect().top - byId("chat-thread").getBoundingClientRect().top;
      historyPreview.style.top = `${Math.max(0, Math.min(offset, byId("chat-thread").clientHeight - historyPreview.offsetHeight))}px`;
    };
    button.addEventListener("pointerenter", preview);
    button.addEventListener("focus", preview);
    button.addEventListener("pointerleave", () => { historyPreview.hidden = true; });
    button.addEventListener("blur", () => { historyPreview.hidden = true; });
    button.addEventListener("click", () => {
      historyPreview.hidden = true;
      loadHistoryPage("at", mark.id);
    });
    if (mark.id === focusedId) queueMicrotask(() => button.focus({ preventScroll: true }));
    return button;
  }));
  historyTimeline.hidden = !marks.length;
  updateHistoryControls();
}

async function refreshTimeline(history, revision) {
  if (!revision || history.timelinePending || history.timelineRevision === revision) return;
  history.timelinePending = true;
  try {
    const result = await callConnector("/api/chat/" + history.hostId + "/timeline");
    if (displayedHistory !== history) return;
    history.timelineRevision = result.revision;
    const anchor = chatAtLatest() ? null : visibleHistoryMessage();
    const offset = anchor ? anchor.getBoundingClientRect().top - historyScroll.getBoundingClientRect().top : 0;
    const bottom = chatAtLatest();
    updateTimeline(result.marks);
    if (bottom) historyScroll.scrollTop = historyScroll.scrollHeight;
    else if (anchor) placeHistoryNode(anchor, offset);
  } catch {
    // Keep the transcript usable while the next status poll retries the rail.
  } finally {
    history.timelinePending = false;
  }
}

function drawChatHistory(chat, task) {
  if (!task) {
    displayedHistory = null;
    historyView.replaceChildren();
    updateTimeline([]);
    historyStatus.hidden = true;
    return;
  }
  if (!displayedHistory || displayedHistory.id !== chat.id) {
    displayedHistory = {
      id: chat.id, hostId: task.id, rows: [], latest: [], nodes: new Map(), loading: false,
      native: Boolean(task.native_desktop),
      timelineRevision: null, timelinePending: false, retryOlderOnScroll: true,
    };
    historyView.replaceChildren();
    updateTimeline([]);
    historyStatus.hidden = true;
  }
  const history = displayedHistory;
  const activityChanged = history.active !== Boolean(task.active);
  history.active = Boolean(task.active);
  const latest = task.messages;
  const bottom = chatAtLatest() || !history.rows.length;
  history.latest = latest;
  const connects = latest.length && history.rows.at(-1)?.position >= latest[0].position - 1;
  if (latest.length && (bottom || connects)) {
    const tailStart = latest[0].position;
    const earlier = connects ? history.rows.filter(row => row.position < tailStart) : [];
    const rows = mergeHistoryRows(earlier, latest);
    const limit = bottom ? rows.slice(-historyWindowSize) : rows.slice(0, historyWindowSize);
    if (activityChanged || limit.length !== history.rows.length || limit.some((row, i) =>
      row.id !== history.rows[i].id || row.position !== history.rows[i].position || row.text !== history.rows[i].text ||
      row.media_revision !== history.rows[i].media_revision ||
      JSON.stringify(row.captures ?? []) !== JSON.stringify(history.rows[i].captures ?? []) ||
      row.work?.revision !== history.rows[i].work?.revision)) {
      showHistoryRows(history, limit, { bottom });
    }
  }
  updateHistoryControls();
  if (!history.native) refreshTimeline(history, task.history_revision);
}

async function loadHistoryPage(direction, id = null) {
  const history = displayedHistory;
  if (!history || history.loading) return;
  if (direction === "at" && history.nodes.has(id)) {
    placeHistoryNode(history.nodes.get(id).node, 12, true);
    updateHistoryControls();
    return;
  }
  const anchor = id ?? (direction === "before" ? history.rows[0]?.id : history.rows.at(-1)?.id);
  if (!anchor) return;
  history.loading = true;
  historyStatus.hidden = true;
  updateHistoryControls();
  try {
    const query = new URLSearchParams({ [direction]: anchor });
    const page = await callConnector("/api/chat/" + history.hostId + "/history?" + query);
    if (displayedHistory !== history) return;
    if (direction === "at") {
      showHistoryRows(history, page.messages, { target: anchor });
    } else {
      const combined = mergeHistoryRows(history.rows, page.messages);
      const rows = direction === "before" ? combined.slice(0, historyWindowSize) : combined.slice(-historyWindowSize);
      showHistoryRows(history, rows);
    }
  } catch (error) {
    if (displayedHistory !== history) return;
    history.retryOlderOnScroll = false;
    historyStatus.textContent = error.message || "Couldn’t load this part of the conversation.";
    historyStatus.hidden = false;
  } finally {
    history.loading = false;
    updateHistoryControls();
  }
}

historyScroll.addEventListener("scroll", () => {
  updateHistoryControls();
  const history = displayedHistory;
  if (!history || history.loading) return;
  if (historyScroll.scrollTop > 64) history.retryOlderOnScroll = true;
  else if (!olderMessages.hidden && history.retryOlderOnScroll && historyScroll.scrollHeight > historyScroll.clientHeight) {
    loadHistoryPage("before");
  }
}, { passive: true });
olderMessages.addEventListener("click", () => loadHistoryPage("before"));
newerMessages.addEventListener("click", () => loadHistoryPage("after"));
jumpToLatest.addEventListener("click", () => {
  const history = displayedHistory;
  if (!history || history.loading) return;
  if (!hasNewerMessages(history)) {
    historyScroll.scrollTop = historyScroll.scrollHeight;
    updateHistoryControls();
    return;
  }
  showHistoryRows(history, history.latest, { bottom: true });
});
historyTimeline.addEventListener("scroll", () => { historyPreview.hidden = true; }, { passive: true });
