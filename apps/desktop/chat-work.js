"use strict";

// Presentation only: no summaries are inferred and no retained message is deleted.
const workDisclosureState = new Map();

function retainedToolActivity(task) {
  const entries = new Map();
  for (const row of task?.messages ?? []) {
    for (const event of row.work?.events ?? []) {
      if (event.kind === "tool") entries.set(event.ordinal, event);
    }
  }
  for (const event of task?.activity ?? []) entries.set(event.ordinal, event);
  return [...entries.values()].sort((a, b) => a.ordinal - b.ordinal);
}

function preserveWorkPosition(change) {
  const follow = typeof chatAtLatest === "function" && chatAtLatest();
  const viewport = historyScroll.getBoundingClientRect();
  const top = viewport.top;
  const event = [...historyView.querySelectorAll("[data-work-event]")].find(node => {
    const box = node.getBoundingClientRect();
    return box.bottom > top && box.top < viewport.bottom;
  });
  const anchor = event ?? visibleHistoryMessage();
  const offset = anchor ? anchor.getBoundingClientRect().top - top : 0;
  change();
  if (follow) historyScroll.scrollTop = historyScroll.scrollHeight;
  else if (anchor?.isConnected) placeHistoryNode(anchor, offset);
}

function workDuration(milliseconds) {
  const seconds = Math.round(milliseconds / 1000);
  if (seconds < 60) return `${seconds}s`;
  return `${Math.floor(seconds / 60)}m ${seconds % 60}s`;
}

function workEventNode(event, chat) {
  if (event.kind === "tool") {
    const node = activityRow(event, chat, event.id);
    node.dataset.workEvent = event.id;
    return node;
  }
  const item = document.createElement("li");
  item.className = "work-update";
  item.dataset.workEvent = event.id;
  const disclosure = document.createElement("details");
  const summary = document.createElement("summary");
  summary.textContent = "Progress update";
  disclosure.append(summary);
  let loaded = false;
  disclosure.addEventListener("toggle", () => {
    if (!disclosure.open || loaded) return;
    loaded = true;
    disclosure.append(renderChatMessage({ role: "assistant", text: event.text, created_ms: event.created_ms }));
    if (event.truncated) {
      const note = document.createElement("p");
      note.className = "muted";
      note.textContent = "Preview shortened. The full public update is retained in the chat transcript in Files.";
      disclosure.append(note);
    }
  });
  item.append(disclosure);
  return item;
}

function drawWorkEventList(view) {
  const entries = [...view.events.values()].sort((a, b) =>
    a.ordinal - b.ordinal || Number(a.kind === "tool") - Number(b.kind === "tool"));
  view.list.replaceChildren(...entries.map(event => {
    const signature = JSON.stringify(event);
    let rendered = view.eventNodes.get(event.id);
    if (!rendered || rendered.signature !== signature) {
      rendered = { signature, node: workEventNode(event, view.row.chat_id) };
      view.eventNodes.set(event.id, rendered);
    }
    return rendered.node;
  }));
  view.older.hidden = !view.hasOlder;
  view.older.disabled = view.loading;
}

function drawWorkPeek(view) {
  // Keep the current/recent tool visible while working; completed actions stay
  // in the expandable history instead of accumulating beneath every answer.
  const latest=[...view.events.values()].filter(event=>event.kind==='tool').sort((a,b)=>b.ordinal-a.ordinal)[0];
  const entries=view.active&&!view.details.open ? [view.runningTool ?? latest].filter(Boolean) : [];
  view.peek.replaceChildren(...entries.map(event=>{
    const signature=JSON.stringify(event);let rendered=view.eventNodes.get(event.id);
    if(!rendered||rendered.signature!==signature){rendered={signature,node:workEventNode(event,view.row.chat_id)};view.eventNodes.set(event.id,rendered);}
    return rendered.node;
  }));
  view.peek.hidden=!entries.length;
}

function updateChatWork(node, item) {
  const view = node.workView;
  view.row = item.work;
  for (const event of item.work.events) view.events.set(event.id, event);
  if (!view.loadedEarlier) {
    view.hasOlder = item.work.has_older;
    view.before = item.work.before;
  }
  const count = item.work.tool_count;
  view.count.textContent = `${count} ${count === 1 ? "action" : "actions"}`;
  view.errors.textContent = item.work.error_count
    ? `${item.work.error_count} recorded ${item.work.error_count === 1 ? "issue" : "issues"}` : "";
  view.errors.hidden = !item.work.error_count;
  view.title.textContent = item.work.complete
    ? `Worked for ${workDuration(item.work.duration_ms)}` : "Work updates";
  view.title.title = "Recorded model and tool turn time; startup, pauses and waiting are excluded.";
  view.icon.dataset.state = item.work.error_count ? "issue" : item.work.complete ? "complete" : "idle";
  if (view.details.open) drawWorkEventList(view);
  drawWorkPeek(view);
}

function renderChatWork(item) {
  const node = document.createElement("article");
  node.className = "message work-message";
  const details = document.createElement("details");
  details.className = "work-block";
  const summary = document.createElement("summary");
  const icon = document.createElement("span");
  icon.className = "work-state-icon";
  icon.setAttribute("aria-hidden", "true");
  const title = document.createElement("span");
  title.className = "work-block-title";
  const count = document.createElement("span");
  count.className = "work-block-count";
  const errors = document.createElement("span");
  errors.className = "work-block-issues";
  summary.append(icon, title, count, errors);
  const body = document.createElement("div");
  body.className = "work-block-body";
  const older = document.createElement("button");
  older.className = "button quiet work-load-older";
  older.type = "button";
  older.textContent = "Show earlier updates and actions";
  const list = document.createElement("ul");
  list.className = "activity-list work-events";
  const live = document.createElement("div");
  live.className = "work-live-slot";
  body.append(older, list);
  details.append(summary, body);
  const peek = document.createElement("ul");
  peek.className = "activity-list work-events work-recent";
  node.append(details, live, peek);
  node.workView = { details, icon, title, count, errors, older, list, live, peek,
    row: item.work, events: new Map(), eventNodes: new Map(), active: false,
    loading: false, loadedEarlier: false, hasOlder: false, before: null };
  const key = item.work.chat_id + "/" + item.work.request_id;
  details.open = workDisclosureState.get(key) === true;
  details.addEventListener("toggle", () => {
    workDisclosureState.set(key, details.open);
    if (details.open) drawWorkEventList(node.workView);
    drawWorkPeek(node.workView);
  });
  older.addEventListener("click", async () => {
    const view = node.workView;
    if (view.loading || !view.before) return;
    view.loading = true;
    older.disabled = true;
    try {
      const url = `/api/chat/${view.row.chat_id}/work/${view.row.request_id}?` +
        new URLSearchParams({ before: view.before });
      const page = await callConnector(url);
      preserveWorkPosition(() => {
        for (const event of page.events) view.events.set(event.id, event);
        view.hasOlder = page.has_older;
        view.before = page.before;
        view.loadedEarlier = true;
        drawWorkEventList(view);
        drawWorkPeek(view);
      });
    } catch (error) {
      older.textContent = error.message + " · Retry";
    } finally {
      view.loading = false;
      older.disabled = false;
    }
  });
  updateChatWork(node, item);
  return node;
}

function syncChatWorkState(task) {
  if (!displayedHistory || !task) return;
  const owner = [...task.messages].reverse().find(row => row.role === "user");
  for (const rendered of displayedHistory.nodes.values()) {
    const view = rendered.node.workView;
    if (!view) continue;
    view.peek.querySelector('[data-work-event="running"]')?.remove();
    view.list.querySelector('[data-work-event="running"]')?.remove();
    view.title.textContent = view.row.complete
      ? `Worked for ${workDuration(view.row.duration_ms)}` : "Work updates";
    view.icon.dataset.state = view.row.error_count ? "issue" : view.row.complete ? "complete" : "idle";
    const current = view.row.request_id === owner?.id;
    view.active = current && Boolean(task.active) &&
      !["complete", "idle", "stopping", "stopped", "error", "failed"].includes(task.phase);
    view.runningTool = view.active && task.active_tool
      ? {id:"running",kind:"tool",tool:task.active_tool,status:"running",ordinal:null} : null;
    if (view.active) {
      view.title.textContent = task.active_tool ? "Using " + task.active_tool : {
        queued: "Waiting for the model", starting: "Starting the model", thinking: "Generating response",
        waiting_model: "Waiting for model output", compacting: "Updating context",
      }[task.phase] ?? "Working on your message";
      view.icon.dataset.state = "running";
    } else if (current && ["error", "failed", "stopped", "stopping"].includes(task.phase)) {
      view.title.textContent = (task.phase === "error" || task.phase === "failed") ? "Work needs attention" : "Work stopped";
      view.icon.dataset.state = (task.phase === "error" || task.phase === "failed") ? "issue" : "idle";
    }
    drawWorkPeek(view);
    view.live.hidden = !view.active;
  }
}

function placeLiveReplyInWork(draft) {
  const nodes = displayedHistory ? [...displayedHistory.nodes.values()] : [];
  const view = nodes.reverse().find(item => item.node.workView)?.node.workView;
  if (view && draft.parentElement !== view.live) view.live.append(draft);
  else if (!view && draft.parentElement !== historyView.parentElement) historyView.after(draft);
}

function renderCompactionMessage(item) {
  const node = document.createElement("article");
  node.className = "message compaction-message";
  const disclosure = document.createElement("details");
  const summary = document.createElement("summary");
  const icon = document.createElement("span");
  setTrackingIcon(icon, "compact", "complete");
  const label = document.createElement("span");
  label.textContent = `Context saved · revision ${item.version}`;
  summary.append(icon, label);
  if (item.created_ms) summary.title = new Date(item.created_ms).toLocaleString();
  const text = document.createElement("pre");
  disclosure.append(summary, text);
  node.append(disclosure);
  let loaded = false, loading = false;
  disclosure.addEventListener("toggle", async () => {
    if (!disclosure.open || loaded || loading) return;
    loading = true;
    text.textContent = "Loading saved context…";
    try {
      const result = await callConnector(`/api/chat/${item.chat_id}/compactions/${item.version}`);
      preserveWorkPosition(() => {
        text.textContent = (result.text || "This revision contains no displayable text.") +
          (result.truncated ? "\n… preview shortened" : "");
      });
      loaded = true;
    } catch (error) { text.textContent = error.message + " · Collapse and expand to retry."; }
    finally { loading = false; }
  });
  return node;
}
