"use strict";

const schedulesForm = byId("schedule-form");
const scheduleFields = schedulesForm.elements;
const scheduleEditor = byId("schedule-editor");
const scheduleList = byId("schedule-list");
const scheduleAnimations = new Set();
let hostSchedules = [];
let editingSchedule = null;
let scheduleEditId = null;
let scheduleMutationVersion = 0;
let importingSchedule = null;
let scheduleRequest = false;
let schedulePoll = false;
let scheduleRevision = "";

function scheduleButton(text, action, id) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "button quiet";
  button.textContent = text;
  button.dataset.scheduleAction = action;
  button.dataset.scheduleId = id;
  return button;
}

function scheduleTime(at, zone) {
  const options = { month: "short", day: "numeric", hour: "numeric", minute: "2-digit", timeZoneName: "short" };
  try {
    return new Intl.DateTimeFormat(undefined, { ...options, timeZone: zone }).format(new Date(at));
  } catch {
    return new Intl.DateTimeFormat(undefined, { ...options, timeZone: "UTC" }).format(new Date(at));
  }
}

function scheduleCadence(schedule) {
  if (schedule.trigger === "once") return "One time";
  if (schedule.trigger === "weekly") {
    return ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"][schedule.weekday] + " · " + schedule.time;
  }
  return "Daily · " + schedule.time;
}

function scheduleMascot(run) {
  const art = document.createElement("span");
  art.className = "schedule-mascot";
  const frame = document.createElement("span");
  frame.className = "schedule-mascot-frame";
  art.append(frame);
  art.setAttribute("aria-hidden", "true");
  if (run.status === "complete") {
    frame.dataset.motion = "smile";
    return art;
  }
  const age = Date.now() - Date.parse(run.started_at);
  const walk = age < 16000 && !scheduleAnimations.has(run.id) && !matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (walk) {
    scheduleAnimations.add(run.id);
    frame.addEventListener("animationend", () => { frame.dataset.motion = "working"; }, { once: true });
  }
  frame.dataset.motion = walk ? "walking" : "working";
  return art;
}

const runLabels = {
  queued: "Queued", starting: "Starting", running: "Running", complete: "✓ Completed",
  stopped: "Stopped", failed: "Needs attention", skipped: "Skipped",
};

function drawSchedule(schedule) {
  const current = schedule.active_run;
  const last = schedule.recent_runs[0];
  const row = document.createElement("li");
  row.className = "schedule-item";
  row.dataset.scheduleState = current?.status ?? last?.status ?? "upcoming";

  if (["starting", "running"].includes(current?.status) || (!current && last?.status === "complete")) {
    row.append(scheduleMascot(current ?? last));
  } else {
    const icon = document.createElement("span");
    icon.className = "icon calendar";
    icon.setAttribute("aria-hidden", "true");
    row.append(icon);
  }

  const summary = document.createElement("div");
  summary.className = "schedule-summary";
  const name = document.createElement("span");
  name.className = "schedule-name";
  name.textContent = schedule.name;
  const detail = document.createElement("span");
  detail.className = "schedule-detail";
  detail.textContent = schedule.project + " · " + scheduleCadence(schedule);
  const next = document.createElement("span");
  next.className = "schedule-detail";
  if (schedule.enabled && schedule.next_at) next.textContent = "Next " + scheduleTime(schedule.next_at, schedule.timezone);
  summary.append(name, detail, next);

  const status = document.createElement("span");
  status.className = "schedule-run-status";
  status.textContent = current ? runLabels[current.status] : !schedule.enabled ? "Paused" :
    last ? runLabels[last.status] : "Upcoming";
  const statusDetail = document.createElement("small");
  statusDetail.textContent = current?.tool ?? current?.reason ?? last?.reason ?? "";
  if (statusDetail.textContent) status.append(statusDetail);

  const openable = ["running", "complete", "stopped", "failed"].includes((current ?? last)?.status);
  const mainAction = openable
    ? scheduleButton(current ? "Open run" : "Last run", "open", (current ?? last).id)
    : scheduleButton("Run now", "run", schedule.id);
  if (!openable) mainAction.disabled = Boolean(current);
  const menu = document.createElement("details");
  menu.className = "schedule-menu";
  const toggle = document.createElement("summary");
  toggle.textContent = "⋯";
  toggle.setAttribute("aria-label", "Actions for " + schedule.name);
  const options = document.createElement("div");
  options.className = "schedule-menu-actions";
  options.append(scheduleButton("Edit", "edit", schedule.id));
  if (!current && openable) options.append(scheduleButton("Run now", "run", schedule.id));
  options.append(scheduleButton(schedule.enabled ? "Pause" : "Enable",
    schedule.enabled ? "pause" : "enable", schedule.id), scheduleButton("Delete", "delete", schedule.id));
  menu.append(toggle, options);
  row.append(summary, status, mainAction, menu);

  if (schedule.recent_runs.length) {
    const history = document.createElement("details");
    history.className = "schedule-history";
    const heading = document.createElement("summary");
    heading.textContent = "Run history";
    const list = document.createElement("ul");
    for (const run of schedule.recent_runs) {
      const record = document.createElement("li");
      const label = runLabels[run.status] + " · " + scheduleTime(run.due, schedule.timezone);
      if (["running", "complete", "stopped", "failed"].includes(run.status)) {
        record.append(scheduleButton(label, "open", run.id));
      } else {
        record.textContent = label;
      }
      if (run.reason) record.append(document.createTextNode(" · " + run.reason));
      list.append(record);
    }
    history.append(heading, list);
    row.append(history);
  }
  return row;
}

function drawSchedules() {
  const connected = Boolean(connector?.schedules_available);
  byId("new-schedule").disabled = byId("schedule-from-chat").disabled = !connected;
  byId("schedule-empty").hidden = !connected || hostSchedules.length > 0;
  const running = connected && hostSchedules.some(schedule => ["starting", "running"].includes(schedule.active_run?.status));
  byId("schedule-mascot-badge").hidden = !running;
  const mascot = byId("toolbar-mascot");
  mascot.setAttribute("aria-label", running ? "Local AI · Scheduled task running" : "Local AI");
  const key = JSON.stringify([hostSchedules, connected, state.schedules]);
  if (key === scheduleRevision) return;
  scheduleRevision = key;
  scheduleList.replaceChildren(...hostSchedules.map(drawSchedule));
  const drafts = byId("schedule-drafts");
  drafts.hidden = !connected || !state.schedules.length;
  drafts.replaceChildren();
  if (!drafts.hidden) {
    const label = document.createElement("p");
    label.textContent = "Schedules saved in this browser";
    drafts.append(label, ...state.schedules.map(schedule =>
      scheduleButton("Review " + schedule.name, "draft", schedule.id)));
  }
}

async function refreshSchedules() {
  if (!connector?.schedules_available) {
    byId("schedule-status").textContent = "Connect to the host to schedule a task.";
    drawSchedules();
    return;
  }
  if (schedulePoll || scheduleRequest || document.hidden) return;
  schedulePoll = true;
  const version = scheduleMutationVersion;
  try {
    const result = await callConnector("/api/schedules");
    if (!scheduleRequest && version === scheduleMutationVersion) {
      hostSchedules = result.schedules;
      byId("schedule-status").textContent = result.scheduler_error ?? "";
      drawSchedules();
    }
  } catch (error) {
    byId("schedule-status").textContent = error.message;
  } finally {
    schedulePoll = false;
  }
}

function openSchedules() {
  selectTab(byId("main-tab"));
  showPage("schedules");
  drawSchedules();
  refreshSchedules();
  byId("schedule-title").focus();
}

function renderScheduleTrigger() {
  const trigger = scheduleFields.trigger.value;
  for (const [id, name, visible] of [
    ["schedule-date", "date", trigger === "once"],
    ["schedule-weekday", "weekday", trigger === "weekly"],
    ["schedule-timezone", "timezone", true],
    ["daily-time", "time", true],
  ]) {
    byId(id).hidden = !visible;
    scheduleFields[name].disabled = !visible;
    scheduleFields[name].required = visible;
  }
  byId("schedule-clock").hidden = false;
}

function openScheduleEditor(schedule, prefill = "", legacy = false) {
  openSchedules();
  editingSchedule = legacy ? null : schedule;
  scheduleEditId = editingSchedule?.id ?? crypto.randomUUID();
  importingSchedule = legacy ? schedule.id : null;
  schedulesForm.reset();
  byId("edit-schedule-title").textContent = schedule && !legacy ? "Edit schedule" : "New schedule";
  byId("schedule-save-error").textContent = "";
  scheduleFields.name.value = schedule?.name ?? "";
  scheduleFields.prompt.value = schedule?.prompt ?? prefill;
  const target = schedule?.project ?? state.project;
  if (connector?.native_desktop) {
    const linked = [...projects.values()].filter(project => project.nativeHost === connector.execution_host_id && project.nativeId);
    scheduleFields.project.replaceChildren(new Option("General", "General"), ...linked.map(project => new Option(project.name, project.nativeId)));
    scheduleFields.project.value = projects.get(target)?.nativeId ?? target;
    if (!scheduleFields.project.value) scheduleFields.project.value = "General";
    byId("schedule-project-note").textContent = "Runs use the selected desktop’s project folder. General uses this desktop’s General workspace.";
  } else {
    scheduleFields.project.replaceChildren(new Option("General", "General"));
    scheduleFields.project.value = target === "General" ? "General" : "";
    byId("schedule-project-note").textContent = scheduleFields.project.value ? "Runs use a separate workspace." :
      "Windows project folders need a host link before they can run on a schedule.";
  }
  scheduleFields.trigger.value = schedule?.trigger ?? "once";
  scheduleFields.time.value = schedule?.time || "09:00";
  scheduleFields.date.value = schedule?.date ?? "";
  scheduleFields.weekday.value = schedule?.weekday ?? 0;
  scheduleFields.timezone.value = schedule?.timezone ?? Intl.DateTimeFormat().resolvedOptions().timeZone ?? "UTC";
  scheduleFields.missed.value = schedule?.missed ?? "skip";
  renderScheduleTrigger();
  scheduleEditor.hidden = false;
  scheduleFields.name.focus();
}

async function scheduleMutation(path, payload) {
  if (scheduleRequest) return false;
  scheduleRequest = true;
  scheduleMutationVersion++;
  schedulesForm.querySelector('[type="submit"]').disabled = true;
  try {
    const result = await callConnector(path, payload);
    hostSchedules = result.schedules;
    drawSchedules();
    return true;
  } finally {
    schedulesForm.querySelector('[type="submit"]').disabled = false;
    scheduleRequest = false;
  }
}

async function activateScheduleAction(button) {
  if (scheduleRequest) return;
  const id = button.dataset.scheduleId;
  const action = button.dataset.scheduleAction;
  button.closest("details.schedule-menu")?.removeAttribute("open");
  if (action === "draft") {
    const draft = state.schedules.find(schedule => schedule.id === id);
    if (draft) openScheduleEditor(draft, "", true);
    return;
  }
  if (action === "edit") {
    const schedule = hostSchedules.find(schedule => schedule.id === id);
    if (schedule) openScheduleEditor(schedule);
    return;
  }
  try {
    byId("schedule-status").textContent = "";
    if (action === "open") {
      const data = await callConnector("/api/connector");
      addHostChats(data.chats, data.deleted_chats);
      const chat = state.chats.find(row => row.hostId === id);
      if (!chat) throw new Error("This run has no saved chat.");
      openChat(chat);
      return;
    }
    if (action === "delete" && !window.confirm("Delete this schedule? Existing run chats will stay.")) return;
    await scheduleMutation("/api/schedules/action", { id, action });
  } catch (error) {
    byId("schedule-status").textContent = error.message;
  }
}

byId("open-schedules").addEventListener("click", openSchedules);
byId("new-schedule").addEventListener("click", () => openScheduleEditor(null));
byId("schedule-from-chat").addEventListener("click", () => openScheduleEditor(null, draft.value.trim()));
byId("close-schedule").addEventListener("click", () => {
  scheduleEditor.hidden = true;
  byId("new-schedule").focus();
});
byId("schedule-page").addEventListener("click", event => {
  const button = event.target.closest("[data-schedule-action]");
  if (button) activateScheduleAction(button);
});
scheduleFields.trigger.addEventListener("change", renderScheduleTrigger);
schedulesForm.addEventListener("submit", async event => {
  event.preventDefault();
  if (scheduleRequest) return;
  const raw = Object.fromEntries(new FormData(schedulesForm));
  const payload = { ...raw, id: scheduleEditId, enabled: editingSchedule?.enabled ?? true };
  if ("weekday" in raw) payload.weekday = Number(raw.weekday);
  byId("schedule-save-error").textContent = "";
  try {
    if (await scheduleMutation("/api/schedules", payload)) {
      if (importingSchedule) {
        state.schedules = state.schedules.filter(schedule => schedule.id !== importingSchedule);
        saveState();
        drawSchedules();
      }
      scheduleEditor.hidden = true;
      byId("new-schedule").focus();
      announcement.textContent = "Schedule saved on the host.";
    }
  } catch (error) {
    byId("schedule-save-error").textContent = error.message;
  }
});
document.addEventListener("desktop-connector-changed", refreshSchedules);
desktopReady.then(() => {
  drawSchedules();
  refreshSchedules();
});
setInterval(refreshSchedules, 4000);
