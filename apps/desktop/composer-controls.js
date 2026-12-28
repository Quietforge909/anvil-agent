"use strict";

const composerPixels = {
  files: "M1 3h5l2 2h7v9H1zM2 6v7h12V6H7L5 4H2zM10 7h2v2h2v2h-2v2h-2v-2H8V9h2z",
  schedule: "M3 1h2v2h6V1h2v2h2v12H1V3h2zM3 6v7h10V6zM5 8h2v2H5zM9 8h2v2H9z",
  stop: "M4 4h8v8H4z",
  queue: "M1 2h10v2H1zM1 6h8v2H1zM1 10h6v2H1zM11 7h2v4h3v2h-5z",
  send: "M7 2h2v1h1v1h1v1h1v1h1v2h-2V7h-1V6H9v8H7V6H6v1H5v1H3V6h1V5h1V4h1V3h1z",
  resume: "M3 3h2v10H3zM7 3h2v1h2v1h2v1h2v4h-2v1h-2v1H9v1H7z",
  goal: "M5 1h6v1h2v2h2v7h-2v2h-2v2H5v-2H3v-2H1V5h2V3h2zM5 4v1H4v6h1v1h6v-1h1V5h-1V4zM6 6h4v4H6z",
};

function setComposerAction(button, kind, label) {
  button.classList.add("composer-icon-button");
  button.title = label;
  button.setAttribute("aria-label", label);
  if (button.dataset.pixelAction === kind) return;
  button.dataset.pixelAction = kind;
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 16 16");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("shape-rendering", "crispEdges");
  const path = document.createElementNS(svg.namespaceURI, "path");
  path.setAttribute("d", composerPixels[kind]);
  path.setAttribute("fill", "currentColor");
  path.setAttribute("fill-rule", "evenodd");
  svg.append(path);
  button.replaceChildren(svg);
}

for (const [id, kind, label] of [
  ["add-attachment", "files", "Add files"], ["schedule-from-chat", "schedule", "Schedule task"],
  ["stop-task", "stop", "Stop"], ["queue-message", "queue", "Queue prompt"],
  ["send-message", "send", "Send now"], ["resume-task", "resume", "Resume task"],
  ["goal-option", "goal", "Durable goal"],
]) setComposerAction(byId(id), kind, label);

function renderGoalControl(chat, task) {
  const goal = task?.durable_goal;
  const unavailable = task?.goals_error;
  const selected = Boolean(goal || chat.createGoal);
  const button = byId("goal-option");
  setComposerAction(button, "goal", unavailable ? "Goal unavailable · " + unavailable : goal ? `Durable goal · ${goal.state}` : selected ? "Durable goal selected for this message" : "Create durable goal");
  button.disabled = Boolean(unavailable);
  button.setAttribute("aria-pressed", String(selected));
  button.dataset.goalState = unavailable ? "unavailable" : goal?.state ?? (selected ? "selected" : "none");
  let caption = button.querySelector(".goal-control-label");
  if (!caption) {
    caption = document.createElement("span");
    caption.className = "goal-control-label";
    button.append(caption);
  }
  caption.textContent = unavailable ? "Goal unavailable" : goal ? "Goal · " + goal.state.replaceAll("_", " ") : selected ? "Goal selected" : "Create goal";
  const dialog = byId("chat-goal-dialog");
  if (unavailable && dialog.open && dialog.dataset.hostId === task?.id) {
    byId("chat-goal-save").disabled = true;
    byId("chat-goal-error").textContent = unavailable;
  }

}

byId("goal-option").addEventListener("click", () => {
  const chat = currentChat();
  if (!chat) return;
  if (firstMessageGoalEligible(observedTask)) {
    const choice = byId("create-durable-goal");
    choice.checked = !choice.checked;
    choice.dispatchEvent(new Event("change"));
    renderGoalControl(chat, null);
    return;
  }
  const goal = observedTask.durable_goal;
  const dialog = byId("chat-goal-dialog");
  dialog.dataset.chatId = chat.id;
  dialog.dataset.hostId = chat.hostId;
  dialog.dataset.action = goal ? "update" : "create";
  byId("chat-goal-objective").value = goal?.objective ?? "";
  byId("chat-goal-criteria").value = goal?.completion_criteria?.join("\n") ?? "";
  const nativeWorkerNeedsStop = observedTask.native_desktop && (observedTask.native_launch_preparing ||
    ["starting", "running"].includes(observedTask.worker_thread?.thread_state));
  byId("chat-goal-state").textContent = nativeWorkerNeedsStop
    ? "Stop this chat before saving its goal. Its idle worker may still be loaded; viewing the goal does not stop it."
    : observedTask.active
    ? "Stop the chat or wait for it to finish before saving a goal. Its current work continues."
    : goal ? `Status: ${goal.state}. Saved with this chat.` : "Create a durable goal in this chat, keeping its history, memory and files.";
  byId("chat-goal-save").disabled = Boolean(observedTask.active || nativeWorkerNeedsStop || observedTask.goals_error);
  byId("chat-goal-save").textContent = goal ? "Save goal" : "Create goal";
  byId("chat-goal-error").textContent = "";
  dialog.showModal();
});

byId("chat-goal-form").addEventListener("submit", async event => {
  event.preventDefault();
  const dialog = byId("chat-goal-dialog");
  const save = byId("chat-goal-save");
  save.disabled = true;
  try {
    const task = await callConnector("/api/chat-goal", {
      chat_id: dialog.dataset.hostId, action: dialog.dataset.action,
      objective: byId("chat-goal-objective").value.trim(),
      completion_criteria: byId("chat-goal-criteria").value.split("\n").map(s => s.trim()).filter(Boolean),
    });
    if (currentChat()?.id === dialog.dataset.chatId) {
      observedTask = task;
      renderConversation(currentChat(), task);
    }
    dialog.close();
  } catch (error) { byId("chat-goal-error").textContent = error.message; }
  finally { save.disabled = false; }
});
