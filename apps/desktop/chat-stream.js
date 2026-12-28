"use strict";

const replyDraft = byId("live-reply");
const replyText = byId("live-reply-text");
const replyNode = document.createTextNode("");
replyText.append(replyNode);
const metrics = byId("composer-metrics");
const detail = byId("live-token-details");
const compactTokens = new Intl.NumberFormat(undefined, { notation: "compact", maximumFractionDigits: 1 });
const reduceTypingMotion = matchMedia("(prefers-reduced-motion: reduce)");
let activeChatStream = null;
const liveWork = byId("live-work-stream");
const liveWorkText = byId("live-work-text");
let workFrame = null;
let workTarget = "";
let workKey = "";
liveWork.addEventListener('toggle',()=>{
  if(!liveWork.open){if(workFrame!==null)cancelAnimationFrame(workFrame);workFrame=null;}
  else if(!liveWork.hidden)liveWorkText.textContent=workTarget;
});

const trackingPixels = {
  plugin: [
    "...##..##...", "...##..##...", "...##..##...", "..########..",
    "..#......#..", "..#......#..", "...######...", ".....##.....",
    ".....##.....", ".....##.....", "............", "............"
  ],
  skill: [
    ".#####.#####", ".#...#.#...#", ".#.###.###.#", ".#...#.#...#",
    ".#.###.###.#", ".#...#.#...#", ".#...#.#...#", ".#####.#####",
    ".....###....", "......#.....", "............", "............"
  ],
  catalog: [
    ".####.####..", ".#..#.#..#..", ".####.####..", "............",
    ".####.####..", ".#..#.#..#..", ".####.####..", "............",
    ".####.####..", ".#..#.#..#..", ".####.####..", "............"
  ],
  project: [
    "............", ".####.......", ".#..#####...", ".#......###.",
    ".########.#.", ".#........#.", ".#........#.", ".#........#.",
    ".#........#.", ".##########.", "............", "............"
  ],
  artifact: [
    "....####....", "..###..###..", ".##..##..##.", ".#...##...#.",
    ".##......##.", ".#.##..##.#.", ".#...##...#.", ".##..##..##.",
    "..##.##.##..", "...######...", ".....##.....", "............"
  ],
  memory: [
    "...######...", "..#......#..", "..#.####.#..", "..#......#..",
    "..#.####.#..", "..#......#..", "..#.####.#..", "..#......#..",
    "..#.####.#..", "..#......#..", "...######...", "............"
  ],
  goal: [
    "..#.........", "..########..", "..#......#..", "..#......#..",
    "..#..#####..", "..####......", "..#.........", "..#.........",
    "..#.........", ".###........", "............", "............"
  ],
  checklist: [
    "..########..", "..#......#..", "#.#..###.#..", ".##......#..",
    "..#......#..", "..##.###.#..", "..#......#..", "..##.###.#..",
    "..#......#..", "..########..", "............", "............"
  ],
  credential: [
    "....####....", "...#....#...", "...#....#...", "...#....#...",
    "..########..", "..#......#..", "..#..##..#..", "..#..##..#..",
    "..#......#..", "..########..", "............", "............"
  ],
  document: [
    "..######....", "..#....##...", "..#....#.#..", "..#....####.",
    "..#.......#.", "..#.##.##.#.", "..#.......#.", "..#.#####.#.",
    "..#.......#.", "..#########.", "............", "............"
  ],
  browser: [
    ".##########.", ".#........#.", ".##########.", ".#...##...#.",
    ".#..#..#..#.", ".#.#.##.#.#.", ".#.#.##.#.#.", ".#..#..#..#.",
    ".#...##...#.", ".##########.", "............", "............"
  ],
  tool: [
    ".........##.", ".......##.#.", ".......#..#.", ".......###..",
    "......##....", ".....##.....", "....##......", ".###........",
    ".#.#........", ".###........", "............", "............"
  ],
  chip: [
    "..#..#..#...", ".##########.", ".#........#.", "##.######.##",
    ".#.#....#.#.", ".#.#....#.#.", "##.#....#.##", ".#.######.#.",
    ".#........#.", ".##########.", "..#..#..#...", "............"
  ],
  reply: [
    ".##########.", "#..........#", "#..........#", "#..##.##...#",
    "#..##.##...#", "#..........#", "#..........#", ".####..####.",
    "....#..#....", "....#.#.....", "....##......", "............"
  ],
  command: [
    ".##########.", "#..........#", "############", "#..........#",
    "#.#........#", "#..#.......#", "#...#......#", "#..#.......#",
    "#.#..####..#", "#..........#", ".##########.", "............"
  ],
  read: [
    "..######....", "..#....##...", "..#....#.#..", "..#....####.",
    "..#.......#.", "..#.#####.#.", "..#.......#.", "..#.#####.#.",
    "..#.......#.", "..#.###...#.", "..#########.", "............"
  ],
  write: [
    ".........##.", "........#..#", ".......#..#.", "......#..#..",
    ".....#..#...", "....#..#....", "...#..#.....", "..#..#......",
    "..###.......", ".##.........", ".##########.", "............"
  ],
  patch: [
    ".####...#...", ".#..#...#...", ".#..#.#####.", ".#..#...#...",
    ".####...#...", "............", "...#...####.", "...#...#..#.",
    ".#####.#..#.", "...#...#..#.", "...#...####.", "............"
  ],
  research: [
    "...####.....", "..#....#....", ".#......#...", ".#......#...",
    ".#......#...", ".#......#...", "..#....##...", "...#####.#..",
    "........#.#.", ".........#.#", "..........#.", "............"
  ],
  note: [
    "..#########.", "..#.......#.", "####.####.#.", "..#.......#.",
    "####.####.#.", "..#.......#.", "####.####.#.", "..#.......#.",
    "####.###..#.", "..#.......#.", "..#########.", "............"
  ],
  compact: [
    ".##########.", "..#......#..", "...#....#...", "....#..#....",
    ".....##.....", "............", "..########..", "..#......#..",
    "..#.####.#..", "..#......#..", "..########..", "............"
  ],
  radio: [
    ".#........#.", "..#......#..", "...#....#...", ".....##.....",
    ".....##.....", "...######...", "...#....#...", "...#.##.#...",
    "...#....#...", "...#.##.#...", "...######...", "............"
  ],
  wait: [
    "...######...", "..#......#..", ".#....#...#.", ".#....#...#.",
    ".#....#...#.", ".#....###.#.", ".#........#.", ".#........#.",
    "..#......#..", "...######...", "............", "............"
  ],
  complete: [
    "............", "..........#.", ".........##.", "........##..",
    ".......##...", "..#...##....", "..##.##.....", "...###......",
    "....#.......", "............", "............", "............"
  ],
  failed: [
    "............", "..##....##..", "...##..##...", "....####....",
    ".....##.....", "....####....", "...##..##...", "..##....##..",
    "............", "............", "............", "............"
  ],
  stopped: [
    "............", "..########..", "..########..", "..########..",
    "..########..", "..########..", "..########..", "..########..",
    "..########..", "............", "............", "............"
  ],
};

function trackingKind(tool = "") {
  const name = String(tool).toLowerCase().split(/[@#]/)[0];
  if (/compaction|memory\.compact/.test(name)) return "compact";
  if (/^research\.notes/.test(name)) return "note";
  if (name === "skill" || name.startsWith("skill.")) return "skill";
  if (name.startsWith("catalog.")) return "catalog";
  if (/^(process|terminal)\.|^command output$/.test(name)) return "command";
  if (/^file\.(read|list|search|inspect)/.test(name)) return "read";
  if (/^file\.(write|draft)/.test(name)) return "write";
  if (/^file\.patch/.test(name)) return "patch";
  const family = name.split(".")[0];
  const families = {
    research: "research", browser: "browser", communication: "radio",
    project: "project", artifact: "artifact", archive: "artifact",
    memory: "memory", goal: "goal", checklist: "checklist",
    credential: "credential", auth: "credential", security: "credential",
    document: "document", image: "document", media: "document",
    workspace: "project", file: "read", mcp: "plugin",
    plan: "checklist", strategy: "checklist", stage: "checklist",
    problem: "failed", problems: "failed"
  };
  return families[family] || "tool";
}

function setTrackingIcon(node, kind, tone = "running") {
  node.classList.add("tracking-icon");
  node.setAttribute("aria-hidden", "true");
  if (node.dataset.icon === kind && node.dataset.tone === tone) return;
  node.dataset.icon = kind;
  node.dataset.tone = tone;
  const pixels = trackingPixels[kind] || trackingPixels.chip;
  const shadows = pixels.flatMap((row, y) => [...row].flatMap((pixel, x) =>
    pixel === "#" ? [`${x}px ${y}px currentColor`] : []));
  node.style.setProperty("--pixels", shadows.join(","));
}

const tracker = byId("run-tracker");
const trackerTitle = byId("run-tracker-title");
let tracked = null;

function trackingActivity(task, sample) {
  if (task?.error || ["failed", "error", "recoverable_failure"].includes(task?.phase)) {
    return ["failed", "Needs attention", "failed", task.error || "The task needs recovery."];
  }
  const phases = {
    queued: ["wait", "Queued for the model", "waiting"],
    starting: ["chip", "Starting model"], thinking: ["reply", "Generating"],
    waiting_model: ["wait", "Waiting for model output", "waiting"],
    compacting: ["compact", "Compacting context"],
    working: ["chip", "Working"], complete: ["complete", "Turn complete", "complete"],
    stopping: ["wait", "Stopping", "waiting"], stopped: ["stopped", "Stopped", "waiting"],
    error: ["failed", "Needs attention", "failed"],
  };
  const phase = task?.phase;
  const [icon, label, tone = "running"] = phases[phase] || ["chip", "Working"];
  const work = sample?.work?.[0];
  const tool = phase === "tool" ? task.active_tool || work?.tool : work?.tool;
  const active = task?.active && !["complete", "error", "stopped", "stopping"].includes(phase);
  if (active && sample?.compaction) return ["compact", "Compacting context", tone, sample.compaction.state];
  if (active && tool) {
    const kind = trackingKind(tool);
    const captions = {command: "Running command", read: "Reading", write: "Writing", patch: "Patching",
      research: "Researching", note: "Updating note", radio: "Sending message",
      skill: "Using skill", catalog: "Exploring tools", project: "Working with project",
      artifact: "Transferring artifact", memory: "Working with memory", goal: "Updating goal",
      checklist: "Updating checklist", credential: "Working with credentials",
      document: "Processing document", browser: "Using browser"};
    const proposed = work?.state?.includes("not applied");
    return [kind, proposed ? "Preparing " + tool : captions[kind] || tool,
      phase === "tool" || proposed ? "running" : "waiting", work?.state || tool];
  }
  if (active && sample?.reply) return ["reply", "Generating response", "running"];
  if (active && sample?.generating && sample.current?.decoded === 0 && sample.current?.input > 0) {
    return ["chip", "Processing prompt", "running"];
  }
  return [icon, label, tone, task?.error];
}

function goalDuration(ms) {
  const seconds = Math.floor(Math.max(0, ms) / 1000);
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  return minutes < 60 ? `${minutes}m ${seconds % 60}s` : `${Math.floor(minutes / 60)}h ${minutes % 60}m`;
}

function drawTracking() {
  const task = tracked?.task;
  tracker.hidden = !task || (task.phase === "idle" && !task.goal_timing);
  if (tracker.hidden) return;
  const [kind, title, tone, detail] = trackingActivity(task, tracked.sample);
  const stale = tracked.unavailable || (task.active && Date.now() - tracked.liveSeen > 6500);
  const catchingUp = !stale && task.active && tracked.sample?.stream_caught_up === false;
  const timing = task.goal_timing;
  const heading = stale ? "Updates paused" : tone === "failed" ? title : timing && timing.state !== "Working" ? timing.state : catchingUp ? "Catching up on activity" : title;
  if (trackerTitle.textContent !== heading) trackerTitle.textContent = heading;
  const settled = tone !== "failed" && (timing?.state === "Completed" || timing?.state === "Cancelled");
  const statusTone = stale ? "waiting" : settled ? "complete" : timing?.state === "Interrupted" ? "failed" : tone;
  tracker.dataset.tone = statusTone;
  setTrackingIcon(byId("run-tracker-icon"), stale ? "wait" : settled ? "complete" : kind, statusTone);
  const liveMs = timing?.running && !stale ? Math.min(10000, Math.max(0, performance.now() - tracked.timingSeen)) : 0;
  const wallLiveMs = timing && !timing.finished_at_ms && !stale
    ? Math.min(10000, Math.max(0, performance.now() - tracked.timingSeen)) : 0;
  byId("run-tracker-clock").textContent = timing
    ? (Number.isFinite(timing.active_ms)
      ? goalDuration(timing.active_ms + liveMs) + (timing.active_complete === false ? " recorded active · " : " active · ") : "")
      + goalDuration(timing.wall_ms + wallLiveMs) + " elapsed"
    : "No durable goal";
  const date = ms => new Date(ms).toLocaleString(undefined, {dateStyle:"medium",timeStyle:"long"});
  tracker.title = timing ? [
    `Durable goal · ${timing.state}`, `Started: ${date(timing.started_at_ms)}`,
    ...(timing.finished_at_ms ? [`Finished: ${date(timing.finished_at_ms)}`] : []),
    `Calendar duration: ${goalDuration(timing.wall_ms + wallLiveMs)}`,
    ...(Number.isFinite(timing.paused_ms) ? [`Paused / not running: ${goalDuration(timing.paused_ms)}`] : []),
    ...(timing.active_complete === false ? ["Active time includes only retained measurements; earlier or interrupted intervals may be unavailable."] : []),
    detail,
  ].filter(Boolean).join("\n") : detail || heading;
}

function updateTracking(task, sample) {
  if (!task) {
    tracked = null;
    drawTracking();
    return;
  }
  const same = tracked?.task.id === task.id;
  const phaseChanged = !same || tracked.task.phase !== task.phase || tracked.task.active_tool !== task.active_tool;
  const previous = same && !phaseChanged ? tracked.sample : null;
  const live = sample ?? previous;
  const operation = live?.work?.[0]?.id || live?.reply?.id || live?.compaction?.id;
  const timingSeen = same && tracked.task.goal_timing?.sampled_at_ms === task.goal_timing?.sampled_at_ms
    ? tracked.timingSeen : performance.now();
  const now = Date.now();
  const sameOperation = !phaseChanged && tracked.operation === operation;
  const output = live?.work?.find(item => item.tool === "Command output")?.text || "";
  const outputChanged = sameOperation && tracked.output === output ? tracked.outputChanged : now;
  tracked = {task, sample: live, operation, timingSeen, output, outputChanged,
    outputChecked: Boolean(sample) || (sameOperation && tracked.outputChecked),
    liveSeen: sample || phaseChanged ? now : tracked.liveSeen,
    unavailable: !sample && !phaseChanged && task.active && tracked.unavailable};

  drawTracking();
}

function trackingUnavailable(chatId) {
  if (tracked?.task.id !== chatId) return;
  tracked.unavailable = true;
  drawTracking();
}

setInterval(() => { if (!document.hidden) drawTracking(); }, 1000);

function clearLiveWork() {
  cancelAnimationFrame(workFrame);
  workFrame = null;
  workTarget = "";
  workKey = "";
  liveWorkText.textContent = "";
  liveWork.hidden = true;
}

// Decode strings already redacted by the native live endpoint.
// An unfinished escape waits for the next stream update.
function liveJsonString(source, start) {
  if (source[start] !== '"') return null;
  let end = start + 1;
  let escaped = false;
  while (end < source.length) {
    const character = source[end++];
    if (escaped) escaped = false;
    else if (character === "\\") escaped = true;
    else if (character === '"') {
      try { return { value: JSON.parse(source.slice(start, end)), end }; }
      catch { return null; }
    }
  }
  const raw = source.slice(start);
  for (let trim = 0; trim <= Math.min(8, raw.length - 1); trim++) {
    try { return { value: JSON.parse(raw.slice(0, raw.length - trim) + '"'), end: source.length }; }
    catch { /* Wait for an incomplete escape or Unicode sequence. */ }
  }
  return null;
}

function liveWorkPreview(item) {
  const source = String(item.text || "");
  const file = /^(file(?:\.|$)|memory\.notes$|research\.notes$)/.test(String(item.tool));
  if (item.truncated && file && !source.trimStart().startsWith("{")) {
    const fragment = liveJsonString('"' + source, 0);
    if (fragment) return fragment.value;
  }
  const paths = new Set(["path", "file_path"]);
  const bodies = new Set(["text", "content", "replacement", "old_text", "new_text", "command", "input"]);
  const sections = [];
  let path = "";
  for (let offset = 0; offset < source.length;) {
    if (source[offset] !== '"') { offset++; continue; }
    const key = liveJsonString(source, offset);
    if (!key) break;
    offset = key.end;
    while (offset < source.length && /\s/.test(source[offset])) offset++;
    if (source[offset] !== ":") continue;
    offset++;
    while (offset < source.length && /\s/.test(source[offset])) offset++;
    if (source[offset] !== '"') continue;
    const value = liveJsonString(source, offset);
    if (!value) break;
    offset = value.end;
    if (paths.has(key.value)) path = value.value;
    if (bodies.has(key.value)) {
      const label = key.value === "old_text" ? "Before" : key.value === "new_text" ? "After" : "";
      sections.push([path, label, value.value].filter(Boolean).join("\n"));
      path = "";
    }
  }
  return sections.length ? sections.join("\n\n") : source;
}

function renderLiveWork(sample, stream) {
  if (typeof updateOfficeLive === "function") updateOfficeLive(sample);
  const receipt = byId("compaction-receipt");
  const saved = sample?.saved_compaction;
  receipt.hidden = !saved;
  if (saved) byId("compaction-receipt-title").textContent = `Context saved · revision ${saved.version}`;
  const items = sample?.work;
  if (!stream.active || !items?.length || !displayedHistory || hasNewerMessages(displayedHistory)) {
    clearLiveWork();
    return;
  }
  const followBefore = chatAtLatest();
  placeLiveReplyInWork(liveWork);
  const key = items.map(item => item.id).join("/");
  const text = items.map(item => `${items.length > 1 ? item.tool + "\n" : ""}${liveWorkPreview(item)}${item.truncated ? "\n… recent preview only" : ""}`).join("\n\n");
  if (key !== workKey || !text.startsWith(workTarget)) {
    cancelAnimationFrame(workFrame);
    workFrame = null;
    liveWorkText.textContent = "";
    workKey = key;
  }
  workTarget = text;
  const heading = byId("live-work-title");
  heading.textContent = items.length === 1 ? items[0].tool : `${items.length} live tool calls`;
  let icon = heading.previousElementSibling;
  if (!icon?.classList.contains("tracking-icon")) {
    icon = document.createElement("span");
    heading.before(icon);
  }
  setTrackingIcon(icon, trackingKind(items[0].tool));
  byId("live-work-state").textContent = items.at(-1).state;
  liveWork.hidden = false;
  if (!liveWork.open) {
    if(workFrame!==null)cancelAnimationFrame(workFrame);
    workFrame=null;
    return;
  }
  if (followBefore) historyScroll.scrollTop = historyScroll.scrollHeight;
  if (workFrame !== null) return;
  const tick = () => {
    workFrame = null;
    if (activeChatStream !== stream) return;
    const followChat = chatAtLatest();
    const followText = liveWorkText.scrollHeight - liveWorkText.scrollTop - liveWorkText.clientHeight < 36;
    const current = liveWorkText.textContent.length;
    const remaining = workTarget.length - current;
    const step = reduceTypingMotion.matches || document.hidden ? remaining : Math.max(1, Math.ceil(remaining / 12));
    // textContent keeps generated source and markup inert.
    liveWorkText.textContent = workTarget.slice(0, current + step);
    if (followText) liveWorkText.scrollTop = liveWorkText.scrollHeight;
    if (followChat) historyScroll.scrollTop = historyScroll.scrollHeight;
    if (liveWorkText.textContent.length < workTarget.length) workFrame = requestAnimationFrame(tick);
  };
  workFrame = requestAnimationFrame(tick);
}
let debugThinkingEnabled = false;
const debugThinkingPanel = byId("debug-thinking-panel");
const debugThinkingText = byId("debug-thinking-text");
const debugThinkingToggle = byId("debug-thinking-toggle");

function clearDebugThinking() {
  debugThinkingPanel.hidden = true;
  debugThinkingText.textContent = "";
  delete debugThinkingPanel.dataset.request;
}

function renderDebugThinking(sample, stream) {
  const thinking = sample?.debug_thinking;
  if (!debugThinkingEnabled || !stream?.active || !sample?.generating || !thinking?.id) {
    clearDebugThinking();
    return;
  }
  if (debugThinkingPanel.dataset.request !== thinking.id) {
    clearDebugThinking();
    debugThinkingPanel.dataset.request = thinking.id;
  }
  const follow = debugThinkingText.scrollHeight - debugThinkingText.scrollTop - debugThinkingText.clientHeight < 32;
  const text = typeof thinking.text === "string" ? thinking.text.slice(-12000) : "";
  const value = text || "Waiting for streamed thinking…";
  if (debugThinkingText.textContent !== value) debugThinkingText.textContent = value;
  byId("debug-thinking-status").textContent = thinking.truncated
    ? "Recent text only · temporary" : "Temporary · not chat history";
  debugThinkingPanel.hidden = false;
  if (follow) debugThinkingText.scrollTop = debugThinkingText.scrollHeight;
}

debugThinkingToggle.addEventListener("click", () => {
  debugThinkingEnabled = !debugThinkingEnabled;
  debugThinkingToggle.setAttribute("aria-pressed", String(debugThinkingEnabled));
  clearDebugThinking();
  if (activeChatStream) pollChatStream(activeChatStream);
});

function syncLiveReplyVisibility() {
  placeLiveReplyInWork(replyDraft);
  replyDraft.hidden = !replyNode.data || !displayedHistory || hasNewerMessages(displayedHistory);
}

function promptProgressLabel(progress) {
  if (!progress || ![progress.total, progress.cache, progress.processed].every(Number.isSafeInteger)
    || progress.total <= 0 || progress.cache < 0 || progress.cache > progress.processed || progress.processed > progress.total) return "";
  return `Preparing prompt ${progress.processed.toLocaleString()} / ${progress.total.toLocaleString()} tokens (${Math.floor(100 * progress.processed / progress.total)}%)`;
}

function renderChatMetrics(sample, fallbackWindow) {
  const windowTokens = sample?.window ?? fallbackWindow;
  metrics.hidden = !Number.isFinite(windowTokens);
  if (metrics.hidden) return;
  const current = sample?.current;
  const last = sample?.last;
  const speedLabel = (label, liveRate, lastRate) => {
    const rate = liveRate ?? lastRate;
    return Number.isFinite(rate) ? `${label} ${rate.toFixed(1)} tok/s${liveRate == null ? " last" : ""}` : "";
  };
  const progress = current?.prompt_progress;
  const preparing = Boolean(sample?.generating && promptProgressLabel(progress));
  metrics.classList.toggle("prefilling", preparing);
  const promptLabel = byId("live-prefill-speed");
  if (preparing) {
    const title = document.createElement("strong");
    title.textContent = `Preparing prompt · ${Math.floor(100 * progress.processed / progress.total)}%`;
    const counts = document.createElement("span");
    counts.textContent = [`${progress.processed.toLocaleString()} / ${progress.total.toLocaleString()} tokens`,
      `${progress.cache.toLocaleString()} cached`,
      Number.isFinite(current?.prefill_rate) && current.prefill_rate > 0 ? `${current.prefill_rate.toFixed(1)} tok/s` : ""].filter(Boolean).join(" · ");
    const bar = document.createElement("progress");
    bar.className = "prefill-progress";
    bar.max = progress.total;
    bar.value = progress.processed;
    bar.setAttribute("aria-label", "Prompt preparation, including cached tokens");
    promptLabel.replaceChildren(title, counts, bar);
  } else promptLabel.textContent = speedLabel("Prompt", current?.prefill_rate, last?.prefill_rate);
  byId("live-speed").textContent = speedLabel("Output", current?.rate, last?.rate);
  const counters = current?.input != null ? current : sample?.generating ? null : last;
  const input = counters?.input;
  const decoded = counters?.decoded;
  const reused = counters?.reused;
  const used = input != null && decoded != null ? input + decoded : null;
  const workLimit = windowTokens - (sample?.reserve ?? 0);
  byId("live-token-total").textContent = used != null
    ? compactTokens.format(used) + " / " + compactTokens.format(workLimit) + " tokens"
    : compactTokens.format(windowTokens) + " context";
  byId("live-cache-reuse").textContent = Number.isFinite(reused) && input > 0
    ? `Reuse ${(100 * reused / input).toFixed(0)}% of input` : "";

  const reuse = Number.isFinite(reused) && input > 0
    ? `${reused.toLocaleString()} (${(100 * reused / input).toFixed(1)}% of input)` : null;
  const rows = [
    ["Input", input],
    ["KV reused", reuse],
    ["Thinking + output", decoded],
    ["Remaining before compaction", used != null && sample?.compaction_trigger != null
      ? Math.max(0, sample.compaction_trigger - used) : null],
    ["Compaction reserve", sample?.reserve],
    ["Model window", windowTokens],
  ];
  const values = rows.map(([label, value]) => [label, value != null ? value.toLocaleString() : "—"]);
  values.push(["Count", counters?.source === "live" ? "Live runtime sample"
    : counters?.source === "last" ? "Last completed turn" : "Waiting for runtime"]);
  const signature = JSON.stringify(values);
  if (detail.dataset.values === signature) return;
  detail.dataset.values = signature;
  detail.replaceChildren(...values.flatMap(([label, value]) => {
    const term = document.createElement("dt");
    const data = document.createElement("dd");
    term.textContent = label;
    data.textContent = value;
    return [term, data];
  }));
}

function clearReplyDraft(stream) {
  if (!stream.replyId && !replyNode.data && !stream.waitingFor) return;
  const follow = chatAtLatest();
  stream.replyId = null;
  stream.raw = "";
  stream.typed = 0;
  stream.characters = [];
  stream.waitingFor = null;
  cancelAnimationFrame(stream.frame);
  stream.frame = null;
  replyNode.data = "";
  replyDraft.querySelector(".message-time")?.remove();
  syncLiveReplyVisibility();
  if (follow) historyScroll.scrollTop = historyScroll.scrollHeight;
}

function showReplyDraft(stream, reply) {
  if (stream.replyId !== reply.id || !reply.text.startsWith(stream.raw)) {
    clearReplyDraft(stream);
    stream.replyId = reply.id;
    const timestamp = renderMessageTime(reply.created_ms);
    if (timestamp) replyDraft.prepend(timestamp);
  }
  if (stream.raw !== reply.text) {
    stream.characters = Array.from(reply.text);
    stream.raw = reply.text;
  }
  if (stream.frame !== null || stream.typed >= stream.characters.length) return;

  const tick = () => {
    stream.frame = null;
    if (activeChatStream !== stream) return;
    const follow = chatAtLatest();
    const left = stream.characters.length - stream.typed;
    const step = reduceTypingMotion.matches || document.hidden ? left : Math.max(1, Math.ceil(left / 20));
    const stop = stream.typed + step;
    replyNode.appendData(stream.characters.slice(stream.typed, stop).join(""));
    stream.typed = stop;
    syncLiveReplyVisibility();
    if (follow) historyScroll.scrollTop = historyScroll.scrollHeight;
    if (stream.typed < stream.characters.length) stream.frame = requestAnimationFrame(tick);
  };
  stream.frame = requestAnimationFrame(tick);
}

async function pollChatStream(stream) {
  if (activeChatStream !== stream) return;
  if (stream.pending) {
    stream.refreshQueued = true;
    return;
  }
  stream.pending = true;
  try {
    const sample = await callConnector("/api/chat/" + stream.id + "/live" +
      (debugThinkingEnabled ? "?debug_thinking=1" : ""));
    if (activeChatStream !== stream) return;
    updateTracking(stream.task, sample);
    renderChatMetrics(sample, stream.window);
    renderDebugThinking(sample, stream);
    renderLiveWork(sample, stream);
    if (!stream.active) {
      clearReplyDraft(stream);
    } else if (sample.reply) {
      showReplyDraft(stream, sample.reply);
    } else if (stream.replyId && sample.settled_message_id &&
      !displayedHistory?.latest.some(row => row.id === sample.settled_message_id)) {
      // Keep the draft visible until the durable message is in the transcript.
      stream.waitingFor = sample.settled_message_id;
      refreshTask();
    } else {
      clearReplyDraft(stream);
    }
  } catch {
    if (activeChatStream !== stream) return;
    trackingUnavailable(stream.id);
    clearDebugThinking();
  } finally {
    stream.pending = false;
    if (activeChatStream === stream && (stream.refreshQueued || stream.active)) {
      const delay = stream.refreshQueued ? 0 : 320;
      stream.refreshQueued = false;
      stream.timer = setTimeout(() => pollChatStream(stream), delay);
    }
  }
}

function observeChatStream(task) {
  updateTracking(task);
  if (task?.id !== activeChatStream?.id) {
    if (typeof resetOfficeLive === "function") resetOfficeLive();
    byId("compaction-receipt").hidden = true;
    clearLiveWork();
    debugThinkingEnabled = false;
    debugThinkingToggle.setAttribute("aria-pressed", "false");
    clearDebugThinking();
    if (activeChatStream) {
      clearReplyDraft(activeChatStream);
      clearTimeout(activeChatStream.timer);
    }
    activeChatStream = task ? { id: task.id, frame: null, pending: false, active: false,
      raw: "", characters: [], typed: 0, revision: null } : null;
    if (activeChatStream) renderChatMetrics(null, task.context_tokens);
    else metrics.hidden = true;
  }
  const stream = activeChatStream;
  if (!task || !stream) return;
  stream.task = task;
  stream.window = task.context_tokens;
  if (stream.waitingFor && displayedHistory?.latest.some(row => row.id === stream.waitingFor)) {
    clearReplyDraft(stream);
  }
  const active = Boolean(task.active && !["complete", "idle", "stopping", "stopped", "error", "failed"].includes(task.phase));
  const refresh = stream.active !== active || stream.revision !== task.history_revision;
  stream.active = active;
  stream.revision = task.history_revision;
  if (!active) {
    clearLiveWork();
    clearDebugThinking();
    clearTimeout(stream.timer);
    clearReplyDraft(stream);
  }
  if (refresh) {
    clearTimeout(stream.timer);
    pollChatStream(stream);
  }
}
