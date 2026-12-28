"use strict";

const hardwareWindowMs = 120000;
const sampleIntervalMs = 6000;
const hardwareDevice = byId("hardware-device");
const hardwareRefresh = byId("refresh-hardware");
const hardwareSeries = new Map();
let hardwareSnapshot = null;
let hardwarePending = false;
let hardwareFeedError = false;

const pct = value => Number.isFinite(value) ? value.toFixed(value % 1 ? 1 : 0) + "%" : "—";
const gib = value => (value / 1024).toFixed(1);
const usedOf = (used, total) => Number.isFinite(used) && Number.isFinite(total)
  ? gib(used) + " / " + gib(total) + " GiB" : "—";

function recordHardware(key, at, value) {
  if (!hardwareSeries.has(key)) hardwareSeries.set(key, []);
  const series = hardwareSeries.get(key);
  if (series.at(-1)?.at !== at) series.push({ at, value });
  while (series.length > 1 && (series[0].at < at - hardwareWindowMs || series.length > 60)) series.shift();
}

function drawHardwareLine(canvas, key, label, color, fill) {
  const width = canvas.clientWidth;
  const height = canvas.clientHeight;
  if (!width || !height) return;
  const pixelRatio = window.devicePixelRatio || 1;
  canvas.width = Math.round(width * pixelRatio);
  canvas.height = Math.round(height * pixelRatio);
  const context = canvas.getContext("2d");
  if (!context) return;
  context.scale(pixelRatio, pixelRatio);
  const left = 34;
  const right = width - 5;
  const top = 9;
  const bottom = height - 11;
  const y = value => bottom - (bottom - top) * Math.min(100, Math.max(0, value)) / 100;
  context.font = "10.5px Segoe UI, sans-serif";
  context.textBaseline = "middle";
  context.fillStyle = "#9aa9bf";
  context.strokeStyle = "#263244";
  for (const tick of [0, 50, 100]) {
    context.beginPath();
    context.moveTo(left, y(tick));
    context.lineTo(right, y(tick));
    context.stroke();
    context.fillText(tick + "%", 0, y(tick));
  }
  const points = hardwareSeries.get(key) ?? [];
  const latest = points.at(-1);
  canvas.setAttribute("aria-label", label + " over the last two minutes. Latest reading: " + pct(latest?.value));
  if (!latest) return;
  const start = latest.at - hardwareWindowMs;
  const x = at => left + (right - left) * Math.max(0, at - start) / hardwareWindowMs;
  const gradient = context.createLinearGradient(0, top, 0, bottom);
  gradient.addColorStop(0, fill);
  gradient.addColorStop(1, "transparent");
  const segments = [];
  let segment = [];
  for (const point of points) {
    const previous = segment.at(-1);
    if (!Number.isFinite(point.value) || (previous && point.at - previous.at > 3 * sampleIntervalMs)) {
      if (segment.length) segments.push(segment);
      segment = [];
    }
    if (Number.isFinite(point.value)) segment.push(point);
  }
  if (segment.length) segments.push(segment);
  for (const group of segments) {
    const first = group[0], last = group.at(-1);
    context.beginPath();
    context.moveTo(x(first.at), bottom);
    for (const item of group) context.lineTo(x(item.at), y(item.value));
    context.lineTo(x(last.at), bottom);
    context.fillStyle = gradient;
    context.fill();
    context.beginPath();
    context.moveTo(x(first.at), y(first.value));
    for (const item of group.slice(1)) context.lineTo(x(item.at), y(item.value));
    context.strokeStyle = color;
    context.lineWidth = 2;
    context.lineJoin = "round";
    context.stroke();
  }
  if (Number.isFinite(latest.value)) {
    context.beginPath();
    context.arc(x(latest.at), y(latest.value), 2.8, 0, Math.PI * 2);
    context.fillStyle = color;
    context.fill();
  }
}

function drawHardwareCharts() {
  const host = hardwareSnapshot?.execution_os === "windows" || Number.isFinite(hardwareSnapshot?.windows?.cpu_percent);
  drawHardwareLine(byId("gpu-chart"), "gpu-" + hardwareDevice.value, "GPU utilization", "#ffad5b", "#ffad5b33");
  drawHardwareLine(byId("cpu-chart"), host ? "windows-cpu" : "wsl-cpu",
    host ? "Windows CPU utilization" : "WSL CPU utilization", "#d9c49f", "#d9c49f25");
}

function renderSelectedGpu() {
  const device = hardwareSnapshot?.gpus?.find(gpu => gpu.id === hardwareDevice.value);
  byId("hardware-gpu-name").textContent = device?.name ?? "No GPU detected";
  byId("hardware-gpu-load").textContent = pct(device?.usage_percent);
  const used = Number.isFinite(device?.used_mib) ? device.used_mib
    : Number.isFinite(device?.vram_mib) && Number.isFinite(device.free_mib)
      ? Math.max(0, device.vram_mib - device.free_mib) : null;
  byId("hardware-vram").textContent = usedOf(used, device?.vram_mib);
  byId("hardware-vram").title = device?.memory_capacity_source
    ? "Dedicated GPU memory. Shared system RAM is separate. Unused capacity is an observation, not a model allocation guarantee."
    : "Dedicated GPU memory observation is unavailable.";
  const sensors = [
    ["GPU temperature", device?.temperature_c, "°C"],
    ["Hotspot", device?.hotspot_c, "°C"],
    ["VRAM temperature", device?.memory_temperature_c, "°C"],
    ["GPU power", device?.power_w, "W"],
    ["Core clock", device?.core_clock_mhz, "MHz"],
    ["Memory clock", device?.memory_clock_mhz, "MHz"],
    ["Fan", device?.fan_percent, "%"],
    ["Shared GPU RAM", device?.shared_system_used_mib, "MiB"],
  ];
  byId("hardware-gpu-sensors").replaceChildren(...sensors.filter(([, value]) => Number.isFinite(value)).map(
    ([label, value, unit]) => {
      const group = document.createElement("div");
      const term = document.createElement("dt");
      const reading = document.createElement("dd");
      term.textContent = label;
      reading.textContent = Math.round(value).toLocaleString() + (unit === "%" ? "%" : " " + unit);
      group.append(term, reading);
      return group;
    }));
  updateHardwareStation();
  drawHardwareCharts();
}

function updateResource(id, total, used, available = null) {
  const group = byId(id);
  const valid = Number.isFinite(total) && Number.isFinite(used) && total >= 0 && used >= 0 && used <= total;
  group.hidden = !valid;
  if (!valid) return false;
  group.querySelector("strong").textContent = total ? usedOf(used, total) : "Off";
  const bar = group.querySelector("meter");
  bar.hidden = total === 0;
  if (total) bar.value = 100 * used / total;
  const caption = group.querySelector("p");
  if (caption) caption.textContent = available == null ? "" : gib(available) + " GiB available";
  return true;
}

function ramResource(id, total, available) {
  const used = Number.isFinite(total) && Number.isFinite(available) ? total - available : null;
  return updateResource(id, total, used, available);
}

function updateThreads(wsl) {
  const threads = wsl.threads ?? [];
  byId("hardware-thread-view").hidden = !threads.some(Number.isFinite);
  byId("hardware-threads-label").textContent = wsl.logical_cpus + " logical CPUs in WSL";
  const grid = byId("hardware-threads");
  if (grid.childElementCount !== threads.length) {
    grid.replaceChildren(...threads.map(() => document.createElement("meter")));
    for (const meter of grid.children) meter.max = 100;
  }
  threads.forEach((value, i) => {
    const bar = grid.children[i];
    bar.value = Number.isFinite(value) ? value : 0;
    bar.hidden = !Number.isFinite(value);
    bar.title = "WSL CPU " + i + " · " + pct(value);
    bar.setAttribute("aria-label", bar.title);
  });
}

function renderHardware(sample) {
  hardwareSnapshot = sample;
  hardwareFeedError = false;
  const existing = hardwareDevice.value || connector?.settings?.gpu;
  const devices = sample.gpus ?? [];
  const signature = JSON.stringify(devices.map(gpu => [gpu.id, gpu.name]));
  if (signature !== hardwareDevice.dataset.devices) {
    hardwareDevice.dataset.devices = signature;
    hardwareDevice.replaceChildren(...devices.map(gpu => new Option(gpu.name, gpu.id)));
  }
  hardwareDevice.value = devices.find(gpu => gpu.id === existing)?.id ?? devices[0]?.id ?? "";
  byId("hardware-device-field").hidden = devices.length < 2;
  for (const gpu of devices) recordHardware("gpu-" + gpu.id, sample.sampled_ms, gpu.usage_percent);
  const host = sample.windows ?? {};
  const wsl = sample.wsl ?? {};
  const nativeWindows = sample.execution_os === "windows";
  const hostCpu = Number.isFinite(host.cpu_percent);
  recordHardware("windows-cpu", sample.sampled_ms, host.cpu_percent);
  recordHardware("wsl-cpu", sample.sampled_ms, wsl.cpu_percent);
  byId("hardware-cpu-name").textContent = sample.cpu_name ?? "—";
  byId("hardware-cpu-scope").textContent = nativeWindows || hostCpu ? "Windows CPU utilization" : "WSL CPU utilization";
  byId("hardware-cpu-load").textContent = pct(nativeWindows || hostCpu ? host.cpu_percent : wsl.cpu_percent);
  byId("hardware-wsl-cpu").textContent = pct(wsl.cpu_percent);
  byId("hardware-wsl-cpu").parentElement.hidden = nativeWindows || !hostCpu;
  updateThreads(wsl);
  const ram = ramResource("hardware-windows-memory", host.ram_mib, host.ram_available_mib);
  const wslRam = ramResource("hardware-wsl-memory", nativeWindows ? null : sample.ram_mib, nativeWindows ? null : sample.ram_free_mib);
  byId("hardware-memory-empty").hidden = ram || wslRam;
  const storageScope = nativeWindows ? host : wsl;
  const storageHeading = [...byId("storage-heading").childNodes].find(node => node.nodeType === 3);
  if (storageHeading) storageHeading.textContent = nativeWindows ? "Windows storage" : "WSL storage";
  byId("hardware-disk").querySelector("meter").setAttribute("aria-label", nativeWindows ? "Windows data volume used" : "WSL data volume used");
  const storage = updateResource("hardware-disk", storageScope.disk_mib, storageScope.disk_used_mib);
  const swap = Number.isFinite(wsl.swap_mib) && Number.isFinite(wsl.swap_free_mib)
    ? wsl.swap_mib - wsl.swap_free_mib : null;
  const swapAvailable = updateResource("hardware-swap", wsl.swap_mib, swap);
  byId("hardware-storage-empty").hidden = storage || swapAvailable;
  byId("hardware-state").textContent = "Updated " + new Date(sample.sampled_ms).toLocaleTimeString();
  renderSelectedGpu();
}

async function refreshHardwareMonitor() {
  if (!connector || hardwarePending) return;
  hardwarePending = true;
  hardwareRefresh.disabled = true;
  try {
    renderHardware(await callConnector("/api/hardware/live"));
  } catch {
    hardwareFeedError = true;
    updateHardwareStation();
    byId("hardware-state").textContent = hardwareSnapshot
      ? "Showing the last sample. Refresh to retry." : "Hardware readings are unavailable. Refresh to retry.";
  } finally {
    hardwarePending = false;
    hardwareRefresh.disabled = false;
  }
}

hardwareDevice.addEventListener("change", renderSelectedGpu);
hardwareRefresh.addEventListener("click", refreshHardwareMonitor);
document.addEventListener("desktop-tab-changed", event => {
  if (event.detail === "hardware-tab") refreshHardwareMonitor();
});
setInterval(() => {
  if (!byId("hardware-view").hidden && !document.hidden) refreshHardwareMonitor();
}, sampleIntervalMs);
const chartResize = new ResizeObserver(drawHardwareCharts);
chartResize.observe(byId("gpu-chart"));
chartResize.observe(byId("cpu-chart"));

function hardwarePixelIcon(rows) {
  const icon = document.createElement("span");
  icon.className = "hardware-pixel-icon";
  icon.setAttribute("aria-hidden", "true");
  const pixels = rows.flatMap((row, y) => [...row].flatMap((pixel, x) =>
    pixel === "#" ? [x + "px " + y + "px currentColor"] : []));
  icon.style.setProperty("--hardware-pixels", pixels.join(","));
  return icon;
}

const hardwareGlyphs = {
  "gpu-heading": ["............",".##########.",".#........#.",".#..####..#.",".#..#..#..#.",".#..####..#.",".#........#.",".##########.","...#.#.#....","............"],
  "cpu-heading": ["..#..#..#...",".##########.",".#........#.","##.######.##",".#.#....#.#.",".#.######.#.","##........##",".##########.","..#..#..#...","............"],
  "ram-heading": ["............",".##########.",".#........#.",".#.##.##..#.",".#.##.##..#.",".#........#.",".##########.","..#.#.#.#...","............","............"],
  "storage-heading": ["..########..",".#........#.",".#.######.#.",".#........#.",".#........#.",".#.....##.#.",".#........#.","..########..","............","............"]
};
for (const [id, pixels] of Object.entries(hardwareGlyphs)) {
  byId(id).prepend(hardwarePixelIcon(pixels));
}

function updateHardwareStation() {
  const sample = hardwareSnapshot;
  const station = document.querySelector(".hardware-station");
  const age = Number.isFinite(sample?.sampled_ms) ? Math.max(0, Math.floor((Date.now() - sample.sampled_ms) / 1000)) : null;
  const fresh = Boolean(connector && sample && age !== null && age < 20 && !hardwareFeedError);
  station.dataset.feed = fresh ? "live" : "waiting";
  const gpu = sample?.gpus?.find(device => device.id === hardwareDevice.value);
  const busy = fresh && Number.isFinite(gpu?.usage_percent) && gpu.usage_percent > 5;
  station.dataset.busy = String(busy);
  byId("hardware-feed-status").textContent = fresh ? "Live readings" : sample ? "Last known readings" : "Waiting for connection";
  byId("hardware-sample-age").textContent = age === null ? "" : "Sample " + age + "s ago";
  byId("hardware-station-title").textContent = !fresh ? sample ? "Telemetry paused" : "Waiting for readings" : busy ? "GPU active" : "Monitoring your host";
  const parts = [];
  if (gpu?.name) parts.push(gpu.name);
  if (Number.isFinite(gpu?.free_mib)) parts.push(gib(gpu.free_mib) + " GiB VRAM free");
  if (sample?.execution_os === "windows" && gpu?.telemetry_available === false) parts.push("GPU sensors unavailable");
  byId("hardware-station-detail").textContent = parts.join(" · ") || "Sensor readings appear as your host reports them.";
}

setInterval(() => {
  if (!document.hidden && !byId("hardware-view").hidden) updateHardwareStation();
}, 1000);
document.addEventListener("desktop-connector-changed", updateHardwareStation);

// WSL belongs to the optional local inference host, not the pod connection.
function hardwareElement(tag,className,text){
  const node=document.createElement(tag);if(className)node.className=className;if(text!==undefined)node.textContent=text;return node;
}
const wslCard=hardwareElement("section","hardware-card");wslCard.hidden=true;
const wslHeading=hardwareElement("div","hardware-card-heading");
wslHeading.append(hardwareElement("h2",null,"Local model host · WSL"));
const wslDistro=hardwareElement("select","button quiet");wslDistro.setAttribute("aria-label","Local WSL distribution");
wslHeading.append(wslDistro);
const wslStatus=hardwareElement("p","muted","Checking local host…");wslStatus.setAttribute("role","status");
const wslActions=hardwareElement("div","dialog-actions");
const wslButtons=[];let wslPending=false,wslSnapshot=null;
for(const [action,label,rows] of [
  ["start","Start",["............","...#........","...###......","...#####....","...#######..","...#####....","...###......","...#........","............","............"]],
  ["stop","Stop",["............","..########..","..########..","..########..","..########..","..########..","..########..","..########..","............","............"]],
  ["restart","Restart",["....####....","..##....##..",".#.......#..",".#.....####.",".#......##..",".#..........","..##....#...","....####....","............","............"]]
]){
  const button=hardwareElement("button","button quiet");button.type="button";button.append(hardwarePixelIcon(rows),document.createTextNode(label));button.disabled=true;
  button.addEventListener("click",async()=>{
    if(wslPending||!wslDistro.value)return;wslPending=true;drawWslControls();wslStatus.textContent=label+" requested…";
    try{wslSnapshot=await callConnector("/api/wsl",{action,distro:wslDistro.value});}
    catch(error){wslSnapshot=null;wslStatus.textContent=error.message;}
    finally{wslPending=false;drawWslControls();}
  });wslButtons.push({button,action});wslActions.append(button);
}
wslCard.append(wslHeading,wslStatus,hardwareElement("p","muted","Optional for local inference. Stop pauses local model work; pod models continue. Vector search stays on this PC."),wslActions);
byId("hardware-view").querySelector(".hardware-grid").prepend(wslCard);
function wslExecutionHostIsWindows(){return String(connector?.tool_host||" ").toLowerCase()==="windows";}
function drawWslControls(){
  wslCard.hidden=!wslExecutionHostIsWindows()||Boolean(wslSnapshot&&wslSnapshot.available===false)||(DeviceSession.active&&!DeviceSession.permissions.owner_manage);
  const rows=wslSnapshot?.distributions||[],selected=wslDistro.value;
  wslDistro.replaceChildren(...rows.map(row=>new Option(row.distro,row.distro)));
  if(rows.some(row=>row.distro===selected))wslDistro.value=selected;
  const running=rows.find(row=>row.distro===wslDistro.value)?.running===true;
  if(!wslPending&&wslSnapshot)wslStatus.textContent=rows.length?(running?"Running":"Stopped"):"No local WSL connector configured. Pod use does not need WSL.";
  wslDistro.disabled=wslPending||!rows.length;
  for(const {button,action} of wslButtons)button.disabled=wslPending||!rows.length||(action==="start"&&running)||(action==="stop"&&!running);
}
async function refreshWslControls(){
  if(!wslExecutionHostIsWindows()){wslSnapshot=null;drawWslControls();return;}
  if(wslPending||!connector?.native_desktop)return;
  try{wslSnapshot=await callConnector("/api/wsl");drawWslControls();}
  catch(error){wslStatus.textContent=error.message;}
}
wslDistro.addEventListener("change",drawWslControls);
document.addEventListener("desktop-tab-changed",event=>{if(event.detail==="hardware-tab")refreshWslControls();});
document.addEventListener("desktop-connector-changed",refreshWslControls);
document.addEventListener('device-permissions-ready',drawWslControls);
setInterval(()=>{if(!document.hidden&&!byId("hardware-view").hidden)refreshWslControls();},sampleIntervalMs);
