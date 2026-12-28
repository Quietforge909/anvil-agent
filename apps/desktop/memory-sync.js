"use strict";
(() => {
  const root = document.getElementById("memory-sync-settings");
  if (!root) return;
  const node = name => document.getElementById("memory-sync-" + name);
  let snapshot = null, busy = false, pairPackage = null;
  const short = id => String(id).slice(0, 8);
  function button(text, action) {
    const result = document.createElement("button");
    result.type = "button"; result.className = "button quiet"; result.textContent = text;
    result.addEventListener("click", () => run(action)); return result;
  }
  function download(value, name) {
    const url = URL.createObjectURL(new Blob([JSON.stringify(value, null, 2)], {type:"application/json"}));
    const anchor = document.createElement("a"); anchor.href = url; anchor.download = name;
    anchor.click(); URL.revokeObjectURL(url);
  }
  async function file(name) {
    const selected = node(name).files?.[0];
    if (!selected || selected.size > 1024 * 1024) throw new Error("Choose a JSON file up to 1 MiB.");
    return JSON.parse(await selected.text());
  }
  function render(value) {
    const identityChanged = snapshot && JSON.stringify(snapshot.identity?.authority) !== JSON.stringify(value.identity?.authority);
    if (identityChanged) {
      pairPackage = null; node("download-pair").hidden = true;
    }
    const checkedScopes = new Set(identityChanged ? [] : [...node("knowledge").querySelectorAll("input:checked")].map(input => input.value));
    const previousPair = node("export-peer").value;
    snapshot = value;
    node("configured").hidden = false; node("enrolled").hidden = !value.enrolled;
    node("enable").hidden = Boolean(value.enrolled);
    node("status").textContent = value.enrolled
      ? `${new Set((value.pairs ?? []).filter(pair => pair.state === "authorized").map(pair => pair.execution_desktop_id)).size} authorized desktops · ${value.conflicted_objects ?? 0} conflicts · offline copies retained`
      : "Ready to enable sharing for this selected library.";
    node("peers").replaceChildren(); node("export-peer").replaceChildren();
    node("knowledge").replaceChildren();
    for (const scope of value.knowledge_scopes ?? []) {
      const label = document.createElement("label"), checkbox = document.createElement("input");
      label.className = "memory-sync-check";
      checkbox.type = "checkbox"; checkbox.value = scope.project_id;
      checkbox.checked = checkedScopes.has(scope.project_id);
      label.append(checkbox, document.createTextNode(`${scope.scope} · ${short(scope.project_id)}`));
      label.title = scope.project_id; node("knowledge").append(label);
    }
    for (const pair of value.pairs ?? []) {
      const row = document.createElement("li"), label = document.createElement("span");
      label.textContent = `Desktop ${short(pair.execution_desktop_id)} · ${pair.state} · connection not checked`;
      label.title = pair.execution_desktop_id; row.append(label);
      if (pair.state === "authorized") {
        row.append(button("Revoke", async () => { render(await callConnector("/api/native/memory-sync", {action:"revoke_pair", pair_id:pair.pair_id, expected_revision:pair.revision})); }));
        const option = document.createElement("option"); option.value = pair.pair_id;
        option.textContent = `Desktop ${short(pair.execution_desktop_id)}`; node("export-peer").append(option);
      }
      node("peers").append(row);
    }
    if ((value.pairs ?? []).some(pair => pair.pair_id === previousPair && pair.state === "authorized")) node("export-peer").value = previousPair;
    else node("sequence").value = "0";
    node("export").disabled = !(value.pairs ?? []).some(pair => pair.state === "authorized");
    node("conflicts").replaceChildren();
    for (const conflict of value.conflicts ?? []) {
      node("conflicts").append(button(`Review conflict ${short(conflict.object_id)}`, async () => {
        const detail = await callConnector("/api/native/memory-sync", {action:"conflict", object_id:conflict.object_id});
        showConflict(detail);
      }));
    }
  }
  function showConflict(detail) {
    node("conflicts").replaceChildren();
    const heads = detail.branches.map(branch => branch.sha256);
    for (const branch of detail.branches) {
      const article = document.createElement("article"), text = document.createElement("pre");
      const record = branch.operation.record;
      text.textContent = `${record.kind} · ${record.project} · revision ${record.revision} · ${record.status}\n${record.text}`;
      article.append(text, button("Keep this version", async () => {
        await callConnector("/api/native/memory-sync", {action:"resolve", object_id:detail.object_id, expected_heads:heads, keep:branch.sha256});
        await refresh();
      })); node("conflicts").append(article);
    }
  }
  async function run(action) {
    if (busy) return;
    busy = true; root.setAttribute("aria-busy", "true");
    try { await action(); }
    catch (error) { node("status").textContent = error.message; }
    finally { busy = false; root.removeAttribute("aria-busy"); }
  }
  async function refresh() {
    try { render(await callConnector("/api/native/memory-sync")); }
    catch (error) {
      snapshot = null; pairPackage = null; node("download-pair").hidden = true; node("configured").hidden = true;
      node("status").textContent = error.status === 503
        ? "Sharing is not configured for this desktop. Select its owner-library sync configuration at backend startup."
        : error.message;
    }
  }
  node("refresh").addEventListener("click", () => run(refresh));
  node("enable").addEventListener("click", () => run(async () => render(await callConnector("/api/native/memory-sync", {action:"enroll"}))));
  node("identity").addEventListener("click", () => { if (snapshot) download(snapshot.identity.authority, "local-ai-desktop-identity.json"); });
  node("pair-form").addEventListener("submit", event => {
    event.preventDefault(); run(async () => {
      const peer = JSON.parse(node("peer-identity").value);
      const knowledge_projects = [...node("knowledge").querySelectorAll("input:checked")].map(input => input.value);
      const personal = node("personal").checked;
      if (!personal && !knowledge_projects.length) throw new Error("Select personal facts or a reusable knowledge scope.");
      const result = await callConnector("/api/native/memory-sync", {action:"create_pair", peer, personal, knowledge_projects});
      pairPackage = result.peer_package; render(result.snapshot); node("download-pair").hidden = false;
      node("peer-identity").value = "";
      node("status").textContent = "Pair created here. Download its private package and import it on the other desktop.";
    });
  });
  node("download-pair").addEventListener("click", () => {
    if (!pairPackage) return;
    download(pairPackage, "local-ai-private-pair.json"); pairPackage = null; node("download-pair").hidden = true;
  });
  node("install-pair").addEventListener("click", () => run(async () => {
    const imported = await file("pair-file");
    if (imported.version !== 1) throw new Error("Unsupported pairing package.");
    render(await callConnector("/api/native/memory-sync", {action:"install_pair", grant:imported.grant, credential:imported.credential}));
    node("pair-file").value = "";
  }));
  node("export").addEventListener("click", () => run(async () => {
    const pair = snapshot?.pairs?.find(value => value.pair_id === node("export-peer").value && value.state === "authorized");
    const sequence = Number(node("sequence").value);
    if (!pair || !Number.isSafeInteger(sequence) || sequence < 0) throw new Error("Select a paired desktop and valid starting sequence.");
    const result = await callConnector("/api/native/memory-sync", {action:"export", pair_id:pair.pair_id, envelope_id:crypto.randomUUID(), cursor:{pair_revision:pair.revision, after_sequence:sequence}, limit:128});
    download(result.envelope, `local-ai-memory-${short(pair.execution_desktop_id)}-${sequence}.json`);
    if (node("export-peer").value === pair.pair_id) node("sequence").value = String(result.next_cursor.after_sequence);
    node("status").textContent = `Update batch for desktop ${short(pair.execution_desktop_id)} downloaded. Import it there.`;
  }));
  node("export-peer").addEventListener("change", () => { node("sequence").value = "0"; });
  node("apply").addEventListener("click", () => run(async () => {
    await callConnector("/api/native/memory-sync/apply", await file("envelope-file"));
    node("envelope-file").value = ""; await refresh();
  }));
  const panel = document.getElementById("settings-memory-panel");
  new MutationObserver(() => { if (!panel.hidden) run(refresh); }).observe(panel, {attributes:true, attributeFilter:["hidden"]});
  window.addEventListener("focus", () => { if (!panel.hidden) run(refresh); });
})();
