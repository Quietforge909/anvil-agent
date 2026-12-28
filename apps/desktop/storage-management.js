"use strict";
// Storage stays owner-facing; no model context or tool schema is expanded.
(() => {
  const formatBytes = value => {
    const n = Number(value) || 0;
    if (n < 1024) return `${n} B`;
    const units = ["KiB", "MiB", "GiB", "TiB"];
    const level = Math.min(units.length - 1, Math.floor(Math.log(n) / Math.log(1024)) - 1);
    return `${(n / 1024 ** (level + 1)).toFixed(1)} ${units[level]}`;
  };
  const lastActivity = row => Math.max(Number(row.last_user_send_ms) || 0, Number(row.usage?.latest_modified_ms) || 0, Number(row.created_ms) || 0);
  const selectRows = (rows, query, state, sort) => rows.filter(row =>
    (state === "all" || row.state === state) && `${row.name} ${row.project} ${row.agent_id}`.toLowerCase().includes(query.toLowerCase()))
    .sort((a, b) => sort === "name" ? a.name.localeCompare(b.name) : sort === "activity" ? lastActivity(b) - lastActivity(a) : (b.usage?.logical_bytes || 0) - (a.usage?.logical_bytes || 0));
  const icons = {
    storage: "M2 1h12v14H2zM3 2v5h10V2zM3 9v5h10V9zM10 4h2v1h-2zM10 11h2v1h-2z",
    archive: "M1 2h14v4h-1v9H2V6H1zM3 6v8h10V6zM6 8h4v1H6z",
    restore: "M6 2v3H3V2H2v5h5V6H4V5h6v1h2v6h-2v1H5v-1H3v1h1v1h7v-1h2v-1h1V6h-1V4h-2V3H6z",
    export: "M7 1h2v6l2-2 1 1-4 4-4-4 1-1 2 2zM2 9h1v5h10V9h1v6H2z",
    remove: "M3 2h3V1h4v1h3v2H3zM4 5h8v10H4zM6 6v7h1V6zM9 6v7h1V6z",
    purge: "M3 1h10v2H3zM2 4h12v11H2zM5 6l3 3 3-3 1 1-3 3 3 3-1 1-3-3-3 3-1-1 3-3-3-3z",
    cache: "M3 2h10v2H3zM2 5h12v10H2zM4 7v5h1v1h6v-1h1V7h-1v5H5V7z"
  };
  function icon(name) {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", "0 0 16 16"); svg.setAttribute("aria-hidden", "true"); svg.setAttribute("shape-rendering", "crispEdges");
    const path = document.createElementNS(svg.namespaceURI, "path"); path.setAttribute("fill", "currentColor"); path.setAttribute("d", icons[name]); svg.append(path); return svg;
  }
  function cleanupDetails(response) {
    const rows=[];
    for(const item of response.skipped||[])rows.push(`${item.id||(item.ids||[]).join(", ")}: ${item.reason||"Retained"}`);
    for(const result of response.results||[]) {
      const name=(result.ids||[]).join(", ");
      if(!result.complete)rows.push(`${name}: ${formatBytes(result.remaining?.logical_bytes)} in ${result.remaining?.file_count||0} files remain.`);
      for(const item of result.removed?.retained||[])rows.push(`${item.path||"."}: ${item.reason}`);
      for(const item of result.removed?.errors||[])rows.push(`${item.path||"."}: ${item.error}`);
    }
    return rows;
  }
  const canSelect = row => row.can_select_data !== false && !row.active;
  function selectionSummary(rows, ids) {
    const selected=rows.filter(row=>ids.has(row.id));const roots=new Set();let bytes=0;
    for(const row of selected){const root=row.conversation_id||row.id;if(!roots.has(root)){roots.add(root);bytes+=Number(row.usage?.logical_bytes)||0;}}
    return {rows:selected,count:selected.length,bytes};
  }
  let panel, snapshot, status, resultDetails, list, search, stateFilter, sort, summary, selectAll, selectionInfo, deleteSelected, clearSelected, busy = false;
  const selected = new Set();
  const el = (tag, className, text) => { const node = document.createElement(tag); if (className) node.className = className; if (text !== undefined) node.textContent = text; return node; };
  const call = (body) => typeof callConnector === "function" ? callConnector("/api/storage", body) : Promise.reject(new Error("Connect this desktop to inspect saved storage."));
  function actionButton(label, glyph, handler, disabled = false) {
    const button = el("button", "storage-icon-button"); button.type = "button"; button.title = label; button.setAttribute("aria-label", label); button.append(icon(glyph)); button.disabled = disabled; button.onclick = handler; return button;
  }
  async function perform(body, explanation) {
    if (busy) return;
    if (explanation && !window.confirm(explanation)) return;
    busy = true; status.textContent = "Saving…"; render();
    try {
      const response = await call(body);
      const details=cleanupDetails(response);resultDetails.replaceChildren();resultDetails.hidden=!details.length;
      if(details.length){resultDetails.append(el("summary","",`Retained data and cleanup errors · ${details.length}`));
        const entries=el("ul");for(const line of details.slice(0,250))entries.append(el("li","",line));resultDetails.append(entries);
        if(details.length>250)resultDetails.append(el("p","muted",`${details.length-250} additional entries; retained files are included in the measured total.`));}

      status.textContent = response.notice || "Saved.";
      if (body.action === "clear_cache") status.textContent = `Removed ${formatBytes(response.removed_logical_bytes)} of activity indexes. Saved history and files remain.`;
      if (body.action === "purge") status.textContent = `Removed ${formatBytes(response.removed_logical_bytes)} in ${response.removed_files || 0} chat-owned files. Project files and protected or shared data remain.`;
      if (response.busy?.length) status.textContent = "Working chats were left unchanged. Stop them before removing their listing.";
      if (response.results?.some(row => !row.complete)) status.textContent += " Some chat data was retained; review protected references or file-use errors before retrying.";
      if (response.failures?.length || response.skipped?.length) status.textContent += " Some selected items remain unavailable or in use.";
      for(const result of response.results||[])if(result.complete)for(const id of result.ids||[])selected.delete(id);
      snapshot = await call(); render();
      document.dispatchEvent(new Event("desktop-storage-changed"));
    } catch (error) { status.textContent = error.message; }
    finally { busy = false; render(); }
  }
  function deleteRows(ids) {
    const choice=selectionSummary(snapshot.chats,new Set(ids));if(!choice.count)return;
    const names=choice.rows.slice(0,5).map(row=>`• ${row.name||"Untitled chat"}`).join("\n");
    return perform({action:"purge",chat_ids:choice.rows.map(row=>row.id)},
      `Permanently delete ${choice.count} chat${choice.count===1?"":"s"} and their saved chat data (${formatBytes(choice.bytes)})?\n\n${names}${choice.count>5?`\n…and ${choice.count-5} more`:""}\n\nThis cannot be undone. Export first if needed. Project files, shared references and model files remain. Any files that cannot be deleted will be reported.`);
  }
  function updateSelection() {
    if(!snapshot)return;
    const visible=selectRows(snapshot.chats,search.value,stateFilter.value,sort.value);
    const eligible=visible.filter(canSelect);const visibleSelected=eligible.filter(row=>selected.has(row.id)).length;
    const choice=selectionSummary(snapshot.chats,selected);
    selectAll.checked=eligible.length>0&&visibleSelected===eligible.length;
    selectAll.indeterminate=visibleSelected>0&&visibleSelected<eligible.length;selectAll.disabled=busy||!eligible.length;
    const hidden=choice.count-visible.filter(row=>selected.has(row.id)).length;
    selectionInfo.textContent=choice.count?`${choice.count} selected · ${formatBytes(choice.bytes)}${hidden?` · ${hidden} outside this view`:""}`:"Select chats to delete their saved data";
    deleteSelected.disabled=busy||!choice.count;clearSelected.disabled=busy||!choice.count;
    deleteSelected.title=choice.count?`Permanently delete ${choice.count} selected chats`:"Select chats first";
    for(const checkbox of list.querySelectorAll(".storage-row-select")){checkbox.checked=selected.has(checkbox.dataset.chatId);checkbox.disabled=busy||checkbox.dataset.selectable!=="true";}
    for(const item of list.querySelectorAll(".storage-chat"))item.classList.toggle("storage-chat-selected",selected.has(item.dataset.chatId));
  }
  function render() {
    if (!snapshot) return;
    const available=new Set(snapshot.chats.filter(canSelect).map(row=>row.id));for(const id of selected)if(!available.has(id))selected.delete(id);
    summary.replaceChildren();
    for (const [label, value] of [["Chat data · logical bytes", formatBytes(snapshot.logical_bytes)], ["Rebuildable indexes", formatBytes(snapshot.cache_bytes)], ["Saved chats", String(snapshot.chats.length)]]) {
      const cell = el("div", "storage-stat"); cell.append(el("span", "muted", label), el("strong", "", value)); summary.append(cell);
    }
    list.replaceChildren();
    const rows = selectRows(snapshot.chats, search.value, stateFilter.value, sort.value);
    for (const row of rows) {
      const item = el("article", "storage-chat");
      item.dataset.chatId=row.id;
      const checkbox=el("input","storage-select storage-row-select");checkbox.type="checkbox";
      checkbox.dataset.chatId=row.id;checkbox.dataset.selectable=String(canSelect(row));
      checkbox.setAttribute("aria-label",`Select ${row.name||"Untitled chat"}`);
      checkbox.title=canSelect(row)?"Select chat":"Stop this chat before deleting its data";
      checkbox.onchange=()=>{if(checkbox.checked){if(selected.size>=250){checkbox.checked=false;status.textContent="Select up to 250 chats at once.";return;}selected.add(row.id);}else selected.delete(row.id);updateSelection();};
      const detail = el("div", "storage-chat-detail");
      const name = el("strong", "", row.name || "Untitled chat");
      const meta = el("span", "muted", `${row.agent_id} · ${row.project} · ${row.active ? "Working" : ({active:"Saved",archived:"Archived",deleted:"Removed from list"}[row.state] || row.state)}`);
      const time = lastActivity(row); const date = el("time", "muted", time ? new Date(time).toLocaleString() : "No activity recorded");
      if (time) date.dateTime = new Date(time).toISOString(); detail.append(name, meta, date);
      const size = el("div", "storage-chat-size"); size.append(el("strong", "", formatBytes(row.usage?.logical_bytes)), el("span", "muted", `${row.usage?.file_count || 0} files`));
      const actions = el("div", "storage-chat-actions");
      if (row.state !== "deleted") {
        actions.append(actionButton(row.state === "archived" ? "Restore to chat list" : "Archive chat", row.state === "archived" ? "restore" : "archive", () => perform({action:"archive",chat_id:row.id,revision:row.revision,archived:row.state!=="archived"}), row.active));
      }
      actions.append(actionButton("Export chat as Markdown", "export", async () => {
          try {
            if (typeof downloadChatFile !== "function") throw new Error("Chat export is not connected.");
            const button = actions.querySelector('[aria-label="Export chat as Markdown"]');
            await downloadChatFile(row.id, "transcript", "Chat.md", button, status);
          } catch (error) { status.textContent = error.message; }
        }));
      const purge = actionButton("Permanently delete chat data", "remove", () => deleteRows([row.id]), busy||!row.can_purge);
      purge.classList.add("storage-permanent-delete"); actions.append(purge);
      actions.append(actionButton("Clear rebuildable activity index", "cache", () => perform({action:"clear_cache",chat_ids:[row.id]}), !row.can_clear_cache || !row.usage?.cache_bytes));
      item.append(checkbox,detail, size, actions); list.append(item);
    }
    if (!rows.length) list.append(el("p", "muted", "No saved chats match this view."));
    updateSelection();
  }
  async function refresh() {
    if (!panel || busy) return;
    status.textContent = "Measuring saved chat files…";
    try { snapshot = await call(); render(); status.textContent = `Updated ${new Date(snapshot.measured_at_ms).toLocaleTimeString()}. Sizes use metadata; file contents are not scanned.`; }
    catch (error) { status.textContent = error.message; }
  }
  function mount(target) {
    if (!target || panel) return;
    panel = target; panel.classList.add("storage-management");
    const heading = el("header", "settings-section-heading"); heading.append(el("h1", "", "Storage"), el("p", "", "See what saved chats use. Keep work, remove clutter."));
    summary = el("div", "storage-summary");
    const toolbar = el("div", "storage-toolbar"); search = el("input"); search.type = "search"; search.placeholder = "Search chats or projects"; search.setAttribute("aria-label", "Search saved chats");
    stateFilter = el("select"); stateFilter.setAttribute("aria-label", "Chat state");
    for (const [value,label] of [["all","All saved data"],["active","Chat list"],["archived","Archived"],["deleted","Removed listings"]]) {const o=el("option","",label);o.value=value;stateFilter.append(o);}
    sort = el("select"); sort.setAttribute("aria-label", "Sort saved chats");
    for (const [value,label] of [["size","Largest first"],["activity","Recently active"],["name","Name"]]) {const o=el("option","",label);o.value=value;sort.append(o);}
    const reload=el("button","button","Refresh");reload.type="button";reload.onclick=refresh;toolbar.append(search,stateFilter,sort,reload);
    const selection=el("div","storage-selection-toolbar");const selectLabel=el("label","storage-select-all");
    selectAll=el("input","storage-select");selectAll.type="checkbox";selectAll.setAttribute("aria-label","Select all shown chats");
    selectLabel.append(selectAll,el("span","","Select all shown"));
    selectAll.onchange=()=>{const rows=selectRows(snapshot.chats,search.value,stateFilter.value,sort.value).filter(canSelect);if(selectAll.checked){for(const row of rows){if(selected.size>=250)break;selected.add(row.id);}}else for(const row of rows)selected.delete(row.id);updateSelection();};
    selectionInfo=el("span","muted storage-selection-info");selectionInfo.setAttribute("role","status");
    clearSelected=el("button","button","Clear selection");clearSelected.type="button";clearSelected.onclick=()=>{selected.clear();updateSelection();};
    deleteSelected=el("button","button storage-delete-selected");deleteSelected.type="button";deleteSelected.append(icon("remove"),el("span","","Delete selected"));deleteSelected.onclick=()=>deleteRows([...selected]);
    selection.append(selectLabel,selectionInfo,clearSelected,deleteSelected);
    list = el("div", "storage-chat-list"); status = el("p", "muted storage-status");status.setAttribute("role","status");
    resultDetails=el("details","storage-result-details");resultDetails.hidden=true;
    const note = el("p", "muted storage-note", "Delete permanently removes inactive chat data and its Storage entry once cleanup is complete. Archive keeps it. Clear cache removes rebuildable indexes only. Export first if needed. Project files, models and shared or unclassified payloads remain. Sizes are logical file bytes, not allocated disk space.");
    panel.append(heading,summary,toolbar,selection,list,status,resultDetails,note); search.oninput=render;stateFilter.onchange=render;sort.onchange=render;
    selectAll.disabled=true;clearSelected.disabled=true;deleteSelected.disabled=true;
  }
  const api = {mount,refresh,formatBytes,selectRows,lastActivity,cleanupDetails,selectionSummary,canSelect};
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  if (typeof window !== "undefined") window.StorageManagement = api;
})();
