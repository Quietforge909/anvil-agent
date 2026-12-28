"use strict";

// Retained native evidence only. Refresh never operates or captures a browser.
(function (global) {
  const MAX_IMAGE = 8 * 1024 * 1024;
  const validId = value => typeof value === "string" && /^[a-zA-Z0-9_.:-]{1,192}$/.test(value);
  function createController(io) {
    let imageVersion = 0;
    let version = 0, scope = null, controller = null, busy = false, image = null;
    let rows = new Map(), details = new Map(), before = null, hasOlder = false;
    let selectedSession = "", selectedCapture = null, error = "", instance = "";
    const same = (a, b) => a?.chat === b?.chat && a?.host === b?.host && a?.auth === b?.auth;
    function clearImage() { imageVersion++; if (image) io.releaseUrl(image.url); image = null; }
    function reset(next = null) {
      version++; controller?.abort(); controller = new AbortController(); busy = false;
      clearImage(); rows.clear(); details.clear(); before = null; hasOlder = false;
      selectedSession = ""; selectedCapture = null; error = ""; instance = ""; scope = next;
    }
    function sync() {
      const next = io.context();
      if (!same(scope, next)) reset(next);
      return scope;
    }
    function state() {
      const snapshots = [...details.values()].filter(Boolean).sort((a,b) => b.ordinal-a.ordinal);
      const sessions = [...new Set(snapshots.map(row => row.session_id))];
      if (!sessions.includes(selectedSession)) selectedSession = sessions[0] || "";
      const labels = {}; for (const row of snapshots) if (!labels[row.session_id] && /^b[0-9]{1,7}$/.test(row.session_label||"")) labels[row.session_id]=row.session_label;
      const current = snapshots.find(row => row.session_id === selectedSession) || null;
      const captures = snapshots.filter(row => row.session_id === selectedSession && row.capture_available);
      const capture = captures.find(row => row.ordinal === selectedCapture) || captures[0] || null;
      return {chat:scope?.chat,instance,current,sessions,labels,captures,capture,image,error,busy,hasOlder,
        loaded:rows.size,available:!!scope};
    }
    const emit = () => io.update(state());
    const current = (generation, expected) => generation === version && same(expected,io.context());
    async function loadImage(generation, expected) {
      const capture = state().capture;
      if (!capture) {clearImage(); return;}
      const key = `${instance}:${capture.ordinal}:${capture.capture_sha256}`;
      if (image?.key === key) return;
      clearImage(); emit();
      const lease = imageVersion;
      const result = await io.getImage(`/api/chat/${encodeURIComponent(expected.chat)}/activity/${capture.ordinal}/browser-capture`,controller.signal);
      if (lease !== imageVersion || !current(generation, expected) || state().capture?.ordinal !== capture.ordinal) return;
      if (result.bytes <= 0 || result.bytes > MAX_IMAGE || result.sha256 !== capture.capture_sha256) throw new Error("Retained capture identity changed.");
      image = {key,url:io.makeUrl(result.blob),ordinal:capture.ordinal};
    }
    async function refresh(older = false) {
      sync(); if (!scope || busy) {emit();return;}
      const expected = scope, generation = version; busy = true; error = ""; emit();
      try {
        const health = await io.getJson("/healthz",null,controller.signal);
        if (!current(generation,expected)) return;
        if (!validId(health.instance_id)) throw new Error("Desktop instance is unavailable.");
        if (instance && instance !== health.instance_id) {
          clearImage(); rows.clear(); details.clear(); before=null; hasOlder=false; selectedCapture=null; older=false;
        }
        instance = health.instance_id;
        const page = await io.getJson("/api/native/activity",{action:"history",chat_id:expected.chat,before:older?before:null,limit:100},controller.signal);
        if (!current(generation,expected)) return;
        if (!Array.isArray(page.events) || page.events.length > 100) throw new Error("Invalid browser activity page.");
        const changed=[];
        for (const row of page.events) {
          if (!Number.isSafeInteger(row.ordinal) || row.ordinal < 1) continue;
          if (String(row.tool||"").startsWith("browser.") && rows.get(row.ordinal)?.revision !== row.revision) changed.push(row);
          rows.set(row.ordinal,row);
        }
        // Four read-only receipt requests at a time; unchanged receipts are reused.
        for (let start=0;start<changed.length;start+=4) {
          const batch = await Promise.all(changed.slice(start,start+4).map(async row => {
            const detail = await io.getJson(`/api/chat/${encodeURIComponent(expected.chat)}/activity/${row.ordinal}`,null,controller.signal);
            const value = detail.browser;
            if (detail.browser_error) {error="Some retained browser observations are unavailable.";return [row.ordinal,null];}
            if (value && (!validId(value.session_id) || value.ordinal !== row.ordinal || value.retained !== true || value.live_video !== false)) throw new Error("Browser receipt belongs to another observation.");
            return [row.ordinal,value || null];
          }));
          if (!current(generation,expected)) return;
          for (const [ordinal,value] of batch) details.set(ordinal,value);
        }
        if (older || before === null) {before=page.before;hasOlder=page.has_older===true;}
        await loadImage(generation,expected);
      } catch (failure) {
        if (current(generation,expected) && failure.name !== "AbortError") {
          clearImage(); rows.clear(); details.clear(); before=null; hasOlder=false; error=failure.message || "Browser evidence unavailable.";
          if ([401,403,404,409].includes(failure.status)) {rows.clear();details.clear();before=null;hasOlder=false;}
        }
      } finally {if (current(generation,expected)) {busy=false;emit();}}
    }
    async function select(session,ordinal=null) {
      sync(); if (!scope) return;
      selectedSession=session;selectedCapture=ordinal;clearImage();emit();
      const generation=version,expected=scope;
      try {await loadImage(generation,expected);} catch (failure) {if(current(generation,expected)){error=failure.message;clearImage();}}
      if(current(generation,expected))emit();
    }
    return {refresh,select,state,clearImage:()=>{clearImage();emit();},sync:()=>{sync();emit();},reset:()=>{reset();emit();}};
  }
  if (typeof module !== "undefined" && module.exports) module.exports={createController,MAX_IMAGE};
  if (typeof document === "undefined") return;
  const panel=document.getElementById("ai-browser-view"); if(!panel)return;
  const by=id=>document.getElementById(id), image=by("ai-browser-frame"), sessions=by("ai-browser-sessions"), captures=by("ai-browser-captures");
  const text=(id,value)=>{by(id).textContent=value||"";};
  const clock=ms=>Number.isFinite(ms)?new Date(ms).toLocaleString():"Time unavailable";
  function options(node,items,selected,label) {
    const signature=JSON.stringify([items,selected]);if(node.dataset.options===signature)return;
    node.dataset.options=signature;node.replaceChildren(...items.map(item=>{const option=document.createElement("option");option.value=String(item);option.textContent=label(item);option.selected=String(item)===String(selected);return option;}));
  }
  const browser=createController({
    context:()=>{const chat=typeof currentChat==="function"?currentChat():null;return connector?.native_desktop&&chat?.hostId&&(pairingKey||DeviceSession.active)?{chat:chat.hostId,host:connector.execution_host_id,auth:DeviceSession.active?'paired-device':pairingKey}:null;},
    getJson:async(path,body,signal)=>{
      const response=await desktopFetch(path,{method:body?"POST":"GET",headers:{Authorization:"Bearer "+pairingKey,"Content-Type":"application/json"},body:body?JSON.stringify(body):undefined,cache:"no-store",signal});
      const value=await response.json();if(!response.ok)throw Object.assign(new Error(value.error||"Browser evidence unavailable."),{status:response.status});return value;
    },
    getImage:async(path,signal)=>{
      const response=await desktopFetch(path,{headers:{Authorization:"Bearer "+pairingKey},cache:"no-store",signal});
      if(!response.ok)throw Object.assign(new Error("Retained capture is unavailable."),{status:response.status});
      if(Number(response.headers.get("Content-Length"))>MAX_IMAGE)throw new Error("Capture exceeds preview limits.");
      const bytes=await response.arrayBuffer();const header=new Uint8Array(bytes,0,Math.min(bytes.byteLength,8));
      if(bytes.byteLength>MAX_IMAGE||header.length!==8||![137,80,78,71,13,10,26,10].every((n,i)=>header[i]===n))throw new Error("Invalid retained PNG.");
      return {blob:new Blob([bytes],{type:"image/png"}),bytes:bytes.byteLength,sha256:response.headers.get("X-Local-AI-SHA256")};
    },
    makeUrl:blob=>URL.createObjectURL(blob),releaseUrl:url=>URL.revokeObjectURL(url),
    update:value=>{
      const row=value.current, capture=value.capture;
      options(sessions,value.sessions,row?.session_id,id=>value.labels[id]||("Session · "+id.slice(0,8)));sessions.disabled=value.busy||!value.sessions.length;sessions.title=row?.session_id||"";
      options(captures,value.captures.map(r=>r.ordinal),capture?.ordinal,id=>{const r=value.captures.find(r=>r.ordinal===id);return `${clock(r.observed_ms)} · ${r.tool}`;});captures.disabled=value.busy||!value.captures.length;
      by("ai-browser-refresh").disabled=value.busy||!value.available;
      by("ai-browser-older").hidden=!value.hasOlder;by("ai-browser-older").disabled=value.busy;
      text("ai-browser-title",row?.title||capture?.title||"Agent browser");text("ai-browser-url",row?.url||capture?.url||"");
      text("ai-browser-state",row?`${row.session_state==="recorded_closed"?"Session recorded closed":row.session_state==="recorded_error"?"Last browser action failed":"Session last recorded open"} · ${clock(row.observed_ms)}`:"");
      text("ai-browser-status",value.error||(!value.available?"Select a connected native chat.":!row?(value.busy?"Loading browser evidence…":`No browser receipt in ${value.loaded} loaded actions.`):capture?`Retained screenshot · ${clock(capture.observed_ms)} · updates when the agent records a new snapshot.`:"No screenshot was retained for this session."));
      text("ai-browser-capture-note","Recorded frames, not live video. Refresh reads saved evidence and does not control the browser.");
      if(value.image){if(image.getAttribute("src")!==value.image.url)image.src=value.image.url;image.hidden=false;image.alt=`Retained browser capture: ${capture?.title||row?.title||"page"}`;}
      else {image.hidden=true;image.removeAttribute("src");}
    }
  });
  by("ai-browser-refresh").addEventListener("click",()=>browser.refresh());
  by("ai-browser-older").addEventListener("click",()=>browser.refresh(true));
  sessions.addEventListener("change",()=>browser.select(sessions.value));
  captures.addEventListener("change",()=>browser.select(sessions.value,Number(captures.value)));
  document.addEventListener("desktop-chat-rendered",()=>{browser.sync();if(!panel.hidden)browser.refresh();});
  document.addEventListener("desktop-connector-changed",()=>{browser.reset();if(!panel.hidden)browser.refresh();});
  document.addEventListener("desktop-tab-changed",event=>{if(event.detail==="ai-browser-tab"){browser.clearImage();browser.refresh();}});
  window.addEventListener("pagehide",()=>browser.reset());
})(globalThis);
