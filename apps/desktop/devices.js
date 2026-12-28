"use strict";
// Settings-only owner controls. No discovery, model start or data transfer is
// triggered merely by mounting this panel or selecting a paired device.
window.DeviceManagement = (() => {
  let panel, state, listing, note, deviceList, transfers, poll, busy = false;
  const el = (tag, cls, text) => { const n=document.createElement(tag);if(cls)n.className=cls;if(text!==undefined)n.textContent=text;return n; };
  const icon = name => typeof PixelIcons !== "undefined" ? PixelIcons.create(name,{size:16}) : document.createTextNode("");
  function button(text, action, symbol) {const b=el("button","button quiet");b.type="button";if(symbol)b.append(icon(symbol));b.append(document.createTextNode(text));b.addEventListener("click",()=>run(action));return b;}
  const input = (value="", placeholder="") => {const n=el("input","devices-input");n.value=value;n.placeholder=placeholder;return n;};
  function field(label, control, hint) {const n=el("label","devices-field");n.append(el("span","",label),control);if(hint)n.append(el("small","muted",hint));return n;}
  function check(text, checked=false) {const row=el("label","devices-check"),box=document.createElement("input");box.type="checkbox";box.checked=checked;row.append(box,document.createTextNode(text));return {row,box};}
  const call = value => callConnector("/api/native/devices",value);
  function download(value,name) {const url=URL.createObjectURL(new Blob([JSON.stringify(value,null,2)],{type:"application/json"}));const a=document.createElement("a");a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
  async function readFile(file) {if(!file||file.size>1024*1024)throw new Error("Choose a pairing JSON file up to 1 MiB.");return JSON.parse(await file.text());}
  async function run(action) {if(busy)return;busy=true;panel?.setAttribute("aria-busy","true");try{await action();}catch(error){note.textContent=error.message;const body=document.querySelector('.devices-dialog[open] .devices-dialog-body');if(body){let warning=body.querySelector('.devices-error');if(!warning){warning=el('p','devices-error');warning.setAttribute('role','alert');body.append(warning);}warning.textContent=error.message;}}finally{busy=false;panel?.removeAttribute("aria-busy");}}
  function modal(title) {const d=el("dialog","devices-dialog"),head=el("header","devices-dialog-head"),body=el("div","devices-dialog-body"),foot=el("footer","devices-dialog-foot");head.append(el("h3","",title),button("Close",()=>d.close(),"close"));d.append(head,body,foot);document.body.append(d);d.addEventListener("close",()=>d.remove());d.showModal();return {dialog:d,body,foot};}
  function permissions(value={}) {const box=el("div","devices-permissions"),fields={};for(const [key,title,detail] of [
    ["remote_inference","Use this device’s model","Inference access does not grant tools or project control."],
    ["execution_control","Control work on this device","Send prompts, pause, resume and queue work here."],
    ["owner_manage","Manage selected data and settings","Project, chat and memory transfers; profile/settings controls. Pairing permissions always stay local."],
    ["software_updates","Receive software updates","This paired device can stage a Local AI backend and interface update."]]) {
    const entry=check(title,Boolean(value[key]));entry.row.append(el("small","muted",detail));box.append(entry.row);fields[key]=entry.box;
  }return {node:box,value:()=>Object.fromEntries(Object.entries(fields).filter(([key,box])=>key!=="software_updates"||box.checked).map(([k,v])=>[k,v.checked]))};}
  async function refresh() {
    if(!panel||DeviceSession.active)return;
    if(!connector){if(note)note.textContent="Pair this browser with the Local AI host to manage devices.";return;}
    state=await call();render();
    try {listing=await call({action:"transfers"});renderTransfers();}catch(error){transfers.textContent=error.message;}
    clearTimeout(poll);
    if(!panel.hidden && (listing?.transfers?.some(t=>t.state==="sending")||Object.values(state.software_updates||{}).some(job=>job.state==="sending")))poll=setTimeout(()=>refresh().catch(e=>note.textContent=e.message),2000);
  }
  function applySoftware(update,timing,rollback=false) {
    const webview=window.chrome?.webview;
    if(!webview)throw new Error("Open Local AI on this device to apply the staged update.");
    const id=crypto.randomUUID();
    note.textContent=timing==="WhenIdle"?"Waiting for active chats to become idle…":"Applying software at a saved turn boundary…";
    return new Promise((resolve,reject)=>{
      const listener=event=>{
        const reply=event.data;
        if(reply?.kind!=="local-ai-software-update"||reply.id!==id)return;
        webview.removeEventListener("message",listener);
        if(reply.error)reject(new Error(reply.error));
        else {note.textContent="Software updated. Reconnecting…";resolve();}
      };
      webview.addEventListener("message",listener);
      try{webview.postMessage({action:"apply-software",id,peer:update.peer_id,build:update.id,timing,rollback});}
      catch(error){webview.removeEventListener("message",listener);reject(error);}
    });
  }
  function render() {
    if(!state)return;
    const identity=panel.querySelector(".devices-identity");identity.replaceChildren();
    const detail=el("div");detail.append(el("strong","",state.identity.name),el("small","muted",`${state.identity.host_id} · independent projects, chats and memory`));
    identity.append(icon("screen"),detail,button("Address & sharing",addressDialog,"connection"));
    deviceList.replaceChildren();
    if(!state.devices.length)deviceList.append(el("p","muted devices-empty","No paired devices. Add your laptop or another desktop when you want to connect them."));
    for(const update of state.incoming_software||[]) {
      const item=el("article","devices-transfer");
      item.append(el("strong","",`Software update from ${update.peer_name}`),
        el("p","muted",`${update.state==="installed"?"Installed":"Staged"} · ${update.id.slice(0,12)} · ${Math.round(update.bytes/1024/1024)} MiB`));
      if(window.localAiNativeSoftwareUpdates&&window.chrome?.webview){
        if(update.state==="staged")item.append(button("Apply now",()=>applySoftware(update,"Now"),"check"),
          button("Apply when idle",()=>applySoftware(update,"WhenIdle"),"schedule"));
        if(update.can_rollback)item.append(button("Roll back",()=>applySoftware(update,"Now",true),"resume"));
      }
      deviceList.append(item);
    }
    for(const peer of state.devices) {
      const card=el("article","devices-peer"),head=el("header"),name=el("div");name.append(el("strong","",peer.name),el("small","muted",peer.endpoint||peer.host_id));
      head.append(icon("screen"),name,el("span","devices-state",peer.enabled?"Paired":"Disabled"));card.append(head);
      const text=el("p","muted",peer.incoming_paired?"This device grants access to the paired device below.":"This is an outgoing connection. It does not grant that device access here.");card.append(text);
      const granted=el("div","devices-grant-summary");for(const [key,name] of [["remote_inference","Model"],["execution_control","Work control"],["owner_manage","Manage"]]) {const t=el("span",peer.granted[key]?"on":"",name);t.title=`Access granted here: ${peer.granted[key]?"on":"off"}`;granted.append(t);}card.append(granted);
      const actions=el("footer");actions.append(button("Permissions",()=>editPeer(peer),"settings"));
      if(peer.outgoing_paired)actions.append(button("Check connection",async()=>{const result=await call({action:"probe",id:peer.id});note.textContent=`${peer.name} responded. Model: ${result.remote.permissions.remote_inference?"allowed":"off"}; work control: ${result.remote.permissions.execution_control?"allowed":"off"}; manage: ${result.remote.permissions.owner_manage?"allowed":"off"}.`;await refresh();},"connection"));
      if(peer.outgoing_paired&&(peer.available.execution_control||peer.available.owner_manage))actions.append(button("Open workspace",async()=>{const result=await call({action:"open_peer",id:peer.id});window.open(result.url,"_blank","noopener,noreferrer");},"office"));
      if(peer.enabled&&peer.outgoing_paired&&peer.available.software_updates){
        const job=state.software_updates?.[peer.id];
        const push=button(job?.state==="interrupted"?"Retry update":"Send software update",async()=>{
          await call({action:"stage_software",id:peer.id});
          await refresh();
        },"transfer");
        push.disabled=job?.state==="sending";
        actions.append(push);
        if(["sending","interrupted"].includes(job?.state)&&job.total){
          const meter=el("progress");meter.max=job.total;meter.value=job.bytes;
          meter.setAttribute("aria-label",`Software update to ${peer.name}`);
          card.append(meter);
        }
        if(job?.state==="staged"){
          card.append(el("p","muted",job.build?`Build ${job.build} staged on this device.`:"Software staged on this device."));
        }else if(job?.error){
          card.append(el("p","devices-error",job.error));
        }
      }
      actions.append(button(peer.enabled?"Disable":"Enable",async()=>{await call({action:"update",id:peer.id,enabled:!peer.enabled});await refresh();},"power"),button("Remove pairing",async()=>{await call({action:"remove",id:peer.id});note.textContent="Pairing removed. Projects, files and saved chats were retained.";await refresh();},"close"));card.append(actions);deviceList.append(card);
    }
  }
  function addressDialog() {
    const d=modal("This device’s address"),name=input(state.identity.name),endpoint=input(state.identity.endpoint||"","http://100.x.x.x:4391"),listen=input(state.identity.listen||"","100.x.x.x:4391");
    const enabled=check("Allow paired devices to connect to this host",Boolean(state.listener?.enabled));
    d.body.append(field("Device name",name),field("Reachable peer address",endpoint,"Use this device’s Tailscale or local-network address and port."),enabled.row,field("Listen on this device’s exact address",listen,"Only the selected interface opens. The normal owner service remains private."));
    d.foot.append(button("Save",async()=>{await call({action:"identity",name:name.value,endpoint:endpoint.value});await call({action:"listen",address:enabled.box.checked?listen.value:null});d.dialog.close();await refresh();},"check"));
  }
  function editPeer(peer) {
    const d=modal(`Access for ${peer.name}`),p=permissions(peer.granted);d.body.append(p.node,el("p","muted","These permissions apply only on this device. They do not automatically enable an agent or synchronize data."));
    d.foot.append(button("Save permissions",async()=>{await call({action:"update",id:peer.id,permissions:p.value()});d.dialog.close();await refresh();},"check"));
  }
  function pairDialog() {
    const d=modal("Pair another device"),id=input("","Its device ID"),name=input("","Laptop"),p=permissions();
    d.body.append(el("p","muted","Open Devices on the other host to get its device ID. This invitation grants only the permissions you choose here."),field("Other device ID",id),field("Name",name),p.node);
    d.foot.append(button("Create invitation",async()=>{const result=await call({action:"invite",peer_host_id:id.value,peer_name:name.value,permissions:p.value()});download(result.pair_package,"local-ai-device-invitation.json");d.dialog.close();note.textContent="Invitation downloaded. Import it on the named device. It contains that device’s private scoped credential.";await refresh();},"pair"));
  }
  function importPair() {const picker=document.createElement("input");picker.type="file";picker.accept="application/json,.json";picker.addEventListener("change",()=>run(async()=>{const packageValue=await readFile(picker.files?.[0]);await call({action:"import_pair",package:packageValue});note.textContent="Device paired. No model or data transfer was started.";await refresh();}));picker.click();}
  function renderTransfers() {
    transfers.replaceChildren();const rows=listing?.transfers||[];
    if(!rows.length){transfers.append(el("p","muted devices-empty","Nothing is being copied. Device data stays separate until you explicitly select a transfer."));return;}
    for(const transfer of rows) {
      const item=el("article","devices-transfer"),line=el("div");line.append(icon("transfer"),el("strong","",`${transfer.direction==="incoming"?"Incoming":"Outgoing"} · ${transfer.id.slice(0,8)}`),el("span","devices-state",transfer.state.replaceAll("_"," ")));item.append(line);
      if(transfer.result?.error)item.append(el("p","devices-error",transfer.result.error));
      const actions=el("footer");
      if(transfer.direction==="outgoing"&&!['cancelled','preparing','sending'].includes(transfer.state))actions.append(button(transfer.state==="interrupted"?"Resume copy":"Send / check",()=>sendDialog(transfer),"transfer"));
      if(transfer.direction==="outgoing"&&!['cancelled','sending','imported'].includes(transfer.state))actions.append(button("Cancel handoff",async()=>{await call({action:"cancel_handoff",id:transfer.id});await refresh();},"close"));
      if(transfer.direction==="incoming"&&['ready','imported_pending_memory'].includes(transfer.state))actions.append(button("Choose destination & import",()=>importDialog(transfer),"folder"));
      item.append(actions);transfers.append(item);
    }
  }
  function sendDialog(transfer) {
    const d=modal("Send selected copy"),select=document.createElement("select");
    for(const peer of state.devices.filter(p=>p.enabled&&p.outgoing_paired))select.add(new Option(peer.name,peer.id));
    d.body.append(field("Destination device",select),el("p","muted","The destination must grant Manage access. Files arrive in private staging; its owner chooses the final folder. Interrupted copies resume from retained bytes."));
    d.foot.append(button("Send",async()=>{if(!select.value)throw new Error("Pair a destination device first.");await call({action:"send_bundle",id:transfer.id,peer_id:select.value});d.dialog.close();note.textContent="Selected copy started. Transfers below show its progress.";await refresh();},"transfer"));
  }
  function importDialog(transfer) {
    const d=modal("Import on this device"),destination=input(transfer.result?.destination||"","Choose a new folder on this device"),unique=check("Create a unique subfolder instead of merging",!transfer.result?.destination),skip=check("Skip conflicting memories; keep the target versions",false);
    const pick=button("Choose folder",async()=>{destination.value=await pickNativeProjectFolder(destination.value)||destination.value;},"folder");
    d.body.append(field("Destination",destination),pick,unique.row,skip.row,el("p","muted","Existing folders are never silently merged. Imported chats remain paused until their model and device bindings are ready; copying never starts an agent."));
    d.foot.append(button("Import selected data",async()=>{const result=await call({action:"import_bundle",id:transfer.id,destination:destination.value,unique_folder:unique.box.checked,skip_conflicting_memory:skip.box.checked});if(result.memory_pending){destination.value=result.result.destination;unique.box.checked=false;let list=d.body.querySelector(".devices-memory-conflicts");if(!list){list=el("section","devices-memory-conflicts");d.body.append(list);}list.replaceChildren(el("p","devices-error",result.message));for(const conflict of result.memory_report.conflicts){const item=el("p","muted");item.textContent=`Source ${conflict.source_id}: ${conflict.source_text}. Target: ${conflict.target?.text||"retired source record"}.`;list.append(item);}list.append(button("Review in Memory settings",()=>{d.dialog.close();document.getElementById("settings-memory-tab")?.click();},"notebook"));note.textContent="Files and chats imported; selected memory conflicts await your choice.";await refresh();return;}note.textContent=result.memory_error||"Selected data imported. Check continuation readiness before resuming work.";if(!result.memory_error)d.dialog.close();await refresh();},"check"));
  }
  async function exportDialog() {
    const metadata=await callConnector("/api/native/owner"),projects=metadata.projects||[],chats=metadata.chats||[];
    const d=modal("Copy or hand off selected work"),project=document.createElement("select"),mode=document.createElement("select"),chatList=el("div","devices-selections"),memories=el("div","devices-selections");
    project.add(new Option("No project files",""));for(const p of projects.filter(p=>p.state==="active"))project.add(new Option(p.name,p.id));
    mode.add(new Option("Copy — imported chats are an archive","copy"));mode.add(new Option("Hand off — continue work on the destination","handoff"));
    const goals=check("Include selected chats’ durable goals and recovery evidence"),attachments=check("Include their uploaded attachments");
    function drawChats(){chatList.replaceChildren();for(const c of chats.filter(c=>c.state==="active"&&(!project.value||c.target?.project_id===project.value))){const row=check(c.name);row.box.dataset.chatId=c.id;chatList.append(row.row);}}
    project.addEventListener("change",drawChats);drawChats();
    const memoryKind=document.createElement("select");for(const [value,title] of [["personal","Personal facts"],["knowledge","Project knowledge"],["project","Project rules"],["core","Always-present rules"]])memoryKind.add(new Option(title,value));
    const loadMem=button("Choose memory records",async()=>{const value=await callConnector(`/api/library?kind=${encodeURIComponent(memoryKind.value)}&project=${encodeURIComponent(project.value||'General')}`);memories.replaceChildren();for(const saved of value.saved||[]){const row=check(saved.text);row.box.dataset.memoryId=saved.id;row.box.dataset.project=value.project;memories.append(row.row);}if(!memories.childElementCount)memories.append(el("p","muted","No records in this category."));},"notebook");
    d.body.append(field("Project files",project),field("Transfer type",mode),el("h4","","Chats"),chatList,goals.row,attachments.row,el("h4","","Optional memory"),memoryKind,loadMem,memories,el("p","muted","Only your selection is copied. Selected chats pause at a settled boundary first. Unity caches and generated dependencies are excluded; original source files stay on this device."));
    let pending;
    d.foot.append(button("Prepare selected copy",async()=>{const selected={project_id:project.value||null,chat_ids:[...chatList.querySelectorAll('input:checked')].map(n=>n.dataset.chatId),goals:goals.box.checked,attachments:attachments.box.checked,memory:[...memories.querySelectorAll('input:checked')].map(n=>({id:n.dataset.memoryId,project:n.dataset.project}))};
      pending??=crypto.randomUUID();const result=await call({action:"export_bundle",id:pending,mode:mode.value,selection:selected});
      if(result.state==="pausing"){note.textContent="Selected chats are pausing. Click Prepare selected copy again once they reach a settled boundary.";return;}
      d.dialog.close();note.textContent="Selected copy prepared. Choose Send below to transfer it.";await refresh();},"export"));
  }
  function mount(target) {
    if(DeviceSession.active){target.hidden=true;return;}
    if(panel===target)return;panel=target;panel.classList.add("devices-panel");panel.replaceChildren();
    const heading=el("header","devices-heading"),text=el("div");text.append(el("h2","","Devices"),el("p","muted","Pair only when needed. Each host keeps its own projects, chats and memory."));heading.append(icon("pair"),text,button("Refresh",refresh,"resume"));
    note=el("p","devices-note","Loading this device…");note.setAttribute("role","status");const identity=el("section","devices-identity");deviceList=el("div","devices-list");transfers=el("div","devices-transfers");
    const tools=el("div","devices-toolbar");tools.append(button("Pair device",pairDialog,"pair"),button("Import invitation",importPair,"file"),button("Download device identity",()=>download(state.identity,"local-ai-device-identity.json"),"export"),button("Copy / hand off",exportDialog,"transfer"));
    panel.append(heading,note,identity,tools,deviceList,el("h3","devices-subtitle","Selected transfers"),transfers);
    new MutationObserver(()=>{if(!panel.hidden)run(refresh);else clearTimeout(poll);}).observe(panel,{attributes:true,attributeFilter:["hidden"]});
    if(!panel.hidden)run(refresh);
  }
  return Object.freeze({mount,refresh:()=>run(refresh)});
})();
