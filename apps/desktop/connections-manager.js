"use strict";
// Connection metadata only; credentials are sent once to the owner backend.
let connectionInventory = null;
let connectionsBusy = false;
let connectionsRefresh = null;
const connectionPanel = byId("settings-connector-panel");
const localGroups = [...connectionPanel.children].filter(n => n.classList.contains("settings-group"));
const management = document.createElement("section");management.className="connections-management";
const keysPanel=document.createElement("section");keysPanel.className="connections-management";keysPanel.hidden=true;
const localPanel=document.createElement("section");localPanel.hidden=true;localGroups.forEach(n=>localPanel.append(n));
const modelSetup=localGroups.find(n=>n.querySelector('#profile-form'));
const expandedConnections=new Map();
const expandedHistories=new Set();
function element(tag, cls, text) { const n=document.createElement(tag);if(cls)n.className=cls;if(text!==undefined)n.textContent=text;return n; }
function control(text, action, primary=false) {const n=element("button","button "+(primary?"primary":"quiet"),text);n.type="button";n.addEventListener("click",()=>{Promise.resolve().then(action).catch(e=>{notice.textContent=e.message;});});return n;}
function pixel(kind) {const paths={scan:"M2 1h4v2H3v3H1V2h1zM10 1h4v1h1v4h-2V3h-3zM1 10h2v3h3v2H2v-1H1zM13 10h2v4h-1v1h-4v-2h3zM5 5h6v6H5z",plus:"M7 2h2v5h5v2H9v5H7V9H2V7h5z",key:"M2 2h6v1h2v5H8v2H6v4H4v2H1v-3h2v-2h2V9H2V8H1V3h1zM3 4v3h4V4z",host:"M1 2h14v10H9v2h3v1H4v-1h3v-2H1zM3 4v6h10V4z",api:"M3 3h2v2H3v6h2v2H3v-1H1V4h2zM11 3h2v1h2v8h-2v1h-2v-2h2V5h-2zM8 4h2L7 12H5z"};
 const svg=document.createElementNS("http://www.w3.org/2000/svg","svg");svg.setAttribute("viewBox","0 0 16 16");svg.setAttribute("width","16");svg.setAttribute("height","16");svg.setAttribute("aria-hidden","true");svg.setAttribute("shape-rendering","crispEdges");const path=document.createElementNS(svg.namespaceURI,"path");path.setAttribute("d",paths[kind]||paths.host);path.setAttribute("fill","currentColor");path.setAttribute("fill-rule","evenodd");svg.append(path);return svg;}
const toolbar=element("div","connections-toolbar");const notice=element("p","muted connection-notice","Discover your devices or add a connection.");notice.setAttribute("role","status");
const scanConnections=control("Scan connections",()=>performConnection({action:"discover"}));scanConnections.prepend(pixel("scan"));
const addConnection=control("Add connection",()=>editConnection(),true);addConnection.prepend(pixel("plus"));toolbar.append(scanConnections,addConnection);
const tabs=element("nav","connection-tabs");tabs.setAttribute("aria-label","Connector settings");
for(const [label,panel] of [["Connections",management],["SSH keys",keysPanel],["Pairing & access",localPanel]]) {
 if(DeviceSession.active&&label!=="Connections")continue;
 const b=control(label,()=>{for(const n of [management,keysPanel,localPanel])n.hidden=n!==panel;for(const t of tabs.children)t.setAttribute("aria-pressed",String(t===b));});b.setAttribute("aria-pressed",String(panel===management));tabs.append(b);
}
const connectionList=element("div","connections-list");management.append(toolbar,notice,connectionList);
connectionPanel.append(tabs,management,keysPanel,localPanel);
const keyToolbar=element("div","connections-toolbar");const keyNote=element("p","muted","Private keys stay encrypted on this PC. Removing a key here does not revoke it at your provider.");
keyToolbar.append(control("Create key",()=>editKey("create"),true),control("Import key",()=>editKey("import")));keysPanel.append(keyToolbar,keyNote);
const keyList=element("div","connections-list");keysPanel.append(keyList);
const dialog=document.createElement("dialog");dialog.className="connection-dialog";dialog.setAttribute("aria-labelledby","connection-dialog-title");document.body.append(dialog);
function closeConnectionDialog(){dialog.close();dialog.replaceChildren();}
dialog.addEventListener("cancel",()=>dialog.replaceChildren());
function field(form,label,name,type="text",value="",required=true) {const wrap=element("label","connection-field",label);const input=element("input");input.name=name;input.type=type;input.value=value;input.required=required;input.autocomplete="off";wrap.append(input);form.append(wrap);return input;}
function picker(form,label,name,options,value) {const wrap=element("label","connection-field",label);const select=element("select");select.name=name;select.setAttribute("aria-label",label);for(const [id,title] of options)select.add(new Option(title,id));if(options.some(([id])=>String(id)===String(value)))select.value=value;wrap.append(select);form.append(wrap);return select;}
function dialogForm(title){dialog.replaceChildren();const form=element("form","connection-editor");const head=element("div","dialog-heading");const h=element("h2",null,title);h.id="connection-dialog-title";head.append(h,control("×",closeConnectionDialog));form.append(head);dialog.append(form);return form;}
function useConnectionInNewChat(connection) {
 const available=connector?.native_desktop
  ? (connector.native_agents||[]).filter(agent=>agent.configured===true&&agent.connection_id===connection.id)
  : [];
 const start=agent=>{
  createChat(state.project);const chat=currentChat();
  chat.connectionId=connection.id;chat.connectionName=connection.name;
  if(agent){chat.agentId=agent.id;state.defaultAgentId=agent.id;}
  state.defaultConnectionId=connection.id;saveState();
  document.dispatchEvent(new CustomEvent("desktop-chat-changed",{detail:chat}));
 };
 if(!connector?.native_desktop){start(null);return;}
 // Older native rosters expose only their one selected default.
 if(!available.length && !connector.native_agents?.length && connector.native_chat_ready===true && connector.native_connection_id===connection.id && connector.native_default_agent_id){
  available.push({id:connector.native_default_agent_id,connection_id:connection.id});
 }
 if(!available.length)throw new Error("This connection has no configured native agent. Configure and verify a slot first.");
 const preferred=available.find(agent=>agent.id===(state.defaultAgentId||connector.native_default_agent_id));
 if(preferred||available.length===1){start(preferred||available[0]);return;}
 const f=dialogForm("Choose an agent for "+connection.name);
 const selected=picker(f,"Agent","agent",available.map(agent=>[agent.id,agent.id]),available[0].id);
 f.append(control("Use in new chat",()=>{const agent=available.find(agent=>agent.id===selected.value);if(!agent)throw new Error("Choose a configured agent.");start(agent);closeConnectionDialog();},true),control("Cancel",closeConnectionDialog));
 dialog.showModal();
}
async function refreshConnections(fresh=false){
 if(!connector||connectionsBusy)return;
 if(connectionsRefresh){await connectionsRefresh;if(fresh===true)return refreshConnections();return;}
 connectionsRefresh=(async()=>{try{connectionInventory=await callConnector("/api/connections");await refreshNativeModelSettingsForAdmission(connectionInventory);renderConnections();drawConnectionChoice();}catch(e){notice.textContent=e.message;}})();
 try{await connectionsRefresh;}finally{connectionsRefresh=null;}
}
async function performConnection(request){if(connectionsBusy)throw Error('A connection action is still finishing.');connectionsBusy=true;notice.textContent="Working…";try{const result=await callConnector("/api/connections",request);if(result.probe){showProbe(result.probe);notice.textContent="Connection inspected. No inference started.";}else notice.textContent=result.message||"Saved.";connectionsBusy=false;await refreshConnections(true);return result;}catch(e){notice.textContent=e.message;throw e;}finally{connectionsBusy=false;}}
function showProbe(data){const form=dialogForm("Connection details");const pre=element("pre","connection-probe",JSON.stringify(data,null,2));form.append(pre,control("Close",closeConnectionDialog));dialog.showModal();}
function setupDuration(milliseconds){
 const seconds=Math.max(0,Math.floor(milliseconds/1000));
 return seconds<60?`${seconds}s` : seconds<3600?`${Math.floor(seconds/60)}m ${seconds%60}s` : `${Math.floor(seconds/3600)}h ${Math.floor(seconds%3600/60)}m`;
}
function appendSetupProgress(panel,job){
 const phase=job.phase,detail=job.detail||{},now=Date.now();
 const active=!['ready','failed','cancelled'].includes(phase)&&!detail.needs_reconciliation;
 const labels={queued:'Waiting to set up',connecting:'Connecting',inspecting:'Inspecting hardware',preparing:'Preparing setup',installing:'Installing model and runtime',starting:'Starting model',verifying:'Verifying setup',ready:'Setup saved',failed:'Setup failed',cancelled:'Setup cancelled'};
 const heading=element('strong','connection-job-heading',detail.needs_reconciliation?'Needs attention':labels[phase]||phase);
 panel.append(heading);
 const total=Number(detail.download_total_bytes),done=Number(detail.download_bytes);
 if(Number.isFinite(total)&&total>0&&Number.isFinite(done)&&done>=0){
  const bounded=Math.min(done,total),percent=Math.floor(bounded/total*100);
  const bar=element('progress');bar.max=total;bar.value=bounded;bar.setAttribute('aria-label','Model download');
  panel.append(bar,element('p','muted',`${(bounded/1073741824).toFixed(2)} / ${(total/1073741824).toFixed(2)} GiB downloaded · ${percent}%`));
 }else if(active){
  const bar=element('span','connection-setup-loading');bar.setAttribute('role','progressbar');bar.setAttribute('aria-label',labels[phase]||'Setup in progress');
  panel.append(bar);
  if(Number.isFinite(done)&&done>=0)panel.append(element('p','muted',`${(done/1073741824).toFixed(2)} GiB downloaded · total unavailable`));
 }
 const message=detail.message||detail.error;
 if(message)panel.append(element('p','muted',message));
 if(active){
  if(Number.isFinite(job.updated_ms)&&job.updated_ms>0)panel.append(element('p','muted connection-job-timing',`Last update ${setupDuration(now-job.updated_ms)} ago`));
 }
}
function renderSetupProblems(){
 const problems=Array.isArray(connectionInventory?.setup_errors)?connectionInventory.setup_errors:[];
 if(!problems.length)return;
 const panel=element('details','connection-history');
 const summary=element('summary');summary.append(pixel('host'),element('span',null,`${problems.length} setup ${problems.length===1?'profile needs':'profiles need'} attention`));panel.append(summary);
 for(const problem of problems){
  const source=String(problem.source||'Saved setup');
  const label=source.split(/[\\/]/).filter(Boolean).slice(-2).join(' / ');
  const row=element('p','form-error',`${label}: ${String(problem.error||'Setup metadata is unavailable')}`);row.title=source;panel.append(row);
 }
 connectionList.append(panel);
}
function renderConnections(){
 if(connectionList.querySelector('.connection-menu[open]')||(connectionList.contains(document.activeElement)&&/^(INPUT|SELECT|TEXTAREA)$/.test(document.activeElement.tagName)))return;
 // Move the single live form, preserving edits and event handlers across status polls.
 if(modelSetup)modelSetup.remove();
 connectionList.replaceChildren();keyList.replaceChildren();const managerRows=[...(connectionInventory?.managers?.agents||[]),...(window.AgentSlots?.managers||[])];const managers={agents:managerRows,state:managerRows.length?(managerRows.some(a=>a.state==='online')?'online':managerRows.some(a=>a.state==='configured')?'configured':'offline'):'none_configured'};
 renderSetupProblems();
 if(managers?.state!=="none_configured"&&managers){connectionList.append(element("p","connection-managers",`Managers ${managers.state}: ${managers.agents.map(a=>a.peer_id||a.name).join(", ")}`));}
 const rows=[...(connectionInventory?.connections||[])].sort((a,b)=>Number(b.kind==='local')-Number(a.kind==='local')||Number(b.status==='working')-Number(a.status==='working'));
 const pods=rows.filter(c=>c.kind==='ssh');
 const currentPod=pods.find(c=>c.status==='working')||[...pods].sort((a,b)=>(b.job?.updated_ms||0)-(a.job?.updated_ms||0))[0];
 const savedHosts=element('details','connection-history');const savedHostRows=[];
 savedHosts.open=expandedHistories.has('saved-hosts');savedHosts.addEventListener('toggle',()=>{if(savedHosts.open)expandedHistories.add('saved-hosts');else expandedHistories.delete('saved-hosts');});
 if(!rows.length)connectionList.append(element("p","muted","No connections saved. Scan this PC or add a pod/API connection."));
 for(const c of rows){const card=element("article","connection-card");card.dataset.connection=c.id;
  const info=element("div","connection-identity");info.append(pixel(c.kind==="api"?"api":"host"));const text=element("div");text.append(element("strong",null,c.name),element("small","muted",c.kind==="ssh"?`${c.configuration.user}@${c.configuration.host}:${c.configuration.port}`:c.kind==="api"?c.configuration.base_url:c.kind==="device"?`Paired device · ${c.configuration.source_agent_id}`:"Local device"));info.append(text);
  const savedProfile=c.configuration?.profile;
  const modelLabel=c.model==='Choose a profile'&&savedProfile?`Selected: ${(connectionInventory?.profiles||[]).find(p=>p.id===savedProfile)?.name||savedProfile}`:c.model;
  const model=element("span","connection-model",c.kind==="api"?modelLabel+" · inference adapter pending":modelLabel);const status=element("span","connection-status",c.status);status.dataset.status=c.status;
  const role=element("select");role.setAttribute("aria-label","Default role for "+c.name);for(const [id,name] of [["unassigned","Unassigned"],["manager","Manager"],["worker","Worker"]])role.add(new Option(name,id));role.value=c.role;role.addEventListener("change",async()=>{role.disabled=true;try{await performConnection({action:"role",id:c.id,role:role.value});}catch{}finally{role.disabled=false;}});
  const actions=element("details","connection-menu");actions.append(element("summary",null,"•••"));const menu=element("div","connection-menu-actions");
  menu.append(control("Inspect",()=>{actions.open=false;performConnection({action:"probe",id:c.id}).catch(()=>{});}));
  const use=control("Use in new chat",()=>{actions.open=false;useConnectionInNewChat(c);});
  use.disabled=!c.can_chat;use.title=c.kind==="api"?"API inference adapter is pending":!c.can_chat?"Set up and verify this connection first":"Start a chat on this connection";menu.append(use);
  if(c.kind==="ssh"||c.kind==="device"||(connector?.native_desktop&&c.kind==="local"&&c.setup_available))menu.append(control(c.kind==="device"?"Connect model":"Set up / verify",()=>{actions.open=false;performConnection({action:"setup",id:c.id}).catch(()=>{});}));
  if((c.kind!=="local"||connector?.native_desktop)&&!(DeviceSession.active&&c.kind==="device"))menu.append(control("Edit",()=>{actions.open=false;editConnection(c);}));
  if(c.kind!=="local"||connector?.native_desktop)menu.append(control("Remove connection",()=>{
   actions.open=false;const f=dialogForm("Remove connection and its agents?");
   const error=element("p","form-error");error.setAttribute('role','alert');
   const remove=control("Remove connection",async()=>{remove.disabled=true;error.textContent='';try{await performConnection({action:"remove",id:c.id});closeConnectionDialog();}catch(e){error.textContent=e.message;}finally{remove.disabled=false;}},true);
   f.append(element("p","muted","Stops its tasks, cancels setup, and removes this connection and its agent slots. Saved chats, project files and SSH keys are preserved. Remote cleanup is reported separately if the pod is offline."),error,control("Cancel",closeConnectionDialog),remove);dialog.showModal();
  }));actions.append(menu);
  const isExpanded=expandedConnections.has(c.id)?expandedConnections.get(c.id):c.kind==="local"||Boolean(c.job&&!['ready','cancelled'].includes(c.job.phase));
  const expand=control(isExpanded?"⌃":"⌄",()=>{expandedConnections.set(c.id,!isExpanded);renderConnections();if(c.kind==='local'&&!isExpanded&&connector&&profileForm.hidden)scanHardware();});
  expand.className="button quiet connection-expand";expand.setAttribute('aria-label',(isExpanded?'Collapse ':'Expand ')+c.name);expand.setAttribute('aria-expanded',String(isExpanded));
  const body=element('div','connection-body');body.id='connection-body-'+c.id;body.hidden=!isExpanded;expand.setAttribute('aria-controls',body.id);
  card.append(info,model,status,role,actions,expand,body);
  if(c.kind==='ssh'&&c.id!==currentPod?.id&&c.status!=='working'){savedHosts.append(card);savedHostRows.push(c);}else connectionList.append(card);
  if(c.removal&&c.removal.phase!=='complete')body.append(element('p','muted',c.removal.message));
  if(c.kind==='local'&&modelSetup){body.append(modelSetup);if(isExpanded&&connector&&profileForm.hidden&&!scan)scanHardware();}
  if(window.AgentSlots)window.AgentSlots.mount(c,body);
  if(c.kind!=='local')body.append(element('p','muted',c.kind==='ssh'?'Chats keep their saved model profile. Use the menu to inspect or verify this host.':c.kind==='device'?'The paired device provides inference; projects, tools and memory stay on this device. Use Set up to add its selected model.':'API credentials are saved locally; the inference adapter is pending.'));
  if(c.agents?.length){
   const agents=element('div','connection-agents');
   const history=element('details','connection-history');history.open=expandedHistories.has(c.id);history.addEventListener('toggle',()=>{if(history.open)expandedHistories.add(c.id);else expandedHistories.delete(c.id);});
   const past=c.agents.filter(a=>!a.active);history.append(element('summary',null,`Recent sessions (${past.length})`));
   for(const a of c.agents){const row=element("div","connection-agent-row");row.append(element("span",null,`${a.peer_id||"Chat"} · ${a.name} · ${a.state||a.phase}`));if(a.peer_id&&a.active){const select=element("select");select.setAttribute("aria-label","Role for "+a.peer_id);for(const [id,title] of [["unassigned","Unassigned"],["worker","Worker"],["manager","Manager"]])select.add(new Option(title,id));select.value=a.role;select.addEventListener("change",async()=>{select.disabled=true;try{await performConnection({action:"peer_role",chat_id:a.chat_id,role:select.value});}catch{}finally{select.disabled=false;}});row.append(select);}
    if(!a.active)row.append(control('Hide session',()=>performConnection({action:'hide_session',chat_id:a.chat_id})));
    (a.active?agents:history).append(row);
   }
   if(past.length)agents.append(history);body.append(agents);
  }
  if(c.job){const job=element("div","connection-job");const phase=c.job.phase;appendSetupProgress(job,c.job);
   if(c.job.shared_connection_name)job.append(element('p','muted','Reusing setup for '+c.job.shared_connection_name+'.'));
   if(c.job.cleanup?.status==='pending')job.append(element('p','muted','Cancelled locally. Remote cleanup could not be confirmed.'));
   if(!["ready","failed","cancelled"].includes(phase))job.append(control("Cancel setup",()=>performConnection({action:"cancel_setup",id:c.job.id}).catch(()=>{})));
   if(c.job.detail?.needs_reconciliation||["failed","cancelled"].includes(phase))job.append(control("Retry / resume setup",()=>performConnection({action:"resume_setup",id:c.id}).catch(()=>{})));
   const details=element("details");details.append(element("summary",null,"Setup evidence"),element("pre","connection-probe",JSON.stringify(c.job.detail||{},null,2)));job.append(details);body.append(job);
  }
 }
 if(savedHostRows.length){savedHosts.prepend(element('summary',null,`Other saved pod connections (${savedHostRows.length})`));connectionList.append(savedHosts);}
 if(modelSetup&&!connectionList.contains(modelSetup))localPanel.append(modelSetup);
 for(const key of connectionInventory?.keys||[]){const card=element("article","key-card");const info=element("div");info.append(element("strong",null,key.name),element("small","muted",key.fingerprint));const copy=control("Copy public key",async()=>{try{await navigator.clipboard.writeText(key.public_key);copy.textContent="Copied";}catch{const f=dialogForm("Public SSH key");f.append(element("pre","connection-probe",key.public_key));dialog.showModal();}});
  card.append(pixel("key"),info,copy,control("Remove",()=>{const f=dialogForm("Remove saved key?");f.append(element("p","muted","The encrypted copy/reference on this PC will be removed. Your original imported file and provider keys are preserved."),control("Remove",async()=>{try{await callConnector("/api/connection-keys",{action:"remove",id:key.id});closeConnectionDialog();await refreshConnections();}catch(e){notice.textContent=e.message;}},true));dialog.showModal();}));keyList.append(card);
 }
}
function editConnection(existing=null,draftValues=null){const form=dialogForm(existing?"Edit connection":"Add connection");const connectionId=existing?.id||"connection-"+crypto.randomUUID();const cfg=draftValues?.configuration||existing?.configuration||{};
 const name=field(form,"Connection name","name","text",draftValues?.name||existing?.name||"");
 const kind=picker(form,"Connection type","kind",[["ssh","SSH pod"],...(!DeviceSession.active?[["device","Paired device · use its model"]]:[]),["api","API credentials · adapter pending"],["local","This PC"]],draftValues?.kind||existing?.kind||"ssh");kind.disabled=!!existing;
 const role=picker(form,"Default role","role",[["unassigned","Unassigned"],["manager","Manager"],["worker","Worker"]],draftValues?.role||existing?.role);
 const pod=element("fieldset","connection-fields");pod.append(element("legend",null,"Pod connection"));form.append(pod);
 const ssh=field(pod,"SSH command","ssh","text",draftValues?.sshCommand||(cfg.host?`ssh ${cfg.user}@${cfg.host} -p ${cfg.port}`:""));
 const key=picker(pod,"SSH key","key",(connectionInventory?.keys||[]).map(k=>[k.id,k.name]),cfg.key_id);
 if(!DeviceSession.active)pod.append(control("Create SSH key",()=>{
  const draft={name:name.value,kind:kind.value,role:role.value,configuration:{...cfg,key_id:key.value,profile:profile.value,gpu:gpu.value,user:"root"}};
  draft.sshCommand=ssh.value;
  editKey("create",created=>{draft.configuration.key_id=created.key.id;editConnection(existing,draft);});
 }));
 const gpu=picker(pod,"GPU","gpu",[[String(cfg.gpu||"0"),"GPU "+(cfg.gpu||"0")+" · scan to identify"]],String(cfg.gpu||"0"));
 const hardware=element("p","muted");
 const inspect=control("Scan pod hardware",async()=>{inspect.disabled=true;hardware.textContent="Connecting and inspecting…";try{
  const result=await callConnector("/api/connections",{action:"inspect_draft",id:connectionId,ssh_command:ssh.value,key_id:key.value});
  const options=result.probe.gpus.split("\n").filter(Boolean).map(line=>line.split(",").map(v=>v.trim()));
  const selected=gpu.value;gpu.replaceChildren();for(const row of options)gpu.add(new Option(`${row[1]} · ${row[3]} MiB · GPU ${row[0]}`,row[0]));if(options.some(row=>row[0]===selected))gpu.value=selected;
  hardware.textContent=`${result.probe.ram_mib.MemTotal.toLocaleString()} MiB RAM · ${result.probe.disk_free_gib} GiB free storage`;
  if(!options.length)hardware.textContent=result.probe.gpu_probe_error||"No NVIDIA GPU found";
 }catch(e){hardware.textContent=e.message;}finally{inspect.disabled=false;}});inspect.prepend(pixel("scan"));pod.append(inspect,hardware);
 const profile=picker(pod,"Model profile","profile",(connectionInventory?.profiles||[]).filter(p=>p.kind==="ssh").map(p=>[p.id,p.name]),cfg.profile);
 const api=element("fieldset","connection-fields");api.append(element("legend",null,"API connection"));form.append(api);
 const base=field(api,"API base URL","base","url",cfg.base_url||"https://api.openai.com/v1");const model=field(api,"Model ID","model","text",cfg.model||"");
 const context=field(api,"Model context window (tokens)","context","number",cfg.context_tokens||"");context.min="4096";context.max="2097152";
 const apiKey=field(api,existing?"Replace API key (leave empty to keep)":"API key","api-key","password","",!existing);
 api.append(element("p","muted","Encrypted for your Windows account. API usage is billed by your provider. Saving or inspecting does not start inference. Provider KV/cache controls differ from local GPU profiles."));
 const paired=element("fieldset","connection-fields");paired.append(element("legend",null,"Paired model device"));form.append(paired);
 const peer=picker(paired,"Device","peer-id",[],cfg.peer_id);
 const sourceAgent=picker(paired,"Source model slot","source-agent",cfg.source_agent_id?[[cfg.source_agent_id,cfg.source_agent_id]]:[],cfg.source_agent_id);
 const peerNote=element("p","muted","Pair devices in Settings → Devices and grant model access first. Setup uses this device's complete tools and independent project data.");paired.append(peerNote);
 let peerLoaded=false;
 async function pairedModels(){sourceAgent.disabled=true;peerNote.textContent="Reading available model slots…";try{const result=await callConnector("/api/native/devices",{action:"model_catalog",peer_id:peer.value});const selected=sourceAgent.value||cfg.source_agent_id;sourceAgent.replaceChildren();for(const model of result.models||[])sourceAgent.add(new Option(`${model.agent_id} · ${model.model.profile_id} · ${Math.round(model.model.context_tokens/1024)}K`,model.agent_id));if([...sourceAgent.options].some(option=>option.value===selected))sourceAgent.value=selected;peerNote.textContent=sourceAgent.options.length?"Model remains on its source device; all tools and workspace data stay here.":(result.unavailable?.[0]?.reason||"No enabled source model slots are available. Enable one on that device first.");}catch(e){peerNote.textContent=e.message;}finally{sourceAgent.disabled=false;}}
 async function pairedDevices(){if(peerLoaded)return;peerLoaded=true;try{const result=await callConnector("/api/native/devices");peer.replaceChildren();for(const device of result.devices||[])if(device.enabled&&device.outgoing_paired&&device.available?.remote_inference)peer.add(new Option(device.name,device.id));if([...peer.options].some(option=>option.value===cfg.peer_id))peer.value=cfg.peer_id;if(peer.value)await pairedModels();else peerNote.textContent="No paired device has granted model access. Pair and grant it in Settings → Devices.";}catch(e){peerLoaded=false;peerNote.textContent=e.message;}}
 peer.addEventListener("change",pairedModels);
 const local=element("fieldset","connection-fields");local.append(element("legend",null,"Local model"));form.append(local);
 const localChoices=connectionInventory?.local_model_choices||[];
 const localMatch=localChoices.find(c=>["profile","distro","device_identity","windows_gpu_id","gpu"].every(k=>c.configuration[k]===cfg[k]));
 const localChoice=picker(local,"Model and device","local-model",localChoices.map(c=>[c.id,`${c.name} · ${c.device_name} · ${c.configuration.distro}`]),localMatch?.id);
 local.append(element("p","muted",localChoices.length?"Uses the registered model host and device. Saving does not load the model.":"No local model-host setup profile is registered yet. Refresh after its setup catalog is connected."));
 form.append(element("p","muted","Any connection can be a manager or worker. Roles are defaults for new agents; changing a role does not start a team or interrupt running chats."));
 const error=element("p","form-error");error.setAttribute("role","alert");form.append(error);
 const save=element("button","button primary","Save connection");save.type="submit";form.append(save);
 function visibility(){pod.hidden=kind.value!=="ssh";api.hidden=kind.value!=="api";local.hidden=kind.value!=="local";paired.hidden=kind.value!=="device";peer.required=sourceAgent.required=!paired.hidden;if(!paired.hidden)pairedDevices();localChoice.required=!local.hidden;for(const n of pod.querySelectorAll("input,select"))n.required=!pod.hidden;for(const n of api.querySelectorAll("input"))n.required=!api.hidden&&(n!==apiKey||!existing);}
 kind.addEventListener("change",visibility);visibility();
 form.addEventListener("submit",async e=>{e.preventDefault();save.disabled=true;error.textContent="";const id=connectionId;try{const chosenLocal=localChoices.find(c=>c.id===localChoice.value);if(kind.value==="device"&&(!peer.value||!sourceAgent.value))throw Error("Select a paired device and an available model slot.");if(kind.value==="local"&&!chosenLocal)throw Error("Select a registered local model and device.");await performConnection({action:"save",ssh_command:ssh.value,api_key:kind.value==="api"?apiKey.value:"",connection:{id,name:name.value,kind:kind.value,role:role.value,configuration:kind.value==="device"?{peer_id:peer.value,source_agent_id:sourceAgent.value}:kind.value==="ssh"?{...cfg,key_id:key.value,profile:profile.value,gpu:gpu.value}:kind.value==="api"?{...cfg,base_url:base.value,model:model.value,context_tokens:Number(context.value)}:{...cfg,...chosenLocal.configuration}}});closeConnectionDialog();}catch(e){error.textContent=e.message;}finally{save.disabled=false;}});dialog.showModal();}
function editKey(action,onSaved=null){const form=dialogForm(action==="create"?"Create SSH key":"Import SSH key");const name=field(form,"Key name","key-name");const input=field(form,"Private key file","key-file","file","",false);input.hidden=action!=="import";input.parentElement.hidden=input.hidden;input.accept=".pem,.key,*";
 const error=element("p","form-error");error.setAttribute("role","alert");const save=element("button","button primary",action==="create"?"Generate Ed25519 key":"Import encrypted copy");save.type="submit";
 form.append(element("p","muted","Private keys remain on your PC. Copy the public key to your rental provider before connecting."),error,save);
 form.addEventListener("submit",async e=>{e.preventDefault();save.disabled=true;try{const data={action,name:name.value};if(action==="import"){const file=input.files[0];if(!file||file.size>32000)throw Error("Choose an Ed25519 key file smaller than 32 KB.");data.private_key=await file.text();}const created=await callConnector("/api/connection-keys",data);closeConnectionDialog();await refreshConnections();if(onSaved)onSaved(created);}catch(e){error.textContent=e.message;}finally{save.disabled=false;}});dialog.showModal();}
document.addEventListener("desktop-tab-changed",e=>{if(e.detail==="settings-connector-tab")refreshConnections();});
document.addEventListener("desktop-connector-changed",refreshConnections);
setInterval(()=>{if(!connectionPanel.hidden&&!document.hidden)refreshConnections();},5000);

// The target is visible beside the composer. Existing chats retain their binding.
const connectionChoice=element("div","chat-connection-choice");
const workHostLabel=element("label",null,"Work on");
workHostLabel.htmlFor="chat-work-host";
const workHostButton=control("This PC",()=>openWorkHostChooser());
workHostButton.id="chat-work-host";
workHostButton.setAttribute("aria-label","Choose work host");
workHostLabel.hidden=true;workHostButton.hidden=true;
connectionChoice.append(workHostLabel,workHostButton);
async function openWorkHostChooser(){
 const form=dialogForm("Work on");
 const status=element("p","muted","Loading paired workspaces…");
 status.setAttribute("role","status");
 form.append(status);
 dialog.showModal();
 try{
  const {devices=[]}=await callConnector("/api/native/devices");
  if(!dialog.open||!form.isConnected)return;
  const peers=devices.filter(peer=>peer.enabled&&peer.outgoing_paired&&
    (peer.available.execution_control||peer.available.owner_manage));
  if(!peers.length){
   status.textContent="Pair a device with work access in Settings → Devices.";
   return;
  }
  status.textContent="Open a workspace to choose a project, chat, and model there.";
  const target=picker(form,"Paired workspace","work-host",peers.map(peer=>[peer.id,peer.name]));
  const link=element("a","button quiet","Open workspace");
  link.target="_blank";link.rel="noopener noreferrer";
  async function prepare(){
   link.removeAttribute("href");link.hidden=true;
   const id=target.value;
   try{
    const opened=await callConnector("/api/native/devices",{action:"open_peer",id});
    if(!dialog.open||!form.isConnected||target.value!==id)return;
    link.href=opened.url;link.hidden=false;
    status.textContent="Projects, tools, and chat history stay on the selected work host.";
   }catch(error){if(form.isConnected&&target.value===id)status.textContent=error.message;}
  }
  target.addEventListener("change",prepare);
  form.append(link);await prepare();
 }catch(error){if(form.isConnected)status.textContent=error.message;}
}

const connectionLabel=element("label",null,"Model");connectionLabel.htmlFor="chat-connection";
const connectionPicker=element("select","button quiet");connectionPicker.id="chat-connection";
const connectionHint=element("span","muted");connectionChoice.append(pixel("host"),connectionLabel,connectionPicker,connectionHint);
const takeoverButton=control("Change host",()=>openTakeover());
connectionChoice.append(takeoverButton);
byId("message-form").prepend(connectionChoice);
let connectionChoiceSignature="";
function drawConnectionChoice(){
 const chat=currentChat();if(!chat)return;
 workHostLabel.hidden=!connector?.native_desktop;
 workHostButton.hidden=!connector?.native_desktop;
 workHostButton.disabled=DeviceSession.active;
 workHostButton.textContent=DeviceSession.active?"Paired workspace":loopback?"This PC":"This workspace";
 takeoverButton.hidden=!chat.hostId;
 takeoverButton.textContent=connector?.native_desktop?'Change model':window.AgentSlots?.changed(chat)?'Apply saved profile':'Change host';
 const rows=connectionInventory?.connections||[];
 const signature=JSON.stringify([chat.id,chat.hostId,chat.connectionId,chat.connectionName,chat.agentId,chat.agentHash,chat.nativeAgentSelection,connector?.native_desktop,connector?.native_default_agent_id,connector?.native_selected_model,connector?.native_agents,state.defaultConnectionId,window.AgentSlots?.signature,rows.map(c=>[c.id,c.name,c.role,c.can_chat])]);
 if(signature===connectionChoiceSignature)return;
 connectionChoiceSignature=signature;
 connectionPicker.replaceChildren(new Option(connector?.native_desktop?"Choose active model":"Saved local profile",""));
 if(!connector?.native_desktop)for(const c of rows){const option=new Option(c.name+(c.role!=="unassigned"?" · "+c.role:""),c.id);option.disabled=!c.can_chat;connectionPicker.add(option);}
 window.AgentSlots?.options(connectionPicker,chat);
 if(!connector?.native_desktop&&chat.connectionId&&!rows.some(c=>c.id===chat.connectionId))connectionPicker.add(new Option(chat.connectionName||"Saved connection",chat.connectionId));
 if(!connector?.native_desktop&&!chat.hostId&&!chat.connectionId&&rows.some(c=>c.id===state.defaultConnectionId&&c.can_chat)){
  chat.connectionId=state.defaultConnectionId;chat.connectionName=rows.find(c=>c.id===chat.connectionId).name;saveState();
 }
 connectionPicker.value=chat.agentId?(chat.agentId==='any'?'any:'+chat.connectionId:'agent:'+chat.agentId):(connector?.native_desktop?'agent:'+connector.native_default_agent_id:(chat.connectionId||""));connectionPicker.disabled=Boolean(chat.hostId);
 connectionHint.textContent=chat.hostId?"Pinned to this chat":"New chat target";
 if(chat.hostId&&!chat.connectionId)connectionPicker.options[0].textContent="Saved chat · original host";
}
async function openNativeModelTakeover(chat){
 const settings=await refreshNativeModelSettings();
 const form=dialogForm("Change this chat's model");
 form.append(element("p","muted","Stop this chat first. Its task, project, files, notes and agent identity stay together. Only the verified execution model changes; its cache starts cold."));
 const selected=observedTask?.id===chat.hostId?observedTask.native_agent_selection?.variant_id:undefined;
 const available=settings.catalog.filter(choice=>choice.available);
 const destination=picker(form,"Continue with","variant",available.map(choice=>[choice.id,nativeModelLabel(choice)]),selected);
 const result=element("p","muted");result.setAttribute("role","status");form.append(result);
 let requestId=crypto.randomUUID();destination.addEventListener("change",()=>{requestId=crypto.randomUUID();});
 const change=control("Apply to this chat",async()=>{
  change.disabled=true;result.textContent="Checking the saved task and verified model…";
  try{
   const current=await callConnector(`/api/chat/${encodeURIComponent(chat.hostId)}`);
   const revision=current.native_agent_selection?.chat_revision;
   if(!Number.isSafeInteger(revision))throw new Error("The saved chat revision is unavailable; refresh before changing models.");
   const response=await callConnector("/api/takeover",{chat_id:chat.hostId,variant_id:destination.value,request_id:requestId,revision});
   if(response.takeover?.phase!=="committed"||response.currently_selected!==true)throw new Error("The host has not confirmed this model selection.");
   const choice=settings.catalog.find(item=>item.id===destination.value);
   chat.connectionId=choice.connection_id;chat.connectionName=choice.execution_agent_id;chat.agentId=response.chat?.agent_id||chat.agentId;
   chat.nativeAgentSelection={...current.native_agent_selection,model:response.chat?.model||choice.model,variant_id:choice.id,execution_agent_id:choice.execution_agent_id,connection_id:choice.connection_id,configured:true};
   saveState();connectionChoiceSignature="";drawConnectionChoice();await refreshTask();
   result.textContent="Model selected. Resume this saved task or send your next message.";
  }catch(error){result.textContent=error.message;}finally{change.disabled=false;}
 },true);
 change.disabled=!available.length;form.append(change,control("Close",closeConnectionDialog));dialog.showModal();
}
async function openTakeover(){
 const chat=currentChat();if(!chat?.hostId)return;
 if(connector?.native_desktop){try{return await openNativeModelTakeover(chat);}catch(error){connectionHint.textContent=error.message;return;}}
 await refreshConnections();
 const changed=window.AgentSlots?.changed(chat);
 const form=dialogForm(changed?'Apply saved profile':'Take over this chat');
 if(changed)form.append(element("p","muted","Validate and enable the edited slot first, then apply it here. The saved conversation keeps its old allocation until you explicitly apply the new profile. Applying does not start a task."));
 form.append(element("p","muted","Stop this chat first. Its conversation, project, files and saved notes stay together. The new model uses its own context window and compaction reserve; GPU cache starts cold."));
 const choices=(connectionInventory?.connections||[]).filter(c=>c.can_chat&&c.kind!=="api").map(c=>[c.id,c.name]);
 choices.push(...(window.AgentSlots?.destinations(chat)||[]));
 const destination=picker(form,"Continue on","destination",choices,chat.agentId?'agent:'+chat.agentId:chat.connectionId);
 const result=element("p","muted");result.setAttribute("role","status");form.append(result);
 const change=control(changed?'Apply profile':'Switch host',async()=>{
  change.disabled=true;result.textContent="Checking the saved turn and staging the destination…";
  try{
   const response=await callConnector("/api/takeover",{chat_id:chat.hostId,request_id:crypto.randomUUID(),apply_saved_profile:Boolean(changed&&destination.value==='agent:'+chat.agentId),...(window.AgentSlots?.target(destination.value)||{connection_id:destination.value})});
   chat.connectionId=response.takeover.target_id;chat.connectionName=response.takeover.target_name;
   chat.agentId=response.takeover.agent_id||undefined;chat.agentHash=response.chat.agent_config?.config_hash;chat.agentConfig=response.chat.agent_config;
   saveState();connectionChoiceSignature="";drawConnectionChoice();await refreshTask();
   result.textContent="Host changed. Resume the saved task or send your next message.";
  }catch(e){result.textContent=e.message;}finally{change.disabled=false;}
 },true);
 form.append(change,control("Close",closeConnectionDialog));dialog.showModal();
}
connectionPicker.addEventListener("change",()=>{
 const chat=currentChat();if(!chat||chat.hostId)return;
 if(window.AgentSlots?.choose(connectionPicker.value,chat)){saveState();drawConnectionChoice();renderConversation(chat,null);return;}
 delete chat.agentId;state.defaultAgentId='';
 const selected=connectionInventory?.connections.find(c=>c.id===connectionPicker.value);
 chat.connectionId=selected?.id;chat.connectionName=selected?.name;state.defaultConnectionId=selected?.id;saveState();drawConnectionChoice();renderConversation(chat,null);
});
document.addEventListener("desktop-chat-changed",drawConnectionChoice);
document.addEventListener("desktop-chat-rendered",drawConnectionChoice);
desktopReady.then(drawConnectionChoice);
