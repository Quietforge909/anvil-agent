"use strict";
// Owner-only presentation. Models, profiles and native chat queues remain authoritative.
const TeamOffice = (() => {
  const $ = id => document.getElementById(id), el = (tag, cls, text) => {const n=document.createElement(tag);if(cls)n.className=cls;if(text!==undefined)n.textContent=text;return n;};
  const view=$('agents-view'), dialog=$('team-dialog'), wrap=$('team-office-wrap');
  document.body.append(dialog); // Main can open this dialog while the Agents panel is hidden.
  let inventory={teams:[],agents:[]}, current=null, selected=sessionStorage.getItem('local-ai-team')||'', focused='', recipients=new Set(), recipientsInitialized=false, mode='roster', zoom=1, busy=false, sending=false, lastInventory=0, conversationSignature='', cardsSignature='', commSignature='', rosterSignature='', olderComms=[], olderMessages=[], boardRows=[], pointer=false;
  const floor = $('hq-floor');
  const scene = el('div', 'hq-scene pixel-office-scene');
  const officeCanvas = el('canvas', 'team-office-canvas');
  officeCanvas.width=840;officeCanvas.height=460;
  officeCanvas.setAttribute('role','img');officeCanvas.setAttribute('aria-label','Team workspace');
  const annex = el('div', 'hq-desk-access');
  annex.setAttribute('aria-label','Select an agent desk');
  scene.append(officeCanvas);floor.append(scene,annex);
  const officeStage=typeof LocalAiOfficeScene!=='undefined'?LocalAiOfficeScene.mount(officeCanvas,{
    kind:'team',onSelect:id=>focus(id),onOpen:id=>{const p=current?.participants.find(p=>p.agent_id===id);if(p)openMain(p).catch(error);}
  }):null;
  let projectScope = sessionStorage.getItem('local-ai-hq-project');
  let roomFocus = '';
  let floorScale = 1;
  let floorRooms = [];
  let pendingRefresh = false;
  const teamDrafts = new Map();
  const teamDraftEdits = new Map(), locallyEditedTeamDrafts = new Set();
  let teamDraftClock = Date.now(), teamViewEdited = false, pendingTeamView = null;
  const teamDraftAlternatives = [];
  function editTeamDraft(id, text) {
    teamDrafts.set(id, text);
    teamDraftEdits.set(id, teamDraftClock = Math.max(Date.now(), teamDraftClock + 1));
    locallyEditedTeamDrafts.add(id);
  }
  $('team-draft').addEventListener('input', event => {
    if (current) editTeamDraft(current.id, event.target.value);
  });
  view.addEventListener('click', event => { if (event.isTrusted) { teamViewEdited = true; pendingTeamView = null; } }, true);
  view.addEventListener('change', event => { if (event.isTrusted) { teamViewEdited = true; pendingTeamView = null; } }, true);
  const roomInfo = [
    ['signals', 'Signals', 'radio'], ['command', 'Command HQ', 'goal'], ['cyber', 'Cyber', 'credential'],
    ['research', 'Research', 'research'], ['break', 'Break room', 'wait'], ['engineering', 'Engineering', 'tool'],
  ];
  const overviewPhases = new Set(['thinking', 'generating', 'tool', 'compacting', 'working', 'prefill', 'starting', 'queued', 'waiting_model']);

  const categoryNames={signals:'Signals',cyber:'Cyber',research:'Research',engineering:'Engineering'};
  const expanded=new Set();let messagesSeen=new Set(), newMail=[];
  const failure=new Set(['failed','denied','rejected','blocked','http_error','exit_nonzero','timed_out','error']);
  const phaseName = p => ({thinking:'Thinking',generating:'Generating',tool:'Using a tool',compacting:'Compacting',complete:'Ready',available:'Ready',idle:'Idle',ready_for_team_start:'Ready · team start allowed',configured:'Configured · focus for live state',offline:'Off',disabled:'Off',paused:'Paused',stopped:'Stopped',starting:'Starting',queued:'Queued',working:'Working',error:'Needs attention',stopping:'Stopping',prefill:'Processing prompt'})[p]||p||'Unknown';
  const iconPaths={office:'M3 1h2v4H3zM1 5h14v10H1zM3 7v3h10V7zM3 12h2v1H3zM7 12h6v1H7zM8 1h2v2H8zM11 2h2v2h-2z',send:'M1 1h2v1h2v1h2v1h2v1h2v1h2v1h2v2h-2v1h-2v1H9v1H7v1H5v1H3v1H1V9h6V7H1z',group:'M2 1h4v4H2zM10 1h4v4h-4zM1 6h6v4H1zM9 6h6v4H9zM6 11h4v4H6z',message:'M1 2h14v10H6l-4 3v-3H1zM3 4v6h10V4zM4 6h2v2H4zM7 6h2v2H7zM10 6h2v2h-2z'};
  function icon(kind){if(typeof PixelIcons!=='undefined')return PixelIcons.create(kind,{size:14});const n=document.createElementNS('http://www.w3.org/2000/svg','svg');n.setAttribute('viewBox','0 0 16 16');n.setAttribute('width','14');n.setAttribute('height','14');n.setAttribute('aria-hidden','true');n.setAttribute('shape-rendering','crispEdges');const p=document.createElementNS(n.namespaceURI,'path');p.setAttribute('d',iconPaths[kind]||iconPaths.office);p.setAttribute('fill','currentColor');p.setAttribute('fill-rule','evenodd');n.append(p);return n;}
  $('team-brand').append(icon('office'));$('team-send').prepend(icon('send'));$('team-new').prepend(icon('group'));$('team-organize').prepend(icon('office'));
  const button=(text,fn)=>{const b=el('button','button quiet',text);b.type='button';b.addEventListener('click',()=>Promise.resolve().then(fn).catch(error));return b;};
  function status(text,bad=false){$('team-status').textContent=text;$('team-status').dataset.error=String(bad);}
  function error(e){status(e.message||String(e),true);}
  function visible(){return !view.hidden&&!document.hidden;}
  function preserveScroll(node,draw,follow=true){const bottom=follow&&node.scrollHeight-node.scrollTop-node.clientHeight<32,top=node.scrollTop;draw();node.scrollTop=bottom?node.scrollHeight:top;}
  function details(title,text,key){const n=el('details');n.dataset.key=key;n.open=expanded.has(key);n.append(el('summary',null,title),el('pre',null,text));n.addEventListener('toggle',()=>{if(n.open)expanded.add(key);else expanded.delete(key);});return n;}
  async function teamCall(route, body) {
    const request = body && connector?.native_desktop && Object.hasOwn(body, 'project')
      ? {...body, project: memoryProjectForSelectedDesktop(body.project)} : body;
    const value = await callConnector(route, request);
    if (!connector?.native_desktop) return value;
    const projectKey = id => [...projects].find(([, p]) => p.nativeHost === connector.execution_host_id && p.nativeId === id)?.[0] ?? id;
    if (value.project) value.project = projectKey(value.project);
    for (const team of value.teams || []) team.project = projectKey(team.project);
    return value;
  }
  async function command(body){const result=await teamCall('/api/teams',body);await refresh(true);return result;}
  async function refresh(force=false){
    if ((!visible() && !force) || !connector) return;
    if (busy) { pendingRefresh ||= force; return; }
    busy = true;
    try{
      if(force||Date.now()-lastInventory>15000){inventory=await teamCall('/api/teams');lastInventory=Date.now();}
      renderSessions();
      if(!selected){empty();return;}
      const focus=[focused,...(current?.members||[]).map(m=>m.agent_id)].filter(Boolean);const query=[...new Set(focus)].slice(0,8).join(',');
      const result=await teamCall('/api/team/'+selected+(query?'?focus='+encodeURIComponent(query):''));
      if(result.id!==selected)return;current=result;render();
      const participant = current.participants.find(p => p.agent_id === focused);
      if (participant?.task?.active) {
        try {
          const live = await callConnector('/api/chat/' + encodeURIComponent(participant.chat_id) + '/live');
          if (selected === result.id && focused === participant.agent_id) drawLive(participant, live);
        } catch {
          if (selected === result.id && focused === participant.agent_id) drawLive(participant, null);
        }
      }
    } catch (e) {
      error(e);
    } finally {
      busy = false;
      if (pendingRefresh) {
        pendingRefresh = false;
        queueMicrotask(() => refresh(true));
      }
    }
  }
  function teamProjectChoices() {
    return new Map([...projects].filter(([id,item])=>!connector?.native_desktop||id==='General'||item.nativeHost===connector.execution_host_id).map(([id,item])=>[id,item.name]));
  }
  function renderSessions() {
    const picker = $('team-session');
    const project = $('hq-project');
    const options = teamProjectChoices();
    for (const team of inventory.teams) {
      if (!options.has(team.project)) options.set(team.project, team.project);
    }
    if (projectScope === null || !options.has(projectScope)) {
      const preferred = inventory.teams.find(team => team.id === selected)?.project || state.project;
      projectScope = options.has(preferred) ? preferred : 'General';
    }
    const projectSignature = JSON.stringify([...options]);
    if (project.dataset.signature !== projectSignature) {
      project.replaceChildren(...[...options].map(([id, label]) => new Option(label, id)));
      project.dataset.signature = projectSignature;
    }
    project.value = projectScope;
    const teams = inventory.teams.filter(team => team.project === projectScope);
    const signature = JSON.stringify(teams.map(team => [team.id, team.name, team.state]));
    if (picker.dataset.signature !== signature) {
      picker.replaceChildren(new Option('Choose a team session', ''), ...teams.map(team =>
        new Option(team.name + (team.state === 'active' ? '' : ' · ' + team.state), team.id)));
      picker.dataset.signature = signature;
    }
    if (pendingTeamView && teams.some(team => team.id === pendingTeamView.selected)) {
      selected = pendingTeamView.selected;
      pendingTeamView = null;
    }
    if (!teams.some(team => team.id === selected)) {
      selected = teams.find(team => team.state === 'active')?.id || teams[0]?.id || '';
    }
    picker.value = selected;
    sessionStorage.setItem('local-ai-team', selected);
  }

  $('hq-project').addEventListener('change', () => {
    projectScope = $('hq-project').value;
    sessionStorage.setItem('local-ai-hq-project', projectScope);
    renderSessions();
    empty();
    refresh(true);
  });

  function empty() {
    reset();
    boardRows = [];
    for (const id of ['team-send', 'team-manage', 'team-organize', 'team-pause', 'team-end', 'team-remove']) {
      $(id).disabled = true;
    }
    for (const id of ['team-conversation', 'team-roster', 'team-work-cards', 'team-communications', 'studio-rooms', 'team-recipients']) {
      $(id).replaceChildren();
    }
    delete $('studio-rooms').dataset.signature;
    delete $('team-recipients').dataset.signature;
    $('team-older-communications').hidden = true;
    $('team-count').textContent = '0 agents';
    renderRooms();
    $('team-draft').value = '';
    delete $('team-draft').dataset.team;
    $('team-subtitle').textContent = projects.get(projectScope)?.name || projectScope || 'General';
    status('No team session for this project.');
  }
  function reset(){current=null;officeStage?.update({agents:[],communications:[]});focused='';recipients.clear();recipientsInitialized=false;olderComms=[];olderMessages=[];messagesSeen.clear();newMail=[];conversationSignature=cardsSignature=commSignature=rosterSignature='';expanded.clear();wrap.scrollTop=0;for(const id of ['studio-working','studio-waiting','studio-offline'])$(id).textContent='0';$('studio-project').textContent='No team selected';}
  $('team-session').addEventListener('change',()=>{selected=$('team-session').value;sessionStorage.setItem('local-ai-team',selected);reset();refresh(true);});
  function render(){
    const draft = $('team-draft');
    if (draft.dataset.team !== current.id) {
      draft.value = teamDrafts.get(current.id) || '';
      draft.dataset.team = current.id;
    }
    if(!focused||!current.members.some(m=>m.agent_id===focused))focused=current.members[0]?.agent_id||'';
    if(!recipientsInitialized){current.members.forEach(m=>recipients.add(m.agent_id));recipientsInitialized=true;}
    for(const id of [...recipients])if(!current.members.some(m=>m.agent_id===id))recipients.delete(id);
    $('team-subtitle').textContent=(projects.get(current.project)?.name||current.project)+(current.folder?' · '+current.folder:'');$('team-subtitle').title=current.folder;
    $('team-manage').disabled=current.state==='closed';$('team-organize').disabled=current.state==='closed';$('team-send').disabled=current.state!=='active'||!recipients.size||sending;
    $('team-pause').textContent=current.state==='paused'?'Allow messages':'Pause session';$('team-pause').disabled=current.state==='closed';$('team-end').textContent=current.state==='closed'?'Retry stopping participants':'End session';$('team-end').disabled=false;$('team-remove').disabled=current.state!=='closed';
    const live=current.participants.filter(p=>overviewPhases.has(p.phase)).length,off=current.participants.filter(p=>['offline','disabled','paused','stopped'].includes(p.phase)).length;
    $('studio-working').textContent=live;$('studio-offline').textContent=off;$('studio-waiting').textContent=Math.max(0,current.participants.length-live-off);$('studio-project').textContent=projects.get(current.project)?.name||current.project||'Shared workspace';
    status(`${current.state==='active'?'Session active':current.state==='closed'?'Session ended · history retained':'Session paused'} · ${current.members.length} participants · ${live} running${off?' · '+off+' off':''}. Selected recipients receive messages through their normal chat queues.`);
    const unfinished=(current.stop_result?.participants||[]).filter(p=>!['stopped','removed'].includes(p.status));if(unfinished.length)status('Session ended · participants need attention: '+unfinished.map(p=>p.agent_id+' · '+(p.error||p.status)).join('; '),true);
    renderRecipients();renderConversation();renderRoster();renderWork();renderComms();showRadioActivity();
  }
  function renderRecipients(){const box=$('team-recipients'),sig=current.members.map(m=>m.agent_id+':'+recipients.has(m.agent_id)).join();if(box.dataset.signature===sig)return;box.dataset.signature=sig;const legend=el('legend',null,'Send to · '+recipients.size+' selected');if(current.members.length>6){for(const [label,all] of [['All',true],['Clear',false]]){const b=button(label,()=>{recipients.clear();if(all)current.members.forEach(m=>recipients.add(m.agent_id));box.dataset.signature='';renderRecipients();$('team-send').disabled=!recipients.size||current.state!=='active'||sending;});legend.append(b);}}box.replaceChildren(legend);
    for(const m of current.members){const label=el('label','team-recipient'),check=el('input');check.type='checkbox';check.checked=recipients.has(m.agent_id);check.addEventListener('change',()=>{if(check.checked)recipients.add(m.agent_id);else recipients.delete(m.agent_id);box.dataset.signature='';renderRecipients();$('team-send').disabled=!recipients.size||current.state!=='active'||sending;});label.append(check,document.createTextNode(m.agent_id));box.append(label);}
  }
  function renderConversation(){const messages=[...olderMessages,...current.messages].filter((v,i,a)=>a.findIndex(m=>m.id===v.id)===i),sig=JSON.stringify(messages);if(sig===conversationSignature)return;conversationSignature=sig;const box=$('team-conversation');preserveScroll(box,()=>{box.replaceChildren();if(current.messages.length===50){box.append(button('Load earlier owner messages',loadOlderOwner));}if(!messages.length)box.append(el('p','team-empty','Your existing agent chats continue on the right. New team messages appear here, with explicit recipients and delivery receipts.'));
      for(const m of messages){const item=el('article','team-message');item.dataset.messageId=m.id;const h=el('header');h.append(el('strong',null,'You → '+m.to.join(', ')),el('span',null,'#'+m.sequence));item.append(h,el('p',null,m.text));const receipts=el('div','team-deliveries');for(const r of m.deliveries){const n=el('span','team-delivery',r.agent_id+' · '+r.status);n.dataset.state=r.status;n.title=r.detail||'Queued means accepted into the normal FIFO; it does not mean the model has read it.';receipts.append(n);}item.append(receipts);if(m.deliveries.some(r=>['error','offline'].includes(r.status))){for(const r of m.deliveries.filter(r=>r.detail))item.append(el('small','team-editor-note',r.agent_id+': '+r.detail));item.append(button('Retry failed delivery',()=>command({action:'retry',id:selected,message_id:m.id})));}box.append(item);}});
  }
  async function loadOlderOwner(){const rows=[...olderMessages,...current.messages],before=Math.min(...rows.map(r=>r.sequence));const page=await callConnector('/api/team/'+selected+'?message_before='+before);if(page.messages.length){const box=$('team-conversation'),height=box.scrollHeight,top=box.scrollTop;olderMessages=[...page.messages,...olderMessages].slice(-300);conversationSignature='';renderConversation();box.scrollTop=top+box.scrollHeight-height;}else status('You reached the beginning of the owner conversation.');}
  function matches(p){const department=$('team-category').value;if(department!=='all'&&(department==='hq'?p.role!=='manager':(p.category||'signals')!==department))return false;const q=$('team-search').value.trim().toLowerCase(),group=$('team-filter').value;return (!q||[p.agent_id,p.profile_name,p.profile,p.gpu_name,p.role,p.chat_name,p.category,p.responsibility].join(' ').toLowerCase().includes(q))&&(group==='all'||group===p.role||group==='local'&&['local','local-pc'].includes(p.connection_id)||group==='pod'&&!['local','local-pc'].includes(p.connection_id));}
  function renderRoster(){boardRows=current.participants.filter(matches);renderRooms();$('team-count').textContent=boardRows.length+' / '+current.members.length+' agents';const sig=JSON.stringify(boardRows.map(p=>[p.agent_id,p.phase,p.role,p.profile_name,p.connection_id,p.context_tokens,p.category,p.responsibility,p.manager_id,p.coordinator,p.allow_team_start,p.team_start_status,p.team_start_error]))+focused+mode;if(sig===rosterSignature)return;rosterSignature=sig;const box=$('team-roster');box.classList.toggle('full',mode==='roster');box.replaceChildren();
    for(const p of boardRows){const b=el('button','team-person');b.type='button';b.dataset.agent=p.agent_id;b.setAttribute('aria-pressed',String(focused===p.agent_id));b.setAttribute('aria-label',`${p.agent_id}, ${p.role}, ${phaseName(p.phase)}. Focus agent; no model starts.`);const text=el('span'),dot=el('i','team-state-dot');dot.dataset.phase=p.phase;text.append(el('strong',null,p.profile_name||p.profile||'Saved agent'),el('small',null,`${p.coordinator&&p.role==='manager'?'Coordinator':p.role||'worker'} · ${categoryNames[p.category||'signals']} · ${['local','local-pc'].includes(p.connection_id)?'This PC':'Pod'} · ${p.context_tokens?Math.round(p.context_tokens/1024)+'K':'saved context'}`));b.append(el('span','team-badge',p.agent_id),text,dot);b.addEventListener('click',()=>focus(p.agent_id));box.append(b);}
  }
  function focus(id){focused=id;const room=makeRooms().find(r=>r.people.some(p=>p.agent_id===id));if(room&&!currentRoom()?.people.some(p=>p.agent_id===id))roomFocus=room.id;rosterSignature=cardsSignature='';renderRoster();renderWork();const card=$('team-work-cards').querySelector('[data-agent="'+id+'"]');card?.scrollIntoView({block:'nearest'});refresh();}
  async function openMain(p){const data=await callConnector('/api/connector');addHostChats(data.chats,data.deleted_chats);const chat=state.chats.find(c=>c.hostId===p.chat_id);if(!chat)throw new Error('Send its first message before opening this chat.');selectTab($('main-tab'));openChat(chat);}
  function participantFiles(p,card){
    const page=connector?.native_desktop?nativeFileInventory(p.chat_id,p.task):null,files=page?.files||p.task?.files;
    if(Array.isArray(files)&&(files.length||page?.hasOlder)){
      const saved=el('details'),key=p.agent_id+':files';saved.open=expanded.has(key);saved.addEventListener('toggle',()=>{if(saved.open)expanded.add(key);else expanded.delete(key);});
      saved.append(el('summary',null,'Files · '+files.length));
      for(const file of (page?files:files.slice(-30))){const row=el('div','team-card-actions'),notice=el('span','team-model');const b=button(file.path||file.name||'Download file',()=>downloadChatFile(p.chat_id,file.id,file.name?.split('/').at(-1)||'download',b,notice));b.title=file.receipt_verified?'Verified committed receipt; exact bytes are checked again when downloading.':'';row.append(b,notice);saved.append(row);}
      if(page?.hasOlder){const notice=el('p','team-model'),more=button('Load older files',()=>loadOlderNativeFiles(p.chat_id,p.task,()=>{cardsSignature='';if(current)renderWork();},more,notice));saved.append(more,notice);}
      card.append(saved);
    }
    if(p.task?.files_error)card.append(el('p','team-error',p.task.files_error));
  }
  function renderWork(){const rows=[...current.participants].sort((a,b)=>(b.agent_id===focused)-(a.agent_id===focused)).slice(0,8);$('team-work-count').textContent=current.members.length>8?'FOCUSED + 7':'ALL AGENTS';const sig=JSON.stringify(rows);if(sig===cardsSignature)return;cardsSignature=sig;const box=$('team-work-cards');preserveScroll(box,()=>{box.replaceChildren();for(const p of rows){const card=el('article','team-work-card');card.dataset.agent=p.agent_id;const h=el('header'),dot=el('i'),phase=el('span');
      const [kind,label,tone]=trackingActivity(p.task||{phase:p.phase});
      setTrackingIcon(dot,kind,p.agent_id===focused&&p.task?.active?tone:'static');
      phase.textContent=p.task?.active_tool||p.task?.active?label:phaseName(p.phase);
      h.append(dot,el('strong',null,p.agent_id+' · '+(p.role||'worker')),phase);card.append(h,el('p','team-assignment',`${categoryNames[p.category||'signals']}${p.responsibility?' · '+p.responsibility:''}${p.manager_id?' · reports to '+p.manager_id:''}${p.coordinator&&p.role==='manager'?' · Lead coordinator':''}`),el('p','team-model',(['local','local-pc'].includes(p.connection_id)?'This PC':'Pod')+' · '+(p.profile_name||p.profile||'Saved profile')+(p.context_tokens?' · '+Math.round(p.context_tokens/1024)+'K':'')));
      if(p.error||p.task?.error||p.team_start_error)card.append(el('p','team-error',p.error||p.task?.error||p.team_start_error));
      for(const event of (p.task?.activity||[]).slice(0,3)){const row=el('div','team-tool');row.dataset.failed=String(failure.has(event.status));row.append(el('i',null,failure.has(event.status)?'×':'·'),el('span',null,event.tool||'Tool'),el('span',null,event.status||'recorded'));card.append(row);}
      const replies=(p.task?.messages||[]).filter(m=>m.role==='assistant'&&m.text);if(replies.length){const last=replies[replies.length-1];card.append(details('Latest update',last.text.slice(-12000),p.agent_id+':reply'));}
      const live=el('div','team-live');live.dataset.liveFor=p.agent_id;card.append(live);
      for(const q of p.task?.prompt_queue||[]){const d=details('Queued · '+q.prompt.text.slice(0,70),q.prompt.text,p.agent_id+':queue:'+q.id);if(q.state==='queued'){const actions=el('div','team-card-actions');actions.append(button('Edit',()=>editQueue(p,q)),button('Remove',async()=>{await callConnector('/api/prompt-queue',{action:'remove',chat_id:p.chat_id,id:q.id,revision:q.revision});cardsSignature='';refresh(true);}));d.append(actions);}card.append(d);}
      participantFiles(p,card);
      const actions=el('div','team-card-actions');actions.append(button('Open chat',()=>openMain(p)));if(p.task?.can_stop)actions.append(button('Stop',()=>confirm('Stop '+p.agent_id+'?','Save its durable state and stop this chat. Its model service remains available. Other participants continue.',async()=>{await callConnector('/api/stop',{chat_id:p.chat_id});refresh(true);})));
      if(p.task?.can_resume)actions.append(button('Resume',async()=>{if(!p.enabled)throw new Error('This agent is off. Enable it explicitly in Settings → Connectors.');await callConnector('/api/resume',{chat_id:p.chat_id});refresh(true);}));card.append(actions);box.append(card);}},false);
  }
  function drawLive(participant, live) {
    const box = $('team-work-cards').querySelector('[data-live-for="' + participant.agent_id + '"]');
    if (!box) return;
    if (!live) {
      if (!box.querySelector('.team-live-offline')) box.prepend(el('p', 'team-live-offline team-model', 'Live updates paused'));
      return;
    }
    const [kind, label, tone, detail] = trackingActivity(participant.task, live);
    const line = el('p', 'team-model');
    const icon = el('span');
    setTrackingIcon(icon, kind, tone);
    line.append(icon, document.createTextNode(' ' + label + (detail ? ' · ' + detail : '')));
    const rows = [line];
    const counts = live.current;
    if (counts) {
      const metrics = [];
      if (Number.isFinite(counts.rate)) metrics.push(counts.rate.toFixed(1) + ' tok/s');
      if (Number.isFinite(counts.decoded)) metrics.push(counts.decoded.toLocaleString() + ' output tokens');
      if (Number.isFinite(counts.reused) && counts.input > 0) {
        metrics.push((100 * counts.reused / counts.input).toFixed(1) + '% of input reused');
      }
      if (metrics.length) rows.push(el('p', 'team-model', metrics.join(' · ')));
    }
    const content = live.work?.map(item => item.text).filter(Boolean).join('\n\n') || live.reply?.text;
    const preview = box.querySelector('details');
    if (content) {
      const entry = preview || details('Live output', '', participant.agent_id + ':live');
      entry.querySelector('pre').textContent = content.slice(-8000);
      rows.push(entry);
    }
    box.replaceChildren(...rows);
  }
  function renderComms(){const rows=[...current.communications,...olderComms].filter((v,i,a)=>a.findIndex(m=>m.source===v.source&&m.seq===v.seq)===i).sort((a,b)=>a.source.localeCompare(b.source)||b.seq-a.seq).slice(0,300);const sig=JSON.stringify(rows);if(sig===commSignature)return;commSignature=sig;const hadMail=messagesSeen.size>0;const box=$('team-communications');preserveScroll(box,()=>{box.replaceChildren();if(!rows.length)box.append(el('p','team-empty','No addressed messages between these participants yet. Owner messages stay in Conversation.'));for(const m of rows){const key=m.source+':'+m.seq;if(!messagesSeen.has(key)&&hadMail)newMail.push({from:m.sender,to:m.recipient,start:performance.now()});messagesSeen.add(key);const n=el('article','team-communication'),h=el('header');h.append(el('strong',null,m.sender+' → '+m.recipient),el('span',null,'#'+m.seq));n.append(h);if(m.message.length>500){const d=el('details');d.open=expanded.has('comm:'+key);d.append(el('summary',null,m.message.slice(0,140)+'…'),el('p',null,m.message));d.addEventListener('toggle',()=>{if(d.open)expanded.add('comm:'+key);else expanded.delete('comm:'+key);});n.append(d);}else n.append(el('p',null,m.message));n.append(el('small',null,m.kind+' · '+(m.delivered_turn===null?'Awaiting recipient turn':'Delivered')));n.title=m.delivered_turn?'Delivered at native turn '+m.delivered_turn:'Awaiting recipient turn';box.append(n);}},false);$('team-older-communications').hidden=!rows.length;}
  $('team-older-communications').addEventListener('click',async()=>{try{const before={};for(const m of [...current.communications,...olderComms])before[m.source]=Math.min(before[m.source]||Infinity,m.seq);const page=await callConnector('/api/team/'+selected+'?before='+encodeURIComponent(JSON.stringify(before)));if(page.communications.length){olderComms=[...olderComms,...page.communications].slice(0,300);commSignature='';renderComms();}else status('You reached the beginning of the communication history.');}catch(e){error(e);}});
  $('team-composer').addEventListener('submit',async e=>{e.preventDefault();if(sending||!current||!recipients.size)return;const text=$('team-draft').value.trim();if(!text)return;sending=true;$('team-send').disabled=true;const team=selected;const fingerprint=JSON.stringify([team,text,[...recipients].sort()]);let pending;try{pending=JSON.parse(sessionStorage.getItem('local-ai-team-send')||'null');}catch{pending=null;}const request=pending?.fingerprint===fingerprint?pending.id:crypto.randomUUID();sessionStorage.setItem('local-ai-team-send',JSON.stringify({fingerprint,id:request}));try{await callConnector('/api/teams',{action:'post',id:team,message_id:request,to:[...recipients],text});sessionStorage.removeItem('local-ai-team-send');if(teamDrafts.get(team)?.trim()===text){editTeamDraft(team,'');if(selected===team)$('team-draft').value='';}conversationSignature='';await refresh(true);}catch(e){error(e);}finally{sending=false;$('team-send').disabled=current?.state!=='active'||!recipients.size;}});
  function closeDialog(){dialog.close();dialog.replaceChildren();}
  function form(title){dialog.replaceChildren();const f=el('form','team-editor');const head=el('div','dialog-heading'),h=el('h2',null,title);h.id='team-dialog-title';head.append(h,button('×',closeDialog));f.append(head);dialog.append(f);return f;}
  function input(f,label,value='',required=false){const l=el('label',null,label),n=el('input');n.value=value;n.required=required;l.append(n);f.append(l);return n;}
  function confirm(title,text,fn){const f=form(title);f.append(el('p','team-editor-note',text));const err=el('p','form-error'),b=button('Confirm',async()=>{b.disabled=true;try{await fn();closeDialog();}catch(e){err.textContent=e.message;b.disabled=false;}});f.append(err,b);dialog.showModal();}
  function projectPicker(f, preferred='General') {
    const label=el('label',null,'Project'),select=el('select');select.required=true;
    const choices=teamProjectChoices();for(const [id,name] of choices)select.add(new Option(name,id));select.value=choices.has(preferred)?preferred:'General';label.append(select);f.append(label);
    const linked=el('p','team-editor-note');const update=()=>{const p=projects.get(select.value);linked.textContent=p?.handle?'Linked folder: '+p.handle.name+' · Existing chats keep their saved workspaces.':'No linked folder · Existing chats keep their saved workspaces.';};select.addEventListener('change',update);update();f.append(linked);
    const create=button('New project…',()=>{closeDialog();openProjectEditor();});f.append(create);return select;
  }
  async function editor(existing=false){
    await refresh(true);const f=form(existing?'Team participants':'New team session');
    const name=existing?null:input(f,'Team name','',true),project=existing?null:projectPicker(f,projectScope || state.project),folder=existing?null:input(f,'Workspace path for new chats (optional)','');
    if(folder && connector?.native_desktop){folder.disabled=true;folder.placeholder='Uses the registered project folder on this desktop';}
    f.append(el('p','team-editor-note','Select saved chats or available configured slots. Existing chats keep their context, notes, model settings and workspaces. Saving never starts inference or creates a durable goal.'));
    const list=el('div','team-editor-list'),checked=new Map();
    for(const a of inventory.agents){const member=existing?current?.members.find(m=>m.agent_id===a.id):null;const l=el('label'),c=el('input');c.type='checkbox';c.checked=!!member;c.disabled=!a.enabled&&!a.chat_id&&!member;const row={agent_id:a.id,chat_id:member?.chat_id||(a.state==='working'?a.chat_id:null)||null};if(c.checked)checked.set(a.id,row);c.addEventListener('change',()=>{if(c.checked)checked.set(a.id,row);else checked.delete(a.id);});l.append(c,el('span',null,`${a.id} · ${a.chat_name||a.profile_name||a.profile} · ${a.state}`));list.append(l);}
    f.append(list);const err=el('p','form-error'),save=el('button','button primary',existing?'Save participants':'Create team');save.type='submit';f.append(err,save);
    f.addEventListener('submit',async e=>{e.preventDefault();save.disabled=true;try{const result=await teamCall('/api/teams',existing?{action:'members',id:selected,members:[...checked.values()]}:{action:'create',id:crypto.randomUUID(),name:name.value,project:project.value,folder:folder.value,members:[...checked.values()]});selected=result.id;projectScope=result.project || project?.value || projectScope;sessionStorage.setItem('local-ai-hq-project',projectScope);reset();closeDialog();await refresh(true);}catch(e){err.textContent=e.message;save.disabled=false;}});dialog.showModal();
  }
  async function continueChats(chatIds){
    const chats=chatIds.map(id=>state.chats.find(c=>c.id===id)).filter(Boolean);
    if(!chats.length||chats.some(c=>!c.hostId))throw new Error('Send the first message before continuing a chat in Agents.');
    const f=form('Continue in Agents'),name=input(f,'Team name',chatName(chats[0])+' · team',true),project=projectPicker(f,chats[0].project);
    f.append(el('p','team-editor-note',connector?.native_desktop ? 'Use saved chats from the same registered project and execution folder. Their history and model settings are retained. Saving never starts inference.' : 'Use the same saved chats and running agents. No inference is restarted and no history is copied. If projects differ, each existing chat retains its original memory scope; the selected project is the team’s shared scope. Add further participants from Agents.'));
    const err=el('p','form-error'),save=el('button','button primary','Continue in Agents');save.type='submit';f.append(err,save);const id=crypto.randomUUID();
    f.addEventListener('submit',async e=>{e.preventDefault();save.disabled=true;try{const result=await teamCall('/api/teams',{action:'continue',id,name:name.value,project:project.value,chat_ids:chats.map(c=>c.hostId)});selected=result.id;projectScope=result.project || project.value;sessionStorage.setItem('local-ai-hq-project',projectScope);sessionStorage.setItem('local-ai-team',selected);reset();closeDialog();selectTab($('agents-tab'));await refresh(true);}catch(e){err.textContent=e.message;save.disabled=false;}});dialog.showModal();
  }
  $('team-new').addEventListener('click',()=>editor(false).catch(error));$('team-manage').addEventListener('click',()=>editor(true).catch(error));
  function assignmentEditor(){
    if(!current)return;const f=form('HQ & assignments'),teamId=selected,rows=new Map(),controls=new Map(),startPolicies=new Map();
    f.append(el('p','team-editor-note','Assign departments, responsibilities and one reporting manager per worker. Each category allows up to four configured managers, with one optional category lead. Choose one lead as your coordinator. Roles come from Settings → Connections. Saving never starts a model.'));
    f.append(el('p','team-editor-note',connector?.native_desktop ? 'Allow team start lets addressed messages wake an enabled agent through its saved native runtime. A disabled runtime remains pending until explicitly prepared and enabled. Saved chat access settings are retained. Stopped chats require explicit Resume. A paused team never starts agents.' : 'Allow team start lets messages from this team start an idle agent, including loading its saved model. It uses the coordinator’s current Windows access mode. Leave it off to require manual startup. Turning an agent Off or stopping its chat revokes permission. A paused team never starts agents.'));
    const list=el('div','assignment-list');
    for(const p of current.participants){
      const saved=(current.assignments||[]).find(r=>r.agent_id===p.agent_id)||{};
      const row={agent_id:p.agent_id,category:saved.category||p.category||'signals',responsibility:saved.responsibility||'',manager_id:saved.manager_id||null,lead:!!saved.lead,coordinator:!!saved.coordinator};rows.set(p.agent_id,row);
      const card=el('section','assignment-card'),h=el('h3',null,p.agent_id+' · '+(p.role||'unassigned'));card.append(h);
      const startPolicy=(current.dispatch_policies||[]).find(v=>v.agent_id===p.agent_id),grant={agent_id:p.agent_id,allowed:!!startPolicy?.allowed&&startPolicy.config_hash===p.config_hash,config_hash:p.config_hash};startPolicies.set(p.agent_id,grant);
      const startLabel=el('label','assignment-check'),start=el('input');start.type='checkbox';start.checked=grant.allowed;start.setAttribute('aria-label','Allow team start for '+p.agent_id);start.dataset.teamStart=p.agent_id;start.addEventListener('change',()=>grant.allowed=start.checked);startLabel.append(start,icon('group'),document.createTextNode('Allow team start'));card.append(startLabel);
      const categoryLabel=el('label',null,'Category'),category=el('select');for(const [id,name] of Object.entries(categoryNames))category.add(new Option(name,id));category.value=row.category;categoryLabel.append(category);card.append(categoryLabel);
      const dutyLabel=el('label',null,'Responsibility'),duty=el('input');duty.value=row.responsibility;duty.maxLength=160;duty.placeholder=p.role==='manager'?'e.g. Integration & review':'e.g. Flight controls';duty.addEventListener('input',()=>row.responsibility=duty.value);dutyLabel.append(duty);card.append(dutyLabel);
      const managerLabel=el('label',null,'Reports to'),manager=el('select');managerLabel.append(manager);card.append(managerLabel);controls.set(p.agent_id,{manager,p});manager.addEventListener('change',()=>row.manager_id=manager.value||null);
      category.addEventListener('change',()=>{row.category=category.value;row.manager_id=null;updateManagers();});
      if(p.role==='manager'){
        managerLabel.hidden=true;row.manager_id=null;
        const leadLabel=el('label','assignment-check'),lead=el('input');lead.type='checkbox';lead.checked=row.lead;lead.addEventListener('change',()=>{row.lead=lead.checked;if(!row.lead){row.coordinator=false;coord.checked=false;}});leadLabel.append(lead,document.createTextNode('Category lead'));card.append(leadLabel);
        const coordLabel=el('label','assignment-check'),coord=el('input');coord.type='checkbox';coord.checked=row.coordinator;coord.dataset.coordinator=p.agent_id;coord.addEventListener('change',()=>{if(coord.checked){for(const other of rows.values())other.coordinator=false;for(const n of list.querySelectorAll('[data-coordinator]'))n.checked=n===coord;row.lead=true;lead.checked=true;}row.coordinator=coord.checked;});coordLabel.append(coord,document.createTextNode('Lead coordinator'));card.append(coordLabel);
      }else{row.lead=false;row.coordinator=false;}
      list.append(card);
    }
    function updateManagers(){for(const [id,{manager,p}] of controls){const row=rows.get(id),keep=row.manager_id;manager.replaceChildren(new Option('No reporting manager',''));for(const other of current.participants)if(other.role==='manager'&&other.agent_id!==id&&rows.get(other.agent_id)?.category===row.category)manager.add(new Option(other.agent_id+' · '+(rows.get(other.agent_id).responsibility||'Manager'),other.agent_id));manager.value=keep||'';row.manager_id=manager.value||null;}}
    updateManagers();const err=el('p','form-error'),save=el('button','button primary','Save assignments');save.type='submit';f.append(list,err,save);f.addEventListener('submit',async e=>{e.preventDefault();save.disabled=true;try{await callConnector('/api/teams',{action:'organize',id:teamId,assignments:[...rows.values()]});await callConnector('/api/teams',{action:'team_start',id:teamId,policies:[...startPolicies.values()]});rosterSignature=cardsSignature='';closeDialog();await refresh(true);}catch(e){err.textContent=e.message;save.disabled=false;}});dialog.showModal();
  }
  $('team-organize').addEventListener('click',assignmentEditor);
  function editQueue(p,q){const f=form('Edit queued prompt · '+p.agent_id),n=el('textarea');n.value=q.prompt.text;n.rows=7;n.maxLength=30000;const b=el('button','button primary','Save queued prompt');b.type='submit';const err=el('p','form-error');f.append(n,err,b);f.addEventListener('submit',async e=>{e.preventDefault();b.disabled=true;try{await callConnector('/api/prompt-queue',{action:'edit',chat_id:p.chat_id,id:q.id,revision:q.revision,text:n.value});closeDialog();cardsSignature='';refresh(true);}catch(e){err.textContent=e.message;b.disabled=false;}});dialog.showModal();}
  $('team-pause').addEventListener('click',()=>{if(!current)return;if(current.state==='paused'){command({action:'state',id:selected,state:'active'}).catch(error);return;}confirm('Pause this team?','Save and stop the participant chats. Their history is retained. Model services stay loaded; long-running background jobs are not cancelled. Stopped chats only resume when you explicitly resume them.',()=>command({action:'state',id:selected,state:'paused'}));});
  $('team-end').addEventListener('click',()=>current&&confirm('End this team session?','Save the history and stop its chats. This does not delete project files or unload shared engines. Background jobs remain owned by their original chats. Start another team for new work.',()=>command({action:'state',id:selected,state:'closed'})));
  $('team-remove').addEventListener('click',()=>{
    if(!current||current.state!=='closed')return;
    const teamId=current.id,f=form('Remove ended session'),note=el('p','team-editor-note',connector?.native_desktop ? 'Remove this team listing and its team message history. Saved participant chats, uploads, memories and project files are kept.' : 'Project folders, shared memories, model services and connector configurations are kept. Chat removal uses the same cleanup as Main.');
    const scope=el('select');for(const [value,label] of (connector?.native_desktop ? [['team','Team listing and team message history only; keep chats and files']] : [['team','Team record and team message history only'],['chats','Team and participant chats; keep generated files'],['files','Team, participant chats, uploads and chat-generated files']]))scope.add(new Option(label,value));
    const err=el('p','form-error'),b=button('Remove selected data',async()=>{b.disabled=true;try{await callConnector('/api/teams',{action:'remove',id:teamId,scope:scope.value});selected='';reset();closeDialog();await refresh(true);}catch(e){err.textContent=e.message;b.disabled=false;}});f.append(note,scope,err,b);dialog.showModal();
  });
  for(const id of ['team-search','team-filter','team-category'])$(id).addEventListener('input',()=>{rosterSignature='';if(current)renderRoster();});
  function setMode(value){mode=value;$('team-office-wrap').hidden=value!=='office';$('team-office-mode').setAttribute('aria-pressed',String(value==='office'));$('team-list-mode').setAttribute('aria-pressed',String(value==='roster'));rosterSignature='';if(current)renderRoster();else renderRooms();}
  $('team-office-mode').addEventListener('click',()=>setMode('office'));$('team-list-mode').addEventListener('click',()=>setMode('roster'));
  for(const n of view.querySelectorAll('.team-mobile-nav button'))n.addEventListener('click',()=>{view.querySelector('.team-layout').dataset.pane=n.dataset.pane;view.querySelectorAll('.team-mobile-nav button').forEach(b=>b.setAttribute('aria-pressed',String(b===n)));layoutFloor();});
  function chooseRoom(key, moveFocus = true) {
    const previousRoom = roomFocus;
    roomFocus = key;
    zoom = 1;
    floorScale = 1;
    wrap.scrollTo(0, 0);
    renderRooms();
    if (moveFocus) {
      if (key) $('hq-fit').focus();
      else ($('studio-rooms').querySelector('[data-room="' + previousRoom + '"]') ||
        annex.querySelector('.hq-desk-button'))?.focus({preventScroll: true});
    }
  }
  function scale(delta) {
    if (!roomFocus) {
      floorScale = Math.max(1, Math.min(1.8, Math.round((floorScale + delta) * 10) / 10));
    } else if (zoom <= .6 && delta < 0) {
      chooseRoom('');
      return;
    } else {
      zoom = Math.max(.6, Math.min(1.8, Math.round((zoom + delta) * 10) / 10));
    }
    renderRooms();
  }
  $('hq-fit').addEventListener('click', () => chooseRoom(''));
  $('team-zoom-out').addEventListener('click', () => scale(-.1));
  $('team-zoom-in').addEventListener('click', () => scale(.1));
  wrap.addEventListener('keydown', event => {
    if (event.key === 'Escape' && roomFocus) {
      event.stopPropagation();
      chooseRoom('');
    }
  });
  for(const divider of view.querySelectorAll('[data-resize]')){let start=0,width=0;const prop=divider.dataset.resize==='owner'?'--owner-pane':'--team-work-pane';const change=dx=>{view.style.setProperty(prop,Math.max(220,Math.min(480,width+dx*(prop==='--owner-pane'?1:-1)))+'px');};divider.addEventListener('pointerdown',e=>{pointer=true;start=e.clientX;width=divider.previousElementSibling.getBoundingClientRect().width;if(prop==='--team-work-pane')width=divider.nextElementSibling.getBoundingClientRect().width;divider.setPointerCapture(e.pointerId);});divider.addEventListener('pointermove',e=>{if(pointer)change(e.clientX-start);});divider.addEventListener('pointerup',()=>pointer=false);divider.addEventListener('keydown',e=>{if(!['ArrowLeft','ArrowRight'].includes(e.key))return;e.preventDefault();width=(prop==='--owner-pane'?divider.previousElementSibling:divider.nextElementSibling).getBoundingClientRect().width;change(e.key==='ArrowLeft'?-16:16);});}
  function makeRooms() {
    const people=[...(current?.participants||[])].filter(matches).sort((a,b)=>
      Number(Boolean(b.coordinator))-Number(Boolean(a.coordinator)) ||
      Number(b.role==='manager')-Number(a.role==='manager') ||
      a.agent_id.localeCompare(b.agent_id,undefined,{numeric:true}));
    const rooms=[];
    for(let i=0;i<Math.max(1,Math.ceil(people.length/6));i++)rooms.push({id:'studio-'+i,title:people.length>6?'Studio '+(i+1):'Team studio',people:people.slice(i*6,i*6+6)});
    return rooms;
  }
  function layoutFloor() {
    if(!wrap.clientWidth)return;
    const scale=roomFocus?zoom:floorScale;
    const width=Math.max(280,wrap.clientWidth-24)*scale;
    scene.style.width=width+'px';scene.style.height='auto';
    officeStage?.pause(!visible()||mode!=='office');
  }
  function taskGlyph(p) {
    if(p.phase==='compacting')return 'compact';
    if(p.phase==='thinking')return 'wait';
    if(p.phase!=='tool')return '';
    return trackingKind(p.task?.active_tool||p.task?.tool);
  }
  function officeAgent(p) {
    return {id:p.agent_id,role:p.role,phase:p.phase,
      main:Boolean(p.coordinator&&p.role==='manager'),coordinator:Boolean(p.coordinator),
      selected:focused===p.agent_id,activity:p.task?.active_tool||p.task?.tool||taskGlyph(p),
      label:p.task?.active_tool||phaseName(p.phase)};
  }
  function currentRoom() {return floorRooms.find(room=>room.id===roomFocus)||floorRooms[0];}
  function renderRooms() {
    floorRooms=makeRooms();
    if(roomFocus&&!floorRooms.some(room=>room.id===roomFocus))roomFocus='';
    const selectedRoom=currentRoom();
    floor.hidden=mode!=='office';scene.hidden=false;annex.hidden=false;
    wrap.dataset.view='studio';
    $('hq-fit').disabled=!roomFocus&&floorScale===1;
    $('team-zoom').value=(roomFocus?zoom:floorScale)===1?'Fit studio':Math.round((roomFocus?zoom:floorScale)*100)+'%';
    const nav=$('studio-rooms');nav.hidden=mode!=='office'||floorRooms.length<2;
    const navSignature=JSON.stringify([roomFocus,floorRooms.map(room=>[room.id,room.people.map(p=>p.agent_id)])]);
    if(nav.dataset.signature!==navSignature){
      nav.dataset.signature=navSignature;
      nav.replaceChildren(...floorRooms.map(room=>{const b=button(room.title+' · '+room.people.length,()=>chooseRoom(room.id));b.dataset.room=room.id;b.setAttribute('aria-pressed',String(room.id===selectedRoom.id));return b;}));
    }
    const signature=JSON.stringify([focused,selectedRoom.people.map(p=>[p.agent_id,p.role,p.phase,p.responsibility,p.coordinator,taskGlyph(p)])]);
    if(annex.dataset.signature!==signature){
      annex.dataset.signature=signature;
      annex.replaceChildren(...selectedRoom.people.map(p=>{
        const b=button('',()=>focus(p.agent_id));b.className='hq-desk-button';b.dataset.agent=p.agent_id;b.setAttribute('aria-pressed',String(focused===p.agent_id));
        const portrait=el('img','hq-desk-portrait');portrait.alt='';portrait.width=32;portrait.height=32;
        if(typeof LocalAiOfficeScene!=='undefined')portrait.src=LocalAiOfficeScene.portrait(LocalAiOfficeScene.appearance(officeAgent(p)));
        const text=el('span');text.append(el('strong',null,p.agent_id),el('small',null,phaseName(p.phase)));
        b.append(portrait,text);b.title=[p.agent_id,p.role,phaseName(p.phase),p.responsibility].filter(Boolean).join(' · ');return b;
      }));
    }
    officeStage?.update({agents:selectedRoom.people.map(officeAgent),emptyLabel:current?'No agents match these filters':'Choose a team to see its workspace'});
    officeStage?.setViewport({room:0,zoom:roomFocus?zoom:floorScale});
    layoutFloor();showRadioActivity();
  }
  function updateWalking() {
    // A real phase update changes the desk action. We do not stage fake work or
    // send idle agents wandering just to make a room look busy.
    officeStage?.pause(!visible()||mode!=='office');
  }
  function showRadioActivity() {
    const now=performance.now();newMail=newMail.filter(message=>now-message.start<2500);
    officeStage?.update({communications:newMail});
  }

  setInterval(() => {
    if (!visible() || mode !== 'office') return;
    updateWalking();
    showRadioActivity();
  }, 700);
  new ResizeObserver(layoutFloor).observe(wrap);
  document.addEventListener('desktop-tab-changed', event => {
    if (event.detail === 'agents-tab') { refresh(true); layoutFloor(); } else officeStage?.pause(true);
  });
  document.addEventListener('visibilitychange', () => {officeStage?.pause(!visible()||mode!=='office');if(visible())refresh();});
  document.addEventListener('desktop-connector-changed', () => refresh());
  desktopReady.then(() => { renderSessions(); renderRooms(); });
  setInterval(()=>refresh(),5000);
  function validateTeamClientState(packet, checkMerge = false) {
    clientStateKeys(packet, ['version','drafts','view','pending_send']);
    if (packet.version !== 1 || !Array.isArray(packet.drafts) || packet.drafts.length > 512) throw new Error('Invalid team client state');
    for (const entry of packet.drafts) {
      clientStateKeys(entry, ['id','text','edited_at_ms']);
      if (!clientStateReference(entry.id,256) || !entry.id || typeof entry.text !== 'string' || new TextEncoder().encode(entry.text).length > 256 * 1024 || !Number.isSafeInteger(entry.edited_at_ms) || entry.edited_at_ms < 0) throw new Error('Invalid team draft');
    }
    const v = packet.view;
    clientStateKeys(v, ['selected','project','focused','mode','zoom','room','recipients']);
    if (![v.selected,v.project,v.focused,v.room].every(value => clientStateReference(value)) || !['office','roster'].includes(v.mode) || !Number.isFinite(v.zoom) || v.zoom < .6 || v.zoom > 1.8 || !Array.isArray(v.recipients) || v.recipients.length > 512 || !v.recipients.every(value => clientStateReference(value,256))) throw new Error('Invalid team view');
    if (packet.pending_send !== null) {
      clientStateKeys(packet.pending_send,['fingerprint','id']);
      if (!clientStateReference(packet.pending_send.id,256) || typeof packet.pending_send.fingerprint !== 'string' || new TextEncoder().encode(packet.pending_send.fingerprint).length > 256 * 1024) throw new Error('Invalid pending owner message reference');
    }
    if (clientStateSize(packet) > clientStateMaximumBytes) throw new Error('Team client state exceeds its transfer bound');
    if (checkMerge) {
      const combined = [...teamDrafts].map(([id,text]) => ({id,text,edited_at_ms:teamDraftEdits.get(id)||0})).concat(teamDraftAlternatives);
      for (const entry of packet.drafts) if (!combined.some(item=>item.id===entry.id&&item.text===entry.text&&item.edited_at_ms===entry.edited_at_ms)) combined.push(entry);
      if (combined.length > 512 || clientStateSize(combined) > clientStateMaximumBytes) throw new Error('Combined team drafts exceed their transfer bound');
    }
    return packet;
  }
  window.LocalAiTeamClientState = Object.freeze({
    version:1,
    validate:packet => validateTeamClientState(packet,true),
    capture() {
      if (current && $('team-draft').value !== (teamDrafts.get(current.id) || '')) editTeamDraft(current.id,$('team-draft').value);
      const drafts = [...teamDrafts].map(([id,text]) => ({id,text,edited_at_ms:teamDraftEdits.get(id)||0}));
      for (const entry of teamDraftAlternatives) if (!drafts.some(item => item.id===entry.id && item.text===entry.text && item.edited_at_ms===entry.edited_at_ms)) drafts.push({...entry});
      let pending = null;
      try { pending = JSON.parse(sessionStorage.getItem('local-ai-team-send') || 'null'); } catch { /* Invalid old browser cache is not replay authority. */ }
      return validateTeamClientState({version:1,drafts,view:{selected:pendingTeamView?.selected || selected, project:projectScope || '',focused,mode,zoom,room:roomFocus,recipients:[...recipients]},pending_send:pending});
    },
    restore(raw) {
      const packet = validateTeamClientState(raw,true);
      const combined = [...teamDrafts].map(([id,text]) => ({id,text,edited_at_ms:teamDraftEdits.get(id)||0})).concat(teamDraftAlternatives);
      for (const entry of packet.drafts) if (!combined.some(item=>item.id===entry.id&&item.text===entry.text&&item.edited_at_ms===entry.edited_at_ms)) combined.push(entry);
      if (combined.length > 512 || clientStateSize(combined) > clientStateMaximumBytes) throw new Error('Combined team drafts exceed their transfer bound');
      for (const entry of packet.drafts) {
        const present=teamDrafts.has(entry.id), existing=teamDrafts.get(entry.id)||'', edited=teamDraftEdits.get(entry.id)||0;
        if (present && existing===entry.text) {teamDraftEdits.set(entry.id,Math.max(edited,entry.edited_at_ms));continue;}
        if (present && (locallyEditedTeamDrafts.has(entry.id) || edited>entry.edited_at_ms || (edited===entry.edited_at_ms && (edited>0||existing)))) {
          if (!teamDraftAlternatives.some(item=>item.id===entry.id&&item.text===entry.text&&item.edited_at_ms===entry.edited_at_ms)) teamDraftAlternatives.push({...entry});
          continue;
        }
        teamDrafts.set(entry.id,entry.text);teamDraftEdits.set(entry.id,entry.edited_at_ms);teamDraftClock=Math.max(teamDraftClock,entry.edited_at_ms);
      }
      if (!teamViewEdited) {
        const v=packet.view; selected=v.selected; pendingTeamView=v;
        if (projects.has(v.project)) projectScope=v.project;
        focused=v.focused;zoom=v.zoom;roomFocus=v.room;
        recipients=new Set(v.recipients);recipientsInitialized=true;
        sessionStorage.setItem('local-ai-team',selected);
        sessionStorage.setItem('local-ai-hq-project',projectScope||'');
        setMode(v.mode); layoutFloor();
        if (current && current.id===selected) { $('team-draft').value=teamDrafts.get(current.id)||''; render(); }
      }
      if (packet.pending_send !== null && !sessionStorage.getItem('local-ai-team-send')) sessionStorage.setItem('local-ai-team-send',JSON.stringify(packet.pending_send));
      return {version:1,retained_drafts:packet.drafts.length,alternative_drafts:teamDraftAlternatives.length};
    },
  });
  return {refresh,continueChats};
})();
