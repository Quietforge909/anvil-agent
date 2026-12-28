"use strict";
// Durable slot state is owner controlled. Rendering and discovery never activate it.
window.AgentSlots = (() => {
  let inventory={agents:[],jobs:[]}, busy=false, signature="";
  const selected=new Map(), catalogs=new Map();
  const expandedDisabled=new Set();
  const terminal=new Set(['complete','failed','cancelled','needs_attention','waiting_choice','partial_failed','stale','chosen']);
  const modal=document.createElement('dialog');modal.className='connection-dialog agent-dialog';document.body.append(modal);
  const el=element;
  function btn(text,action,primary=false){return control(text,action,primary);}
  let editorRequest = null;
  function close(){editorRequest?.abort();editorRequest=null;modal.close();modal.replaceChildren();}
  function form(title){modal.replaceChildren();const n=el('form','connection-editor');const head=el('div','dialog-heading');const h=el('h2',null,title);h.id='agent-dialog-title';head.append(h,btn('×',close));n.append(head);modal.setAttribute('aria-labelledby',h.id);modal.append(n);return n;}
  function input(parent,label,type,value){const wrap=el('label','connection-field',label),n=el('input');n.type=type;n.value=value??'';wrap.append(n);parent.append(wrap);return n;}
  function select(parent,label,values,current){const wrap=el('label','connection-field',label),n=el('select');n.setAttribute('aria-label',label);for(const [id,name] of values)n.add(new Option(name,id));if(values.some(([id])=>String(id)===String(current)))n.value=current;wrap.append(n);parent.append(wrap);return n;}
  function name(a){return a.profile_name||a.profile;}
  function label(a){const host=connectionInventory?.connections.find(c=>c.id===a.connection_id)?.name||'Saved host';return `${a.id} · ${host} · ${name(a)} · ${(a.context_tokens/1024).toLocaleString()}K` + (a.state==='available'?'':` · ${a.state}`);}
  async function request(value){const result=await callConnector('/api/agents',value);notice.textContent=result.message||'Saved.';await refresh();return result;}
  async function refresh(){if(!connector||busy)return;busy=true;try{
    const next=await callConnector('/api/agents');const nextSignature=JSON.stringify(next);
    if(nextSignature!==signature){inventory=next;signature=nextSignature;renderConnections();connectionChoiceSignature='';drawConnectionChoice();
      if(typeof renderConversation==='function'&&currentChat())renderConversation(currentChat(),observedTask);}
  }catch(error){if(!connectionPanel.hidden)notice.textContent=error.message;}finally{busy=false;}}
  function selection(cid){if(!selected.has(cid))selected.set(cid,new Set());return selected.get(cid);}
  function nextId(connection){const prefix=connection.kind==='local'?'D':'P';const used=new Set([...(inventory.reserved_ids||[]),...inventory.agents.map(a=>a.id)]);for(let i=1;i<100;i++)if(!used.has(prefix+i))return prefix+i;return '';}
  async function edit(connection,agent=null){
    editorRequest?.abort();
    const scan = new AbortController(); editorRequest = scan;
    const scanTimeout = setTimeout(() => scan.abort(), 30000);
    const n=form(agent?'Edit '+agent.id:'Add agent · '+connection.name);const note=el('p','muted','Choose a GPU, profile and context. Saving keeps the slot disabled.');n.append(note);
    const id=input(n,'Agent ID','text',agent?.id||nextId(connection));id.required=true;id.maxLength=3;id.pattern='[A-Z][0-9]{1,2}';id.readOnly=Boolean(agent);
    const loading=el('p','muted','Scanning available GPUs and installed profiles…');n.append(loading);
    modal.showModal();
    try{
      const catalogKey=connection.id+':'+JSON.stringify(connection.configuration||{});
      const caps=catalogs.get(catalogKey)||await callConnector('/api/agents',{action:'catalog',connection_id:connection.id},{signal:scan.signal});catalogs.set(catalogKey,caps);
      clearTimeout(scanTimeout);
      if(!modal.open||editorRequest!==scan)return;loading.remove();
      const grid=el('div','agent-editor-grid');n.append(grid);
      const gpu=select(grid,'GPU',caps.gpus.map((g,i)=>[g.id,/GPU\s+\d+/i.test(g.name)?g.name:`${g.name} · GPU ${i}`]),agent?.gpu);
      const profile=select(grid,'Model profile',[],agent?.profile);profile.required=true;
      const context=input(grid,'Context per agent (tokens)','number',agent?.context_tokens||75776);context.step='1024';context.min='32768';context.required=true;
      let contextEdited=false;context.addEventListener('input',()=>{contextEdited=true;});
      const role=select(grid,'Role',[['worker','Worker'],['manager','Manager'],['unassigned','Unassigned']],agent?.role||'worker');
      const telemetry=el('p','muted agent-telemetry');n.append(telemetry);
      function drawProfiles(preferred){const device=caps.gpus.find(g=>g.id===gpu.value);profile.replaceChildren();
        for(const p of device?.profiles||[]){const option=new Option(p.name+(p.installed?'':' · runtime not installed'),p.id);option.disabled=!p.installed;profile.add(option);}
        if(!profile.options.length){const empty=new Option('No compatible profile installed','');empty.disabled=true;profile.add(empty);}
        const save=n.querySelector('button[type=submit]');if(save)save.disabled=!profile.value||agent?.can_edit===false;
        if([...profile.options].some(p=>p.value===preferred&&!p.disabled))profile.value=preferred;
        const measured=value=>typeof value==='number'&&Number.isFinite(value)&&value>=0?value.toLocaleString():'Not measured';
        telemetry.textContent=device?`${measured(device.free_mib)} / ${measured(device.vram_mib)} MiB VRAM free · ${measured(caps.ram_free_mib)} MiB host RAM available`: 'No supported GPU detected.';drawLimit();}
      function drawLimit(){const p=caps.gpus.find(g=>g.id===gpu.value)?.profiles.find(p=>p.id===profile.value);context.min=String(p?.minimum_context||32768);context.max=String(p?.context_ceiling||262144);if(!agent&&!contextEdited&&p?.default_context)context.value=String(p.default_context);}
      gpu.addEventListener('change',()=>drawProfiles());profile.addEventListener('change',drawLimit);drawProfiles(agent?.profile);
      const hint=el('p','scope-hint','Thinking, output, notes and compaction share the context window. Fit estimates are advisory.');n.append(hint);
      const planning=el('section','agent-fit-preview');planning.setAttribute('aria-live','polite');n.append(planning);
      const reserve=input(grid,'Planning VRAM reserve (MiB)','number',sessionStorage.getItem('local-ai-planning-reserve:'+connection.id)||1024);reserve.min='512';reserve.max='16384';reserve.step='256';
      const cohort=el('p','scope-hint');planning.append(cohort);const estimate=el('div','agent-fit-result');planning.append(estimate);
      let estimateTimer=null,estimateRevision=0;
      function draftConfiguration(a){return {id:a.id,connection_id:a.connection_id,gpu:a.gpu,profile:a.profile,context_tokens:a.context_tokens,role:a.role||'worker'};}
      function queueEstimate(){clearTimeout(estimateTimer);estimateTimer=setTimeout(async()=>{
        if(!modal.open||editorRequest!==scan||!profile.value||!gpu.value)return;
        const draft={id:id.value.trim().toUpperCase(),connection_id:connection.id,gpu:gpu.value,profile:profile.value,context_tokens:context.valueAsNumber,role:role.value};
        const others=inventory.agents.filter(a=>a.connection_id===connection.id&&a.id!==draft.id&&(a.enabled||selection(connection.id).has(a.id))).map(draftConfiguration);
        cohort.textContent=`Combined preview · ${others.length+1} agent${others.length?'s':''} · this draft + enabled or selected siblings`;
        if(!Number.isSafeInteger(context.valueAsNumber)||!Number.isSafeInteger(reserve.valueAsNumber)||!id.checkValidity()){estimate.textContent='Choose a valid ID, context and reserve to preview fit.';return;}
        const revision=++estimateRevision;estimate.textContent='Estimating from retained memory geometry…';
        try{const value=await callConnector('/api/agents',{action:'estimate',agents:[...others,draft],reserve_mib:reserve.valueAsNumber},{signal:scan.signal});
          if(!modal.open||editorRequest!==scan||revision!==estimateRevision)return;
          sessionStorage.setItem('local-ai-planning-reserve:'+connection.id,String(reserve.valueAsNumber));
          estimate.replaceChildren(el('p','scope-hint',capacityAssessment(value)));
          estimate.append(el('p','agent-telemetry',`${(value.total_context_tokens/1024).toLocaleString()}K total context · ${(value.reserve_mib/1024).toLocaleString()} GiB planning reserve`));
          for(const device of value.devices||[])estimate.append(el('p','agent-telemetry',capacityDevice(device)));
          if(value.recommendation){const r=value.recommendation;estimate.append(el('p','scope-hint',`Estimated recommendation: ${r.max_agents_at_worker_context??'no known fit'} agents at ${(r.worker_context_tokens/1024).toLocaleString()}K per worker, preserving manager contexts.`));if(r.max_worker_context_for_selected_count)estimate.append(el('p','scope-hint',`For this count: up to ${(r.max_worker_context_for_selected_count/1024).toLocaleString()}K per worker estimated. Manual choices remain available.`));}
          if(value.missing_inputs?.length)estimate.append(el('p','scope-hint','Not available yet: '+value.missing_inputs.join('; ')+'. You can still save this configuration.'));
          estimate.append(el('small','scope-hint','Estimated from retained geometry. Other GPU apps and peak buffers can change fit. Apply saved slots separately.'));
        }catch(e){if(modal.open&&editorRequest===scan&&revision===estimateRevision)estimate.textContent='Estimate unavailable: '+e.message+' You can still save the draft.';}
      },350);}
      for(const node of [id,context,reserve])node.addEventListener('input',queueEstimate);
      for(const node of [gpu,profile,role])node.addEventListener('change',queueEstimate);
      queueEstimate();
      const error=el('p','form-error');error.setAttribute('role','alert');n.append(error);
      const footer=el('div','dialog-actions');footer.append(btn('Cancel',close));const save=el('button','button primary','Save configuration');save.type='submit';save.disabled=!profile.value||agent?.can_edit===false;footer.append(save);n.append(footer);
      if(agent?.can_edit===false)error.textContent='Stop this agent’s running chat before changing its allocation.';
      n.addEventListener('submit',async e=>{e.preventDefault();save.disabled=true;error.textContent='';try{await request({action:'save',agent:{id:id.value.trim().toUpperCase(),connection_id:connection.id,gpu:gpu.value,profile:profile.value,context_tokens:context.valueAsNumber,role:role.value}});close();notice.textContent='Agent saved, disabled. No model was started.';}catch(e){error.textContent=e.message;save.disabled=false;}});
    }catch(e){
      if(!modal.open||editorRequest!==scan)return;
      loading.textContent=e.name==='AbortError'?'The profile list did not respond within 30 seconds. Your settings were not changed.':e.message;
      loading.setAttribute('role','alert');n.append(btn('Retry scan',()=>edit(connection,agent)));
    }finally{clearTimeout(scanTimeout);}
  }
  function confirmAction(title,text,action,label='Continue'){
    const n=form(title);n.append(el('p','muted',text));const error=el('p','form-error');n.append(error);
    const footer=el('div','dialog-actions');footer.append(btn('Cancel',close),btn(label,async()=>{try{await action();close();}catch(e){error.textContent=e.message;}},true));n.append(footer);modal.showModal();
  }
  function capacityNumber(value){return typeof value==='number'&&Number.isFinite(value)&&value>=0?value.toLocaleString():'Not measured';}
  function capacityAssessment(value){
    if(value.status==='measured_fit')return 'This exact configuration has retained full-platform measurements with the required reserve. Measurements are from validation, not current free VRAM.';
    if(value.status==='estimated_fit')return 'Estimated to fit with your planning reserve. This is advisory, not a peak-memory measurement.';
    if(value.status==='estimate_incomplete')return 'Context allocation is ready to review; some memory geometry is unavailable. Saving and normal setup remain available.';
    if(value.status==='needs_measurement')return 'No matching measurement is retained. Validate this configuration before enabling it.';
    return value.status==='does_not_fit'?'Estimated above the planning budget. Consider less context, fewer agents, or another GPU.':'Memory fit is not measured. This does not prevent saving or choosing a model.';
  }
  function capacityDevice(d){
    if(typeof d.measured_free_mib==='number'&&Number.isFinite(d.measured_free_mib))return `${d.gpu}: ${capacityNumber(d.measured_free_mib)} MiB minimum free during validation`;
    if(typeof d.estimated_used_mib==='number'&&typeof d.estimated_free_mib==='number')return `${d.gpu}: ${capacityNumber(d.estimated_used_mib)} MiB estimated use · ${capacityNumber(d.estimated_free_mib)} MiB estimated free`;
    return `${d.gpu}: fit not measured`;
  }
  function capacityChoice(choice){
    const contexts=choice.contexts;
    const counts=Array.isArray(contexts)?contexts.map(c=>typeof c==='number'?c:c.context_tokens):contexts&&typeof contexts==='object'?Object.values(contexts):[];
    const known=counts.length&&counts.every(c=>typeof c==='number'&&Number.isFinite(c)&&c>0);
    const amount=choice.uniform_context===false?(known?counts.map(c=>`${capacityNumber(c/1024)}K`).join(' + '):'mixed contexts'):
      typeof choice.context_each==='number'&&Number.isFinite(choice.context_each)&&choice.context_each>0?`${capacityNumber(choice.context_each/1024)}K each`:known?counts.map(c=>`${capacityNumber(c/1024)}K`).join(' + '):'context not measured';
    return `${capacityNumber(choice.agents)} agent${choice.agents===1?'':'s'} · ${amount} · ${choice.status} · ${capacityNumber(choice.min_free_mib)} MiB minimum free`;
  }
  function capacity(connection){
    const agents=inventory.agents.filter(a=>a.connection_id===connection.id&&!a.enabled);
    const n=form('Check concurrent capacity');n.append(el('p','muted','The selected profile is measured with at least 74K context per agent and your selected VRAM reserve (1 GiB per GPU by default). Current work is allowed to finish. This runs visible full-platform validation chats; all proposed agents remain disabled.'));
    const reference=select(n,'Reference agent',agents.map(a=>[a.id,label(a)]));const error=el('p','form-error');n.append(error);
    const go=el('button','button primary','Queue capacity check');go.type='submit';go.disabled=!agents.length;n.append(go);
    n.addEventListener('submit',async e=>{e.preventDefault();go.disabled=true;try{await request({action:'capacity',ids:[reference.value]});close();}catch(e){error.textContent=e.message;go.disabled=false;}});modal.showModal();
  }
  function mount(connection,body){
    if(connection.kind==='api')return;
    const panel=el('section','agent-panel');panel.setAttribute('aria-label','Agents on '+connection.name);
    const heading=el('div','agent-heading');const title=el('h3',null,'Agents');const add=btn('Add agent',()=>edit(connection));add.prepend(pixel('plus'));
    const capacityButton=btn('Benchmark capacity',()=>capacity(connection));capacityButton.prepend(pixel('scan'));heading.append(title,capacityButton,add);panel.append(heading);
    const agents=inventory.agents.filter(a=>a.connection_id===connection.id);
    panel.append(el('p','scope-hint','Each slot has its own profile and context. Detection never starts an agent.'));
    if(!agents.length)panel.append(el('p','muted agent-empty','No agent slots yet. Add one to choose its GPU and model.'));
    const list=el('div','agent-list');panel.append(list);
    const saved=el('details','connection-history');const savedRows=[];
    saved.open=expandedDisabled.has(connection.id);saved.addEventListener('toggle',()=>{if(saved.open)expandedDisabled.add(connection.id);else expandedDisabled.delete(connection.id);});
    for(const agent of agents){
      const row=el('div','agent-row');row.dataset.agent=agent.id;
      const check=el('input');check.type='checkbox';check.checked=selection(connection.id).has(agent.id);check.setAttribute('aria-label','Select '+agent.id);check.addEventListener('change',()=>{if(check.checked)selection(connection.id).add(agent.id);else selection(connection.id).delete(agent.id);});
      const identity=el('div','agent-identity');const title=el('strong',null,agent.id);const gpu=catalogs.get(connection.id)?.gpus.find(g=>g.id===agent.gpu);
      identity.append(title,el('span',null,name(agent)),el('small','muted',`${gpu?.name||agent.gpu_name||agent.gpu} · ${(agent.context_tokens/1024).toLocaleString()}K context · ${agent.role}`));
      const previousChats=(agent.retained_chats||[]).filter(chat=>chat.config_hash!==agent.config_hash);
      if(previousChats.length)identity.append(el('small','muted',`${previousChats.length} saved chat${previousChats.length===1?' retains':'s retain'} an earlier allocation. Use Apply saved profile in the chat after setup and enabling.`));
      if(!agent.enabled&&agent.cleanup?.status==='pending')identity.append(el('small','muted',agent.cleanup.message));
      const status=el('span','agent-status',agent.state);status.dataset.state=agent.state;status.title=agent.chat_name|| (agent.verified?'This configuration has retained validation.':'No retained test result.');
      const toggle=btn(agent.enabled?'Disable':'Enable',()=>request({action:'enable',id:agent.id,enabled:!agent.enabled}));toggle.disabled=false;toggle.title=agent.capacity_pending?'Choose a capacity result first.':toggle.disabled?'Validate this configuration first.':agent.enabled?'Stop its current task before disabling.':'Prepare this model service; no task is submitted.';
      const actions=el('details','connection-menu');const summary=el('summary',null,'•••');summary.setAttribute('aria-label','Actions for '+agent.id);actions.append(summary);
      const menu=el('div','connection-menu-actions');menu.append(btn('Edit configuration',()=>{actions.open=false;edit(connection,agent);}),btn('Remove slot',()=>{actions.open=false;confirmAction('Remove '+agent.id+'?','Remove this disabled slot. Saved chats, files and memory remain.',()=>request({action:'remove',id:agent.id}),'Remove slot');}));actions.append(menu);
      row.append(check,identity,status,toggle,actions);
      if(agent.enabled||agent.state==='working'||agent.cleanup?.status==='pending')list.append(row);else{saved.append(row);savedRows.push(agent);}
    }
    if(savedRows.length){saved.prepend(el('summary',null,`Disabled saved slots (${savedRows.length})`));panel.append(saved);}
    if(agents.length){const tools=el('div','agent-actions');tools.append(btn('Select all',()=>{selected.set(connection.id,new Set(agents.map(a=>a.id)));renderConnections();}),btn('Apply selected',()=>{const ids=[...selection(connection.id)];if(!ids.length)throw new Error('Select the saved agents to apply together.');const reserve=Number(sessionStorage.getItem('local-ai-planning-reserve:'+connection.id))||1024;confirmAction('Apply model allocation?',`Prepare the selected saved profiles with a ${(reserve/1024).toLocaleString()} GiB headroom target. No task is submitted. Stop selected active chats before applying; saved conversations retain their old allocation until you choose Apply saved profile.`,()=>request({action:'apply',ids,reserve_mib:reserve}),'Apply allocation');}),btn('Estimate selected',async()=>{const ids=[...selection(connection.id)];if(!ids.length)throw new Error('Select the agents to estimate together.');const agents=inventory.agents.filter(a=>ids.includes(a.id)).map(a=>({id:a.id,connection_id:a.connection_id,gpu:a.gpu,profile:a.profile,context_tokens:a.context_tokens,role:a.role||'worker'}));const value=await callConnector('/api/agents',{action:'estimate',agents,reserve_mib:Number(sessionStorage.getItem('local-ai-planning-reserve:'+connection.id))||1024});const n=form('Advisory configuration fit');n.append(el('p','muted',capacityAssessment(value)));
        for(const d of value.devices||[])n.append(el('p','agent-telemetry',capacityDevice(d)));if(value.missing_inputs?.length)n.append(el('p','scope-hint',value.missing_inputs.join('; ')));n.append(el('p','scope-hint','Planning only. No setup, benchmark, activation or allocation change was started.'),btn('Close',close));modal.showModal();}),btn('Optional benchmark',()=>{const ids=[...selection(connection.id)];if(!ids.length)throw new Error('Select the agents to validate together.');confirmAction('Validate this configuration?','This runs a short full-platform check in saved validation chats, preserving your selected VRAM reserve (1 GiB per GPU by default). Existing work is allowed to finish. Your agents remain disabled.',()=>request({action:'validate',ids}),'Queue validation');}));panel.append(tools);}
    for(const job of inventory.jobs.filter(j=>j.ids?.some(id=>agents.some(a=>a.id===id)))){
      const details=el('details','agent-job');details.open=!terminal.has(job.status);const summary=el('summary');summary.append(el('span',null,job.kind==='capacity'?'Capacity check':job.kind==='activate'?'Agent activation':'Configuration validation'),el('span','agent-status',job.status));details.append(summary,el('p','muted',job.message));
      if(!terminal.has(job.status)){const bar=el('span','agent-job-progress');bar.setAttribute('aria-hidden','true');const cancel=btn('Cancel setup',()=>request({action:'cancel',job_id:job.id}));cancel.disabled=job.can_cancel===false;details.append(bar,cancel);}
      if(job.status==='needs_attention' && (job.kind==='activate'||(job.kind==='capacity'&&job.can_cancel!==false)))details.append(btn('Resume setup',()=>request({action:'resume',job_id:job.id})));
      for(const choice of job.result?.choices||[]){const line=el('div','agent-capacity-choice');const use=btn(job.choice_pending&&choice.selectable===true?'Retry selection':'Use this configuration',()=>request({action:'use_capacity',job_id:choice.job_id||job.id,count:choice.agents}));use.disabled=choice.status!=='measured_fit'||job.status==='chosen'||(typeof choice.selectable==='boolean'?!choice.selectable:!terminal.has(job.status));if(use.disabled)use.title='Finish or cancel the capacity check and select a current measured configuration.';line.append(el('span',null,capacityChoice(choice)),use);details.append(line);
        const rates=(choice.per_agent||[]).map(a=>a.warm_runtime?.decode_tokens_per_second).filter(n=>Number.isFinite(n));
        if(rates.length)details.append(el('p','muted',`Warm output: ${Math.min(...rates).toFixed(1)}–${Math.max(...rates).toFixed(1)} tok/s per agent · runtime measurements`));}
      if(job.kind==='capacity'&&terminal.has(job.status)&&!job.result?.choices?.length)details.append(el('p','scope-hint','No measured configuration qualified. This does not establish the hardware limit.'));
      for(const failed of job.result?.failed_candidates||[])details.append(el('p','form-error',`${capacityNumber(failed.agents)} agent${failed.agents===1?'':'s'} · ${capacityNumber(failed.context_each/1024)}K each: ${failed.error||'Measurement did not qualify.'}`));
      panel.append(details);
    }
    // Agents are the primary controls; retain the legacy profile form below.
    body.prepend(panel);
  }
  function options(picker,chat){
    if(connector?.native_desktop){
      if(!chat.hostId && connector.native_agents?.length){
        for(const agent of connector.native_agents.filter(agent=>agent.configured===true)){
          picker.add(new Option(agent.id+' · '+name({profile:agent.model.profile_id}),'agent:'+agent.id));
        }
        return;
      }
      const saved=chat.hostId?chat.nativeAgentSelection:null;
      const id=chat.hostId?(saved?.id??chat.agentId):connector.native_default_agent_id;
      const model=chat.hostId?saved?.model:connector.native_selected_model;
      const ready=chat.hostId?saved?.configured===true:connector.native_chat_ready===true;
      if(id&&ready)picker.add(new Option(id+' · '+(model?name({profile:model.profile_id}):'saved profile'),'agent:'+id));
      return;
    }
    if(!chat.hostId&&!chat.agentId&&state.defaultAgentId){const a=inventory.agents.find(a=>a.id===state.defaultAgentId);if(a){chat.agentId=a.id;chat.connectionId=a.connection_id;}}
    const connections=connectionInventory?.connections||[];
    for(const connection of connections){const agents=inventory.agents.filter(a=>a.connection_id===connection.id&&a.enabled);if(!agents.length)continue;
      const group=document.createElement('optgroup');group.label=connection.name;
      const any=new Option('Any available agent · '+connection.name,'any:'+connection.id);any.disabled=!agents.some(a=>a.enabled&&a.state==='available');group.append(any);
      for(const a of agents){const option=new Option(label(chat.hostId&&chat.agentId===a.id&&chat.agentConfig?{...a,...chat.agentConfig}:a),'agent:'+a.id);option.disabled=!a.enabled||(a.state!=='available'&&a.chat_id!==chat.hostId);group.append(option);}picker.append(group);
    }
    if(chat.agentId&&chat.agentId!=='any'&&!inventory.agents.some(a=>a.id===chat.agentId))picker.add(new Option(chat.agentId+' · saved agent unavailable','agent:'+chat.agentId));
  }
  function choose(value,chat){
    if(connector?.native_desktop && !chat.hostId){
      const agent=connector.native_agents?.find(agent=>value==='agent:'+agent.id);
      if(agent){if(agent.configured!==true)return false;chat.agentId=agent.id;chat.connectionId=agent.connection_id;return true;}
    }
    if(connector?.native_desktop && !chat.hostId && value==='agent:'+connector.native_default_agent_id && connector.native_chat_ready){
      chat.agentId=connector.native_default_agent_id;chat.connectionId=connector.native_connection_id;
      return true;
    }
    if(value.startsWith('agent:')){const a=inventory.agents.find(a=>a.id===value.slice(6));if(!a)return false;chat.agentId=a.id;chat.connectionId=a.connection_id;chat.connectionName=connectionInventory.connections.find(c=>c.id===a.connection_id)?.name;state.defaultAgentId=a.id;state.defaultConnectionId=a.connection_id;return true;}
    if(value.startsWith('any:')){chat.agentId='any';chat.connectionId=value.slice(4);chat.connectionName=connectionInventory.connections.find(c=>c.id===chat.connectionId)?.name;state.defaultAgentId='';state.defaultConnectionId=chat.connectionId;return true;}return false;
  }
  function availability(chat,task){
    if(connector?.native_desktop){
      const bridgeReady = Boolean(connector?.pod_connected || connector?.local_chat_bridge);
      const saved=task && task.id===chat.hostId?task.native_agent_selection:chat.nativeAgentSelection;
      const agent=connector.native_agents?.find(agent=>agent.id===(chat.agentId||connector.native_default_agent_id));
      const ready=bridgeReady || (chat.hostId?saved?.configured===true:agent?agent.configured===true
        && (!chat.connectionId||chat.connectionId===agent.connection_id):connector.native_chat_ready===true
        && (!chat.agentId||chat.agentId===connector.native_default_agent_id)
        && (!chat.connectionId||chat.connectionId===connector.native_connection_id));
      return {allowed:ready,message:ready?'':saved||task?.native_core_bound
        ?'This saved chat needs its original native agent profile or an explicit takeover.'
        :'Choose an enabled model in Settings → Connections to start this chat.'};
    }
    if(!chat.agentId)return {allowed:true};
    if(chat.agentId==='any'){const available=inventory.agents.some(a=>a.connection_id===chat.connectionId&&a.enabled&&a.state==='available');return {allowed:available,message:available?'':'No enabled agent is available on this connection.'};}
    const a=inventory.agents.find(a=>a.id===chat.agentId);
    if(chat.hostId&&chat.agentHash&&a?.config_hash!==chat.agentHash)return {allowed:false,message:'This chat retains its previous agent profile. Enable the saved configuration, then choose Apply saved profile.'};
    if(!a?.enabled)return {allowed:false,message:chat.agentId+' is disabled. Open Settings → Connectors.'};
    if(a.state!=='available'&&a.chat_id!==chat.hostId)return {allowed:false,message:a.id+' is working in another chat. Choose an available agent.'};
    return {allowed:true};
  }
  document.addEventListener('desktop-connector-changed',refresh);
  document.addEventListener('desktop-tab-changed',e=>{if(e.detail==='settings-connector-tab')refresh();});
  setInterval(()=>{if(!document.hidden)refresh();},5000);
  function destinations(chat){return inventory.agents.filter(a=>a.enabled&&(a.state==='available'||a.chat_id===chat?.hostId)).map(a=>['agent:'+a.id,label(a)]);}
  function changed(chat){const a=inventory.agents.find(a=>a.id===chat.agentId);return Boolean(chat.hostId&&chat.agentHash&&a&&a.config_hash!==chat.agentHash);}
  function target(value){const a=inventory.agents.find(a=>'agent:'+a.id===value);return a?{connection_id:a.connection_id,agent_id:a.id}:{connection_id:value};}
  return {mount,options,choose,availability,refresh,destinations,target,changed,get managers(){return inventory.agents.filter(a=>a.role==='manager').map(a=>({peer_id:a.id,state:a.enabled?(a.state==='working'?'online':'configured'):'offline'}));},get signature(){return signature;}};
})();
