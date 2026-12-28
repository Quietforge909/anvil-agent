"use strict";
// UI-only restart continuity. Rust retains the bounded packet; it cannot send a prompt.
(() => {
  let ready=false, loading=false, saving=false, revision=0, last='', attempted='', timer=null, suppress=false;
  const fingerprint = value => JSON.stringify(value,(_,item)=>item && typeof item==='object' && !Array.isArray(item) ? Object.fromEntries(Object.keys(item).sort().map(key=>[key,item[key]])) : item);
  function notice(message) {const target=document.getElementById('announcement');if(target)target.textContent=message;}
  function capture() {suppress=true;try{return window.LocalAiClientState.capture();}finally{suppress=false;}}
  function schedule() {if(suppress||!ready)return;clearTimeout(timer);timer=setTimeout(flush,450);}
  async function initialize() {
    if(ready||loading||!connector?.native_desktop||!window.LocalAiClientState)return;
    loading=true;
    try {
      const status=await callConnector('/api/native/status');
      if(status.client_state_available!==true)return;
      const record=await callConnector('/api/native/client-state');
      if(!Number.isSafeInteger(record.revision)||record.revision<0)throw new Error('Invalid saved UI revision');
      revision=record.revision;
      if(record.packet!==null){suppress=true;try{window.LocalAiClientState.restore(record.packet);}finally{suppress=false;}}
      ready=true;last=record.packet===null?'':fingerprint(record.packet);schedule();
    } catch(error) {notice('Draft recovery unavailable. Current drafts remain on this device.');}
    finally {loading=false;}
  }
  async function flush() {
    if(!ready||saving)return;
    let packet,key;
    try {packet=capture();key=fingerprint(packet);}catch(error){notice('Drafts exceed the saved UI bound; current drafts remain on this device.');return;}
    if(key===last||key===attempted)return;
    saving=true;attempted=key;
    try {
      let saved;
      try {saved=await callConnector('/api/native/client-state',{expected_revision:revision,packet});}
      catch(error) {
        if(error.status!==409)throw error;
        const current=await callConnector('/api/native/client-state');
        if(!Number.isSafeInteger(current.revision)||current.revision<revision||current.packet===null)throw new Error('Invalid UI conflict state');
        suppress=true;try{window.LocalAiClientState.restore(current.packet);window.LocalAiClientState.restore(packet);}finally{suppress=false;}
        revision=current.revision;packet=capture();key=fingerprint(packet);attempted=key;
        saved=await callConnector('/api/native/client-state',{expected_revision:revision,packet});
      }
      if(!Number.isSafeInteger(saved.revision)||saved.revision!==revision+1)throw new Error('Invalid saved UI acknowledgement');
      revision=saved.revision;last=fingerprint(saved.packet);attempted='';
    } catch(error) {notice('Draft state changed or could not be saved. Local and recovered drafts are retained; edit again to retry.');}
    finally {saving=false;}
  }
  document.addEventListener('desktop-connector-changed',initialize);
  document.addEventListener('desktop-client-state-changed',schedule);
  document.addEventListener('input',schedule,true);
  document.addEventListener('visibilitychange',()=>{if(document.visibilityState==='hidden')flush();});
  setInterval(()=>{if(ready)flush();},2000);
  Promise.resolve().then(initialize);
})();
