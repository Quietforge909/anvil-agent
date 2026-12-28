"use strict";
// HTTP peer workspaces retain Web Crypto randomness even where randomUUID is
// restricted to secure origins. Keep the same UUID contract for chat/queue IDs.
if(typeof crypto!=='undefined'&&typeof crypto.randomUUID!=='function'&&typeof crypto.getRandomValues==='function'){
  Object.defineProperty(crypto,'randomUUID',{configurable:true,value:()=>{
    const bytes=crypto.getRandomValues(new Uint8Array(16));bytes[6]=(bytes[6]&15)|64;bytes[8]=(bytes[8]&63)|128;
    const hex=Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join('');
    return `${hex.slice(0,8)}-${hex.slice(8,12)}-${hex.slice(12,16)}-${hex.slice(16,20)}-${hex.slice(20)}`;
  }});
}
// A peer-hosted workspace uses its scoped device credential, never that host's
// owner bearer. Data and execution remain on the host serving this workspace.
const DeviceSession=(()=>{
  let token='';const fragment=new URLSearchParams(location.hash.slice(1));
  try{token=fragment.get('device_connect')||sessionStorage.getItem('local-ai-device-session')||'';}catch{}
  if(!/^[0-9a-f]{64}$/i.test(token))token='';
  if(fragment.has('device_connect')){try{if(token)sessionStorage.setItem('local-ai-device-session',token);}catch{}fragment.delete('device_connect');history.replaceState(null,'',location.pathname+location.search+(fragment.size?'#'+fragment.toString():''));}
  const direct=window.fetch.bind(window);
  let permissions={};
  const ready=token?direct('/api/device-peer/status',{method:'POST',headers:{Authorization:'Device '+token,'Content-Type':'application/json'},body:'{}',cache:'no-store'})
    .then(async response=>{if(!response.ok)throw new Error('Paired device is unavailable');permissions=(await response.json()).permissions||{};return permissions;}).catch(()=>permissions):Promise.resolve(permissions);
  const base64=bytes=>{let text='';for(let i=0;i<bytes.length;i+=16384)text+=String.fromCharCode(...bytes.subarray(i,i+16384));return btoa(text);};
  async function hostFetch(path,options={}){
    const url=new URL(path,location.href);
    if(!token||url.origin!==location.origin||(!url.pathname.startsWith('/api/')&&url.pathname!=='/healthz')||url.pathname.startsWith('/api/device-peer/'))return direct(path,options);
    const headers={};for(const [name,value] of new Headers(options.headers||{}))if(['content-type','accept','range','if-none-match'].includes(name))headers[name]=value;
    let bytes=new Uint8Array();
    if(options.body!=null){if(options.body instanceof Blob)bytes=new Uint8Array(await options.body.arrayBuffer());else if(options.body instanceof ArrayBuffer)bytes=new Uint8Array(options.body);else if(ArrayBuffer.isView(options.body))bytes=new Uint8Array(options.body.buffer,options.body.byteOffset,options.body.byteLength);else bytes=new TextEncoder().encode(String(options.body));}
    return direct('/api/device-peer/ui',{method:'POST',headers:{Authorization:'Device '+token,'Content-Type':'application/json'},body:JSON.stringify({method:options.method||'GET',path:url.pathname+url.search,headers,body_base64:base64(bytes)}),signal:options.signal,cache:'no-store'});
  }
  return Object.freeze({active:Boolean(token),fetch:hostFetch,ready,get permissions(){return {...permissions};}});
})();
const desktopFetch=DeviceSession.fetch;
