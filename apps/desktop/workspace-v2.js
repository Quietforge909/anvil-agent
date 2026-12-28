"use strict";
// Responsive navigation only. Opening a view never moves an agent or its tools.
(() => {
  const toggle=document.getElementById('mobile-project-toggle');
  const sidebar=document.getElementById('workspace-sidebar');
  const backdrop=document.createElement('button');
  backdrop.className='workspace-backdrop';backdrop.type='button';backdrop.setAttribute('aria-label','Close projects and chats');
  document.body.append(backdrop);
  function drawer(open,restore=false){document.body.classList.toggle('mobile-sidebar-open',open);toggle.setAttribute('aria-expanded',String(open));if(open)sidebar.querySelector('button')?.focus();else if(restore)toggle.focus();}
  toggle.addEventListener('click',()=>drawer(!document.body.classList.contains('mobile-sidebar-open')));
  backdrop.addEventListener('click',()=>drawer(false,true));
  document.addEventListener('keydown',event=>{if(event.key==='Escape'&&document.body.classList.contains('mobile-sidebar-open')){event.preventDefault();drawer(false,true);}});
  sidebar.addEventListener('click',event=>{if(event.target.closest('[data-chat],[data-project],#open-settings,#open-schedules,#new-chat'))drawer(false);});
  document.addEventListener('desktop-tab-changed',event=>{if(['main-tab','agents-tab','hardware-tab'].includes(event.detail))drawer(false);});
  const wide=matchMedia('(min-width:640px)');wide.addEventListener('change',()=>{if(wide.matches)drawer(false);});
  const settingsIcons={general:'settings',projects:'folder',memory:'notebook',connector:'connection',skills:'notebook',information:'screen'};
  for(const [name,icon] of Object.entries(settingsIcons))document.querySelector(`#settings-${name}-tab svg`)?.replaceWith(PixelIcons.create(icon));
  const actionIcons={'add-files':'attach','send-message':'send','stop-task':'stop','queue-message':'queue','schedule-from-chat':'schedule','resume-task':'resume'};
  for(const [id,icon] of Object.entries(actionIcons)){const button=document.getElementById(id);const prior=button?.querySelector('svg');if(prior)prior.replaceWith(PixelIcons.create(icon));}
  PixelIcons.apply(document);
  if(DeviceSession.active)DeviceSession.ready.then(permissions=>{
    document.body.classList.add('paired-workspace');
    // Device pairing and credentials stay with the owner of this installation.
    for(const id of ['settings-devices-tab','memory-sync-settings','pair-form','copy-pairing-key']){const node=document.getElementById(id);if(node)node.hidden=true;}
    if(!permissions.owner_manage)for(const id of ['settings-projects-tab','settings-memory-tab','settings-connector-tab','settings-skills-tab','settings-storage-tab','new-project','change-chat-model']){const node=document.getElementById(id);if(node)node.hidden=true;}
    document.dispatchEvent(new CustomEvent('device-permissions-ready',{detail:permissions}));
  });
})();
