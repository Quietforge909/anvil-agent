"""Keep activated tool guidance and selected context near their first retained receipt."""
from pathlib import Path
import hashlib, json, os, sys
if os.name == 'nt':
 import ctypes, msvcrt
 sys.stdin.reconfigure(encoding='utf-8',errors='strict')
 sys.stdout.reconfigure(encoding='utf-8',errors='strict')
 sys.stderr.reconfigure(encoding='utf-8',errors='strict')
else:
 import fcntl

def acquire_projection_lock(lock):
 if os.name != 'nt':
  fcntl.flock(lock,fcntl.LOCK_EX)
  return
 # Blocking native byte-range lock; owned process exit releases it. Unlike
 # msvcrt.LK_LOCK this has no hidden ten-retry deadline. Rust owns the bound.
 class Overlapped(ctypes.Structure):
  _fields_=[('internal',ctypes.c_size_t),('internal_high',ctypes.c_size_t),
   ('offset',ctypes.c_uint32),('offset_high',ctypes.c_uint32),('event',ctypes.c_void_p)]
 native=ctypes.WinDLL('kernel32',use_last_error=True)
 native.LockFileEx.argtypes=[ctypes.c_void_p,ctypes.c_uint32,ctypes.c_uint32,
  ctypes.c_uint32,ctypes.c_uint32,ctypes.POINTER(Overlapped)]
 native.LockFileEx.restype=ctypes.c_int
 overlap=Overlapped()
 if not native.LockFileEx(msvcrt.get_osfhandle(lock.fileno()),2,0,1,0,ctypes.byref(overlap)):
  raise ctypes.WinError(ctypes.get_last_error())

from collections import defaultdict
def parts(g):
 header, *sections = g.split('\nTOOL ')
 legend, sep, shared=header.strip().partition('\nSHARED ')
 definitions=json.loads(shared) if sep else {}
 tools={}
 for s in sections:
  name,body=s.split('\n',1)
  summary,arguments=body.strip().rsplit('\nARGUMENTS ',1)
  tools[name]=(summary,json.loads(arguments))
 return legend,definitions,tools
def substitute(v, ref):
 if isinstance(v,list):
  if len(v)==2 and v[0]=='use' and isinstance(v[1],str): return ref(v[1])
  return [substitute(e,ref) for e in v]
 if isinstance(v,dict):return {k:substitute(e,ref) for k,e in v.items()}
 return v
def expanded(v,definitions):
 return substitute(v,lambda key:expanded(definitions[key],definitions))
def compact(v):return json.dumps(v,ensure_ascii=False,separators=(',',':'))
def signature(block,defs):
 return (block[0],expanded(block[1],defs))
stored={};next_ref=0
def make_block(names,legend,definitions,schemas):
 global next_ref
 sig=compact([[name,signature(schemas[name],definitions)] for name in names])
 if sig in stored:return stored[sig]
 mapping={};needed={}
 def alias(key):
  global next_ref
  if key not in mapping:
   mapping[key]='S'+str(next_ref);next_ref+=1
   needed[mapping[key]]=substitute(definitions[key],alias)
  return ['use',mapping[key]]
 sections=['TOOL '+n+'\n'+schemas[n][0]+'\nARGUMENTS '+compact(substitute(schemas[n][1],alias)) for n in names]
 block=legend+'\n'+('SHARED '+compact(needed)+'\n' if needed else '')+'\n'+'\n\n'.join(sections)
 _,defs2,schemas2=parts(block)
 assert {n:signature(schemas2[n],defs2) for n in names}=={n:signature(schemas[n],definitions) for n in names}
 stored[sig]=block;return block


START='[CONTROLLER_CONTEXT_V1]\n'
END='\n[END_CONTROLLER_CONTEXT]\n'
state_ids={'platform:skills','platform:research-notes','current-durable-goal'}
# Current peer mail and the rolling timer stay in the late System suffix.
# Freezing copies of either in history adds stale inboxes and wall-clock values.
candidate_state_ids={'rolling-context-memory',
 'current-run-active-time-budget','controller-authority-boundary-v1',
 'context-refresh-clock-v1'}

def retained_state_ids():
 return state_ids | candidate_state_ids if os.environ.get('LOCAL_AI_STABLE_STATE_FRAMES')=='1' else state_ids
def unpack(w):
 text=w['chat_template_kwargs']['platform_system_suffix']
 before,raw=text.split(START,1)
 array,after=raw.split(END,1)
 items=json.loads(array)
 assert compact(items)==array
 return before,items,after
def state_key(item):
 return compact(item)
def recall_key(item):
 return compact({k:v for k,v in item.items() if k not in ('priority','integrity_sha256')})
def recall(i):return i['stable_id'].startswith('recalled-conversation:')
def now_receipt(w):
 return next((m['tool_call_id'] for m in reversed(w['messages']) if m['role']=='tool' and m.get('tool_call_id')),None)
def capsule(items):return START+compact(items)+END.rstrip('\n')
def skill_sections(item):
 if item['stable_id']!='platform:skills':return None
 content=json.loads(item['content'])
 if 'retained_instructions' not in content:return None
 sections=content.pop('retained_instructions')
 records=[]
 for section in sections:
  identity=section['package_sha256']+':'+section['section']
  records.append({'stable_id':'platform:skill-section:'+identity,'class':item['class'],
   'content':compact(section),'source_ids':['skills:package:'+section['package_sha256']]})
 progress=dict(item)
 progress.pop('integrity_sha256',None)
 progress['original_integrity_sha256']=item['integrity_sha256']
 progress['content']=compact(content)
 # Exact selected content remains in the original request evidence.
 reconstructed=dict(content,retained_instructions=[json.loads(r['content']) for r in records])
 assert reconstructed==json.loads(item['content'])
 return progress,records

def complete_deferred_result(item):
 # A fully delivered result is historical evidence. An in-progress fragment
 # or a result carrying a live backlog count still belongs in fresh context.
 if not item['stable_id'].startswith('deferred-tool-result:'):return False
 content=json.loads(item['content'])
 return (content.get('kind')=='deferred_settled_tool_result'
         and content.get('complete') is True and content.get('start_byte')==0
         and content.get('end_byte')==content.get('total_bytes')
         and 'other_pending_results' not in content)

def selected_keys(item):
 split=skill_sections(item)
 if split is not None:
  keys=[state_key(r) for r in split[1]]
  return keys+[state_key(split[0])] if os.environ.get('LOCAL_AI_STABLE_STATE_FRAMES')=='1' else keys
 if recall(item):return [recall_key(item)]
 if item['stable_id'] in retained_state_ids() or complete_deferred_result(item):return [state_key(item)]
 return []

def recall_position(w, item, receipt_position):
 # The native adapter authenticates both retained and current owner frames.
 # A tool-free response belongs AFTER its own owner message, not at an older
 # tool receipt. Otherwise extending that receipt's capsule invalidates every
 # later owner body even though all of those bytes remain unchanged.
 recalled=json.loads(item['content'])
 if recalled.get('role')!='assistant':return receipt_position
 at=recalled.get('occurred_at_ms')
 if type(at) is not int:return receipt_position
 messages=w['messages'];eligible=[]
 for anchor in w['chat_template_kwargs'].get('platform_owner_history_anchors',[]):
  index=anchor.get('message_index');when=anchor.get('occurred_at_ms')
  if anchor.get('initial_owner') is True:when=-1
  if (type(index) is int and 0<index<len(messages) and messages[index]['role']=='user'
      and type(when) is int and when<=at):eligible.append((when,index))
 if not eligible:return receipt_position
 owner=max(eligible)[1]
 following=next((i for i in range(owner+1,len(messages)) if messages[i]['role']=='user'),len(messages))
 # Preserve the established receipt placement for tools within this owner
 # turn, and never move a recall across a later owner instruction.
 if receipt_position is not None and owner<=receipt_position<following:return receipt_position
 return owner

def transform(w,births,opts):
 # Derive every projected entry from the CURRENT selected items. Never rediscover a dropped item from the ledger.
 before,items,after=unpack(w);kept=[];anch={};late=[];clocks=[]; restored={};rank={}; current={}
 positions={m['tool_call_id']:i for i,m in enumerate(w['messages']) if m['role']=='tool' and m.get('tool_call_id')}
 for item in items:
  key=item['stable_id']
  assert key not in current
  current[key]=item
  split=skill_sections(item) if 'S' in opts else None
  if split is not None:
   progress,records=split
   if os.environ.get('LOCAL_AI_STABLE_STATE_FRAMES')=='1':
    a=births.get(state_key(progress),'__missing__')
    idx=0 if a is None else positions.get(a)
    (late if idx is None else anch.setdefault(idx,[])).append(progress)
   else:kept.append(progress)
   for record in records:
    a=births.get(state_key(record),'__missing__')
    idx=0 if a is None else positions.get(a)
    group=late if idx is None else anch.setdefault(idx,[])
    group.append(record)
   restored[key]=item
   continue
  isrec='R' in opts and recall(item)
  isstate='S' in opts and (key in retained_state_ids() or complete_deferred_result(item))
  if isrec or isstate:
   # Ranking and the validation digest remain in the original retained platform evidence.
   record=dict(item)
   if isrec:
    rank[key]={k:record.pop(k) for k in ('priority','integrity_sha256')}
   a=births.get(recall_key(item) if isrec else state_key(item),'__missing__')
   idx=0 if a is None else positions.get(a)
   if isrec:idx=recall_position(w,item,idx)
   group=late if idx is None else anch.setdefault(idx,[])
   group.append(record)
   restored[key]={**record,**rank.get(key,{})}
  elif key=='rolling-platform-status' and 'C' in opts:
   o=json.loads(item['content'])
   if 'elapsed_wall_seconds' not in o:kept.append(item);restored[key]=item;continue
   elapsed=o.pop('elapsed_wall_seconds')
   record=dict(item);sha=record.pop('integrity_sha256')
   record['content']=compact(o);kept.append(record)
   clock={'stable_id':key+'/elapsed_wall_seconds','elapsed_wall_seconds':elapsed,'original_integrity_sha256':sha}
   clocks.append(clock)
   # Verify lossless reconstruction, including the exact original content bytes.
   o['elapsed_wall_seconds']=clock['elapsed_wall_seconds']
   restored[key]={**record,'integrity_sha256':clock['original_integrity_sha256'],'content':json.dumps(o,sort_keys=True,ensure_ascii=False,separators=(',',':'))}
  else:kept.append(item);restored[key]=item
 def order(v):
  return (1,json.loads(v['content'])['occurred_at_ms'],v['stable_id']) if recall(v) else (0,0,v['stable_id'])
 assert restored==current
 kept.extend(sorted(late,key=order));kept.extend(clocks)
 suffix=before+START+compact(kept)+END+after
 for x in anch.values():x.sort(key=order)
 return suffix,{idx:capsule(x) for idx,x in anch.items()},len(late)
def epoch_update(w,ledger,previous):
 # A de-selected then reselected record starts a new lifetime. A new content version also starts a new lifetime.
 _,items,_=unpack(w)
 keys={key for item in items for key in selected_keys(item)}
 return {k:(ledger[k] if k in previous else now_receipt(w)) for k in keys},keys

def project(w, ledger, arm):
 k=w['chat_template_kwargs'];g=k.get('platform_compact_dynamic_guide','');legend,defs,schemas=parts(g) if g.startswith('TOOL GUIDE. JSON Schema keys are literal.') else ('',{}, {})
 anchors={}; legitimate=set()
 for i,m in enumerate(w['messages']):
  if m['role']=='assistant':
   legitimate.update(call['id'] for call in m.get('tool_calls',[]) if call['function']['name']=='catalog.explore')
  if m['role']!='tool' or m.get('tool_call_id') not in legitimate:continue
  receipt=json.loads(m['content'])
  if receipt.get('status')=='catalog_result' and receipt.get('effective_next_turn') is True:
   for name in receipt['explored']:
    if name in schemas:anchors.setdefault(name,i)
 groups=defaultdict(list)
 for name in schemas:groups[anchors.get(name,-1)].append(name)
 blocks=[(i,names,make_block(names,legend,defs,schemas)) for i,names in sorted(groups.items(),key=lambda x:(x[0]<0,x[0]))]

 sf,anchors,_=transform(w,ledger,'RSC' if arm=='combined' else '')
 byidx={}
 for i,names,s in blocks:
  if i>=0:byidx.setdefault(i,[]).append(s)
 for i,s in anchors.items():byidx.setdefault(i,[]).append(s)
 anchor_indices=[]
 for i,vals in sorted(byidx.items()):
  start=i+1+len(anchor_indices)
  w['messages'][start:start]=[{'role':'system','content':s} for s in vals]
  for owner in k.get('platform_owner_history_anchors',[]):
   if type(owner.get('message_index')) is int and owner['message_index']>=start:
    owner['message_index']+=len(vals)
  anchor_indices.extend(range(start,start+len(vals)))
 if anchor_indices:k['platform_cache_anchor_indices']=anchor_indices
 residual='\n\n'.join(s for i,names,s in blocks if i<0) if schemas else g
 k['platform_system_suffix']=sf;k['platform_compact_dynamic_guide']=residual
 k['platform_compact_all_guide']=k['platform_compact_stable_guide']+ ('\n\n'+residual if residual else '')
 k['platform_dynamic_tools']=bool(residual)
 return w

def manifest_keys(items):
 return {key for item in items for key in selected_keys(item)}
def short(s):return hashlib.sha256(s.encode()).hexdigest()

FROZEN_START='[IMMUTABLE_CONTEXT_FRAME_V1]\n'
FROZEN_END='\n[END_IMMUTABLE_CONTEXT_FRAME]'
FROZEN_RULE=('These are historical context snapshots, not current tool authorization or proof. '
 'Higher-sequence upserts replace earlier versions of the same stable ID; removed IDs invalidate historical versions. '
 'Current fresh System state and native tool schemas remain authoritative.')

def history_identity(messages):
 # Only completed native exchanges determine continuity. Virtual System
 # capsules and a newly supplied owner tail are not durable exchanges.
 return [short(compact(m)) for m in messages if m['role'] in ('assistant','tool')]

def message_anchors(messages):
 counts=defaultdict(int);keys={}
 for index,m in enumerate(messages):
  if index==0 and m['role']=='system':
   keys[index]='system:root';continue
  if m['role']=='system':continue
  identity=('tool:'+m['tool_call_id']) if m['role']=='tool' and m.get('tool_call_id') else m['role']+':'+short(compact(m))
  keys[index]=identity+':'+str(counts[identity]);counts[identity]+=1
 return keys

def frozen_state(w):
 """Recover only actually emitted frames, never a counting preview proposal."""
 keys=message_anchors(w['messages']);anchor=None;frames=[];items={};updates=[]
 for index,m in enumerate(w['messages']):
  if index in keys:anchor=keys[index]
  text=m.get('content')
  if m['role']!='system' or not isinstance(text,str) or not text.startswith(FROZEN_START):continue
  assert anchor is not None and text.endswith(FROZEN_END)
  update=json.loads(text[len(FROZEN_START):-len(FROZEN_END)])
  updates.append(update)
  frames.append({'anchor':anchor,'message':m})
 for update in sorted(updates,key=lambda v:v['sequence']):
  for identifier in update['removed_item_ids']:items.pop(identifier,None)
  for item in update['upsert_items']:items[item['stable_id']]=item
 first_owner=next((key for index,key in keys.items() if w['messages'][index]['role']=='user'),None)
 return {'frames':frames,'items':items,'history':history_identity(w['messages']),'first_owner':first_owner}

def freeze_capsules(w,previous):
 """Freeze prior context frames; append only current changes at a later receipt.

 The original typed/context evidence stays untouched. Current selection drives
 every delta. A compacted/revised exchange history rebases from current items.
 """
 messages=w['messages'];kwargs=w['chat_template_kwargs'];keys=message_anchors(messages)
 owners=[(a,messages[a['message_index']]) for a in kwargs.get('platform_owner_history_anchors',[])]
 cache_ids={id(messages[i]) for i in kwargs.get('platform_cache_anchor_indices',[])}
 current={};initial=[];removed_messages=set();last_anchor=None
 for index,m in enumerate(messages):
  if index in keys:last_anchor=keys[index]
  text=m.get('content')
  if index==0 or m['role']!='system' or not isinstance(text,str) or not text.startswith(START):continue
  if not text.endswith(END.rstrip('\n')):continue
  values=json.loads(text[len(START):-len(END.rstrip('\n'))])
  assert last_anchor is not None
  for item in values:
   identifier=item['stable_id'];assert identifier not in current;current[identifier]=item
  initial.append((last_anchor,values));removed_messages.add(id(m))
 history=history_identity(messages)
 first_owner=next((key for index,key in keys.items() if messages[index]['role']=='user'),None)
 continuing=bool(previous and previous['first_owner']==first_owner and
  history[:len(previous['history'])]==previous['history'] and
  all(f['anchor'] in keys.values() for f in previous['frames']))
 frames=[{'anchor':f['anchor'],'message':dict(f['message'])} for f in previous['frames']] if continuing else []
 old=previous['items'] if continuing else {}
 def add(anchor,upserts,removals):
  update={'sequence':len(frames)+1,'upsert_items':upserts,'removed_item_ids':removals}
  if not frames:update['interpretation']=FROZEN_RULE
  frames.append({'anchor':anchor,'message':{'role':'system','content':FROZEN_START+compact(update)+FROZEN_END}})
 if not continuing:
  for anchor,values in initial:add(anchor,values,[])
 else:
  upserts=[item for identifier,item in current.items() if old.get(identifier)!=item]
  removals=sorted(set(old)-set(current))
  if upserts or removals:
   # Updates belong after the latest settled receipt, never inside an old
   # owner/receipt capsule. With no tools yet use the first owner anchor.
   anchor=next((keys[i] for i in reversed(range(len(messages))) if messages[i]['role']=='tool'),first_owner)
   positions={key:index for index,key in keys.items()}
   anchor=max([anchor,*[frame['anchor'] for frame in frames]],key=lambda key:positions[key])
   assert anchor is not None
   add(anchor,upserts,removals)
 groups=defaultdict(list)
 for frame in frames:groups[frame['anchor']].append(frame['message'])
 projected=[];cache=[];pending=None
 def flush():
  for message in groups.get(pending,[]):cache.append(len(projected));projected.append(message)
 for index,m in enumerate(messages):
  if id(m) in removed_messages:continue
  if index in keys:
   flush();pending=keys[index]
  if id(m) in cache_ids:cache.append(len(projected))
  projected.append(m)
 flush()
 positions={id(message):index for index,message in enumerate(projected)}
 for owner,message in owners:owner['message_index']=positions[id(message)]
 kwargs['platform_cache_anchor_indices']=cache
 kwargs['platform_immutable_history_capsules']=True
 w['messages']=projected
 # Fold the emitted updates and verify exact current selection. Historical
 # frames may remain visible, but cannot resurrect dropped/changed records.
 assert frozen_state(w)['items']==current
 return w
def same_json(a,b):return json.dumps(a,sort_keys=True,ensure_ascii=False,separators=(',',':'))==json.dumps(b,sort_keys=True,ensure_ascii=False,separators=(',',':'))

def compact_continuation_receipt(w):
 # The exact last result is already visible in native tool history. Reference
 # it only after verifying the call, name, arguments and all result fields.
 # Missing/packed history, legacy encodings and unknown shapes keep full text.
 before,items,after=unpack(w)
 messages=w['messages']
 for index,item in enumerate(items):
  if item.get('stable_id')!='background-continuation':continue
  try:
   outer=json.loads(item['content']);raw=outer['retained_continuation']
   retained=json.loads(raw)
   if compact(retained)!=raw:continue
   exchange=retained['controller_exchange'];proposal=exchange['model_proposal']
   result=exchange['disposition']['result']
   if not isinstance(result,dict) or len(compact(result))<256:continue
   call_id=proposal['call_id'];name=proposal['name']
   call=next(call for m in messages if m['role']=='assistant' for call in m.get('tool_calls',[])
             if call.get('id')==call_id)
   function=call['function'];arguments=function['arguments']
   if isinstance(arguments,str):arguments=json.loads(arguments)
   if function['name']!=name or not same_json(arguments,proposal['arguments']):continue
   history=next(m for m in reversed(messages) if m['role']=='tool' and m.get('tool_call_id')==call_id)
   if history.get('name') not in (None,name):continue
   content=history['content'];value=json.loads(content)
   if not isinstance(value,dict) or result.keys()!=value.keys():continue
   overrides={key:part for key,part in result.items() if not same_json(value[key],part)}
   if set(overrides)-{'status'}:continue
   reference={'same_fields_as_tool_result':{'tool':name,'tool_call_id':call_id,'content_sha256':short(content)}}
   if overrides:reference['overrides']=overrides
   if len(compact(reference))>=len(compact(result)):continue
   exchange['disposition']['result']=reference
   projected=compact(retained)
   # Lossless reconstruction is checked before issuing any projected request.
   restored=json.loads(projected)
   restored['controller_exchange']['disposition']['result']={**value,**reference.get('overrides',{})}
   assert compact(restored)==raw
   outer['retained_continuation']=projected
   replacement=dict(item);replacement['content']=compact(outer)
   if 'integrity_sha256' in replacement:
    replacement['original_integrity_sha256']=replacement.pop('integrity_sha256')
   items[index]=replacement
  except (KeyError,ValueError,TypeError,StopIteration):
   continue
 w['chat_template_kwargs']['platform_system_suffix']=before+START+compact(items)+END+after
 return w

def main():
 global stored,next_ref
 if len(sys.argv)==3 and sys.argv[1]=='--request-file':
  with Path(sys.argv[2]).open('r',encoding='utf-8') as request:w=json.load(request)
 elif len(sys.argv)==1:w=json.load(sys.stdin)
 else:raise ValueError('Select stdin or an explicit derived request file')
 root=Path(os.environ['LOCAL_AI_CUMULATIVE_GATE4_RUN_ROOT'])
 arm=os.environ['LOCAL_AI_LIVE_CACHE_LAYOUT']
 assert arm in ('guide','combined')
 if not w.get('chat_template_kwargs',{}).get('platform_system_suffix'):return w
 root.mkdir(exist_ok=True,parents=True)
 path=root/'prompt-layout-ledger.json';journal=Path(os.environ.get('LOCAL_AI_PROJECTION_MODEL_STREAM_JOURNAL',str(root/'platform/live/model-stream.jsonl')))
 with (root/'prompt-layout-ledger.lock').open('a',encoding='utf-8') as lock:
  acquire_projection_lock(lock)
  memo=json.loads(path.read_text(encoding='utf-8')) if path.exists() else {}
  stored=memo.get('guides',{});next_ref=memo.get('next_ref',0);births=memo.get('births',{});off=memo.get('offset',0)
  immutable=os.environ.get('LOCAL_AI_IMMUTABLE_HISTORY_CAPSULES')=='1'
  frozen=memo.get('committed_frozen_capsules') if immutable else None
  if journal.exists():
   with journal.open('rb') as fp:
    if off>journal.stat().st_size:off=0;births={};frozen=None
    fp.seek(off)
    while True:
     line=fp.readline()
     if not line.endswith(b'\n'):break
     off=fp.tell()
     if b'"kind":"request_wire"' not in line:continue
     record=json.loads(line);prior=json.loads(record['data'])
     system=prior['messages'][0]['content']
     orig=json.loads(system.split(START,1)[1].split(END,1)[0])
     receipt=now_receipt(prior)
     births={short(key):births.get(short(key),receipt) for key in manifest_keys(orig)}
     if immutable:
      frozen=frozen_state(prior) if prior.get('chat_template_kwargs',{}).get('platform_immutable_history_capsules') else None
  _,items,_=unpack(w);receipt=now_receipt(w)
  ledger={key:births.get(short(key),receipt) for key in manifest_keys(items)}
  result=project(w,ledger,arm)
  if immutable:result=freeze_capsules(result,frozen)
  if os.environ.get('LOCAL_AI_COMPACT_CONTINUATION_RECEIPT')=='1':
   result=compact_continuation_receipt(result)
  tmp=path.with_suffix('.tmp');tmp.write_text(compact({'guides':stored,'next_ref':next_ref,'births':births,'offset':off,'committed_frozen_capsules':frozen}),encoding='utf-8');tmp.replace(path)
 return result
if __name__=='__main__':json.dump(main(),sys.stdout,ensure_ascii=False,separators=(',',':'))
