//! Bounded UI-only drafts and selection. Never chat, model or execution authority.
use super::*;
const MAX_BYTES:usize=1024*1024;
#[derive(Clone,Debug,Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClientStatePacket {version:u16,main:Main,#[serde(deserialize_with="required_nullable")] team:Option<Team>}
#[derive(Clone,Debug,Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct Main {drafts:Vec<Draft>,view:View}
#[derive(Clone,Debug,Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct Draft {id:String,local_id:String,local_only:bool,project:String,text:String,edited_at_ms:u64}
#[derive(Clone,Debug,Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct View {project:String,selected_chats:Vec<(String,String)>,page:String,tab:String,work_width:f64,work_collapsed:bool,focus:bool}
#[derive(Clone,Debug,Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct Team {version:u16,drafts:Vec<TeamDraft>,view:TeamView,#[serde(deserialize_with="required_nullable")] pending_send:Option<Pending>}
#[derive(Clone,Debug,Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct TeamDraft {id:String,text:String,edited_at_ms:u64}
#[derive(Clone,Debug,Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct TeamView {selected:String,project:String,focused:String,mode:String,zoom:f64,room:String,recipients:Vec<String>}
#[derive(Clone,Debug,Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct Pending {fingerprint:String,id:String}
#[derive(Clone,Debug,Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClientStateRecord {pub revision:u64,pub packet:Option<ClientStatePacket>}
fn required_nullable<'de,D,T>(deserializer:D)->std::result::Result<Option<T>,D::Error> where D:serde::Deserializer<'de>,T:Deserialize<'de>{Option::<T>::deserialize(deserializer)}
fn reference(value:&str,max:usize)->bool {value.encode_utf16().count()<=max&&!value.contains('\0')&&!matches!(value,"__proto__"|"prototype"|"constructor")}
fn clock(value:u64)->bool {value<=9_007_199_254_740_991}
impl ClientStatePacket {
 pub fn validate(&self)->Result<()> {
  let m=&self.main;let v=&m.view;
  if self.version!=1||serde_json::to_vec(self)?.len()>MAX_BYTES||m.drafts.len()>512||v.selected_chats.len()>512||!reference(&v.project,1024)||!reference(&v.tab,256)||!matches!(v.page.as_str(),"chat"|"schedules"|"settings")||!v.work_width.is_finite()||!(240.0..=540.0).contains(&v.work_width)||v.selected_chats.iter().any(|(p,c)|!reference(p,1024)||!reference(c,256)) {return Err(RegistryError::Invalid);}
  for d in &m.drafts {if d.id.is_empty()||d.local_id.is_empty()||!reference(&d.id,256)||!reference(&d.local_id,256)||!reference(&d.project,1024)||d.text.len()>256*1024||!clock(d.edited_at_ms){return Err(RegistryError::Invalid);}}
  if let Some(t)=&self.team {let v=&t.view;
   if t.version!=1||t.drafts.len()>512||v.recipients.len()>512||[&v.selected,&v.project,&v.focused,&v.room].iter().any(|s|!reference(s,1024))||!matches!(v.mode.as_str(),"office"|"roster")||!v.zoom.is_finite()||!(0.6..=1.8).contains(&v.zoom)||v.recipients.iter().any(|s|!reference(s,256)){return Err(RegistryError::Invalid);}
   if t.drafts.iter().any(|d|d.id.is_empty()||!reference(&d.id,256)||d.text.len()>256*1024||!clock(d.edited_at_ms)){return Err(RegistryError::Invalid);}
   if t.pending_send.as_ref().is_some_and(|p|!reference(&p.id,256)||p.fingerprint.len()>256*1024){return Err(RegistryError::Invalid);}
  }
  Ok(())
 }
}
impl OwnerUiRegistry {
 pub fn client_state(&self)->Result<ClientStateRecord> {
  let row:Option<(i64,String)>=self.db.query_row("SELECT revision,packet FROM client_state WHERE host=?",[&self.host_id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
  match row {None=>Ok(ClientStateRecord{revision:0,packet:None}),Some((revision,text))=>{if revision<1||!clock(revision as u64){return Err(RegistryError::Invalid);}let revision=revision as u64;let packet:ClientStatePacket=serde_json::from_str(&text)?;packet.validate()?;Ok(ClientStateRecord{revision,packet:Some(packet)})}}
 }
 pub fn save_client_state(&mut self,expected:u64,packet:ClientStatePacket)->Result<ClientStateRecord> {
  packet.validate()?;if expected>=9_007_199_254_740_991{return Err(RegistryError::Invalid);}
  let text=serde_json::to_string(&packet)?;
  let tx=self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
  let current:Option<i64>=tx.query_row("SELECT revision FROM client_state WHERE host=?",[&self.host_id],|r|r.get(0)).optional()?;
  if current.unwrap_or(0)!=expected as i64{return Err(RegistryError::Conflict);}
  let revision=expected+1;
  tx.execute("INSERT INTO client_state(host,revision,packet)VALUES(?,?,?) ON CONFLICT(host)DO UPDATE SET revision=excluded.revision,packet=excluded.packet",params![self.host_id,revision as i64,text])?;tx.commit()?;
  Ok(ClientStateRecord{revision,packet:Some(packet)})
 }
}
