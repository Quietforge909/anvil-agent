use super::*;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Save {expected_revision:u64,packet:crate::owner_ui_registry::ClientStatePacket}
impl OwnerApi {
 pub(in crate::service) fn client_state(&self,method:&str,body:&[u8])->(u16,Value) {
  let Ok(mut registry)=self.registry.lock() else{return(503,json!({"error":"UI state unavailable"}));};
  let result=match method {
   "GET"=>registry.client_state(),
   "POST"=>{if body.len()>1024*1024{return(422,json!({"error":"UI state exceeds its bound"}));}let Ok(request)=serde_json::from_slice::<Save>(body) else{return(422,json!({"error":"Invalid UI state"}));};registry.save_client_state(request.expected_revision,request.packet)},
   _=>return(405,json!({"error":"Use GET or POST"}))
  };
  match result {Ok(record)=>(200,json!(record)),Err(RegistryError::Conflict)=>(409,json!({"error":"UI state changed in another window","current":registry.client_state().ok()})),Err(RegistryError::Invalid|RegistryError::Json(_))=>(422,json!({"error":"Invalid UI state"})),Err(_)=>(503,json!({"error":"UI state unavailable"}))}
 }
}
