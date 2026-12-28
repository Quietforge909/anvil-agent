//! Lossless compact presentation. Native argument contracts stay unchanged.
use super::{Value,json};
use std::collections::BTreeMap;
const LABELS:&[(&str,&str)]=&[("type","t"),("properties","p"),("required","r"),("additionalProperties","a"),("description","d"),("items","i"),("oneOf","one"),("anyOf","any"),("allOf","all"),("$defs","defs"),("minimum","min"),("maximum","max"),("minLength","minLen"),("maxLength","maxLen")];
fn translate(v:&Value,back:bool)->Value {
    let Some(map)=v.as_object()else{return v.clone()};
    let mut out=serde_json::Map::new();
    for (key,value)in map {
        let original=if back{LABELS.iter().find(|p|p.1==key).map_or(key.as_str(),|p|p.0)}else{key};
        let target=if back{original}else{LABELS.iter().find(|p|p.0==key).map_or(key.as_str(),|p|p.1)};
        let value=if matches!(original,"properties"|"$defs"|"definitions"|"patternProperties"|"dependentSchemas") {
            value.as_object().map(|m|Value::Object(m.iter().map(|(k,x)|(k.clone(),translate(x,back))).collect())).unwrap_or_else(||value.clone())
        }else if matches!(original,"oneOf"|"anyOf"|"allOf"|"prefixItems") {
            value.as_array().map(|xs|json!(xs.iter().map(|x|translate(x,back)).collect::<Vec<_>>())).unwrap_or_else(||value.clone())
        }else if matches!(original,"items"|"additionalProperties"|"unevaluatedProperties"|"propertyNames"|"contains"|"not"|"if"|"then"|"else"|"contentSchema") {translate(value,back)}else{value.clone()};
        out.insert(target.to_owned(),value);
    }Value::Object(out)
}
fn walk(v:&Value,counts:&mut BTreeMap<String,usize>)->bool {
    if v.as_array().is_some_and(|a|a.len()==2&&a[0]=="@"&&a[1].is_u64()){return false;}
    if v.is_array()||v.is_object(){*counts.entry(v.to_string()).or_default()+=1;}
    match v{Value::Array(xs)=>xs.iter().all(|x|walk(x,counts)),Value::Object(m)=>m.values().all(|x|walk(x,counts)),_=>true}
}
fn shrink(v:&Value,aliases:&BTreeMap<String,usize>,root:bool)->Value {
    if !root {if let Some(n)=aliases.get(&v.to_string()){return json!(["@",n]);}}
    match v {Value::Array(xs)=>json!(xs.iter().map(|x|shrink(x,aliases,false)).collect::<Vec<_>>()),Value::Object(m)=>Value::Object(m.iter().map(|(k,x)|(k.clone(),shrink(x,aliases,false))).collect()),_=>v.clone()}
}
fn expand(v:&Value,defs:&[Value])->Value {
    if let Some(a)=v.as_array(){if a.len()==2&&a[0]=="@"{if let Some(n)=a[1].as_u64(){return expand(&defs[n as usize],defs);}}}
    match v {Value::Array(xs)=>json!(xs.iter().map(|x|expand(x,defs)).collect::<Vec<_>>()),Value::Object(m)=>Value::Object(m.iter().map(|(k,x)|(k.clone(),expand(x,defs))).collect()),_=>v.clone()}
}
pub(super) fn render(tools:&[&Value])->Option<String> {
    let schemas=tools.iter().map(|t|translate(&t["function"]["parameters"],false)).collect::<Vec<_>>();
    let mut counts=BTreeMap::new();
    if !schemas.iter().all(|s|walk(s,&mut counts)){return None;}
    let aliases=counts.into_iter().filter(|(k,n)|*n>1 && k.len().saturating_sub(12)*(*n-1)>48).enumerate().map(|(i,(s,_))|(s,i)).collect::<BTreeMap<_,_>>();
    let defs=aliases.keys().map(|s|Some(shrink(&serde_json::from_str::<Value>(s).ok()?,&aliases,true))).collect::<Option<Vec<_>>>()?;
    for (tool,schema)in tools.iter().zip(&schemas){if translate(&expand(&shrink(schema,&aliases,false),&defs),true)!=tool["function"]["parameters"] {return None;}}
    let labels=LABELS.iter().map(|(k,v)|format!("{v}={k}")).collect::<Vec<_>>().join(", ");
    let mut out=format!("COMPACT TOOL CONTRACTS. Schema notation only; argument names and values stay unchanged. Labels: {labels}. Other JSON Schema keywords retain their meaning. r lists required fields; other fields are optional. one requires exactly one branch; any at least one; all every branch. a=false forbids unknown fields. [\"@\",N] expands SHARED[N] recursively. Preserve types, bounds, enum/const values and conditions. Never send schema labels or references as arguments; use normal tool-call syntax.\nSHARED={}\n",json!(defs));
    for (tool,schema)in tools.iter().zip(&schemas){let f=&tool["function"];out.push_str(&format!("\nTOOL {}\n{}\nSCHEMA {}\n",f["name"].as_str()?,f["description"].as_str().unwrap_or(""),shrink(schema,&aliases,false)));}
    Some(out)
}
#[cfg(test)]mod tests {
    use super::*;
    #[test]fn literals_and_unknown_constraints_round_trip(){let s=json!({"type":"object","properties":{"t":{"type":"string","enum":[{"properties":{"type":"literal"}}]}},"required":["t"],"additionalProperties":false});assert_eq!(translate(&translate(&s,false),true),s);}
    #[test]fn existing_reference_literal_uses_safe_legacy_fallback(){let t=json!({"function":{"name":"test","parameters":{"const":["@",0]}}});assert!(render(&[&t]).is_none());}
}
