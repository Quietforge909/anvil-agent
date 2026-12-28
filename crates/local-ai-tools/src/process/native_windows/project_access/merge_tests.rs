use super::*;

// Retained scan algorithm is an independent semantic oracle for indexing.
fn reference(entries:&mut Vec<Value>,fresh:&[Value],publication:Option<(&Path,&Path,Option<&Path>)>) {
    for entry in fresh {
        let mut entry=entry.clone();
        if let Some((staged,target,backup))=publication {
            let copied=same_path(&entry["path"],staged)||backup.is_some_and(|p|same_path(&entry["path"],p));
            let own_source=entries.iter().any(|old|same_path(&old["path"],target)&&old["added"]==true&&old["ace"]==entry["ace"]);
            if copied&&own_source {entry["added"]=json!(true);}
        }
        if let Some(old)=entries.iter_mut().find(|old|old["identity"]==entry["identity"]) {old["path"]=entry["path"].clone();}
        else {
            if entries.iter().any(|old|old["added"]==true&&old["ace"]==entry["ace"]) {entry["added"]=json!(true);}
            entries.push(entry);
        }
    }
}
fn record(id:Value,path:Value,ace:Value,added:bool)->Value {
    json!({"identity":id,"path":path,"ace":ace,"added":added,"before":"original-private-acl"})
}

#[test]
fn indexed_merge_matches_retained_order_first_identity_and_exact_acl_deltas() {
    let old=vec![record(json!("A"),json!("old"),json!({"mask":1}),true),record(json!("A"),json!("duplicate"),json!({"mask":2}),false),record(Value::Null,json!("missing"),Value::Null,false)];
    let fresh=vec![record(json!("A"),json!("renamed"),json!({"mask":99}),false),record(json!("B"),json!("copy"),json!({"mask":1}),false),record(json!("C"),json!("independent"),json!({"mask":2}),false),record(json!("D"),json!("new-own"),json!("new-ace"),true),record(json!("E"),json!("inherited"),json!("new-ace"),false),record(Value::Null,json!("missing-renamed"),json!("bad"),true)];
    let mut expected=old.clone();reference(&mut expected,&fresh,None);
    let mut actual=old;merge_grant_records(&mut actual,&fresh,None);
    assert_eq!(actual,expected);
    assert_eq!(actual[0]["before"],"original-private-acl");
    assert_eq!(actual[1]["path"],"duplicate");
    assert_eq!(actual[0]["ace"],json!({"mask":1}));
}

#[test]
fn indexed_merge_preserves_publication_copy_and_path_update_semantics() {
    let root=tempfile::tempdir().unwrap();
    let paths=["target","staged","backup"].map(|name|root.path().join(name));
    for path in &paths {fs::write(path,b"fixture").unwrap();}
    let paths=paths.map(|p|p.canonicalize().unwrap());
    let old=vec![record(json!(1),json!(paths[0]),json!("own"),true)];
    let fresh=vec![record(json!(2),json!(paths[1]),json!("own"),false),record(json!(1),json!(paths[2]),json!("different"),false),record(json!(3),json!(paths[2]),json!("own"),false)];
    let publication=Some((paths[1].as_path(),paths[0].as_path(),Some(paths[2].as_path())));
    let mut expected=old.clone();reference(&mut expected,&fresh,publication);
    let mut actual=old;merge_grant_records(&mut actual,&fresh,publication);
    assert_eq!(actual,expected);
}

#[test]
fn runtime_sized_merge_matches_reference_and_scales_to_admitted_bound() {
    let old=(0..12_000).map(|i|record(json!(i),json!(format!("old-{i}")),json!(i%7),i%3==0)).collect::<Vec<_>>();
    let fresh=(0..12_100).map(|i|record(json!(i),json!(format!("new-{i}")),json!(i%7),false)).collect::<Vec<_>>();
    let mut expected=old.clone();let before=Instant::now();reference(&mut expected,&fresh,None);let old_ms=before.elapsed().as_millis();
    let mut actual=old;let before=Instant::now();merge_grant_records(&mut actual,&fresh,None);let indexed_ms=before.elapsed().as_millis();
    assert_eq!(actual,expected);
    let all=(0..MAX_RUNTIME_GRANT_OBJECTS).map(|i|record(json!(i),json!("runtime"),json!("ace"),false)).collect::<Vec<_>>();
    let mut records=Vec::new();merge_grant_records(&mut records,&all,None);
    assert_eq!(records,all);
    eprintln!("grant merge CPU comparison: records=12000 fresh=12100 scan_ms={old_ms} indexed_ms={indexed_ms}; admitted_bound={MAX_RUNTIME_GRANT_OBJECTS}");
}
