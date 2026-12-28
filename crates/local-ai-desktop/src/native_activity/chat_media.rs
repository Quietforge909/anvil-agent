//! Chat thumbnails are projections of retained tool evidence, never new captures.
use super::*;
use std::collections::BTreeSet;

impl NativeActivityStore {
    fn desktop_image(&self, ordinal:u64)->Result<Option<(Record,Value,Value)>> {
        let record=self.record(ordinal)?;
        if !self.readable_scope(&record.scope) {return Err("Capture belongs to another exact activity scope".into());}
        if !(record.tool=="skill"||record.tool.starts_with("skill.")||record.tool.starts_with("desktop.")){return Ok(None);}
        let(status,args,output,_)=self.source(&record)?;
        let Some(image)=output.get("desktop_image") else{return Ok(None)};
        if status!="passed"||image["source"]!="owner-authorized-desktop"||image["media_type"]!="image/jpeg"
            ||image["sha256"]!=image["evidence_sha256"]||image["evidence_sha256"].as_str().and_then(|s|s.parse::<Sha256Digest>().ok()).is_none()
            ||!image["bytes"].as_u64().is_some_and(|n|n>0&&n<=500_000){return Err("Invalid retained desktop image receipt".into());}
        Ok(Some((record,args,output)))
    }
    pub(crate) fn capture_metadata(&self,ordinal:u64)->Result<Option<Value>> {
        let record=self.record(ordinal)?;
        if self.source(&record)?.0!="passed" {return Ok(None)};
        if let Some(browser)=self.browser_snapshot(ordinal)? {
            if browser["capture_available"]!=true{return Ok(None)};
            return Ok(Some(json!({"id":ordinal.to_string(),"ordinal":ordinal,"source":"browser","title":browser["title"].as_str().unwrap_or("Captured page"),
                "location":browser["url"],"sha256":browser["capture_sha256"],"created_ms":browser["observed_ms"],"media_type":"image/png"})));
        }
        let Some((record,_,output))=self.desktop_image(ordinal)? else{return Ok(None)};
        Ok(Some(json!({"id":ordinal.to_string(),"ordinal":ordinal,"source":"desktop","title":output["title"].as_str().unwrap_or("Captured desktop"),
            "location":"Owner-authorized desktop capture","sha256":output["desktop_image"]["evidence_sha256"],"created_ms":record.observed_ms,"media_type":"image/jpeg"})))
    }
    pub(crate) fn recorded_chat_capture(&self,ordinal:u64)->Result<(Vec<u8>,&'static str)> {
        if self.record(ordinal)?.tool.starts_with("browser."){return Ok((self.recorded_browser_capture(ordinal)?,"png"))}
        let Some((_,_,output))=self.desktop_image(ordinal)? else{return Err("No retained image in this tool observation".into())};
        let image=&output["desktop_image"];
        let sha:Sha256Digest=serde_json::from_value(image["evidence_sha256"].clone())?;
        let bytes=self.evidence.read_verified(sha,image["bytes"].as_u64().ok_or("Image byte count absent")?,500_000)?;
        if !bytes.starts_with(b"\xff\xd8\xff"){return Err("Retained desktop capture is not JPEG".into())}
        Ok((bytes,"jpg"))
    }
    /// Restrict lookup to the exact model turns in this bounded transcript page.
    /// Old process/research logs are not scanned or projected on every refresh.
    pub(crate) fn captures_for_turns(&self,turns:&BTreeSet<ModelTurnId>)->Result<BTreeMap<ModelTurnId,Vec<Value>>> {
        if turns.len()>256{return Err("Capture page exceeds transcript bound".into())}
        if turns.is_empty(){return Ok(BTreeMap::new())}
        let db=self.connect()?;
        // One bounded scan per transcript page, rather than a full JSON-table
        // scan for every assistant turn on every status refresh.
        let placeholders=std::iter::repeat_n("?",turns.len()).collect::<Vec<_>>().join(",");
        let mut query=db.prepare(&format!("SELECT record FROM activity WHERE json_extract(record,'$.model_turn_id') IN ({placeholders}) AND (json_extract(record,'$.tool') LIKE 'browser.%' OR json_extract(record,'$.tool') LIKE 'skill%' OR json_extract(record,'$.tool') LIKE 'desktop.%') ORDER BY ordinal LIMIT 2049"))?;
        let ids=turns.iter().map(ToString::to_string).collect::<Vec<_>>();
        let rows=query.query_map(rusqlite::params_from_iter(&ids),|r|r.get::<_,String>(0))?.collect::<std::result::Result<Vec<_>,_>>()?;
        if rows.len()>2048{return Err("Capture page exceeds observation bound; choose a smaller transcript page".into())}
        let mut result=BTreeMap::new();
        for raw in rows {
            let record:Record=serde_json::from_str(&raw)?;
            let turn=record.model_turn_id.filter(|id|turns.contains(id)).ok_or("Capture model-turn index changed")?;
            if let Some(image)=self.capture_metadata(record.ordinal)?{result.entry(turn).or_insert_with(Vec::new).push(image);}
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use local_ai_controller::ActionStatus;
    fn observation(store:&NativeActivityStore,e:&EvidenceStore,turn:ModelTurnId,tool:&str,output:Value)->u64 {
        let action=ActionId::new();let observation=ActionObservation{action_id:action,status:ActionStatus::Passed,summary:"Synthetic media receipt only".into(),output,evidence_sha256:None};
        let sha=e.put_bytes(&serde_json::to_vec(&observation).unwrap()).unwrap().sha256;let args=e.put_bytes(b"{}").unwrap().sha256;
        store.upsert(&format!("fixture:{action}"),tool,"tool",None,Some(turn),10,|record|{record.sources.observation=Some(ObservationProof{sha256:sha,action_id:action,attempt_id:ActionAttemptId::new(),attempt_sha256:Sha256Digest::hash(b"synthetic"),head_sha256:Sha256Digest::hash(b"synthetic"),arguments_sha256:args,arguments_recovery_sha256:None,tool_name:tool.into()});Ok(())}).unwrap()
    }
    #[test]
    fn chat_media_uses_exact_turn_receipts_and_retained_desktop_pixels_after_reopen() {
        let temp=tempfile::tempdir().unwrap();let evidence=EvidenceStore::open(temp.path().join("evidence")).unwrap();
        let root=temp.path().join("activity");local_ai_host::private_fs::create_directory(&root).unwrap();
        let scope=ActivityScope{host_id:"host".into(),agent_id:"D1".into(),conversation_id:ConversationId::new(),session_id:SessionId::new(),task_id:TaskId::new(),workbench_id:WorkbenchId::new()};
        let store=NativeActivityStore::open(&root,scope.clone(),&evidence).unwrap();let turn=ModelTurnId::new();
        let bytes=b"\xff\xd8\xffsynthetic-jpeg-fixture";let sha=evidence.put_bytes(bytes).unwrap().sha256;
        let output=json!({"title":"Owner window","desktop_image":{"source":"owner-authorized-desktop","media_type":"image/jpeg","bytes":bytes.len(),"sha256":sha,"evidence_sha256":sha}});
        let ordinal=observation(&store,&evidence,turn,"skill.invoke",output.clone());
        let unrelated=observation(&store,&evidence,ModelTurnId::new(),"skill.invoke",output.clone());
        assert!(store.captures_for_turns(&BTreeSet::from([ModelTurnId::new()])).unwrap().is_empty());
        let rows=store.captures_for_turns(&BTreeSet::from([turn])).unwrap();assert_eq!(rows[&turn].len(),1);assert_eq!(rows[&turn][0]["ordinal"],ordinal);assert_ne!(ordinal,unrelated);
        let reopened=NativeActivityStore::open_existing(&root,scope,&evidence).unwrap();assert_eq!(reopened.recorded_chat_capture(ordinal).unwrap().0,bytes);
        let spoof=observation(&store,&evidence,turn,"process.run",output);assert!(store.capture_metadata(spoof).unwrap().is_none());assert!(store.recorded_chat_capture(spoof).is_err());
        use base64::Engine;
        let png=base64::engine::general_purpose::STANDARD.decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a0l8AAAAASUVORK5CYII=").unwrap();
        let png_sha=evidence.put_bytes(&png).unwrap().sha256;
        let browser=observation(&store,&evidence,turn,"browser.action",json!({"browser_session_id":local_ai_core::BrowserSessionId::new(),"snapshot":{"title":"Actual receipt shape","url":{"display_url":"http://127.0.0.1/"},"screenshot_bytes":png.len(),"screenshot_sha256":png_sha,"screenshot_evidence_sha256":png_sha}}));
        assert_eq!(store.capture_metadata(browser).unwrap().unwrap()["source"],"browser");
        assert_eq!(store.recorded_chat_capture(browser).unwrap().0,png);
        assert_eq!(store.captures_for_turns(&BTreeSet::from([turn])).unwrap()[&turn].len(),2);
        std::fs::write(evidence.object_path(sha),b"changed").unwrap();assert!(reopened.recorded_chat_capture(ordinal).is_err());
    }
}
