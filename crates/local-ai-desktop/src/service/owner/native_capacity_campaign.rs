//! Retained sequential capacity campaign. Every selectable result is a real child foreground proof.
use super::*;
const MIN_CONTEXT: u32 = 74 * 1024;
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Candidate {
    key: String,
    count: u32,
    context: u32,
    phase: String,
    slots: Vec<Value>,
    creation_started: Vec<String>,
    launch_claimed: bool,
    child: Option<String>,
    error: Option<String>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Campaign {
    version: u16,
    id: String,
    revision: u64,
    connection: String,
    source: Sha256Digest,
    connection_sha: Sha256Digest,
    anchors: Vec<NativeConnectorSelectedSlot>,
    profile: String,
    gpu: String,
    candidates: Vec<Candidate>,
    cursor: usize,
    phase: String,
    cancel_requested: bool,
    error: Option<String>,
    choice: Option<String>,
    choice_committed: bool,
}
fn candidates(contexts: &[u32], max_count: u32) -> Vec<Candidate> {
    let mut out = vec![];
    for context in contexts {
        for count in 1..=max_count {
            let key = format!("n{count}-c{context}");
            out.push(Candidate {
                key,
                count,
                context: *context,
                phase: "planned".into(),
                slots: vec![],
                creation_started: vec![],
                launch_claimed: false,
                child: None,
                error: None,
            });
        }
    }
    out
}
fn validate_campaign(c: &Campaign, id: &str) -> io::Result<()> {
    if c.version != 1
        || c.id != id
        || !id
            .strip_prefix("capacity-")
            .is_some_and(|v| uuid::Uuid::parse_str(v).is_ok_and(|u| u.to_string() == v))
        || c.anchors.is_empty()
        || c.anchors.len() > 64
        || c.anchors
            .iter()
            .map(|a| &a.id)
            .collect::<BTreeSet<_>>()
            .len()
            != c.anchors.len()
        || !matches!(
            c.phase.as_str(),
            "running"
                | "cancelling"
                | "waiting_choice"
                | "partial_failed"
                | "cancelled"
                | "chosen"
                | "choosing"
                | "needs_attention"
        )
        || c.candidates.is_empty()
        || c.candidates.len() > 192
        || c.cursor > c.candidates.len()
    {
        return Err(error("Capacity campaign identity/bounds changed"));
    }
    let mut keys = BTreeSet::new();
    let mut all_ids = BTreeSet::new();
    for item in &c.candidates {
        if item.count == 0
            || item.count > 64
            || item.context < MIN_CONTEXT
            || item.context > 262144
            || item.context % 1024 != 0
            || !keys.insert(&item.key)
            || item.slots.len() > item.count as usize
        {
            return Err(error("Capacity candidate geometry changed"));
        }
        if !matches!(
            item.phase.as_str(),
            "planned"
                | "preparing"
                | "launching"
                | "measuring"
                | "measured"
                | "failed"
                | "skipped_after_unqualified_count"
        ) {
            return Err(error("Unknown capacity candidate phase"));
        }
        if item.phase != "planned"
            && !item.phase.starts_with("skipped")
            && item.slots.len() != item.count as usize
        {
            return Err(error("Incomplete retained candidate cohort"));
        }
        let mut ids = BTreeSet::new();
        for slot in &item.slots {
            let id = slot["id"]
                .as_str()
                .ok_or_else(|| error("Capacity trial id absent"))?;
            if !ids.insert(id)
                || !all_ids.insert(id)
                || slot["connection_id"] != c.connection
                || slot["gpu"] != c.gpu
                || slot["profile"] != c.profile
                || slot["context_tokens"] != item.context
                || slot["temporary"] != true
            {
                return Err(error(
                    "Capacity trial is not its exact owned temporary configuration",
                ));
            }
            let expected = digest(&json!([id, c.connection, c.gpu, c.profile, item.context]))?;
            if slot["config_hash"] != json!(expected) {
                return Err(error("Capacity trial hash changed"));
            }
        }
        if item
            .creation_started
            .iter()
            .any(|id| !ids.contains(id.as_str()))
            || item.creation_started.iter().collect::<BTreeSet<_>>().len()
                != item.creation_started.len()
        {
            return Err(error("Capacity creation lineage changed"));
        }
    }
    Ok(())
}
fn probe_contexts(preferred: u32, ceiling: u32) -> io::Result<Vec<u32>> {
    if ceiling < MIN_CONTEXT || preferred > ceiling {
        return Err(error("Owner anchor exceeds trusted model geometry"));
    }
    let mut contexts = vec![MIN_CONTEXT];
    if preferred >= MIN_CONTEXT && preferred != MIN_CONTEXT {
        contexts.push(preferred);
    }
    Ok(contexts)
}
fn selected_group(anchors: &[Value]) -> io::Result<(String, String, String, u32)> {
    let first = anchors
        .first()
        .ok_or_else(|| error("Select a saved model/device cohort"))?;
    let group = (
        first["connection_id"]
            .as_str()
            .ok_or_else(|| error("Connection absent"))?
            .to_owned(),
        first["profile"]
            .as_str()
            .ok_or_else(|| error("Profile absent"))?
            .to_owned(),
        first["gpu"]
            .as_str()
            .ok_or_else(|| error("GPU absent"))?
            .to_owned(),
    );
    if anchors
        .iter()
        .any(|s| s["connection_id"] != group.0 || s["profile"] != group.1 || s["gpu"] != group.2)
    {
        return Err(error(
            "One automatic capacity campaign measures one exact shared-engine model/device",
        ));
    }
    let context = anchors
        .iter()
        .filter_map(|s| s["context_tokens"].as_u64())
        .max()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| error("Saved context absent"))?;
    Ok((group.0, group.1, group.2, context))
}
fn choice_allowed(c: &Campaign, child: &str) -> io::Result<()> {
    if !matches!(
        c.phase.as_str(),
        "waiting_choice" | "partial_failed" | "cancelled" | "chosen" | "choosing"
    ) {
        return Err(error(
            "Wait for or cancel the active campaign before selecting a measured child",
        ));
    }
    if c.choice.as_ref().is_some_and(|value| value != child) {
        return Err(error(
            "Another capacity choice is already retained; no preference changed",
        ));
    }
    if !c
        .candidates
        .iter()
        .any(|v| v.child.as_deref() == Some(child) && v.phase == "measured")
    {
        return Err(error("Child is not a measured candidate in this campaign"));
    }
    Ok(())
}
impl NativeConnectorJobService {
    fn campaign_path(&self, id: &str) -> io::Result<PathBuf> {
        if !id
            .strip_prefix("capacity-")
            .is_some_and(|v| uuid::Uuid::parse_str(v).is_ok_and(|u| u.to_string() == v))
        {
            return Err(error("Invalid capacity campaign identity"));
        }
        Ok(self.root.join(id).join("campaign.json"))
    }
    fn read_campaign(&self, id: &str) -> io::Result<Campaign> {
        let path = self.campaign_path(id)?;
        let pin = NativeSupportingEvidence {
            sha256: Sha256Digest::hash(&std::fs::read(&path)?),
            path,
        };
        let c: Campaign = serde_json::from_slice(&read(&pin)?)?;
        validate_campaign(&c, id)?;
        Ok(c)
    }
    fn update_campaign(
        &self,
        id: &str,
        expected: u64,
        change: impl FnOnce(&mut Campaign) -> io::Result<()>,
    ) -> io::Result<Campaign> {
        let _gate = self.gate.lock().map_err(error)?;
        let mut c = self.read_campaign(id)?;
        if c.revision != expected {
            return Err(error("Capacity campaign changed; refresh before retry"));
        }
        change(&mut c)?;
        c.revision = c
            .revision
            .checked_add(1)
            .ok_or_else(|| error("Campaign revision exhausted"))?;
        validate_campaign(&c, id)?;
        atomic(&self.campaign_path(id)?, &c)?;
        Ok(c)
    }
    pub(in crate::service) fn contains_capacity_campaign(&self, id: &str) -> bool {
        self.campaign_path(id).is_ok_and(|p| p.is_file())
    }
    fn campaign_ids(&self) -> io::Result<Vec<String>> {
        let mut ids = vec![];
        for entry in std::fs::read_dir(&self.root)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("capacity-") && entry.path().join("campaign.json").is_file() {
                if ids.len() >= 256 {
                    return Err(error("Capacity campaign history bound exceeded"));
                }
                self.read_campaign(&name)?;
                ids.push(name);
            }
        }
        Ok(ids)
    }
    fn check_campaign_anchors(&self, c: &Campaign) -> io::Result<()> {
        let (connection, _) = self.connection(&c.connection)?;
        if crate::connectors::configuration_identity(&connection).map_err(error)?
            != c.connection_sha
        {
            return Err(error("Owner changed or removed the campaign connection"));
        }
        let source = self.host.source(
            &connection,
            &NativeQualificationPurpose::Capacity,
            &c.anchors,
        )?;
        source.verify()?;
        if source.source_identity_sha256 != c.source {
            return Err(error("Capacity accepted model/source changed"));
        }
        let slots = crate::agents::inspect_readonly(&self.agent_root)
            .map_err(error)?
            .ok_or_else(|| error("Campaign anchor slots absent"))?;
        for a in &c.anchors {
            if !slots["agents"].as_array().is_some_and(|r| {
                r.iter()
                    .any(|r| r["id"] == a.id && r["config_hash"] == json!(a.config_hash))
            }) {
                return Err(error(
                    "Owner changed or removed a campaign anchor; no automatic overwrite",
                ));
            }
        }
        Ok(())
    }
    pub(in crate::service) fn start_capacity_campaign(
        self: &Arc<Self>,
        ids: Vec<String>,
    ) -> io::Result<Value> {
        if ids.is_empty()
            || ids.len() > 64
            || ids.iter().collect::<BTreeSet<_>>().len() != ids.len()
        {
            return Err(error("Select distinct saved anchors"));
        }
        let snapshot = crate::agents::inspect_readonly(&self.agent_root)
            .map_err(error)?
            .ok_or_else(|| error("Saved anchors absent"))?;
        let mut anchors = vec![];
        let mut rows = vec![];
        for id in ids {
            let row = snapshot["agents"]
                .as_array()
                .and_then(|r| r.iter().find(|r| r["id"] == id))
                .ok_or_else(|| error("Saved anchor was removed"))?;
            anchors.push(NativeConnectorSelectedSlot {
                id,
                config_hash: serde_json::from_value(row["config_hash"].clone())?,
            });
            rows.push(row.clone());
        }
        let (connection_id, profile, gpu, preferred) = selected_group(&rows)?;
        let (connection, _) = self.connection(&connection_id)?;
        let source =
            self.host
                .source(&connection, &NativeQualificationPurpose::Capacity, &anchors)?;
        source.verify()?;
        let registration: Value = serde_json::from_slice(&read(&source.model_registration)?)?;
        let ceiling = registration["profile"]["context_ceiling"]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| error("Trusted model context ceiling absent"))?
            .min(262144)
            / 1024
            * 1024;
        if ceiling < MIN_CONTEXT {
            return Err(error(
                "This profile cannot support the automatic 74K minimum; manual saved contexts remain available",
            ));
        }
        let canonical = self
            .validate_slot_draft(&connection, &profile, &gpu, MIN_CONTEXT)?
            .ok_or_else(|| error("Trusted device/profile cannot allocate the minimum context"))?;
        // Legal model ceiling is not a memory fit prediction; keep it unmeasured by default.
        let contexts = probe_contexts(preferred, ceiling)?;
        for id in self.campaign_ids()? {
            let c = self.read_campaign(&id)?;
            if c.connection == connection_id
                && !matches!(
                    c.phase.as_str(),
                    "waiting_choice" | "partial_failed" | "cancelled" | "chosen"
                )
            {
                return Err(error(
                    "This connection already has an unfinished capacity campaign",
                ));
            }
        }
        let id = format!("capacity-{}", uuid::Uuid::new_v4());
        let c = Campaign {
            version: 1,
            id: id.clone(),
            revision: 0,
            connection: connection_id,
            source: source.source_identity_sha256,
            connection_sha: crate::connectors::configuration_identity(&connection)
                .map_err(error)?,
            anchors,
            profile,
            gpu: canonical,
            candidates: candidates(&contexts, 64),
            cursor: 0,
            phase: "running".into(),
            cancel_requested: false,
            error: None,
            choice: None,
            choice_committed: false,
        };
        let path = self.campaign_path(&id)?;
        private_fs::create_directory(path.parent().unwrap())?;
        atomic(&path, &c)?;
        self.spawn_capacity_campaign(&id)?;
        Ok(
            json!({"job_id":id,"phase":"queued","automatic_count_sweep":true,"minimum_context":MIN_CONTEXT,"contexts_to_measure":contexts,"count_upper_bound":64,"count_upper_bound_measured":false,"fit_preflight":{"status":"unknown","reason":"No trusted KV/fixed-buffer byte calibration; geometry bounds are validated, not predicted fit"},"registration_context_ceiling":ceiling,"ceiling_added_automatically":false,"model_started":false,"message":"Sequential real full-platform measurements queued; original slots/chats preserved and choices require owner selection"}),
        )
    }
    pub(in crate::service) fn validate_capacity_launch_claim(&self, link: &str) -> io::Result<()> {
        let (id, key) = link
            .split_once('/')
            .ok_or_else(|| error("Capacity launch linkage absent"))?;
        let c = self.read_campaign(id)?;
        if c.cancel_requested || c.choice.is_some() || c.phase != "running" {
            return Err(error(
                "Capacity was cancelled or selected before child launch; nothing submitted",
            ));
        }
        self.check_campaign_anchors(&c)?;
        let item = c
            .candidates
            .get(c.cursor)
            .ok_or_else(|| error("Capacity current candidate absent"))?;
        if item.key != key
            || !item.launch_claimed
            || item.child.is_some()
            || item.phase != "launching"
        {
            return Err(error(
                "Capacity launch claim is not its current exact candidate",
            ));
        }
        Ok(())
    }
    fn linked_child(&self, key: &str) -> io::Result<Option<String>> {
        let snapshot = registry(&self.connector_root, json!({"action":"list"}))?;
        let mut found = None;
        for job in snapshot["jobs"].as_array().into_iter().flatten() {
            let Some(id) = job["id"].as_str() else {
                continue;
            };
            if !self.contains_job(id) {
                continue;
            }
            let (intent, _, _) = self.retained(id)?;
            if intent.capacity_campaign.as_deref() == Some(key) {
                if found.is_some() {
                    return Err(error("Ambiguous linked capacity child; no launch replayed"));
                }
                found = Some(id.into());
            }
        }
        Ok(found)
    }
    fn spawn_capacity_campaign(self: &Arc<Self>, id: &str) -> io::Result<()> {
        let key = format!("campaign/{id}");
        {
            let mut active = self.active.lock().map_err(error)?;
            if !active.insert(key.clone()) {
                return Ok(());
            }
        }
        let service = self.clone();
        let id = id.to_owned();
        let cleanup = key.clone();
        if let Err(e) = std::thread::Builder::new()
            .name(format!("{id}-measure"))
            .spawn(move || {
                loop {
                    match service.run_capacity_campaign(&id) {
                        Ok(()) => break,
                        Err(e) => {
                            if let Ok(c) = service.read_campaign(&id) {
                                if c.cancel_requested
                                    && !matches!(c.phase.as_str(), "cancelled" | "chosen")
                                    && e.to_string()
                                        == "Capacity campaign changed; refresh before retry"
                                {
                                    continue;
                                }
                                let _ = service.update_campaign(&id, c.revision, |c| {
                                    c.phase = "needs_attention".into();
                                    c.error = Some(e.to_string());
                                    Ok(())
                                });
                            }
                            break;
                        }
                    }
                }
                if let Ok(mut active) = service.active.lock() {
                    active.remove(&cleanup);
                }
            })
        {
            self.active.lock().map_err(error)?.remove(&key);
            return Err(e);
        }
        Ok(())
    }
    fn run_capacity_campaign(self: &Arc<Self>, id: &str) -> io::Result<()> {
        loop {
            let mut c = self.read_campaign(id)?;
            if c.choice.is_some()
                || matches!(
                    c.phase.as_str(),
                    "waiting_choice" | "partial_failed" | "cancelled" | "chosen"
                )
            {
                return Ok(());
            }
            if c.cancel_requested {
                let mut child = c.candidates.get(c.cursor).and_then(|v| v.child.clone());
                if child.is_none() && c.candidates.get(c.cursor).is_some_and(|v| v.launch_claimed) {
                    let key = format!("{id}/{}", c.candidates[c.cursor].key);
                    child = self.linked_child(&key)?;
                    let exact=child.clone().ok_or_else(||error("Claimed child launch remains ambiguous; cancellation cannot claim it stopped"))?;
                    self.update_campaign(id, c.revision, |c| {
                        let i = c.cursor;
                        c.candidates[i].child = Some(exact);
                        Ok(())
                    })?;
                    continue;
                }
                if let Some(child) = child {
                    let (_, _, p) = self.retained(&child)?;
                    if !p.cancellation_settled {
                        self.cancel(&child)?;
                        std::thread::sleep(Duration::from_millis(200));
                        continue;
                    }
                }
                self.update_campaign(id, c.revision, |c| {
                    c.phase = "cancelled".into();
                    Ok(())
                })?;
                return Ok(());
            }
            self.check_campaign_anchors(&c)?;
            if c.cursor >= c.candidates.len() {
                self.update_campaign(id, c.revision, |c| {
                    c.phase = "waiting_choice".into();
                    Ok(())
                })?;
                return Ok(());
            }
            let item = c.candidates[c.cursor].clone();
            let min_failed = c
                .candidates
                .iter()
                .filter(|a| a.context == MIN_CONTEXT && a.phase == "failed")
                .map(|a| a.count)
                .min();
            if min_failed.is_some_and(|n| item.count >= n) {
                self.update_campaign(id, c.revision, |c| {
                    let i = c.cursor;
                    c.candidates[i].phase = "skipped_after_unqualified_count".into();
                    c.cursor += 1;
                    Ok(())
                })?;
                continue;
            }
            if item.phase == "planned" {
                let snapshot = crate::agents::inspect_readonly(&self.agent_root)
                    .map_err(error)?
                    .ok_or_else(|| error("Saved slots absent"))?;
                let mut reserved = snapshot["agents"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(|r| r["id"].as_str().map(str::to_owned))
                    .collect::<BTreeSet<_>>();
                reserved.extend(self.host.capacity_reserved_ids()?);
                reserved.extend(
                    crate::agents::reserved_short_ids_readonly(&self.agent_root).map_err(error)?,
                );
                // Never reinterpret a retained chat/admission/removal identity as a new trial slot.
                for id in self.campaign_ids()? {
                    for candidate in self.read_campaign(&id)?.candidates {
                        for slot in candidate.slots {
                            if let Some(id) = slot["id"].as_str() {
                                reserved.insert(id.to_owned());
                            }
                        }
                    }
                }
                if let Some(platform) = self.root.parent() {
                    for record in
                        crate::native_model_admission::records(platform, &self.parent_host_id)?
                    {
                        for pin in record.variants {
                            let variant: crate::native_chat_startup::NativeModelVariant =
                                serde_json::from_slice(&crate::native_model_admission::pinned(
                                    &pin,
                                )?)?;
                            reserved.insert(variant.source_agent_id);
                        }
                    }
                    for record in
                        crate::native_owner_retirement::records(platform, &self.parent_host_id)?
                    {
                        reserved.extend(record.affected_ids);
                    }
                }
                let mut planned = vec![];
                for _ in 0..item.count {
                    let next = (b'A'..=b'Z')
                        .flat_map(|letter| (1..100).map(move |n| format!("{}{n}", letter as char)))
                        .find(|id| !reserved.contains(id))
                        .ok_or_else(|| {
                            error("No free compact slot identity for private capacity trials")
                        })?;
                    reserved.insert(next.clone());
                    let hash =
                        digest(&json!([next, c.connection, c.gpu, c.profile, item.context]))?;
                    planned.push(json!({"id":next,"connection_id":c.connection,"gpu":c.gpu,"profile":c.profile,"context_tokens":item.context,"role":"unassigned","temporary":true,"config_hash":hash}));
                }
                self.update_campaign(id, c.revision, |c| {
                    let i = c.cursor;
                    c.candidates[i].slots = planned;
                    c.candidates[i].phase = "preparing".into();
                    Ok(())
                })?;
                continue;
            }
            if item.phase == "preparing" {
                let snapshot = crate::agents::inspect_readonly(&self.agent_root)
                    .map_err(error)?
                    .ok_or_else(|| error("Slots absent"))?;
                for slot in item
                    .slots
                    .iter()
                    .filter(|s| item.creation_started.iter().any(|id| s["id"] == *id))
                {
                    if !snapshot["agents"].as_array().unwrap().iter().any(|r| {
                        r["id"] == slot["id"]
                            && r["config_hash"] == slot["config_hash"]
                            && r["temporary"] == true
                    }) {
                        return Err(error(
                            "Earlier claimed capacity slot creation is ambiguous or owner-removed; no further slots created",
                        ));
                    }
                }
                if let Some(slot) = item
                    .slots
                    .iter()
                    .find(|s| !item.creation_started.iter().any(|id| s["id"] == *id))
                {
                    let slot = slot.clone();
                    let slotid = slot["id"].as_str().unwrap().to_owned();
                    self.update_campaign(id, c.revision, |c| {
                        let i = c.cursor;
                        c.candidates[i].creation_started.push(slotid.clone());
                        Ok(())
                    })?;
                    if snapshot["agents"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|r| r["id"] == slotid)
                    {
                        return Err(error(
                            "Capacity trial identity appeared unexpectedly; no overwrite",
                        ));
                    }
                    let mut config = slot;
                    config.as_object_mut().unwrap().remove("config_hash");
                    crate::agents::create_slot_if_absent(&self.agent_root, config)
                        .map_err(error)?;
                    continue;
                }
                for slot in &item.slots {
                    if !snapshot["agents"].as_array().unwrap().iter().any(|r| {
                        r["id"] == slot["id"]
                            && r["config_hash"] == slot["config_hash"]
                            && r["temporary"] == true
                    }) {
                        return Err(error(
                            "Capacity trial creation is ambiguous or owner changed/removed it; it will not be recreated",
                        ));
                    }
                }
                self.update_campaign(id, c.revision, |c| {
                    let i = c.cursor;
                    c.candidates[i].phase = "launching".into();
                    Ok(())
                })?;
                continue;
            }
            if item.child.is_none() {
                let link = format!("{id}/{}", item.key);
                if let Some(child) = self.linked_child(&link)? {
                    self.update_campaign(id, c.revision, |c| {
                        let i = c.cursor;
                        c.candidates[i].child = Some(child);
                        c.candidates[i].phase = "measuring".into();
                        Ok(())
                    })?;
                    continue;
                }
                if item.launch_claimed {
                    return Err(error(
                        "Capacity child launch claimed but exact intent absent; no duplicate submitted",
                    ));
                }
                // Wait for any normal owner setup already using this connector.
                let snapshot = registry(&self.connector_root, json!({"action":"list"}))?;
                if snapshot["jobs"].as_array().into_iter().flatten().any(|j| {
                    j["connection_id"] == c.connection
                        && !matches!(j["phase"].as_str(), Some("ready" | "failed" | "cancelled"))
                }) {
                    std::thread::sleep(Duration::from_millis(250));
                    continue;
                }
                c = self.update_campaign(id, c.revision, |c| {
                    let i = c.cursor;
                    c.candidates[i].launch_claimed = true;
                    Ok(())
                })?;
                let selected = c.candidates[c.cursor]
                    .slots
                    .iter()
                    .map(|s| {
                        Ok(NativeConnectorSelectedSlot {
                            id: s["id"].as_str().unwrap().into(),
                            config_hash: serde_json::from_value(s["config_hash"].clone())?,
                        })
                    })
                    .collect::<io::Result<Vec<_>>>()?;
                let job = self.start_linked(
                    &c.connection,
                    NativeQualificationPurpose::Capacity,
                    selected,
                    Some(link),
                )?;
                let child = job["job_id"]
                    .as_str()
                    .ok_or_else(|| error("Capacity child launch receipt absent"))?
                    .to_owned();
                self.update_campaign(id, c.revision, |c| {
                    let i = c.cursor;
                    c.candidates[i].child = Some(child);
                    c.candidates[i].phase = "measuring".into();
                    Ok(())
                })?;
                continue;
            }
            let child = item.child.as_ref().unwrap();
            let job = registry(&self.connector_root, json!({"action":"job_get","id":child}))?;
            if job["phase"] == "ready" {
                match self.measured_capacity(child) {
                    Ok(_) => {
                        self.update_campaign(id, c.revision, |c| {
                            let i = c.cursor;
                            c.candidates[i].phase = "measured".into();
                            c.cursor += 1;
                            Ok(())
                        })?;
                        continue;
                    }
                    Err(e) => {
                        self.update_campaign(id, c.revision, |c| {
                            let i = c.cursor;
                            c.candidates[i].phase = "failed".into();
                            c.candidates[i].error = Some(e.to_string());
                            c.cursor += 1;
                            Ok(())
                        })?;
                        continue;
                    }
                }
            }
            if matches!(job["phase"].as_str(), Some("failed" | "cancelled")) {
                let (_, _, progress) = self.retained(child)?;
                if !progress.cancellation_settled {
                    self.cancel(child)?;
                    std::thread::sleep(Duration::from_millis(200));
                    continue;
                }
                let message = job["detail"]["error"]
                    .as_str()
                    .unwrap_or("Candidate did not qualify; this is not proof of a hardware maximum")
                    .to_owned();
                self.update_campaign(id, c.revision, |c| {
                    let i = c.cursor;
                    c.candidates[i].phase = "failed".into();
                    c.candidates[i].error = Some(message);
                    c.cursor += 1;
                    Ok(())
                })?;
                continue;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    pub(in crate::service) fn capacity_campaign_snapshot(&self) -> io::Result<Vec<Value>> {
        let mut rows = vec![];
        for id in self.campaign_ids()? {
            let c = self.read_campaign(&id)?;
            let settled = matches!(
                c.phase.as_str(),
                "waiting_choice" | "partial_failed" | "cancelled" | "chosen" | "choosing"
            );
            let parent_current = self.check_campaign_anchors(&c).is_ok();
            let mut choices = vec![];
            for candidate in c.candidates.iter().filter(|p| p.phase == "measured") {
                if let Some(child) = &candidate.child {
                    if let Ok(mut option) = self.measured_capacity(child) {
                        option["selectable"] = json!(
                            parent_current
                                && settled
                                && c.choice.as_ref().is_none_or(|v| v == child)
                        );
                        if !parent_current {
                            option["status"] = json!("stale");
                        } else if !settled || c.choice.as_ref().is_some_and(|v| v != child) {
                            option["status"] = json!("campaign_active");
                        }
                        choices.push(option);
                    }
                }
            }
            let failed = c
                .candidates
                .iter()
                .filter(|v| v.phase == "failed")
                .map(|v| json!({"agents":v.count,"context_each":v.context,"error":v.error}))
                .collect::<Vec<_>>();
            rows.push(json!({"id":id,"kind":"capacity","ids":c.anchors.iter().map(|a|&a.id).collect::<Vec<_>>(),"status":if c.phase=="waiting_choice"{"complete"}else{&c.phase},"automatic_count_sweep":true,"fit_preflight":{"status":"unknown","reason":"No trusted byte-cost calibration; actual reserve observations determine measured choices"},"ceiling_added_automatically":false,"choice_pending":c.choice.is_some()&&!c.choice_committed,"can_cancel":c.choice.is_none(),"message":c.error.as_deref().unwrap_or(if c.phase=="choosing"{"Owner-selected capacity publication needs the same retained choice retried; another choice/removal waits for reconciliation."}else if settled{"Sequential measurements settled; select an actual measured configuration. Failed candidates do not establish a hardware maximum."}else{"Measuring one genuine full-platform candidate at a time; original slots/chats preserved"}),"result":{"choices":choices,"failed_candidates":failed,"maximum_supported_claimed":false},"current":c.candidates.get(c.cursor).map(|v|json!({"agents":v.count,"context_each":v.context,"phase":v.phase,"job_id":v.child}))}));
        }
        Ok(rows)
    }
    pub(in crate::service) fn resume_capacity_campaign(
        self: &Arc<Self>,
        id: &str,
    ) -> io::Result<Value> {
        let c = self.read_campaign(id)?;
        if c.cancel_requested || c.choice.is_some() {
            return Err(error(
                "Cancelled or owner-selected capacity campaign cannot restart automatically",
            ));
        }
        self.update_campaign(id, c.revision, |c| {
            c.phase = "running".into();
            c.error = None;
            Ok(())
        })?;
        self.spawn_capacity_campaign(id)?;
        Ok(json!({"job_id":id,"resumed":true}))
    }
    pub(in crate::service) fn cancel_capacity_campaign(
        self: &Arc<Self>,
        id: &str,
    ) -> io::Result<Value> {
        let c = self.read_campaign(id)?;
        if c.choice.is_some() {
            return Err(error(
                "Capacity owner choice already claimed; finish that retained choice before cancelling",
            ));
        }
        self.update_campaign(id, c.revision, |c| {
            c.cancel_requested = true;
            c.phase = "cancelling".into();
            Ok(())
        })?;
        self.spawn_capacity_campaign(id)?;
        Ok(json!({"job_id":id,"cancel_requested":true}))
    }
    pub(in crate::service) fn recover_capacity_campaigns(self: &Arc<Self>) -> io::Result<()> {
        for id in self.campaign_ids()? {
            let c = self.read_campaign(&id)?;
            if matches!(c.phase.as_str(), "running" | "cancelling") {
                self.spawn_capacity_campaign(&id)?;
            }
        }
        Ok(())
    }
    pub(in crate::service) fn cancel_capacity_for_removal(
        self: &Arc<Self>,
        connections: &[String],
    ) -> io::Result<bool> {
        let mut settled = true;
        for id in self.campaign_ids()? {
            let c = self.read_campaign(&id)?;
            if connections.contains(&c.connection)
                && !matches!(
                    c.phase.as_str(),
                    "waiting_choice" | "partial_failed" | "cancelled" | "chosen"
                )
            {
                if c.choice.is_some() {
                    settled = false;
                    continue;
                }
                self.cancel_capacity_campaign(&id)?;
                settled = false;
            }
        }
        Ok(settled)
    }
    pub(in crate::service) fn prepare_capacity_owner_choice(&self, child: &str) -> io::Result<()> {
        let (intent, _, _) = self.retained(child)?;
        let Some(link) = intent.capacity_campaign else {
            return Ok(());
        };
        let (id, _) = link
            .split_once('/')
            .ok_or_else(|| error("Capacity parent linkage changed"))?;
        let c = self.read_campaign(id)?;
        self.check_campaign_anchors(&c)?;
        choice_allowed(&c, child)?;
        let candidate = c
            .candidates
            .iter()
            .find(|v| v.child.as_deref() == Some(child) && v.phase == "measured")
            .ok_or_else(|| error("Child is not a measured candidate in this campaign"))?;
        let snapshot = crate::agents::inspect_readonly(&self.agent_root)
            .map_err(error)?
            .ok_or_else(|| error("Capacity slots absent"))?;
        for slot in &candidate.slots {
            if !snapshot["agents"].as_array().unwrap().iter().any(|r| {
                r["id"] == slot["id"]
                    && r["config_hash"] == slot["config_hash"]
                    && (r["temporary"] == true
                        || c.choice_committed
                        || (c.phase == "choosing" && c.choice.as_deref() == Some(child)))
            }) {
                return Err(error(
                    "Measured private candidate was changed or selected elsewhere",
                ));
            }
        }
        if !c.choice_committed {
            self.update_campaign(id, c.revision, |c| {
                c.choice = Some(child.into());
                c.phase = "choosing".into();
                Ok(())
            })?;
        }
        Ok(())
    }
    pub(in crate::service) fn commit_capacity_owner_choice(&self, child: &str) -> io::Result<()> {
        let (intent, _, _) = self.retained(child)?;
        let Some(link) = intent.capacity_campaign else {
            return Ok(());
        };
        let (id, _) = link
            .split_once('/')
            .ok_or_else(|| error("Capacity parent linkage changed"))?;
        let c = self.read_campaign(id)?;
        if c.choice.as_deref() != Some(child) {
            return Err(error("Capacity choice claim changed"));
        }
        if c.choice_committed {
            return Ok(());
        }
        let candidate = c
            .candidates
            .iter()
            .find(|v| v.child.as_deref() == Some(child))
            .ok_or_else(|| error("Capacity choice absent"))?;
        let current = crate::agents::inspect_readonly(&self.agent_root)
            .map_err(error)?
            .ok_or_else(|| error("Measured slots were removed"))?;
        for slot in &candidate.slots {
            let row = current["agents"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["id"] == slot["id"] && r["config_hash"] == slot["config_hash"])
                .ok_or_else(|| error("Selected slot changed before publication"))?;
            let mut config = slot.clone();
            config["role"] = row["role"].clone();
            config.as_object_mut().unwrap().remove("config_hash");
            config["temporary"] = json!(false);
            crate::agents::execute(
                &self.agent_root,
                &serde_json::to_vec(&json!({"action":"save","agent":config}))?,
            )
            .map_err(error)?;
        }
        self.update_campaign(id, c.revision, |c| {
            c.choice_committed = true;
            c.phase = "chosen".into();
            Ok(())
        })?;
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn campaign_candidates_are_bounded_minimum_first_and_never_a_fit_claim() {
        let items = candidates(&[MIN_CONTEXT, 128 * 1024, 256 * 1024], 64);
        assert_eq!(items.len(), 192);
        assert_eq!(items[0].count, 1);
        assert_eq!(items[63].count, 64);
        assert!(
            items
                .iter()
                .all(|i| i.phase == "planned" && i.child.is_none() && !i.launch_claimed)
        );
    }
    #[test]
    fn automatic_assessment_rejects_mixed_model_device_anchors() {
        assert!(
            selected_group(&[
                json!({"connection_id":"C1","profile":"model","gpu":"0","context_tokens":86016}),
                json!({"connection_id":"C1","profile":"model","gpu":"1","context_tokens":86016})
            ])
            .is_err()
        );
    }
    struct NoEffects;
    impl NativeConnectorJobHost for NoEffects {
        fn source(
            &self,
            _: &Value,
            _: &NativeQualificationPurpose,
            _: &[NativeConnectorSelectedSlot],
        ) -> io::Result<NativeConnectorSetupSource> {
            panic!("No model/source operation allowed by journal test")
        }
        fn remote(
            &self,
            _: &NativeConnectorSetupSource,
            _: &Value,
            _: &str,
            _: NativeRemoteSetupAction,
        ) -> io::Result<NativeRemoteSetupObservation> {
            panic!("No remote effects")
        }
        fn qualify(
            &self,
            _: &NativeConnectorJobIntent,
            _: &NativeSupportingEvidence,
            _: &Path,
        ) -> io::Result<NativeConnectorQualificationObservation> {
            panic!("No model trial effects")
        }
    }
    fn metadata() -> Campaign {
        Campaign {
            version: 1,
            id: format!("capacity-{}", uuid::Uuid::new_v4()),
            revision: 0,
            connection: "C1".into(),
            source: Sha256Digest::hash(b"component-source"),
            connection_sha: Sha256Digest::hash(b"component-connection"),
            anchors: vec![NativeConnectorSelectedSlot {
                id: "D1".into(),
                config_hash: Sha256Digest::hash(b"metadata only anchor"),
            }],
            profile: "fixture".into(),
            gpu: "0".into(),
            candidates: candidates(&[MIN_CONTEXT], 2),
            cursor: 0,
            phase: "running".into(),
            cancel_requested: false,
            error: None,
            choice: None,
            choice_committed: false,
        }
    }
    #[test]
    fn persisted_cancellation_survives_reopen_and_stale_worker_cannot_erase_it() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        private_fs::restrict(&root).unwrap();
        let service = Arc::new(
            NativeConnectorJobService::new(
                "H1".into(),
                &root,
                root.join("connectors"),
                root.join("agents"),
                Arc::new(NoEffects),
            )
            .unwrap(),
        );
        let c = metadata();
        let path = service.campaign_path(&c.id).unwrap();
        private_fs::create_directory(path.parent().unwrap()).unwrap();
        atomic(&path, &c).unwrap();
        service
            .update_campaign(&c.id, 0, |c| {
                c.cancel_requested = true;
                c.phase = "cancelling".into();
                Ok(())
            })
            .unwrap();
        assert!(
            service
                .update_campaign(&c.id, 0, |c| {
                    c.cancel_requested = false;
                    Ok(())
                })
                .is_err()
        );
        let reopened = Arc::new(
            NativeConnectorJobService::new(
                "H1".into(),
                &root,
                root.join("connectors"),
                root.join("agents"),
                Arc::new(NoEffects),
            )
            .unwrap(),
        );
        reopened.run_capacity_campaign(&c.id).unwrap();
        let settled = reopened.read_campaign(&c.id).unwrap();
        assert!(settled.cancel_requested);
        assert_eq!(settled.phase, "cancelled");
        assert!(
            settled.candidates.iter().all(|v| v.child.is_none()),
            "No invented model/job evidence"
        );
    }
    #[test]
    fn owner_choice_is_blocked_during_campaign_and_exact_claim_is_durable() {
        let mut c = metadata();
        c.candidates[0].phase = "measured".into();
        c.candidates[0].child = Some("real-child-reference".into());
        assert!(choice_allowed(&c, "real-child-reference").is_err());
        c.phase = "waiting_choice".into();
        assert!(choice_allowed(&c, "real-child-reference").is_ok());
        assert!(choice_allowed(&c, "unmeasured-child").is_err());
        c.choice = Some("real-child-reference".into());
        c.phase = "choosing".into();
        let reopened: Campaign = serde_json::from_slice(&serde_json::to_vec(&c).unwrap()).unwrap();
        assert!(choice_allowed(&reopened, "real-child-reference").is_ok());
        assert!(choice_allowed(&reopened, "another-child").is_err());
    }
    #[test]
    fn default_probe_contexts_never_add_legal_but_unmeasured_ceiling() {
        assert_eq!(
            probe_contexts(86 * 1024, 256 * 1024).unwrap(),
            vec![MIN_CONTEXT, 86 * 1024]
        );
        assert_eq!(
            probe_contexts(MIN_CONTEXT, 256 * 1024).unwrap(),
            vec![MIN_CONTEXT]
        );
        assert!(probe_contexts(128 * 1024, 96 * 1024).is_err());
    }
}
