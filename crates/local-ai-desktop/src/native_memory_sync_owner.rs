//! Owner-only deterministic memory-sync facade. Service authentication must run
//! before dispatch. This API performs no network, model, discovery or pairing
//! side effects merely by opening a page or reading state.
use crate::persistent_memory::{
    Store,
    synchronization::{Cursor, DesktopPairGrant, ExecutionDesktopLibrary, LibrarySync},
};
use local_ai_core::Sha256Digest;
use local_ai_host::{filesystem::Root, private_fs};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize,Serialize};
use serde_json::{Value, json};
use std::{io::{self,Read}, path::PathBuf};
use uuid::Uuid;

#[derive(Clone, Debug)]
pub struct OwnerMemorySyncBinding {
    pub authority: ExecutionDesktopLibrary,
    pub execution_host_id: String,
    pub library_root: PathBuf,
}
/// Optional private startup configuration. Loading never enrolls or pairs.
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerMemorySyncStartup {
    pub version:u16,
    pub authority:ExecutionDesktopLibrary,
    pub execution_host_id:String,
    pub library_root:PathBuf,
}
pub fn load_startup_binding(pin:&crate::native_runtime_profile::NativeSupportingEvidence)->io::Result<OwnerMemorySyncBinding> {
    if !pin.path.is_absolute()||!private_fs::is_owner_private(&pin.path)? {return Err(invalid("Select a private pinned memory-sync configuration"));}
    let root=Root::open(pin.path.parent().ok_or_else(||invalid("Missing memory-sync config parent"))?)?;
    let (mut file,before)=root.open_read(pin.path.file_name().and_then(|name|name.to_str()).ok_or_else(||invalid("Invalid memory-sync config name"))?).map_err(io::Error::other)?;
    if before.links!=1||before.size<=0||before.size>64*1024 {return Err(invalid("Memory-sync configuration custody/bound changed"));}
    let mut bytes=Vec::new();Read::by_ref(&mut file).take(64*1024+1).read_to_end(&mut bytes)?;
    if local_ai_host::filesystem::file_state(&file)?!=before||Sha256Digest::hash(&bytes)!=pin.sha256 {return Err(invalid("Memory-sync configuration changed"));}
    let selected:OwnerMemorySyncStartup=serde_json::from_slice(&bytes).map_err(io::Error::other)?;
    if selected.version!=1 {return Err(invalid("Unknown memory-sync startup version"));}
    Ok(OwnerMemorySyncBinding {authority:selected.authority,execution_host_id:selected.execution_host_id,library_root:selected.library_root})
}
pub struct OwnerMemorySyncApi {
    binding: OwnerMemorySyncBinding,
    knowledge_scopes:std::collections::BTreeMap<String,String>,
}

// Deliberately no Debug/Serialize for an owner-supplied pair credential.
#[derive(Deserialize)]
struct Credential(String);
impl Credential {
    fn bytes(&self) -> std::result::Result<[u8; 32], ()> {
        self.0
            .parse::<Sha256Digest>()
            .map(|v| *v.as_bytes())
            .map_err(|_| ())
    }
}
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Snapshot {},
    Enroll {},
    InstallPair {
        grant: DesktopPairGrant,
        credential: Credential,
    },
    CreatePair {
        peer:ExecutionDesktopLibrary,
        personal:bool,
        knowledge_projects:std::collections::BTreeSet<String>,
    },
    RevokePair {
        pair_id: Uuid,
        expected_revision: u64,
    },
    Export {
        pair_id: Uuid,
        envelope_id: Uuid,
        cursor: Cursor,
        limit: usize,
    },
    Conflict {
        object_id: Uuid,
    },
    Resolve {
        object_id: Uuid,
        expected_heads: Vec<Sha256Digest>,
        keep: Sha256Digest,
    },
}
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

impl OwnerMemorySyncApi {
    pub fn new(mut binding: OwnerMemorySyncBinding) -> io::Result<Self> {
        if binding.execution_host_id.is_empty()
            || binding.execution_host_id.len() > 128
            || binding.execution_host_id.chars().any(char::is_control)
            || !binding.authority.owner_id.is_v7()
            || binding.authority.domain_id.is_nil()
            || binding.authority.execution_desktop_id.is_nil()
        {
            return Err(invalid("Invalid selected desktop memory-sync authority"));
        }
        let root = Root::open(&binding.library_root).map_err(io::Error::other)?;
        if !private_fs::is_owner_private(root.path())? {
            return Err(invalid("Selected memory library must be private"));
        }
        binding.library_root = root.path().to_owned();
        Ok(Self { binding,knowledge_scopes:Default::default() })
    }

    /// Trusted selected-library metadata, never a path/scope supplied by HTTP.
    pub(crate) fn with_knowledge_scopes(mut self,scopes:std::collections::BTreeMap<String,String>)->io::Result<Self> {
        if scopes.len()>1024||scopes.iter().any(|(id,scope)|[id,scope].iter().any(|value|value.is_empty()||value.len()>192||value.as_str()=="*"||value.chars().any(char::is_control))) {return Err(invalid("Invalid selected library knowledge scope mapping"));}
        self.knowledge_scopes=scopes;Ok(self)
    }

    /// suffix is either the exact owner state route (empty) or /apply, whose
    /// unwrapped body preserves the existing HTTP/envelope 1 MiB contract.
    pub fn dispatch(&self, method: &str, suffix: &str, body: &[u8], at_ms: i64) -> (u16, Value) {
        if body.len() > crate::persistent_memory::synchronization::protocol::MAX_ENVELOPE_BYTES {
            return (
                413,
                json!({"error":"Memory synchronization request exceeds its bound"}),
            );
        }
        if suffix == "/apply" {
            if method != "POST" {
                return (405, json!({"error":"Use POST with the signed envelope"}));
            }
            let result = self.with_enrolled(|sync| Ok(serde_json::to_value(sync.apply(body)?)?));
            return response(result);
        }
        if !suffix.is_empty() {
            return (
                404,
                json!({"error":"Unknown owner memory synchronization route"}),
            );
        }
        let request = if method == "GET" {
            Request::Snapshot {}
        } else if method == "POST" {
            match serde_json::from_slice::<Request>(body) {
                Ok(value) => value,
                Err(_) => {
                    return (
                        422,
                        json!({"error":"Invalid owner memory synchronization request"}),
                    );
                }
            }
        } else {
            return (405, json!({"error":"Use GET or POST"}));
        };
        let result = (|| -> Result<Value> {
            match request {
                Request::Snapshot{}=>self.snapshot(),
                Request::Enroll{}=>self.with_library(|_|self.snapshot()),
                Request::InstallPair{grant,credential}=>{
                    // Validate all caller-controlled identity and credentials
                    // before a first-time owner enrollment can create tables.
                    grant.validate()?;
                    if grant.owner_id!=self.binding.authority.owner_id || grant.domain_id!=self.binding.authority.domain_id
                        || grant.local_execution_desktop_id!=self.binding.authority.execution_desktop_id {
                        return Err("Pair grant is outside the selected owner desktop".into());
                    }
                    if grant.knowledge_projects.iter().any(|project|!self.knowledge_scopes.values().any(|scope|scope==project)) {return Err("Pair grant names an unrelated project knowledge scope".into());}
                    let key=credential.bytes().map_err(|_|"Invalid pair credential")?;
                    self.with_library(|sync|{sync.install_owner_pair(grant,&key)?;self.snapshot()})
                },
                Request::CreatePair{peer,personal,knowledge_projects}=>{
                    if peer.owner_id!=self.binding.authority.owner_id||peer.domain_id!=self.binding.authority.domain_id||peer.execution_desktop_id==self.binding.authority.execution_desktop_id||peer.execution_desktop_id.is_nil() {return Err("Peer identity is outside this owner domain".into());}
                    let knowledge_projects=knowledge_projects.iter().map(|id|self.knowledge_scopes.get(id).cloned().ok_or("Choose a selected stable project identity for reusable knowledge")).collect::<std::result::Result<std::collections::BTreeSet<_>,_>>()?;
                    let grant=DesktopPairGrant {pair_id:Uuid::now_v7(),revision:1,owner_id:peer.owner_id,domain_id:peer.domain_id,local_execution_desktop_id:self.binding.authority.execution_desktop_id,peer_execution_desktop_id:peer.execution_desktop_id,personal,knowledge_projects,active:true};
                    grant.validate()?;
                    let mut key=[0u8;32];getrandom::fill(&mut key).map_err(io::Error::other)?;
                    self.with_library(|sync|{sync.install_owner_pair(grant.clone(),&key)?;Ok(Value::Null)})?;
                    let mut reciprocal=grant;std::mem::swap(&mut reciprocal.local_execution_desktop_id,&mut reciprocal.peer_execution_desktop_id);
                    // Only this explicit owner action returns a one-time pairing
                    // package. Status reads never return retained credentials.
                    Ok(json!({"snapshot":self.snapshot()?,"peer_package":{"version":1,"grant":reciprocal,"credential":Sha256Digest::from_bytes(key)}}))
                },
                Request::RevokePair{pair_id,expected_revision}=>{
                    let reader=self.reader()?.ok_or("Memory sync is not enrolled")?;
                    self.check_enrolled(&reader)?;
                    let (raw,key):(String,Vec<u8>)=reader.query_row("SELECT grant_json,credential FROM sync_pairs WHERE id=?1",[pair_id.to_string()],|r|Ok((r.get(0)?,r.get(1)?)))?;
                    let mut grant:DesktopPairGrant=serde_json::from_str(&raw)?;
                    if grant.revision!=expected_revision {return Err("The owner pair changed; refresh before revoking".into());}
                    grant.revision=grant.revision.checked_add(1).ok_or("Pair revision overflow")?;grant.active=false;
                    let key:[u8;32]=key.try_into().map_err(|_|"Invalid retained pair credential")?;
                    self.with_enrolled(|sync|{sync.install_owner_pair(grant,&key)?;self.snapshot()})
                },
                Request::Export{pair_id,envelope_id,cursor,limit}=>self.with_enrolled(|sync|{
                    let (envelope,next_cursor)=sync.export(pair_id,envelope_id,cursor,limit)?;
                    Ok(json!({"envelope":envelope,"next_cursor":next_cursor,"delivery":"not_observed"}))
                }),
                Request::Conflict{object_id}=>self.with_enrolled(|sync|{
                    let branches=sync.frontier(object_id)?;
                    Ok(json!({"object_id":object_id,"conflicted":branches.len()>1,"branches":branches.iter().map(|(sha,op)|json!({"sha256":sha,"operation":op})).collect::<Vec<_>>()}))
                }),
                Request::Resolve{object_id,expected_heads,keep}=>self.with_enrolled(|sync|{
                    let sha=sync.resolve_owner(object_id,&expected_heads,keep,at_ms)?;
                    Ok(json!({"resolved_operation_sha256":sha,"object_id":object_id}))
                }),
            }
        })();
        response(result)
    }

    pub fn snapshot(&self) -> Result<Value> {
        let identity = json!({"kind":"execution_desktop","execution_host_id":self.binding.execution_host_id,"authority":self.binding.authority});
        let knowledge_scopes=self.knowledge_scopes.iter().map(|(project_id,scope)|json!({"project_id":project_id,"scope":scope})).collect::<Vec<_>>();
        let Some(reader) = self.reader()? else {
            return Ok(
                json!({"identity":identity,"knowledge_scopes":knowledge_scopes,"enrolled":false,"library_present":false,"transport":"manual_envelopes"}),
            );
        };
        let present: bool = reader.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='sync_binding')",
            [],
            |r| r.get(0),
        )?;
        if !present {
            return Ok(
                json!({"identity":identity,"knowledge_scopes":knowledge_scopes,"enrolled":false,"library_present":true,"transport":"manual_envelopes"}),
            );
        }
        self.check_enrolled(&reader)?;
        let mut query =
            reader.prepare("SELECT grant_json FROM sync_pairs ORDER BY id LIMIT 128")?;
        let raw = query
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let pairs=raw.into_iter().map(|raw|->Result<Value>{
            let grant:DesktopPairGrant=serde_json::from_str(&raw)?;grant.validate()?;
            if grant.owner_id!=self.binding.authority.owner_id || grant.domain_id!=self.binding.authority.domain_id
                || grant.local_execution_desktop_id!=self.binding.authority.execution_desktop_id {return Err("Retained owner pair identity differs".into());}
            Ok(json!({"pair_id":grant.pair_id,"revision":grant.revision,"execution_desktop_id":grant.peer_execution_desktop_id,
                "state":if grant.active {"authorized"}else{"revoked"},"personal":grant.personal,"knowledge_project_count":grant.knowledge_projects.len(),
                "reachability":"not_observed"}))
        }).collect::<Result<Vec<_>>>()?;
        let count = |table: &str| -> Result<i64> {
            Ok(reader.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))?)
        };
        let conflicts:i64=reader.query_row("SELECT COUNT(*) FROM (SELECT object_id FROM sync_heads GROUP BY object_id HAVING COUNT(*)>1)",[],|r|r.get(0))?;
        let mut conflict_query=reader.prepare("SELECT object_id,COUNT(*) FROM sync_heads GROUP BY object_id HAVING COUNT(*)>1 ORDER BY object_id LIMIT 128")?;
        let conflict_rows=conflict_query.query_map([],|row|Ok(json!({"object_id":row.get::<_,String>(0)?,"heads":row.get::<_,i64>(1)?})))?.collect::<std::result::Result<Vec<_>,_>>()?;
        Ok(
            json!({"identity":identity,"knowledge_scopes":knowledge_scopes,"enrolled":true,"library_present":true,"pairs":pairs,"pair_count":count("sync_pairs")?,
            "objects":count("sync_objects")?,"operations":count("sync_operations")?,"inbox_receipts":count("sync_inbox")?,
            "outbox_envelopes":count("sync_outbox")?,"conflicted_objects":conflicts,"conflicts":conflict_rows,"transport":"manual_envelopes","local_copies_preserved":true}),
        )
    }

    fn reader(&self) -> Result<Option<Connection>> {
        let root = Root::open(&self.binding.library_root).map_err(io::Error::other)?;
        match root.open_read("library.db") {
            Ok((file, state)) => {
                if state.links != 1
                    || !private_fs::is_owner_private(&root.path().join("library.db"))?
                {
                    return Err("Invalid private memory database".into());
                }
                let reader = Connection::open_with_flags(
                    root.path().join("library.db"),
                    OpenFlags::SQLITE_OPEN_READ_ONLY,
                )?;
                reader.busy_timeout(std::time::Duration::from_secs(3))?;
                drop(file);
                Ok(Some(reader))
            }
            Err(local_ai_host::filesystem::OpenError::Io(error))
                if error.kind() == io::ErrorKind::NotFound =>
            {
                Ok(None)
            }
            Err(error) => Err(io::Error::other(error).into()),
        }
    }
    fn check_enrolled(&self, reader: &Connection) -> Result<()> {
        let raw: Option<String> = reader
            .query_row("SELECT authority FROM sync_binding WHERE id=1", [], |r| {
                r.get(0)
            })
            .optional()?;
        let authority: ExecutionDesktopLibrary =
            serde_json::from_str(&raw.ok_or("Memory sync is not enrolled")?)?;
        if authority != self.binding.authority {
            return Err("Selected owner desktop library binding differs".into());
        }
        Ok(())
    }
    fn with_enrolled(&self, work: impl FnOnce(&LibrarySync<'_>) -> Result<Value>) -> Result<Value> {
        let reader = self.reader()?.ok_or("Memory sync is not enrolled")?;
        self.check_enrolled(&reader)?;
        drop(reader);
        self.with_library(work)
    }
    fn with_library(&self, work: impl FnOnce(&LibrarySync<'_>) -> Result<Value>) -> Result<Value> {
        let root = Root::open(&self.binding.library_root).map_err(io::Error::other)?;
        if !private_fs::is_owner_private(root.path())? {
            return Err("Selected owner memory library changed".into());
        }
        let store = Store::open_with_short_references(root.path(), false)?;
        let sync = LibrarySync::open(&store, self.binding.authority.clone())?;
        work(&sync)
    }
}
fn response(result: Result<Value>) -> (u16, Value) {
    match result {
        Ok(value) => (200, value),
        Err(_) => (
            409,
            json!({"error":"Owner memory synchronization state or authorization differs; refresh state before retrying","recoverable":true}),
        ),
    }
}
fn invalid(message: &str) -> io::Error {
    io::Error::other(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistent_memory::{Kind, Mode, Scope};
    use std::collections::BTreeSet;
    fn api(path: PathBuf, authority: ExecutionDesktopLibrary, host: &str) -> OwnerMemorySyncApi {
        private_fs::create_directory(&path).unwrap();
        OwnerMemorySyncApi::new(OwnerMemorySyncBinding {
            authority,
            execution_host_id: host.into(),
            library_root: path,
        })
        .unwrap().with_knowledge_scopes(std::collections::BTreeMap::from([("demo".into(),"demo".into())])).unwrap()
    }
    fn post(api: &OwnerMemorySyncApi, value: Value) -> (u16, Value) {
        api.dispatch("POST", "", &serde_json::to_vec(&value).unwrap(), 1234)
    }
    fn paired(
        temp: &std::path::Path,
    ) -> (
        OwnerMemorySyncApi,
        OwnerMemorySyncApi,
        DesktopPairGrant,
        DesktopPairGrant,
    ) {
        let owner = local_ai_core::OwnerId::new();
        let domain = Uuid::now_v7();
        let a = Uuid::now_v7();
        let b = Uuid::now_v7();
        let pair = Uuid::now_v7();
        let identity = |desktop| ExecutionDesktopLibrary {
            owner_id: owner,
            domain_id: domain,
            execution_desktop_id: desktop,
        };
        let grant = |local, peer| DesktopPairGrant {
            pair_id: pair,
            revision: 1,
            owner_id: owner,
            domain_id: domain,
            local_execution_desktop_id: local,
            peer_execution_desktop_id: peer,
            personal: true,
            knowledge_projects: BTreeSet::from(["demo".into()]),
            active: true,
        };
        (
            api(temp.join("a"), identity(a), "desktop-a"),
            api(temp.join("b"), identity(b), "desktop-b"),
            grant(a, b),
            grant(b, a),
        )
    }
    #[test]
    fn owner_state_reads_and_invalid_pair_requests_do_not_enroll_or_retarget_a_library() {
        let temp = tempfile::tempdir().unwrap();
        let (a, _b, ga, _gb) = paired(temp.path());
        let state = a.dispatch("GET", "", b"", 0);
        assert_eq!(state.0, 200);
        assert_eq!(state.1["enrolled"], false);
        assert!(!a.binding.library_root.join("library.db").exists());
        assert_eq!(
            post(&a, json!({"action":"enroll","library_root":"outside"})).0,
            422
        );
        let mut wrong = ga.clone();
        wrong.owner_id = local_ai_core::OwnerId::new();
        assert_eq!(post(&a,json!({"action":"install_pair","grant":wrong,"credential":Sha256Digest::from_bytes([17;32])})).0,409);
        assert_eq!(
            post(
                &a,
                json!({"action":"install_pair","grant":ga,"credential":"bad"})
            )
            .0,
            409
        );
        assert!(!a.binding.library_root.join("library.db").exists());
        assert_eq!(
            post(
                &a,
                json!({"action":"install_pair","connection_id":"P91","credential":"bad"})
            )
            .0,
            422
        );
    }
    #[test]
    fn explicit_pair_package_preserves_offline_scopes_and_never_leaks_key_in_status() {
        let temp=tempfile::tempdir().unwrap();let(mut a,mut b,_ga,_gb)=paired(temp.path());
        a.knowledge_scopes=std::collections::BTreeMap::from([("stable-project-id".into(),"demo".into())]);b.knowledge_scopes=a.knowledge_scopes.clone();
        let mut wrong=b.binding.authority.clone();wrong.owner_id=local_ai_core::OwnerId::new();
        assert_eq!(post(&a,json!({"action":"create_pair","peer":wrong,"personal":true,"knowledge_projects":["demo"]})).0,409);
        assert!(!a.binding.library_root.join("library.db").exists());
        assert_eq!(post(&a,json!({"action":"create_pair","peer":b.binding.authority,"personal":true,"knowledge_projects":["unrelated-project-id"]})).0,409);
        assert!(!a.binding.library_root.join("library.db").exists());
        let(code,created)=post(&a,json!({"action":"create_pair","peer":b.binding.authority,"personal":true,"knowledge_projects":["stable-project-id"]}));assert_eq!(code,200,"{created}");
        let package=&created["peer_package"];let key=package["credential"].as_str().unwrap();assert_eq!(key.len(),64);
        assert_eq!(post(&b,json!({"action":"install_pair","grant":package["grant"],"credential":key})).0,200);
        assert!(!a.snapshot().unwrap().to_string().contains(key));assert!(!b.snapshot().unwrap().to_string().contains(key));
        let mut store=Store::open_with_short_references(&a.binding.library_root,false).unwrap();
        let scope=|project:&str|Scope {project:project.into(),chat:"fixture-only".into(),source:json!({"component":true})};
        for (index,(kind,project,text)) in [(Kind::Personal,"demo","Synthetic owner fact"),(Kind::Knowledge,"demo","Reusable synthetic finding"),(Kind::Knowledge,"other","Other project finding"),(Kind::Project,"demo","Private project rule"),(Kind::Core,"demo","Always present rule")].into_iter().enumerate() {
            store.write(&scope(project),&format!("fixture-{index}"),kind,Mode::Add,None,text,&[],1).unwrap();
        }
        let pair=created["snapshot"]["pairs"][0]["pair_id"].clone();
        let(code,exported)=post(&a,json!({"action":"export","pair_id":pair,"envelope_id":Uuid::now_v7(),"cursor":{"pair_revision":1,"after_sequence":0},"limit":128}));assert_eq!(code,200);
        let operations=exported["envelope"]["body"]["operations"].as_array().unwrap();assert_eq!(operations.len(),2);
        assert!(operations.iter().all(|operation|matches!(operation["record"]["kind"].as_str(),Some("personal"|"knowledge"))));
        let raw=serde_json::to_vec(&exported["envelope"]).unwrap();assert_eq!(b.dispatch("POST","/apply",&raw,2).0,200);
        let target=Store::open_with_short_references(&b.binding.library_root,false).unwrap();
        assert_eq!(target.list("other",Some(&Kind::Personal),false).unwrap().len(),1);
        assert_eq!(target.list("demo",Some(&Kind::Knowledge),false).unwrap().len(),1);
        assert!(target.list("other",Some(&Kind::Knowledge),false).unwrap().is_empty());
        assert!(target.list("demo",Some(&Kind::Project),false).unwrap().is_empty());
        assert!(target.list("demo",Some(&Kind::Core),false).unwrap().is_empty());
    }
    #[test]
    fn owner_routes_transfer_only_explicit_envelopes_keep_credentials_private_and_revoke_replay() {
        let temp = tempfile::tempdir().unwrap();
        let (a, b, ga, gb) = paired(temp.path());
        let key = Sha256Digest::from_bytes([21; 32]);
        for (api, grant) in [(&a, &ga), (&b, &gb)] {
            let result = post(
                api,
                json!({"action":"install_pair","grant":grant,"credential":key}),
            );
            assert_eq!(result.0, 200);
            assert!(!result.1.to_string().contains(&key.to_string()));
            assert_eq!(result.1["pairs"][0]["reachability"], "not_observed");
        }
        let scope = Scope {
            project: "demo".into(),
            chat: "synthetic-owner".into(),
            source: json!({"fixture":true}),
        };
        let mut store = Store::open_with_short_references(&a.binding.library_root, false).unwrap();
        store
            .write(
                &scope,
                "add",
                Kind::Personal,
                Mode::Add,
                None,
                "Synthetic private owner fact",
                &[],
                1,
            )
            .unwrap();
        let (code, result) = post(
            &a,
            json!({"action":"export","pair_id":ga.pair_id,"envelope_id":Uuid::now_v7(),"cursor":{"pair_revision":1,"after_sequence":0},"limit":128}),
        );
        assert_eq!(code, 200);
        assert_eq!(result["delivery"], "not_observed");
        let raw = serde_json::to_vec(&result["envelope"]).unwrap();
        let applied = b.dispatch("POST", "/apply", &raw, 2);
        assert_eq!(applied.0, 200);
        assert_eq!(b.dispatch("POST", "/apply", &raw, 3), applied);
        let target = Store::open_with_short_references(&b.binding.library_root, false).unwrap();
        assert_eq!(
            target
                .list("other-project", Some(&Kind::Personal), false)
                .unwrap()
                .len(),
            1
        );
        let revoked = post(
            &b,
            json!({"action":"revoke_pair","pair_id":gb.pair_id,"expected_revision":1}),
        );
        assert_eq!(revoked.0, 200);
        assert_eq!(revoked.1["pairs"][0]["state"], "revoked");
        assert!(!revoked.1.to_string().contains(&key.to_string()));
        assert_eq!(b.dispatch("POST", "/apply", &raw, 4).0, 409);
        assert_eq!(
            target
                .list("demo", Some(&Kind::Personal), false)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            post(
                &b,
                json!({"action":"revoke_pair","pair_id":gb.pair_id,"expected_revision":1})
            )
            .0,
            409
        );
    }
}
