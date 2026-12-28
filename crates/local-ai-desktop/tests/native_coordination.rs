//! Native API qualification for migrated state; no inference or installed data.
use local_ai_desktop::{agents, connectors, teams};
use serde_json::{Value, json};
use std::path::Path;

fn team(path: &Path, request: &Value) -> Value {
    teams::execute(path, &serde_json::to_vec(request).unwrap()).unwrap()
}
fn agent(path: &Path, request: &Value) -> Value {
    agents::execute(path, &serde_json::to_vec(request).unwrap()).unwrap()
}
fn connector(path: &Path, request: &Value) -> Value {
    connectors::execute(path, &serde_json::to_vec(request).unwrap()).unwrap()
}

#[test]
fn native_team_reopens_shared_folder_and_concurrent_outbox_without_replaying() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("team state café ☕").join("teams.sqlite3");
    let project = temp.path().join("shared project café ☕");
    std::fs::create_dir(&project).unwrap();
    let id = "a0000000-0000-4000-8000-000000000001";
    team(
        &path,
        &json!({"action":"create","id":id,"name":"Native team",
        "project":"Demo","folder":project.to_str().unwrap(),"members":[
            {"agent_id":"D1","chat_id":"b0000000-0000-4000-8000-000000000001"},
            {"agent_id":"P1","chat_id":"b0000000-0000-4000-8000-000000000002"}]}),
    );
    let threads = (1..=8)
        .map(|number| {
            let path = path.clone();
            std::thread::spawn(move || {
                let message = format!("c0000000-0000-4000-8000-{number:012}");
                let request = json!({"action":"post","id":id,"message_id":message,
                "text":format!("Work item {number}"),"to":["D1","P1"]});
                team(&path, &request);
                team(&path, &request);
            })
        })
        .collect::<Vec<_>>();
    for thread in threads {
        thread.join().unwrap();
    }
    let saved = team(&path, &json!({"action":"read","id":id}));
    assert_eq!(saved["folder"], project.to_str().unwrap());
    let messages = saved["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 8);
    for pair in messages.windows(2) {
        assert!(pair[0]["sequence"].as_i64().unwrap() < pair[1]["sequence"].as_i64().unwrap());
    }
    assert!(
        messages
            .iter()
            .all(|m| m["deliveries"].as_array().unwrap().len() == 2)
    );
    let policy = json!({"action":"team_start","id":id,"policies":[
        {"agent_id":"P1","allowed":true,"config_hash":"a".repeat(64)}]});
    team(&path, &policy);
    let key = "d0000000-0000-4000-8000-000000000001";
    team(
        &path,
        &json!({"action":"claim_start","id":id,"key":key,
        "message_id":"fixture-mail","sender":"D1","recipient":"P1","config_hash":"a".repeat(64)}),
    );
    let stopped = team(&path, &json!({"action":"state","id":id,"state":"paused"}));
    assert_eq!(stopped["dispatch_jobs"][0]["status"], "cancelled");
    assert_eq!(
        team(&path, &json!({"action":"read","id":id}))["state"],
        "paused"
    );
    assert!(local_ai_host::private_fs::is_private(path.parent().unwrap()).unwrap());
    assert!(local_ai_host::private_fs::is_private(&path).unwrap());
}

#[test]
fn native_agent_registry_reopens_capacity_choice_leases_and_owner_disable() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("agent state café ☕");
    for id in ["D1", "P1"] {
        agent(
            &root,
            &json!({"action":"save","agent":{"id":id,
            "connection_id":"fixture-pod","gpu":"GPU-123","profile":"accepted-fixture",
            "context_tokens":75_776,"role":"worker"}}),
        );
    }
    let listed = agent(&root, &json!({"action":"list"}));
    assert!(
        listed["agents"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a["enabled"] == false)
    );
    // Synthetic capacity metadata exercises storage only; it is not real-model evidence.
    agent(
        &root,
        &json!({"action":"verify","ids":["D1","P1"],
        "evidence":temp.path().to_str().unwrap(),"min_free_mib":1536,
        "successful_turns":2,"source_commit":"a".repeat(40),
        "runtime_fingerprints":["synthetic-native-api-fixture"]}),
    );
    agent(&root, &json!({"action":"enable","id":"P1","enabled":true}));
    let chat = "b0000000-0000-4000-8000-000000000001";
    let lease = json!({"action":"lease","id":"P1","chat_id":chat});
    agent(&root, &lease);
    agent(&root, &lease);
    let other = json!({"action":"lease","id":"P1",
        "chat_id":"b0000000-0000-4000-8000-000000000002"});
    assert!(agents::execute(&root, &serde_json::to_vec(&other).unwrap()).is_err());
    agent(&root, &json!({"action":"enable","id":"P1","enabled":false}));
    assert!(agents::execute(&root, &serde_json::to_vec(&lease).unwrap()).is_err());
    assert_eq!(
        agent(&root, &json!({"action":"list"}))["agents"][1]["chat_id"],
        chat
    );
    assert!(local_ai_host::private_fs::is_private(&root).unwrap());
    assert!(local_ai_host::private_fs::is_private(&root.join("agents.db")).unwrap());
}

#[test]
fn native_connector_registry_keeps_forgotten_endpoints_after_reopen() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("connector state café ☕");
    connector(
        &root,
        &json!({"action":"key_save","id":"fixture-key","name":"Fixture",
        "public_key":"ssh-ed25519 synthetic-fixture","fingerprint":"SHA256:synthetic-fixture",
        "credential_id":"fixture-credential-reference"}),
    );
    let record = json!({"id":"pod","name":"Fixture pod","kind":"ssh","role":"worker",
        "configuration":{"user":"root","host":"pod.example","port":2294,"key_id":"fixture-key"}});
    connector(&root, &json!({"action":"save","connector":record}));
    connector(&root, &json!({"action":"remove","id":"pod"}));
    let mut alias = record.clone();
    alias["id"] = json!("different-id");
    alias["configuration"]["host"] = json!("POD.EXAMPLE.");
    assert_eq!(
        connector(
            &root,
            &json!({"action":"save","connector":alias,"discovered":true})
        )["forgotten"],
        true
    );
    assert_eq!(
        connector(&root, &json!({"action":"list"}))["connections"],
        json!([])
    );
    connector(&root, &json!({"action":"save","connector":record}));
    let saved = connector(&root, &json!({"action":"list"}));
    assert_eq!(saved["forgotten"], json!([]));
    assert_eq!(saved["connections"][0]["id"], "pod");
    assert!(local_ai_host::private_fs::is_private(&root).unwrap());
    assert!(local_ai_host::private_fs::is_private(&root.join("registry.db")).unwrap());
}

#[test]
fn invalid_or_oversized_native_requests_create_no_state() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("absent");
    let unknown = br#"{"action":"unknown","extra":"ignored?"}"#;
    assert!(teams::execute(&root.join("teams.sqlite3"), unknown).is_err());
    assert!(agents::execute(&root, unknown).is_err());
    assert!(connectors::execute(&root, unknown).is_err());
    assert!(teams::execute(&root.join("teams.sqlite3"), &vec![b' '; 131_073]).is_err());
    assert!(agents::execute(&root, &vec![b' '; 1_048_577]).is_err());
    assert!(connectors::execute(&root, &vec![b' '; 262_145]).is_err());
    assert!(!root.exists());
}
