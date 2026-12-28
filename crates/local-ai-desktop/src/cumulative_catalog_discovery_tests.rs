use super::*;
use local_ai_core::{CapabilityName, EgressPolicy, Locality, ToolSchemaLimits};
use local_ai_tools::{EffectClass, ToolDescriptor, ToolHealth, ToolResourceCost, ToolVersion};

fn registration(name: &str, title: &str) -> ToolRegistration {
    ToolRegistration {
        descriptor: ToolDescriptor {
            name: ToolName::parse(name).unwrap(),
            version: ToolVersion::parse("1.0.0").unwrap(),
            title: title.into(),
            summary: "Inspect fixture metadata without side effects.".into(),
            keywords: vec!["fixture".into(), "inspect".into()],
            effects: vec![EffectClass::ReadOnly],
            locality: Locality::SameMachine,
            egress_policy: EgressPolicy::Offline,
            required_capabilities: vec![CapabilityName::parse("file.read").unwrap()],
            resource_cost: ToolResourceCost::default(),
            adapter_revision: "fixture".into(),
            adapter_sha256: Sha256Digest::hash(b"adapter"),
            runtime_sha256: None,
            health: ToolHealth {
                state: ToolHealthState::Available,
                checked_at_ms: 1,
                detail: "fixture".into(),
            },
            qualification: QualificationState::Qualified,
            qualification_evidence_sha256: Some(Sha256Digest::hash(b"qualified")),
        },
        input_schema: json!({"type":"object","additionalProperties":false}),
        output_schema: None,
    }
}
fn ready(docs: &[Document]) -> Ranking {
    Ranking {
        candidates: docs
            .iter()
            .take(5)
            .map(|d| RankedDocument {
                reference: d.reference.clone(),
                sha256: d.sha256,
                cosine: 0.8,
            })
            .collect(),
        status: json!({"ready":true,"mode":"vector_top5"}),
    }
}
#[test]
fn tool_vector_pool_is_filtered_and_contract_aliases_do_not_fill_it() {
    let mut c = ToolCatalog::new(ToolSchemaLimits::default());
    for (name, title) in [
        ("read.a", "A"),
        ("read.b", "B"),
        ("read.c", "C"),
        ("read.d", "D"),
        ("read.e", "E"),
    ] {
        c.register(registration(name, title)).unwrap();
    }
    for i in 0..20 {
        c.register(registration(&format!("alias.a{i}"), "A"))
            .unwrap();
    }
    let mut bad = registration("read.unavailable", "bad");
    bad.descriptor.health.state = ToolHealthState::Unavailable;
    c.register(bad).unwrap();
    c.register(registration("read.blocked", "blocked")).unwrap();
    let request = ToolSearchRequest {
        query: "inspect fixture".into(),
        required_capabilities: vec![CapabilityName::parse("file.read").unwrap()],
        max_results: 1,
    };
    let (_, selected, status) = tool_shortlist_using(
        &c,
        &request,
        |n| n.as_str() != "read.blocked",
        |docs| {
            assert_eq!(docs.len(), 5);
            assert!(
                !docs
                    .iter()
                    .any(|d| d.reference == "read.unavailable" || d.reference == "read.blocked")
            );
            Ok(ready(docs))
        },
    )
    .unwrap();
    assert_eq!(selected.len(), 3);
    assert!(status.unwrap()["ready"] == true);
    assert!(
        selected
            .iter()
            .all(|x| x.name.as_str() != "read.blocked" && x.name.as_str() != "read.unavailable")
    );
    assert_eq!(c.registered_tool_count(), 27, "all aliases remain loadable");
}
#[test]
fn tool_exact_names_and_failed_vector_service_keep_original_discovery() {
    let mut c = ToolCatalog::new(ToolSchemaLimits::default());
    c.register(registration("read.a", "A")).unwrap();
    let mut q = ToolSearchRequest {
        query: "read.a".into(),
        required_capabilities: vec![],
        max_results: 1,
    };
    assert!(
        tool_shortlist_using(
            &c,
            &q,
            |_| true,
            |_| panic!("exact name must bypass vectors")
        )
        .unwrap()
        .2
        .is_none()
    );
    q.query = "inspect fixture".into();
    let old = semantic_tool_shortlist(&c, &q, |_| true).unwrap().1;
    let (_, found, status) =
        tool_shortlist_using(&c, &q, |_| true, |_| Err("unavailable".into())).unwrap();
    assert_eq!(old, found);
    assert_eq!(status.unwrap()["mode"], "existing_search_fallback");
}
fn skills() -> (tempfile::TempDir, crate::cumulative_skills::SkillCatalog) {
    use crate::cumulative_skills::{SkillLibrary, SkillPackage};
    let temp = tempfile::TempDir::new().unwrap();
    let packages = (0..6)
        .map(|i| SkillPackage {
            name: if i < 2 {
                "same".into()
            } else {
                format!("skill-{i}")
            },
            version: format!("{i}"),
            description: "Fixture task procedure".into(),
            directory: format!("d{i}"),
            instructions_sha256: Sha256Digest::hash(b"fixture"),
            resources: vec![],
            checklist: vec![],
            tool_routes: vec![],
            source: String::new(),
            license: String::new(),
            workflow: (i == 3).then(|| serde_json::from_value(json!({
                "use_when":"Fixture task", "expected_result":"Checked fixture",
                "stages":[{"name":"Inspect","steps":[{"name":"Check",
                    "instructions":"Inspect the fixture before drawing a conclusion.",
                    "checklist":["Fixture checked"]}]}]
            })).unwrap()),
        })
        .collect();
    std::fs::write(
        temp.path().join("catalog.json"),
        serde_json::to_vec(&SkillLibrary {
            version: 1,
            packages,
        })
        .unwrap(),
    )
    .unwrap();
    let c = crate::cumulative_skills::SkillCatalog::open(temp.path()).unwrap();
    (temp, c)
}
#[test]
fn skill_vector_search_keeps_exact_versions_and_respects_limit() {
    let (_temp, c) = skills();
    let output = skill_search_using(&c, "fixture task", 2, |d| Ok(ready(d)));
    assert_eq!(output["semantic_router"]["helper_used"], false);
    assert_eq!(output["skills"].as_array().unwrap().len(), 2);
    assert_eq!(output["skills"][0]["name"], "same");
    assert_eq!(output["skills"][0]["version"], "0");
    assert_eq!(output["skills"][1]["name"], "same");
    assert_eq!(output["skills"][1]["version"], "1");
}

#[test]
fn skill_cold_index_falls_back_and_exact_names_bypass() {
    let (_temp, c) = skills();
    let cold = skill_search_using(&c, "fixture task", 3, |_| {
        Ok(Ranking {
            candidates: vec![],
            status: json!({"ready":false}),
        })
    });
    assert_eq!(cold["skills"], c.search("fixture task", 3)["skills"]);
    let exact = skill_search_using(&c, "skill-3", 3, |_| {
        panic!("exact name must bypass vectors")
    });
    assert_eq!(exact["skills"][0]["version"], "3");
}

#[test]
fn skill_format_is_visible_before_loading_on_every_search_route() {
    let (_temp, c) = skills();
    let expected = c.search("fixture task", 16)["skills"].clone();
    assert!(expected.as_array().unwrap().iter().any(|p| p["format"] == "legacy"));
    assert!(expected.as_array().unwrap().iter().any(|p| p["format"] == "staged"));
    let routed = skill_search_using(&c, "fixture task", 5, |d| Ok(ready(d)));
    assert_eq!(routed["semantic_router"]["mode"], "vector_ranked");
    for p in routed["skills"].as_array().unwrap() {
        assert!(expected.as_array().unwrap().contains(p), "Routed metadata must describe the exact retained package/version");
    }
    assert!(routed["skills"].as_array().unwrap().iter().any(|p| p["format"] == "staged"));
    assert!(routed["skills"].as_array().unwrap().iter().any(|p| p["format"] == "legacy"));
    let exact = skill_search_using(&c, "skill-3", 3, |_| panic!("exact bypass"));
    assert_eq!(exact["skills"][0]["format"], "staged");
    let cold = skill_search_using(&c, "fixture task", 16, |_| Ok(Ranking {
        candidates: vec![], status: json!({"ready":false}),
    }));
    assert_eq!(cold["skills"], expected);
}
