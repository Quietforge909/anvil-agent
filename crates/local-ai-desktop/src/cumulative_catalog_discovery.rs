//! Optional metadata-only catalog ranking. Native scope/contracts remain authoritative.
use crate::cumulative_tool_surface::{CumulativeSemanticToolCandidate, semantic_tool_shortlist};
use local_ai_core::Sha256Digest;
use local_ai_tools::{
    CatalogError, QualificationState, ToolCatalog, ToolHealthState, ToolName, ToolRegistration,
    ToolSearchRequest,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
pub use crate::semantic_finder::{Document, Ranking};
pub use crate::catalog_ranking_binding::rank;
#[cfg(test)]
use crate::semantic_finder::RankedDocument;

pub fn configured() -> bool {
    crate::catalog_ranking_binding::configured_override()
        .unwrap_or_else(|| std::env::var_os("LOCAL_AI_CATALOG_DISCOVERY_SOCKET").is_some())
}

fn argument_names(value: &Value, names: &mut BTreeSet<String>) {
    match value {
        Value::Object(o) => {
            if let Some(Value::Object(properties)) = o.get("properties") {
                names.extend(properties.keys().cloned());
            }
            for v in o.values() {
                argument_names(v, names);
            }
        }
        Value::Array(a) => {
            for v in a {
                argument_names(v, names);
            }
        }
        _ => {}
    }
}
fn tool_document(registration: &ToolRegistration) -> Document {
    let d = &registration.descriptor;
    let mut names = BTreeSet::new();
    argument_names(&registration.input_schema, &mut names);
    Document::new(
        d.name.to_string(),
        [
            d.name.to_string(),
            d.title.clone(),
            d.summary.clone(),
            format!("Keywords: {}", d.keywords.join(", ")),
            format!(
                "Arguments: {}",
                names.into_iter().collect::<Vec<_>>().join(", ")
            ),
        ]
        .join("\n"),
    )
}
fn candidate(registration: &ToolRegistration) -> CumulativeSemanticToolCandidate {
    let d = &registration.descriptor;
    CumulativeSemanticToolCandidate {
        name: d.name.clone(),
        title: d.title.chars().take(128).collect(),
        summary: d.summary.chars().take(384).collect(),
        effects: d.effects.clone(),
        required_capabilities: d
            .required_capabilities
            .iter()
            .take(4)
            .map(ToString::to_string)
            .collect(),
        lexical_relevance_score: 0,
    }
}
pub fn tool_shortlist(
    catalog: &ToolCatalog,
    requested: &ToolSearchRequest,
    admitted: impl Fn(&ToolName) -> bool,
    maximum: usize,
) -> Result<(u64, Vec<CumulativeSemanticToolCandidate>, Option<Value>), CatalogError> {
    if !configured() || maximum != 1 {
        let (revision, original) = semantic_tool_shortlist(catalog, requested, &admitted)?;
        return Ok((revision, original, None));
    }
    tool_shortlist_using(catalog, requested, admitted, |docs| {
        rank("tools", &requested.query, docs)
    })
}
fn tool_shortlist_using(
    catalog: &ToolCatalog,
    requested: &ToolSearchRequest,
    admitted: impl Fn(&ToolName) -> bool,
    discover: impl Fn(&[Document]) -> Result<Ranking, String>,
) -> Result<(u64, Vec<CumulativeSemanticToolCandidate>, Option<Value>), CatalogError> {
    let (revision, original) = semantic_tool_shortlist(catalog, requested, &admitted)?;
    if original
        .iter()
        .any(|c| c.name.as_str() == requested.query.trim())
    {
        return Ok((revision, original, None));
    }
    // Preserve accepted distinct-contract behavior before the vector limit:
    // aliases must not consume all five slots. Exact-name loading remains separate.
    let mut groups: BTreeMap<Sha256Digest, Vec<ToolRegistration>> = BTreeMap::new();
    for r in catalog.registrations() {
        let d = &r.descriptor;
        if !admitted(&d.name)
            || d.qualification != QualificationState::Qualified
            || d.health.state != ToolHealthState::Available
            || !requested
                .required_capabilities
                .iter()
                .all(|c| d.required_capabilities.contains(c))
        {
            continue;
        }
        let identity = catalog.catalog_tool(revision, &d.name)?;
        let key = Sha256Digest::hash(&serde_json::to_vec(&(
            &d.title,
            &d.summary,
            &d.keywords,
            &d.effects,
            &d.required_capabilities,
            d.locality,
            d.egress_policy,
            identity.input_schema_sha256,
            identity.output_schema_sha256,
        ))?);
        groups.entry(key).or_default().push(r);
    }
    let groups = groups
        .into_values()
        .map(|g| (g[0].descriptor.name.to_string(), g))
        .collect::<BTreeMap<_, _>>();
    let docs = groups
        .values()
        .map(|g| tool_document(&g[0]))
        .collect::<Vec<_>>();
    if docs.is_empty() {
        return Ok((revision, original, None));
    }
    let ranked = match discover(&docs) {
        Ok(r) if r.status["ready"] == true => r,
        Ok(r) => return Ok((revision, original, Some(r.status))),
        Err(e) => {
            return Ok((
                revision,
                original,
                Some(
                    json!({"mode":"existing_search_fallback","detail":e.chars().take(256).collect::<String>()}),
                ),
            ));
        }
    };
    let aliases = ranked
        .candidates
        .iter()
        .flat_map(|c| {
            groups[&c.reference]
                .iter()
                .map(|r| r.descriptor.name.clone())
        })
        .collect::<BTreeSet<_>>();
    let (_, mut candidates) =
        semantic_tool_shortlist(catalog, requested, |n| aliases.contains(n) && admitted(n))?;
    for c in &ranked.candidates {
        let group = &groups[&c.reference];
        if !candidates
            .iter()
            .any(|x| group.iter().any(|r| r.descriptor.name == x.name))
        {
            candidates.push(candidate(&group[0]));
        }
    }
    candidates.truncate(3);
    let mut status = ranked.status;
    status["original_rerank_limit"] = json!(3);
    status["selected_candidate_ids"] = json!(
        candidates
            .iter()
            .map(|c| c.name.as_str())
            .collect::<Vec<_>>()
    );
    Ok((revision, candidates, Some(status)))
}

pub fn skill_documents(catalog: &crate::cumulative_skills::SkillCatalog) -> Vec<Document> {
    catalog
        .library
        .packages
        .iter()
        .map(|p| {
            Document::new(
                format!("{}@{}", p.name, p.version),
                [&p.name, &p.description, &p.tool_routes.join(" ")]
                    .into_iter()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("\n"),
            )
        })
        .collect()
}

pub fn skill_search(
    catalog: &crate::cumulative_skills::SkillCatalog,
    query: &str,
    limit: usize,
) -> Value {
    if !configured() {
        return catalog.search(query, limit);
    }
    skill_search_using(catalog, query, limit, |docs| {
        rank("skills", query, docs)
    })
}
fn skill_search_using(
    catalog: &crate::cumulative_skills::SkillCatalog,
    query: &str,
    limit: usize,
    discover: impl Fn(&[Document]) -> Result<Ranking, String>,
) -> Value {
    let mut original = catalog.search(query, limit);
    if query.trim().is_empty() {
        return original;
    }
    let packages = &catalog.library.packages;
    let exact = packages
        .iter()
        .filter(|p| p.name == query.trim())
        .collect::<Vec<_>>();
    if exact.len() == 1 {
        let p = exact[0];
        original["skills"] = json!([p.discovery_entry()]);
        original["total_matches"] = json!(1);
        original["semantic_router"] = json!({"mode":"exact_name","helper_used":false});
        return original;
    }
    let docs = skill_documents(catalog);
    let ranking = match discover(&docs) {
        Ok(r) if r.status["ready"] == true => r,
        Ok(r) => {
            original["semantic_router"] =
                json!({"mode":"existing_search_fallback","catalog_discovery":r.status});
            return original;
        }
        Err(e) => {
            original["semantic_router"] = json!({"mode":"existing_search_fallback","detail":e.chars().take(256).collect::<String>()});
            return original;
        }
    };
    let skills = ranking.candidates.iter().take(limit.clamp(1, 16)).map(|hit| {
        let (name, version) = hit.reference.split_once('@').expect("validated skill reference");
        catalog.find(name, Some(version)).expect("validated skill package").discovery_entry()
    }).collect::<Vec<_>>();
    json!({
        "status": "settled",
        "catalog_sha256": catalog.sha256,
        "total_matches": ranking.candidates.len(),
        "skills": skills,
        "semantic_router": {"mode":"vector_ranked","helper_used":false,"catalog_discovery":ranking.status}
    })
}

#[cfg(test)]
#[path = "cumulative_catalog_discovery_tests.rs"]
mod tests;
