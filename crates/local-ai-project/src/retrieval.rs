use std::collections::{BTreeMap, BTreeSet};

use local_ai_core::Sha256Digest;
use local_ai_core::text_search::{ProximitySearch, TextPassage, search_text};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::catalog::SnapshotRead;

use crate::{
    FileReadability, ProjectCatalog, ProjectCatalogError, ProjectReference, ProjectSnapshot,
    ReferenceResolution, ScipProviderState,
    scip::{ScipSearchHit, search_scip_bundle},
};

const SELECTOR_VERSION: &str = "revision-bound-hybrid-rrf-v1";
const TASK_MAP_SELECTOR_VERSION: &str = "task-ranked-repository-planning-graph-v2";
const ADAPTIVE_EXPLORER_VERSION: &str = "adaptive-graph-novelty-explorer-v1";
const RRF_K: i64 = 60;
const EXCERPT_LINES: u64 = 80;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RetrievalLane {
    Exact,
    Path,
    LexicalBm25,
    Symbol,
    PortableGraph,
    ScipSemantic,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetrievalContribution {
    pub lane: RetrievalLane,
    pub rank: usize,
    pub raw_score_millionths: i64,
    pub fused_score_millionths: i64,
    pub reason: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetrievedRegion {
    pub path: String,
    pub start_line: u64,
    pub end_line: u64,
    pub source_sha256: Sha256Digest,
    pub workspace_revision: Sha256Digest,
    pub fused_score_millionths: i64,
    pub contributions: Vec<RetrievalContribution>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RetrievedPassage {
    pub path: String,
    pub source_sha256: Sha256Digest,
    pub workspace_revision: Sha256Digest,
    pub passage: TextPassage,
}

fn passage_order(left: &RetrievedPassage, right: &RetrievedPassage) -> std::cmp::Ordering {
    right
        .passage
        .matched_terms
        .len()
        .cmp(&left.passage.matched_terms.len())
        .then_with(|| {
            left.passage
                .match_distance
                .cmp(&right.passage.match_distance)
        })
        .then_with(|| left.path.cmp(&right.path))
        .then_with(|| left.passage.byte_start.cmp(&right.passage.byte_start))
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OmittedCandidate {
    pub path: String,
    pub fused_score_millionths: i64,
    pub reason: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SelectionReceipt {
    pub selector_version: String,
    pub query: String,
    pub snapshot_sha256: Sha256Digest,
    pub workspace_revision: Sha256Digest,
    pub candidates_considered: usize,
    pub selected_paths: Vec<String>,
    pub required_paths: Vec<String>,
    pub omitted: Vec<OmittedCandidate>,
    pub token_budget: usize,
    pub estimated_tokens: usize,
    pub scip_state: ScipProviderState,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ContextExcerpt {
    pub path: String,
    pub source_sha256: Sha256Digest,
    pub workspace_revision: Sha256Digest,
    pub start_line: u64,
    pub end_line: u64,
    pub content: String,
    pub retrieval_reasons: Vec<String>,
    pub required: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ContextPack {
    pub pack_sha256: Sha256Digest,
    pub query: String,
    pub snapshot_sha256: Sha256Digest,
    pub workspace_revision: Sha256Digest,
    pub excerpts: Vec<ContextExcerpt>,
    pub receipt: SelectionReceipt,
}

/// One controller-auditable exploration result. The exact source excerpts stay
/// in the ordinary revision-bound context pack; this wrapper records whether
/// the query advanced beyond paths returned by earlier identical queries.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdaptiveExplorationPack {
    pub explorer_version: String,
    pub exploration_sha256: Sha256Digest,
    pub prior_pack_count: usize,
    pub previously_selected_paths: Vec<String>,
    pub new_paths: Vec<String>,
    pub frontier_exhausted: bool,
    pub context: ContextPack,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskProjectFileState {
    ExistingUnread,
    Read,
    Modified,
    Staged,
    ExpectedMissing,
    Deleted,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TaskProjectPathState {
    pub path: String,
    pub state: TaskProjectFileState,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TaskProjectSymbol {
    pub name: String,
    pub kind: String,
    pub line: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TaskProjectMapEntry {
    pub path: String,
    pub state: TaskProjectFileState,
    pub roles: Vec<String>,
    pub reasons: Vec<String>,
    pub symbols: Vec<TaskProjectSymbol>,
    pub related_paths: Vec<String>,
    /// Number of successful source-bearing observations retained for this path
    /// in the current task. Repeated reads increase this value rather than
    /// masquerading as new project knowledge.
    pub inspection_count: u32,
    /// Higher values indicate a useful unseen frontier. Zero means the path is
    /// already observed, mutated, staged, deleted, or a planned output.
    pub novelty_millionths: u32,
    pub score_millionths: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TaskProjectGraphEdge {
    pub source: String,
    pub target: String,
    pub relationship: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TaskProjectMap {
    pub selector_version: String,
    pub query_sha256: Sha256Digest,
    pub snapshot_sha256: Sha256Digest,
    pub workspace_revision: Sha256Digest,
    pub entries: Vec<TaskProjectMapEntry>,
    /// Compact repository-planning graph edges over the bounded entries. File
    /// and symbol nodes are identified as `file:<path>` and
    /// `symbol:<path>:<line>:<name>`; the stable task node is `task:<digest>`.
    pub graph_edges: Vec<TaskProjectGraphEdge>,
    /// Highest-ranked relevant paths that have not yet supplied source to the
    /// current task. The controller uses this as an exploration exit/frontier
    /// signal rather than asking the model to rediscover it.
    pub frontier_paths: Vec<String>,
    pub exploration_status: String,
    pub observed_path_count: usize,
    pub redundant_observation_count: u32,
    pub omitted_entries: usize,
    pub token_budget: usize,
    pub estimated_tokens: usize,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SymbolNavigation {
    pub workspace_revision: Sha256Digest,
    pub query: String,
    pub definitions: Vec<crate::SymbolDefinition>,
    pub inbound_references: Vec<ProjectReference>,
    pub outbound_references: Vec<ProjectReference>,
    pub scip_hits: Vec<SemanticNavigationHit>,
    pub omitted_definitions: usize,
    pub omitted_inbound_references: usize,
    pub omitted_outbound_references: usize,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticNavigationHit {
    pub path: String,
    pub line: u64,
    pub score_millionths: i64,
    pub reason: String,
}

pub struct ProjectRetriever<'a> {
    catalog: &'a ProjectCatalog,
}

impl<'a> ProjectRetriever<'a> {
    #[must_use]
    pub const fn new(catalog: &'a ProjectCatalog) -> Self {
        Self { catalog }
    }

    pub fn retrieve(
        &self,
        query: &str,
        expected_workspace_revision: Sha256Digest,
        limit: usize,
    ) -> Result<Vec<RetrievedRegion>, RetrievalError> {
        let snapshot_read = self.catalog.require_snapshot_read(expected_workspace_revision)?;
        let snapshot = snapshot_read.snapshot();
        self.retrieve_from_snapshot(query, &snapshot, limit)
    }

    /// Optional literal passage search alongside the existing hybrid lanes.
    /// Scan every readable source in the authorized snapshot, so a lexical
    /// shortlist cannot silently discard a partial or late-file match.
    pub fn search_passages(
        &self,
        search: &ProximitySearch,
        expected_workspace_revision: Sha256Digest,
        limit: usize,
    ) -> Result<Vec<RetrievedPassage>, RetrievalError> {
        search
            .validate()
            .map_err(|_| RetrievalError::InvalidBounds)?;
        if !(1..=64).contains(&limit) {
            return Err(RetrievalError::InvalidBounds);
        }
        let snapshot_read = self.catalog.require_snapshot_read(expected_workspace_revision)?;
        let snapshot = snapshot_read.snapshot();
        let mut selected = Vec::new();
        for file in snapshot
            .files
            .iter()
            .filter(|file| file.readability == FileReadability::Text)
        {
            let text = self
                .catalog
                .read_verified_text(&file.path, file.content_sha256)?;
            let passages =
                search_text(&text, search, limit).map_err(|_| RetrievalError::InvalidBounds)?;
            selected.extend(passages.into_iter().map(|passage| RetrievedPassage {
                path: file.path.clone(),
                source_sha256: file.content_sha256,
                workspace_revision: snapshot.workspace_revision,
                passage,
            }));
            selected.sort_by(passage_order);
            selected.truncate(limit);
        }
        // Do not return apparently current ranges if another file changed
        // while this scan was in progress.
        self.catalog.require_snapshot(expected_workspace_revision)?;
        Ok(selected)
    }

    /// Compile a small deterministic project map for a task without placing
    /// file bodies in every prompt. It combines task retrieval, repository
    /// roles, portable graph centrality, retained file state, and expected
    /// outputs under one strict approximate-token budget.
    #[allow(clippy::too_many_lines)]
    pub fn compile_task_project_map(
        &self,
        query: &str,
        expected_workspace_revision: Sha256Digest,
        token_budget: usize,
        max_entries: usize,
        path_states: &[TaskProjectPathState],
        expected_paths: &[String],
    ) -> Result<TaskProjectMap, RetrievalError> {
        let snapshot = self.catalog.require_snapshot_read(expected_workspace_revision)?;
        self.task_map_from_snapshot(query, snapshot.snapshot(), token_budget, max_entries, path_states, expected_paths)
    }

    /// Build an advisory map from the latest indexed observation. Fresh source
    /// reads and mutations still verify their own source or target evidence.
    pub fn compile_observed_task_project_map(
        &self,
        query: &str,
        token_budget: usize,
        max_entries: usize,
        path_states: &[TaskProjectPathState],
        expected_paths: &[String],
    ) -> Result<(TaskProjectMap, String), RetrievalError> {
        let snapshot = self.catalog.current_snapshot()?.ok_or(ProjectCatalogError::MissingSnapshot)?;
        let map = self.task_map_from_snapshot(query, &snapshot, token_budget, max_entries, path_states, expected_paths)?;
        Ok((map, snapshot.observed_at))
    }

    #[allow(clippy::too_many_lines)]
    fn task_map_from_snapshot(
        &self,
        query: &str,
        snapshot: &ProjectSnapshot,
        token_budget: usize,
        max_entries: usize,
        path_states: &[TaskProjectPathState],
        expected_paths: &[String],
    ) -> Result<TaskProjectMap, RetrievalError> {
        if query.trim().is_empty() || token_budget < 256 || max_entries == 0 {
            return Err(RetrievalError::InvalidBounds);
        }
        let mut ranked = BTreeMap::<String, TaskMapCandidate>::new();
        let retrieved = self.retrieve_from_snapshot(
            query,
            snapshot,
            max_entries.saturating_mul(4).clamp(8, 128),
        )?;
        for item in retrieved {
            let candidate = ranked.entry(item.path).or_default();
            candidate.score_millionths = candidate
                .score_millionths
                // RRF values are intentionally small within retrieval. Scale
                // them at the map boundary so direct task relevance outranks
                // generic repository roles while retaining deterministic order.
                .saturating_add(item.fused_score_millionths.saturating_mul(100));
            candidate.reasons.extend(
                item.contributions
                    .into_iter()
                    .take(3)
                    .map(|contribution| contribution.reason),
            );
        }

        add_task_map_role_paths(
            &mut ranked,
            &snapshot.summary.entry_points,
            "entry_point",
            5_000_000,
        );
        add_task_map_role_paths(
            &mut ranked,
            &snapshot.summary.build_files,
            "build_file",
            4_000_000,
        );
        add_task_map_role_paths(
            &mut ranked,
            &snapshot.summary.test_files,
            "test_file",
            2_500_000,
        );
        add_task_map_role_paths(
            &mut ranked,
            &snapshot.summary.documentation_files,
            "documentation",
            500_000,
        );

        let mut state_by_path = BTreeMap::<&str, (TaskProjectFileState, u32)>::new();
        for item in path_states {
            let retained = state_by_path
                .entry(item.path.as_str())
                .or_insert((item.state, 0));
            retained.0 = stronger_path_state(retained.0, item.state);
            retained.1 = retained.1.saturating_add(1);
            let candidate = ranked.entry(item.path.clone()).or_default();
            let boost = match item.state {
                TaskProjectFileState::Staged => 8_000_000,
                TaskProjectFileState::Modified => 7_000_000,
                // Reading is evidence, not new relevance. Penalize repeated
                // observations so an equally relevant unseen graph frontier
                // wins without making an important inspected file disappear.
                TaskProjectFileState::Read => -2_000_000,
                TaskProjectFileState::Deleted => 2_000_000,
                TaskProjectFileState::ExpectedMissing => 6_000_000,
                TaskProjectFileState::ExistingUnread => 0,
            };
            candidate.score_millionths = candidate.score_millionths.saturating_add(boost);
            candidate
                .reasons
                .push(format!("retained file state: {:?}", item.state).to_lowercase());
        }
        let indexed_paths = snapshot
            .files
            .iter()
            .map(|file| file.path.as_str())
            .collect::<BTreeSet<_>>();
        for path in expected_paths {
            let candidate = ranked.entry(path.clone()).or_default();
            candidate.score_millionths = candidate.score_millionths.saturating_add(6_000_000);
            candidate.roles.insert("expected_artifact".into());
            candidate
                .reasons
                .push("active plan expects this artifact".into());
        }

        let candidate_count = ranked.len();
        let mut bounded_ranked = ranked.into_iter().collect::<Vec<_>>();
        bounded_ranked.sort_by(|(left_path, left), (right_path, right)| {
            right
                .score_millionths
                .cmp(&left.score_millionths)
                .then_with(|| left_path.cmp(right_path))
        });
        bounded_ranked.truncate(max_entries.saturating_mul(4).clamp(max_entries, 128));
        let candidate_paths = bounded_ranked
            .iter()
            .map(|(path, _)| path.as_str())
            .collect::<BTreeSet<_>>();
        let symbols = snapshot
            .symbols
            .iter()
            .map(|symbol| (symbol.symbol_id, symbol))
            .collect::<BTreeMap<_, _>>();
        let mut symbols_by_path = BTreeMap::<&str, Vec<&crate::SymbolDefinition>>::new();
        for symbol in &snapshot.symbols {
            if candidate_paths.contains(symbol.path.as_str()) {
                symbols_by_path
                    .entry(symbol.path.as_str())
                    .or_default()
                    .push(symbol);
            }
        }
        let mut related_by_path = BTreeMap::<&str, BTreeSet<String>>::new();
        for reference in &snapshot.references {
            let source_selected = candidate_paths.contains(reference.path.as_str());
            for target in &reference.target_symbol_ids {
                let Some(symbol) = symbols.get(target) else {
                    continue;
                };
                if source_selected && symbol.path != reference.path {
                    related_by_path
                        .entry(reference.path.as_str())
                        .or_default()
                        .insert(symbol.path.clone());
                }
                if candidate_paths.contains(symbol.path.as_str()) && symbol.path != reference.path {
                    related_by_path
                        .entry(symbol.path.as_str())
                        .or_default()
                        .insert(reference.path.clone());
                }
            }
        }

        let query_terms = query_terms(query);
        let mut entries = bounded_ranked
            .into_iter()
            .map(|(path, mut candidate)| {
                for root in &snapshot.summary.source_roots {
                    let prefix = format!("{}/", root.trim_end_matches('/'));
                    if path == *root || path.starts_with(&prefix) {
                        candidate.roles.insert("source".into());
                    }
                }
                candidate.reasons.sort();
                candidate.reasons.dedup();
                candidate.reasons.truncate(6);
                let mut path_symbols = symbols_by_path
                    .get(path.as_str())
                    .into_iter()
                    .flat_map(|symbols| symbols.iter().copied())
                    .map(|symbol| {
                        let lowered = symbol.name.to_lowercase();
                        let task_match = query_terms.iter().any(|term| lowered.contains(term));
                        (
                            !task_match,
                            symbol.span.start_line,
                            TaskProjectSymbol {
                                name: symbol.name.clone(),
                                kind: symbol.kind.clone(),
                                line: symbol.span.start_line,
                            },
                        )
                    })
                    .collect::<Vec<_>>();
                path_symbols.sort_by(|left, right| {
                    left.0
                        .cmp(&right.0)
                        .then_with(|| left.1.cmp(&right.1))
                        .then_with(|| left.2.name.cmp(&right.2.name))
                });
                let mut related_paths = related_by_path
                    .get(path.as_str())
                    .map(|paths| paths.iter().cloned().collect::<Vec<_>>())
                    .unwrap_or_default();
                related_paths.truncate(4);
                let (state, inspection_count) = state_by_path
                    .get(path.as_str())
                    .copied()
                    .unwrap_or_else(|| {
                        if indexed_paths.contains(path.as_str()) {
                            (TaskProjectFileState::ExistingUnread, 0)
                        } else {
                            (TaskProjectFileState::ExpectedMissing, 0)
                        }
                    });
                let novelty_millionths = if state == TaskProjectFileState::ExistingUnread {
                    1_000_000
                } else {
                    0
                };
                TaskProjectMapEntry {
                    path,
                    state,
                    roles: candidate.roles.into_iter().collect(),
                    reasons: candidate.reasons,
                    symbols: path_symbols
                        .into_iter()
                        .take(4)
                        .map(|(_, _, symbol)| symbol)
                        .collect(),
                    related_paths,
                    inspection_count,
                    novelty_millionths,
                    score_millionths: candidate.score_millionths,
                }
            })
            .collect::<Vec<_>>();
        entries.sort_by(|left, right| {
            right
                .score_millionths
                .cmp(&left.score_millionths)
                .then_with(|| left.path.cmp(&right.path))
        });

        let mut selected = Vec::new();
        let mut estimated_tokens = 160usize;
        for entry in entries.into_iter().take(max_entries) {
            let estimated = estimate_tokens(&serde_json::to_string(&entry)?);
            if estimated_tokens.saturating_add(estimated) > token_budget {
                continue;
            }
            estimated_tokens = estimated_tokens.saturating_add(estimated);
            selected.push(entry);
        }
        let observed_path_count = state_by_path
            .values()
            .filter(|(state, _)| *state != TaskProjectFileState::ExistingUnread)
            .count();
        let redundant_observation_count = state_by_path
            .values()
            .map(|(_, count)| count.saturating_sub(1))
            .fold(0u32, u32::saturating_add);
        let query_sha256 = Sha256Digest::hash(query.as_bytes());
        let task_node = format!("task:{}", query_sha256.to_hex());
        let selected_paths = selected
            .iter()
            .map(|entry| entry.path.as_str())
            .collect::<BTreeSet<_>>();
        let mut graph_edges = Vec::new();
        for entry in &selected {
            let file_node = format!("file:{}", entry.path);
            graph_edges.push(TaskProjectGraphEdge {
                source: task_node.clone(),
                target: file_node.clone(),
                relationship: if entry.roles.iter().any(|role| role == "expected_artifact") {
                    "expects".into()
                } else {
                    "relevant_to".into()
                },
            });
            for symbol in &entry.symbols {
                graph_edges.push(TaskProjectGraphEdge {
                    source: file_node.clone(),
                    target: format!("symbol:{}:{}:{}", entry.path, symbol.line, symbol.name),
                    relationship: "contains".into(),
                });
            }
            for related in &entry.related_paths {
                if selected_paths.contains(related.as_str()) {
                    graph_edges.push(TaskProjectGraphEdge {
                        source: file_node.clone(),
                        target: format!("file:{related}"),
                        relationship: "references".into(),
                    });
                }
            }
        }
        graph_edges.sort_by(|left, right| {
            (&left.source, &left.relationship, &left.target).cmp(&(
                &right.source,
                &right.relationship,
                &right.target,
            ))
        });
        graph_edges.dedup();
        let mut bounded_edges = Vec::new();
        for edge in graph_edges {
            let estimated = estimate_tokens(&serde_json::to_string(&edge)?);
            if estimated_tokens.saturating_add(estimated) > token_budget {
                break;
            }
            estimated_tokens = estimated_tokens.saturating_add(estimated);
            bounded_edges.push(edge);
        }
        let frontier_paths: Vec<String> = selected
            .iter()
            .filter(|entry| entry.novelty_millionths > 0)
            .take(8)
            .map(|entry| entry.path.clone())
            .collect();
        let exploration_status = if frontier_paths.is_empty() {
            "frontier_exhausted"
        } else {
            "unseen_frontier_available"
        }
        .into();
        Ok(TaskProjectMap {
            selector_version: TASK_MAP_SELECTOR_VERSION.into(),
            query_sha256,
            snapshot_sha256: snapshot.snapshot_sha256,
            workspace_revision: snapshot.workspace_revision,
            omitted_entries: candidate_count.saturating_sub(selected.len()),
            entries: selected,
            graph_edges: bounded_edges,
            frontier_paths,
            exploration_status,
            observed_path_count,
            redundant_observation_count,
            token_budget,
            estimated_tokens,
        })
    }

    #[allow(clippy::too_many_lines)]
    pub fn compile_context_pack(
        &self,
        query: &str,
        expected_workspace_revision: Sha256Digest,
        token_budget: usize,
        candidate_limit: usize,
        required_paths: &[String],
        created_at: &str,
    ) -> Result<ContextPack, RetrievalError> {
        if token_budget == 0 || candidate_limit == 0 {
            return Err(RetrievalError::InvalidBounds);
        }
        let snapshot_read = self
            .catalog
            .require_snapshot_read(expected_workspace_revision)?;
        let candidates =
            self.retrieve_from_snapshot(query, snapshot_read.snapshot(), candidate_limit)?;
        self.compile_context_pack_from_candidates(
            query,
            expected_workspace_revision,
            token_budget,
            required_paths,
            created_at,
            &snapshot_read,
            candidates,
            SELECTOR_VERSION,
        )
    }

    /// Compile a multi-file exploration step that makes monotonically useful
    /// progress for an unchanged query. Earlier exact-query paths are kept as
    /// provenance but withheld from the next source batch until the unseen
    /// frontier is exhausted. A refined query starts a fresh frontier.
    #[allow(clippy::too_many_arguments)]
    pub fn compile_adaptive_exploration_pack(
        &self,
        query: &str,
        expected_workspace_revision: Sha256Digest,
        token_budget: usize,
        candidate_limit: usize,
        required_paths: &[String],
        created_at: &str,
    ) -> Result<AdaptiveExplorationPack, RetrievalError> {
        if query.trim().is_empty() || token_budget == 0 || candidate_limit == 0 {
            return Err(RetrievalError::InvalidBounds);
        }
        let snapshot_read = self
            .catalog
            .require_snapshot_read(expected_workspace_revision)?;
        let (prior_pack_count, previously_selected) =
            self.catalog
                .context_paths_for_query(expected_workspace_revision, query, 256)?;
        let required = required_paths.iter().cloned().collect::<BTreeSet<_>>();
        let mut ranked = self.retrieve_from_snapshot(
            query,
            snapshot_read.snapshot(),
            candidate_limit
                .saturating_mul(8)
                .clamp(candidate_limit, 256),
        )?;
        ranked.retain(|candidate| {
            required.contains(&candidate.path) || !previously_selected.contains(&candidate.path)
        });
        ranked.truncate(candidate_limit);
        let frontier_exhausted = ranked
            .iter()
            .all(|candidate| required.contains(&candidate.path));
        let context = self.compile_context_pack_from_candidates(
            query,
            expected_workspace_revision,
            token_budget,
            required_paths,
            created_at,
            &snapshot_read,
            ranked,
            ADAPTIVE_EXPLORER_VERSION,
        )?;
        let new_paths = context
            .receipt
            .selected_paths
            .iter()
            .filter(|path| !previously_selected.contains(path.as_str()))
            .cloned()
            .collect::<Vec<_>>();
        let previously_selected_paths = previously_selected.into_iter().collect::<Vec<_>>();
        let identity = serde_json::to_vec(&(
            ADAPTIVE_EXPLORER_VERSION,
            prior_pack_count,
            &previously_selected_paths,
            &new_paths,
            frontier_exhausted,
            context.pack_sha256,
        ))?;
        Ok(AdaptiveExplorationPack {
            explorer_version: ADAPTIVE_EXPLORER_VERSION.into(),
            exploration_sha256: Sha256Digest::hash(&identity),
            prior_pack_count,
            previously_selected_paths,
            new_paths,
            frontier_exhausted,
            context,
        })
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn compile_context_pack_from_candidates(
        &self,
        query: &str,
        expected_workspace_revision: Sha256Digest,
        token_budget: usize,
        required_paths: &[String],
        created_at: &str,
        snapshot_read: &SnapshotRead,
        mut candidates: Vec<RetrievedRegion>,
        selector_version: &str,
    ) -> Result<ContextPack, RetrievalError> {
        let snapshot = snapshot_read.snapshot();
        let required = required_paths.iter().cloned().collect::<BTreeSet<_>>();
        for path in &required {
            let file = snapshot
                .files
                .iter()
                .find(|file| file.path == *path)
                .ok_or_else(|| RetrievalError::RequiredSourceMissing(path.clone()))?;
            if file.readability != FileReadability::Text {
                return Err(RetrievalError::RequiredSourceNotText(path.clone()));
            }
            if let Some(position) = candidates
                .iter()
                .position(|candidate| candidate.path == *path)
            {
                let candidate = candidates.remove(position);
                candidates.insert(0, candidate);
            } else {
                candidates.insert(
                    0,
                    RetrievedRegion {
                        path: path.clone(),
                        start_line: 1,
                        end_line: EXCERPT_LINES,
                        source_sha256: file.content_sha256,
                        workspace_revision: snapshot.workspace_revision,
                        fused_score_millionths: i64::MAX / 4,
                        contributions: vec![RetrievalContribution {
                            lane: RetrievalLane::Exact,
                            rank: 0,
                            raw_score_millionths: i64::MAX / 4,
                            fused_score_millionths: i64::MAX / 4,
                            reason: "controller-required project source".into(),
                        }],
                    },
                );
            }
        }
        candidates.sort_by(|left, right| {
            let left_required = required.contains(&left.path);
            let right_required = required.contains(&right.path);
            right_required
                .cmp(&left_required)
                .then_with(|| {
                    right
                        .fused_score_millionths
                        .cmp(&left.fused_score_millionths)
                })
                .then_with(|| left.path.cmp(&right.path))
        });
        candidates.dedup_by(|left, right| left.path == right.path);

        let mut remaining = token_budget;
        let mut excerpts = Vec::new();
        let mut omitted = Vec::new();
        for candidate in &candidates {
            let source = self
                .catalog
                .read_verified_text(&candidate.path, candidate.source_sha256)?;
            let (content, actual_start, actual_end) =
                excerpt(&source, candidate.start_line, candidate.end_line);
            let estimated = estimate_tokens(&content);
            let is_required = required.contains(&candidate.path);
            if estimated > remaining {
                if is_required {
                    return Err(RetrievalError::RequiredContextDoesNotFit {
                        path: candidate.path.clone(),
                        required_tokens: estimated,
                        remaining_tokens: remaining,
                    });
                }
                omitted.push(OmittedCandidate {
                    path: candidate.path.clone(),
                    fused_score_millionths: candidate.fused_score_millionths,
                    reason: format!(
                        "excerpt needs {estimated} estimated tokens; {remaining} remain"
                    ),
                });
                continue;
            }
            remaining -= estimated;
            excerpts.push(ContextExcerpt {
                path: candidate.path.clone(),
                source_sha256: candidate.source_sha256,
                workspace_revision: candidate.workspace_revision,
                start_line: actual_start,
                end_line: actual_end,
                content,
                retrieval_reasons: candidate
                    .contributions
                    .iter()
                    .map(|contribution| contribution.reason.clone())
                    .collect(),
                required: is_required,
            });
        }
        // A final scan closes the read-after-selection race. Every excerpt was
        // independently digest checked above, and the manifest must still be exact.
        self.catalog
            .verify_snapshot_read(snapshot_read, expected_workspace_revision)?;
        let estimated_tokens = token_budget - remaining;
        let scip_state =
            crate::scip::current_scip_state(self.catalog, expected_workspace_revision)?;
        let receipt = SelectionReceipt {
            selector_version: selector_version.into(),
            query: query.into(),
            snapshot_sha256: snapshot.snapshot_sha256,
            workspace_revision: snapshot.workspace_revision,
            candidates_considered: candidates.len(),
            selected_paths: excerpts
                .iter()
                .map(|excerpt| excerpt.path.clone())
                .collect(),
            required_paths: required.into_iter().collect(),
            omitted,
            token_budget,
            estimated_tokens,
            scip_state,
        };
        let mut pack = ContextPack {
            pack_sha256: Sha256Digest::hash(b"pending-project-context-pack-identity"),
            query: query.into(),
            snapshot_sha256: snapshot.snapshot_sha256,
            workspace_revision: snapshot.workspace_revision,
            excerpts,
            receipt,
        };
        pack.pack_sha256 = context_pack_digest(&pack)?;
        let json = serde_json::to_string(&pack)?;
        self.catalog.store_context_pack(
            pack.pack_sha256,
            pack.workspace_revision,
            &json,
            created_at,
        )?;
        Ok(pack)
    }

    /// Resolve a symbol-oriented neighborhood without asking the model to
    /// emulate definition/reference joins through repeated text searches.
    pub fn navigate_symbols(
        &self,
        query: &str,
        path: Option<&str>,
        expected_workspace_revision: Sha256Digest,
        max_definitions: usize,
        max_references: usize,
    ) -> Result<SymbolNavigation, RetrievalError> {
        if query.trim().is_empty() || max_definitions == 0 || max_references == 0 {
            return Err(RetrievalError::InvalidBounds);
        }
        let snapshot_read = self.catalog.require_snapshot_read(expected_workspace_revision)?;
        let snapshot = snapshot_read.snapshot();
        let (definitions, omitted_definitions) =
            matching_symbol_definitions(&snapshot, query, path, max_definitions);
        let definition_ids = definitions
            .iter()
            .map(|definition| definition.symbol_id)
            .collect::<BTreeSet<_>>();
        let mut inbound = snapshot
            .references
            .iter()
            .filter(|reference| {
                reference
                    .target_symbol_ids
                    .iter()
                    .any(|target| definition_ids.contains(target))
            })
            .cloned()
            .collect::<Vec<_>>();
        let mut outbound = snapshot
            .references
            .iter()
            .filter(|reference| {
                definitions.iter().any(|definition| {
                    reference.path == definition.path
                        && reference.span.start_byte >= definition.span.start_byte
                        && reference.span.end_byte <= definition.span.end_byte
                })
            })
            .cloned()
            .collect::<Vec<_>>();
        let sort_references = |references: &mut Vec<ProjectReference>| {
            references.sort_by(|left, right| {
                (
                    &left.path,
                    left.span.start_line,
                    &left.name,
                    left.reference_id,
                )
                    .cmp(&(
                        &right.path,
                        right.span.start_line,
                        &right.name,
                        right.reference_id,
                    ))
            });
        };
        sort_references(&mut inbound);
        sort_references(&mut outbound);
        let omitted_inbound_references = inbound.len().saturating_sub(max_references);
        let omitted_outbound_references = outbound.len().saturating_sub(max_references);
        inbound.truncate(max_references);
        outbound.truncate(max_references);
        let mut scip_hits = search_scip_bundle(
            self.catalog,
            expected_workspace_revision,
            query,
            max_references,
        )?
        .into_iter()
        .map(|hit| SemanticNavigationHit {
            path: hit.path,
            line: hit.line,
            score_millionths: hit.score_millionths,
            reason: hit.reason,
        })
        .collect::<Vec<_>>();
        if let Some(path) = path {
            scip_hits.retain(|hit| hit.path == path);
        }
        Ok(SymbolNavigation {
            workspace_revision: expected_workspace_revision,
            query: query.into(),
            definitions,
            inbound_references: inbound,
            outbound_references: outbound,
            scip_hits,
            omitted_definitions,
            omitted_inbound_references,
            omitted_outbound_references,
        })
    }

    #[allow(clippy::too_many_lines)]
    fn retrieve_from_snapshot(
        &self,
        query: &str,
        snapshot: &ProjectSnapshot,
        limit: usize,
    ) -> Result<Vec<RetrievedRegion>, RetrievalError> {
        if query.trim().is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        let lane_limit = limit.saturating_mul(4).clamp(8, 256);
        let mut lanes = vec![
            (
                RetrievalLane::Exact,
                2_500_000,
                self.exact_lane(query, snapshot, lane_limit)?,
            ),
            (RetrievalLane::Path, 1_200_000, path_lane(query, snapshot)),
            (
                RetrievalLane::LexicalBm25,
                1_000_000,
                self.catalog
                    .lexical_candidates(query, lane_limit)?
                    .into_iter()
                    .map(|candidate| LaneHit {
                        path: candidate.path,
                        line: 1,
                        raw_score_millionths: candidate.rank_millionths.saturating_neg(),
                        reason: "SQLite FTS5/BM25 lexical match".into(),
                    })
                    .collect(),
            ),
            (
                RetrievalLane::Symbol,
                1_500_000,
                symbol_lane(query, snapshot),
            ),
            (
                RetrievalLane::PortableGraph,
                800_000,
                graph_lane(query, snapshot),
            ),
        ];
        let semantic =
            search_scip_bundle(self.catalog, snapshot.workspace_revision, query, lane_limit)?;
        lanes.push((
            RetrievalLane::ScipSemantic,
            3_000_000,
            semantic.into_iter().map(LaneHit::from).collect(),
        ));

        let mut fused = BTreeMap::<String, Candidate>::new();
        for (lane, weight, mut hits) in lanes {
            hits.sort_by(|left, right| {
                right
                    .raw_score_millionths
                    .cmp(&left.raw_score_millionths)
                    .then_with(|| left.path.cmp(&right.path))
                    .then_with(|| left.line.cmp(&right.line))
            });
            hits.dedup_by(|left, right| left.path == right.path);
            for (position, hit) in hits.into_iter().take(lane_limit).enumerate() {
                let rank = position + 1;
                let denominator = RRF_K.saturating_add(i64::try_from(rank).unwrap_or(i64::MAX));
                let contribution = weight / denominator;
                let candidate = fused.entry(hit.path).or_default();
                candidate.score_millionths =
                    candidate.score_millionths.saturating_add(contribution);
                // Path and BM25 hits rank the file, but their line 1 is a
                // placeholder. Choose an excerpt from the strongest located
                // contribution without changing the file's fused ranking.
                let anchor_score =
                    if matches!(lane, RetrievalLane::Path | RetrievalLane::LexicalBm25) {
                        0
                    } else {
                        contribution
                    };
                if candidate.line == 0
                    || anchor_score > candidate.anchor_score_millionths
                    || (anchor_score == candidate.anchor_score_millionths
                        && hit.line < candidate.line)
                {
                    candidate.line = hit.line.max(1);
                    candidate.anchor_score_millionths = anchor_score;
                }
                candidate.contributions.push(RetrievalContribution {
                    lane,
                    rank,
                    raw_score_millionths: hit.raw_score_millionths,
                    fused_score_millionths: contribution,
                    reason: hit.reason,
                });
            }
        }
        let files = snapshot
            .files
            .iter()
            .filter(|file| file.readability == FileReadability::Text)
            .map(|file| (file.path.as_str(), file))
            .collect::<BTreeMap<_, _>>();
        let mut candidates = fused.into_iter().collect::<Vec<_>>();
        candidates.sort_by(|(left_path, left), (right_path, right)| {
            right
                .score_millionths
                .cmp(&left.score_millionths)
                .then_with(|| left_path.cmp(right_path))
        });
        Ok(candidates
            .into_iter()
            .filter_map(|(path, mut candidate)| {
                let file = files.get(path.as_str())?;
                candidate.contributions.sort_by(|left, right| {
                    left.lane
                        .cmp(&right.lane)
                        .then_with(|| left.rank.cmp(&right.rank))
                });
                Some(RetrievedRegion {
                    path,
                    start_line: candidate.line.max(1),
                    end_line: candidate.line.max(1).saturating_add(EXCERPT_LINES - 1),
                    source_sha256: file.content_sha256,
                    workspace_revision: snapshot.workspace_revision,
                    fused_score_millionths: candidate.score_millionths,
                    contributions: candidate.contributions,
                })
            })
            .take(limit)
            .collect())
    }

    fn exact_lane(
        &self,
        query: &str,
        snapshot: &ProjectSnapshot,
        limit: usize,
    ) -> Result<Vec<LaneHit>, RetrievalError> {
        let files = snapshot
            .files
            .iter()
            .map(|file| (file.path.as_str(), file))
            .collect::<BTreeMap<_, _>>();
        Ok(self
            .catalog
            .exact_text_candidates(query, limit)?
            .into_iter()
            .filter_map(|candidate| {
                let file = files.get(candidate.path.as_str())?;
                let source = self
                    .catalog
                    .read_verified_text(&candidate.path, file.content_sha256)
                    .ok()?;
                let line = byte_to_line(&source, candidate.first_byte);
                Some(LaneHit {
                    path: candidate.path,
                    line,
                    raw_score_millionths: 1_000_000,
                    reason: format!("exact case-insensitive text match near line {line}"),
                })
            })
            .collect())
    }
}

pub(crate) fn context_pack_identity_matches(pack: &ContextPack) -> Result<bool, RetrievalError> {
    Ok(pack.pack_sha256 == context_pack_digest(pack)?)
}

fn context_pack_digest(pack: &ContextPack) -> Result<Sha256Digest, RetrievalError> {
    let identity = serde_json::to_vec(&(
        "local-ai-project-context-pack-v1",
        &pack.query,
        pack.snapshot_sha256,
        pack.workspace_revision,
        &pack.excerpts,
        &pack.receipt,
    ))?;
    Ok(Sha256Digest::hash(&identity))
}

#[derive(Default)]
struct Candidate {
    score_millionths: i64,
    line: u64,
    anchor_score_millionths: i64,
    contributions: Vec<RetrievalContribution>,
}

#[derive(Default)]
struct TaskMapCandidate {
    score_millionths: i64,
    roles: BTreeSet<String>,
    reasons: Vec<String>,
}

fn add_task_map_role_paths(
    ranked: &mut BTreeMap<String, TaskMapCandidate>,
    paths: &[String],
    role: &str,
    score: i64,
) {
    for path in paths {
        let candidate = ranked.entry(path.clone()).or_default();
        candidate.score_millionths = candidate.score_millionths.saturating_add(score);
        candidate.roles.insert(role.into());
        candidate.reasons.push(format!("repository role: {role}"));
    }
}

fn stronger_path_state(
    left: TaskProjectFileState,
    right: TaskProjectFileState,
) -> TaskProjectFileState {
    fn rank(state: TaskProjectFileState) -> u8 {
        match state {
            TaskProjectFileState::Staged => 6,
            TaskProjectFileState::Modified => 5,
            TaskProjectFileState::Deleted => 4,
            TaskProjectFileState::ExpectedMissing => 3,
            TaskProjectFileState::Read => 2,
            TaskProjectFileState::ExistingUnread => 1,
        }
    }
    if rank(right) > rank(left) {
        right
    } else {
        left
    }
}

struct LaneHit {
    path: String,
    line: u64,
    raw_score_millionths: i64,
    reason: String,
}

impl From<ScipSearchHit> for LaneHit {
    fn from(value: ScipSearchHit) -> Self {
        Self {
            path: value.path,
            line: value.line,
            raw_score_millionths: value.score_millionths,
            reason: value.reason,
        }
    }
}

fn path_lane(query: &str, snapshot: &ProjectSnapshot) -> Vec<LaneHit> {
    let terms = query_terms(query);
    let mut hits = snapshot
        .files
        .iter()
        .filter(|file| file.readability == FileReadability::Text)
        .filter_map(|file| {
            let lowered = file.path.to_lowercase();
            let matches = terms.iter().filter(|term| lowered.contains(*term)).count();
            (matches > 0).then(|| LaneHit {
                path: file.path.clone(),
                line: 1,
                raw_score_millionths: i64::try_from(matches)
                    .unwrap_or(i64::MAX)
                    .saturating_mul(1_000_000),
                reason: format!("{matches} query term(s) match the normalized path"),
            })
        })
        .collect::<Vec<_>>();
    hits.sort_by(|left, right| {
        right
            .raw_score_millionths
            .cmp(&left.raw_score_millionths)
            .then_with(|| left.path.cmp(&right.path))
    });
    hits
}

fn symbol_lane(query: &str, snapshot: &ProjectSnapshot) -> Vec<LaneHit> {
    let terms = query_terms(query);
    let lowered_query = query.trim().to_lowercase();
    snapshot
        .symbols
        .iter()
        .filter_map(|symbol| {
            let name = symbol.name.to_lowercase();
            let qualified = symbol.qualified_name.to_lowercase();
            let exact = name == lowered_query || qualified == lowered_query;
            let matches = terms
                .iter()
                .filter(|term| name.contains(*term) || qualified.contains(*term))
                .count();
            (exact || matches > 0).then(|| LaneHit {
                path: symbol.path.clone(),
                line: symbol.span.start_line,
                raw_score_millionths: if exact {
                    5_000_000
                } else {
                    i64::try_from(matches)
                        .unwrap_or(i64::MAX)
                        .saturating_mul(1_000_000)
                },
                reason: format!(
                    "structural {} `{}` from {}",
                    symbol.kind, symbol.qualified_name, symbol.provider_id
                ),
            })
        })
        .collect()
}

fn graph_lane(query: &str, snapshot: &ProjectSnapshot) -> Vec<LaneHit> {
    let terms = query_terms(query);
    let symbols = snapshot
        .symbols
        .iter()
        .map(|symbol| (symbol.symbol_id, symbol))
        .collect::<BTreeMap<_, _>>();
    snapshot
        .references
        .iter()
        .filter(|reference| reference_matches(reference, &terms))
        .flat_map(|reference| {
            let mut hits = vec![LaneHit {
                path: reference.path.clone(),
                line: reference.span.start_line,
                raw_score_millionths: resolution_score(reference.resolution),
                reason: format!(
                    "portable {:?} reference `{}` is {:?}",
                    reference.kind, reference.name, reference.resolution
                ),
            }];
            for target in &reference.target_symbol_ids {
                if let Some(symbol) = symbols.get(target) {
                    hits.push(LaneHit {
                        path: symbol.path.clone(),
                        line: symbol.span.start_line,
                        raw_score_millionths: resolution_score(reference.resolution),
                        reason: format!(
                            "portable graph target `{}` for {:?} reference",
                            symbol.qualified_name, reference.kind
                        ),
                    });
                }
            }
            hits
        })
        .collect()
}

fn reference_matches(reference: &ProjectReference, terms: &[String]) -> bool {
    let name = reference.name.to_lowercase();
    terms.iter().any(|term| name.contains(term))
}

fn resolution_score(resolution: ReferenceResolution) -> i64 {
    match resolution {
        ReferenceResolution::Exact => 2_000_000,
        ReferenceResolution::Ambiguous => 1_000_000,
        ReferenceResolution::Unresolved => 500_000,
    }
}

fn matching_symbol_definitions(
    snapshot: &ProjectSnapshot,
    query: &str,
    path: Option<&str>,
    limit: usize,
) -> (Vec<crate::SymbolDefinition>, usize) {
    let query_lower = query.trim().to_lowercase();
    let terms = query_terms(query);
    let mut matching = snapshot
        .symbols
        .iter()
        .filter(|symbol| path.is_none_or(|path| symbol.path == path))
        .filter_map(|symbol| {
            let name = symbol.name.to_lowercase();
            let qualified = symbol.qualified_name.to_lowercase();
            let exact = name == query_lower || qualified == query_lower;
            let term_matches = terms
                .iter()
                .filter(|term| name.contains(*term) || qualified.contains(*term))
                .count();
            (exact || term_matches > 0).then_some((!exact, usize::MAX - term_matches, symbol))
        })
        .collect::<Vec<_>>();
    matching.sort_by(|left, right| {
        (
            left.0,
            left.1,
            &left.2.path,
            left.2.span.start_line,
            &left.2.name,
        )
            .cmp(&(
                right.0,
                right.1,
                &right.2.path,
                right.2.span.start_line,
                &right.2.name,
            ))
    });
    let omitted = matching.len().saturating_sub(limit);
    let definitions = matching
        .into_iter()
        .take(limit)
        .map(|(_, _, symbol)| symbol.clone())
        .collect();
    (definitions, omitted)
}

fn query_terms(query: &str) -> Vec<String> {
    query
        .split(|character: char| !character.is_alphanumeric() && character != '_')
        .filter(|term| !term.is_empty())
        .take(32)
        .map(str::to_lowercase)
        .collect()
}

fn byte_to_line(source: &str, byte: usize) -> u64 {
    let prefix = source.get(..byte).unwrap_or(source);
    u64::try_from(prefix.bytes().filter(|byte| *byte == b'\n').count())
        .unwrap_or(u64::MAX)
        .saturating_add(1)
}

fn excerpt(source: &str, requested_start: u64, requested_end: u64) -> (String, u64, u64) {
    let lines = source.lines().collect::<Vec<_>>();
    if lines.is_empty() {
        return (String::new(), 1, 1);
    }
    let start = requested_start.max(1);
    let start_index = usize::try_from(start.saturating_sub(1))
        .unwrap_or(usize::MAX)
        .min(lines.len().saturating_sub(1));
    let end_index = usize::try_from(requested_end.max(start))
        .unwrap_or(usize::MAX)
        .min(lines.len());
    let content = lines[start_index..end_index].join("\n");
    (
        content,
        u64::try_from(start_index)
            .unwrap_or(u64::MAX)
            .saturating_add(1),
        u64::try_from(end_index).unwrap_or(u64::MAX),
    )
}

fn estimate_tokens(content: &str) -> usize {
    content.len().div_ceil(3).max(1)
}

#[derive(Debug, Error)]
pub enum RetrievalError {
    #[error(transparent)]
    Catalog(#[from] ProjectCatalogError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Scip(#[from] crate::ScipError),
    #[error("retrieval token and candidate limits must be nonzero")]
    InvalidBounds,
    #[error("required project source is missing from the exact snapshot: {0}")]
    RequiredSourceMissing(String),
    #[error("required project source is not readable text: {0}")]
    RequiredSourceNotText(String),
    #[error(
        "required project context {path} needs {required_tokens} estimated tokens; only {remaining_tokens} remain"
    )]
    RequiredContextDoesNotFit {
        path: String,
        required_tokens: usize,
        remaining_tokens: usize,
    },
}
