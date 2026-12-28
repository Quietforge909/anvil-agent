use std::{
    collections::BTreeSet,
    path::{Component, Path, PathBuf},
};

use globset::Glob;
use local_ai_core::Sha256Digest;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{FileReadability, ProjectCatalog, ProjectCatalogError, ProjectSnapshot};

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InstructionOrigin {
    CopilotRepository,
    Gemini,
    Claude,
    CopilotPathScoped,
    Agents,
    AgentsOverride,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InstructionTrust {
    RepositoryAdvisory,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InstructionRecord {
    pub instruction_id: Sha256Digest,
    pub origin: InstructionOrigin,
    pub source_path: String,
    pub source_sha256: Sha256Digest,
    pub applies_to_globs: Vec<String>,
    pub directory_scope: String,
    pub precedence: u32,
    pub trust: InstructionTrust,
    pub content: String,
    pub estimated_tokens: usize,
    pub discovered_workspace_revision: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicableInstruction {
    pub record: InstructionRecord,
    pub applicability: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InstructionConflict {
    pub instruction_ids: Vec<Sha256Digest>,
    pub directory_scope: String,
    pub reason: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InstructionResolution {
    pub target_path: String,
    pub workspace_revision: Sha256Digest,
    pub chain: Vec<ApplicableInstruction>,
    pub omitted_instruction_ids: Vec<Sha256Digest>,
    pub conflicts: Vec<InstructionConflict>,
    pub estimated_tokens: usize,
    pub token_budget: usize,
    pub oversized: bool,
    /// This invariant is controller-owned. Repository text cannot change it.
    pub can_elevate_authority: bool,
}

pub struct InstructionResolver<'a> {
    catalog: &'a ProjectCatalog,
}

impl<'a> InstructionResolver<'a> {
    #[must_use]
    pub const fn new(catalog: &'a ProjectCatalog) -> Self {
        Self { catalog }
    }

    pub fn resolve_for_path(
        &self,
        target: impl AsRef<Path>,
        expected_workspace_revision: Sha256Digest,
        token_budget: usize,
    ) -> Result<InstructionResolution, InstructionError> {
        let target = normalize_target(target.as_ref())?;
        let snapshot = self.catalog.require_snapshot(expected_workspace_revision)?;
        let mut applicable = self.discover_directory_chain(&snapshot, &target)?;
        applicable.extend(self.discover_copilot_path_instructions(&snapshot, &target)?);
        applicable.sort_by(|left, right| {
            left.record
                .precedence
                .cmp(&right.record.precedence)
                .then_with(|| left.record.source_path.cmp(&right.record.source_path))
                .then_with(|| left.record.instruction_id.cmp(&right.record.instruction_id))
        });

        let conflicts = detect_conflicts(&applicable);
        let total_tokens = applicable
            .iter()
            .map(|item| item.record.estimated_tokens)
            .sum::<usize>();
        let mut remaining = token_budget;
        let mut selected = BTreeSet::new();
        // When bounded, prefer the nearest/canonical sources, then restore the
        // deterministic ancestor-to-descendant order in the final chain.
        for item in applicable.iter().rev() {
            if item.record.estimated_tokens <= remaining {
                remaining -= item.record.estimated_tokens;
                selected.insert(item.record.instruction_id);
            }
        }
        let mut chain = Vec::new();
        let mut omitted_instruction_ids = Vec::new();
        for item in applicable {
            if selected.contains(&item.record.instruction_id) {
                chain.push(item);
            } else {
                omitted_instruction_ids.push(item.record.instruction_id);
            }
        }
        let estimated_tokens = chain.iter().map(|item| item.record.estimated_tokens).sum();
        Ok(InstructionResolution {
            target_path: display_path(&target),
            workspace_revision: expected_workspace_revision,
            chain,
            omitted_instruction_ids,
            conflicts,
            estimated_tokens,
            token_budget,
            oversized: total_tokens > token_budget,
            can_elevate_authority: false,
        })
    }

    fn discover_directory_chain(
        &self,
        snapshot: &ProjectSnapshot,
        target: &Path,
    ) -> Result<Vec<ApplicableInstruction>, InstructionError> {
        let target_absolute = self.catalog.project_root().join(target);
        let directory = if target_absolute.is_dir() {
            target.to_path_buf()
        } else {
            target.parent().unwrap_or_else(|| Path::new("")).to_owned()
        };
        let mut directories = vec![PathBuf::new()];
        let mut current = PathBuf::new();
        for component in directory.components() {
            current.push(component.as_os_str());
            directories.push(current.clone());
        }

        let mut records = Vec::new();
        for (depth, scope) in directories.into_iter().enumerate() {
            let override_path = scope.join("AGENTS.override.md");
            let agents_path = scope.join("AGENTS.md");
            if indexed_file(snapshot, &override_path).is_some() {
                records.push(self.read_record(
                    snapshot,
                    &override_path,
                    InstructionOrigin::AgentsOverride,
                    &scope,
                    depth,
                    Vec::new(),
                    format!("override selected at {}", display_path(&scope)),
                )?);
            } else if indexed_file(snapshot, &agents_path).is_some() {
                records.push(self.read_record(
                    snapshot,
                    &agents_path,
                    InstructionOrigin::Agents,
                    &scope,
                    depth,
                    Vec::new(),
                    format!("AGENTS.md ancestor {}", display_path(&scope)),
                )?);
            }

            for (name, origin) in [
                ("GEMINI.md", InstructionOrigin::Gemini),
                ("CLAUDE.md", InstructionOrigin::Claude),
            ] {
                let source = scope.join(name);
                if indexed_file(snapshot, &source).is_some() {
                    records.push(self.read_record(
                        snapshot,
                        &source,
                        origin,
                        &scope,
                        depth,
                        Vec::new(),
                        format!(
                            "lower-precedence compatible instruction at {}",
                            display_path(&scope)
                        ),
                    )?);
                }
            }
        }

        let source = Path::new(".github/copilot-instructions.md");
        if indexed_file(snapshot, source).is_some() {
            records.push(self.read_record(
                snapshot,
                source,
                InstructionOrigin::CopilotRepository,
                Path::new(""),
                0,
                Vec::new(),
                "repository-wide compatible instruction".into(),
            )?);
        }
        Ok(records)
    }

    fn discover_copilot_path_instructions(
        &self,
        snapshot: &ProjectSnapshot,
        target: &Path,
    ) -> Result<Vec<ApplicableInstruction>, InstructionError> {
        let mut sources = snapshot
            .files
            .iter()
            .filter(|file| {
                file.readability == FileReadability::Text
                    && file.path.starts_with(".github/instructions/")
                    && file.path.ends_with(".instructions.md")
            })
            .map(|file| PathBuf::from(&file.path))
            .collect::<Vec<_>>();
        sources.sort();
        let target = display_path(target);
        let mut records = Vec::new();
        for source in sources {
            let content = self.read_verified_source(snapshot, &source)?;
            let (globs, body) = parse_copilot_frontmatter(&content);
            if globs.is_empty() || any_glob_matches(&globs, &target)? {
                let record = self.make_record(
                    snapshot,
                    &source,
                    InstructionOrigin::CopilotPathScoped,
                    Path::new(""),
                    0,
                    globs.clone(),
                    body,
                )?;
                records.push(ApplicableInstruction {
                    record,
                    applicability: if globs.is_empty() {
                        "path instruction has no applyTo restriction".into()
                    } else {
                        format!("target matches applyTo: {}", globs.join(", "))
                    },
                });
            }
        }
        Ok(records)
    }

    #[allow(clippy::too_many_arguments)]
    fn read_record(
        &self,
        snapshot: &ProjectSnapshot,
        source: &Path,
        origin: InstructionOrigin,
        scope: &Path,
        depth: usize,
        globs: Vec<String>,
        applicability: String,
    ) -> Result<ApplicableInstruction, InstructionError> {
        let content = self.read_verified_source(snapshot, source)?;
        Ok(ApplicableInstruction {
            record: self.make_record(snapshot, source, origin, scope, depth, globs, content)?,
            applicability,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn make_record(
        &self,
        snapshot: &ProjectSnapshot,
        source: &Path,
        origin: InstructionOrigin,
        scope: &Path,
        depth: usize,
        globs: Vec<String>,
        content: String,
    ) -> Result<InstructionRecord, InstructionError> {
        let source_path = display_path(source);
        let source_file = indexed_file(snapshot, source)
            .ok_or_else(|| InstructionError::SourceNotIndexed(source_path.clone()))?;
        let length = u64::try_from(content.len()).unwrap_or(u64::MAX);
        if length > self.catalog.limits().max_instruction_bytes {
            return Err(InstructionError::TooLarge {
                path: source_path,
                maximum: self.catalog.limits().max_instruction_bytes,
                observed: length,
            });
        }
        let precedence = u32::try_from(depth)
            .unwrap_or(u32::MAX / 1_000)
            .saturating_mul(1_000)
            .saturating_add(origin_rank(origin));
        let estimated_tokens = estimate_tokens(&content);
        let identity = serde_json::to_vec(&(
            "local-ai-project-instruction-v1",
            origin,
            &source_path,
            source_file.content_sha256,
            display_path(scope),
            &globs,
            snapshot.workspace_revision,
        ))?;
        Ok(InstructionRecord {
            instruction_id: Sha256Digest::hash(&identity),
            origin,
            source_path,
            source_sha256: source_file.content_sha256,
            applies_to_globs: globs,
            directory_scope: display_path(scope),
            precedence,
            trust: InstructionTrust::RepositoryAdvisory,
            content,
            estimated_tokens,
            discovered_workspace_revision: snapshot.workspace_revision,
        })
    }

    fn read_verified_source(
        &self,
        snapshot: &ProjectSnapshot,
        source: &Path,
    ) -> Result<String, InstructionError> {
        let display = display_path(source);
        let file = indexed_file(snapshot, source)
            .ok_or_else(|| InstructionError::SourceNotIndexed(display.clone()))?;
        if file.readability != FileReadability::Text {
            return Err(InstructionError::SourceNotText(display));
        }
        Ok(self
            .catalog
            .read_verified_text(&display, file.content_sha256)?)
    }
}

fn indexed_file<'a>(
    snapshot: &'a ProjectSnapshot,
    source: &Path,
) -> Option<&'a crate::ProjectFile> {
    let source = display_path(source);
    snapshot.files.iter().find(|file| file.path == source)
}

fn normalize_target(path: &Path) -> Result<PathBuf, InstructionError> {
    if path.as_os_str().is_empty() || path.is_absolute() {
        return Err(InstructionError::UnsafeTarget(path.to_owned()));
    }
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => normalized.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(InstructionError::UnsafeTarget(path.to_owned()));
            }
        }
    }
    // A nonempty path made only of CurDir components names the project root.
    // Parent, root and prefix components are still rejected above.
    Ok(normalized)
}

fn display_path(path: &Path) -> String {
    let value = path.to_string_lossy().replace('\\', "/");
    if value.is_empty() { ".".into() } else { value }
}

fn origin_rank(origin: InstructionOrigin) -> u32 {
    match origin {
        InstructionOrigin::CopilotRepository => 10,
        InstructionOrigin::Gemini => 20,
        InstructionOrigin::Claude => 30,
        InstructionOrigin::CopilotPathScoped => 40,
        InstructionOrigin::Agents => 100,
        InstructionOrigin::AgentsOverride => 110,
    }
}

fn estimate_tokens(content: &str) -> usize {
    content.len().div_ceil(3).max(1)
}

fn parse_copilot_frontmatter(content: &str) -> (Vec<String>, String) {
    let mut lines = content.lines();
    if lines.next() != Some("---") {
        return (Vec::new(), content.into());
    }
    let mut globs = Vec::new();
    let mut consumed = 1_usize;
    let mut closed = false;
    for line in lines.by_ref() {
        consumed += 1;
        if line == "---" {
            closed = true;
            break;
        }
        if let Some(value) = line.strip_prefix("applyTo:") {
            globs.extend(
                value
                    .trim()
                    .trim_matches(['\'', '"'])
                    .split(',')
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(ToOwned::to_owned),
            );
        }
    }
    if !closed {
        return (Vec::new(), content.into());
    }
    let body = content
        .split_inclusive('\n')
        .skip(consumed)
        .collect::<String>();
    (globs, body)
}

fn any_glob_matches(globs: &[String], target: &str) -> Result<bool, InstructionError> {
    for pattern in globs {
        if Glob::new(pattern)?.compile_matcher().is_match(target) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn detect_conflicts(applicable: &[ApplicableInstruction]) -> Vec<InstructionConflict> {
    let mut by_scope = std::collections::BTreeMap::<String, Vec<&InstructionRecord>>::new();
    for item in applicable {
        by_scope
            .entry(item.record.directory_scope.clone())
            .or_default()
            .push(&item.record);
    }
    by_scope
        .into_iter()
        .filter_map(|(scope, records)| {
            let distinct_origins = records
                .iter()
                .map(|record| record.origin)
                .collect::<BTreeSet<_>>();
            (distinct_origins.len() > 1).then(|| InstructionConflict {
                instruction_ids: records.iter().map(|record| record.instruction_id).collect(),
                directory_scope: scope,
                reason: "multiple advisory instruction formats apply at this scope; semantic agreement is not inferred"
                    .into(),
            })
        })
        .collect()
}

#[derive(Debug, Error)]
pub enum InstructionError {
    #[error(transparent)]
    Catalog(#[from] ProjectCatalogError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Glob(#[from] globset::Error),
    #[error("unsafe instruction target path: {0}")]
    UnsafeTarget(PathBuf),
    #[error("instruction source is not indexed: {0}")]
    SourceNotIndexed(String),
    #[error("instruction source is not readable text: {0}")]
    SourceNotText(String),
    #[error("instruction source {path} is {observed} bytes; maximum is {maximum}")]
    TooLarge {
        path: String,
        maximum: u64,
        observed: u64,
    },
}
