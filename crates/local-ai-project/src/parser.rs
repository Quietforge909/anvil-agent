use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use local_ai_core::{ProjectId, Sha256Digest};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use tree_sitter::{Language, Node, Parser};

use crate::{
    BuildManifest, FileReadability, GitObservation, IncrementalRefreshReport, ManifestRole,
    ProjectFile, ProjectIndexLimits, ProjectProvider, ProjectReference, ProjectScan,
    ProjectSnapshot, ProjectSummary, ProviderCapability, ProviderHealth, ReferenceKind,
    ReferenceResolution, SourceSpan, SymbolDefinition,
    types::{PORTABLE_EXTRACTOR_SET, PROJECT_INDEX_SCHEMA},
};

const STRUCTURAL_PROVIDER_ID: &str = "tree-sitter-portable";
const STRUCTURAL_PROVIDER_VERSION: &str =
    "v1;runtime=0.26.12;rust=0.24.2;python=0.25.0;c=0.24.2;cpp=0.23.4;verilog=1.0.3;vhdl=1.4.0";
const LEXICAL_PROVIDER_ID: &str = "lexical-fallback";
const LEXICAL_PROVIDER_VERSION: &str = "v1";

#[derive(Clone)]
struct RawSymbol {
    name: String,
    qualified_name: String,
    kind: String,
    path: String,
    language: String,
    span: SourceSpan,
    source_sha256: Sha256Digest,
}

#[derive(Clone)]
struct RawReference {
    name: String,
    kind: ReferenceKind,
    path: String,
    language: String,
    span: SourceSpan,
    source_sha256: Sha256Digest,
}

struct ParsedFile {
    symbols: Vec<RawSymbol>,
    references: Vec<RawReference>,
    syntax_errors: usize,
}

pub(crate) struct BuiltProjectSnapshot {
    pub snapshot: ProjectSnapshot,
    pub report: IncrementalRefreshReport,
}

pub(crate) fn reusable_snapshot_report(
    project_id: ProjectId, scan: &ProjectScan, previous: Option<&ProjectSnapshot>,
    limits: ProjectIndexLimits, git: &GitObservation,
) -> Option<IncrementalRefreshReport> {
    let old=previous.filter(|old| {
        old.project_id==project_id && old.schema==PROJECT_INDEX_SCHEMA
            && old.extractor_set==PORTABLE_EXTRACTOR_SET
            && old.workspace_revision==scan.workspace_revision
            && old.manifest_sha256==scan.manifest_sha256
            && old.ignore_policy_sha256==scan.ignore_policy_sha256
            && old.git.as_ref()==Some(git) && old.files==scan.files && old.exclusions==scan.exclusions
            && old.summary.discovery_truncated==scan.discovery_truncated
            && old.summary.indexed_text_bytes==scan.indexed_text_bytes
            && old.symbols.len()<=limits.max_symbols && old.references.len()<=limits.max_references
    })?;
    Some(IncrementalRefreshReport {
        previous_snapshot_sha256:Some(old.snapshot_sha256),current_snapshot_sha256:old.snapshot_sha256,
        previous_workspace_revision:Some(old.workspace_revision),current_workspace_revision:old.workspace_revision,
        reused_files:scan.files.iter().filter(|f|f.readability==FileReadability::Text).count(),
        reparsed_files:0,created_paths:Vec::new(),changed_paths:Vec::new(),deleted_paths:Vec::new(),
        unchanged:true,project_context_current:true,
    })
}

#[allow(clippy::too_many_lines)]
pub(crate) fn build_snapshot(
    project_id: ProjectId,
    scan: &ProjectScan,
    previous: Option<&ProjectSnapshot>,
    observed_at: String,
    limits: ProjectIndexLimits,
    git: GitObservation,
) -> Result<BuiltProjectSnapshot, ProjectParseError> {
    // The source scan still verifies current bytes and the complete file set.
    // An identical scan can retain the already validated graph, rather than
    // sorting, resolving and hashing every definition/reference on each turn.
    if let Some(report) = reusable_snapshot_report(project_id,scan,previous,limits,&git) {
        return Ok(BuiltProjectSnapshot {snapshot:previous.expect("reusable snapshot").clone(),report});
    }
    let observed_at = previous
        .filter(|snapshot| {
            snapshot.workspace_revision == scan.workspace_revision
                && snapshot.manifest_sha256 == scan.manifest_sha256
                && snapshot.ignore_policy_sha256 == scan.ignore_policy_sha256
                && snapshot.extractor_set == PORTABLE_EXTRACTOR_SET
                && snapshot.git.as_ref() == Some(&git)
        })
        .map_or(observed_at, |snapshot| snapshot.observed_at.clone());
    let previous_files = previous
        .filter(|snapshot| snapshot.extractor_set == PORTABLE_EXTRACTOR_SET)
        .map(|snapshot| {
            snapshot
                .files
                .iter()
                .map(|file| (file.path.as_str(), file))
                .collect::<BTreeMap<_, _>>()
        })
        .unwrap_or_default();
    // Each retained definition/reference belongs to one file. Group once so
    // reusing N files does not walk the entire repository graph N times.
    // Keep insertion order within each file to preserve the exact snapshot.
    let mut previous_symbols = BTreeMap::<&str, Vec<&SymbolDefinition>>::new();
    let mut previous_references = BTreeMap::<&str, Vec<&ProjectReference>>::new();
    if let Some(snapshot) = previous {
        for symbol in &snapshot.symbols {
            previous_symbols.entry(&symbol.path).or_default().push(symbol);
        }
        for reference in &snapshot.references {
            previous_references.entry(&reference.path).or_default().push(reference);
        }
    }
    let mut raw_symbols = Vec::new();
    let mut raw_references = Vec::new();
    let mut reused_files = 0_usize;
    let mut reparsed_files = 0_usize;
    let mut syntax_errors = 0_usize;

    for file in &scan.files {
        if file.readability != FileReadability::Text {
            continue;
        }
        let reused = previous_files
            .get(file.path.as_str())
            .copied()
            .filter(|old| {
                old.content_sha256 == file.content_sha256
                    && old.language == file.language
                    && old.size_bytes == file.size_bytes
            });
        if reused.is_some() {
            for symbol in previous_symbols.get(file.path.as_str()).into_iter().flatten() {
                if raw_symbols.len() >= limits.max_symbols {
                    return Err(ProjectParseError::SymbolLimit);
                }
                raw_symbols.push(raw_symbol_from_previous(symbol));
            }
            for reference in previous_references.get(file.path.as_str()).into_iter().flatten() {
                if raw_references.len() >= limits.max_references {
                    return Err(ProjectParseError::ReferenceLimit);
                }
                raw_references.push(raw_reference_from_previous(reference));
            }
            reused_files += 1;
            continue;
        }
        let Some(text) = scan.texts.get(&file.path) else {
            continue;
        };
        let parsed = parse_file(
            file,
            text,
            limits.max_symbols.saturating_sub(raw_symbols.len()),
            limits.max_references.saturating_sub(raw_references.len()),
        )?;
        syntax_errors = syntax_errors.saturating_add(parsed.syntax_errors);
        raw_symbols.extend(parsed.symbols);
        raw_references.extend(parsed.references);
        reparsed_files += 1;
    }

    raw_symbols.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then_with(|| left.span.start_byte.cmp(&right.span.start_byte))
            .then_with(|| left.kind.cmp(&right.kind))
            .then_with(|| left.qualified_name.cmp(&right.qualified_name))
    });
    raw_symbols.dedup_by(|left, right| {
        left.path == right.path
            && left.span == right.span
            && left.kind == right.kind
            && left.qualified_name == right.qualified_name
    });
    let symbols = raw_symbols
        .into_iter()
        .map(|symbol| bind_symbol(symbol, scan.workspace_revision))
        .collect::<Vec<_>>();
    let symbols_by_name = symbols.iter().fold(
        BTreeMap::<(String, String), Vec<Sha256Digest>>::new(),
        |mut by_name, symbol| {
            by_name
                .entry((symbol.language.clone(), symbol.name.clone()))
                .or_default()
                .push(symbol.symbol_id);
            by_name
        },
    );
    raw_references.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then_with(|| left.span.start_byte.cmp(&right.span.start_byte))
            .then_with(|| left.kind.cmp(&right.kind))
            .then_with(|| left.name.cmp(&right.name))
    });
    raw_references.dedup_by(|left, right| {
        left.path == right.path
            && left.span == right.span
            && left.kind == right.kind
            && left.name == right.name
    });
    let references = raw_references
        .into_iter()
        .map(|reference| bind_reference(reference, scan.workspace_revision, &symbols_by_name))
        .collect::<Vec<_>>();
    let manifests = scan
        .files
        .iter()
        .filter_map(classify_manifest)
        .collect::<Vec<_>>();
    let providers = provider_reports(syntax_errors);
    let summary = project_summary(scan, &symbols, &references, &manifests);
    let snapshot_sha256 = snapshot_digest(&SnapshotIdentity {
        schema: PROJECT_INDEX_SCHEMA,
        project_id,
        workspace_revision: scan.workspace_revision,
        manifest_sha256: scan.manifest_sha256,
        ignore_policy_sha256: scan.ignore_policy_sha256,
        extractor_set: PORTABLE_EXTRACTOR_SET,
        git: &git,
        files: &scan.files,
        manifests: &manifests,
        symbols: &symbols,
        references: &references,
        providers: &providers,
        exclusions: &scan.exclusions,
        summary: &summary,
    })?;
    let predecessor_sha256 = previous.and_then(|snapshot| {
        if snapshot.snapshot_sha256 == snapshot_sha256 {
            snapshot.predecessor_sha256
        } else {
            Some(snapshot.snapshot_sha256)
        }
    });
    let snapshot = ProjectSnapshot {
        schema: PROJECT_INDEX_SCHEMA.into(),
        project_id,
        snapshot_sha256,
        predecessor_sha256,
        workspace_revision: scan.workspace_revision,
        manifest_sha256: scan.manifest_sha256,
        ignore_policy_sha256: scan.ignore_policy_sha256,
        extractor_set: PORTABLE_EXTRACTOR_SET.into(),
        observed_at,
        git: Some(git),
        files: scan.files.clone(),
        manifests,
        symbols,
        references,
        providers,
        exclusions: scan.exclusions.clone(),
        summary,
    };
    let (created_paths, changed_paths, deleted_paths) = path_changes(previous, &snapshot);
    let unchanged = previous.is_some_and(|old| old.snapshot_sha256 == snapshot.snapshot_sha256);
    Ok(BuiltProjectSnapshot {
        report: IncrementalRefreshReport {
            previous_snapshot_sha256: previous.map(|old| old.snapshot_sha256),
            current_snapshot_sha256: snapshot.snapshot_sha256,
            previous_workspace_revision: previous.map(|old| old.workspace_revision),
            current_workspace_revision: snapshot.workspace_revision,
            reused_files,
            reparsed_files,
            created_paths,
            changed_paths,
            deleted_paths,
            unchanged,
            project_context_current: true,
        },
        snapshot,
    })
}


/// Exact syntax-tree boundaries for source-bearing functions, never text matches.
#[derive(Clone, Debug, Serialize)]
pub struct FunctionSourceRange {
    pub name: String,
    pub qualified_name: String,
    pub span: SourceSpan,
}

#[derive(Debug, Error)]
pub enum FunctionReadError {
    #[error("Function mode has no structural parser for this file; use file mode")]
    UnsupportedLanguage,
    #[error(
        "Cannot determine a complete function boundary in {0}; use file mode to inspect syntax"
    )]
    IncompleteFunction(String),
    #[error("Cannot parse source: {0}")]
    Parser(String),
}

impl FunctionReadError {
    /// Distinguish unavailable language support from malformed source.
    pub fn diagnostic_code(&self) -> &'static str {
        match self {
            Self::UnsupportedLanguage => "function_language_unsupported",
            Self::IncompleteFunction(_) => "incomplete_function_source",
            Self::Parser(_) => "function_parse_failed",
        }
    }
}

pub fn function_source_ranges(
    path: &str,
    source: &str,
) -> Result<Vec<FunctionSourceRange>, FunctionReadError> {
    let extension = Path::new(path)
        .extension()
        .and_then(|x| x.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let language_name = crate::source::classify_text_language(&extension)
        .ok_or(FunctionReadError::UnsupportedLanguage)?;
    let language =
        tree_sitter_language(language_name).ok_or(FunctionReadError::UnsupportedLanguage)?;
    let mut parser = Parser::new();
    parser
        .set_language(&language)
        .map_err(|e| FunctionReadError::Parser(e.to_string()))?;
    let tree = parser
        .parse(source, None)
        .ok_or_else(|| FunctionReadError::Parser(path.into()))?;
    let mut stack = vec![(tree.root_node(), Vec::<String>::new())];
    let mut result = Vec::new();
    while let Some((node, scope)) = stack.pop() {
        let vhdl_body = language_name == "VHDL" && node.kind() == "subprogram_definition";
        let kind = if vhdl_body {
            Some("function")
        } else {
            definition_kind(language_name, node.kind())
        };
        let name = if vhdl_body {
            let mut cursor = node.walk();
            node.named_children(&mut cursor).find_map(|child| {
                let field = match child.kind() {
                    "function_specification" => "function",
                    "procedure_specification" => "procedure",
                    _ => return None,
                };
                child
                    .child_by_field_name(field)
                    .and_then(|name| name.utf8_text(source.as_bytes()).ok())
                    .map(normalize_identifier)
            })
        } else {
            node_name(node, source.as_bytes(), language_name)
        };
        if matches!(kind, Some("function" | "task" | "procedure"))
            && let Some(name) = &name
        {
            if node.has_error() || node.is_missing() {
                return Err(FunctionReadError::IncompleteFunction(name.clone()));
            }
            let mut boundary = node;
            if let Some(parent) = node.parent()
                && matches!(
                    parent.kind(),
                    "decorated_definition" | "template_declaration"
                )
            {
                boundary = parent
            }
            let mut span = source_span(boundary);
            // Rust attributes are siblings of the function node, rather than wrappers.
            if language_name == "Rust" {
                let mut previous = node.prev_named_sibling();
                while let Some(attr) = previous.filter(|n| n.kind() == "attribute_item") {
                    span.start_byte = attr.start_byte() as u64;
                    span.start_line = attr.start_position().row as u64 + 1;
                    previous = attr.prev_named_sibling();
                }
            }
            result.push(FunctionSourceRange {
                name: name.clone(),
                qualified_name: scope
                    .iter()
                    .chain(std::iter::once(name))
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("::"),
                span,
            });
        }
        let mut child_scope = scope;
        if (opens_scope(language_name, node.kind())
            || matches!(kind, Some("function" | "task" | "procedure"))
            || node.kind() == "impl_item")
            && let Some(name) = name
        {
            child_scope.push(name)
        }
        let mut cursor = node.walk();
        let children = node.named_children(&mut cursor).collect::<Vec<_>>();
        stack.extend(children.into_iter().rev().map(|n| (n, child_scope.clone())));
        if result.len() > 4096 {
            return Err(FunctionReadError::Parser(
                "function count exceeds 4096".into(),
            ));
        }
    }
    Ok(result)
}

fn parse_file(
    file: &ProjectFile,
    source: &str,
    maximum_symbols: usize,
    maximum_references: usize,
) -> Result<ParsedFile, ProjectParseError> {
    let Some(language_name) = file.language.as_deref() else {
        return Ok(ParsedFile {
            symbols: Vec::new(),
            references: Vec::new(),
            syntax_errors: 0,
        });
    };
    let Some(language) = tree_sitter_language(language_name) else {
        return Ok(ParsedFile {
            symbols: Vec::new(),
            references: Vec::new(),
            syntax_errors: 0,
        });
    };
    let mut parser = Parser::new();
    parser.set_language(&language)?;
    let tree = parser
        .parse(source, None)
        .ok_or_else(|| ProjectParseError::ParseFailed(file.path.clone()))?;
    let mut symbols = Vec::new();
    let mut references = Vec::new();
    let mut scope = Vec::new();
    let syntax_errors = collect_tree(
        tree.root_node(),
        source.as_bytes(),
        file,
        language_name,
        &mut scope,
        &mut symbols,
        &mut references,
        maximum_symbols,
        maximum_references,
    )?;
    Ok(ParsedFile {
        symbols,
        references,
        syntax_errors,
    })
}

#[allow(clippy::too_many_arguments)]
fn collect_tree(
    node: Node<'_>,
    source: &[u8],
    file: &ProjectFile,
    language: &str,
    scope: &mut Vec<String>,
    symbols: &mut Vec<RawSymbol>,
    references: &mut Vec<RawReference>,
    maximum_symbols: usize,
    maximum_references: usize,
) -> Result<usize, ProjectParseError> {
    let mut syntax_errors = usize::from(node.is_error() || node.is_missing());
    let definition = definition_kind(language, node.kind())
        .and_then(|kind| node_name(node, source, language).map(|name| (kind.to_owned(), name)));
    let mut pushed_scope = false;
    if let Some((kind, name)) = definition {
        if symbols.len() >= maximum_symbols {
            return Err(ProjectParseError::SymbolLimit);
        }
        let qualified_name = if scope.is_empty() {
            name.clone()
        } else {
            format!("{}::{name}", scope.join("::"))
        };
        symbols.push(RawSymbol {
            name: name.clone(),
            qualified_name,
            kind,
            path: file.path.clone(),
            language: language.into(),
            span: source_span(node),
            source_sha256: file.content_sha256,
        });
        if opens_scope(language, node.kind()) {
            scope.push(name);
            pushed_scope = true;
        }
    }
    if let Some(kind) = reference_kind(language, node.kind())
        && let Some(name) = reference_name(node, source, language, kind)
        && !name.is_empty()
    {
        if references.len() >= maximum_references {
            return Err(ProjectParseError::ReferenceLimit);
        }
        references.push(RawReference {
            name,
            kind,
            path: file.path.clone(),
            language: language.into(),
            span: source_span(node),
            source_sha256: file.content_sha256,
        });
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        syntax_errors = syntax_errors.saturating_add(collect_tree(
            child,
            source,
            file,
            language,
            scope,
            symbols,
            references,
            maximum_symbols,
            maximum_references,
        )?);
    }
    if pushed_scope {
        scope.pop();
    }
    Ok(syntax_errors)
}

fn tree_sitter_language(language: &str) -> Option<Language> {
    match language {
        "Rust" => Some(tree_sitter_rust::LANGUAGE.into()),
        "Python" => Some(tree_sitter_python::LANGUAGE.into()),
        "C" => Some(tree_sitter_c::LANGUAGE.into()),
        "C++" => Some(tree_sitter_cpp::LANGUAGE.into()),
        "SystemVerilog" => Some(tree_sitter_verilog::LANGUAGE.into()),
        "VHDL" => Some(tree_sitter_vhdl::LANGUAGE.into()),
        _ => None,
    }
}

#[allow(clippy::match_same_arms)]
fn definition_kind(language: &str, kind: &str) -> Option<&'static str> {
    match (language, kind) {
        ("Rust", "function_item") => Some("function"),
        ("Rust", "struct_item") => Some("struct"),
        ("Rust", "enum_item") => Some("enum"),
        ("Rust", "trait_item") => Some("trait"),
        ("Rust", "mod_item") => Some("module"),
        ("Rust", "type_item") => Some("type"),
        ("Rust", "const_item") => Some("constant"),
        ("Rust", "static_item") => Some("static"),
        ("Rust", "macro_definition") => Some("macro"),
        ("Python", "function_definition") => Some("function"),
        ("Python", "class_definition") => Some("class"),
        ("C" | "C++", "function_definition") => Some("function"),
        ("C" | "C++", "struct_specifier") => Some("struct"),
        ("C" | "C++", "class_specifier") => Some("class"),
        ("C" | "C++", "enum_specifier") => Some("enum"),
        ("C" | "C++", "type_definition") => Some("type"),
        ("C++", "namespace_definition") => Some("namespace"),
        ("SystemVerilog", "module_declaration") => Some("module"),
        ("SystemVerilog", "interface_declaration") => Some("interface"),
        ("SystemVerilog", "program_declaration") => Some("program"),
        ("SystemVerilog", "class_declaration") => Some("class"),
        ("SystemVerilog", "function_declaration") => Some("function"),
        ("SystemVerilog", "task_declaration") => Some("task"),
        ("SystemVerilog", "package_declaration") => Some("package"),
        ("VHDL", "entity_declaration") => Some("entity"),
        ("VHDL", "architecture_body") => Some("architecture"),
        ("VHDL", "package_declaration") => Some("package"),
        ("VHDL", "component_declaration") => Some("component"),
        ("VHDL", "function_declaration" | "function_body") => Some("function"),
        ("VHDL", "procedure_declaration" | "procedure_body") => Some("procedure"),
        ("VHDL", "process_statement") => Some("process"),
        _ => None,
    }
}

fn opens_scope(language: &str, kind: &str) -> bool {
    matches!(
        (language, kind),
        (
            "Rust",
            "mod_item" | "trait_item" | "struct_item" | "enum_item"
        ) | ("Python", "class_definition" | "function_definition")
            | ("C++", "class_specifier" | "namespace_definition")
            | (
                "SystemVerilog",
                "module_declaration"
                    | "interface_declaration"
                    | "program_declaration"
                    | "class_declaration"
                    | "package_declaration"
            )
            | (
                "VHDL",
                "entity_declaration" | "architecture_body" | "package_declaration"
            )
    )
}

#[allow(clippy::match_same_arms)]
fn reference_kind(language: &str, kind: &str) -> Option<ReferenceKind> {
    match (language, kind) {
        (_, "call_expression" | "call" | "function_call" | "procedure_call_statement") => {
            Some(ReferenceKind::Call)
        }
        ("Rust", "use_declaration") => Some(ReferenceKind::Use),
        ("Python", "import_statement" | "import_from_statement") => Some(ReferenceKind::Import),
        ("C" | "C++", "preproc_include") => Some(ReferenceKind::Include),
        ("SystemVerilog", "package_import_declaration") => Some(ReferenceKind::Import),
        ("SystemVerilog", "include_compiler_directive") => Some(ReferenceKind::Include),
        ("SystemVerilog", "module_instantiation" | "checker_instantiation") => {
            Some(ReferenceKind::Instantiate)
        }
        ("VHDL", "use_clause" | "library_clause") => Some(ReferenceKind::Use),
        ("VHDL", "component_instantiation_statement" | "entity_instantiation") => {
            Some(ReferenceKind::Instantiate)
        }
        _ => None,
    }
}

fn node_name(node: Node<'_>, source: &[u8], language: &str) -> Option<String> {
    for field in ["name", "declarator", "type", "identifier"] {
        if let Some(candidate) = node.child_by_field_name(field)
            && let Some(name) = identifier_text(candidate, source, language)
        {
            return Some(name);
        }
    }
    identifier_text(node, source, language)
}

fn identifier_text(node: Node<'_>, source: &[u8], language: &str) -> Option<String> {
    if is_identifier_kind(language, node.kind()) {
        let text = node.utf8_text(source).ok()?.trim();
        if !text.is_empty() {
            return Some(normalize_identifier(text));
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if let Some(name) = identifier_text(child, source, language) {
            return Some(name);
        }
    }
    None
}

fn is_identifier_kind(language: &str, kind: &str) -> bool {
    matches!(
        kind,
        "identifier"
            | "field_identifier"
            | "type_identifier"
            | "namespace_identifier"
            | "simple_name"
            | "simple_identifier"
            | "designator"
            | "module_identifier"
            | "interface_identifier"
            | "class_identifier"
            | "package_identifier"
    ) || (language == "VHDL" && kind.ends_with("identifier"))
}

fn reference_name(
    node: Node<'_>,
    source: &[u8],
    language: &str,
    kind: ReferenceKind,
) -> Option<String> {
    for field in ["function", "name", "module", "entity", "component", "path"] {
        if let Some(candidate) = node.child_by_field_name(field)
            && let Some(name) = identifier_text(candidate, source, language)
        {
            return Some(name);
        }
    }
    let raw = node.utf8_text(source).ok()?.trim();
    if matches!(
        kind,
        ReferenceKind::Import | ReferenceKind::Include | ReferenceKind::Use
    ) {
        return import_target(raw);
    }
    identifier_text(node, source, language)
}

fn import_target(raw: &str) -> Option<String> {
    let cleaned = raw
        .trim_start_matches(['#', '`'])
        .replace(['"', '\'', '<', '>', ';', ':', ','], " ");
    cleaned
        .split_whitespace()
        .rfind(|token| {
            !matches!(
                token.to_ascii_lowercase().as_str(),
                "include" | "import" | "from" | "use" | "library" | "crate" | "self" | "super"
            )
        })
        .map(normalize_identifier)
        .filter(|name| !name.is_empty())
}

fn normalize_identifier(raw: &str) -> String {
    raw.trim_matches(|character: char| {
        !(character.is_alphanumeric() || matches!(character, '_' | '$'))
    })
    .rsplit(['.', ':', '/', '\\'])
    .find(|part| !part.is_empty())
    .unwrap_or(raw)
    .to_owned()
}

fn source_span(node: Node<'_>) -> SourceSpan {
    SourceSpan {
        start_byte: u64::try_from(node.start_byte()).unwrap_or(u64::MAX),
        end_byte: u64::try_from(node.end_byte()).unwrap_or(u64::MAX),
        start_line: u64::try_from(node.start_position().row.saturating_add(1)).unwrap_or(u64::MAX),
        end_line: u64::try_from(node.end_position().row.saturating_add(1)).unwrap_or(u64::MAX),
    }
}

fn raw_symbol_from_previous(symbol: &SymbolDefinition) -> RawSymbol {
    RawSymbol {
        name: symbol.name.clone(),
        qualified_name: symbol.qualified_name.clone(),
        kind: symbol.kind.clone(),
        path: symbol.path.clone(),
        language: symbol.language.clone(),
        span: symbol.span,
        source_sha256: symbol.source_sha256,
    }
}

fn raw_reference_from_previous(reference: &ProjectReference) -> RawReference {
    RawReference {
        name: reference.name.clone(),
        kind: reference.kind,
        path: reference.path.clone(),
        language: reference.language.clone(),
        span: reference.span,
        source_sha256: reference.source_sha256,
    }
}

fn bind_symbol(symbol: RawSymbol, revision: Sha256Digest) -> SymbolDefinition {
    let symbol_id = stable_digest(
        b"local-ai-project-symbol-v1\0",
        &[
            symbol.path.as_bytes(),
            symbol.qualified_name.as_bytes(),
            symbol.kind.as_bytes(),
            &symbol.span.start_byte.to_le_bytes(),
            symbol.source_sha256.as_bytes(),
        ],
    );
    SymbolDefinition {
        symbol_id,
        name: symbol.name,
        qualified_name: symbol.qualified_name,
        kind: symbol.kind,
        path: symbol.path,
        language: symbol.language,
        span: symbol.span,
        provider_id: STRUCTURAL_PROVIDER_ID.into(),
        provider_version: STRUCTURAL_PROVIDER_VERSION.into(),
        confidence_millionths: 900_000,
        workspace_revision: revision,
        source_sha256: symbol.source_sha256,
    }
}

fn bind_reference(
    reference: RawReference,
    revision: Sha256Digest,
    symbols_by_name: &BTreeMap<(String, String), Vec<Sha256Digest>>,
) -> ProjectReference {
    let targets = symbols_by_name
        .get(&(reference.language.clone(), reference.name.clone()))
        .cloned()
        .unwrap_or_default();
    let resolution = match targets.len() {
        0 => ReferenceResolution::Unresolved,
        1 => ReferenceResolution::Exact,
        _ => ReferenceResolution::Ambiguous,
    };
    let reference_id = stable_digest(
        b"local-ai-project-reference-v1\0",
        &[
            reference.path.as_bytes(),
            reference.language.as_bytes(),
            reference.name.as_bytes(),
            format!("{:?}", reference.kind).as_bytes(),
            &reference.span.start_byte.to_le_bytes(),
            reference.source_sha256.as_bytes(),
        ],
    );
    ProjectReference {
        reference_id,
        name: reference.name,
        kind: reference.kind,
        path: reference.path,
        language: reference.language,
        span: reference.span,
        resolution,
        target_symbol_ids: targets,
        provider_id: STRUCTURAL_PROVIDER_ID.into(),
        provider_version: STRUCTURAL_PROVIDER_VERSION.into(),
        confidence_millionths: match resolution {
            ReferenceResolution::Exact => 720_000,
            ReferenceResolution::Ambiguous => 400_000,
            ReferenceResolution::Unresolved => 250_000,
        },
        workspace_revision: revision,
        source_sha256: reference.source_sha256,
    }
}

fn classify_manifest(file: &ProjectFile) -> Option<BuildManifest> {
    let name = Path::new(&file.path)
        .file_name()?
        .to_str()?
        .to_ascii_lowercase();
    let (ecosystem, role) = match name.as_str() {
        "cargo.toml" => ("rust/cargo", ManifestRole::Build),
        "cargo.lock" => ("rust/cargo", ManifestRole::DependencyLock),
        "pyproject.toml" | "setup.py" | "setup.cfg" => ("python", ManifestRole::Build),
        "requirements.txt" | "requirements.lock" | "poetry.lock" | "uv.lock" => {
            ("python", ManifestRole::DependencyLock)
        }
        "package.json" => ("javascript", ManifestRole::Build),
        "package-lock.json" | "pnpm-lock.yaml" | "yarn.lock" | "bun.lock" | "bun.lockb" => {
            ("javascript", ManifestRole::DependencyLock)
        }
        "cmakelists.txt" | "cmakepresets.json" | "meson.build" | "makefile" => {
            ("c-cpp", ManifestRole::Build)
        }
        "platformio.ini" | "arduino-cli.yaml" => ("embedded", ManifestRole::Build),
        "go.mod" => ("go", ManifestRole::Build),
        "pom.xml" | "build.gradle" | "build.gradle.kts" => ("jvm", ManifestRole::Build),
        "global.json" => ("dotnet", ManifestRole::Build),
        "fusesoc.conf" => ("hdl", ManifestRole::Build),
        "pytest.ini" | "tox.ini" | "vitest.config.ts" => ("test", ManifestRole::TestConfiguration),
        _ if extension_is(&name, "xpr") => ("vivado", ManifestRole::HardwareProject),
        _ if name.starts_with("readme") || extension_is(&name, "md") => {
            ("documentation", ManifestRole::Documentation)
        }
        _ => return None,
    };
    Some(BuildManifest {
        path: file.path.clone(),
        ecosystem: ecosystem.into(),
        role,
        source_sha256: file.content_sha256,
    })
}

fn extension_is(path: &str, expected: &str) -> bool {
    Path::new(path)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case(expected))
}

fn provider_reports(syntax_errors: usize) -> Vec<ProjectProvider> {
    vec![
        ProjectProvider {
            provider_id: STRUCTURAL_PROVIDER_ID.into(),
            provider_version: STRUCTURAL_PROVIDER_VERSION.into(),
            health: if syntax_errors == 0 {
                ProviderHealth::Healthy
            } else {
                ProviderHealth::Degraded
            },
            detail: if syntax_errors == 0 {
                "portable structural extraction completed without syntax error nodes".into()
            } else {
                format!(
                    "portable extraction retained results with {syntax_errors} syntax error or missing nodes"
                )
            },
            capability: ProviderCapability {
                languages: vec![
                    "C".into(),
                    "C++".into(),
                    "Python".into(),
                    "Rust".into(),
                    "SystemVerilog".into(),
                    "VHDL".into(),
                ],
                relationships: vec![
                    ReferenceKind::Call,
                    ReferenceKind::Import,
                    ReferenceKind::Include,
                    ReferenceKind::Instantiate,
                    ReferenceKind::Use,
                ],
                compiler_precise: false,
            },
        },
        ProjectProvider {
            provider_id: LEXICAL_PROVIDER_ID.into(),
            provider_version: LEXICAL_PROVIDER_VERSION.into(),
            health: ProviderHealth::Healthy,
            detail: "exact, path and corpus-aware lexical fallback available".into(),
            capability: ProviderCapability {
                languages: Vec::new(),
                relationships: vec![ReferenceKind::Lexical],
                compiler_precise: false,
            },
        },
        ProjectProvider {
            provider_id: "scip-import".into(),
            provider_version: "none".into(),
            health: ProviderHealth::Unavailable,
            detail: "no revision-matched SCIP bundle installed".into(),
            capability: ProviderCapability {
                languages: Vec::new(),
                relationships: vec![
                    ReferenceKind::Call,
                    ReferenceKind::Implements,
                    ReferenceKind::Inherits,
                    ReferenceKind::Lexical,
                ],
                compiler_precise: true,
            },
        },
    ]
}

#[allow(clippy::too_many_lines)]
fn project_summary(
    scan: &ProjectScan,
    symbols: &[SymbolDefinition],
    references: &[ProjectReference],
    manifests: &[BuildManifest],
) -> ProjectSummary {
    let mut languages = BTreeMap::new();
    for file in &scan.files {
        if let Some(language) = &file.language {
            *languages.entry(language.clone()).or_insert(0) += 1;
        }
    }
    let paths = scan
        .files
        .iter()
        .map(|file| file.path.as_str())
        .collect::<Vec<_>>();
    let entry_points = paths
        .iter()
        .filter(|path| is_entry_point(path))
        .take(100)
        .map(|path| (*path).to_owned())
        .collect::<Vec<_>>();
    let build_files = manifests
        .iter()
        .filter(|manifest| {
            matches!(
                manifest.role,
                ManifestRole::Build | ManifestRole::HardwareProject
            )
        })
        .take(200)
        .map(|manifest| manifest.path.clone())
        .collect::<Vec<_>>();
    let test_files = paths
        .iter()
        .filter(|path| is_test_path(path))
        .take(500)
        .map(|path| (*path).to_owned())
        .collect::<Vec<_>>();
    let documentation_files = manifests
        .iter()
        .filter(|manifest| manifest.role == ManifestRole::Documentation)
        .take(300)
        .map(|manifest| manifest.path.clone())
        .collect::<Vec<_>>();
    let source_roots = scan
        .files
        .iter()
        .filter(|file| {
            matches!(
                file.language.as_deref(),
                Some("Rust" | "Python" | "C" | "C++" | "SystemVerilog" | "VHDL")
            )
        })
        .map(|file| file.path.split('/').next().unwrap_or(".").to_owned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let opaque_files = scan
        .files
        .iter()
        .filter(|file| file.readability == FileReadability::OpaqueMetadata)
        .count();
    let total_seen = scan.files.len().saturating_add(scan.exclusions.len());
    let readable = scan
        .files
        .iter()
        .filter(|file| file.readability == FileReadability::Text)
        .count();
    let coverage = readable
        .saturating_mul(1_000_000)
        .checked_div(total_seen)
        .map_or(1_000_000, |value| u32::try_from(value).unwrap_or(u32::MAX));
    let mut unknowns = Vec::new();
    if scan.discovery_truncated {
        unknowns.push("project discovery reached its configured file ceiling".into());
    }
    if opaque_files > 0 {
        unknowns.push(format!(
            "{opaque_files} opaque firmware or implementation artifacts were recorded as metadata only; internal logic was not inspected"
        ));
    }
    if !scan.exclusions.is_empty() {
        unknowns.push(format!(
            "{} paths were excluded by ignore, secret, type, size, safety, or resource policy",
            scan.exclusions.len()
        ));
    }
    if build_files.is_empty() {
        unknowns.push("no recognized build or hardware-project configuration was indexed".into());
    }
    if test_files.is_empty() {
        unknowns.push("no recognized test file was indexed".into());
    }
    if documentation_files.is_empty() {
        unknowns.push("no Markdown or README documentation was indexed".into());
    }
    if entry_points.is_empty() {
        unknowns.push("no conventional executable or hardware top entry point was found".into());
    }
    ProjectSummary {
        indexed_files: scan.files.len(),
        indexed_text_bytes: scan.indexed_text_bytes,
        indexed_symbols: symbols.len(),
        indexed_references: references.len(),
        opaque_files,
        excluded_files: scan.exclusions.len(),
        discovery_truncated: scan.discovery_truncated,
        readable_coverage_millionths: coverage,
        languages,
        entry_points,
        build_files,
        test_files,
        documentation_files,
        source_roots,
        unknowns,
    }
}

fn is_entry_point(path: &str) -> bool {
    let name = Path::new(path)
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    matches!(
        name.as_str(),
        "app.py" | "cli.py" | "main.c" | "main.cpp" | "main.py" | "main.rs" | "top.sv" | "top.v"
    ) || name.ends_with("_top.sv")
}

fn is_test_path(path: &str) -> bool {
    let path = Path::new(path);
    path.components().any(|component| {
        let value = component.as_os_str().to_string_lossy().to_ascii_lowercase();
        matches!(value.as_str(), "test" | "tests" | "spec" | "specs")
    }) || path
        .file_name()
        .and_then(|value| value.to_str())
        .is_some_and(|name| {
            let name = name.to_ascii_lowercase();
            name.starts_with("test_") || name.starts_with("spec_") || name.ends_with("_test.rs")
        })
}

fn path_changes(
    previous: Option<&ProjectSnapshot>,
    current: &ProjectSnapshot,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let old = previous
        .map(|snapshot| {
            snapshot
                .files
                .iter()
                .map(|file| (file.path.as_str(), file.content_sha256))
                .collect::<BTreeMap<_, _>>()
        })
        .unwrap_or_default();
    let new = current
        .files
        .iter()
        .map(|file| (file.path.as_str(), file.content_sha256))
        .collect::<BTreeMap<_, _>>();
    let created = new
        .keys()
        .filter(|path| !old.contains_key(**path))
        .map(|path| (*path).to_owned())
        .collect();
    let changed = new
        .iter()
        .filter(|(path, digest)| old.get(**path).is_some_and(|old| old != *digest))
        .map(|(path, _)| (*path).to_owned())
        .collect();
    let deleted = old
        .keys()
        .filter(|path| !new.contains_key(**path))
        .map(|path| (*path).to_owned())
        .collect();
    (created, changed, deleted)
}

#[derive(Serialize)]
struct SnapshotIdentity<'a> {
    schema: &'static str,
    project_id: ProjectId,
    workspace_revision: Sha256Digest,
    manifest_sha256: Sha256Digest,
    ignore_policy_sha256: Sha256Digest,
    extractor_set: &'static str,
    git: &'a GitObservation,
    files: &'a [ProjectFile],
    manifests: &'a [BuildManifest],
    symbols: &'a [SymbolDefinition],
    references: &'a [ProjectReference],
    providers: &'a [ProjectProvider],
    exclusions: &'a [crate::ProjectExclusion],
    summary: &'a ProjectSummary,
}

fn snapshot_digest(identity: &SnapshotIdentity<'_>) -> Result<Sha256Digest, ProjectParseError> {
    let encoded = serde_json::to_vec(identity)?;
    Ok(stable_digest(
        b"local-ai-project-snapshot-v1\0",
        &[&encoded],
    ))
}

pub(crate) fn snapshot_identity_matches(
    snapshot: &ProjectSnapshot,
) -> Result<bool, ProjectParseError> {
    let Some(git) = snapshot.git.as_ref() else {
        return Ok(false);
    };
    if snapshot.schema != PROJECT_INDEX_SCHEMA || snapshot.extractor_set != PORTABLE_EXTRACTOR_SET {
        return Ok(false);
    }
    Ok(snapshot.snapshot_sha256
        == snapshot_digest(&SnapshotIdentity {
            schema: PROJECT_INDEX_SCHEMA,
            project_id: snapshot.project_id,
            workspace_revision: snapshot.workspace_revision,
            manifest_sha256: snapshot.manifest_sha256,
            ignore_policy_sha256: snapshot.ignore_policy_sha256,
            extractor_set: PORTABLE_EXTRACTOR_SET,
            git,
            files: &snapshot.files,
            manifests: &snapshot.manifests,
            symbols: &snapshot.symbols,
            references: &snapshot.references,
            providers: &snapshot.providers,
            exclusions: &snapshot.exclusions,
            summary: &snapshot.summary,
        })?)
}

fn stable_digest(domain: &[u8], parts: &[&[u8]]) -> Sha256Digest {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    for part in parts {
        hasher.update(u64::try_from(part.len()).unwrap_or(u64::MAX).to_le_bytes());
        hasher.update(part);
    }
    Sha256Digest::from_bytes(hasher.finalize().into())
}

#[derive(Debug, Error)]
pub(crate) enum ProjectParseError {
    #[error("Tree-sitter language was rejected: {0}")]
    Language(#[from] tree_sitter::LanguageError),
    #[error("Tree-sitter returned no syntax tree for {0}")]
    ParseFailed(String),
    #[error("project structural symbol limit exceeded")]
    SymbolLimit,
    #[error("project structural reference limit exceeded")]
    ReferenceLimit,
    #[error("project snapshot serialization failed: {0}")]
    Json(#[from] serde_json::Error),
}

#[cfg(test)]
mod tests {
    use tree_sitter::Parser;

    #[test]
    fn systemverilog_grammar_exposes_module_nodes() {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_verilog::LANGUAGE.into())
            .expect("load grammar");
        let tree = parser
            .parse(
                "module top; logic x; child u_child(.x(x)); endmodule\nmodule child(input logic x); endmodule\n",
                None,
            )
            .expect("parse fixture");
        let syntax = tree.root_node().to_sexp();
        assert!(
            syntax.contains("module_instantiation") || syntax.contains("checker_instantiation"),
            "unexpected tree: {syntax}"
        );
    }
}
