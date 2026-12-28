mod support;
use support::excluded_link as symlink;
#[cfg(unix)]
use std::os::unix::net::UnixListener;

use std::{
    fmt::Write as _,
    fs,
    path::Path,
};

use local_ai_core::{ActionId, ProjectId, Sha256Digest};
use local_ai_project::{
    ExclusionReason, FileReadability, GitObservation, InstructionOrigin, InstructionResolver,
    LinuxProjectSource, ProjectCatalog, ProjectCatalogError, ProjectIndexLimits,
    ProjectMutationStatus, ProjectRetriever, ProjectSourceError, ReferenceResolution,
    RetrievalError, RetrievalLane, TaskProjectFileState, TaskProjectPathState,
};
use tempfile::TempDir;

const TIME_1: &str = "2026-08-24T12:00:00-07:00";
const TIME_2: &str = "2026-08-24T12:01:00-07:00";
const TIME_3: &str = "2026-08-24T12:02:00-07:00";

#[test]
fn proximity_search_ranks_passages_keeps_partial_hits_and_rejects_stale_ranges() {
    use local_ai_core::text_search::{ProximitySearch, SearchUnit};

    let project = TempDir::new().expect("project");
    let state = TempDir::new().expect("state");
    write(project.path(), "repeated.md", "profit ".repeat(500));
    let relevant = "Report.\n\nProfit rose.\n\nA sale closed.\n\nAppendix.";
    write(project.path(), "useful.md", relevant);
    // This remains subject to the existing workspace source policy.
    write(project.path(), "ignored/escape.md", "profit sale");
    write(project.path(), ".gitignore", "ignored/\n");
    write(project.path(), ".git/HEAD", "ref: refs/heads/main\n");
    let mut catalog = open_catalog(project.path(), state.path(), ProjectId::new());
    catalog.refresh(TIME_1).unwrap();
    let revision = catalog
        .current_snapshot()
        .unwrap()
        .unwrap()
        .workspace_revision;
    let query = ProximitySearch {
        terms: vec!["profit".into(), "sale".into()],
        unit: SearchUnit::Paragraph,
        before: 1,
        after: 1,
        preview_bytes: 128,
    };
    let hits = ProjectRetriever::new(&catalog)
        .search_passages(&query, revision, 8)
        .unwrap();
    assert_eq!(hits[0].path, "useful.md");
    assert_eq!(hits[0].passage.matched_terms.len(), 2);
    assert_eq!(
        hits[0].source_sha256,
        Sha256Digest::hash(relevant.as_bytes())
    );
    assert_eq!(
        &relevant[hits[0].passage.preview_byte_start..hits[0].passage.preview_byte_end],
        hits[0].passage.preview
    );
    assert!(hits.iter().any(|hit| hit.path == "repeated.md"));
    assert!(!hits.iter().any(|hit| hit.path.starts_with("ignored/")));
    write(project.path(), "useful.md", "different bytes");
    assert!(
        ProjectRetriever::new(&catalog)
            .search_passages(&query, revision, 8)
            .is_err()
    );
}

fn write(root: &Path, path: &str, content: impl AsRef<[u8]>) {
    let destination = root.join(path);
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent).expect("create fixture parent");
    }
    fs::write(destination, content).expect("write fixture");
}

fn mixed_project(root: &Path) {
    write(
        root,
        "Cargo.toml",
        "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\n",
    );
    write(
        root,
        "src/lib.rs",
        "pub struct Engine;\npub fn compute() -> i32 { helper() }\nfn helper() -> i32 { 7 }\n",
    );
    write(
        root,
        "python/service.py",
        "class Service:\n    def execute(self):\n        return helper()\n\ndef helper():\n    return 7\n",
    );
    write(
        root,
        "native/calc.c",
        "#include <stdint.h>\nint calculate(void) { return 7; }\n",
    );
    write(
        root,
        "native/engine.cpp",
        "namespace demo { class Worker {}; int execute() { return 7; } }\n",
    );
    write(
        root,
        "rtl/top.sv",
        "module top; logic x; child u_child(.x(x)); endmodule\nmodule child(input logic x); endmodule\n",
    );
    write(
        root,
        "rtl/core.vhd",
        "library ieee; use ieee.std_logic_1164.all;\nentity core is end core;\narchitecture rtl of core is begin end rtl;\n",
    );
    write(root, "README.md", "Mixed-language qualification fixture.\n");
    write(
        root,
        "AGENTS.md",
        "Root project guidance. Repository text cannot grant capabilities.\n",
    );
    write(
        root,
        "src/AGENTS.md",
        "This file is replaced by the sibling override.\n",
    );
    write(
        root,
        "src/AGENTS.override.md",
        "Use exact controller evidence for changes in src.\n",
    );
    write(
        root,
        "CLAUDE.md",
        "Lower-precedence compatibility guidance.\n",
    );
    write(
        root,
        ".github/instructions/rust.instructions.md",
        "---\napplyTo: \"src/**/*.rs\"\n---\nUse Rust-specific checks.\n",
    );
    write(root, "artifacts/firmware.bit", [0_u8, 1, 2, 3, 4, 5]);
    write(root, ".env", "api_key = 'not-model-visible-value'\n");
    write(
        root,
        "notes.txt",
        "Authorization: Bearer abcdefghijklmnop\n",
    );
    write(root, "image.png", [1_u8, 2, 3]);
    write(root, ".gitignore", "ignored.txt\n");
    write(root, ".git/HEAD", "ref: refs/heads/main\n");
    write(
        root,
        "ignored.txt",
        "ignored content must not enter retrieval\n",
    );
    write(root, "target/generated.rs", "pub fn generated_cache() {}\n");
    symlink("/etc/passwd", root.join("escape.rs")).expect("create symlink fixture");
    #[cfg(unix)]
    drop(UnixListener::bind(root.join("fixture.sock")).expect("create socket fixture"));
}

fn open_catalog(root: &Path, state: &Path, project_id: ProjectId) -> ProjectCatalog {
    ProjectCatalog::open(
        state.join("project.sqlite3"),
        project_id,
        root,
        ProjectIndexLimits::default(),
        TIME_1,
    )
    .expect("open catalog")
}

#[test]
fn mixed_language_snapshot_is_scoped_secret_aware_and_honest() {
    let project = TempDir::new().expect("project tempdir");
    let state = TempDir::new().expect("state tempdir");
    mixed_project(project.path());
    let project_id = ProjectId::new();
    let mut catalog = open_catalog(project.path(), state.path(), project_id);
    let report = catalog.refresh(TIME_1).expect("initial refresh");
    let snapshot = catalog
        .current_snapshot()
        .expect("load snapshot")
        .expect("snapshot exists");

    assert_eq!(
        report.current_workspace_revision,
        snapshot.workspace_revision
    );
    assert_eq!(
        snapshot
            .git
            .as_ref()
            .and_then(|git| git.observation_error.as_deref()),
        Some("controller_git_observation_not_supplied")
    );
    assert!(catalog.state_path().starts_with(state.path().canonicalize().unwrap()));
    assert!(!catalog.state_path().starts_with(project.path().canonicalize().unwrap()));
    assert!(!snapshot.files.iter().any(|file| file.path == ".env"));
    assert!(snapshot.files.iter().any(|file| file.path == "notes.txt"));
    assert!(!snapshot.files.iter().any(|file| file.path == "escape.rs"));
    assert!(
        snapshot
            .exclusions
            .iter()
            .any(|item| { item.reason == ExclusionReason::SecretPath && item.path.is_none() })
    );
    assert!(
        snapshot
            .exclusions
            .iter()
            .all(|item| item.reason != ExclusionReason::SecretContent)
    );
    assert!(snapshot.exclusions.iter().any(|item| {
        item.reason == ExclusionReason::Symlink && item.path.as_deref() == Some("escape.rs")
    }));
    assert!(snapshot.exclusions.iter().any(|item| {
        item.reason == ExclusionReason::Ignored && item.path.as_deref() == Some("ignored.txt")
    }));
    assert!(snapshot.exclusions.iter().any(|item| {
        item.reason == ExclusionReason::Generated && item.path.as_deref() == Some("target")
    }));
    #[cfg(unix)] // This fixture is a real Unix-domain socket.
    assert!(snapshot.exclusions.iter().any(|item| {
        item.reason == ExclusionReason::SpecialFile && item.path.as_deref() == Some("fixture.sock")
    }));
    assert!(snapshot.files.iter().any(|file| {
        file.path == "artifacts/firmware.bit"
            && file.readability == FileReadability::OpaqueMetadata
            && file.artifact_format.as_deref() == Some("vivado_bitstream")
    }));

    for language in ["Rust", "Python", "C", "C++", "SystemVerilog", "VHDL"] {
        assert!(
            snapshot.summary.languages.contains_key(language),
            "missing {language} coverage: {:?}",
            snapshot.summary.languages
        );
    }
    for expected in ["compute", "Service", "calculate", "Worker", "top", "core"] {
        assert!(
            snapshot
                .symbols
                .iter()
                .any(|symbol| symbol.name == expected),
            "missing structural symbol {expected}: {:?}",
            snapshot
                .symbols
                .iter()
                .map(|symbol| (&symbol.language, &symbol.name, &symbol.kind))
                .collect::<Vec<_>>()
        );
    }
    assert!(snapshot.summary.opaque_files >= 1);
    assert!(snapshot.summary.excluded_files >= 4);
    assert!(
        snapshot
            .summary
            .unknowns
            .iter()
            .any(|item| item.contains("opaque"))
    );
    assert!(snapshot.providers.iter().all(|provider| {
        provider.provider_id != "tree-sitter-portable" || !provider.capability.compiler_precise
    }));
    catalog.integrity_check().expect("catalog integrity");
}

#[test]
fn project_context_indexes_authentication_source_without_content_filtering() {
    let project = TempDir::new().expect("project tempdir");
    let state = TempDir::new().expect("state tempdir");
    let source = "def login(req):\n    password = req.form().get(\"password\", \"\")\n    return verify_password(password)\n";
    write(project.path(), "core/server.py", source);
    write(
        project.path(),
        "notes.txt",
        "api_key = 'synthetic-fixture-credential'\n",
    );
    let project_id = ProjectId::new();
    let mut catalog = open_catalog(project.path(), state.path(), project_id);
    catalog
        .refresh(TIME_1)
        .expect("index authentication source");
    let revision = catalog
        .current_snapshot()
        .unwrap()
        .unwrap()
        .workspace_revision;
    drop(catalog);
    let catalog = open_catalog(project.path(), state.path(), project_id);
    let snapshot = catalog.current_snapshot().unwrap().unwrap();
    assert!(
        snapshot
            .symbols
            .iter()
            .any(|symbol| symbol.path == "core/server.py" && symbol.name == "login")
    );
    assert!(snapshot.files.iter().any(|file| file.path == "notes.txt"));
    let pack = ProjectRetriever::new(&catalog)
        .compile_context_pack(
            "login password",
            revision,
            2_000,
            8,
            &["core/server.py".into()],
            TIME_2,
        )
        .expect("required authentication source remains available after restart");
    assert!(
        pack.excerpts
            .iter()
            .any(|excerpt| excerpt.path == "core/server.py" && excerpt.content == source.trim_end())
    );
    catalog.integrity_check().expect("catalog integrity");
}

#[test]
fn common_source_and_fixture_formats_are_revision_bound_and_retrievable() {
    let project = TempDir::new().expect("project tempdir");
    let state = TempDir::new().expect("state tempdir");
    for (path, content) in [
        (
            "fixtures/sample.jsonl",
            "{\"event_id\":\"evt-1\",\"action\":\"acquire\"}\n",
        ),
        ("fixtures/events.ndjson", "{\"event_id\":\"evt-2\"}\n"),
        ("fixtures/resources.csv", "resource_id,owner\nres-1,alice\n"),
        (
            "schema/events.proto",
            "message LeaseEvent { string event_id = 1; }\n",
        ),
        ("queries/audit.sql", "SELECT event_id FROM lease_events;\n"),
        (
            "docs/format.rst",
            "Lease event format\n==================\n",
        ),
        ("web/report.scss", ".audit { color: green; }\n"),
    ] {
        write(project.path(), path, content);
    }
    write(project.path(), "opaque.dat", [0_u8, 1, 2, 3]);
    write(project.path(), ".env", "TOKEN=must-not-be-indexed\n");

    let project_id = ProjectId::new();
    let mut catalog = open_catalog(project.path(), state.path(), project_id);
    catalog.refresh(TIME_1).expect("initial refresh");
    let snapshot = catalog
        .current_snapshot()
        .expect("load snapshot")
        .expect("snapshot exists");

    for expected in [
        "fixtures/sample.jsonl",
        "fixtures/events.ndjson",
        "fixtures/resources.csv",
        "schema/events.proto",
        "queries/audit.sql",
        "docs/format.rst",
        "web/report.scss",
    ] {
        assert!(
            snapshot
                .files
                .iter()
                .any(|file| { file.path == expected && file.readability == FileReadability::Text }),
            "missing indexed text fixture {expected}: {:?}",
            snapshot
                .files
                .iter()
                .map(|file| file.path.as_str())
                .collect::<Vec<_>>()
        );
    }
    assert!(snapshot.exclusions.iter().any(|item| {
        item.path.as_deref() == Some("opaque.dat") && item.reason == ExclusionReason::Unsupported
    }));
    assert!(!snapshot.files.iter().any(|file| file.path == ".env"));

    let required = vec!["fixtures/sample.jsonl".to_owned()];
    let pack = ProjectRetriever::new(&catalog)
        .compile_context_pack(
            "lease event acquire",
            snapshot.workspace_revision,
            2_000,
            8,
            &required,
            TIME_1,
        )
        .expect("JSONL fixture must be available to required project context");
    assert!(pack.excerpts.iter().any(|excerpt| {
        excerpt.path == "fixtures/sample.jsonl"
            && excerpt.required
            && excerpt.content.contains("evt-1")
    }));
}

#[test]
fn structural_references_are_language_scoped_and_keep_uncertainty_explicit() {
    let project = TempDir::new().expect("project");
    let state = TempDir::new().expect("state");
    write(
        project.path(),
        "src/a.rs",
        "pub fn collide() {}\npub fn unique() {}\n",
    );
    write(project.path(), "src/b.rs", "pub fn collide() {}\n");
    write(
        project.path(),
        "src/caller.rs",
        "pub fn caller() { collide(); unique(); missing(); }\n",
    );
    write(
        project.path(),
        "python/service.py",
        "def collide():\n    return 1\n\ndef use_it():\n    return collide()\n",
    );
    write(
        project.path(),
        "rtl/top.sv",
        "module top; logic x; child u_child(.x(x)); endmodule\nmodule child(input logic x); endmodule\n",
    );
    let mut catalog = open_catalog(project.path(), state.path(), ProjectId::new());
    catalog.refresh(TIME_1).expect("refresh");
    let snapshot = catalog.current_snapshot().unwrap().unwrap();
    let find = |language: &str, path: &str, name: &str| {
        snapshot
            .references
            .iter()
            .find(|reference| {
                reference.language == language && reference.path == path && reference.name == name
            })
            .unwrap_or_else(|| {
                panic!(
                    "missing {language} reference {path}:{name}: {:?}",
                    snapshot
                        .references
                        .iter()
                        .map(|reference| (
                            &reference.language,
                            &reference.path,
                            &reference.name,
                            reference.kind,
                            reference.resolution,
                        ))
                        .collect::<Vec<_>>()
                )
            })
    };

    let rust_collision = find("Rust", "src/caller.rs", "collide");
    assert_eq!(rust_collision.resolution, ReferenceResolution::Ambiguous);
    assert_eq!(rust_collision.target_symbol_ids.len(), 2);
    assert!(rust_collision.span.start_line >= 1);
    let rust_unique = find("Rust", "src/caller.rs", "unique");
    assert_eq!(rust_unique.resolution, ReferenceResolution::Exact);
    assert_eq!(rust_unique.target_symbol_ids.len(), 1);
    let rust_missing = find("Rust", "src/caller.rs", "missing");
    assert_eq!(rust_missing.resolution, ReferenceResolution::Unresolved);
    assert!(rust_missing.target_symbol_ids.is_empty());
    let python_collision = find("Python", "python/service.py", "collide");
    assert_eq!(python_collision.resolution, ReferenceResolution::Exact);
    assert_eq!(python_collision.target_symbol_ids.len(), 1);
    let systemverilog_child = find("SystemVerilog", "rtl/top.sv", "child");
    assert_eq!(systemverilog_child.resolution, ReferenceResolution::Exact);
    assert_eq!(systemverilog_child.target_symbol_ids.len(), 1);

    let bounded_state = TempDir::new().expect("bounded state");
    let limits = ProjectIndexLimits {
        max_references: 1,
        ..ProjectIndexLimits::default()
    };
    let mut bounded = ProjectCatalog::open(
        bounded_state.path().join("project.sqlite3"),
        ProjectId::new(),
        project.path(),
        limits,
        TIME_1,
    )
    .expect("bounded catalog");
    assert!(matches!(
        bounded.refresh(TIME_1),
        Err(ProjectCatalogError::ReferenceLimit {
            maximum: 1,
            observed: 2
        })
    ));
    assert!(bounded.current_snapshot().unwrap().is_none());
}

#[test]
fn incremental_refresh_matches_clean_rebuild_and_recovers_stale_head() {
    let project = TempDir::new().expect("project tempdir");
    let state = TempDir::new().expect("state tempdir");
    mixed_project(project.path());
    let project_id = ProjectId::new();
    let mut catalog = open_catalog(project.path(), state.path(), project_id);
    catalog.refresh(TIME_1).expect("initial refresh");
    let initial = catalog.current_snapshot().unwrap().unwrap();

    let unchanged = catalog.refresh(TIME_2).expect("unchanged refresh");
    assert!(unchanged.unchanged);
    assert_eq!(unchanged.reparsed_files, 0);
    assert!(unchanged.reused_files > 0);

    write(
        project.path(),
        "src/lib.rs",
        "pub struct Engine;\npub fn compute() -> i32 { helper() }\nfn helper() -> i32 { 8 }\npub fn added() {}\n",
    );
    write(project.path(), "src/new.rs", "pub fn newly_created() {}\n");
    fs::remove_file(project.path().join("python/service.py")).expect("delete fixture source");
    catalog.mark_context_stale(TIME_2).expect("mark stale");
    assert!(matches!(
        catalog.current_snapshot(),
        Err(ProjectCatalogError::ContextStale)
    ));
    drop(catalog);

    let mut reopened = open_catalog(project.path(), state.path(), project_id);
    let changed = reopened.refresh(TIME_2).expect("restart reconciliation");
    assert!(changed.changed_paths.contains(&"src/lib.rs".into()));
    assert!(changed.created_paths.contains(&"src/new.rs".into()));
    assert!(changed.deleted_paths.contains(&"python/service.py".into()));
    assert_ne!(
        changed.current_workspace_revision,
        initial.workspace_revision
    );
    let incrementally_built = reopened.current_snapshot().unwrap().unwrap();
    let unchanged_after_change = reopened
        .refresh(TIME_1)
        .expect("unchanged refresh after a changed snapshot");
    let repeated_changed_snapshot = reopened.current_snapshot().unwrap().unwrap();
    assert!(unchanged_after_change.unchanged);
    assert_eq!(repeated_changed_snapshot, incrementally_built);
    assert_eq!(
        repeated_changed_snapshot.predecessor_sha256,
        Some(initial.snapshot_sha256)
    );

    let clean_state = TempDir::new().expect("clean state tempdir");
    let mut clean = open_catalog(project.path(), clean_state.path(), project_id);
    clean.refresh(TIME_2).expect("clean rebuild");
    let clean_snapshot = clean.current_snapshot().unwrap().unwrap();
    assert_eq!(
        incrementally_built.snapshot_sha256,
        clean_snapshot.snapshot_sha256
    );
    assert_eq!(incrementally_built.symbols, clean_snapshot.symbols);
    assert_eq!(incrementally_built.references, clean_snapshot.references);
}

#[test]
fn refresh_reuses_a_canonical_snapshot_after_an_a_b_a_reversion() {
    let project = TempDir::new().expect("project tempdir");
    let state = TempDir::new().expect("state tempdir");
    write(
        project.path(),
        "src/lib.rs",
        "pub fn stable() -> i32 { 7 }\n",
    );
    let mut catalog = open_catalog(project.path(), state.path(), ProjectId::new());

    catalog.refresh(TIME_1).expect("initial A refresh");
    let initial = catalog.current_snapshot().unwrap().unwrap();

    write(
        project.path(),
        "src/transient.rs",
        "pub fn transient() {}\n",
    );
    let changed = catalog.refresh(TIME_2).expect("intermediate B refresh");
    let intermediate = catalog.current_snapshot().unwrap().unwrap();
    assert_ne!(intermediate.snapshot_sha256, initial.snapshot_sha256);
    assert!(changed.created_paths.contains(&"src/transient.rs".into()));

    fs::remove_file(project.path().join("src/transient.rs")).expect("remove transient source");
    let reverted = catalog
        .refresh(TIME_3)
        .expect("returning to retained A must reuse its canonical record");
    let current = catalog.current_snapshot().unwrap().unwrap();

    assert_eq!(current, initial);
    assert_eq!(reverted.current_snapshot_sha256, initial.snapshot_sha256);
    assert_eq!(
        reverted.previous_snapshot_sha256,
        Some(intermediate.snapshot_sha256)
    );
    assert!(reverted.deleted_paths.contains(&"src/transient.rs".into()));
    assert!(!reverted.unchanged);
}

#[test]
fn unchanged_refresh_does_not_rewrite_the_verified_text_projection() {
    let project = TempDir::new().expect("project tempdir");
    let state = TempDir::new().expect("state tempdir");
    mixed_project(project.path());
    let mut catalog = open_catalog(project.path(), state.path(), ProjectId::new());
    catalog.refresh(TIME_1).expect("initial refresh");

    {
        let external = rusqlite::Connection::open(catalog.state_path()).expect("external DB");
        external
            .execute_batch(
                "CREATE TRIGGER reject_current_text_insert
                 BEFORE INSERT ON current_project_text BEGIN
                     SELECT RAISE(ABORT, 'unchanged refresh rewrote current text');
                 END;
                 CREATE TRIGGER reject_current_text_update
                 BEFORE UPDATE ON current_project_text BEGIN
                     SELECT RAISE(ABORT, 'unchanged refresh rewrote current text');
                 END;
                 CREATE TRIGGER reject_current_text_delete
                 BEFORE DELETE ON current_project_text BEGIN
                     SELECT RAISE(ABORT, 'unchanged refresh rewrote current text');
                 END;",
            )
            .expect("install projection rewrite sentinels");
    }

    let unchanged = catalog
        .refresh(TIME_2)
        .expect("an exact unchanged refresh must reuse its verified projection");
    assert!(unchanged.unchanged);
    assert_eq!(unchanged.reparsed_files, 0);
    assert!(unchanged.reused_files > 0);
}

#[test]
fn unchanged_refresh_rebuilds_a_missing_text_projection() {
    let project = TempDir::new().expect("project tempdir");
    let state = TempDir::new().expect("state tempdir");
    mixed_project(project.path());
    let project_id = ProjectId::new();
    let mut catalog = open_catalog(project.path(), state.path(), project_id);
    catalog.refresh(TIME_1).expect("initial refresh");

    {
        let external = rusqlite::Connection::open(catalog.state_path()).expect("external DB");
        external
            .execute(
                "DELETE FROM project_text_fts WHERE project_id = ?1",
                [project_id.to_string()],
            )
            .expect("remove derived FTS rows");
        external
            .execute(
                "DELETE FROM current_project_text WHERE project_id = ?1",
                [project_id.as_bytes().as_slice()],
            )
            .expect("remove canonical text rows");
    }

    let repaired = catalog
        .refresh(TIME_2)
        .expect("unchanged source must rebuild a missing projection");
    assert!(repaired.unchanged);
    let results = ProjectRetriever::new(&catalog)
        .retrieve("helper compute", repaired.current_workspace_revision, 8)
        .expect("retrieval after projection repair");
    assert!(results.iter().any(|item| item.path == "src/lib.rs"));
    catalog
        .integrity_check()
        .expect("repaired catalog integrity");
}

#[test]
fn incremental_refresh_preserves_untouched_text_and_fts_rows_across_edits_additions_and_deletions() {
    let root=TempDir::new().unwrap(); let state=TempDir::new().unwrap();
    write(root.path(),"quiet.rs","pub fn quiet() {}\n");
    write(root.path(),"changing.rs","pub fn original() {}\n");
    let mut catalog=open_catalog(root.path(),state.path(),ProjectId::new());
    catalog.refresh(TIME_1).unwrap();
    let external=rusqlite::Connection::open(catalog.state_path()).unwrap();
    external.execute_batch("CREATE TRIGGER protect_untouched_delete BEFORE DELETE ON current_project_text WHEN old.path='quiet.rs' BEGIN SELECT RAISE(ABORT,'untouched text deleted'); END;
        CREATE TRIGGER protect_untouched_content BEFORE UPDATE OF content,source_sha256 ON current_project_text WHEN old.path='quiet.rs' BEGIN SELECT RAISE(ABORT,'untouched text rewritten'); END;").unwrap();
    let before:i64=external.query_row("SELECT rowid FROM project_text_fts WHERE path='quiet.rs'",[],|r|r.get(0)).unwrap();
    write(root.path(),"changing.rs","pub fn replacement() {}\n");
    write(root.path(),"added.rs","pub fn added() {}\n");
    let changed=catalog.refresh(TIME_2).unwrap();
    assert_eq!(changed.reparsed_files,2); assert_eq!(changed.reused_files,1);
    let snapshot=catalog.current_snapshot().unwrap().unwrap();
    assert!(snapshot.symbols.iter().any(|s|s.name=="replacement"));
    assert!(!snapshot.symbols.iter().any(|s|s.name=="original"));
    let after:i64=external.query_row("SELECT rowid FROM project_text_fts WHERE path='quiet.rs'",[],|r|r.get(0)).unwrap();
    assert_eq!(before,after,"unchanged FTS row must be retained");
    fs::remove_file(root.path().join("added.rs")).unwrap();
    let removed=catalog.refresh(TIME_3).unwrap(); assert_eq!(removed.deleted_paths,vec!["added.rs"]);
    let count:i64=external.query_row("SELECT count(*) FROM project_text_fts WHERE path='added.rs'",[],|r|r.get(0)).unwrap();assert_eq!(count,0);
    assert!(catalog.refresh(TIME_3).unwrap().unchanged);
    catalog.integrity_check().unwrap();
}

#[test]
fn retrieval_context_and_instructions_fail_closed_on_revision_change() {
    let project = TempDir::new().expect("project tempdir");
    let state = TempDir::new().expect("state tempdir");
    mixed_project(project.path());
    let mut catalog = open_catalog(project.path(), state.path(), ProjectId::new());
    catalog.refresh(TIME_1).expect("initial refresh");
    let snapshot = catalog.current_snapshot().unwrap().unwrap();
    let retriever = ProjectRetriever::new(&catalog);
    let results = retriever
        .retrieve("helper compute", snapshot.workspace_revision, 8)
        .expect("retrieve");
    let rust = results
        .iter()
        .find(|candidate| candidate.path == "src/lib.rs")
        .expect("Rust result");
    assert_eq!(
        rust.source_sha256,
        snapshot
            .files
            .iter()
            .find(|file| file.path == "src/lib.rs")
            .unwrap()
            .content_sha256
    );
    assert!(rust.contributions.iter().any(|item| {
        matches!(
            item.lane,
            RetrievalLane::Exact | RetrievalLane::Symbol | RetrievalLane::PortableGraph
        )
    }));

    let required = vec!["src/lib.rs".to_owned()];
    let pack = retriever
        .compile_context_pack(
            "helper compute",
            snapshot.workspace_revision,
            2_000,
            12,
            &required,
            TIME_1,
        )
        .expect("compile context");
    let repeated = retriever
        .compile_context_pack(
            "helper compute",
            snapshot.workspace_revision,
            2_000,
            12,
            &required,
            TIME_2,
        )
        .expect("repeat context");
    assert_eq!(pack.pack_sha256, repeated.pack_sha256);
    assert!(pack.excerpts.iter().any(|excerpt| {
        excerpt.path == "src/lib.rs" && excerpt.required && excerpt.content.contains("helper")
    }));
    assert!(matches!(
        retriever.compile_context_pack(
            "helper",
            snapshot.workspace_revision,
            1,
            8,
            &required,
            TIME_1,
        ),
        Err(RetrievalError::RequiredContextDoesNotFit { .. })
    ));

    let instructions = InstructionResolver::new(&catalog)
        .resolve_for_path("src/lib.rs", snapshot.workspace_revision, 4_000)
        .expect("resolve instructions");
    assert!(!instructions.can_elevate_authority);
    assert!(instructions.chain.iter().any(|item| {
        item.record.origin == InstructionOrigin::Agents && item.record.source_path == "AGENTS.md"
    }));
    assert!(instructions.chain.iter().any(|item| {
        item.record.origin == InstructionOrigin::AgentsOverride
            && item.record.source_path == "src/AGENTS.override.md"
    }));
    assert!(
        !instructions
            .chain
            .iter()
            .any(|item| item.record.source_path == "src/AGENTS.md")
    );
    assert!(
        instructions
            .chain
            .iter()
            .any(|item| { item.record.origin == InstructionOrigin::CopilotPathScoped })
    );
    assert!(!instructions.conflicts.is_empty());

    write(project.path(), "src/lib.rs", "pub fn replaced() {}\n");
    assert!(
        retriever
            .retrieve("replaced", snapshot.workspace_revision, 8)
            .is_err()
    );
    assert!(
        InstructionResolver::new(&catalog)
            .resolve_for_path("src/lib.rs", snapshot.workspace_revision, 4_000)
            .is_err()
    );
}

#[test]
fn root_project_instruction_targets_accept_current_directory_and_preserve_scope() {
    let project = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    write(project.path(), "TASK.md", "Owner task\n");
    let mut catalog = open_catalog(project.path(), state.path(), ProjectId::new());
    catalog.refresh(TIME_1).unwrap();
    let revision = catalog
        .current_snapshot()
        .unwrap()
        .unwrap()
        .workspace_revision;
    let empty = InstructionResolver::new(&catalog)
        .resolve_for_path(".", revision, 2_000)
        .expect("retained root request must resolve even with no instruction files");
    assert_eq!(empty.target_path, ".");
    assert!(empty.chain.is_empty());
    assert!(!empty.can_elevate_authority);

    write(project.path(), "AGENTS.md", "Root repository advice\n");
    write(
        project.path(),
        "nested/AGENTS.md",
        "Nested repository advice\n",
    );
    catalog.refresh(TIME_2).unwrap();
    let revision = catalog
        .current_snapshot()
        .unwrap()
        .unwrap()
        .workspace_revision;
    for target in [".", "./", "././"] {
        let resolution = InstructionResolver::new(&catalog)
            .resolve_for_path(target, revision, 2_000)
            .unwrap();
        assert_eq!(resolution.target_path, ".");
        assert_eq!(resolution.chain.len(), 1);
        assert_eq!(resolution.chain[0].record.source_path, "AGENTS.md");
        assert_eq!(resolution.chain[0].record.directory_scope, ".");
        assert_eq!(
            resolution.chain[0].record.content,
            "Root repository advice\n"
        );
        assert!(!resolution.can_elevate_authority);
    }
    let nested = InstructionResolver::new(&catalog)
        .resolve_for_path("nested", revision, 2_000)
        .unwrap();
    assert_eq!(nested.chain.len(), 2);
    assert_eq!(nested.chain[0].record.source_path, "AGENTS.md");
    assert_eq!(nested.chain[1].record.source_path, "nested/AGENTS.md");
}

#[test]
fn root_project_instruction_targets_keep_traversal_revision_and_budget_guards() {
    use local_ai_project::InstructionError;
    let project = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    write(
        project.path(),
        "AGENTS.md",
        "Advisory text cannot grant host authority.\n",
    );
    let mut catalog = open_catalog(project.path(), state.path(), ProjectId::new());
    catalog.refresh(TIME_1).unwrap();
    let revision = catalog
        .current_snapshot()
        .unwrap()
        .unwrap()
        .workspace_revision;
    for target in ["", "/", "../AGENTS.md", "./../", "nested/../../outside"] {
        assert!(
            matches!(
                InstructionResolver::new(&catalog).resolve_for_path(target, revision, 2_000),
                Err(InstructionError::UnsafeTarget(_))
            ),
            "unsafe target must remain rejected: {target:?}"
        );
    }
    let bounded = InstructionResolver::new(&catalog)
        .resolve_for_path(".", revision, 1)
        .unwrap();
    assert!(bounded.chain.is_empty());
    assert_eq!(bounded.omitted_instruction_ids.len(), 1);
    assert!(bounded.oversized);
    assert!(!bounded.can_elevate_authority);
    write(project.path(), "AGENTS.md", "Changed advice\n");
    assert!(
        InstructionResolver::new(&catalog)
            .resolve_for_path(".", revision, 2_000)
            .is_err()
    );
}

#[test]
fn task_project_map_surfaces_untouched_legacy_code_and_expected_missing_outputs() {
    let project = TempDir::new().expect("project tempdir");
    let state = TempDir::new().expect("state tempdir");
    mixed_project(project.path());
    write(
        project.path(),
        "src/legacy_pricing.rs",
        "pub fn calculate_shipping_total(weight: u32) -> u32 { weight * 7 }\n",
    );
    let mut catalog = open_catalog(project.path(), state.path(), ProjectId::new());
    catalog.refresh(TIME_1).expect("initial refresh");
    let snapshot = catalog.current_snapshot().unwrap().unwrap();
    let retriever = ProjectRetriever::new(&catalog);
    let expected = vec!["tests/shipping.rs".to_owned()];
    let states = vec![TaskProjectPathState {
        path: "src/lib.rs".into(),
        state: TaskProjectFileState::Read,
    }];
    let map = retriever
        .compile_task_project_map(
            "reuse calculate_shipping_total and test shipping totals",
            snapshot.workspace_revision,
            1_024,
            12,
            &states,
            &expected,
        )
        .expect("compile task project map");
    assert_eq!(map.workspace_revision, snapshot.workspace_revision);
    let legacy = map
        .entries
        .iter()
        .find(|entry| entry.path == "src/legacy_pricing.rs")
        .expect("untouched relevant legacy file must be visible");
    assert_eq!(legacy.state, TaskProjectFileState::ExistingUnread);
    assert!(
        legacy
            .symbols
            .iter()
            .any(|symbol| symbol.name == "calculate_shipping_total")
    );
    let missing = map
        .entries
        .iter()
        .find(|entry| entry.path == "tests/shipping.rs")
        .expect("expected missing output must be visible");
    assert_eq!(missing.state, TaskProjectFileState::ExpectedMissing);
    assert!(missing.roles.iter().any(|role| role == "expected_artifact"));
    let repeated = retriever
        .compile_task_project_map(
            "reuse calculate_shipping_total and test shipping totals",
            snapshot.workspace_revision,
            1_024,
            12,
            &states,
            &expected,
        )
        .expect("repeat task project map");
    assert_eq!(map, repeated);
    assert!(map.estimated_tokens <= map.token_budget);

    write(project.path(), "tests/shipping.rs", "// Another worker added this\n");
    assert!(retriever.compile_task_project_map(
        "shipping totals", snapshot.workspace_revision, 1024, 12, &states, &expected,
    ).is_err());
    let (advisory, observed_at) = retriever.compile_observed_task_project_map(
        "shipping totals", 1024, 12, &states, &expected,
    ).expect("recently indexed guidance remains usable while another worker edits");
    assert_eq!(advisory.workspace_revision, snapshot.workspace_revision);
    assert_eq!(observed_at, snapshot.observed_at);
}

#[test]
fn repeated_task_observations_lower_novelty_and_keep_an_unseen_frontier() {
    let project = TempDir::new().expect("project tempdir");
    let state = TempDir::new().expect("state tempdir");
    write(project.path(), "src/seen.rs", "pub fn shared_route() {}\n");
    write(
        project.path(),
        "src/unseen.rs",
        "pub fn shared_route_next() {}\n",
    );
    let mut catalog = open_catalog(project.path(), state.path(), ProjectId::new());
    catalog.refresh(TIME_1).expect("initial refresh");
    let snapshot = catalog.current_snapshot().unwrap().unwrap();
    let repeated = vec![
        TaskProjectPathState {
            path: "src/seen.rs".into(),
            state: TaskProjectFileState::Read,
        },
        TaskProjectPathState {
            path: "src/seen.rs".into(),
            state: TaskProjectFileState::Read,
        },
    ];
    let map = ProjectRetriever::new(&catalog)
        .compile_task_project_map(
            "shared_route",
            snapshot.workspace_revision,
            1_024,
            8,
            &repeated,
            &[],
        )
        .expect("compile planning graph");
    let seen = map
        .entries
        .iter()
        .find(|entry| entry.path == "src/seen.rs")
        .expect("seen file");
    assert_eq!(seen.inspection_count, 2);
    assert_eq!(seen.novelty_millionths, 0);
    assert_eq!(map.redundant_observation_count, 1);
    assert_eq!(map.exploration_status, "unseen_frontier_available");
    assert!(
        map.frontier_paths
            .iter()
            .any(|path| path == "src/unseen.rs")
    );
    assert!(map.graph_edges.iter().any(|edge| {
        edge.source.starts_with("task:")
            && edge.target == "file:src/unseen.rs"
            && edge.relationship == "relevant_to"
    }));
}

#[test]
fn adaptive_explorer_advances_across_unseen_paths_and_reports_exhaustion() {
    let project = TempDir::new().expect("project tempdir");
    let state = TempDir::new().expect("state tempdir");
    for name in ["alpha", "beta", "gamma"] {
        write(
            project.path(),
            &format!("src/{name}.rs"),
            format!("pub fn shared_frontier_{name}() {{}}\n"),
        );
    }
    let project_id = ProjectId::new();
    let mut catalog = open_catalog(project.path(), state.path(), project_id);
    catalog.refresh(TIME_1).expect("initial refresh");
    let revision = catalog
        .current_snapshot()
        .unwrap()
        .unwrap()
        .workspace_revision;
    drop(catalog);
    let mut selected = std::collections::BTreeSet::new();
    for ordinal in 0..3 {
        let reopened = open_catalog(project.path(), state.path(), project_id);
        let explored = ProjectRetriever::new(&reopened)
            .compile_adaptive_exploration_pack(
                "shared_frontier",
                revision,
                1_024,
                1,
                &[],
                &format!("2026-08-24T12:0{ordinal}:00-07:00"),
            )
            .expect("adaptive exploration");
        assert!(!explored.frontier_exhausted);
        assert_eq!(explored.new_paths.len(), 1);
        assert!(selected.insert(explored.new_paths[0].clone()));
    }
    let reopened = open_catalog(project.path(), state.path(), project_id);
    let exhausted = ProjectRetriever::new(&reopened)
        .compile_adaptive_exploration_pack(
            "shared_frontier",
            revision,
            1_024,
            1,
            &[],
            "2026-08-24T12:10:00-07:00",
        )
        .expect("exhausted exploration");
    assert!(exhausted.frontier_exhausted);
    assert!(exhausted.new_paths.is_empty());
    assert!(exhausted.context.excerpts.is_empty());
}

#[test]
fn symbol_navigation_returns_definition_and_bounded_relationships() {
    let project = TempDir::new().expect("project tempdir");
    let state = TempDir::new().expect("state tempdir");
    mixed_project(project.path());
    let mut catalog = open_catalog(project.path(), state.path(), ProjectId::new());
    catalog.refresh(TIME_1).expect("initial refresh");
    let revision = catalog
        .current_snapshot()
        .unwrap()
        .unwrap()
        .workspace_revision;
    let navigation = ProjectRetriever::new(&catalog)
        .navigate_symbols("compute", Some("src/lib.rs"), revision, 8, 16)
        .expect("navigate symbols");
    assert!(
        navigation
            .definitions
            .iter()
            .any(|definition| definition.name == "compute")
    );
    assert!(
        navigation
            .outbound_references
            .iter()
            .any(|reference| reference.name == "helper")
    );
}

#[test]
fn symbol_navigation_scopes_outbound_references_before_bounding() {
    for separator in ["\n", " "] {
        let project = TempDir::new().expect("project tempdir");
        let state = TempDir::new().expect("state tempdir");
        let mut source = String::from("fn noise() -> i32 { 0 }");
        for index in 0..20 {
            write!(
                source,
                "{separator}fn unrelated_{index}() -> i32 {{ noise() }}"
            )
            .unwrap();
        }
        write!(
            source,
            "{separator}pub fn compute() -> i32 {{ helper() }}{separator}fn helper() -> i32 {{ 7 }}{separator}fn caller() -> i32 {{ compute() }}"
        )
        .unwrap();
        write(project.path(), "src/lib.rs", source);
        let mut catalog = open_catalog(project.path(), state.path(), ProjectId::new());
        catalog.refresh(TIME_1).expect("initial refresh");
        let revision = catalog
            .current_snapshot()
            .unwrap()
            .unwrap()
            .workspace_revision;
        let navigation = ProjectRetriever::new(&catalog)
            .navigate_symbols("compute", Some("src/lib.rs"), revision, 8, 1)
            .expect("navigate symbols");
        assert_eq!(navigation.definitions.len(), 1);
        assert_eq!(navigation.outbound_references.len(), 1);
        assert_eq!(navigation.outbound_references[0].name, "helper");
        assert_eq!(navigation.omitted_outbound_references, 0);
        let definition = &navigation.definitions[0];
        let reference = &navigation.outbound_references[0];
        assert!(reference.span.start_byte >= definition.span.start_byte);
        assert!(reference.span.end_byte <= definition.span.end_byte);
        assert_eq!(navigation.inbound_references.len(), 1);
        assert_eq!(navigation.inbound_references[0].name, "compute");
    }
}

#[test]
fn project_scope_state_location_and_derived_index_rebuild_are_enforced() {
    let project_a = TempDir::new().expect("project A");
    let project_b = TempDir::new().expect("project B");
    let state = TempDir::new().expect("state");
    write(
        project_a.path(),
        "source.txt",
        "alpha needle separated beta\n",
    );
    write(
        project_b.path(),
        "beta.txt",
        "foreign-only-project marker\n",
    );
    let project_a_id = ProjectId::new();
    let foreign_project_id = ProjectId::new();
    let database = state.path().join("shared.sqlite3");
    let mut catalog_a = ProjectCatalog::open(
        &database,
        project_a_id,
        project_a.path(),
        ProjectIndexLimits::default(),
        TIME_1,
    )
    .expect("catalog A");
    catalog_a.refresh(TIME_1).expect("refresh A");
    let revision_a = catalog_a
        .current_snapshot()
        .unwrap()
        .unwrap()
        .workspace_revision;
    let mut catalog_b = ProjectCatalog::open(
        &database,
        foreign_project_id,
        project_b.path(),
        ProjectIndexLimits::default(),
        TIME_1,
    )
    .expect("catalog B");
    catalog_b.refresh(TIME_1).expect("refresh B");
    let revision_b = catalog_b
        .current_snapshot()
        .unwrap()
        .unwrap()
        .workspace_revision;

    assert!(
        ProjectRetriever::new(&catalog_a)
            .retrieve("foreign-only-project", revision_a, 8)
            .expect("A retrieval")
            .is_empty()
    );
    assert!(
        ProjectRetriever::new(&catalog_b)
            .retrieve("foreign-only-project", revision_b, 8)
            .expect("B retrieval")
            .iter()
            .any(|item| item.path == "beta.txt")
    );

    let before = ProjectRetriever::new(&catalog_a)
        .retrieve("alpha beta", revision_a, 8)
        .expect("lexical before rebuild");
    assert!(before.iter().any(|item| item.path == "source.txt"));
    {
        let external = rusqlite::Connection::open(&database).expect("external database");
        external
            .execute(
                "DELETE FROM project_text_fts WHERE project_id = ?1",
                [project_a_id.to_string()],
            )
            .expect("delete derived FTS rows");
    }
    let missing = ProjectRetriever::new(&catalog_a)
        .retrieve("alpha beta", revision_a, 8)
        .expect("retrieval without FTS");
    assert!(missing.is_empty());
    catalog_a.rebuild_lexical_index().expect("rebuild FTS");
    let rebuilt = ProjectRetriever::new(&catalog_a)
        .retrieve("alpha beta", revision_a, 8)
        .expect("retrieval after rebuild");
    assert_eq!(before, rebuilt);

    let unsafe_state = project_a.path().join("catalog.sqlite3");
    assert!(matches!(
        ProjectCatalog::open(
            unsafe_state,
            ProjectId::new(),
            project_a.path(),
            ProjectIndexLimits::default(),
            TIME_1,
        ),
        Err(ProjectCatalogError::StateInsideProject(_))
    ));
}

#[test]
fn retained_snapshot_corruption_is_detected_before_deserialization() {
    let project = TempDir::new().expect("project");
    let state = TempDir::new().expect("state");
    write(project.path(), "source.rs", "pub fn intact() {}\n");
    let mut catalog = open_catalog(project.path(), state.path(), ProjectId::new());
    catalog.refresh(TIME_1).expect("refresh");
    {
        let external = rusqlite::Connection::open(catalog.state_path()).expect("external DB");
        external
            .execute_batch(
                "DROP TRIGGER project_snapshots_reject_update;
                 UPDATE project_snapshots SET snapshot_json = '{}';",
            )
            .expect("inject corruption");
    }
    assert!(matches!(
        catalog.current_snapshot(),
        Err(ProjectCatalogError::CorruptSnapshot)
    ));
    assert!(matches!(
        catalog.integrity_check(),
        Err(ProjectCatalogError::CorruptSnapshot)
    ));
}

#[test]
fn self_consistent_snapshot_json_tampering_fails_logical_identity() {
    let project = TempDir::new().expect("project");
    let state = TempDir::new().expect("state");
    write(project.path(), "source.rs", "pub fn intact() {}\n");
    let mut catalog = open_catalog(project.path(), state.path(), ProjectId::new());
    catalog.refresh(TIME_1).expect("refresh");
    let snapshot = catalog.current_snapshot().unwrap().unwrap();
    let reopened = open_catalog(project.path(), state.path(), snapshot.project_id);
    assert_eq!(reopened.current_snapshot().unwrap().unwrap(), snapshot);
    let mut value = serde_json::to_value(&snapshot).expect("snapshot value");
    value["git"]["observation_error"] = serde_json::json!("tampered_but_well_formed");
    let tampered = serde_json::to_string(&value).expect("tampered JSON");
    let tampered_sha = Sha256Digest::hash(tampered.as_bytes());
    {
        let external = rusqlite::Connection::open(catalog.state_path()).expect("external DB");
        external
            .execute_batch("DROP TRIGGER project_snapshots_reject_update;")
            .expect("drop immutable trigger for corruption fixture");
        external
            .execute(
                "UPDATE project_snapshots
                 SET snapshot_json = ?1, snapshot_json_sha256 = ?2
                 WHERE snapshot_sha256 = ?3",
                rusqlite::params![
                    tampered,
                    tampered_sha.as_bytes().as_slice(),
                    snapshot.snapshot_sha256.as_bytes().as_slice(),
                ],
            )
            .expect("inject self-consistent row tampering");
    }
    assert!(matches!(
        catalog.current_snapshot(),
        Err(ProjectCatalogError::CorruptSnapshot)
    ));
    assert!(matches!(
        reopened.current_snapshot(),
        Err(ProjectCatalogError::CorruptSnapshot)
    ));
    assert!(matches!(
        catalog.integrity_check(),
        Err(ProjectCatalogError::CorruptSnapshot)
    ));
}

#[test]
fn reopened_verified_snapshot_cache_still_checks_live_source_revision() {
    let project = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let project_id = ProjectId::new();
    write(project.path(), "source.rs", "pub fn first() {}\n");
    let mut catalog = open_catalog(project.path(), state.path(), project_id);
    catalog.refresh(TIME_1).unwrap();
    let snapshot = catalog.current_snapshot().unwrap().unwrap();
    drop(catalog);
    let reopened = open_catalog(project.path(), state.path(), project_id);
    assert_eq!(reopened.current_snapshot().unwrap().unwrap(), snapshot);
    write(project.path(), "source.rs", "pub fn changed() {}\n");
    assert!(matches!(
        reopened.require_snapshot(snapshot.workspace_revision),
        Err(ProjectCatalogError::Source(ProjectSourceError::RevisionChanged { .. }))
    ));
}

#[test]
fn stale_digest_is_not_accepted_as_current_source() {
    let project = TempDir::new().expect("project");
    let state = TempDir::new().expect("state");
    write(project.path(), "source.rs", "pub fn first() {}\n");
    let mut catalog = open_catalog(project.path(), state.path(), ProjectId::new());
    catalog.refresh(TIME_1).expect("refresh");
    let snapshot = catalog.current_snapshot().unwrap().unwrap();
    let file = snapshot
        .files
        .iter()
        .find(|file| file.path == "source.rs")
        .unwrap();
    write(project.path(), "source.rs", "pub fn second() {}\n");
    assert!(
        catalog
            .read_verified_text("source.rs", file.content_sha256)
            .is_err()
    );
    assert_ne!(
        Sha256Digest::hash(b"pub fn second() {}\n"),
        file.content_sha256
    );
}

#[test]
fn target_mutation_preparation_ignores_unrelated_revision_churn_but_records_exact_target() {
    let project = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    write(project.path(), "owned.txt", "original\n");
    let mut catalog = open_catalog(project.path(), state.path(), ProjectId::new());
    catalog.refresh(TIME_1).unwrap();
    let original_revision = catalog.current_snapshot().unwrap().unwrap().workspace_revision;
    write(project.path(), "peer.txt", "another agent's new work\n");
    assert!(matches!(catalog.prepare_mutation(ActionId::new(), "owned.txt", TIME_2),
        Err(ProjectCatalogError::Source(ProjectSourceError::RevisionChanged { .. }))));
    // No refresh/recheck race: the caller will guard this target's preimage
    // again at atomic publication, while unrelated files may keep changing.
    let action = ActionId::new();
    let ticket = catalog.prepare_target_mutation(action, "owned.txt", TIME_2).unwrap();
    assert_eq!(ticket.prior_workspace_revision, original_revision);
    assert_eq!(ticket.prior_path_sha256, Some(Sha256Digest::hash(b"original\n")));
    assert_eq!(ticket.prior_path_bytes, Some(9));
    write(project.path(), "peer.txt", "peer work advanced again\n");
    write(project.path(), "owned.txt", "published target\n");
    let settled = catalog.settle_mutation(action, true, TIME_2).unwrap();
    assert!(settled.workspace_mutated);
    assert!(settled.project_context_current);
    assert!(settled.changed_paths.contains(&"owned.txt".into()));
    assert!(settled.created_paths.contains(&"peer.txt".into()));
}

#[test]
fn mutation_ticket_refreshes_and_replays_the_exact_published_change() {
    let project = TempDir::new().expect("project");
    let state = TempDir::new().expect("state");
    write(project.path(), "base.rs", "pub fn base() {}\n");
    let mut catalog = open_catalog(project.path(), state.path(), ProjectId::new());
    catalog.refresh(TIME_1).expect("refresh");
    let action_id = ActionId::new();
    let ticket = catalog
        .prepare_mutation(action_id, "created.rs", TIME_1)
        .expect("prepare");
    assert_eq!(ticket.status, ProjectMutationStatus::Prepared);
    assert_eq!(ticket.prior_path_sha256, None);
    assert!(matches!(
        catalog.current_snapshot(),
        Err(ProjectCatalogError::ContextStale)
    ));
    write(project.path(), "created.rs", "pub fn created() {}\n");
    let receipt = catalog
        .settle_mutation(action_id, true, TIME_2)
        .expect("settle");
    assert_eq!(receipt.ticket.status, ProjectMutationStatus::Refreshed);
    assert!(receipt.workspace_mutated);
    assert!(receipt.project_context_current);
    assert!(receipt.created_paths.contains(&"created.rs".into()));
    assert!(receipt.refresh_error.is_none());
    assert_eq!(
        catalog
            .prepare_mutation(action_id, "created.rs", TIME_2)
            .expect("idempotent prepare")
            .ticket_sha256,
        ticket.ticket_sha256
    );
    assert_eq!(
        catalog
            .settle_mutation(action_id, true, TIME_2)
            .expect("idempotent settle"),
        receipt
    );
    assert!(matches!(
        catalog.prepare_mutation(action_id, "different.rs", TIME_2),
        Err(ProjectCatalogError::MutationActionConflict(_))
    ));
}

#[test]
fn durable_mutation_promotes_only_its_exact_file_inside_a_generated_directory() {
    let project = TempDir::new().expect("project");
    let state = TempDir::new().expect("state");
    write(project.path(), "base.rs", "pub fn base() {}\n");
    write(
        project.path(),
        "build/compiler-generated.log",
        "generated output must stay outside project context\n",
    );
    let project_id = ProjectId::new();
    let mut catalog = open_catalog(project.path(), state.path(), project_id);
    catalog.refresh(TIME_1).expect("initial refresh");
    let initial = catalog.current_snapshot().unwrap().unwrap();
    assert!(
        !initial
            .files
            .iter()
            .any(|file| file.path.starts_with("build/"))
    );

    let create_action = ActionId::new();
    catalog
        .prepare_mutation(create_action, "build/build.sh", TIME_1)
        .expect("prepare generated-directory source creation");
    write(
        project.path(),
        "build/build.sh",
        "#!/usr/bin/env bash\nset -euo pipefail\n",
    );
    let created = catalog
        .settle_mutation(create_action, true, TIME_2)
        .expect("settle generated-directory source creation");
    assert!(created.project_context_current);
    assert!(created.created_paths.contains(&"build/build.sh".into()));
    assert_ne!(
        created.current_workspace_revision,
        Some(initial.workspace_revision)
    );
    let promoted = catalog.current_snapshot().unwrap().unwrap();
    assert!(
        promoted
            .files
            .iter()
            .any(|file| file.path == "build/build.sh")
    );
    assert!(
        !promoted
            .files
            .iter()
            .any(|file| file.path == "build/compiler-generated.log")
    );
    catalog
        .require_snapshot(promoted.workspace_revision)
        .expect("verify revision with promoted path");

    drop(catalog);
    let mut reopened = open_catalog(project.path(), state.path(), project_id);
    let repeated = reopened
        .refresh(TIME_2)
        .expect("refresh after restart with durable path provenance");
    assert!(repeated.unchanged);
    assert!(
        reopened
            .current_snapshot()
            .unwrap()
            .unwrap()
            .files
            .iter()
            .any(|file| file.path == "build/build.sh")
    );

    let delete_action = ActionId::new();
    reopened
        .prepare_mutation(delete_action, "build/build.sh", TIME_2)
        .expect("prepare promoted source deletion");
    fs::remove_file(project.path().join("build/build.sh")).expect("delete promoted source");
    let deleted = reopened
        .settle_mutation(delete_action, true, TIME_2)
        .expect("settle promoted source deletion");
    assert!(deleted.deleted_paths.contains(&"build/build.sh".into()));
    assert!(
        !reopened
            .current_snapshot()
            .unwrap()
            .unwrap()
            .files
            .iter()
            .any(|file| file.path == "build/build.sh")
    );
    assert!(
        reopened
            .controller_source_paths()
            .expect("export live controller source provenance")
            .is_empty()
    );
}

#[test]
fn controller_source_provenance_survives_a_fresh_catalog_without_promoting_build_output() {
    let project = TempDir::new().expect("project");
    let state = TempDir::new().expect("state");
    write(project.path(), "base.rs", "pub fn base() {}\n");
    write(
        project.path(),
        "build/build.sh",
        "#!/usr/bin/env bash\nset -euo pipefail\n",
    );
    write(
        project.path(),
        "build/compiler-generated.log",
        "generated output must stay outside project context\n",
    );
    let project_id = ProjectId::new();
    let mut catalog = open_catalog(project.path(), state.path(), project_id);
    catalog.refresh(TIME_1).expect("initial refresh");
    assert!(
        !catalog
            .current_snapshot()
            .unwrap()
            .unwrap()
            .files
            .iter()
            .any(|file| file.path.starts_with("build/"))
    );

    assert_eq!(
        catalog
            .register_controller_source_paths(&["build/build.sh".into()], TIME_2)
            .expect("register controller source provenance"),
        1
    );
    assert_eq!(
        catalog
            .controller_source_paths()
            .expect("load controller source provenance"),
        vec!["build/build.sh"]
    );
    catalog.refresh(TIME_2).expect("refresh imported source");
    let snapshot = catalog.current_snapshot().unwrap().unwrap();
    assert!(
        snapshot
            .files
            .iter()
            .any(|file| file.path == "build/build.sh")
    );
    assert!(
        !snapshot
            .files
            .iter()
            .any(|file| file.path == "build/compiler-generated.log")
    );

    drop(catalog);
    let mut reopened = open_catalog(project.path(), state.path(), project_id);
    assert!(
        reopened
            .refresh(TIME_2)
            .expect("refresh reopened catalog")
            .unchanged
    );
    assert_eq!(
        reopened
            .controller_source_paths()
            .expect("load reopened provenance"),
        vec!["build/build.sh"]
    );
}

#[test]
fn canceled_and_interrupted_mutations_reconcile_without_stale_context() {
    let project = TempDir::new().expect("project");
    let state = TempDir::new().expect("state");
    write(project.path(), "base.rs", "pub fn base() {}\n");
    let project_id = ProjectId::new();
    let mut catalog = open_catalog(project.path(), state.path(), project_id);
    catalog.refresh(TIME_1).expect("refresh");

    let canceled_action = ActionId::new();
    catalog
        .prepare_mutation(canceled_action, "never-created.rs", TIME_1)
        .expect("prepare canceled operation");
    let canceled = catalog
        .settle_mutation(canceled_action, false, TIME_2)
        .expect("cancel operation");
    assert_eq!(canceled.ticket.status, ProjectMutationStatus::Canceled);
    assert!(!canceled.workspace_mutated);
    assert!(canceled.project_context_current);

    let interrupted_action = ActionId::new();
    catalog
        .prepare_mutation(interrupted_action, "after-crash.rs", TIME_1)
        .expect("prepare interrupted operation");
    write(project.path(), "after-crash.rs", "pub fn recovered() {}\n");
    drop(catalog);

    let mut reopened = open_catalog(project.path(), state.path(), project_id);
    assert!(matches!(
        reopened.current_snapshot(),
        Err(ProjectCatalogError::ContextStale)
    ));
    let reconciled = reopened
        .reconcile_pending_mutations(TIME_2)
        .expect("restart reconciliation");
    assert_eq!(reconciled.len(), 1);
    assert_eq!(
        reconciled[0].ticket.status,
        ProjectMutationStatus::Refreshed
    );
    assert!(reconciled[0].workspace_mutated);
    assert!(reconciled[0].reconciled_after_interruption);
    assert!(reconciled[0].project_context_current);
    assert!(
        reconciled[0]
            .created_paths
            .contains(&"after-crash.rs".into())
    );
    reopened
        .current_snapshot()
        .expect("current after reconcile");
}

#[test]
fn interrupted_secret_path_mutation_is_detected_without_indexing_secret_bytes() {
    let project = TempDir::new().expect("project");
    let state = TempDir::new().expect("state");
    write(project.path(), "base.rs", "pub fn base() {}\n");
    let project_id = ProjectId::new();
    let mut catalog = open_catalog(project.path(), state.path(), project_id);
    catalog.refresh(TIME_1).expect("refresh");
    let old_revision = catalog
        .current_snapshot()
        .unwrap()
        .unwrap()
        .workspace_revision;
    let action_id = ActionId::new();
    catalog
        .prepare_mutation(action_id, ".env", TIME_1)
        .expect("prepare excluded path");
    write(project.path(), ".env", "api_key = 'never-visible-value'\n");
    drop(catalog);

    let mut reopened = open_catalog(project.path(), state.path(), project_id);
    let receipt = reopened
        .reconcile_pending_mutations(TIME_2)
        .expect("reconcile secret path")
        .pop()
        .expect("receipt");
    assert!(receipt.workspace_mutated);
    assert!(receipt.project_context_current);
    let snapshot = reopened.current_snapshot().unwrap().unwrap();
    assert_eq!(snapshot.workspace_revision, old_revision);
    assert!(!snapshot.files.iter().any(|file| file.path == ".env"));
    assert!(
        !serde_json::to_string(&receipt)
            .expect("receipt JSON")
            .contains("never-visible-value")
    );
}

#[test]
fn post_publish_refresh_failure_remains_pending_until_reconciliation_passes() {
    let project = TempDir::new().expect("project");
    let state = TempDir::new().expect("state");
    write(project.path(), "base.txt", "no symbols\n");
    let limits = ProjectIndexLimits {
        max_symbols: 1,
        ..ProjectIndexLimits::default()
    };
    let project_id = ProjectId::new();
    let mut catalog = ProjectCatalog::open(
        state.path().join("project.sqlite3"),
        project_id,
        project.path(),
        limits,
        TIME_1,
    )
    .expect("catalog");
    catalog.refresh(TIME_1).expect("initial refresh");
    let action_id = ActionId::new();
    catalog
        .prepare_mutation(action_id, "too-many.rs", TIME_1)
        .expect("prepare");
    write(
        project.path(),
        "too-many.rs",
        "pub fn first() {}\npub fn second() {}\n",
    );
    let pending = catalog
        .settle_mutation(action_id, true, TIME_2)
        .expect("pending receipt");
    assert_eq!(
        pending.ticket.status,
        ProjectMutationStatus::PublishedPendingRefresh
    );
    assert!(pending.workspace_mutated);
    assert!(!pending.project_context_current);
    assert_eq!(
        pending.refresh_error.as_deref(),
        Some("project_resource_limit")
    );
    assert!(matches!(
        catalog.current_snapshot(),
        Err(ProjectCatalogError::ContextStale)
    ));

    write(project.path(), "too-many.rs", "pub fn first() {}\n");
    drop(catalog);
    let mut reopened = ProjectCatalog::open(
        state.path().join("project.sqlite3"),
        project_id,
        project.path(),
        limits,
        TIME_2,
    )
    .expect("reopen");
    let receipt = reopened
        .reconcile_pending_mutations(TIME_2)
        .expect("reconcile")
        .pop()
        .expect("receipt");
    assert_eq!(receipt.ticket.status, ProjectMutationStatus::Refreshed);
    assert!(receipt.reconciled_after_interruption);
    assert!(receipt.project_context_current);
    assert!(receipt.refresh_error.is_none());
}

#[test]
fn source_resource_ceilings_and_unsafe_paths_are_explicit_and_deterministic() {
    let project = TempDir::new().expect("project");
    for (path, content) in [
        ("a.rs", "one\n"),
        ("aa.rs", "01234567890"),
        ("b.rs", "two\n"),
        ("c.rs", "three\n"),
        ("d.rs", "four\n"),
        ("e.rs", "five\n"),
        ("f.rs", "six\n"),
        ("g.rs", "seven\n"),
        ("h.rs", "eight\n"),
    ] {
        write(project.path(), path, content);
    }
    symlink("a.rs", project.path().join("linked.rs")).expect("symlink fixture");
    let limits = ProjectIndexLimits {
        max_discovered_files: 8,
        max_indexed_files: 2,
        max_text_file_bytes: 10,
        max_opaque_file_bytes: 4,
        max_total_text_bytes: 12,
        max_instruction_bytes: 10,
        max_scip_bytes: 1_024,
        max_symbols: 100,
        max_references: 100,
    };
    let source = LinuxProjectSource::open(project.path(), limits).expect("bounded source");
    let first = source.scan().expect("first scan");
    let second = source.scan().expect("second scan");

    assert_eq!(first.workspace_revision, second.workspace_revision);
    assert_eq!(first.manifest_sha256, second.manifest_sha256);
    assert_eq!(first.files, second.files);
    assert_eq!(first.exclusions, second.exclusions);
    assert!(first.discovery_truncated);
    assert_eq!(first.files.len(), 2);
    assert!(first.exclusions.iter().any(|item| {
        item.reason == ExclusionReason::Oversized && item.path.as_deref() == Some("aa.rs")
    }));
    assert!(first.exclusions.iter().any(|item| {
        item.reason == ExclusionReason::FileCountLimit
            && item.path.as_deref().is_some_and(|path| {
                Path::new(path)
                    .extension()
                    .is_some_and(|extension| extension.eq_ignore_ascii_case("rs"))
            })
    }));
    assert!(matches!(
        source.read_verified_text("../escape.rs", Sha256Digest::hash(b""), 10),
        Err(ProjectSourceError::InvalidRelativePath(_))
    ));
    assert!(matches!(
        source.digest_regular_file("linked.rs", 10),
        Err(ProjectSourceError::ResolutionRejected(_))
    ));

    let total_project = TempDir::new().expect("total-byte project");
    write(total_project.path(), "a.txt", "1234567");
    write(total_project.path(), "b.txt", "7654321");
    let total_limits = ProjectIndexLimits {
        max_discovered_files: 2,
        max_indexed_files: 2,
        max_text_file_bytes: 7,
        max_opaque_file_bytes: 4,
        max_total_text_bytes: 8,
        max_instruction_bytes: 7,
        max_scip_bytes: 1_024,
        max_symbols: 10,
        max_references: 10,
    };
    let total_source =
        LinuxProjectSource::open(total_project.path(), total_limits).expect("total-byte source");
    let total_scan = total_source.scan().expect("total-byte scan");
    assert_eq!(total_scan.files.len(), 1);
    assert_eq!(total_scan.indexed_text_bytes, 7);
    assert!(total_scan.exclusions.iter().any(|item| {
        item.reason == ExclusionReason::TotalByteLimit && item.path.as_deref() == Some("b.txt")
    }));
}

#[test]
fn ignored_file_flood_cannot_expand_the_authoritative_discovery_set() {
    let ignored_flood = TempDir::new().expect("ignored-flood project");
    write(ignored_flood.path(), ".git/HEAD", "ref: refs/heads/main\n");
    write(ignored_flood.path(), ".gitignore", "ignored-*.txt\n");
    for index in 0..6 {
        write(
            ignored_flood.path(),
            &format!("ignored-{index:02}.txt"),
            "ignored\n",
        );
    }
    write(
        ignored_flood.path(),
        "z.rs",
        "pub fn outside_bounded_set() {}\n",
    );
    let flood_limits = ProjectIndexLimits {
        max_discovered_files: 4,
        max_indexed_files: 4,
        max_text_file_bytes: 64,
        max_opaque_file_bytes: 64,
        max_total_text_bytes: 256,
        max_instruction_bytes: 64,
        max_scip_bytes: 1_024,
        max_symbols: 100,
        max_references: 100,
    };
    let flood_source =
        LinuxProjectSource::open(ignored_flood.path(), flood_limits).expect("ignored flood");
    let flood_scan = flood_source.scan().expect("ignored-flood scan");
    assert!(flood_scan.discovery_truncated);
    assert!(
        !flood_scan.files.iter().any(|file| file.path == "z.rs"),
        "ignore-aware second pass must not admit a path outside the one bounded all-path set"
    );
    assert!(
        flood_scan
            .exclusions
            .iter()
            .any(|item| item.reason == ExclusionReason::Ignored)
    );
}

#[test]
fn git_observations_are_validated_hash_bound_and_revision_auditable() {
    let project = TempDir::new().expect("project");
    let state = TempDir::new().expect("state");
    write(project.path(), "src/lib.rs", "pub fn stable() {}\n");
    let mut catalog = open_catalog(project.path(), state.path(), ProjectId::new());
    let head = "a".repeat(40);
    let clean_main = GitObservation {
        head: Some(head.clone()),
        branch: Some("main".into()),
        dirty: Some(false),
        observation_error: None,
    };
    let first_report = catalog
        .refresh_with_git(TIME_1, clean_main.clone())
        .expect("first Git-bound refresh");
    let first = catalog.current_snapshot().unwrap().unwrap();
    assert_eq!(first.git.as_ref(), Some(&clean_main));

    let repeated = catalog
        .refresh_with_git(TIME_2, clean_main)
        .expect("unchanged Git-bound refresh");
    let repeated_snapshot = catalog.current_snapshot().unwrap().unwrap();
    assert!(repeated.unchanged);
    assert_eq!(repeated.current_snapshot_sha256, first.snapshot_sha256);
    assert_eq!(repeated_snapshot.observed_at, TIME_1);

    let dirty_branch = GitObservation {
        head: Some(head),
        branch: Some("candidate/rework".into()),
        dirty: Some(true),
        observation_error: None,
    };
    let changed = catalog
        .refresh_with_git(TIME_2, dirty_branch.clone())
        .expect("changed Git observation");
    let changed_snapshot = catalog.current_snapshot().unwrap().unwrap();
    assert!(!changed.unchanged);
    assert_eq!(
        changed.current_workspace_revision,
        first_report.current_workspace_revision
    );
    assert_ne!(changed_snapshot.snapshot_sha256, first.snapshot_sha256);
    assert_eq!(
        changed_snapshot.predecessor_sha256,
        Some(first.snapshot_sha256)
    );
    assert_eq!(changed_snapshot.git.as_ref(), Some(&dirty_branch));
    assert_eq!(changed_snapshot.observed_at, TIME_2);

    let invalid = GitObservation {
        head: Some("not-an-object-id".into()),
        branch: Some("main".into()),
        dirty: Some(false),
        observation_error: None,
    };
    assert!(matches!(
        catalog.refresh_with_git(TIME_2, invalid),
        Err(ProjectCatalogError::InvalidGitObservation(_))
    ));
    assert_eq!(
        catalog
            .current_snapshot()
            .expect("valid head remains readable")
            .expect("head")
            .snapshot_sha256,
        changed_snapshot.snapshot_sha256
    );
    catalog.integrity_check().expect("Git-bound integrity");
}

#[test]
fn retained_snapshot_delta_invalidates_only_changed_paths() {
    let project = TempDir::new().expect("project");
    let state = TempDir::new().expect("state");
    write(project.path(), "a.txt", "old a\n");
    write(project.path(), "b.txt", "old b\n");
    write(project.path(), "stable.txt", "stable\n");
    let project_id = ProjectId::new();
    let mut catalog = open_catalog(project.path(), state.path(), project_id);
    catalog.refresh(TIME_1).expect("initial refresh");
    let first = catalog.current_snapshot().unwrap().unwrap();

    write(project.path(), "a.txt", "new a\n");
    write(project.path(), "c.txt", "new c\n");
    fs::remove_file(project.path().join("b.txt")).expect("remove b");
    catalog.refresh(TIME_2).expect("changed refresh");

    assert_eq!(
        catalog
            .snapshot(first.snapshot_sha256)
            .expect("historical snapshot"),
        first
    );
    let delta = catalog
        .changes_since(first.snapshot_sha256)
        .expect("snapshot delta");
    assert_eq!(delta.created_paths, vec!["c.txt"]);
    assert_eq!(delta.changed_paths, vec!["a.txt"]);
    assert_eq!(delta.deleted_paths, vec!["b.txt"]);
    assert!(!delta.unchanged);

    let current = catalog.current_snapshot().unwrap().unwrap();
    let unchanged = catalog
        .changes_since(current.snapshot_sha256)
        .expect("same-head delta");
    assert!(unchanged.unchanged);
    assert!(unchanged.created_paths.is_empty());
    assert!(unchanged.changed_paths.is_empty());
    assert!(unchanged.deleted_paths.is_empty());
}

#[test]
fn located_match_is_not_replaced_by_file_wide_lexical_anchor() {
    let project = TempDir::new().expect("project tempdir");
    let state = TempDir::new().expect("state tempdir");
    let source = format!(
        "{}pub fn target_fn() -> u32 {{ 42 }}\n",
        "// unrelated header\n".repeat(200)
    );
    write(project.path(), "src/large.rs", &source);
    let mut catalog = open_catalog(project.path(), state.path(), ProjectId::new());
    catalog.refresh(TIME_1).expect("index source");
    let snapshot = catalog.current_snapshot().unwrap().unwrap();
    let retriever = ProjectRetriever::new(&catalog);
    let regions = retriever
        .retrieve("fn target_fn", snapshot.workspace_revision, 8)
        .unwrap();
    let region = regions
        .iter()
        .find(|region| region.path == "src/large.rs")
        .unwrap();
    assert!(
        region
            .contributions
            .iter()
            .any(|item| item.lane == RetrievalLane::Exact)
    );
    assert!(
        region
            .contributions
            .iter()
            .any(|item| item.lane == RetrievalLane::LexicalBm25)
    );
    assert_eq!(
        region.start_line, 201,
        "file-wide matches must not erase the located text match"
    );
    let pack = retriever
        .compile_context_pack(
            "fn target_fn",
            snapshot.workspace_revision,
            2000,
            8,
            &["src/large.rs".into()],
            TIME_2,
        )
        .unwrap();
    assert!(pack.excerpts[0].content.contains("pub fn target_fn"));
    assert_eq!(
        pack.excerpts[0].source_sha256,
        Sha256Digest::hash(source.as_bytes())
    );
    catalog.integrity_check().expect("catalog integrity");
}

#[test]
fn symbol_location_drives_context_when_prose_query_has_no_exact_match() {
    let project = TempDir::new().expect("project tempdir");
    let state = TempDir::new().expect("state tempdir");
    let source = format!(
        "{}pub fn target_fn() -> u32 {{ 42 }}\n",
        "// unrelated header\n".repeat(200)
    );
    write(project.path(), "src/large.rs", &source);
    let mut catalog = open_catalog(project.path(), state.path(), ProjectId::new());
    catalog.refresh(TIME_1).expect("index source");
    let snapshot = catalog.current_snapshot().unwrap().unwrap();
    let retriever = ProjectRetriever::new(&catalog);
    let query = "target_fn behavior";
    let regions = retriever
        .retrieve(query, snapshot.workspace_revision, 8)
        .unwrap();
    let region = regions
        .iter()
        .find(|region| region.path == "src/large.rs")
        .unwrap();
    assert!(
        region
            .contributions
            .iter()
            .any(|item| item.lane == RetrievalLane::Symbol)
    );
    assert!(
        region
            .contributions
            .iter()
            .any(|item| item.lane == RetrievalLane::LexicalBm25)
    );
    assert!(
        !region
            .contributions
            .iter()
            .any(|item| item.lane == RetrievalLane::Exact)
    );
    let pack = retriever
        .compile_context_pack(
            query,
            snapshot.workspace_revision,
            2000,
            8,
            &["src/large.rs".into()],
            TIME_2,
        )
        .unwrap();
    assert_eq!(pack.excerpts[0].start_line, 201);
    assert!(pack.excerpts[0].content.contains("pub fn target_fn"));
    assert!(pack.receipt.estimated_tokens <= pack.receipt.token_budget);
    catalog.integrity_check().expect("catalog integrity");
}

#[test]
fn utf8_exact_search_keeps_byte_location_after_multibyte_source() {
    let project = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let source = format!(
        "{}pub fn target_fn() -> u32 {{ 42 }}\n",
        "// café 漢字 🌍\n".repeat(200)
    );
    write(project.path(), "src/large.rs", &source);
    let mut catalog = open_catalog(project.path(), state.path(), ProjectId::new());
    catalog.refresh(TIME_1).unwrap();
    let snapshot = catalog.current_snapshot().unwrap().unwrap();
    let retriever = ProjectRetriever::new(&catalog);
    let query = "FN TARGET_FN";
    let regions = retriever
        .retrieve(query, snapshot.workspace_revision, 8)
        .unwrap();
    let region = regions.iter().find(|r| r.path == "src/large.rs").unwrap();
    assert_eq!(region.start_line, 201);
    assert!(
        region
            .contributions
            .iter()
            .any(|c| c.lane == RetrievalLane::Exact)
    );
    let pack = retriever
        .compile_context_pack(
            query,
            snapshot.workspace_revision,
            2000,
            8,
            &["src/large.rs".into()],
            TIME_2,
        )
        .unwrap();
    assert_eq!(pack.excerpts[0].start_line, 201);
    assert!(pack.excerpts[0].content.contains("pub fn target_fn"));
    assert_eq!(
        pack.excerpts[0].source_sha256,
        Sha256Digest::hash(source.as_bytes())
    );
    catalog.integrity_check().unwrap();
}

#[test]
fn utf8_exact_search_replays_retained_native_location() {
    let Some(config_path) = std::env::var_os("LOCAL_AI_RETAINED_EXACT_SEARCH_CONFIG") else {
        return;
    };
    let config: serde_json::Value =
        serde_json::from_slice(&std::fs::read(config_path).unwrap()).unwrap();
    let source = std::fs::read_to_string(config["source_path"].as_str().unwrap()).unwrap();
    let expected: Sha256Digest = serde_json::from_value(config["source_sha256"].clone()).unwrap();
    assert_eq!(Sha256Digest::hash(source.as_bytes()), expected);
    let query = config["query"].as_str().unwrap();
    let offset = source.find(query).unwrap();
    let expected_line = u64::try_from(source[..offset].split('\n').count()).unwrap();
    let project = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    write(project.path(), "src/retained.rs", &source);
    let mut catalog = open_catalog(project.path(), state.path(), ProjectId::new());
    catalog.refresh(TIME_1).unwrap();
    let snapshot = catalog.current_snapshot().unwrap().unwrap();
    let retriever = ProjectRetriever::new(&catalog);
    let regions = retriever
        .retrieve(query, snapshot.workspace_revision, 8)
        .unwrap();
    let region = regions
        .iter()
        .find(|r| r.path == "src/retained.rs")
        .unwrap();
    assert_eq!(region.start_line, expected_line);
    let pack = retriever
        .compile_context_pack(
            query,
            snapshot.workspace_revision,
            8000,
            8,
            &["src/retained.rs".into()],
            TIME_2,
        )
        .unwrap();
    assert_eq!(pack.excerpts[0].start_line, expected_line);
    assert!(pack.excerpts[0].content.starts_with(query));
    assert_eq!(pack.excerpts[0].source_sha256, expected);
    catalog.integrity_check().unwrap();
}

#[test]
fn unity_generated_cache_is_excluded_without_hiding_source_or_direct_reads() {
    let root = TempDir::new().unwrap();
    write(root.path(), "Assets/Scripts/Pilot.cs", "class Pilot {}\n");
    write(root.path(), "Assets/Library/Keep.cs", "class Keep {}\n");
    write(root.path(), "ProjectSettings/ProjectVersion.txt", "m_EditorVersion: 6000.6.11f1\n");
    write(root.path(), "Library/Cache.cs", "class Generated {}\n");
    write(root.path(), "Temp/Temporary.cs", "class Temporary {}\n");
    let source = LinuxProjectSource::open(root.path(), ProjectIndexLimits::default()).unwrap();
    let before = source.scan().unwrap();
    assert!(before.files.iter().any(|f| f.path == "Assets/Scripts/Pilot.cs"));
    assert!(before.files.iter().any(|f| f.path == "Assets/Library/Keep.cs"));
    assert!(!before.files.iter().any(|f| f.path.starts_with("Library/") || f.path.starts_with("Temp/")));
    assert_eq!(source.read_verified_text("Library/Cache.cs", Sha256Digest::hash(b"class Generated {}\n"), 4096).unwrap(), "class Generated {}\n");
    write(root.path(), "Library/Cache.cs", "class UpdatedGenerated {}\n");
    assert_eq!(source.scan().unwrap().workspace_revision, before.workspace_revision);
    write(root.path(), "Assets/Scripts/Pilot.cs", "class ChangedPilot {}\n");
    assert_ne!(source.scan().unwrap().workspace_revision, before.workspace_revision);
}

#[test]
fn ordinary_library_and_temp_folders_remain_project_sources() {
    let root = TempDir::new().unwrap();
    write(root.path(), "Library/Keep.cs", "class Keep {}\n");
    write(root.path(), "Temp/Keep.cs", "class KeepTemp {}\n");
    let source = LinuxProjectSource::open(root.path(), ProjectIndexLimits::default()).unwrap();
    let scan = source.scan().unwrap();
    assert!(scan.files.iter().any(|f| f.path == "Library/Keep.cs"));
    assert!(scan.files.iter().any(|f| f.path == "Temp/Keep.cs"));
}

#[test]
fn nested_unity_cache_changes_do_not_invalidate_workspace_sources() {
    let root = TempDir::new().unwrap();
    for (path, text) in [
        ("unity/Assets/Scripts/Pilot.cs", "class Pilot {}\n"),
        ("unity/Assets/Library/Keep.cs", "class Keep {}\n"),
        ("unity/ProjectSettings/ProjectVersion.txt", "m_EditorVersion: 6000.6.12f1\n"),
        ("unity/Packages/manifest.json", "{}\n"),
        ("unity/Library/Generated.cs", "class Cache {}\n"),
        ("unity/Temp/Import.txt", "importing\n"),
        ("unity/Logs/Editor.log", "editor started\n"),
        ("Library/Keep.cs", "class OrdinaryLibrary {}\n"),
        ("other/Temp/Keep.cs", "class OrdinaryTemp {}\n"),
        ("logs/owner.log", "owner evidence\n"),
    ] { write(root.path(), path, text); }
    let source = LinuxProjectSource::open(root.path(), ProjectIndexLimits::default()).unwrap();
    let before = source.scan().unwrap();
    for path in ["unity/Assets/Scripts/Pilot.cs", "unity/Assets/Library/Keep.cs",
        "unity/ProjectSettings/ProjectVersion.txt", "unity/Packages/manifest.json",
        "Library/Keep.cs", "other/Temp/Keep.cs", "logs/owner.log"] {
        assert!(before.files.iter().any(|file| file.path == path), "missing {path}");
    }
    for path in ["unity/Library", "unity/Temp", "unity/Logs"] {
        assert!(before.exclusions.iter().any(|item| item.path.as_deref() == Some(path)
            && item.reason == local_ai_project::ExclusionReason::Generated));
    }
    write(root.path(), "unity/Library/Generated.cs", "class NewCache {}\n");
    write(root.path(), "unity/Temp/Import.txt", "still importing\n");
    write(root.path(), "unity/Logs/Editor.log", "new import results\n");
    assert_eq!(source.scan().unwrap().workspace_revision, before.workspace_revision);
    assert_eq!(source.read_verified_text("unity/Logs/Editor.log",
        Sha256Digest::hash(b"new import results\n"), 4096).unwrap(), "new import results\n");
    write(root.path(), "unity/Assets/Scripts/Pilot.cs", "class ChangedPilot {}\n");
    assert_ne!(source.scan().unwrap().workspace_revision, before.workspace_revision);
}

#[cfg(windows)]
#[test]
fn byte_locked_scan_source_is_unavailable_but_exact_reads_still_fail() {
    use std::io::{BufRead, Read, Write};
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    let root = TempDir::new().unwrap();
    write(root.path(), "locked.cs", "class Locked {}\n");
    write(root.path(), "readable.cs", "class Readable {}\n");
    let locked_path = root.path().join("locked.cs").to_string_lossy().replace('\'', "''");
    // .NET's Windows byte-range lock allows opens, then rejects reads with
    // ERROR_LOCK_VIOLATION. Use the OS-provided host without unsafe test FFI.
    let script = format!("$s=[IO.File]::Open('{locked_path}',[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::ReadWrite); $s.Lock(0,1); [Console]::WriteLine('locked'); [Console]::ReadLine() | Out-Null; $s.Unlock(0,1); $s.Dispose()");
    let mut child = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(0x08000000)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
        .spawn().unwrap();
    let mut ready = String::new();
    std::io::BufReader::new(child.stdout.take().unwrap()).read_line(&mut ready).unwrap();
    assert_eq!(ready.trim(), "locked");
    let mut probe = std::fs::File::open(root.path().join("locked.cs")).unwrap();
    assert_eq!(probe.read(&mut [0_u8; 1]).unwrap_err().raw_os_error(), Some(33));
    drop(probe);
    let source = LinuxProjectSource::open(root.path(), ProjectIndexLimits::default()).unwrap();
    let scan = source.scan().unwrap();
    assert!(scan.files.iter().any(|file| file.path == "readable.cs"));
    assert!(!scan.files.iter().any(|file| file.path == "locked.cs"));
    assert!(scan.exclusions.iter().any(|item| item.path.as_deref() == Some("locked.cs")
        && item.reason == local_ai_project::ExclusionReason::Unavailable));
    assert!(source.read_verified_text("locked.cs", Sha256Digest::hash(b"class Locked {}\n"), 4096).is_err());
    child.stdin.as_mut().unwrap().write_all(b"\n").unwrap();
    assert!(child.wait().unwrap().success());
    assert!(source.scan().unwrap().files.iter().any(|file| file.path == "locked.cs"));
}
