use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    sync::{Arc, Mutex},
};

use ignore::WalkBuilder;
use local_ai_core::Sha256Digest;
use local_ai_host::filesystem::{FileState, OpenError, Root, file_state};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

use crate::{
    ExclusionReason, FileIdentity, FileReadability, ProjectExclusion, ProjectFile,
    ProjectFileMaterializationReceipt, ProjectIndexLimits,
};

const MAX_STABLE_SCAN_ATTEMPTS: usize = 3;
const SOURCE_POLICY_VERSION: &str = "descriptor-rooted-project-source-v7-nested-unity-cache";

const GENERATED_DIRECTORIES: &[&str] = &[
    ".git",
    ".hg",
    ".local-ai",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".svn",
    ".venv",
    ".xil",
    "__pycache__",
    "build",
    "cargo-target",
    "dist",
    "node_modules",
    "target",
    "venv",
];

const GENERATED_SUFFIXES: &[&str] = &[".cache", ".gen", ".hw", ".ip_user_files", ".runs", ".sim"];

const SECRET_NAMES: &[&str] = &[
    ".env",
    ".env.local",
    "credentials",
    "credentials.json",
    "id_dsa",
    "id_ed25519",
    "id_rsa",
    "secrets.json",
];

#[derive(Debug)]
pub struct ProjectScan {
    pub files: Vec<ProjectFile>,
    pub exclusions: Vec<ProjectExclusion>,
    pub workspace_revision: Sha256Digest,
    pub manifest_sha256: Sha256Digest,
    pub ignore_policy_sha256: Sha256Digest,
    pub discovery_truncated: bool,
    pub discovered_files: usize,
    pub indexed_text_bytes: u64,
    pub(crate) texts: BTreeMap<String, String>,
}

pub struct NativeProjectSource {
    canonical_root: PathBuf,
    root: Root,
    limits: ProjectIndexLimits,
    ignore_policy_sha256: Sha256Digest,
}

impl NativeProjectSource {
    pub fn open(
        root: impl AsRef<Path>,
        limits: ProjectIndexLimits,
    ) -> Result<Self, ProjectSourceError> {
        let limits = limits
            .validate()
            .map_err(ProjectSourceError::InvalidLimits)?;
        let root = Root::open(root.as_ref()).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotADirectory {
                ProjectSourceError::RootNotDirectory(
                    root.as_ref()
                        .canonicalize()
                        .unwrap_or_else(|_| root.as_ref().to_owned()),
                )
            } else {
                ProjectSourceError::Io(error)
            }
        })?;
        let canonical_root = root.path().to_owned();
        Ok(Self {
            canonical_root,
            root,
            limits,
            ignore_policy_sha256: ignore_policy_digest(),
        })
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.canonical_root
    }

    #[must_use]
    pub const fn limits(&self) -> ProjectIndexLimits {
        self.limits
    }

    #[must_use]
    pub const fn ignore_policy_sha256(&self) -> Sha256Digest {
        self.ignore_policy_sha256
    }

    pub fn scan(&self) -> Result<ProjectScan, ProjectSourceError> {
        self.scan_with_explicit_paths(&BTreeSet::new())
    }

    pub(crate) fn scan_with_explicit_paths(
        &self,
        explicit_paths: &BTreeSet<String>,
    ) -> Result<ProjectScan, ProjectSourceError> {
        for path in explicit_paths {
            validate_relative_path(path)?;
        }
        let mut previous = self.scan_once(explicit_paths)?;
        for _ in 1..MAX_STABLE_SCAN_ATTEMPTS {
            let current = self.scan_once(explicit_paths)?;
            if current.workspace_revision == previous.workspace_revision {
                return Ok(current);
            }
            previous = current;
        }
        Err(ProjectSourceError::UnstableWorkspace)
    }

    pub fn verify_revision(
        &self,
        expected_workspace_revision: Sha256Digest,
    ) -> Result<(), ProjectSourceError> {
        self.verify_revision_with_explicit_paths(expected_workspace_revision, &BTreeSet::new())
    }

    pub(crate) fn verify_revision_with_explicit_paths(
        &self,
        expected_workspace_revision: Sha256Digest,
        explicit_paths: &BTreeSet<String>,
    ) -> Result<(), ProjectSourceError> {
        let actual = self
            .scan_with_explicit_paths(explicit_paths)?
            .workspace_revision;
        if actual != expected_workspace_revision {
            return Err(ProjectSourceError::RevisionChanged {
                expected: expected_workspace_revision,
                actual,
            });
        }
        Ok(())
    }

    pub fn read_verified_text(
        &self,
        path: &str,
        expected_sha256: Sha256Digest,
        maximum_bytes: u64,
    ) -> Result<String, ProjectSourceError> {
        validate_relative_path(path)?;
        let (mut file, stat_before) = self.open_regular(path)?;
        if stat_before.size < 0 {
            return Err(ProjectSourceError::InvalidFileSize(path.into()));
        }
        let observed = u64::try_from(stat_before.size)
            .map_err(|_| ProjectSourceError::InvalidFileSize(path.into()))?;
        if observed > maximum_bytes {
            return Err(ProjectSourceError::FileTooLarge {
                path: path.into(),
                maximum: maximum_bytes,
                observed,
            });
        }
        let bytes = read_bounded(&mut file, maximum_bytes, path)?;
        let stat_after = file_state(&file)?;
        if file_identity(&stat_before) != file_identity(&stat_after) {
            return Err(ProjectSourceError::SourceChangedDuringRead(path.into()));
        }
        let actual = Sha256Digest::hash(&bytes);
        if actual != expected_sha256 {
            return Err(ProjectSourceError::SourceDigestChanged {
                path: path.into(),
                expected: expected_sha256,
                actual,
            });
        }
        String::from_utf8(bytes).map_err(|_| ProjectSourceError::NonUtf8(path.into()))
    }

    /// Stream one manifest-bound regular file into an isolated destination
    /// without following links or buffering the complete file in memory.
    pub fn copy_verified_file_to(
        &self,
        file: &ProjectFile,
        maximum_bytes: u64,
        output: &mut dyn Write,
    ) -> Result<ProjectFileMaterializationReceipt, ProjectSourceError> {
        validate_relative_path(&file.path)?;
        if file.size_bytes > maximum_bytes {
            return Err(ProjectSourceError::FileTooLarge {
                path: file.path.clone(),
                maximum: maximum_bytes,
                observed: file.size_bytes,
            });
        }
        let (mut source, stat_before) = self.open_regular(&file.path)?;
        let observed_size = u64::try_from(stat_before.size)
            .map_err(|_| ProjectSourceError::InvalidFileSize(file.path.clone()))?;
        if observed_size != file.size_bytes {
            return Err(ProjectSourceError::SourceChangedDuringRead(
                file.path.clone(),
            ));
        }
        let source_mode = stat_before.mode;
        let mut hasher = Sha256::new();
        let mut observed = 0_u64;
        let mut buffer = vec![0_u8; 256 * 1024].into_boxed_slice();
        loop {
            let read = source.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            observed = observed.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
            if observed > file.size_bytes {
                return Err(ProjectSourceError::SourceChangedDuringRead(
                    file.path.clone(),
                ));
            }
            hasher.update(&buffer[..read]);
            output.write_all(&buffer[..read])?;
        }
        let stat_after = file_state(&source)?;
        let content_sha256 = Sha256Digest::from_bytes(hasher.finalize().into());
        if observed != file.size_bytes
            || content_sha256 != file.content_sha256
            || file_identity(&stat_before) != file_identity(&stat_after)
            || stat_after.mode != source_mode
        {
            return Err(ProjectSourceError::SourceChangedDuringRead(
                file.path.clone(),
            ));
        }
        Ok(ProjectFileMaterializationReceipt {
            path: file.path.clone(),
            size_bytes: observed,
            content_sha256,
            source_mode,
        })
    }

    /// Digest a mutation target without admitting its bytes into model-visible
    /// project text. This also covers paths intentionally excluded as secrets.
    pub fn digest_regular_file(
        &self,
        path: &str,
        maximum_bytes: u64,
    ) -> Result<Option<(Sha256Digest, u64)>, ProjectSourceError> {
        validate_relative_path(path)?;
        let (mut file, stat_before) = match self.open_regular(path) {
            Ok(value) => value,
            Err(ProjectSourceError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let size_bytes = u64::try_from(stat_before.size)
            .map_err(|_| ProjectSourceError::InvalidFileSize(path.into()))?;
        if size_bytes > maximum_bytes {
            return Err(ProjectSourceError::FileTooLarge {
                path: path.into(),
                maximum: maximum_bytes,
                observed: size_bytes,
            });
        }
        let digest = digest_stream(&mut file, size_bytes, path)?;
        let stat_after = file_state(&file)?;
        if file_identity(&stat_before) != file_identity(&stat_after) {
            return Err(ProjectSourceError::SourceChangedDuringRead(path.into()));
        }
        Ok(Some((digest, size_bytes)))
    }

    #[allow(clippy::too_many_lines)]
    fn scan_once(
        &self,
        explicit_paths: &BTreeSet<String>,
    ) -> Result<ProjectScan, ProjectSourceError> {
        let generated = Arc::new(Mutex::new(BTreeSet::<String>::new()));
        // Only recognized Unity roots have these generated directories. A
        // user-authored Library elsewhere remains ordinary project content.

        // The unfiltered walk defines the one authoritative bounded path set.
        // Later ignore-aware discovery may select only from this set, so an
        // ignored-file flood cannot make the two passes enforce different
        // discovery ceilings.
        let mut all_builder = WalkBuilder::new(&self.canonical_root);
        let canonical_root = self.canonical_root.clone();
        let generated_all = Arc::clone(&generated);
        all_builder
            .standard_filters(false)
            .hidden(false)
            .parents(false)
            .git_global(false)
            .follow_links(false)
            .same_file_system(true)
            .sort_by_file_path(std::cmp::Ord::cmp)
            .filter_entry(move |entry| {
                let Ok(relative) = entry.path().strip_prefix(&canonical_root) else {
                    return false;
                };
                if !relative.as_os_str().is_empty() && (generated_directory(relative) || (entry.file_type().is_some_and(|kind| kind.is_dir()) && unity_generated_directory(&canonical_root, relative))) {
                    if let Some(path) = normalized_relative(relative) {
                        generated_all
                            .lock()
                            .expect("generated-path receipt mutex")
                            .insert(path);
                    }
                    return false;
                }
                true
            });
        let mut exclusions = Vec::new();
        let mut bounded_paths = BTreeSet::new();
        let mut discovery_truncated = false;
        let mut discovered_files = 0_usize;
        for entry in all_builder.build() {
            let Ok(entry) = entry else {
                exclusions.push(exclusion(None, ExclusionReason::Unavailable, None));
                continue;
            };
            let Ok(relative) = entry.path().strip_prefix(&self.canonical_root) else {
                continue;
            };
            if relative.as_os_str().is_empty()
                || entry.file_type().is_some_and(|kind| kind.is_dir())
            {
                continue;
            }
            discovered_files = discovered_files.saturating_add(1);
            let Some(path) = normalized_relative(relative) else {
                exclusions.push(exclusion(None, ExclusionReason::Unavailable, None));
                continue;
            };
            if discovered_files > self.limits.max_discovered_files {
                discovery_truncated = true;
                exclusions.push(exclusion(
                    (!secret_path(&path)).then_some(path.as_str()),
                    ExclusionReason::FileCountLimit,
                    None,
                ));
                break;
            }
            bounded_paths.insert(path);
        }

        let mut builder = WalkBuilder::new(&self.canonical_root);
        let canonical_root = self.canonical_root.clone();
        let generated_filtered = Arc::clone(&generated);
        builder
            .standard_filters(true)
            .hidden(false)
            .parents(false)
            .git_global(false)
            .follow_links(false)
            .same_file_system(true)
            .sort_by_file_path(std::cmp::Ord::cmp)
            .filter_entry(move |entry| {
                let Ok(relative) = entry.path().strip_prefix(&canonical_root) else {
                    return false;
                };
                if !relative.as_os_str().is_empty() && (generated_directory(relative) || (entry.file_type().is_some_and(|kind| kind.is_dir()) && unity_generated_directory(&canonical_root, relative))) {
                    if let Some(path) = normalized_relative(relative) {
                        generated_filtered
                            .lock()
                            .expect("generated-path receipt mutex")
                            .insert(path);
                    }
                    return false;
                }
                true
            });

        let mut candidates = Vec::new();
        let mut filtered_paths = BTreeSet::new();
        for entry in builder.build() {
            let Ok(entry) = entry else {
                exclusions.push(exclusion(None, ExclusionReason::Unavailable, None));
                continue;
            };
            let Ok(relative) = entry.path().strip_prefix(&self.canonical_root) else {
                continue;
            };
            if relative.as_os_str().is_empty()
                || entry.file_type().is_some_and(|kind| kind.is_dir())
            {
                continue;
            }
            let Some(path) = normalized_relative(relative) else {
                exclusions.push(exclusion(None, ExclusionReason::Unavailable, None));
                continue;
            };
            if !bounded_paths.contains(&path) {
                continue;
            }
            filtered_paths.insert(path.clone());
            if entry.file_type().is_some_and(|kind| kind.is_symlink()) {
                exclusions.push(exclusion(Some(&path), ExclusionReason::Symlink, None));
                continue;
            }
            if !entry.file_type().is_some_and(|kind| kind.is_file()) {
                exclusions.push(exclusion(Some(&path), ExclusionReason::SpecialFile, None));
                continue;
            }
            candidates.push(path);
        }
        candidates.sort();

        // An exact path published through a durable controller mutation is a
        // candidate project file even when a generic path policy classifies
        // one of its parent directories as generated. This promotes only the
        // recorded file, never neighboring compiler or tool output. All
        // normal secret, type, size, and aggregate resource checks below still
        // apply.
        let mut explicit_candidates = Vec::new();
        for path in explicit_paths {
            if secret_path(path) {
                exclusions.push(exclusion(
                    None,
                    ExclusionReason::SecretPath,
                    Some("secret_path"),
                ));
                continue;
            }
            filtered_paths.insert(path.clone());
            explicit_candidates.push(path.clone());
        }
        explicit_candidates.extend(
            candidates
                .into_iter()
                .filter(|path| !explicit_paths.contains(path)),
        );
        let candidates = explicit_candidates;

        // No ignored content is opened. Only normalized paths from the same
        // bounded set are compared, and known secret path names remain hidden.
        for path in bounded_paths.difference(&filtered_paths) {
            if secret_path(path) {
                exclusions.push(exclusion(
                    None,
                    ExclusionReason::SecretPath,
                    Some("secret_path"),
                ));
            } else {
                exclusions.push(exclusion(Some(path), ExclusionReason::Ignored, None));
            }
        }
        for path in generated
            .lock()
            .expect("generated-path receipt mutex")
            .iter()
        {
            exclusions.push(exclusion(Some(path), ExclusionReason::Generated, None));
        }

        let mut files = Vec::new();
        let mut texts = BTreeMap::new();
        let mut indexed_text_bytes = 0_u64;
        for path in candidates {
            if files.len() >= self.limits.max_indexed_files {
                exclusions.push(exclusion(
                    Some(&path),
                    ExclusionReason::FileCountLimit,
                    None,
                ));
                continue;
            }
            if secret_path(&path) {
                exclusions.push(exclusion(
                    None,
                    ExclusionReason::SecretPath,
                    Some("secret_path"),
                ));
                continue;
            }
            let classification = classify_path(&path);
            let (mut file, stat_before) = match self.open_regular(&path) {
                Ok(value) => value,
                Err(ProjectSourceError::ResolutionRejected(_)) => {
                    exclusions.push(exclusion(Some(&path), ExclusionReason::Symlink, None));
                    continue;
                }
                Err(ProjectSourceError::NotRegular(_)) => {
                    exclusions.push(exclusion(Some(&path), ExclusionReason::SpecialFile, None));
                    continue;
                }
                Err(ProjectSourceError::Io(_)) => {
                    exclusions.push(exclusion(Some(&path), ExclusionReason::Unavailable, None));
                    continue;
                }
                Err(error) => return Err(error),
            };
            let size_bytes = u64::try_from(stat_before.size)
                .map_err(|_| ProjectSourceError::InvalidFileSize(path.clone()))?;
            match classification {
                PathClassification::Unsupported => {
                    exclusions.push(exclusion(Some(&path), ExclusionReason::Unsupported, None));
                }
                PathClassification::Opaque(format) => {
                    if size_bytes > self.limits.max_opaque_file_bytes {
                        exclusions.push(exclusion(Some(&path), ExclusionReason::Oversized, None));
                        continue;
                    }
                    let Some(digest) = scan_read(digest_stream(&mut file, size_bytes, &path), &path, &mut exclusions)? else { continue; };
                    let Some(stat_after) = scan_read(file_state(&file).map_err(ProjectSourceError::Io), &path, &mut exclusions)? else { continue; };
                    if file_identity(&stat_before) != file_identity(&stat_after) {
                        return Err(ProjectSourceError::SourceChangedDuringRead(path));
                    }
                    files.push(ProjectFile {
                        path,
                        size_bytes,
                        content_sha256: digest,
                        language: None,
                        line_count: None,
                        readability: FileReadability::OpaqueMetadata,
                        artifact_format: Some(format.into()),
                        identity: file_identity(&stat_after),
                    });
                }
                PathClassification::Text(language) => {
                    if size_bytes > self.limits.max_text_file_bytes {
                        exclusions.push(exclusion(Some(&path), ExclusionReason::Oversized, None));
                        continue;
                    }
                    if indexed_text_bytes.saturating_add(size_bytes)
                        > self.limits.max_total_text_bytes
                    {
                        exclusions.push(exclusion(
                            Some(&path),
                            ExclusionReason::TotalByteLimit,
                            None,
                        ));
                        continue;
                    }
                    let Some(bytes) = scan_read(read_bounded(&mut file, self.limits.max_text_file_bytes, &path), &path, &mut exclusions)? else { continue; };
                    let Some(stat_after) = scan_read(file_state(&file).map_err(ProjectSourceError::Io), &path, &mut exclusions)? else { continue; };
                    if file_identity(&stat_before) != file_identity(&stat_after) {
                        return Err(ProjectSourceError::SourceChangedDuringRead(path));
                    }
                    if bytes.contains(&0) {
                        exclusions.push(exclusion(Some(&path), ExclusionReason::NonUtf8, None));
                        continue;
                    }
                    let Ok(text) = String::from_utf8(bytes) else {
                        exclusions.push(exclusion(Some(&path), ExclusionReason::NonUtf8, None));
                        continue;
                    };
                    let digest = Sha256Digest::hash(text.as_bytes());
                    let line_count = u64::try_from(text.lines().count()).unwrap_or(u64::MAX);
                    indexed_text_bytes = indexed_text_bytes.saturating_add(size_bytes);
                    files.push(ProjectFile {
                        path: path.clone(),
                        size_bytes,
                        content_sha256: digest,
                        language: language.map(str::to_owned),
                        line_count: Some(line_count),
                        readability: FileReadability::Text,
                        artifact_format: None,
                        identity: file_identity(&stat_after),
                    });
                    texts.insert(path, text);
                }
            }
        }
        files.sort_by(|left, right| left.path.cmp(&right.path));
        exclusions.sort_by(|left, right| {
            left.reason
                .cmp(&right.reason)
                .then_with(|| left.path_sha256.cmp(&right.path_sha256))
        });
        exclusions.dedup_by(|left, right| {
            left.reason == right.reason
                && left.path_sha256 == right.path_sha256
                && left.secret_category == right.secret_category
        });
        let manifest_sha256 = manifest_digest(&files);
        let workspace_revision = workspace_digest(manifest_sha256, self.ignore_policy_sha256);
        Ok(ProjectScan {
            files,
            exclusions,
            workspace_revision,
            manifest_sha256,
            ignore_policy_sha256: self.ignore_policy_sha256,
            discovery_truncated,
            discovered_files,
            indexed_text_bytes,
            texts,
        })
    }

    fn open_regular(&self, path: &str) -> Result<(File, FileState), ProjectSourceError> {
        validate_relative_path(path)?;
        self.root.open_read(path).map_err(|error| match error {
            OpenError::InvalidRelativePath => ProjectSourceError::InvalidRelativePath(path.into()),
            OpenError::ResolutionRejected => ProjectSourceError::ResolutionRejected(path.into()),
            OpenError::NotRegular => ProjectSourceError::NotRegular(path.into()),
            OpenError::Io(error) => ProjectSourceError::Io(error),
        })
    }
}

enum PathClassification {
    Text(Option<&'static str>),
    Opaque(&'static str),
    Unsupported,
}

fn classify_path(path: &str) -> PathClassification {
    let path = Path::new(path);
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or_default();
    let lowercase_name = name.to_ascii_lowercase();
    let extension = path
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let opaque = match extension.as_str() {
        "bit" => Some("vivado_bitstream"),
        "bin" => Some("firmware_binary"),
        "dcp" => Some("vivado_checkpoint"),
        "elf" => Some("executable_firmware"),
        "pdi" => Some("versal_programmable_device_image"),
        "rbf" => Some("raw_binary_file"),
        "sof" => Some("quartus_programming_file"),
        "xclbin" => Some("xilinx_accelerator_binary"),
        "xsa" => Some("xilinx_support_archive"),
        _ => None,
    };
    if let Some(format) = opaque {
        return PathClassification::Opaque(format);
    }
    let language = classify_text_language(&extension);
    if language.is_some()
        || matches!(
            lowercase_name.as_str(),
            "agents.md"
                | "agents.override.md"
                | "claude.md"
                | "gemini.md"
                | "dockerfile"
                | "makefile"
                | "cmakelists.txt"
                | "gemfile"
                | "justfile"
                | "license"
                | "notice"
                | "procfile"
                | "rakefile"
                | "readme"
                | "requirements.lock"
                | "requirements.txt"
        )
        || lowercase_name.ends_with(".instructions.md")
    {
        PathClassification::Text(language)
    } else {
        PathClassification::Unsupported
    }
}

pub(crate) fn classify_text_language(extension: &str) -> Option<&'static str> {
    match extension {
        "rs" => Some("Rust"),
        "py" | "pyi" => Some("Python"),
        "c" | "h" => Some("C"),
        "cc" | "cpp" | "cxx" | "hpp" | "hh" => Some("C++"),
        "v" | "vh" | "sv" | "svh" => Some("SystemVerilog"),
        "vhd" | "vhdl" => Some("VHDL"),
        "js" | "jsx" | "mjs" | "cjs" => Some("JavaScript"),
        "ts" | "tsx" | "mts" | "cts" => Some("TypeScript"),
        "java" => Some("Java"),
        "go" => Some("Go"),
        "cs" => Some("C#"),
        "sh" | "bash" | "zsh" | "fish" => Some("Shell"),
        "ps1" | "psm1" => Some("PowerShell"),
        "asm" | "s" => Some("Assembly"),
        "rb" => Some("Ruby"),
        "php" => Some("PHP"),
        "swift" => Some("Swift"),
        "kt" | "kts" => Some("Kotlin"),
        "scala" | "sc" => Some("Scala"),
        "lua" => Some("Lua"),
        "r" => Some("R"),
        "pl" | "pm" => Some("Perl"),
        "ex" | "exs" => Some("Elixir"),
        "erl" | "hrl" => Some("Erlang"),
        "dart" => Some("Dart"),
        "zig" => Some("Zig"),
        "hs" | "lhs" => Some("Haskell"),
        "ml" | "mli" => Some("OCaml"),
        "fs" | "fsx" | "fsi" => Some("F#"),
        "clj" | "cljs" | "cljc" | "edn" => Some("Clojure"),
        "lisp" | "cl" => Some("Lisp"),
        "sol" => Some("Solidity"),
        "nix" => Some("Nix"),
        "groovy" | "gradle" => Some("Groovy"),
        "proto" => Some("Protocol Buffers"),
        "sql" => Some("SQL"),
        "gql" | "graphql" => Some("GraphQL"),
        "md" => Some("Markdown"),
        "rst" => Some("reStructuredText"),
        "adoc" | "asciidoc" => Some("AsciiDoc"),
        "json" | "ipynb" => Some("JSON"),
        "jsonl" | "ndjson" => Some("JSON Lines"),
        "csv" | "tsv" => Some("Delimited data"),
        "toml" => Some("TOML"),
        "yaml" | "yml" => Some("YAML"),
        "hcl" | "tf" | "tfvars" => Some("HCL"),
        "cfg" | "conf" | "config" | "properties" | "lock" | "ini" | "qsf" | "prj" | "coe"
        | "mem" | "mif" | "bmm" | "ld" => Some("Configuration"),
        "diff" | "patch" => Some("Patch"),
        "html" | "htm" => Some("HTML"),
        "css" | "scss" | "sass" | "less" => Some("CSS"),
        "vue" | "svelte" => Some("Web component"),
        "tcl" => Some("Tcl"),
        "xdc" | "sdc" | "ucf" => Some("FPGA constraints"),
        "xpr" => Some("Vivado project"),
        "xci" => Some("Vivado IP"),
        "bd" => Some("Vivado block design"),
        "rpt" | "jou" | "log" | "map" | "txt" => Some("Text"),
        "xml" | "hwh" | "mmi" => Some("XML"),
        _ => None,
    }
}

fn unity_generated_directory(root: &Path, path: &Path) -> bool {
    // The selected workspace may wrap one or several Unity projects. Only a
    // cache directly inside a marker-confirmed Unity root is generated; an
    // Assets/Library or unrelated Library directory remains ordinary source.
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else { return false; };
    if !["Library", "Temp", "Logs"].iter().any(|generated| name.eq_ignore_ascii_case(generated)) {
        return false;
    }
    let parent = root.join(path.parent().unwrap_or(Path::new("")));
    parent.join("Assets").is_dir() && parent.join("ProjectSettings/ProjectVersion.txt").is_file()
}

fn scan_read<T>(
    result: Result<T, ProjectSourceError>,
    path: &str,
    exclusions: &mut Vec<ProjectExclusion>,
) -> Result<Option<T>, ProjectSourceError> {
    match result {
        #[cfg(windows)]
        Err(ProjectSourceError::Io(error)) if matches!(error.raw_os_error(), Some(32 | 33)) => {
            // A byte-range lock can begin after open_read succeeds. Treat it
            // exactly like an unavailable open during discovery: retain the
            // path exclusion, never index partial bytes or invent a digest.
            // Exact reads/materialization keep their normal error behavior.
            exclusions.push(exclusion(Some(path), ExclusionReason::Unavailable, None));
            Ok(None)
        }
        Ok(value) => Ok(Some(value)),
        Err(error) => Err(error),
    }
}

fn generated_directory(path: &Path) -> bool {
    path.components().any(|component| {
        let Component::Normal(value) = component else {
            return false;
        };
        let name = value.to_string_lossy().to_ascii_lowercase();
        GENERATED_DIRECTORIES.contains(&name.as_str())
            || GENERATED_SUFFIXES
                .iter()
                .any(|suffix| name.ends_with(suffix))
    })
}

fn secret_path(path: &str) -> bool {
    let path = Path::new(path);
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let extension = path
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let secret_directory = path.components().any(|component| {
        matches!(component, Component::Normal(value) if matches!(value.to_string_lossy().to_ascii_lowercase().as_str(), "secrets" | ".secrets"))
    });
    SECRET_NAMES.contains(&name.as_str())
        || secret_directory
        || matches!(extension.as_str(), "key" | "pem" | "p12" | "pfx")
}

fn normalized_relative(path: &Path) -> Option<String> {
    if path.as_os_str().is_empty()
        || path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return None;
    }
    let value = path.to_str()?.replace('\\', "/");
    validate_relative_path(&value).ok()?;
    Some(value)
}

fn validate_relative_path(path: &str) -> Result<(), ProjectSourceError> {
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\\')
        || path.as_bytes().contains(&0)
        || Path::new(path)
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(ProjectSourceError::InvalidRelativePath(path.into()));
    }
    Ok(())
}

fn read_bounded(file: &mut File, maximum: u64, path: &str) -> Result<Vec<u8>, ProjectSourceError> {
    let capacity = usize::try_from(maximum.min(8 * 1024 * 1024)).unwrap_or(0);
    let mut bytes = Vec::with_capacity(capacity);
    file.take(maximum.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > maximum {
        return Err(ProjectSourceError::FileTooLarge {
            path: path.into(),
            maximum,
            observed: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        });
    }
    Ok(bytes)
}

fn digest_stream(
    file: &mut File,
    expected_bytes: u64,
    path: &str,
) -> Result<Sha256Digest, ProjectSourceError> {
    let mut hasher = Sha256::new();
    let mut observed = 0_u64;
    let mut buffer = vec![0_u8; 256 * 1024].into_boxed_slice();
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        observed = observed.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
        if observed > expected_bytes {
            return Err(ProjectSourceError::SourceChangedDuringRead(path.into()));
        }
        hasher.update(&buffer[..read]);
    }
    if observed != expected_bytes {
        return Err(ProjectSourceError::SourceChangedDuringRead(path.into()));
    }
    Ok(Sha256Digest::from_bytes(hasher.finalize().into()))
}

fn file_identity(stat: &FileState) -> FileIdentity {
    FileIdentity {
        device: stat.device,
        inode: stat.inode,
        modified_seconds: stat.modified_seconds,
        modified_nanoseconds: stat.modified_nanoseconds,
        changed_seconds: stat.changed_seconds,
        changed_nanoseconds: stat.changed_nanoseconds,
    }
}

fn exclusion(
    path: Option<&str>,
    reason: ExclusionReason,
    secret_category: Option<&str>,
) -> ProjectExclusion {
    ProjectExclusion {
        path: path.map(str::to_owned),
        path_sha256: Sha256Digest::hash(path.unwrap_or("redacted-secret-path").as_bytes()),
        reason,
        secret_category: secret_category.map(str::to_owned),
    }
}

fn manifest_digest(files: &[ProjectFile]) -> Sha256Digest {
    let mut hasher = Sha256::new();
    hasher.update(b"local-ai-project-manifest-v1\0");
    for file in files {
        hasher.update(file.path.as_bytes());
        hasher.update([0]);
        hasher.update(file.size_bytes.to_le_bytes());
        hasher.update(file.content_sha256.as_bytes());
        hasher.update([match file.readability {
            FileReadability::Text => 1,
            FileReadability::OpaqueMetadata => 2,
        }]);
    }
    Sha256Digest::from_bytes(hasher.finalize().into())
}

fn workspace_digest(
    manifest_sha256: Sha256Digest,
    ignore_policy_sha256: Sha256Digest,
) -> Sha256Digest {
    let mut hasher = Sha256::new();
    hasher.update(b"local-ai-authorized-workspace-v1\0");
    hasher.update(manifest_sha256.as_bytes());
    hasher.update(ignore_policy_sha256.as_bytes());
    Sha256Digest::from_bytes(hasher.finalize().into())
}

fn ignore_policy_digest() -> Sha256Digest {
    let mut hasher = Sha256::new();
    hasher.update(SOURCE_POLICY_VERSION.as_bytes());
    hasher.update(
        b"\0ignore=repo-local;hidden=false;parents=false;global=false;links=false;same-fs=true\0",
    );
    for name in GENERATED_DIRECTORIES {
        hasher.update(name.as_bytes());
        hasher.update([0]);
    }
    for suffix in GENERATED_SUFFIXES {
        hasher.update(suffix.as_bytes());
        hasher.update([0]);
    }
    Sha256Digest::from_bytes(hasher.finalize().into())
}

#[derive(Debug, Error)]
pub enum ProjectSourceError {
    #[error("invalid project-index limits: {0}")]
    InvalidLimits(&'static str),
    #[error("project root is not a directory: {0}")]
    RootNotDirectory(PathBuf),
    #[error("project path is not a normalized relative path: {0}")]
    InvalidRelativePath(String),
    #[error("project source is not a regular file: {0}")]
    NotRegular(String),
    #[error("project source resolution rejected a link or escape: {0}")]
    ResolutionRejected(String),
    #[error("project source has an invalid size: {0}")]
    InvalidFileSize(String),
    #[error("project source {path} is {observed} bytes; maximum is {maximum}")]
    FileTooLarge {
        path: String,
        maximum: u64,
        observed: u64,
    },
    #[error("project source changed during its bounded read: {0}")]
    SourceChangedDuringRead(String),
    #[error("project source {path} digest changed: expected {expected}, actual {actual}")]
    SourceDigestChanged {
        path: String,
        expected: Sha256Digest,
        actual: Sha256Digest,
    },
    #[error("project source is not UTF-8: {0}")]
    NonUtf8(String),
    #[error("project changed during all bounded stable-scan attempts")]
    UnstableWorkspace,
    #[error("project revision changed: expected {expected}, actual {actual}")]
    RevisionChanged {
        expected: Sha256Digest,
        actual: Sha256Digest,
    },
    #[error(transparent)]
    Io(#[from] std::io::Error),
}
