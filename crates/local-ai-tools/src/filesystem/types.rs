use local_ai_core::{ActionId, Sha256Digest};
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;
use thiserror::Error;

#[derive(Clone, Debug, Eq, Hash, JsonSchema, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct ProjectPath(String);

impl ProjectPath {
    pub fn parse(value: impl Into<String>) -> Result<Self, FilesystemError> {
        let value = value.into();
        // Native Windows separators are spelling, not a wider filesystem scope.
        // Normalize before the same traversal/root checks used for '/' paths.
        #[cfg(windows)]
        let value = value.replace('\\', "/");
        if value.is_empty() || value.len() > 4_096 {
            return Err(FilesystemError::InvalidPath);
        }
        if value.starts_with('/')
            || value.ends_with('/')
            || value.contains('\\')
            || value.contains('\0')
            || value
                .split('/')
                .any(|segment| segment.is_empty() || matches!(segment, "." | ".."))
        {
            return Err(FilesystemError::InvalidPath);
        }
        #[cfg(windows)]
        if value.contains(':') {
            return Err(FilesystemError::InvalidPath);
        }
        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub(crate) fn parent_and_name(&self) -> (&str, &str) {
        self.0.rsplit_once('/').unwrap_or((".", &self.0))
    }
}

#[cfg(all(test, windows))]
mod native_separator_tests {
    use super::*;
    #[test]
    fn windows_separators_preserve_relative_scope() {
        assert_eq!(ProjectPath::parse(r"Library\PackageCache\Model.cs").unwrap().as_str(), "Library/PackageCache/Model.cs");
        assert_eq!(ProjectPath::parse(r"assets\audio/file.wav").unwrap().as_str(), "assets/audio/file.wav");
        for path in [r"..\secret", r"safe\..\secret", r"\rooted", r"C:\rooted", r"C:relative", r"\\server\share\file", r"\\?\C:\file", r"file:stream", r"safe\\file", r"safe\.\file"] {
            assert!(ProjectPath::parse(path).is_err(), "{path}");
        }
    }
}

impl fmt::Display for ProjectPath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ProjectPath {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Self::parse(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

#[derive(
    Clone, Copy, Debug, Deserialize, Eq, JsonSchema, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    File,
    Directory,
    Symlink,
    Other,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    pub path: ProjectPath,
    pub kind: FileKind,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FileRead {
    pub path: ProjectPath,
    pub text: String,
    pub bytes: u64,
    pub sha256: Sha256Digest,
}

/// Exact regular-file content and mode observed through the same descriptor.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FileBytes {
    pub path: ProjectPath,
    pub content: Vec<u8>,
    pub mode: u32,
    pub sha256: Sha256Digest,
}

/// A streamed file retained in the controller's content-addressed store.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FileArtifact {
    pub path: ProjectPath,
    pub bytes: u64,
    pub mode: u32,
    pub content_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FileWriteRequest {
    pub operation_id: ActionId,
    pub path: ProjectPath,
    pub expected_sha256: Option<Sha256Digest>,
    pub text: String,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FileImportRequest {
    pub operation_id: ActionId,
    pub path: ProjectPath,
    pub expected_sha256: Option<Sha256Digest>,
    pub source_sha256: Sha256Digest,
    pub source_bytes: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FileWriteReceipt {
    pub operation_id: ActionId,
    pub path: ProjectPath,
    pub created: bool,
    pub previous_sha256: Option<Sha256Digest>,
    pub sha256: Sha256Digest,
    pub bytes: u64,
}

#[derive(Debug, Error)]
pub enum FilesystemError {
    #[error("filesystem limits must be positive")]
    InvalidLimits,
    #[error("project path is empty, absolute, oversized, or contains traversal")]
    InvalidPath,
    #[error("project root is not a directory")]
    RootNotDirectory,
    #[error("at least one canonical project write scope is required")]
    InvalidWriteScope,
    #[error("project mutation is outside the owner-approved write scope")]
    WriteOutsideScope,
    #[error("project path does not exist")]
    NotFound,
    #[error("project path is not a regular file")]
    NotAFile,
    #[error("project path is not a directory")]
    NotADirectory,
    #[error("project directory contains a non-UTF-8 name")]
    NonUtf8Name,
    #[error("project file is not UTF-8 text")]
    NonUtf8File,
    #[error("project file exceeds the configured {maximum}-byte limit")]
    FileTooLarge { maximum: usize },
    #[error("project directory exceeds the configured {maximum}-entry limit")]
    DirectoryTooLarge { maximum: usize },
    #[error("one file operation may create at most {maximum} parent directories")]
    DirectoryCreationLimit { maximum: usize },
    #[error("existing file requires its expected SHA-256 before replacement")]
    ExpectedDigestRequired,
    #[error("new file request supplied an expected SHA-256")]
    ExpectedDigestForMissingFile,
    #[error("project file changed since it was read")]
    StaleFile,
    #[error("project path resolution escaped, crossed a forbidden magic link, or raced")]
    ResolutionRejected,
    #[error("an entry appeared while creating a new file")]
    CreateConflict,
    #[error("import source length is {actual} bytes; expected {expected}")]
    SourceLengthMismatch { expected: u64, actual: u64 },
    #[error("import source SHA-256 differs from the requested object")]
    SourceDigestMismatch,
    #[error("filesystem operation failed: {0}")]
    Io(#[from] std::io::Error),
}
