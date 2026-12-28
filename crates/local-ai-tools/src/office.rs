use local_ai_core::Sha256Digest;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs,
    io::Read,
    path::{Component, Path, PathBuf},
};
#[cfg(target_os = "linux")]
use std::{fs::File, os::unix::fs::MetadataExt};
use thiserror::Error;

pub const OFFICE_RENDER_MANIFEST_VERSION: u32 = 1;
pub const OFFICE_SPEC_VERSION: u32 = 1;
pub const OFFICE_VISUAL_APPROVAL_VERSION: u32 = 1;
pub const MAXIMUM_OFFICE_RENDER_PAGES: usize = 500;
pub const MAXIMUM_OFFICE_RENDER_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum OfficeArtifactFormat {
    Docx,
    Pptx,
    Odp,
}

impl OfficeArtifactFormat {
    fn extension(self) -> &'static str {
        match self {
            Self::Docx => "docx",
            Self::Pptx => "pptx",
            Self::Odp => "odp",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct OfficeRenderFile {
    pub path: String,
    pub bytes: u64,
    pub sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct OfficeRenderedPage {
    pub index: u32,
    pub path: String,
    pub bytes: u64,
    pub sha256: Sha256Digest,
    pub width: u32,
    pub height: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct OfficeRenderManifest {
    pub version: u32,
    pub spec_version: u32,
    pub input_path: String,
    pub format: OfficeArtifactFormat,
    pub artifact_sha256: Sha256Digest,
    pub output_directory: String,
    pub render_dpi: u32,
    pub libreoffice_version: String,
    pub renderer_version: String,
    pub renderer_sha256: Sha256Digest,
    pub pdf: OfficeRenderFile,
    pub pages: Vec<OfficeRenderedPage>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct VerifiedOfficeRender {
    pub manifest: OfficeRenderManifest,
    pub manifest_sha256: Sha256Digest,
    pub generator_identity_sha256: Sha256Digest,
    pub renderer_identity_sha256: Sha256Digest,
    pub total_render_bytes: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OfficeVisualDecision {
    Approved,
    Rejected,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct OfficeVisualApprovalRequest {
    pub version: u32,
    pub artifact_sha256: Sha256Digest,
    pub render_manifest_sha256: Sha256Digest,
    pub criteria_sha256: Sha256Digest,
    pub generator_identity_sha256: Sha256Digest,
    pub renderer_identity_sha256: Sha256Digest,
    pub reviewer_identity_sha256: Sha256Digest,
    pub decision: OfficeVisualDecision,
    pub findings: Vec<String>,
    pub reviewed_at_ms: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct OfficeVisualApproval {
    pub request: OfficeVisualApprovalRequest,
    pub approval_sha256: Sha256Digest,
}

impl OfficeVisualApproval {
    pub fn admit(
        verified: &VerifiedOfficeRender,
        request: OfficeVisualApprovalRequest,
    ) -> Result<Self, OfficeQaError> {
        if request.version != OFFICE_VISUAL_APPROVAL_VERSION {
            return Err(OfficeQaError::InvalidApprovalVersion);
        }
        if request.artifact_sha256 != verified.manifest.artifact_sha256
            || request.render_manifest_sha256 != verified.manifest_sha256
            || request.generator_identity_sha256 != verified.generator_identity_sha256
            || request.renderer_identity_sha256 != verified.renderer_identity_sha256
        {
            return Err(OfficeQaError::StaleApproval);
        }
        if request.reviewer_identity_sha256 == request.generator_identity_sha256
            || request.reviewer_identity_sha256 == request.renderer_identity_sha256
        {
            return Err(OfficeQaError::ReviewerNotIndependent);
        }
        if request.findings.len() > 32
            || request.findings.iter().any(|finding| {
                finding.is_empty() || finding.len() > 2_048 || finding.chars().any(char::is_control)
            })
            || request.findings.iter().map(String::len).sum::<usize>() > 16 * 1024
        {
            return Err(OfficeQaError::InvalidFindings);
        }
        let approval_sha256 = digest_json(&request)?;
        Ok(Self {
            request,
            approval_sha256,
        })
    }

    #[must_use]
    pub fn accepts_current(&self, verified: &VerifiedOfficeRender) -> bool {
        self.request.decision == OfficeVisualDecision::Approved
            && self.request.artifact_sha256 == verified.manifest.artifact_sha256
            && self.request.render_manifest_sha256 == verified.manifest_sha256
            && self.request.generator_identity_sha256 == verified.generator_identity_sha256
            && self.request.renderer_identity_sha256 == verified.renderer_identity_sha256
            && digest_json(&self.request).ok() == Some(self.approval_sha256)
    }
}

pub fn verify_office_render_evidence(
    workspace_root: &Path,
    manifest_relative_path: &str,
    expected_manifest_sha256: Sha256Digest,
    generator_identity_sha256: Sha256Digest,
) -> Result<VerifiedOfficeRender, OfficeQaError> {
    let root_metadata = fs::symlink_metadata(workspace_root)?;
    if !root_metadata.file_type().is_dir() || root_metadata.file_type().is_symlink() {
        return Err(OfficeQaError::InvalidWorkspace);
    }
    let canonical_root = workspace_root.canonicalize()?;
    #[cfg(windows)]
    let native_root = local_ai_host::filesystem::Root::open(&canonical_root)?;
    let manifest_relative = bounded_relative_path(manifest_relative_path)?;
    if manifest_relative.file_name().and_then(|name| name.to_str()) != Some("manifest.json") {
        return Err(OfficeQaError::InvalidManifestPath);
    }
    reject_symlink_components(&canonical_root, &manifest_relative)?;
    #[cfg(windows)]
    let _manifest_parent = pin_evidence_parent(&native_root, &manifest_relative)?;
    let manifest_path = canonical_root.join(&manifest_relative);
    let manifest_bytes = read_stable_regular(&manifest_path, 2 * 1024 * 1024)?;
    if Sha256Digest::hash(&manifest_bytes) != expected_manifest_sha256 {
        return Err(OfficeQaError::ManifestHashMismatch);
    }
    let manifest: OfficeRenderManifest = serde_json::from_slice(&manifest_bytes)?;
    validate_manifest_header(&manifest)?;
    let output_directory = bounded_relative_path(&manifest.output_directory)?;
    if manifest_relative.parent() != Some(output_directory.as_path()) {
        return Err(OfficeQaError::InvalidManifestPath);
    }
    let artifact_relative = bounded_relative_path(&manifest.input_path)?;
    if artifact_relative
        .extension()
        .and_then(|value| value.to_str())
        != Some(manifest.format.extension())
    {
        return Err(OfficeQaError::InvalidArtifactPath);
    }
    reject_symlink_components(&canonical_root, &artifact_relative)?;
    #[cfg(windows)]
    let _artifact_parent = pin_evidence_parent(&native_root, &artifact_relative)?;
    let artifact = read_stable_regular(
        &canonical_root.join(&artifact_relative),
        MAXIMUM_OFFICE_RENDER_BYTES,
    )?;
    if Sha256Digest::hash(&artifact) != manifest.artifact_sha256 {
        return Err(OfficeQaError::ArtifactHashMismatch);
    }

    let output_path = canonical_root.join(&output_directory);
    let output_metadata = fs::symlink_metadata(&output_path)?;
    if !output_metadata.file_type().is_dir() || output_metadata.file_type().is_symlink() {
        return Err(OfficeQaError::InvalidRenderDirectory);
    }
    let mut expected_entries = BTreeSet::from(["manifest.json".to_owned()]);
    if manifest.pdf.path != "rendered.pdf" {
        return Err(OfficeQaError::InvalidRenderPath);
    }
    expected_entries.insert(manifest.pdf.path.clone());
    let mut total_render_bytes = verify_render_file(&output_path, &manifest.pdf)?;
    for (offset, page) in manifest.pages.iter().enumerate() {
        let expected_index =
            u32::try_from(offset + 1).map_err(|_| OfficeQaError::InvalidManifest)?;
        let expected_name = format!("page-{expected_index:03}.png");
        if page.index != expected_index || page.path != expected_name {
            return Err(OfficeQaError::InvalidPageSequence);
        }
        if !expected_entries.insert(page.path.clone()) {
            return Err(OfficeQaError::InvalidPageSequence);
        }
        total_render_bytes = total_render_bytes
            .checked_add(verify_rendered_page(&output_path, page)?)
            .ok_or(OfficeQaError::RenderTooLarge)?;
        if total_render_bytes > MAXIMUM_OFFICE_RENDER_BYTES {
            return Err(OfficeQaError::RenderTooLarge);
        }
    }
    let actual_entries = fs::read_dir(&output_path)?
        .map(|entry| {
            let entry = entry?;
            let metadata = fs::symlink_metadata(entry.path())?;
            if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
                return Err(OfficeQaError::InvalidRenderDirectory);
            }
            entry
                .file_name()
                .into_string()
                .map_err(|_| OfficeQaError::InvalidRenderPath)
        })
        .collect::<Result<BTreeSet<_>, _>>()?;
    if actual_entries != expected_entries {
        return Err(OfficeQaError::UnexpectedRenderEntry);
    }

    let renderer_identity_sha256 = digest_json(&serde_json::json!({
        "libreoffice_version": manifest.libreoffice_version,
        "render_dpi": manifest.render_dpi,
        "renderer_sha256": manifest.renderer_sha256,
        "renderer_version": manifest.renderer_version,
    }))?;
    Ok(VerifiedOfficeRender {
        manifest,
        manifest_sha256: expected_manifest_sha256,
        generator_identity_sha256,
        renderer_identity_sha256,
        total_render_bytes,
    })
}

fn validate_manifest_header(manifest: &OfficeRenderManifest) -> Result<(), OfficeQaError> {
    if manifest.version != OFFICE_RENDER_MANIFEST_VERSION
        || manifest.spec_version != OFFICE_SPEC_VERSION
        || manifest.pages.is_empty()
        || manifest.pages.len() > MAXIMUM_OFFICE_RENDER_PAGES
        || manifest.render_dpi == 0
        || manifest.render_dpi > 1_200
        || manifest.libreoffice_version.is_empty()
        || manifest.libreoffice_version.len() > 512
        || manifest.renderer_version.is_empty()
        || manifest.renderer_version.len() > 512
    {
        return Err(OfficeQaError::InvalidManifest);
    }
    Ok(())
}

fn verify_render_file(root: &Path, expected: &OfficeRenderFile) -> Result<u64, OfficeQaError> {
    let relative = bounded_relative_path(&expected.path)?;
    if relative.components().count() != 1 {
        return Err(OfficeQaError::InvalidRenderPath);
    }
    let bytes = read_stable_regular(&root.join(relative), MAXIMUM_OFFICE_RENDER_BYTES)?;
    let observed = u64::try_from(bytes.len()).map_err(|_| OfficeQaError::RenderTooLarge)?;
    if observed != expected.bytes || Sha256Digest::hash(&bytes) != expected.sha256 {
        return Err(OfficeQaError::RenderHashMismatch);
    }
    Ok(observed)
}

fn verify_rendered_page(root: &Path, expected: &OfficeRenderedPage) -> Result<u64, OfficeQaError> {
    let relative = bounded_relative_path(&expected.path)?;
    if relative.components().count() != 1 {
        return Err(OfficeQaError::InvalidRenderPath);
    }
    let bytes = read_stable_regular(&root.join(relative), MAXIMUM_OFFICE_RENDER_BYTES)?;
    let observed = u64::try_from(bytes.len()).map_err(|_| OfficeQaError::RenderTooLarge)?;
    if observed != expected.bytes || Sha256Digest::hash(&bytes) != expected.sha256 {
        return Err(OfficeQaError::RenderHashMismatch);
    }
    let (width, height) = png_dimensions(&bytes)?;
    if width != expected.width || height != expected.height {
        return Err(OfficeQaError::PngDimensionMismatch);
    }
    Ok(observed)
}

fn bounded_relative_path(value: &str) -> Result<PathBuf, OfficeQaError> {
    if value.is_empty() || value.len() > 4_096 || value.contains('\\') || value.contains('\0') {
        return Err(OfficeQaError::InvalidRelativePath);
    }
    let path = PathBuf::from(value);
    if path.is_absolute()
        || path
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
        || path.to_string_lossy() != value
    {
        return Err(OfficeQaError::InvalidRelativePath);
    }
    Ok(path)
}

fn reject_symlink_components(root: &Path, relative: &Path) -> Result<(), OfficeQaError> {
    let mut current = root.to_owned();
    for component in relative.components() {
        let Component::Normal(name) = component else {
            return Err(OfficeQaError::InvalidRelativePath);
        };
        current.push(name);
        if fs::symlink_metadata(&current)?.file_type().is_symlink() {
            return Err(OfficeQaError::SymlinkForbidden);
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn read_stable_regular(path: &Path, maximum: u64) -> Result<Vec<u8>, OfficeQaError> {
    let path_metadata = fs::symlink_metadata(path)?;
    if path_metadata.file_type().is_symlink() {
        return Err(OfficeQaError::SymlinkForbidden);
    }
    let mut file = File::open(path)?;
    let before = file.metadata()?;
    if !before.file_type().is_file() || before.nlink() != 1 || before.len() > maximum {
        return Err(OfficeQaError::InvalidRegularFile);
    }
    let capacity = usize::try_from(before.len()).map_err(|_| OfficeQaError::RenderTooLarge)?;
    let mut bytes = Vec::with_capacity(capacity);
    file.read_to_end(&mut bytes)?;
    let after = file.metadata()?;
    if before.dev() != after.dev()
        || before.ino() != after.ino()
        || before.len() != after.len()
        || before.mtime() != after.mtime()
        || before.mtime_nsec() != after.mtime_nsec()
        || u64::try_from(bytes.len()).ok() != Some(before.len())
    {
        return Err(OfficeQaError::FileChangedDuringRead);
    }
    Ok(bytes)
}

#[cfg(windows)]
fn pin_evidence_parent(
    root: &local_ai_host::filesystem::Root,
    relative: &Path,
) -> Result<Option<local_ai_host::filesystem::Root>, OfficeQaError> {
    let Some(parent) = relative.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(None);
    };
    let relative = parent
        .to_str()
        .ok_or(OfficeQaError::InvalidRelativePath)?
        .replace('\\', "/");
    root.open_directory(&relative)
        .map(Some)
        .map_err(|e| match e {
            local_ai_host::filesystem::OpenError::Io(e) => OfficeQaError::Io(e),
            _ => OfficeQaError::SymlinkForbidden,
        })
}

#[cfg(windows)]
fn read_stable_regular(path: &Path, maximum: u64) -> Result<Vec<u8>, OfficeQaError> {
    use local_ai_host::filesystem::{OpenError, Root, file_state};
    let parent = path.parent().ok_or(OfficeQaError::InvalidRegularFile)?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(OfficeQaError::InvalidRegularFile)?;
    let root = Root::open(parent)?;
    let (mut file, before) = root.open_read(name).map_err(|e| match e {
        OpenError::ResolutionRejected => OfficeQaError::SymlinkForbidden,
        OpenError::Io(e) => OfficeQaError::Io(e),
        _ => OfficeQaError::InvalidRegularFile,
    })?;
    let length = u64::try_from(before.size).map_err(|_| OfficeQaError::InvalidRegularFile)?;
    if before.links != 1 || length > maximum {
        return Err(OfficeQaError::InvalidRegularFile);
    }
    let capacity = usize::try_from(length).map_err(|_| OfficeQaError::RenderTooLarge)?;
    let mut bytes = Vec::with_capacity(capacity);
    (&mut file)
        .take(maximum.saturating_add(1))
        .read_to_end(&mut bytes)?;
    let (_, current) = root
        .open_read(name)
        .map_err(|_| OfficeQaError::FileChangedDuringRead)?;
    if before != file_state(&file)?
        || before != current
        || u64::try_from(bytes.len()).ok() != Some(length)
    {
        return Err(OfficeQaError::FileChangedDuringRead);
    }
    Ok(bytes)
}

fn png_dimensions(bytes: &[u8]) -> Result<(u32, u32), OfficeQaError> {
    if bytes.len() < 24 || &bytes[..8] != b"\x89PNG\r\n\x1a\n" || &bytes[12..16] != b"IHDR" {
        return Err(OfficeQaError::InvalidPng);
    }
    let width = u32::from_be_bytes(bytes[16..20].try_into().expect("four-byte PNG width"));
    let height = u32::from_be_bytes(bytes[20..24].try_into().expect("four-byte PNG height"));
    if width == 0 || height == 0 || width > 20_000 || height > 20_000 {
        return Err(OfficeQaError::InvalidPng);
    }
    Ok((width, height))
}

fn digest_json<T: Serialize + ?Sized>(value: &T) -> Result<Sha256Digest, OfficeQaError> {
    Ok(Sha256Digest::hash(&serde_json::to_vec(value)?))
}

#[derive(Debug, Error)]
pub enum OfficeQaError {
    #[error("workspace root is not one exact directory")]
    InvalidWorkspace,
    #[error("relative Office evidence path is invalid")]
    InvalidRelativePath,
    #[error("Office evidence path contains a symbolic link")]
    SymlinkForbidden,
    #[error("Office render manifest path is invalid")]
    InvalidManifestPath,
    #[error("Office render manifest SHA-256 differs")]
    ManifestHashMismatch,
    #[error("Office render manifest is malformed or outside its bounds")]
    InvalidManifest,
    #[error("Office artifact path is invalid")]
    InvalidArtifactPath,
    #[error("Office artifact SHA-256 differs")]
    ArtifactHashMismatch,
    #[error("Office render directory is invalid")]
    InvalidRenderDirectory,
    #[error("Office render file path is invalid")]
    InvalidRenderPath,
    #[error("Office rendered page sequence differs")]
    InvalidPageSequence,
    #[error("Office render contains an unexpected entry")]
    UnexpectedRenderEntry,
    #[error("Office render file SHA-256 or byte count differs")]
    RenderHashMismatch,
    #[error("Office render exceeds the retained byte bound")]
    RenderTooLarge,
    #[error("Office rendered page is not a bounded PNG")]
    InvalidPng,
    #[error("Office rendered PNG dimensions differ")]
    PngDimensionMismatch,
    #[error("Office evidence entry is not one bounded ordinary file")]
    InvalidRegularFile,
    #[error("Office evidence file changed while it was read")]
    FileChangedDuringRead,
    #[error("Office visual approval version is invalid")]
    InvalidApprovalVersion,
    #[error("Office visual approval does not bind the current artifact and render")]
    StaleApproval,
    #[error("Office visual reviewer is not independent from generation and rendering")]
    ReviewerNotIndependent,
    #[error("Office visual findings are outside their bounds")]
    InvalidFindings,
    #[error("Office QA filesystem operation failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("Office QA JSON failed: {0}")]
    Json(#[from] serde_json::Error),
}
