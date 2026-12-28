mod tools;
mod types;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
pub use linux::LinuxProjectFilesystem;
#[cfg(target_os = "linux")]
pub use linux::LinuxProjectFilesystem as NativeProjectFilesystem;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::NativeProjectFilesystem;
#[cfg(windows)]
pub use windows::{NativePublicationAccess,NativePublicationGuard};
pub(crate) use tools::project_refresh_output_schema;
pub use tools::{
    FILE_EDIT_TOOL, FILE_LIST_TOOL, FILE_PATCH_TOOL, FILE_READ_TOOL, FILE_REPLACE_TOOL,
    FilesystemToolIdentity, filesystem_tool_registrations,
};
pub use tools::{FilesystemToolExecutor, FilesystemToolExecutorError};
pub use types::{
    FileArtifact, FileBytes, FileEntry, FileImportRequest, FileKind, FileRead, FileWriteReceipt,
    FileWriteRequest, FilesystemError, ProjectPath,
};
mod text_encoding;
