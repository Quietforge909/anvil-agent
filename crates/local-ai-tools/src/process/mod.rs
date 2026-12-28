//! OS implementations beneath the same process tool names.
pub mod names;
mod command;
pub use command::ProcessRunRequest;
mod contract;
pub use contract::{PinnedRuntimeTree, PinnedExecutable, ProcessStreamOutput, ProcessToolIdentity, WindowsAccessMode, WindowsProcessRequest, WindowsShell};
#[cfg(target_os = "linux")]
mod linux_backend;
#[cfg(target_os = "linux")]
pub use linux_backend::*;
#[cfg(windows)]
pub mod native_windows;
#[cfg(windows)]
pub mod scoped_windows_execution;
#[cfg(windows)]
pub mod scoped_windows;

mod mcp;
pub use mcp::{NativeMcpStdioClient,McpBridgeError,McpCallReceipt,McpImportedTool,McpInvocation,McpLifecycle,McpStdioProfile,McpToolExecutor,McpToolExecutorError,McpToolIdentity};
#[cfg(target_os="linux")]
pub use mcp::NativeMcpStdioClient as LinuxMcpStdioClient;
#[cfg(windows)]
mod mcp_windows;
#[cfg(windows)]
pub use mcp_windows::{WindowsMcpProcessProfile,WindowsMcpProcessRunner};

mod runtime_tree;
pub use runtime_tree::{RuntimeTreeError,RuntimeTreeLimits,measure_runtime_tree,verify_runtime_tree};
#[cfg(windows)]
pub fn verify_pinned_executable(pin:&PinnedExecutable)->Result<(),native_windows::WindowsProcessError> {native_windows::verify_executable(pin).map(drop)}

pub(crate) mod terminal_common;
pub use terminal_common::{DurableTerminalStartRequest,DurableTerminalCommandKind,DurableTerminalCommand,DurableTerminalState,DurableTerminalProjection,DurableTerminalExit,DurableTerminalFailure,DurableTerminalOutcome,DurableTerminalResult,DurableTerminalInputBudget,DurableTerminalError};

#[cfg(windows)]
pub mod pdf_windows;

pub(crate) mod unified_common;
pub mod terminal_facade;

pub mod execution_overlay;

mod youtube_protocol;
#[cfg(windows)]
mod youtube_windows;
#[cfg(windows)]
pub use youtube_windows::{WindowsYoutubeAdapter,WindowsYoutubeProfile,WindowsYoutubeRuntimeReceipt,WindowsYoutubeExecutionReceipt,WindowsYoutubeProcessReceipt};
