//! Desktop-owned platform state shared by the native app and CLI entry points.
//!
//! This library owns platform behavior. Model hosts only supply inference and
//! connector transport; they do not need another copy of these state machines.
//! The native service hosts migrated control APIs; complete frontend routes,
//! chat execution and tool registry assembly remain migration work.

pub mod communication;
pub mod execution_context;
pub mod skill_runtime_binding;
pub mod owner_intent;
mod persistent_memory_binding;
pub mod cumulative_goal_control;

pub mod desktop_memory;
pub mod persistent_memory;
pub mod persistent_memory_tools;
pub mod cumulative_research_notes;
pub mod semantic_finder;
pub mod persistent_memory_recall;
pub mod persistent_memory_admin;
pub mod chat_queue;

pub mod agents;
pub mod connectors;
pub mod teams;

pub mod service;
pub mod frontend_assets;

pub mod tool_surface_state;
pub mod session_scope;
pub mod cumulative_action_meta;
pub mod cumulative_stage_issue;
pub mod cumulative_task_finished_report;
pub mod cumulative_checklist;
pub mod cumulative_agent_session;

#[cfg(windows)]
mod private_state;

pub mod cumulative_catalog;

pub mod tool_surface_config;
pub mod cumulative_skills;
pub mod cumulative_skill_evaluation;

pub mod cumulative_context;
pub mod cumulative_context_facts;
pub mod cumulative_planning_lock;
pub mod cumulative_rolling_context;
pub mod cumulative_rolling_recovery;
pub mod cumulative_file_feed;
pub mod cumulative_file_feed_resume;
pub mod cumulative_deferred_result;
pub mod cumulative_phase_timing;
pub mod context_error;
pub mod context_evidence;
pub mod context_output_preview;
pub mod context_result_overview;
pub mod context_source_fit;

pub mod cumulative_tool_surface;
pub mod cumulative_catalog_discovery;
pub mod cumulative_problems;
pub mod cumulative_tactical_plan;
pub mod model_tool_definitions;

pub mod schedules;

pub mod cumulative;
#[cfg(any(target_os = "linux", windows))]
pub mod platform;
#[cfg(any(target_os = "linux", windows))]
pub mod runtime_catalog;
pub mod cumulative_project_resume;
#[cfg(any(target_os = "linux", windows))]
pub mod cumulative_research_helper;
#[cfg(any(target_os = "linux", windows))]
pub(crate) mod cumulative_model_deadline;
#[cfg(all(test, target_os = "linux"))]
mod desktop_inventory_tests;

pub mod owner_ui_registry;

#[cfg(any(target_os = "linux", windows))]
pub mod native_runtime_profile;
#[cfg(windows)]
pub(crate) mod native_desktop_tools;
#[cfg(windows)]
mod native_scoped_runtime;

#[cfg(any(target_os = "linux", windows))]
pub mod native_runtime_runner;
pub mod native_owner_intake;

pub mod catalog_ranking_binding;

pub mod native_session_policy;

pub mod native_thinking_policy;

pub mod native_activity;

#[cfg(any(target_os = "linux", windows))]
pub mod native_chat_session;
pub mod native_chat_dispatch;
#[cfg(any(windows, all(target_os="linux", feature="native-attached-inference")))]
pub mod native_foreground;

pub mod inference_runtime;
pub use inference_runtime::{CumulativeInferenceRuntime, CumulativeInferenceError, InferenceRuntimeKind, inference_runtime_kind};

#[cfg(any(target_os = "linux", windows))]
pub mod native_model_session;

pub mod native_inference_recipe;

pub mod native_memory_sync_owner;

pub mod native_chat_history;
pub(crate) mod native_goal_timing;

pub mod native_prompt_inbox;
pub mod native_attachments;

#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
pub mod native_chat_worker;

#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
pub mod native_chat_coordinator;

pub mod native_worker_vault;

pub mod native_communication_enrollment;

pub mod native_agent_authority;

pub mod native_launch_authority;

#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
pub mod native_chat_startup;
#[cfg(any(windows,all(target_os="linux",feature="native-attached-inference")))]
pub mod portable_bootstrap;
#[cfg(windows)]
pub mod native_vector_startup;
#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
pub(crate) mod native_model_admission;
#[cfg(any(windows, all(target_os = "linux", feature = "native-attached-inference")))]
pub(crate) mod native_owner_retirement;

pub mod native_owner_default_authority;
