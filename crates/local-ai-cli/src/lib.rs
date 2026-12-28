//! Reusable production application boundary for the shipped `local-ai` binary.

pub use local_ai_desktop::cumulative;
pub use local_ai_desktop::desktop_memory;
pub use local_ai_desktop::communication;
pub use local_ai_desktop::cumulative_action_meta;
pub use local_ai_desktop::cumulative_agent_session;
#[cfg(target_os = "linux")]
pub use local_ai_desktop::runtime_catalog as cumulative_catalog;
pub use local_ai_desktop::cumulative_goal_control;
pub use local_ai_desktop::cumulative_skills;
pub use local_ai_desktop::cumulative_catalog_discovery;
pub use local_ai_desktop::cumulative_research_notes;
#[cfg(target_os = "linux")]
pub use local_ai_desktop::cumulative_research_helper;
pub use local_ai_desktop::cumulative_skill_evaluation;
pub use local_ai_desktop::cumulative_checklist;
pub use local_ai_desktop::cumulative_context;
pub use local_ai_desktop::cumulative_context_facts;
pub use local_ai_desktop::cumulative_phase_timing;
pub use local_ai_desktop::cumulative_problems;
pub use local_ai_desktop::cumulative_project_resume;
pub use local_ai_desktop::cumulative_rolling_context;
pub use local_ai_desktop::cumulative_rolling_recovery;
pub use local_ai_desktop::cumulative_file_feed;
pub use local_ai_desktop::cumulative_file_feed_resume;
pub use local_ai_desktop::cumulative_deferred_result;
pub use local_ai_desktop::cumulative_stage_issue;
pub use local_ai_desktop::cumulative_tactical_plan;
pub use local_ai_desktop::cumulative_planning_lock;
pub use local_ai_desktop::cumulative_task_finished_report;
pub use local_ai_desktop::cumulative_tool_surface;
#[cfg(target_os = "linux")]
pub use local_ai_desktop::platform;
pub use local_ai_desktop::persistent_memory;
pub use local_ai_desktop::persistent_memory_admin;
