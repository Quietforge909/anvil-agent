//! Shared accepted presentation switches. Reading them grants no execution authority.

#[must_use]
pub fn direct_load_enabled() -> bool {
    local_ai_core::tool_presentation::var("LOCAL_AI_DIRECT_CATALOG_LOAD").as_deref() == Ok("1")
}

#[must_use]
pub fn auto_load_miss_enabled() -> bool {
    !permanent_enabled()
        && local_ai_core::tool_presentation::var("LOCAL_AI_AUTO_LOAD_ON_MISS").as_deref() != Ok("0")
        && direct_load_enabled()
        && local_ai_core::tool_presentation::var("LOCAL_AI_TOOL_SLOT_REPLACEMENT").as_deref() == Ok("lru")
        && configured_capacity().is_some()
}

#[must_use]
pub fn auto_execute_load_enabled() -> bool {
    auto_load_miss_enabled() && local_ai_core::tool_presentation::var("LOCAL_AI_AUTO_EXECUTE_ON_LOAD").as_deref() == Ok("1")
}

#[must_use]
pub fn permanent_enabled() -> bool {
    local_ai_core::tool_presentation::var("LOCAL_AI_TOOL_MEMORY_MODE").as_deref() == Ok("permanent")
}

#[must_use]
pub fn configured_capacity() -> Option<usize> {
    match local_ai_core::tool_presentation::var("LOCAL_AI_TOOL_SLOT_LIMIT").as_deref() {
        Ok("1") => Some(1),
        Ok("2") => Some(2),
        Ok("3") => Some(3),
        _ => None,
    }
}
