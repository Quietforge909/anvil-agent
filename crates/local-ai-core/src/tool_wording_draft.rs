//! Tool wording hook. Native schemas, values and execution are never rewritten.
use std::borrow::Cow;

pub const PROFILE: &str = "clean-wording-draft-v1";
pub const ENV: &str = "LOCAL_AI_TOOL_WORDING_PROFILE";

pub fn enabled() -> bool {
    false
}

/// Pass-through wording renderer preserving original text byte-for-byte.
pub fn render(text: &str, _draft: bool) -> Cow<'_, str> {
    Cow::Borrowed(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wording_draft_preserves_text_unchanged() {
        let sample = "Original tool guidance text.";
        assert!(!enabled());
        assert_eq!(render(sample, false), sample);
        assert_eq!(render(sample, true), sample);
    }
}
