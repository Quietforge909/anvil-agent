//! HTTP access facts, separate from whether a tool successfully observed a page.
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WebAccess {
    pub http_status: u16,
    pub state: WebAccessState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_hint: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WebAccessState {
    HttpSuccess,
    Redirect,
    AccessDenied,
    AuthenticationRequired,
    RateLimited,
    Challenge,
    ServerError,
    HttpError,
}

impl WebAccess {
    #[must_use]
    pub fn from_response(http_status: u16, challenge: bool) -> Self {
        let (state, hint) = if challenge {
            (WebAccessState::Challenge, Some("The site returned a verification challenge. The requested content has not been retrieved. Use an accessible source or authorized user assistance; repeating navigation may remain blocked."))
        } else {
            match http_status {
                401 | 407 => (WebAccessState::AuthenticationRequired, Some("Authentication is required. Use authorized browser state or an accessible public source.")),
                403 => (WebAccessState::AccessDenied, Some("The site denied access. Retained text is an error page, not the requested content. Try research.select or another accessible source; unchanged retries may remain blocked.")),
                429 => (WebAccessState::RateLimited, Some("The site is rate limiting requests. Respect its retry guidance and reduce request frequency.")),
                200..=299 => (WebAccessState::HttpSuccess, None),
                300..=399 => (WebAccessState::Redirect, None),
                500..=599 => (WebAccessState::ServerError, Some("The site returned a server error. Use another source or retry later.")),
                _ => (WebAccessState::HttpError, Some("The HTTP response is an error page. Check the URL or use another accessible source.")),
            }
        };
        Self { http_status, state, recovery_hint: hint.map(str::to_owned) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_challenge_is_not_content_even_with_a_successful_http_status() {
        assert_eq!(WebAccess::from_response(200, true).state, WebAccessState::Challenge);
        for (code, state) in [(200,WebAccessState::HttpSuccess),(401,WebAccessState::AuthenticationRequired),
            (403,WebAccessState::AccessDenied),(429,WebAccessState::RateLimited),(503,WebAccessState::ServerError)] {
            assert_eq!(WebAccess::from_response(code,false).state,state);
        }
    }
}
