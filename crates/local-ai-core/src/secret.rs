use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "verdict", content = "category")]
pub enum SecretAssessment {
    Clean,
    LikelySecret(&'static str),
}

impl SecretAssessment {
    #[must_use]
    pub const fn is_clean(self) -> bool {
        matches!(self, Self::Clean)
    }

    #[must_use]
    pub const fn category(self) -> Option<&'static str> {
        match self {
            Self::Clean => None,
            Self::LikelySecret(category) => Some(category),
        }
    }
}

/// Conservatively identify content that must not enter model-visible derived
/// stores. The result reports only a category and never repeats suspected
/// bytes.
#[must_use]
pub fn assess_secret_risk(content: &str) -> SecretAssessment {
    let lowercase = content.to_ascii_lowercase();
    if lowercase.contains("-----begin ") && lowercase.contains(" private key-----") {
        return SecretAssessment::LikelySecret("private_key");
    }
    if contains_bearer_credential(&lowercase) {
        return SecretAssessment::LikelySecret("bearer_credential");
    }
    if contains_credential_assignment(&lowercase) {
        return SecretAssessment::LikelySecret("credential_assignment");
    }
    for token in credential_tokens(content) {
        if has_known_secret_prefix(token) {
            return SecretAssessment::LikelySecret("known_token_prefix");
        }
        if looks_like_jwt(token) {
            return SecretAssessment::LikelySecret("jwt");
        }
        if looks_like_unlabelled_secret(token) {
            return SecretAssessment::LikelySecret("high_entropy_token");
        }
    }
    if contains_url_userinfo(content) {
        return SecretAssessment::LikelySecret("url_userinfo");
    }
    SecretAssessment::Clean
}

fn contains_bearer_credential(lowercase: &str) -> bool {
    lowercase
        .split_whitespace()
        .collect::<Vec<_>>()
        .windows(2)
        .any(|pair| {
            pair[0].trim_end_matches(':') == "bearer"
                && meaningful_secret_value(
                    pair[1].trim_matches(|character: char| {
                        matches!(character, '"' | '\'' | ',' | ';')
                    }),
                )
        })
}

fn contains_credential_assignment(lowercase: &str) -> bool {
    const LABELS: [&str; 9] = [
        "password",
        "passwd",
        "api_key",
        "apikey",
        "client_secret",
        "access_token",
        "refresh_token",
        "private_key",
        "secret_key",
    ];
    lowercase.lines().any(|line| {
        LABELS.iter().any(|label| {
            line.find(label).is_some_and(|position| {
                let suffix = line[position + label.len()..].trim_start();
                let value = suffix
                    .strip_prefix('=')
                    .or_else(|| suffix.strip_prefix(':'))
                    .map(str::trim_start);
                value.is_some_and(|value| {
                    if is_dynamic_password_lookup(label, value) {
                        return false;
                    }
                    let value =
                        value.trim_matches(|character: char| matches!(character, '"' | '\'' | '`'));
                    meaningful_secret_value(value)
                })
            })
        })
    })
}

fn is_dynamic_password_lookup(label: &str, value: &str) -> bool {
    if !matches!(label, "password" | "passwd") {
        return false;
    }
    // These request-input expressions contain no literal credential. Match
    // before removing quotation marks so quoted lookalike values stay rejected.
    // The same source may be nested in tool-output and conversation JSON.
    for receiver in ["data", "body"] {
        for quote in ['"', '\''] {
            for default in [String::new(), format!(", {quote}{quote}")] {
                let mut expression = format!("{receiver}.get({quote}{label}{quote}{default})");
                for _ in 0..4 {
                    if value.starts_with(&expression) {
                        return true;
                    }
                    let encoded = serde_json::to_string(&expression).expect("encode source string");
                    encoded[1..encoded.len() - 1].clone_into(&mut expression);
                }
            }
        }
    }
    false
}

fn meaningful_secret_value(value: &str) -> bool {
    let value = value.split_whitespace().next().unwrap_or_default();
    value.len() >= 8
        && !matches!(
            value,
            "[redacted]" | "<redacted>" | "redacted" | "changeme" | "placeholder" | "example-value"
        )
}

fn credential_tokens(content: &str) -> impl Iterator<Item = &str> {
    content.split(|character: char| {
        !(character.is_ascii_alphanumeric()
            || matches!(character, '_' | '-' | '.' | '+' | '/' | '='))
    })
}

fn has_known_secret_prefix(token: &str) -> bool {
    let lowercase = token.to_ascii_lowercase();
    (lowercase.starts_with("ghp_") && token.len() >= 20)
        || (lowercase.starts_with("github_pat_") && token.len() >= 24)
        || (lowercase.starts_with("sk-") && token.len() >= 20)
        || (lowercase.starts_with("xoxb-") && token.len() >= 20)
        || (lowercase.starts_with("xoxp-") && token.len() >= 20)
        || (token.starts_with("AKIA") && token.len() == 20)
}

fn looks_like_jwt(token: &str) -> bool {
    // RFC 7519 represents a signed JWT as three base64url parts, but the
    // first two parts are not arbitrary identifiers: they decode to a JOSE
    // Header JSON object and a Claims Set JSON object. Requiring those
    // structures avoids treating ordinary qualified names such as
    // `module.validate.function` as credentials.
    if token.len() > 64 * 1024 {
        return false;
    }
    let mut parts = token.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if signature.len() < 8 || !base64url_part(signature) {
        return false;
    }
    let Ok(header) = URL_SAFE_NO_PAD.decode(header) else {
        return false;
    };
    let Ok(payload) = URL_SAFE_NO_PAD.decode(payload) else {
        return false;
    };
    let Ok(Value::Object(header)) = serde_json::from_slice::<Value>(&header) else {
        return false;
    };
    let Ok(Value::Object(_)) = serde_json::from_slice::<Value>(&payload) else {
        return false;
    };
    header.get("alg").is_some_and(Value::is_string)
}

fn base64url_part(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn looks_like_unlabelled_secret(token: &str) -> bool {
    if token.len() < 40
        || token.len() > 256
        || token.bytes().all(|byte| byte.is_ascii_hexdigit())
        || looks_like_source_path(token)
    {
        return false;
    }
    let mut lower = false;
    let mut upper = false;
    let mut digit = false;
    let mut punctuation = false;
    let mut seen = [false; 128];
    let mut unique = 0_usize;
    for byte in token.bytes() {
        if !byte.is_ascii() {
            return false;
        }
        lower |= byte.is_ascii_lowercase();
        upper |= byte.is_ascii_uppercase();
        digit |= byte.is_ascii_digit();
        punctuation |= matches!(byte, b'_' | b'-' | b'+' | b'/' | b'=');
        let index = usize::from(byte);
        if !seen[index] {
            seen[index] = true;
            unique += 1;
        }
    }
    lower && upper && digit && punctuation && unique >= 18
}

fn looks_like_source_path(token: &str) -> bool {
    // Shell diagnostics label the absolute working directory as PWD=.
    // Recognize that specific path label without admitting other assignments
    // or stripping '=' from opaque credential values.
    let token = token
        .strip_prefix("PWD=")
        .filter(|path| path.starts_with('/'))
        .unwrap_or(token);
    // Source paths routinely combine mixed-case board names, digits, dashes,
    // underscores and extensions. Treating the whole slash-delimited path as
    // an opaque entropy token rejects ordinary code/project observations.
    // Standard base64 credentials may contain '/', but use neither '_' nor
    // '-' and commonly carry '+' or '='; base64url credentials contain no
    // '/'. Keep both secret shapes in the conservative path.
    token.contains('/')
        && !token.contains(['+', '='])
        && token.contains(['.', '_', '-'])
        && token
            .split('/')
            .filter(|component| !component.is_empty())
            .count()
            >= 2
}

fn contains_url_userinfo(content: &str) -> bool {
    content.split_whitespace().any(|word| {
        word.find("://").is_some_and(|scheme_end| {
            let authority = &word[scheme_end + 3..];
            authority
                .find('@')
                .is_some_and(|at| authority[..at].contains(':'))
        })
    })
}

#[cfg(test)]
mod tests {
    use super::{SecretAssessment, assess_secret_risk};

    #[test]
    fn rejects_secret_shapes_without_echoing_bytes() {
        let cases = [
            "-----BEGIN OPENSSH PRIVATE KEY-----\nabc",
            "Authorization: Bearer abcdefghijklmnop",
            "api_key = 'abcdefghijklmno'",
            "ghp_abcdefghijklmnopqrstuvwxyz123456",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop",
            "https://owner:supersecret@example.test/path",
        ];
        for value in cases {
            assert!(matches!(
                assess_secret_risk(value),
                SecretAssessment::LikelySecret(_)
            ));
        }
    }

    #[test]
    fn accepts_normal_content_redactions_and_digests() {
        assert_eq!(
            assess_secret_risk("Use cargo test --locked --offline for this project."),
            SecretAssessment::Clean
        );
        assert_eq!(
            assess_secret_risk(
                "source digest ff7439c78ad796759f518989daf40a90a4d764568626e6ad5369a271746944be"
            ),
            SecretAssessment::Clean
        );
        assert_eq!(
            assess_secret_risk("password: [redacted]"),
            SecretAssessment::Clean
        );
        assert_eq!(
            assess_secret_risk("Call lease_ledger.validate.validate_log before replay."),
            SecretAssessment::Clean
        );
        assert_eq!(
            assess_secret_risk(
                "firmware/pcileech/CaptainDMA100T/100t484-1/rtl/pcileech_tlps128_bar_controller.sv"
            ),
            SecretAssessment::Clean
        );
        assert_eq!(
            assess_secret_risk(
                "firmware/pcileech/CaptainDMA100T/100t484-1/constraints/captain_dma100t.xdc"
            ),
            SecretAssessment::Clean
        );
    }

    #[test]
    fn path_exception_does_not_admit_unlabelled_or_base64_secrets() {
        assert_eq!(
            assess_secret_risk("aB1_cD2-eF3_gH4-iJ5_kL6-mN7_oP8-qR9_sT0-uVwXyZ"),
            SecretAssessment::LikelySecret("high_entropy_token")
        );
        assert_eq!(
            assess_secret_risk("Ab3dEf7hJk9mNp2qRs4tUv6wXy8z/BCDefGhijk+="),
            SecretAssessment::LikelySecret("high_entropy_token")
        );
    }

    #[test]
    fn shell_pwd_diagnostic_remains_compactable_as_raw_or_json_output() {
        let path = concat!(
            "PWD=/home/user/example-workspace-project/",
            "build-run-20260101-r1-root/",
            "platform/shadow/candidates/",
            "candidate-01a109f7-1c89-7bd0-b960-1b664db26c12/workspace"
        );
        for output in [
            path.to_owned(),
            serde_json::json!({"stdout": path}).to_string(),
        ] {
            assert_eq!(assess_secret_risk(&output), SecretAssessment::Clean);
        }
        for credential in [
            "PWD=aB1_cD2-eF3_gH4-iJ5_kL6-mN7_oP8-qR9_sT0-uVwXyZ",
            "PWD=/Ab3dEf7hJk9mNp2qRs4tUv6wXy8z/BCDefGhijk+=",
            "OTHER=/home/MixedCase-project-123456789/candidate-abcdef/workspace",
            "api_key=/home/MixedCase-project-123456789/candidate-abcdef/workspace",
        ] {
            assert!(matches!(
                assess_secret_risk(credential),
                SecretAssessment::LikelySecret(_)
            ));
        }
    }

    #[test]
    fn dynamic_password_input_code_remains_compactable() {
        for code in [
            "password = data.get(\"password\", \"\")",
            "password = body.get(\"password\") or \"\"",
            "password = data.get('password', '')",
        ] {
            let mut content = code.to_owned();
            for _ in 0..4 {
                assert_eq!(assess_secret_risk(&content), SecretAssessment::Clean);
                content = serde_json::json!({"output_json": content}).to_string();
            }
        }
        for literal in [
            "password = 'hardcoded-password'",
            "password = data.get(\"password\", \"hardcoded-password\")",
            "password = \"body.get('password')\"",
            "api_key = 'abcdefghijklmno'",
        ] {
            assert_eq!(
                assess_secret_risk(literal),
                SecretAssessment::LikelySecret("credential_assignment")
            );
        }
    }

    #[test]
    fn jwt_requires_base64url_encoded_header_and_claim_objects() {
        assert_eq!(
            assess_secret_risk("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop"),
            SecretAssessment::LikelySecret("jwt")
        );
        assert_eq!(
            assess_secret_risk("lease_ledger.validate.validate_log"),
            SecretAssessment::Clean
        );
    }
}
