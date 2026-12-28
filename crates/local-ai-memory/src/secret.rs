pub use local_ai_core::{SecretAssessment, assess_secret_risk};

#[cfg(test)]
mod tests {
    use super::{SecretAssessment, assess_secret_risk};

    #[test]
    fn memory_uses_the_universal_secret_boundary() {
        assert!(matches!(
            assess_secret_risk("api_key = 'abcdefghijklmno'"),
            SecretAssessment::LikelySecret("credential_assignment")
        ));
        assert_eq!(
            assess_secret_risk("Use cargo test --locked --offline for this project."),
            SecretAssessment::Clean
        );
    }
}
