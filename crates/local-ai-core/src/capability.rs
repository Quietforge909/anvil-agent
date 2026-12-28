use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;
use thiserror::Error;

#[derive(
    Clone, Debug, Deserialize, Eq, Hash, JsonSchema, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(transparent)]
pub struct CapabilityName(String);

impl CapabilityName {
    /// Parse a canonical dotted capability name.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityNameError`] when the value is empty, oversized, or
    /// contains a non-canonical segment.
    pub fn parse(value: impl Into<String>) -> Result<Self, CapabilityNameError> {
        let value = value.into();
        if value.is_empty() || value.len() > 128 {
            return Err(CapabilityNameError::InvalidLength);
        }
        if value.split('.').any(|segment| {
            segment.is_empty()
                || !segment
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        }) {
            return Err(CapabilityNameError::InvalidSegment);
        }
        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CapabilityName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for CapabilityName {
    type Err = CapabilityNameError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum CapabilityNameError {
    #[error("capability name must contain 1 to 128 bytes")]
    InvalidLength,
    #[error("capability segments must be lowercase ASCII letters, digits, or hyphens")]
    InvalidSegment,
}

#[derive(
    Clone, Debug, Deserialize, Eq, Hash, JsonSchema, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(transparent)]
pub struct ResourceId(String);

impl ResourceId {
    /// Parse a canonical, scheme-qualified resource identity.
    ///
    /// # Errors
    ///
    /// Returns [`ResourceIdError`] when the value has no valid scheme or its
    /// path is empty, oversized, non-canonical, or contains traversal.
    pub fn parse(value: impl Into<String>) -> Result<Self, ResourceIdError> {
        let value = value.into();
        if value.is_empty() || value.len() > 2_048 {
            return Err(ResourceIdError::InvalidLength);
        }
        let (scheme, path) = value
            .split_once(':')
            .ok_or(ResourceIdError::MissingScheme)?;
        if scheme.is_empty()
            || !scheme.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'+' | b'-' | b'.')
            })
        {
            return Err(ResourceIdError::InvalidScheme);
        }
        if path.is_empty()
            || path
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte == b'\\')
            || path
                .split('/')
                .any(|segment| segment.is_empty() || matches!(segment, "." | ".."))
        {
            return Err(ResourceIdError::NonCanonicalPath);
        }
        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    fn is_same_or_descendant_of(&self, parent: &Self) -> bool {
        self == parent
            || self
                .0
                .strip_prefix(&parent.0)
                .is_some_and(|suffix| suffix.starts_with('/'))
    }
}

impl fmt::Display for ResourceId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for ResourceId {
    type Err = ResourceIdError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum ResourceIdError {
    #[error("resource identity must contain 1 to 2048 bytes")]
    InvalidLength,
    #[error("resource identity requires a scheme followed by ':'")]
    MissingScheme,
    #[error("resource scheme is not canonical lowercase ASCII")]
    InvalidScheme,
    #[error("resource path is empty, contains traversal, or is not canonical")]
    NonCanonicalPath,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "resource")]
pub enum ResourceScope {
    Any,
    Exact(ResourceId),
    Subtree(ResourceId),
}

impl ResourceScope {
    #[must_use]
    pub fn covers(&self, requested: &Self) -> bool {
        match (self, requested) {
            (Self::Any, _) => true,
            (Self::Exact(parent), Self::Exact(child)) => parent == child,
            (Self::Subtree(parent), Self::Exact(child) | Self::Subtree(child)) => {
                child.is_same_or_descendant_of(parent)
            }
            (Self::Exact(_), Self::Any | Self::Subtree(_)) | (Self::Subtree(_), Self::Any) => false,
        }
    }
}

#[derive(
    Clone, Copy, Debug, Default, Deserialize, Eq, JsonSchema, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(deny_unknown_fields)]
pub struct GrantBudget {
    pub max_calls: Option<u64>,
    pub max_bytes: Option<u64>,
    pub expires_at_ms: Option<i64>,
}

impl GrantBudget {
    #[must_use]
    pub fn covers(self, requested: Self) -> bool {
        upper_bound_covers(self.max_calls, requested.max_calls)
            && upper_bound_covers(self.max_bytes, requested.max_bytes)
            && upper_bound_covers(self.expires_at_ms, requested.expires_at_ms)
    }
}

fn upper_bound_covers<T: PartialOrd>(parent: Option<T>, child: Option<T>) -> bool {
    match (parent, child) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(parent), Some(child)) => child <= parent,
    }
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityGrant {
    pub name: CapabilityName,
    pub scope: ResourceScope,
    #[serde(default)]
    pub budget: GrantBudget,
}

impl CapabilityGrant {
    #[must_use]
    pub fn covers(&self, requested: &Self) -> bool {
        self.name == requested.name
            && self.scope.covers(&requested.scope)
            && self.budget.covers(requested.budget)
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(transparent)]
pub struct CapabilitySet(BTreeSet<CapabilityGrant>);

impl CapabilitySet {
    #[must_use]
    pub fn new(grants: impl IntoIterator<Item = CapabilityGrant>) -> Self {
        Self(grants.into_iter().collect())
    }

    #[must_use]
    pub fn permits(&self, requested: &CapabilityGrant) -> bool {
        self.0.iter().any(|parent| parent.covers(requested))
    }

    /// Derive a child set without allowing any authority increase.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilitySetError`] when any requested grant is not covered
    /// by this parent set.
    pub fn derive(
        &self,
        requested: impl IntoIterator<Item = CapabilityGrant>,
    ) -> Result<Self, CapabilitySetError> {
        let requested = Self::new(requested);
        if let Some(grant) = requested.0.iter().find(|grant| !self.permits(grant)) {
            return Err(CapabilitySetError::AuthorityIncrease {
                grant: grant.clone(),
            });
        }
        Ok(requested)
    }

    #[must_use]
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &CapabilityGrant> {
        self.0.iter()
    }
}

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum CapabilitySetError {
    #[error("derived grant would increase authority: {grant:?}")]
    AuthorityIncrease { grant: CapabilityGrant },
}

#[cfg(test)]
mod tests {
    use super::{
        CapabilityGrant, CapabilityName, CapabilitySet, CapabilitySetError, GrantBudget,
        ResourceId, ResourceScope,
    };
    use proptest::prelude::*;

    fn grant(scope: ResourceScope, budget: GrantBudget) -> CapabilityGrant {
        CapabilityGrant {
            name: CapabilityName::parse("file.write").expect("valid capability"),
            scope,
            budget,
        }
    }

    #[test]
    fn subtree_boundaries_do_not_use_unsafe_string_prefixes() {
        let project = ResourceId::parse("workspace:project").expect("valid resource");
        let source = ResourceId::parse("workspace:project/src").expect("valid resource");
        let lookalike = ResourceId::parse("workspace:project-evil").expect("valid resource");
        let parent = ResourceScope::Subtree(project);
        assert!(parent.covers(&ResourceScope::Exact(source)));
        assert!(!parent.covers(&ResourceScope::Exact(lookalike)));
    }

    #[test]
    fn child_cannot_remove_or_increase_parent_limits() {
        let root = ResourceId::parse("workspace:project").expect("valid resource");
        let parent = CapabilitySet::new([grant(
            ResourceScope::Subtree(root.clone()),
            GrantBudget {
                max_calls: Some(10),
                max_bytes: Some(1_000),
                expires_at_ms: Some(50),
            },
        )]);
        let allowed = grant(
            ResourceScope::Exact(
                ResourceId::parse("workspace:project/src").expect("valid child resource"),
            ),
            GrantBudget {
                max_calls: Some(5),
                max_bytes: Some(500),
                expires_at_ms: Some(40),
            },
        );
        assert!(parent.derive([allowed]).is_ok());

        let unlimited = grant(ResourceScope::Subtree(root), GrantBudget::default());
        assert!(matches!(
            parent.derive([unlimited]),
            Err(CapabilitySetError::AuthorityIncrease { .. })
        ));
    }

    #[test]
    fn resource_ids_reject_traversal_and_noncanonical_forms() {
        for invalid in [
            "workspace:project/../secret",
            "workspace:project//src",
            "Workspace:project",
            "workspace:project\\src",
            "workspace:",
        ] {
            assert!(ResourceId::parse(invalid).is_err(), "accepted {invalid}");
        }
    }

    proptest! {
        #[test]
        fn finite_budgets_cover_only_equal_or_smaller_values(
            parent_calls in 0_u64..1_000_000,
            child_calls in 0_u64..1_000_000,
            parent_bytes in 0_u64..1_000_000,
            child_bytes in 0_u64..1_000_000,
            parent_expiry in 0_i64..1_000_000,
            child_expiry in 0_i64..1_000_000,
        ) {
            let parent = GrantBudget {
                max_calls: Some(parent_calls),
                max_bytes: Some(parent_bytes),
                expires_at_ms: Some(parent_expiry),
            };
            let child = GrantBudget {
                max_calls: Some(child_calls),
                max_bytes: Some(child_bytes),
                expires_at_ms: Some(child_expiry),
            };
            prop_assert_eq!(
                parent.covers(child),
                child_calls <= parent_calls
                    && child_bytes <= parent_bytes
                    && child_expiry <= parent_expiry
            );
        }
    }
}
