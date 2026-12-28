use super::search::{
    CatalogSearchResult, ToolSearchError, ToolSearchIndex, ToolSearchRequest,
    search_indexed_distinct_tools, search_indexed_tools,
};
use super::types::{
    CatalogTool, PinnedToolAttempt, QualificationState, ToolDescriptor, ToolHealth,
    ToolHealthState, ToolIdentityError, ToolName, ToolRegistration,
};
use local_ai_core::{
    ActionId, CapabilityGrant, Sha256Digest, ToolDefinition, ToolSchemaError, ToolSchemaLimits,
    ToolSchemaValidator,
};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

const MAX_DYNAMIC_PROVIDER_TOOLS: usize = 512;
// Registry capacity is independent of the bounded shortlist and active schema cache.
const MAX_TOOL_CATALOG_TOOLS: usize = 10_000;

#[derive(Clone)]
pub struct ToolCatalog {
    revision: u64,
    tools: BTreeMap<ToolName, RegisteredTool>,
    schema_limits: ToolSchemaLimits,
}

#[derive(Clone)]
struct RegisteredTool {
    provider: Option<String>,
    public: CatalogTool,
    input_schema: Value,
    output_schema: Option<Value>,
    input_validator: ToolSchemaValidator,
    search_index: ToolSearchIndex,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProviderToolDelta {
    pub changed: bool,
    pub added: Vec<ToolName>,
    pub updated: Vec<ToolName>,
    pub removed: Vec<ToolName>,
    pub catalog_revision: u64,
}

impl ToolCatalog {
    #[must_use]
    pub fn new(schema_limits: ToolSchemaLimits) -> Self {
        Self {
            revision: 0,
            tools: BTreeMap::new(),
            schema_limits,
        }
    }

    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Count registrations without copying their descriptors and schemas.
    #[must_use]
    pub fn registered_tool_count(&self) -> usize {
        self.tools.len()
    }

    /// Return exact, independently owned registrations for composing an
    /// admitted catalog into a larger controller-owned tool surface.
    ///
    /// The returned schemas and descriptors are copies. Mutating the source
    /// catalog later cannot silently change a composed catalog; callers must
    /// explicitly re-import a newer registration and accept a new revision.
    #[must_use]
    pub fn registrations(&self) -> Vec<ToolRegistration> {
        self.tools
            .values()
            .map(|tool| ToolRegistration {
                descriptor: tool.public.descriptor.clone(),
                input_schema: tool.input_schema.clone(),
                output_schema: tool.output_schema.clone(),
            })
            .collect()
    }

    pub fn register(&mut self, registration: ToolRegistration) -> Result<u64, CatalogError> {
        let registered = compile_registration(registration, self.schema_limits, None)?;
        let name = registered.public.descriptor.name.clone();
        if self
            .tools
            .get(&name)
            .is_some_and(|existing| existing.provider.is_some())
        {
            return Err(CatalogError::InvalidProviderSnapshot(
                "a controller registration cannot overwrite a provider-owned tool".into(),
            ));
        }
        if !self.tools.contains_key(&name) && self.tools.len() >= MAX_TOOL_CATALOG_TOOLS {
            return Err(CatalogError::CatalogLimit {
                maximum: MAX_TOOL_CATALOG_TOOLS,
            });
        }
        let next_revision = self.next_revision()?;
        self.tools.insert(name, registered);
        self.revision = next_revision;
        Ok(self.revision)
    }

    /// Atomically replace the complete tool snapshot owned by one dynamic
    /// provider. All identities and schemas are validated before the live
    /// catalog changes, and a materially identical snapshot preserves the
    /// current revision.
    pub fn replace_provider_tools(
        &mut self,
        provider: &str,
        snapshot: Vec<ToolRegistration>,
    ) -> Result<ProviderToolDelta, CatalogError> {
        let provider = provider.trim();
        if !valid_provider_id(provider) {
            return Err(CatalogError::InvalidProviderSnapshot(
                "provider ID is empty, oversized, unsafe, or reserved".into(),
            ));
        }
        if snapshot.len() > MAX_DYNAMIC_PROVIDER_TOOLS {
            return Err(CatalogError::InvalidProviderSnapshot(format!(
                "provider snapshot exceeds the {MAX_DYNAMIC_PROVIDER_TOOLS}-tool limit"
            )));
        }
        let retained = self
            .tools
            .values()
            .filter(|tool| tool.provider.as_deref() != Some(provider))
            .count();
        if retained.saturating_add(snapshot.len()) > MAX_TOOL_CATALOG_TOOLS {
            return Err(CatalogError::CatalogLimit {
                maximum: MAX_TOOL_CATALOG_TOOLS,
            });
        }

        let mut incoming = BTreeMap::new();
        for registration in snapshot {
            let registered =
                compile_registration(registration, self.schema_limits, Some(provider.to_owned()))?;
            let name = registered.public.descriptor.name.clone();
            if incoming.insert(name, registered).is_some() {
                return Err(CatalogError::InvalidProviderSnapshot(
                    "provider snapshot contains a duplicate tool name".into(),
                ));
            }
        }
        for name in incoming.keys() {
            if self
                .tools
                .get(name)
                .is_some_and(|existing| existing.provider.as_deref() != Some(provider))
            {
                return Err(CatalogError::InvalidProviderSnapshot(format!(
                    "tool name '{name}' is owned by another provider or the controller"
                )));
            }
        }

        let existing = self
            .tools
            .iter()
            .filter(|(_, tool)| tool.provider.as_deref() == Some(provider))
            .map(|(name, tool)| (name.clone(), tool))
            .collect::<BTreeMap<_, _>>();
        let added = incoming
            .keys()
            .filter(|name| !existing.contains_key(*name))
            .cloned()
            .collect::<Vec<_>>();
        let updated = incoming
            .iter()
            .filter(|(name, tool)| {
                existing
                    .get(*name)
                    .is_some_and(|prior| !same_registration(prior, tool))
            })
            .map(|(name, _)| name.clone())
            .collect::<Vec<_>>();
        let removed = existing
            .keys()
            .filter(|name| !incoming.contains_key(*name))
            .cloned()
            .collect::<Vec<_>>();
        let changed = !(added.is_empty() && updated.is_empty() && removed.is_empty());
        if !changed {
            return Ok(ProviderToolDelta {
                changed,
                added,
                updated,
                removed,
                catalog_revision: self.revision,
            });
        }

        let next_revision = self.next_revision()?;
        self.tools
            .retain(|_, tool| tool.provider.as_deref() != Some(provider));
        self.tools.extend(incoming);
        self.revision = next_revision;
        Ok(ProviderToolDelta {
            changed,
            added,
            updated,
            removed,
            catalog_revision: self.revision,
        })
    }

    pub fn remove(&mut self, name: &ToolName) -> Result<bool, CatalogError> {
        if !self.tools.contains_key(name) {
            return Ok(false);
        }
        let next_revision = self.next_revision()?;
        self.tools.remove(name);
        self.revision = next_revision;
        Ok(true)
    }

    pub fn update_health(
        &mut self,
        name: &ToolName,
        health: ToolHealth,
    ) -> Result<u64, CatalogError> {
        validate_health(&health)?;
        if !self.tools.contains_key(name) {
            return Err(CatalogError::UnknownTool(name.clone()));
        }
        let next_revision = self.next_revision()?;
        let tool = self
            .tools
            .get_mut(name)
            .expect("tool existence was checked before revision reservation");
        tool.public.descriptor.health = health;
        self.revision = next_revision;
        Ok(self.revision)
    }

    pub fn search(&self, request: &ToolSearchRequest) -> Result<CatalogSearchResult, CatalogError> {
        Ok(CatalogSearchResult {
            catalog_revision: self.revision,
            matches: search_indexed_tools(
                self.tools
                    .values()
                    .map(|tool| (&tool.public, &tool.search_index)),
                request,
            )?,
        })
    }

    /// Search only tools admitted by a controller-owned category or policy
    /// predicate. Filtering happens before scoring and truncation so an
    /// unrelated high-ranking tool cannot hide a relevant result.
    pub fn search_matching_names(
        &self,
        request: &ToolSearchRequest,
        mut include: impl FnMut(&ToolName) -> bool,
    ) -> Result<CatalogSearchResult, CatalogError> {
        Ok(CatalogSearchResult {
            catalog_revision: self.revision,
            matches: search_indexed_tools(
                self.tools
                    .values()
                    .filter(|tool| include(&tool.public.descriptor.name))
                    .map(|tool| (&tool.public, &tool.search_index)),
                request,
            )?,
        })
    }

    /// Search all admitted tools while retaining the best-ranked exact ID per
    /// identical descriptive contract. This prevents repeated registrations
    /// from filling a bounded semantic-router shortlist. Manual search and
    /// exact loading still expose every original catalog entry.
    pub fn search_distinct_contracts(
        &self,
        request: &ToolSearchRequest,
        mut include: impl FnMut(&ToolName) -> bool,
    ) -> Result<CatalogSearchResult, CatalogError> {
        let tools = self
            .tools
            .values()
            .filter(|tool| include(&tool.public.descriptor.name))
            .collect::<Vec<_>>();
        let keys = tools
            .iter()
            .map(|tool| {
                let descriptor = &tool.public.descriptor;
                let bytes = serde_json::to_vec(&(
                    &descriptor.title,
                    &descriptor.summary,
                    &descriptor.keywords,
                    &descriptor.effects,
                    &descriptor.required_capabilities,
                    descriptor.locality,
                    descriptor.egress_policy,
                    tool.public.input_schema_sha256,
                    tool.public.output_schema_sha256,
                ))?;
                Ok((descriptor.name.clone(), Sha256Digest::hash(&bytes)))
            })
            .collect::<Result<BTreeMap<_, _>, serde_json::Error>>()?;
        Ok(CatalogSearchResult {
            catalog_revision: self.revision,
            matches: search_indexed_distinct_tools(
                tools
                    .into_iter()
                    .map(|tool| (&tool.public, &tool.search_index)),
                request,
                &keys,
            )?,
        })
    }

    pub fn tool_definition(
        &self,
        expected_revision: u64,
        name: &ToolName,
    ) -> Result<ToolDefinition, CatalogError> {
        let tool = self.resolve(expected_revision, name)?;
        Ok(ToolDefinition {
            name: tool.public.descriptor.name.to_string(),
            description: tool.public.descriptor.summary.clone(),
            input_schema: tool.input_schema.clone(),
        })
    }

    /// Return the compact immutable catalog identity for one exact revision.
    /// Full schemas remain private until `tool_definition` is requested.
    pub fn catalog_tool(
        &self,
        expected_revision: u64,
        name: &ToolName,
    ) -> Result<CatalogTool, CatalogError> {
        Ok(self.resolve(expected_revision, name)?.public.clone())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn pin_attempt(
        &self,
        expected_revision: u64,
        name: &ToolName,
        action_id: ActionId,
        arguments: &Value,
        required_grants: Vec<CapabilityGrant>,
        configuration_sha256: Sha256Digest,
        isolation_profile_sha256: Sha256Digest,
    ) -> Result<PinnedToolAttempt, CatalogError> {
        let tool = self.resolve(expected_revision, name)?;
        if tool.public.descriptor.qualification != QualificationState::Qualified {
            return Err(CatalogError::ToolNotQualified(name.clone()));
        }
        if tool.public.descriptor.health.state != ToolHealthState::Available {
            return Err(CatalogError::ToolUnavailable(name.clone()));
        }
        tool.input_validator.validate(arguments)?;
        validate_grants(&tool.public.descriptor, &required_grants)?;
        Ok(PinnedToolAttempt {
            action_id,
            catalog_revision: self.revision,
            runtime_profile_evidence_sha256: None,
            tool: tool.public.clone(),
            input_schema: tool.input_schema.clone(),
            output_schema: tool.output_schema.clone(),
            arguments_sha256: schema_digest(arguments)?,
            required_grants,
            configuration_sha256,
            isolation_profile_sha256,
        })
    }

    pub fn validate_output(
        &self,
        attempt: &PinnedToolAttempt,
        output: &Value,
    ) -> Result<(), CatalogError> {
        if schema_digest(&attempt.input_schema)? != attempt.tool.input_schema_sha256
            || attempt
                .output_schema
                .as_ref()
                .map(schema_digest)
                .transpose()?
                != attempt.tool.output_schema_sha256
        {
            return Err(CatalogError::PinnedToolChanged);
        }
        match &attempt.output_schema {
            Some(schema) => {
                ToolSchemaValidator::compile(schema, self.schema_limits)?
                    .validate_output(output)?;
            }
            None if output.is_object() => {}
            None => return Err(CatalogError::OutputMustBeObject),
        }
        Ok(())
    }

    pub fn validate_pinned_arguments(
        &self,
        attempt: &PinnedToolAttempt,
        arguments: &Value,
    ) -> Result<(), CatalogError> {
        if schema_digest(&attempt.input_schema)? != attempt.tool.input_schema_sha256 {
            return Err(CatalogError::PinnedToolChanged);
        }
        ToolSchemaValidator::compile(&attempt.input_schema, self.schema_limits)?
            .validate(arguments)?;
        if schema_digest(arguments)? != attempt.arguments_sha256 {
            return Err(CatalogError::PinnedArgumentsChanged);
        }
        Ok(())
    }

    fn resolve(
        &self,
        expected_revision: u64,
        name: &ToolName,
    ) -> Result<&RegisteredTool, CatalogError> {
        if expected_revision != self.revision {
            return Err(CatalogError::StaleCatalog {
                expected: expected_revision,
                actual: self.revision,
            });
        }
        self.tools
            .get(name)
            .ok_or_else(|| CatalogError::UnknownTool(name.clone()))
    }

    fn next_revision(&self) -> Result<u64, CatalogError> {
        self.revision
            .checked_add(1)
            .ok_or(CatalogError::RevisionExhausted)
    }
}

fn compile_registration(
    registration: ToolRegistration,
    schema_limits: ToolSchemaLimits,
    provider: Option<String>,
) -> Result<RegisteredTool, CatalogError> {
    validate_descriptor(&registration.descriptor)?;
    let input_validator = ToolSchemaValidator::compile(&registration.input_schema, schema_limits)?;
    registration
        .output_schema
        .as_ref()
        .map(|schema| ToolSchemaValidator::compile(schema, schema_limits))
        .transpose()?;
    let public = CatalogTool {
        descriptor: registration.descriptor,
        input_schema_sha256: schema_digest(&registration.input_schema)?,
        output_schema_sha256: registration
            .output_schema
            .as_ref()
            .map(schema_digest)
            .transpose()?,
    };
    let search_index = ToolSearchIndex::new_with_schema(&public, Some(&registration.input_schema));
    Ok(RegisteredTool {
        provider,
        public,
        input_schema: registration.input_schema,
        output_schema: registration.output_schema,
        input_validator,
        search_index,
    })
}

fn same_registration(left: &RegisteredTool, right: &RegisteredTool) -> bool {
    left.provider == right.provider
        && left.public == right.public
        && left.input_schema == right.input_schema
        && left.output_schema == right.output_schema
}

fn valid_provider_id(provider: &str) -> bool {
    !provider.is_empty()
        && provider.len() <= 128
        && !matches!(provider, "controller" | "static" | "host_catalog")
        && provider
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

fn validate_descriptor(descriptor: &ToolDescriptor) -> Result<(), CatalogError> {
    if descriptor.title.trim().is_empty() || descriptor.title.len() > 256 {
        return Err(CatalogError::InvalidDescriptor("title"));
    }
    if descriptor.summary.trim().is_empty() || descriptor.summary.len() > 2_048 {
        return Err(CatalogError::InvalidDescriptor("summary"));
    }
    if descriptor.keywords.len() > 64
        || descriptor.effects.is_empty()
        || descriptor.effects.len() > 8
        || descriptor.required_capabilities.len() > 64
    {
        return Err(CatalogError::InvalidDescriptor("collection bounds"));
    }
    if descriptor.keywords.iter().any(|keyword| {
        keyword.trim().is_empty()
            || keyword.len() > 128
            || !keyword
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    }) {
        return Err(CatalogError::InvalidDescriptor("keyword"));
    }
    if descriptor.adapter_revision.trim().is_empty() || descriptor.adapter_revision.len() > 256 {
        return Err(CatalogError::InvalidDescriptor("adapter_revision"));
    }
    validate_health(&descriptor.health)?;
    let unique_keywords = descriptor.keywords.iter().collect::<BTreeSet<_>>();
    let unique_effects = descriptor.effects.iter().collect::<BTreeSet<_>>();
    let unique_capabilities = descriptor
        .required_capabilities
        .iter()
        .collect::<BTreeSet<_>>();
    if unique_keywords.len() != descriptor.keywords.len()
        || unique_effects.len() != descriptor.effects.len()
        || unique_capabilities.len() != descriptor.required_capabilities.len()
    {
        return Err(CatalogError::InvalidDescriptor("duplicate values"));
    }
    match (
        descriptor.qualification,
        descriptor.qualification_evidence_sha256,
    ) {
        (QualificationState::Qualified | QualificationState::Failed, None)
        | (QualificationState::Candidate, Some(_)) => {
            Err(CatalogError::InvalidDescriptor("qualification evidence"))
        }
        _ => Ok(()),
    }
}

fn validate_health(health: &ToolHealth) -> Result<(), CatalogError> {
    if health.checked_at_ms < 0 || health.detail.len() > 2_048 {
        return Err(CatalogError::InvalidDescriptor("health"));
    }
    Ok(())
}

fn validate_grants(
    descriptor: &ToolDescriptor,
    grants: &[CapabilityGrant],
) -> Result<(), CatalogError> {
    let names = grants
        .iter()
        .map(|grant| &grant.name)
        .collect::<BTreeSet<_>>();
    if descriptor
        .required_capabilities
        .iter()
        .any(|required| !names.contains(required))
    {
        return Err(CatalogError::MissingRequiredGrant);
    }
    if grants
        .iter()
        .any(|grant| !descriptor.required_capabilities.contains(&grant.name))
    {
        return Err(CatalogError::UnexpectedGrant);
    }
    Ok(())
}

fn schema_digest(value: &Value) -> Result<Sha256Digest, CatalogError> {
    let canonical = canonical_json(value);
    let bytes = serde_json::to_vec(&canonical)?;
    Ok(Sha256Digest::hash(&bytes))
}

fn canonical_json(value: &Value) -> Value {
    match value {
        Value::Array(values) => Value::Array(values.iter().map(canonical_json).collect()),
        Value::Object(values) => {
            let mut keys = values.keys().collect::<Vec<_>>();
            keys.sort_unstable();
            let mut output = Map::new();
            for key in keys {
                output.insert(key.clone(), canonical_json(&values[key]));
            }
            Value::Object(output)
        }
        primitive => primitive.clone(),
    }
}

#[derive(Debug, Error)]
pub enum CatalogError {
    #[error("tool schema failed: {0}")]
    Schema(#[from] ToolSchemaError),
    #[error("tool-search request failed: {0}")]
    Search(#[from] ToolSearchError),
    #[error("tool identity failed: {0}")]
    Identity(#[from] ToolIdentityError),
    #[error("JSON serialization failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid tool descriptor field: {0}")]
    InvalidDescriptor(&'static str),
    #[error("invalid dynamic-provider snapshot: {0}")]
    InvalidProviderSnapshot(String),
    #[error("tool catalog exceeds the configured {maximum}-tool limit")]
    CatalogLimit { maximum: usize },
    #[error("unknown tool: {0}")]
    UnknownTool(ToolName),
    #[error("catalog revision is stale: expected {expected}, current is {actual}")]
    StaleCatalog { expected: u64, actual: u64 },
    #[error("tool is not qualified: {0}")]
    ToolNotQualified(ToolName),
    #[error("tool is not currently available: {0}")]
    ToolUnavailable(ToolName),
    #[error("attempt is missing a capability grant required by the tool")]
    MissingRequiredGrant,
    #[error("attempt includes a grant not declared by the tool")]
    UnexpectedGrant,
    #[error("catalog changed relative to the pinned tool attempt")]
    PinnedToolChanged,
    #[error("action arguments changed after the tool attempt was pinned")]
    PinnedArgumentsChanged,
    #[error("tool output without a schema must be an object")]
    OutputMustBeObject,
    #[error("catalog revision counter is exhausted")]
    RevisionExhausted,
}

#[cfg(test)]
mod tests {
    use super::{CatalogError, MAX_DYNAMIC_PROVIDER_TOOLS, MAX_TOOL_CATALOG_TOOLS, ToolCatalog};
    use crate::catalog::{
        EffectClass, QualificationState, ToolDescriptor, ToolHealth, ToolHealthState, ToolName,
        ToolRegistration, ToolResourceCost, ToolSearchRequest, ToolVersion,
    };
    use local_ai_core::{
        ActionId, CapabilityGrant, CapabilityName, EgressPolicy, GrantBudget, Locality, ResourceId,
        ResourceScope, Sha256Digest, ToolSchemaError, ToolSchemaLimits,
    };
    use serde_json::{Value, json};

    #[test]
    fn ten_thousand_tool_capacity_preserves_atomic_overflow_and_existing_updates() {
        let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
        let template = registration(QualificationState::Qualified);
        for index in 0..MAX_TOOL_CATALOG_TOOLS {
            let mut tool = template.clone();
            tool.descriptor.name = ToolName::parse(format!("capacity.tool.{index:05}")).unwrap();
            catalog.register(tool).unwrap();
        }
        let revision = catalog.revision();
        let mut overflow = template;
        overflow.descriptor.name = ToolName::parse("mcp.capacity.extra").unwrap();
        assert!(matches!(
            catalog.register(overflow.clone()),
            Err(CatalogError::CatalogLimit { maximum: 10_000 })
        ));
        assert!(matches!(
            catalog.replace_provider_tools("mcp.capacity", vec![overflow]),
            Err(CatalogError::CatalogLimit { maximum: 10_000 })
        ));
        assert_eq!(catalog.revision(), revision);
        assert_eq!(catalog.registrations().len(), MAX_TOOL_CATALOG_TOOLS);
        let mut existing = catalog.registrations().remove(0);
        existing.descriptor.title = "Updated at full registry capacity".into();
        let name = existing.descriptor.name.clone();
        assert_eq!(catalog.register(existing).unwrap(), revision + 1);
        assert_eq!(catalog.registrations().len(), MAX_TOOL_CATALOG_TOOLS);
        assert_eq!(
            catalog
                .catalog_tool(catalog.revision(), &name)
                .unwrap()
                .descriptor
                .title,
            "Updated at full registry capacity"
        );
    }

    fn capability() -> CapabilityName {
        CapabilityName::parse("file.read").expect("capability")
    }

    fn schema() -> Value {
        json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {"path": {"type": "string", "minLength": 1}},
            "required": ["path"],
            "additionalProperties": false
        })
    }

    fn registration(qualification: QualificationState) -> ToolRegistration {
        let evidence = (qualification != QualificationState::Candidate)
            .then(|| Sha256Digest::hash(b"qualification receipt"));
        ToolRegistration {
            descriptor: ToolDescriptor {
                name: ToolName::parse("file.read").expect("tool name"),
                version: ToolVersion::parse("1.0.0").expect("tool version"),
                title: "Read project file".into(),
                summary: "Read bounded text or binary metadata from an isolated project tree."
                    .into(),
                keywords: vec!["file".into(), "read".into(), "project".into()],
                effects: vec![EffectClass::ReadOnly],
                locality: Locality::SameMachine,
                egress_policy: EgressPolicy::Offline,
                required_capabilities: vec![capability()],
                resource_cost: ToolResourceCost {
                    expected_memory_mib: Some(4),
                    expected_duration_ms: Some(100),
                    supports_background: false,
                },
                adapter_revision: "local-ai-file-v1".into(),
                adapter_sha256: Sha256Digest::hash(b"adapter"),
                runtime_sha256: None,
                health: ToolHealth {
                    state: ToolHealthState::Available,
                    checked_at_ms: 100,
                    detail: "fixture healthy".into(),
                },
                qualification,
                qualification_evidence_sha256: evidence,
            },
            input_schema: schema(),
            output_schema: Some(json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"text": {"type": "string"}},
                "required": ["text"],
                "additionalProperties": false
            })),
        }
    }

    fn provider_registration(name: &str, summary: &str, version: u32) -> ToolRegistration {
        let mut registration = registration(QualificationState::Qualified);
        registration.descriptor.name = ToolName::parse(name).expect("provider tool name");
        registration.descriptor.title = name.into();
        registration.descriptor.summary = summary.into();
        registration.descriptor.adapter_revision = format!("mcp-adapter-v{version}");
        registration.descriptor.adapter_sha256 =
            Sha256Digest::hash(format!("mcp adapter {version}").as_bytes());
        registration
    }

    fn search() -> ToolSearchRequest {
        ToolSearchRequest {
            query: "read a project file".into(),
            required_capabilities: vec![capability()],
            max_results: 5,
        }
    }

    fn grant() -> CapabilityGrant {
        CapabilityGrant {
            name: capability(),
            scope: ResourceScope::Subtree(
                ResourceId::parse("workspace:fixture").expect("resource"),
            ),
            budget: GrantBudget {
                max_calls: Some(1),
                max_bytes: Some(4_096),
                expires_at_ms: Some(1_000),
            },
        }
    }

    #[test]
    fn search_defers_schema_until_exact_revision_is_resolved() {
        let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
        assert_eq!(
            catalog
                .register(registration(QualificationState::Qualified))
                .expect("register"),
            1
        );
        let result = catalog.search(&search()).expect("search");
        assert_eq!(result.catalog_revision, 1);
        assert_eq!(result.matches.len(), 1);
        assert_eq!(result.matches[0].tool.descriptor.name.as_str(), "file.read");
        let definition = catalog
            .tool_definition(
                result.catalog_revision,
                &result.matches[0].tool.descriptor.name,
            )
            .expect("tool definition");
        assert_eq!(definition.input_schema, schema());
    }

    #[test]
    fn qualified_available_tool_does_not_match_an_unrelated_query() {
        let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
        catalog
            .register(registration(QualificationState::Qualified))
            .expect("register");
        let mut unrelated = search();
        unrelated.query = "astronomy ephemeris orbital elements".into();
        let result = catalog.search(&unrelated).expect("search");
        assert!(
            result.matches.is_empty(),
            "qualification and health must not manufacture lexical relevance"
        );
    }

    #[test]
    fn controller_filter_is_applied_before_ranking_and_truncation() {
        let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
        catalog
            .register(provider_registration(
                "browser.action",
                "Perform the requested browser action.",
                1,
            ))
            .expect("register browser tool");
        catalog
            .register(provider_registration(
                "file.read",
                "Read a browser cache file from the project.",
                1,
            ))
            .expect("register file tool");
        let request = ToolSearchRequest {
            query: "browser action".into(),
            required_capabilities: Vec::new(),
            max_results: 1,
        };
        assert_eq!(
            catalog.search(&request).unwrap().matches[0]
                .tool
                .descriptor
                .name
                .as_str(),
            "browser.action"
        );
        let filtered = catalog
            .search_matching_names(&request, |name| name.as_str().starts_with("file."))
            .expect("filtered search");
        assert_eq!(filtered.matches.len(), 1);
        assert_eq!(
            filtered.matches[0].tool.descriptor.name.as_str(),
            "file.read"
        );
    }

    #[test]
    fn registrations_copy_exact_contracts_without_linking_catalog_revisions() {
        let mut source = ToolCatalog::new(ToolSchemaLimits::default());
        let original = registration(QualificationState::Qualified);
        source.register(original.clone()).expect("register source");

        let exported = source.registrations();
        assert_eq!(exported, vec![original]);
        let mut composed = ToolCatalog::new(ToolSchemaLimits::default());
        composed
            .register(exported.into_iter().next().expect("registration"))
            .expect("register composed");

        source
            .update_health(
                &ToolName::parse("file.read").expect("name"),
                ToolHealth {
                    state: ToolHealthState::Unavailable,
                    checked_at_ms: 200,
                    detail: "source changed after import".into(),
                },
            )
            .expect("change source");
        let composed_result = composed.search(&search()).expect("search composed");
        assert_eq!(source.revision(), 2);
        assert_eq!(composed.revision(), 1);
        assert_eq!(
            composed_result.matches[0].tool.descriptor.health.state,
            ToolHealthState::Available
        );
    }

    #[test]
    fn attempt_pins_exact_tool_schemas_grants_and_environment() {
        let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
        catalog
            .register(registration(QualificationState::Qualified))
            .expect("register");
        let result = catalog.search(&search()).expect("search");
        let attempt = catalog
            .pin_attempt(
                result.catalog_revision,
                &result.matches[0].tool.descriptor.name,
                ActionId::new(),
                &json!({"path": "src/lib.rs"}),
                vec![grant()],
                Sha256Digest::hash(b"configuration"),
                Sha256Digest::hash(b"isolation"),
            )
            .expect("pinned attempt");
        assert_eq!(attempt.catalog_revision, 1);
        assert_eq!(attempt.required_grants, vec![grant()]);
        assert_eq!(
            attempt.arguments_sha256,
            super::schema_digest(&json!({"path": "src/lib.rs"})).expect("argument digest")
        );
        catalog
            .validate_output(&attempt, &json!({"text": "contents"}))
            .expect("valid output");
        assert!(
            catalog
                .validate_output(&attempt, &json!({"wrong": true}))
                .is_err()
        );
    }

    #[test]
    fn adapter_output_validation_preserves_pinned_schema_and_argument_limits() {
        let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
        catalog
            .register(registration(QualificationState::Qualified))
            .unwrap();
        let name = ToolName::parse("file.read").unwrap();
        let input = json!({"path":"src/lib.rs"});
        let attempt = catalog
            .pin_attempt(
                catalog.revision(),
                &name,
                ActionId::new(),
                &input,
                vec![grant()],
                Sha256Digest::hash(b"configuration"),
                Sha256Digest::hash(b"isolation"),
            )
            .unwrap();
        catalog
            .validate_output(&attempt, &json!({"text":"x".repeat(2*1024*1024)}))
            .unwrap();
        assert!(matches!(
            catalog.pin_attempt(
                catalog.revision(),
                &name,
                ActionId::new(),
                &json!({"path":"x".repeat(ToolSchemaLimits::default().max_argument_bytes)}),
                vec![grant()],
                Sha256Digest::hash(b"configuration"),
                Sha256Digest::hash(b"isolation")
            ),
            Err(CatalogError::Schema(
                local_ai_core::ToolSchemaError::ArgumentsTooLarge { .. }
            ))
        ));
        // JSON escaping must not turn a bounded adapter response into an
        // oversized model-argument error.
        catalog
            .validate_output(&attempt, &json!({"text":"\u{1}".repeat(200_000)}))
            .unwrap();
        assert!(matches!(
            catalog.validate_pinned_arguments(&attempt, &json!({"path":"x".repeat(1024*1024)})),
            Err(CatalogError::Schema(
                ToolSchemaError::ArgumentsTooLarge { .. }
            ))
        ));
        assert!(matches!(
            catalog.validate_output(&attempt, &json!(["contents"])),
            Err(CatalogError::Schema(ToolSchemaError::OutputNotObject))
        ));
        assert!(
            catalog
                .validate_output(&attempt, &json!({"wrong":true}))
                .is_err()
        );
        let mut changed = attempt;
        changed.output_schema = Some(json!({"type":"object"}));
        assert!(matches!(
            catalog.validate_output(&changed, &json!({})),
            Err(CatalogError::PinnedToolChanged)
        ));
    }

    #[test]
    fn catalog_change_invalidates_search_without_substituting_a_tool() {
        let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
        catalog
            .register(registration(QualificationState::Qualified))
            .expect("register");
        let old = catalog.search(&search()).expect("search");
        let attempt = catalog
            .pin_attempt(
                old.catalog_revision,
                &old.matches[0].tool.descriptor.name,
                ActionId::new(),
                &json!({"path": "src/lib.rs"}),
                vec![grant()],
                Sha256Digest::hash(b"configuration"),
                Sha256Digest::hash(b"isolation"),
            )
            .expect("attempt");
        catalog
            .update_health(
                &ToolName::parse("file.read").expect("name"),
                ToolHealth {
                    state: ToolHealthState::Unavailable,
                    checked_at_ms: 200,
                    detail: "fixture disconnected".into(),
                },
            )
            .expect("health update");
        assert!(matches!(
            catalog.tool_definition(old.catalog_revision, &old.matches[0].tool.descriptor.name),
            Err(CatalogError::StaleCatalog {
                expected: 1,
                actual: 2
            })
        ));
        catalog
            .validate_output(&attempt, &json!({"text": "finished under pinned revision"}))
            .expect("started attempt remains independently verifiable");
    }

    #[test]
    fn candidate_tool_is_discoverable_but_cannot_be_pinned_as_qualified() {
        let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
        catalog
            .register(registration(QualificationState::Candidate))
            .expect("register candidate");
        let result = catalog.search(&search()).expect("search");
        assert_eq!(result.matches.len(), 1);
        assert!(matches!(
            catalog.pin_attempt(
                result.catalog_revision,
                &result.matches[0].tool.descriptor.name,
                ActionId::new(),
                &json!({"path": "src/lib.rs"}),
                vec![grant()],
                Sha256Digest::hash(b"configuration"),
                Sha256Digest::hash(b"isolation"),
            ),
            Err(CatalogError::ToolNotQualified(_))
        ));
    }

    #[test]
    fn canonical_schema_digest_does_not_depend_on_object_insertion_order() {
        let mut first = ToolCatalog::new(ToolSchemaLimits::default());
        let mut second = ToolCatalog::new(ToolSchemaLimits::default());
        let registration = registration(QualificationState::Qualified);
        let mut reordered = registration.clone();
        reordered.input_schema = json!({
            "additionalProperties": false,
            "required": ["path"],
            "properties": {"path": {"minLength": 1, "type": "string"}},
            "type": "object",
            "$schema": "https://json-schema.org/draft/2020-12/schema"
        });
        first.register(registration).expect("first registration");
        second.register(reordered).expect("second registration");
        let first_tool = &first.search(&search()).expect("first search").matches[0].tool;
        let second_tool = &second.search(&search()).expect("second search").matches[0].tool;
        assert_eq!(
            first_tool.input_schema_sha256,
            second_tool.input_schema_sha256
        );
    }

    #[test]
    fn provider_snapshots_are_atomic_order_independent_and_revision_bound() {
        let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
        let first = catalog
            .replace_provider_tools(
                "mcp.example",
                vec![
                    provider_registration("mcp.example.zeta", "zeta lookup", 1),
                    provider_registration("mcp.example.alpha", "alpha lookup", 1),
                ],
            )
            .expect("first provider snapshot");
        assert!(first.changed);
        assert_eq!(
            first.added.iter().map(ToolName::as_str).collect::<Vec<_>>(),
            ["mcp.example.alpha", "mcp.example.zeta"]
        );
        assert_eq!(first.catalog_revision, 1);

        let old_search = catalog
            .search(&ToolSearchRequest {
                query: "alpha lookup".into(),
                required_capabilities: vec![capability()],
                max_results: 4,
            })
            .expect("old search");
        let same = catalog
            .replace_provider_tools(
                "mcp.example",
                vec![
                    provider_registration("mcp.example.alpha", "alpha lookup", 1),
                    provider_registration("mcp.example.zeta", "zeta lookup", 1),
                ],
            )
            .expect("equivalent reordered snapshot");
        assert!(!same.changed);
        assert_eq!(same.catalog_revision, first.catalog_revision);

        let changed = catalog
            .replace_provider_tools(
                "mcp.example",
                vec![provider_registration(
                    "mcp.example.alpha",
                    "alpha lookup updated",
                    2,
                )],
            )
            .expect("changed provider snapshot");
        assert_eq!(
            changed
                .updated
                .iter()
                .map(ToolName::as_str)
                .collect::<Vec<_>>(),
            ["mcp.example.alpha"]
        );
        assert_eq!(
            changed
                .removed
                .iter()
                .map(ToolName::as_str)
                .collect::<Vec<_>>(),
            ["mcp.example.zeta"]
        );
        assert!(matches!(
            catalog.tool_definition(
                old_search.catalog_revision,
                &ToolName::parse("mcp.example.alpha").expect("name")
            ),
            Err(CatalogError::StaleCatalog { .. })
        ));
    }

    #[test]
    fn invalid_or_cross_provider_snapshots_leave_catalog_unchanged() {
        let mut catalog = ToolCatalog::new(ToolSchemaLimits::default());
        catalog
            .register(provider_registration("controller.static", "static tool", 1))
            .expect("static tool");
        catalog
            .replace_provider_tools(
                "mcp.owner",
                vec![provider_registration("mcp.owner.tool", "owned tool", 1)],
            )
            .expect("owned snapshot");
        let revision = catalog.revision();
        let registrations = catalog.registrations();

        for result in [
            catalog.replace_provider_tools(
                "mcp.other",
                vec![provider_registration("mcp.owner.tool", "stolen", 2)],
            ),
            catalog.replace_provider_tools(
                "mcp.owner",
                vec![
                    provider_registration("mcp.owner.duplicate", "one", 1),
                    provider_registration("mcp.owner.duplicate", "two", 1),
                ],
            ),
            catalog.replace_provider_tools(
                "mcp.other",
                vec![provider_registration(
                    "controller.static",
                    "stolen static",
                    2,
                )],
            ),
            catalog.replace_provider_tools("", Vec::new()),
        ] {
            assert!(matches!(
                result,
                Err(CatalogError::InvalidProviderSnapshot(_))
            ));
            assert_eq!(catalog.revision(), revision);
            assert_eq!(catalog.registrations(), registrations);
        }

        let mut invalid_schema = provider_registration("mcp.owner.invalid", "invalid", 1);
        invalid_schema.input_schema = json!({"type": "not-a-json-schema-type"});
        assert!(
            catalog
                .replace_provider_tools("mcp.owner", vec![invalid_schema])
                .is_err()
        );
        assert_eq!(catalog.revision(), revision);
        assert_eq!(catalog.registrations(), registrations);

        let oversized = (0..=MAX_DYNAMIC_PROVIDER_TOOLS)
            .map(|index| {
                provider_registration(&format!("mcp.oversized.tool-{index:03}"), "bounded tool", 1)
            })
            .collect();
        assert!(matches!(
            catalog.replace_provider_tools("mcp.oversized", oversized),
            Err(CatalogError::InvalidProviderSnapshot(_))
        ));
        assert_eq!(catalog.revision(), revision);
        assert_eq!(catalog.registrations(), registrations);
    }

    #[test]
    fn repeated_provider_churn_is_deterministic_and_stales_prior_searches() {
        let mut left = ToolCatalog::new(ToolSchemaLimits::default());
        let mut right = ToolCatalog::new(ToolSchemaLimits::default());
        for version in 1..=128 {
            let old_revision = left.revision();
            let mut snapshot = vec![provider_registration(
                "mcp.churn.query",
                &format!("query version {version}"),
                version,
            )];
            if version % 5 != 0 {
                snapshot.push(provider_registration(
                    "mcp.churn.aux",
                    &format!("aux version {version}"),
                    version,
                ));
            }
            let mut reversed = snapshot.clone();
            reversed.reverse();
            let left_delta = left
                .replace_provider_tools("mcp.churn", snapshot)
                .expect("left churn");
            let right_delta = right
                .replace_provider_tools("mcp.churn", reversed)
                .expect("right churn");
            assert!(left_delta.changed);
            assert_eq!(left_delta, right_delta);
            assert_eq!(left.registrations(), right.registrations());
            if old_revision != 0 {
                assert!(matches!(
                    left.tool_definition(
                        old_revision,
                        &ToolName::parse("mcp.churn.query").expect("name")
                    ),
                    Err(CatalogError::StaleCatalog { .. })
                ));
            }
        }
    }
}
