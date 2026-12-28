use crate::{CorrelationId, MessageId, SessionId};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SchemaVersion {
    pub major: u16,
    pub minor: u16,
}

impl SchemaVersion {
    pub const V1_0: Self = Self { major: 1, minor: 0 };

    #[must_use]
    pub const fn is_compatible_with(self, reader: Self) -> bool {
        self.major == reader.major && self.minor <= reader.minor
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Locality {
    SameProcess,
    SameMachine,
    SameLan,
    Remote,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressPolicy {
    Offline,
    OwnerAuthorizedSession,
    OwnerAuthorizedPersistent,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProducerIdentity {
    pub adapter: String,
    pub implementation_version: String,
    pub locality: Locality,
    pub egress_policy: EgressPolicy,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MessageEnvelope<T> {
    pub schema: SchemaVersion,
    pub message_id: MessageId,
    pub session_id: SessionId,
    pub causation_id: Option<MessageId>,
    pub correlation_id: CorrelationId,
    pub occurred_at_ms: i64,
    pub producer: ProducerIdentity,
    pub payload: T,
}

impl<T> MessageEnvelope<T> {
    #[must_use]
    pub fn new(
        session_id: SessionId,
        correlation_id: CorrelationId,
        occurred_at_ms: i64,
        producer: ProducerIdentity,
        payload: T,
    ) -> Self {
        Self {
            schema: SchemaVersion::V1_0,
            message_id: MessageId::new(),
            session_id,
            causation_id: None,
            correlation_id,
            occurred_at_ms,
            producer,
            payload,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{EgressPolicy, Locality, MessageEnvelope, ProducerIdentity, SchemaVersion};
    use crate::{CorrelationId, SessionId};

    #[test]
    fn version_compatibility_is_directional() {
        let older = SchemaVersion { major: 1, minor: 1 };
        let reader = SchemaVersion { major: 1, minor: 2 };
        assert!(older.is_compatible_with(reader));
        assert!(!reader.is_compatible_with(older));
        assert!(!older.is_compatible_with(SchemaVersion { major: 2, minor: 0 }));
    }

    #[test]
    fn effectful_envelope_rejects_unknown_fields() {
        let envelope = MessageEnvelope::new(
            SessionId::new(),
            CorrelationId::new(),
            42,
            ProducerIdentity {
                adapter: "fixture".to_owned(),
                implementation_version: "1".to_owned(),
                locality: Locality::SameProcess,
                egress_policy: EgressPolicy::Offline,
            },
            "payload".to_owned(),
        );
        let mut value = serde_json::to_value(envelope).expect("serialize envelope");
        value
            .as_object_mut()
            .expect("envelope object")
            .insert("unexpected".to_owned(), serde_json::json!(true));
        assert!(serde_json::from_value::<MessageEnvelope<String>>(value).is_err());
    }
}
