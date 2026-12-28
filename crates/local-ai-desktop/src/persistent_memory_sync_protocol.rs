//! Bounded paired-execution-desktop protocol. Local display aliases never cross
//! this boundary. Pair authorization is loaded again in the import transaction.
use super::{Entry, Kind, TEXT_BYTES};
use hmac::{Hmac, KeyInit, Mac};
use local_ai_core::{OwnerId, Sha256Digest};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::BTreeSet;
use uuid::Uuid;

pub const MAX_ENVELOPE_BYTES: usize = 1024 * 1024;
pub const MAX_OPERATIONS: usize = 128;
pub const MAX_OPERATION_BYTES: usize = 64 * 1024;
pub const MAX_PARENTS: usize = 512;
pub type Result<T> = std::result::Result<T, String>;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectOrigin {
    pub object_id: Uuid,
    pub execution_desktop_id: Uuid,
    pub native_id: String,
    pub initial_record_sha256: Sha256Digest,
    pub initial_canonical_record_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Operation {
    pub version: u32,
    pub operation_id: Uuid,
    pub owner_id: OwnerId,
    pub domain_id: Uuid,
    pub author_execution_desktop_id: Uuid,
    pub source_execution_desktop_id: Uuid,
    pub origin: ObjectOrigin,
    pub parents: Vec<Sha256Digest>,
    pub owner_resolution: bool,
    pub record: Entry,
}
impl Operation {
    pub fn sha256(&self) -> Result<Sha256Digest> {
        self.validate()?;
        Ok(Sha256Digest::hash(
            &serde_json::to_vec(self).map_err(|e| e.to_string())?,
        ))
    }
    pub fn validate(&self) -> Result<()> {
        let zero = Sha256Digest::from_bytes([0; 32]);
        if self.version != 1
            || !self.owner_id.is_v7()
            || self.operation_id.is_nil()
            || self.domain_id.is_nil()
            || self.author_execution_desktop_id.is_nil()
            || self.source_execution_desktop_id.is_nil()
            || self.origin.object_id.is_nil()
            || self.origin.execution_desktop_id.is_nil()
            || self.origin.initial_record_sha256 == zero
            || self.origin.initial_canonical_record_sha256 == zero
            || !native_id(&self.origin.native_id)
            || !native_id(&self.record.id)
            || self.parents.len() > MAX_PARENTS
            || self.parents.iter().collect::<BTreeSet<_>>().len() != self.parents.len()
            || self.parents.windows(2).any(|p| p[0] >= p[1])
            || self.record.revision < 1
            || !matches!(self.record.kind, Kind::Personal | Kind::Knowledge)
            || self.record.text.is_empty()
            || self.record.text.len() > TEXT_BYTES
            || !matches!(self.record.status.as_str(), "active" | "retired")
            || self.record.sources.len() > 8
            || self
                .record
                .sources
                .iter()
                .any(|s| s.is_empty() || s.len() > 1000)
            || self.record.project.is_empty()
            || self.record.project.len() > 192
            || (self.record.kind == Kind::Personal && self.record.project != "*")
            || (self.record.kind == Kind::Knowledge && self.record.project == "*")
            || (self.parents.is_empty() && (self.record.revision != 1 || self.owner_resolution))
            || (!self.owner_resolution && self.parents.len() > 1)
            || (self.owner_resolution && self.parents.len() < 2)
        {
            return Err("Invalid synchronization operation identity/scope/bounds".into());
        }
        if serde_json::to_vec(self).map_err(|e| e.to_string())?.len() > MAX_OPERATION_BYTES {
            return Err("Synchronization operation exceeds its bounded wire size".into());
        }
        if self.parents.is_empty()
            && (self.record.id != self.origin.native_id
                || Sha256Digest::hash(
                    &serde_json::to_vec(&self.record).map_err(|e| e.to_string())?,
                ) != self.origin.initial_canonical_record_sha256)
        {
            return Err("Initial record differs from retained object origin".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeBody {
    pub version: u32,
    pub envelope_id: Uuid,
    pub owner_id: OwnerId,
    pub domain_id: Uuid,
    pub pair_id: Uuid,
    pub pair_revision: u64,
    pub from_execution_desktop_id: Uuid,
    pub to_execution_desktop_id: Uuid,
    pub operations: Vec<Operation>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub body: EnvelopeBody,
    /// HMAC-SHA256, not a claim that a mere content hash authenticates a peer.
    pub authentication: Sha256Digest,
}

/// The owner pairing service persists this grant locally. An inference endpoint
/// or connector ID is deliberately not representable as an execution authority.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DesktopPairGrant {
    pub pair_id: Uuid,
    pub revision: u64,
    pub owner_id: OwnerId,
    pub domain_id: Uuid,
    pub local_execution_desktop_id: Uuid,
    pub peer_execution_desktop_id: Uuid,
    pub personal: bool,
    pub knowledge_projects: BTreeSet<String>,
    pub active: bool,
}
impl DesktopPairGrant {
    pub fn validate(&self) -> Result<()> {
        if !self.owner_id.is_v7()
            || self.domain_id.is_nil()
            || self.pair_id.is_nil()
            || self.revision == 0
            || self.local_execution_desktop_id.is_nil()
            || self.peer_execution_desktop_id.is_nil()
            || self.local_execution_desktop_id == self.peer_execution_desktop_id
            || self.knowledge_projects.len() > 1024
            || self
                .knowledge_projects
                .iter()
                .any(|v| v.is_empty() || v == "*" || v.len() > 192)
        {
            return Err("Invalid owner execution-desktop pairing grant".into());
        }
        Ok(())
    }
    pub fn permits(&self, record: &Entry) -> bool {
        self.active
            && match record.kind {
                Kind::Personal => self.personal && record.project == "*",
                Kind::Knowledge => self.knowledge_projects.contains(&record.project),
                _ => false,
            }
    }
}

impl Envelope {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let raw = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        if raw.len() > MAX_ENVELOPE_BYTES {
            return Err("Synchronization envelope exceeds 1 MiB".into());
        }
        Ok(raw)
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() > MAX_ENVELOPE_BYTES {
            return Err("Synchronization envelope exceeds 1 MiB".into());
        }
        let value: serde_json::Value = serde_json::from_slice(raw).map_err(|e| e.to_string())?;
        // Existing Entry is a retained permissive record type. Wire operations
        // are stricter, so unknown fields cannot disappear before authentication.
        if let Some(operations) = value["body"]["operations"].as_array() {
            for operation in operations {
                if operation["record"].as_object().is_some_and(|record| {
                    record.keys().any(|key| {
                        ![
                            "id",
                            "revision",
                            "kind",
                            "project",
                            "text",
                            "status",
                            "source",
                            "sources",
                            "updated_ms",
                        ]
                        .contains(&key.as_str())
                    })
                }) {
                    return Err("Unknown synchronized record field".into());
                }
            }
        }
        serde_json::from_value(value).map_err(|e| e.to_string())
    }
    pub(super) fn sign(
        body: EnvelopeBody,
        grant: &DesktopPairGrant,
        key: &[u8; 32],
    ) -> Result<Self> {
        grant.validate()?;
        validate_body(&body, grant, false)?;
        let bytes = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
        let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|e| e.to_string())?;
        mac.update(b"local-ai.paired-desktop-memory.v1\0");
        mac.update(&bytes);
        let envelope = Self {
            body,
            authentication: Sha256Digest::from_bytes(mac.finalize().into_bytes().into()),
        };
        envelope.encode()?;
        Ok(envelope)
    }
    pub(super) fn verify_current(&self, grant: &DesktopPairGrant, key: &[u8; 32]) -> Result<()> {
        self.verify(grant, key, true)
    }
    pub(super) fn verify_outgoing(&self, grant: &DesktopPairGrant, key: &[u8; 32]) -> Result<()> {
        self.verify(grant, key, false)
    }
    fn verify(&self, grant: &DesktopPairGrant, key: &[u8; 32], incoming: bool) -> Result<()> {
        grant.validate()?;
        validate_body(&self.body, grant, incoming)?;
        self.encode()?;
        let bytes = serde_json::to_vec(&self.body).map_err(|e| e.to_string())?;
        let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|e| e.to_string())?;
        mac.update(b"local-ai.paired-desktop-memory.v1\0");
        mac.update(&bytes);
        mac.verify_slice(self.authentication.as_bytes())
            .map_err(|_| "Owner desktop pair authentication failed".to_owned())
    }
}
fn validate_body(body: &EnvelopeBody, grant: &DesktopPairGrant, incoming: bool) -> Result<()> {
    let (from, to) = if incoming {
        (
            grant.peer_execution_desktop_id,
            grant.local_execution_desktop_id,
        )
    } else {
        (
            grant.local_execution_desktop_id,
            grant.peer_execution_desktop_id,
        )
    };
    if !grant.active
        || body.version != 1
        || body.envelope_id.is_nil()
        || body.owner_id != grant.owner_id
        || body.domain_id != grant.domain_id
        || body.pair_id != grant.pair_id
        || body.pair_revision != grant.revision
        || body.from_execution_desktop_id != from
        || body.to_execution_desktop_id != to
        || body.operations.len() > MAX_OPERATIONS
    {
        return Err("Current owner desktop pair does not authorize this envelope".into());
    }
    for operation in &body.operations {
        operation.validate()?;
        if operation.owner_id != grant.owner_id
            || operation.domain_id != grant.domain_id
            || !grant.permits(&operation.record)
        {
            return Err("Paired desktop memory operation is outside owner/project scope".into());
        }
    }
    Ok(())
}
fn native_id(value: &str) -> bool {
    uuid::Uuid::parse_str(value).is_ok()
        || ["M-", "K-"].iter().any(|prefix| {
            value.strip_prefix(prefix).is_some_and(|tail| {
                (tail.len() == 16 && tail.bytes().all(|b| b.is_ascii_hexdigit()))
                    || uuid::Uuid::parse_str(tail).is_ok()
            })
        })
}
