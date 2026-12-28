//! Durable `SQLite` ledger and content-addressed evidence storage.

mod draft;
mod evidence;
mod ledger;
pub mod short_references;

pub use draft::{
    AppendDraft, BeginDraft, DraftChunk, DraftEventKind, DraftEventReplay, DraftRecord,
    DraftStatus, DraftStore, DraftStoreError, DraftStoreOptions, DraftStoreOutcome, FinishDraft,
    RebaseDraft,
};
pub use evidence::{
    EVIDENCE_STORE_RUNTIME_RECEIPT_VERSION, EvidenceError, EvidenceReceipt, EvidenceStore,
    EvidenceStoreRuntimeReceipt, EvidenceStoreRuntimeReceiptError,
};
pub use ledger::{
    ActionPreparation, AppendEvent, AppendOutcome, CheckpointReport, IntegrityReport, Ledger,
    LedgerError, LedgerOptions, SessionProjection, StoredActionRequest, StoredEvent,
};
