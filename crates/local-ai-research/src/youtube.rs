//! Timestamped caption text uses the ordinary retained-document boundary.
//! Metadata/caption acquisition is supplied by a separately pinned adapter.
use crate::{PublicDocument, PublicDocumentReference};
use local_ai_core::Sha256Digest;
use local_ai_store::EvidenceStore;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use thiserror::Error;

const MAX_CAPTION_BYTES: usize = 8 * 1024 * 1024;
const MAX_CUES: usize = 100_000;
const MAX_TEXT_BYTES: usize = 32 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum YoutubeRequest {
    SearchYoutube {
        #[schemars(length(min = 1, max = 2048))]
        query: String,
        #[serde(default = "search_limit")]
        #[schemars(range(min = 1, max = 20))]
        limit: u16,
    },
    OpenYoutube {
        /// The 11-character video ID, not a complete URL.
        #[schemars(length(min = 11, max = 11))]
        video_id: String,
        #[serde(default = "english")]
        #[schemars(length(min = 1, max = 8))]
        languages: Vec<String>,
        #[serde(default = "preview_bytes")]
        #[schemars(range(min = 32, max = 32768))]
        max_bytes: u32,
    },
}
const fn search_limit() -> u16 {
    5
}
const fn preview_bytes() -> u32 {
    4096
}
fn english() -> Vec<String> {
    vec!["en".into()]
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct YoutubeVideo {
    pub video_id: String,
    pub title: String,
    pub channel: Option<String>,
    pub duration_seconds: Option<f64>,
    pub upload_date: Option<String>,
    pub description: String,
    #[serde(default)]
    pub title_truncated: bool,
    #[serde(default)]
    pub description_truncated: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct YoutubeCaptionTrack {
    pub language: String,
    pub automatic: bool,
    pub url: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct YoutubeMetadata {
    pub video: YoutubeVideo,
    pub tracks: Vec<YoutubeCaptionTrack>,
    pub execution_evidence_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct YoutubeSearchResult {
    pub videos: Vec<YoutubeVideo>,
    pub execution_evidence_sha256: Sha256Digest,
}

/// Bounded metadata only. No cookie/account, media-download or generation
/// capability is implied by implementing this adapter.
pub trait YoutubeProvider {
    fn search(&self, query: &str, limit: u16)
    -> Result<YoutubeSearchResult, crate::AdapterFailure>;
    fn metadata(&self, video_id: &str) -> Result<YoutubeMetadata, crate::AdapterFailure>;
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum YoutubeReport {
    SearchYoutube {
        session_id: String,
        retrieved_at_unix_ms: u64,
        result: YoutubeSearchResult,
    },
    OpenYoutube {
        session_id: String,
        retrieved_at_unix_ms: u64,
        video: YoutubeVideo,
        execution_evidence_sha256: Sha256Digest,
        transcript: Option<Box<RetainedYoutubeTranscript>>,
        read: Option<Box<crate::DocumentReadReport>>,
        failures: Vec<crate::AdapterFailure>,
    },
}

/// A requested language is selected first; within that language, prefer a
/// publisher-provided track before automatically generated captions.
#[must_use]
pub fn select_youtube_track<'a>(
    tracks: &'a [YoutubeCaptionTrack],
    languages: &[String],
) -> Option<&'a YoutubeCaptionTrack> {
    for language in languages {
        for automatic in [false, true] {
            if let Some(track) = tracks.iter().find(|track| {
                track.automatic == automatic && track.language.eq_ignore_ascii_case(language)
            }) {
                return Some(track);
            }
            let prefix = format!("{}-", language.to_ascii_lowercase());
            if let Some(track) = tracks.iter().find(|track| {
                track.automatic == automatic
                    && track.language.to_ascii_lowercase().starts_with(&prefix)
            }) {
                return Some(track);
            }
        }
    }
    None
}

#[must_use]
pub fn validate_youtube_query(query: &str, limit: u16) -> bool {
    !query.trim().is_empty()
        && query.len() <= 2048
        && !query.contains('\0')
        && (1..=20).contains(&limit)
}

#[must_use]
pub fn valid_youtube_caption_url(input: &str) -> bool {
    crate::UrlPolicy::default().parse(input).is_ok_and(|url| {
        let parsed = url.as_url();
        parsed.scheme() == "https"
            && parsed
                .host_str()
                .is_some_and(|host| matches!(host, "www.youtube.com" | "youtube.com"))
            && parsed.path() == "/api/timedtext"
    })
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct YoutubeCaptionCue {
    pub start_ms: u64,
    pub duration_ms: Option<u64>,
    pub byte_start: usize,
    pub byte_end: usize,
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RetainedYoutubeTranscript {
    pub video_id: String,
    pub language: String,
    pub automatic: bool,
    pub document: PublicDocumentReference,
    pub cue_index_sha256: Sha256Digest,
    pub cue_count: usize,
    pub modality: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caption_snapshot_evidence_sha256: Option<Sha256Digest>,
}

#[derive(Deserialize)]
struct Json3 {
    events: Vec<Json3Event>,
}
#[derive(Deserialize)]
struct Json3Event {
    #[serde(rename = "tStartMs")]
    start_ms: Option<u64>,
    #[serde(rename = "dDurationMs")]
    duration_ms: Option<u64>,
    #[serde(default)]
    segs: Vec<Json3Segment>,
}
#[derive(Deserialize)]
struct Json3Segment {
    utf8: String,
}

#[derive(Debug, Error)]
pub enum YoutubeCaptionError {
    #[error("invalid video identifier, language, caption timing or caption size")]
    Invalid,
    #[error("no caption text is available in this track")]
    Unavailable,
    #[error("invalid JSON3 captions: {0}")]
    Json(#[from] serde_json::Error),
    #[error("caption evidence could not be retained: {0}")]
    Evidence(#[from] local_ai_store::EvidenceError),
}

#[must_use]
pub fn valid_youtube_video_id(id: &str) -> bool {
    id.len() == 11
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// Preserve cue order and wording, including repeated or overlapping auto
/// captions. Neither speech transcription nor video-frame analysis occurs.
pub fn retain_youtube_json3(
    store: &EvidenceStore,
    video_id: &str,
    language: &str,
    automatic: bool,
    original: &[u8],
    retrieved_at_unix_ms: u64,
) -> Result<RetainedYoutubeTranscript, YoutubeCaptionError> {
    if !valid_youtube_video_id(video_id)
        || language.is_empty()
        || language.len() > 64
        || !language
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        || original.len() > MAX_CAPTION_BYTES
    {
        return Err(YoutubeCaptionError::Invalid);
    }
    let track: Json3 = serde_json::from_slice(original)?;
    if track.events.len() > MAX_CUES {
        return Err(YoutubeCaptionError::Invalid);
    }
    let mut text = String::new();
    let mut cues = Vec::new();
    for event in track.events {
        let wording = event
            .segs
            .into_iter()
            .map(|segment| segment.utf8)
            .collect::<String>();
        if wording.trim().is_empty() {
            continue;
        }
        let start = event.start_ms.ok_or(YoutubeCaptionError::Invalid)?;
        if event
            .duration_ms
            .is_some_and(|duration| start.checked_add(duration).is_none())
        {
            return Err(YoutubeCaptionError::Invalid);
        }
        let byte_start = text.len();
        write!(text, "[{}.{:03}s] ", start / 1000, start % 1000)
            .expect("writing to String cannot fail");
        text.push_str(&wording);
        text.push('\n');
        if text.len() > MAX_TEXT_BYTES {
            return Err(YoutubeCaptionError::Invalid);
        }
        cues.push(YoutubeCaptionCue {
            start_ms: start,
            duration_ms: event.duration_ms,
            byte_start,
            byte_end: text.len(),
        });
    }
    if cues.is_empty() {
        return Err(YoutubeCaptionError::Unavailable);
    }
    let raw = store.put_bytes(original)?;
    let extracted = store.put_bytes(text.as_bytes())?;
    let index = store.put_bytes(&serde_json::to_vec(&cues)?)?;
    let document = PublicDocument {
        http_status: None,
        version: 1,
        source_id: format!("youtube:{video_id}:{language}:{}", raw.sha256),
        url: format!("https://www.youtube.com/watch?v={video_id}"),
        snapshot_sha256: raw.sha256,
        text_sha256: extracted.sha256,
        text_bytes: extracted.bytes,
        retrieved_at_unix_ms,
    };
    let receipt = store.put_bytes(&serde_json::to_vec(&document)?)?;
    Ok(RetainedYoutubeTranscript {
        video_id: video_id.into(),
        language: language.into(),
        automatic,
        document: PublicDocumentReference {
            document_sha256: receipt.sha256,
            document,
        },
        cue_index_sha256: index.sha256,
        cue_count: cues.len(),
        modality: "caption_text_only".into(),
        caption_snapshot_evidence_sha256: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DocumentReadReport, DocumentReport, DocumentRequest, PublicDocumentLibrary};
    use serde_json::json;

    #[test]
    fn overlapping_captions_keep_timing_wording_and_page_without_duplicate_bytes() {
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path()).unwrap();
        let raw = serde_json::to_vec(&json!({"events":[
            {"tStartMs":0,"dDurationMs":10,"segs":[]},
            {"tStartMs":1234,"dDurationMs":6000,"segs":[{"utf8":"Rust 🦀 "},{"utf8":"ownership"}]},
            {"tStartMs":1250,"segs":[{"utf8":"ownership"}]},
            {"tStartMs":72500,"segs":[{"utf8":"Later evidence"}]}
        ]}))
        .unwrap();
        let retained =
            retain_youtube_json3(&evidence, "Kl90J5RmPxY", "en-US", true, &raw, 10).unwrap();
        assert_eq!(retained.cue_count, 3);
        assert!(retained.automatic);
        assert_eq!(retained.modality, "caption_text_only");
        let library = PublicDocumentLibrary::open(&evidence, "youtube-test").unwrap();
        library.issue(&retained.document).unwrap();
        let (_, full) = library
            .read_text(retained.document.document_sha256)
            .unwrap();
        assert_eq!(
            full,
            "[1.234s] Rust 🦀 ownership\n[1.250s] ownership\n[72.500s] Later evidence\n"
        );
        let index = evidence.verify(retained.cue_index_sha256).unwrap();
        let cues: Vec<YoutubeCaptionCue> = serde_json::from_slice(
            &evidence
                .read_verified(index.sha256, index.bytes, index.bytes)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(cues[0].start_ms, 1234);
        assert_eq!(cues[0].duration_ms, Some(6000));
        assert!(full[cues[2].byte_start..cues[2].byte_end].contains("Later evidence"));
        let mut request = DocumentRequest::ReadSource {
            document_sha256: retained.document.document_sha256,
            byte_start: 0,
            byte_end: None,
            max_bytes: 32,
            save_for_next_turn: Some(true),
        };
        let mut reconstructed = String::new();
        loop {
            let DocumentReport::Read(DocumentReadReport {
                text, continuation, ..
            }) = library.execute(request).unwrap()
            else {
                panic!("read")
            };
            reconstructed.push_str(&text);
            let Some(next) = continuation else {
                break;
            };
            request = next;
        }
        assert_eq!(reconstructed, full);
        assert!(
            PublicDocumentLibrary::open(&evidence, "unrelated-session")
                .unwrap()
                .read_text(retained.document.document_sha256)
                .is_err()
        );
    }

    #[test]
    fn unavailable_and_malformed_captions_cannot_fabricate_a_transcript() {
        let root = tempfile::tempdir().unwrap();
        let evidence = EvidenceStore::open(root.path()).unwrap();
        for raw in [
            r#"{"events":[]}"#,
            r#"{"events":[{"segs":[{"utf8":"text without time"}]}]}"#,
            r#"{"events":[{"tStartMs":-1,"segs":[{"utf8":"bad time"}]}]}"#,
            r#"{"events":[{"tStartMs":18446744073709551615,"dDurationMs":1,"segs":[{"utf8":"overflow"}]}]}"#,
        ] {
            assert!(
                retain_youtube_json3(&evidence, "Kl90J5RmPxY", "en", false, raw.as_bytes(), 1)
                    .is_err()
            );
        }
        assert!(!valid_youtube_video_id("../bad-url"));
        assert!(
            retain_youtube_json3(&evidence, "Kl90J5RmPxY", "../../cookies", false, b"{}", 1)
                .is_err()
        );
    }
}
