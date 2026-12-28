//! Shared original bounded YouTube metadata protocol; no OS launch policy.
use local_ai_core::Sha256Digest;
use local_ai_research::{AdapterFailure,YoutubeCaptionTrack,YoutubeMetadata,YoutubeSearchResult,YoutubeVideo,valid_youtube_caption_url,valid_youtube_video_id};
use serde::Serialize;
use serde_json::Value;
pub(super) const READY:&[u8]=b"LOCAL_AI_YOUTUBE_READY\n";


pub(super) fn failure(error: impl std::fmt::Display) -> AdapterFailure {
    let text = error.to_string();
    let mut end = text.len().min(3500);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    AdapterFailure::new("youtube_adapter", &text[..end])
}

pub(super) fn digest(value: &impl Serialize) -> Result<Sha256Digest, AdapterFailure> {
    Ok(Sha256Digest::hash(
        &serde_json::to_vec(value).map_err(failure)?,
    ))
}

pub(super) fn video(value: &Value) -> Result<YoutubeVideo, AdapterFailure> {
    fn text(value: Option<&str>, maximum: usize) -> String {
        let text = value.unwrap_or("");
        let mut end = text.len().min(maximum);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text[..end].into()
    }
    let video_id = value["id"]
        .as_str()
        .filter(|id| valid_youtube_video_id(id))
        .ok_or_else(|| failure("metadata returned an invalid video identity"))?;
    Ok(YoutubeVideo {
        video_id: video_id.into(),
        title: text(value["title"].as_str(), 512),
        channel: value["channel"]
            .as_str()
            .or(value["uploader"].as_str())
            .map(|s| text(Some(s), 256)),
        duration_seconds: value["duration"]
            .as_f64()
            .filter(|n| n.is_finite() && *n >= 0.0),
        upload_date: value["upload_date"].as_str().map(|s| text(Some(s), 32)),
        description: text(value["description"].as_str(), 8192),
        title_truncated: value["title"]
            .as_str()
            .is_some_and(|value| value.len() > 512),
        description_truncated: value["description"]
            .as_str()
            .is_some_and(|value| value.len() > 8192),
    })
}

pub(super) fn parse_search(value:Value,sha:Sha256Digest,limit:u16)->Result<YoutubeSearchResult,AdapterFailure> {
        let videos = value["entries"]
            .as_array()
            .ok_or_else(|| failure("YouTube search has no result list"))?
            .iter()
            .take(usize::from(limit))
            .map(video)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(YoutubeSearchResult {
            videos,
            execution_evidence_sha256: sha,
        })
}

pub(super) fn parse_metadata(value:Value,sha:Sha256Digest,id:&str)->Result<YoutubeMetadata,AdapterFailure> {
        let video = video(&value)?;
        if video.video_id != id {
            return Err(failure("YouTube returned a different video"));
        }
        let mut tracks = Vec::new();
        for (field, automatic) in [("subtitles", false), ("automatic_captions", true)] {
            if let Some(languages) = value[field].as_object() {
                for (language, formats) in languages.iter().take(1024) {
                    let Some(track) = formats.as_array().and_then(|formats| {
                        formats.iter().find(|format| {
                            format["ext"] == "json3"
                                && format["url"]
                                    .as_str()
                                    .is_some_and(valid_youtube_caption_url)
                        })
                    }) else {
                        continue;
                    };
                    tracks.push(YoutubeCaptionTrack {
                        language: language.clone(),
                        automatic,
                        url: track["url"].as_str().unwrap().into(),
                    });
                }
            }
        }
        Ok(YoutubeMetadata {
            video,
            tracks,
            execution_evidence_sha256: sha,
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn original_metadata_parser_bounds_utf8_and_filters_caption_authority() {
        let value=json!({"id":"abcdefghijk","title":"\u{03a9}".repeat(300),"description":"\u{03a9}".repeat(5000),"subtitles":{"en":[{"ext":"json3","url":"https://www.youtube.com/api/timedtext?v=abcdefghijk"}],"bad":[{"ext":"json3","url":"https://example.com/api/timedtext"}]},"automatic_captions":{"en":[{"ext":"json3","url":"https://youtube.com/api/timedtext?v=abcdefghijk"}]}});
        let metadata=parse_metadata(value,Sha256Digest::hash(b"fixture"),"abcdefghijk").unwrap();
        assert_eq!(metadata.video.title.len(),512);assert_eq!(metadata.video.description.len(),8192);
        assert!(metadata.video.title_truncated && metadata.video.description_truncated);assert_eq!(metadata.tracks.len(),2);
    }
    #[test]
    fn original_search_identity_count_and_diagnostic_bounds_are_retained() {
        let sha=Sha256Digest::hash(b"fixture");
        assert_eq!(parse_search(json!({"entries":[{"id":"abcdefghijk"},{"id":"ABCDEFGHIJK"}]}),sha,1).unwrap().videos.len(),1);
        assert!(parse_search(json!({"entries":[{"id":"bad"}]}),sha,1).is_err());
        assert!(parse_metadata(json!({"id":"ABCDEFGHIJK"}),sha,"abcdefghijk").is_err());
        let error=failure("\u{03a9}".repeat(2000));assert!(error.message.len()<=3500);assert_eq!(error.code,"youtube_adapter");
    }
}
