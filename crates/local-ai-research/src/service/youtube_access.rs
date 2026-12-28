use super::{
    AdapterFailure, AddressResolver, HttpTransport, ResearchServiceError,
    ResearchSessionCapability, ResearchWebService, adapter_error, retain_snapshot,
};
use crate::{
    DocumentReport, DocumentRequest, PublicDocumentLibrary, YoutubeReport, YoutubeRequest,
    retain_youtube_json3, select_youtube_track, valid_youtube_caption_url, valid_youtube_video_id,
    validate_youtube_query,
};

impl<R, T, P, S, C, A, G> ResearchWebService<'_, R, T, P, S, C, A, G>
where
    R: AddressResolver,
    T: HttpTransport,
{
    pub fn youtube(
        &self,
        capability: &ResearchSessionCapability,
        request: YoutubeRequest,
        now: u64,
    ) -> Result<YoutubeReport, ResearchServiceError> {
        capability.validate_at(now)?;
        let provider = self.youtube_provider.ok_or_else(|| {
            adapter_error(AdapterFailure::new(
                "youtube_unavailable",
                "no pinned YouTube metadata adapter is wired in this runtime",
            ))
        })?;
        match request {
            YoutubeRequest::SearchYoutube { query, limit } => {
                if !validate_youtube_query(&query, limit) {
                    return Err(adapter_error(AdapterFailure::new(
                        "youtube_request",
                        "invalid bounded YouTube query",
                    )));
                }
                let result = provider.search(&query, limit).map_err(adapter_error)?;
                if result.videos.len() > usize::from(limit)
                    || result.videos.iter().any(|video| !valid_video(video))
                {
                    return Err(adapter_error(AdapterFailure::new(
                        "youtube_metadata",
                        "invalid bounded YouTube result",
                    )));
                }
                Ok(YoutubeReport::SearchYoutube {
                    session_id: capability.session_id.clone(),
                    retrieved_at_unix_ms: now,
                    result,
                })
            }
            YoutubeRequest::OpenYoutube {
                video_id,
                languages,
                max_bytes,
            } => {
                if !valid_youtube_video_id(&video_id)
                    || languages.is_empty()
                    || languages.len() > 8
                    || languages.iter().any(|language| {
                        language.is_empty()
                            || language.len() > 64
                            || !language
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    })
                    || !(32..=32768).contains(&max_bytes)
                {
                    return Err(adapter_error(AdapterFailure::new(
                        "youtube_request",
                        "invalid video, languages or preview size",
                    )));
                }
                let metadata = provider.metadata(&video_id).map_err(adapter_error)?;
                if metadata.video.video_id != video_id || !valid_video(&metadata.video) {
                    return Err(adapter_error(AdapterFailure::new(
                        "youtube_metadata",
                        "video identity or bounded metadata mismatch",
                    )));
                }
                let mut failures = Vec::new();
                let read = if let Some(track) = select_youtube_track(&metadata.tracks, &languages) {
                    self.caption_document(&capability.session_id, &video_id, track, max_bytes, now)
                        .map_or_else(
                            |error| {
                                failures.push(error);
                                None
                            },
                            Some,
                        )
                } else {
                    failures.push(AdapterFailure::new("captions_unavailable",
                        "No caption track matches the requested languages; metadata alone does not establish video contents."));
                    None
                };
                let (transcript, read) = match read {
                    Some((transcript, read)) => (Some(Box::new(transcript)), Some(Box::new(read))),
                    None => (None, None),
                };
                Ok(YoutubeReport::OpenYoutube {
                    session_id: capability.session_id.clone(),
                    retrieved_at_unix_ms: now,
                    video: metadata.video,
                    execution_evidence_sha256: metadata.execution_evidence_sha256,
                    transcript,
                    read,
                    failures,
                })
            }
        }
    }

    fn caption_document(
        &self,
        session_id: &str,
        video_id: &str,
        track: &crate::YoutubeCaptionTrack,
        max_bytes: u32,
        now: u64,
    ) -> Result<(crate::RetainedYoutubeTranscript, crate::DocumentReadReport), AdapterFailure> {
        if !valid_youtube_caption_url(&track.url) {
            return Err(AdapterFailure::new(
                "caption_url",
                "unexpected caption endpoint",
            ));
        }
        let response = self
            .reader
            .fetch(&track.url)
            .map_err(|error| AdapterFailure::new("caption_fetch", error.to_string()))?;
        if !valid_youtube_caption_url(&response.final_url) {
            return Err(AdapterFailure::new(
                "caption_url",
                "caption redirect left the expected endpoint",
            ));
        }
        let mut retained = retain_youtube_json3(
            self.store,
            video_id,
            &track.language,
            track.automatic,
            &response.body,
            now,
        )
        .map_err(|error| AdapterFailure::new("caption_parse", error.to_string()))?;
        let snapshot = retain_snapshot(self.store, response, now, None, None, None)
            .map_err(|error| AdapterFailure::new("caption_snapshot", error.to_string()))?;
        let snapshot = self
            .store
            .put_bytes(
                &serde_json::to_vec(&snapshot)
                    .map_err(|error| AdapterFailure::new("caption_snapshot", error.to_string()))?,
            )
            .map_err(|error| AdapterFailure::new("caption_snapshot", error.to_string()))?;
        retained.caption_snapshot_evidence_sha256 = Some(snapshot.sha256);
        // Issue to this exact authorized conversation before returning a cursor.
        let library = self.document_references.open(self.store, session_id)
            .map_err(|error| AdapterFailure::new("caption_document", error.to_string()))?;
        library
            .issue(&retained.document)
            .map_err(|error| AdapterFailure::new("caption_document", error.to_string()))?;
        let DocumentReport::Read(read) = library
            .execute(DocumentRequest::ReadSource {
                document_sha256: retained.document.document_sha256,
                byte_start: 0,
                byte_end: None,
                max_bytes,
                save_for_next_turn: None,
            })
            .map_err(|error| AdapterFailure::new("caption_document", error.to_string()))?
        else {
            unreachable!("read requested")
        };
        Ok((retained, read))
    }
}

fn valid_video(video: &crate::YoutubeVideo) -> bool {
    valid_youtube_video_id(&video.video_id)
        && video.title.len() <= 512
        && video.description.len() <= 8192
        && video
            .channel
            .as_ref()
            .is_none_or(|channel| channel.len() <= 256)
        && video
            .upload_date
            .as_ref()
            .is_none_or(|date| date.len() <= 32)
        && video
            .duration_seconds
            .is_none_or(|seconds| seconds.is_finite() && seconds >= 0.0)
}
