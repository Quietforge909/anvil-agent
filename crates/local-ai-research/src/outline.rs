//! Structural navigation over the immutable extracted text. Headings identify
//! scope, not relevance: documents without headings still support global search.

use local_ai_core::text_search::{ProximitySearch, ProximitySearchError, SearchUnit, search_text};
use pulldown_cmark::{Event, Parser, Tag, TagEnd};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DocumentSection {
    /// Stable within this exact document's immutable text, in source order.
    pub id: u32,
    pub parent_id: Option<u32>,
    pub level: u8,
    pub title: String,
    pub title_truncated: bool,
    pub byte_start: usize,
    pub content_byte_start: usize,
    /// Includes nested sections, ending before the next peer or ancestor.
    pub byte_end: usize,
    pub start_line: u64,
    pub end_line: u64,
}

/// Markdown headings include those preserved by the HTML text extractor.
/// The Markdown parser handles Setext headings, formatting and fenced code;
/// plain paragraphs are deliberately not guessed to be document headings.
#[must_use]
pub fn document_sections(text: &str) -> Vec<DocumentSection> {
    let mut sections: Vec<DocumentSection> = Vec::new();
    let mut open = None;
    let mut title = String::new();
    let mut stack: Vec<usize> = Vec::new();
    for (event, range) in Parser::new(text).into_offset_iter() {
        match event {
            Event::Start(Tag::Heading { level, .. }) => {
                open = Some((level as u8, range.start));
                title.clear();
            }
            Event::Text(value) | Event::Code(value) if open.is_some() => title.push_str(&value),
            Event::SoftBreak | Event::HardBreak if open.is_some() => title.push(' '),
            Event::End(TagEnd::Heading(_)) => {
                let Some((level, start)) = open.take() else {
                    continue;
                };
                while stack.last().is_some_and(|&i| sections[i].level >= level) {
                    let i = stack.pop().expect("checked section");
                    sections[i].byte_end = start;
                }
                let title = title.trim();
                let mut end = title.len().min(256);
                while !title.is_char_boundary(end) {
                    end -= 1;
                }
                sections.push(DocumentSection {
                    id: u32::try_from(sections.len() + 1).expect("source byte bound"),
                    parent_id: stack.last().map(|&i| sections[i].id),
                    level,
                    title: title[..end].into(),
                    title_truncated: end < title.len(),
                    byte_start: start,
                    content_byte_start: range.end,
                    byte_end: text.len(),
                    start_line: 0,
                    end_line: 0,
                });
                stack.push(sections.len() - 1);
            }
            _ => {}
        }
    }
    // One linear newline index avoids rescanning a large document per heading.
    let newlines: Vec<_> = text.match_indices('\n').map(|(i, _)| i).collect();
    for section in &mut sections {
        section.start_line = newlines.partition_point(|&i| i < section.byte_start) as u64 + 1;
        section.end_line =
            newlines.partition_point(|&i| i < section.byte_end.saturating_sub(1)) as u64 + 1;
    }
    sections
}

/// Rank heading source text without searching section bodies or changing IDs.
/// Keep the full heading searchable when its displayed title is truncated.
pub(crate) fn heading_order(
    text: &str,
    sections: &[DocumentSection],
    terms: &[String],
) -> Result<Vec<usize>, ProximitySearchError> {
    if terms.is_empty() {
        return Ok((0..sections.len()).collect());
    }
    let mut headings = String::new();
    for section in sections {
        headings.push_str(
            &text[section.byte_start..section.content_byte_start].replace(['\r', '\n'], " "),
        );
        headings.push('\n');
    }
    let search = ProximitySearch {
        terms: terms.to_vec(),
        unit: SearchUnit::Line,
        before: 0,
        after: 0,
        preview_bytes: 32,
    };
    search_text(&headings, &search, sections.len())?
        .into_iter()
        .map(|hit| {
            usize::try_from(hit.start_line.saturating_sub(1))
                .ok()
                .filter(|&i| i < sections.len())
                .ok_or(ProximitySearchError)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_extraction_preserves_code_boundaries_before_heading_navigation() {
        use crate::{ContentKind, FetchResponse, extract_source, retain_snapshot};
        use local_ai_store::EvidenceStore;

        for (body, kind, expected) in [
            (
                "Tasks\n=====\n\n.. code-block:: python\n\n    # only a code comment\n    if ready:\n        run()\n",
                ContentKind::PlainText,
                vec!["Tasks"],
            ),
            (
                "    # code at the first byte\n    pass\n",
                ContentKind::PlainText,
                vec![],
            ),
            (
                "<h1>Actual heading</h1><pre><code># only a code comment\nif ready:\n    run()\n</code></pre><h2>Actual notes</h2>",
                ContentKind::Html,
                vec!["Actual heading", "Actual notes"],
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let store = EvidenceStore::open(dir.path()).unwrap();
            let snapshot = retain_snapshot(
                &store,
                FetchResponse {
                    http_status: 200,
                    original_url: "https://example.org/document".into(),
                    final_url: "https://example.org/document".into(),
                    redirects: vec![],
                    content_kind: kind,
                    media_type: if kind == ContentKind::Html {
                        "text/html"
                    } else {
                        "text/plain"
                    }
                    .into(),
                    body: body.as_bytes().to_vec(),
                },
                1,
                None,
                None,
                None,
            )
            .unwrap();
            let extracted = extract_source(&store, snapshot).unwrap();
            let text = String::from_utf8(
                store
                    .read_verified(
                        extracted.extracted_text_sha256,
                        extracted.extracted_text_bytes,
                        extracted.extracted_text_bytes,
                    )
                    .unwrap(),
            )
            .unwrap();
            let sections = document_sections(&text);
            let titles: Vec<_> = sections.iter().map(|s| s.title.as_str()).collect();
            assert_eq!(titles, expected, "{text}");
            for section in sections {
                assert!(text.is_char_boundary(section.byte_start));
                assert!(text.is_char_boundary(section.content_byte_start));
            }
        }
    }

    #[test]
    fn actual_boundaries_preserve_nested_sections_unicode_and_repeated_names() {
        let text = "intro\n# Résumé\nbody\n## Costs\nalpha\n### Costs\nbeta\n## Costs\ngamma\n# End\nlast\n";
        let sections = document_sections(text);
        assert_eq!(sections.len(), 5);
        assert_eq!(sections[1].parent_id, Some(1));
        assert_eq!(sections[2].parent_id, Some(2));
        assert_eq!(sections[3].parent_id, Some(1));
        assert_eq!(sections[0].byte_end, sections[4].byte_start);
        assert_eq!(sections[1].byte_end, sections[3].byte_start);
        assert!(text[sections[1].content_byte_start..sections[1].byte_end].contains("beta"));
        assert_eq!(sections[0].start_line, 2);
        assert_eq!(sections[1].start_line, 4);
        assert_eq!(sections[1].end_line, 7);
        for section in &sections {
            assert!(text.is_char_boundary(section.byte_start));
            assert!(text.is_char_boundary(section.content_byte_start));
            assert!(section.content_byte_start <= section.byte_end);
        }
    }

    #[test]
    fn setext_inline_markup_and_fenced_code_are_parsed_without_fake_topics() {
        let text = "Real *heading*\n===\n\n```python\n# fake\n```\n\n## `Exact` title\nbody\n";
        let sections = document_sections(text);
        assert_eq!(sections.len(), 2);
        assert_eq!(sections[0].title, "Real heading");
        assert_eq!(sections[1].title, "Exact title");
        assert!(document_sections("ordinary text\nprofit and sales\n").is_empty());
    }
}
