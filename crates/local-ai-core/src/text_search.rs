//! Literal proximity search over immutable text. Scores describe keyword
//! coverage and distance, never factual support or semantic relevance.

use std::{collections::BTreeSet, ops::Range};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SearchUnit {
    Sentence,
    Paragraph,
    Line,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProximitySearch {
    /// Word sequences matched without case; punctuation separates words.
    /// Equivalent terms count once, preserving the first spelling. Any term
    /// may match; more distinct nearby terms rank higher. No stemming.
    #[schemars(length(min = 1, max = 16))]
    pub terms: Vec<String>,
    pub unit: SearchUnit,
    #[schemars(range(min = 0, max = 16))]
    pub before: u8,
    #[schemars(range(min = 0, max = 16))]
    pub after: u8,
    /// Preview bytes, not tokens. Complete ranges remain available to read.
    #[schemars(range(min = 32, max = 4096))]
    pub preview_bytes: u16,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TextPassage {
    pub byte_start: usize,
    pub byte_end: usize,
    pub start_line: u64,
    pub end_line: u64,
    pub matched_terms: Vec<String>,
    /// Smallest unit span containing all distinct matched terms in this window.
    pub match_distance: usize,
    pub preview: String,
    pub preview_byte_start: usize,
    pub preview_byte_end: usize,
    pub preview_truncated: bool,
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
#[error(
    "proximity search needs 1..16 word-bearing terms of at most 256 bytes, windows <=16 and preview_bytes in 32..4096; equivalent terms count once"
)]
pub struct ProximitySearchError;

impl ProximitySearch {
    pub fn validate(&self) -> Result<(), ProximitySearchError> {
        self.normalized_terms().map(|_| ())
    }

    fn normalized_terms(&self) -> Result<Vec<(usize, Vec<String>)>, ProximitySearchError> {
        if self.terms.is_empty()
            || self.terms.len() > 16
            || self.before > 16
            || self.after > 16
            || !(32..=4096).contains(&self.preview_bytes)
        {
            return Err(ProximitySearchError);
        }
        let mut seen = BTreeSet::new();
        let mut terms = Vec::new();
        for (index, term) in self.terms.iter().enumerate() {
            let normalized = words(term)
                .into_iter()
                .map(|(_, word)| word)
                .collect::<Vec<_>>();
            if term.len() > 256 || normalized.is_empty() {
                return Err(ProximitySearchError);
            }
            if seen.insert(normalized.clone()) {
                terms.push((index, normalized));
            }
        }
        Ok(terms)
    }
}

/// Search one source. Byte/line locations always refer to the original UTF-8
/// bytes, including when case folding changes a character's byte length.
/// Segmentation is punctuation/blank-line based, not a language parser.
pub fn search_text(
    text: &str,
    search: &ProximitySearch,
    limit: usize,
) -> Result<Vec<TextPassage>, ProximitySearchError> {
    let terms = search.normalized_terms()?;
    if text.is_empty() || limit == 0 {
        return Ok(Vec::new());
    }
    let units = unit_ranges(text, search.unit);
    let tokens = words(text);
    let mut masks = vec![0_u16; units.len()];
    let mut first_bytes = vec![None; units.len()];
    for (index, (range, _)) in tokens.iter().enumerate() {
        let unit = units.partition_point(|span| span.end <= range.start);
        if unit == units.len() {
            continue;
        }
        for (term_index, (_, term)) in terms.iter().enumerate() {
            let Some(candidate) = tokens.get(index..index.saturating_add(term.len())) else {
                continue;
            };
            // A phrase may cross a wrapped line but not a unit boundary.
            if candidate
                .last()
                .is_some_and(|(span, _)| span.end <= units[unit].end)
                && candidate
                    .iter()
                    .zip(term)
                    .all(|((_, word), wanted)| word == wanted)
            {
                masks[unit] |= 1_u16 << term_index;
                first_bytes[unit].get_or_insert(range.start);
            }
        }
    }
    let mut windows = BTreeSet::new();
    let mut ranked = Vec::new();
    for (center, _) in masks.iter().enumerate().filter(|(_, mask)| **mask != 0) {
        let start = center.saturating_sub(usize::from(search.before));
        let end = center
            .saturating_add(usize::from(search.after) + 1)
            .min(units.len());
        if !windows.insert((start, end)) {
            continue;
        }
        let all = masks[start..end].iter().fold(0, |left, right| left | right);
        let (distance, anchor) = tightest_span(&masks[start..end], all);
        ranked.push((start, end, all, distance, start + anchor));
    }
    ranked.sort_by(|left, right| {
        right
            .2
            .count_ones()
            .cmp(&left.2.count_ones())
            .then_with(|| left.3.cmp(&right.3))
            .then_with(|| left.0.cmp(&right.0))
            .then_with(|| left.1.cmp(&right.1))
    });
    // Equivalent overlapping windows should not flood the preview list. Keep
    // their strongest representative; unmatched/different term sets survive.
    let mut selected: Vec<(usize, usize, u16)> = Vec::new();
    let mut results = Vec::new();
    for (start, end, all, distance, anchor) in ranked {
        if selected
            .iter()
            .any(|(a, b, mask)| *mask == all && start < *b && *a < end)
        {
            continue;
        }
        selected.push((start, end, all));
        let byte_start = units[start].start;
        let byte_end = units[end - 1].end;
        let anchor_byte = first_bytes[anchor].unwrap_or(units[anchor].start);
        let preview = preview_range(
            text,
            byte_start..byte_end,
            anchor_byte,
            search.preview_bytes,
        );
        results.push(TextPassage {
            byte_start,
            byte_end,
            start_line: line_number(text, byte_start),
            end_line: line_number(text, byte_end.saturating_sub(1)),
            matched_terms: terms
                .iter()
                .enumerate()
                .filter(|(index, _)| all & (1_u16 << index) != 0)
                .map(|(_, (original_index, _))| search.terms[*original_index].clone())
                .collect(),
            match_distance: distance,
            preview: text[preview.clone()].to_owned(),
            preview_byte_start: preview.start,
            preview_byte_end: preview.end,
            preview_truncated: preview != (byte_start..byte_end),
        });
        if results.len() == limit {
            break;
        }
    }
    Ok(results)
}

fn preview_range(text: &str, range: Range<usize>, anchor: usize, cap: u16) -> Range<usize> {
    let mut start = if range.len() <= usize::from(cap) {
        range.start
    } else {
        anchor.saturating_sub(usize::from(cap) / 4).max(range.start)
    };
    while !text.is_char_boundary(start) {
        start += 1;
    }
    let mut end = start.saturating_add(usize::from(cap)).min(range.end);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    start..end
}

fn tightest_span(masks: &[u16], wanted: u16) -> (usize, usize) {
    let mut best = (usize::MAX, 0);
    for (start, mask) in masks.iter().enumerate().filter(|(_, mask)| **mask != 0) {
        let mut combined = *mask;
        for (end, mask) in masks.iter().enumerate().skip(start) {
            combined |= mask;
            if combined == wanted {
                if end - start < best.0 {
                    best = (end - start, start);
                }
                break;
            }
        }
    }
    best
}

fn words(text: &str) -> Vec<(Range<usize>, String)> {
    let mut result = Vec::new();
    let mut start = None;
    for (index, character) in text.char_indices() {
        if character.is_alphanumeric() {
            start.get_or_insert(index);
        } else if let Some(begin) = start.take() {
            result.push((begin..index, text[begin..index].to_lowercase()));
        }
    }
    if let Some(begin) = start {
        result.push((begin..text.len(), text[begin..].to_lowercase()));
    }
    result
}

fn unit_ranges(text: &str, unit: SearchUnit) -> Vec<Range<usize>> {
    let mut result = Vec::new();
    let mut start = 0;
    for (index, character) in text.char_indices() {
        let after = index + character.len_utf8();
        let rest = &text[after..];
        let boundary = match unit {
            SearchUnit::Line => character == '\n',
            SearchUnit::Paragraph => {
                character == '\n'
                    && rest
                        .split('\n')
                        .next()
                        .is_some_and(|line| line.trim().is_empty())
            }
            SearchUnit::Sentence => {
                matches!(character, '。' | '？' | '！')
                    || matches!(character, '.' | '?' | '!')
                        && (rest.is_empty() || rest.starts_with(char::is_whitespace))
                    || character == '\n' && rest.starts_with('\n')
            }
        };
        if boundary {
            push_unit(text, start..after, &mut result);
            start = after;
        }
    }
    if start < text.len() {
        push_unit(text, start..text.len(), &mut result);
    }
    result
}

fn push_unit(text: &str, range: Range<usize>, units: &mut Vec<Range<usize>>) {
    let content = &text[range.clone()];
    let trimmed = content.trim();
    if !trimmed.is_empty() {
        let start = range.start + content.len() - content.trim_start().len();
        units.push(start..start + trimmed.len());
    }
}

fn line_number(text: &str, end: usize) -> u64 {
    text.as_bytes()[..end].split(|byte| *byte == b'\n').count() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(unit: SearchUnit) -> ProximitySearch {
        ProximitySearch {
            terms: vec!["profit".into(), "sale".into()],
            unit,
            before: 1,
            after: 1,
            preview_bytes: 96,
        }
    }

    #[test]
    fn diverse_nearby_terms_beat_repetition_and_partials_remain() {
        let text = format!(
            "{}\n\nUnrelated.\n\nUnrelated.\n\nProfit rose.\n\nA sale closed.\n\nEnd.",
            "profit ".repeat(200)
        );
        let hits = search_text(&text, &request(SearchUnit::Paragraph), 10).unwrap();
        assert_eq!(hits[0].matched_terms.len(), 2);
        assert_eq!(hits[0].match_distance, 1);
        assert!(
            hits.iter()
                .any(|hit| hit.matched_terms.len() == 1 && hit.byte_start == 0)
        );
    }

    #[test]
    fn unicode_byte_offsets_and_large_sentence_previews_are_exact() {
        let text = format!("{}İSTANBUL profit sale 🦀 end.", "界 ".repeat(100));
        let mut query = request(SearchUnit::Sentence);
        query.terms = vec!["İSTANBUL".into(), "profit".into()];
        let hit = search_text(&text, &query, 1).unwrap().remove(0);
        assert_eq!(
            &text[hit.preview_byte_start..hit.preview_byte_end],
            hit.preview
        );
        assert!(hit.preview.contains("İSTANBUL profit"));
        assert!(hit.preview_truncated);
        assert_eq!(&text[hit.byte_start..hit.byte_end], text);
    }

    #[test]
    fn word_boundaries_phrase_units_and_decimal_segmentation() {
        let text = "profitable wholesale. Cash flow was $2.75. Sale followed.\n\nProfit fell.";
        let mut query = request(SearchUnit::Sentence);
        query.before = 0;
        query.after = 0;
        query.terms = vec!["cash flow".into(), "profit".into()];
        let hits = search_text(text, &query, 10).unwrap();
        assert_eq!(hits.len(), 2);
        assert!(hits[0].preview.contains("$2.75"));
        assert_eq!(hits[1].start_line, 3);
        query.terms = vec!["sale profit".into()];
        assert!(search_text(text, &query, 10).unwrap().is_empty());
    }

    #[test]
    fn tighter_window_wins_and_invalid_queries_fail_explicitly() {
        let text = "Profit.\n\nNo change.\n\nSale.\n\nNo change.\n\nNo change.\n\nProfit sale.";
        let mut query = request(SearchUnit::Paragraph);
        query.before = 2;
        query.after = 2;
        let hit = search_text(text, &query, 1).unwrap().remove(0);
        assert_eq!(hit.match_distance, 0);
        assert!(hit.preview.contains("Profit sale"));
        query.terms = vec![String::new()];
        assert!(search_text(text, &query, 10).is_err());
    }

    #[test]
    fn equivalent_terms_do_not_fail_inflate_rank_or_shift_match_labels() {
        let text = "Hot-patch is ready.\nHot patch supports WASM.\n";
        let mut query = request(SearchUnit::Line);
        query.before = 0;
        query.after = 0;
        query.terms = vec!["hot patch".into(), "HOT-PATCH".into(), "wasm".into(), "WASM".into()];
        let hits = search_text(text, &query, 10).unwrap();
        assert_eq!(hits[0].matched_terms, ["hot patch", "wasm"]);
        assert_eq!(hits[0].start_line, 2);
        assert_eq!(hits[1].matched_terms, ["hot patch"]);
        query.terms = vec!["hot patch".into(), "wasm".into()];
        assert_eq!(
            serde_json::to_value(&hits).unwrap(),
            serde_json::to_value(search_text(text, &query, 10).unwrap()).unwrap()
        );
    }
}
