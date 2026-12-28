use crate::TimeContext;
use jiff::{SignedDuration, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};
use thiserror::Error;

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TimeContextInput {
    pub observed_utc_ms: i64,
    pub owner_iana_zone: String,
    pub session_started_at_ms: i64,
    pub previous_owner_interaction_at_ms: Option<i64>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RelativeDate {
    Today,
    Yesterday,
    Tomorrow,
    ThisWeek,
    LastWeek,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedDateRange {
    pub phrase: RelativeDate,
    pub source_timestamp_ms: i64,
    pub owner_iana_zone: String,
    pub local_start_date: String,
    pub local_end_date_exclusive: String,
    pub start_utc_ms: i64,
    pub end_utc_ms: i64,
}

/// Build the time evidence injected into a model turn from a controller-owned
/// UTC observation and an explicit owner IANA zone.
///
/// # Errors
///
/// Returns an error for negative chronology, an unavailable/invalid IANA zone,
/// timestamp overflow, or formatting failure.
pub fn build_time_context(input: &TimeContextInput) -> Result<TimeContext, TimeContextError> {
    validate_input(input)?;
    let timestamp = Timestamp::from_millisecond(input.observed_utc_ms)
        .map_err(|error| TimeContextError::DateTime(error.to_string()))?;
    let zoned = timestamp
        .in_tz(&input.owner_iana_zone)
        .map_err(|error| TimeContextError::DateTime(error.to_string()))?;
    let owner_local_civil = zoned.strftime("%Y-%m-%dT%H:%M:%S%:z").to_string();
    Ok(TimeContext {
        observed_utc_ms: input.observed_utc_ms,
        owner_local_civil,
        owner_iana_zone: input.owner_iana_zone.clone(),
        owner_utc_offset_seconds: zoned.offset().seconds(),
        session_started_at_ms: input.session_started_at_ms,
        previous_owner_interaction_at_ms: input.previous_owner_interaction_at_ms,
        previous_owner_gap: input
            .previous_owner_interaction_at_ms
            .map(|previous| human_gap(previous, input.observed_utc_ms)),
    })
}

/// Resolve a bounded relative-date enum against the retained source-message
/// timestamp, not the current clock or model knowledge.
///
/// # Errors
///
/// Returns an error for invalid timestamps/zones or calendar overflow.
pub fn resolve_relative_date(
    phrase: RelativeDate,
    source_timestamp_ms: i64,
    owner_iana_zone: &str,
) -> Result<ResolvedDateRange, TimeContextError> {
    if source_timestamp_ms < 0 || owner_iana_zone.is_empty() || owner_iana_zone.len() > 255 {
        return Err(TimeContextError::InvalidInput);
    }
    let timestamp = Timestamp::from_millisecond(source_timestamp_ms)
        .map_err(|error| TimeContextError::DateTime(error.to_string()))?;
    let zoned = timestamp
        .in_tz(owner_iana_zone)
        .map_err(|error| TimeContextError::DateTime(error.to_string()))?;
    let reference = zoned.date();
    let monday_offset = i64::from(reference.weekday().to_monday_zero_offset());
    let (start, days) = match phrase {
        RelativeDate::Today => (reference, 1_i64),
        RelativeDate::Yesterday => (
            reference
                .yesterday()
                .map_err(|error| datetime_error(&error))?,
            1,
        ),
        RelativeDate::Tomorrow => (
            reference
                .tomorrow()
                .map_err(|error| datetime_error(&error))?,
            1,
        ),
        RelativeDate::ThisWeek => (
            reference
                .checked_sub(SignedDuration::from_hours(monday_offset.saturating_mul(24)))
                .map_err(|error| datetime_error(&error))?,
            7,
        ),
        RelativeDate::LastWeek => (
            reference
                .checked_sub(SignedDuration::from_hours(
                    monday_offset.saturating_add(7).saturating_mul(24),
                ))
                .map_err(|error| datetime_error(&error))?,
            7,
        ),
    };
    let end = start
        .checked_add(SignedDuration::from_hours(days.saturating_mul(24)))
        .map_err(|error| datetime_error(&error))?;
    let start_zoned = start
        .at(0, 0, 0, 0)
        .in_tz(owner_iana_zone)
        .map_err(|error| datetime_error(&error))?;
    let end_zoned = end
        .at(0, 0, 0, 0)
        .in_tz(owner_iana_zone)
        .map_err(|error| datetime_error(&error))?;
    Ok(ResolvedDateRange {
        phrase,
        source_timestamp_ms,
        owner_iana_zone: owner_iana_zone.into(),
        local_start_date: start.strftime("%Y-%m-%d").to_string(),
        local_end_date_exclusive: end.strftime("%Y-%m-%d").to_string(),
        start_utc_ms: start_zoned.timestamp().as_millisecond(),
        end_utc_ms: end_zoned.timestamp().as_millisecond(),
    })
}

pub struct MonotonicTimer {
    started: Instant,
}

impl MonotonicTimer {
    #[must_use]
    pub fn start() -> Self {
        Self {
            started: Instant::now(),
        }
    }

    #[must_use]
    pub fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }

    #[must_use]
    pub fn has_elapsed(&self, limit: Duration) -> bool {
        self.elapsed() >= limit
    }
}

fn validate_input(input: &TimeContextInput) -> Result<(), TimeContextError> {
    if input.observed_utc_ms < 0
        || input.session_started_at_ms < 0
        || input.owner_iana_zone.is_empty()
        || input.owner_iana_zone.len() > 255
        || input
            .previous_owner_interaction_at_ms
            .is_some_and(|value| value < 0)
    {
        return Err(TimeContextError::InvalidInput);
    }
    Ok(())
}

fn human_gap(previous_ms: i64, current_ms: i64) -> String {
    let signed_ms = i128::from(current_ms) - i128::from(previous_ms);
    let direction = if signed_ms < 0 {
        "wall clock moved backward by "
    } else {
        ""
    };
    let seconds = signed_ms.unsigned_abs() / 1000;
    let (amount, unit) = if seconds >= 604_800 {
        (seconds / 604_800, "week")
    } else if seconds >= 86_400 {
        (seconds / 86_400, "day")
    } else if seconds >= 3_600 {
        (seconds / 3_600, "hour")
    } else if seconds >= 60 {
        (seconds / 60, "minute")
    } else {
        (seconds, "second")
    };
    let plural = if amount == 1 { "" } else { "s" };
    format!("{direction}{amount} {unit}{plural}")
}

fn datetime_error(error: &jiff::Error) -> TimeContextError {
    TimeContextError::DateTime(error.to_string())
}

#[derive(Debug, Error)]
pub enum TimeContextError {
    #[error("time context input is invalid")]
    InvalidInput,
    #[error("date/time operation failed: {0}")]
    DateTime(String),
}

#[cfg(test)]
mod tests {
    use super::{RelativeDate, TimeContextInput, build_time_context, resolve_relative_date};
    use jiff::Timestamp;

    fn millis(value: &str) -> i64 {
        value
            .parse::<Timestamp>()
            .expect("timestamp")
            .as_millisecond()
    }

    #[test]
    fn offsets_follow_dst_and_gap_uses_retained_instants() {
        let before = build_time_context(&TimeContextInput {
            observed_utc_ms: millis("2024-03-10T06:59:00Z"),
            owner_iana_zone: "America/New_York".into(),
            session_started_at_ms: millis("2024-03-01T00:00:00Z"),
            previous_owner_interaction_at_ms: Some(millis("2024-03-03T06:59:00Z")),
        })
        .expect("before DST");
        let after = build_time_context(&TimeContextInput {
            observed_utc_ms: millis("2024-03-10T07:01:00Z"),
            owner_iana_zone: "America/New_York".into(),
            session_started_at_ms: millis("2024-03-01T00:00:00Z"),
            previous_owner_interaction_at_ms: Some(millis("2024-03-03T07:01:00Z")),
        })
        .expect("after DST");
        assert_eq!(before.owner_utc_offset_seconds, -18_000);
        assert_eq!(after.owner_utc_offset_seconds, -14_400);
        assert!(before.owner_local_civil.starts_with("2024-03-10T01:59:00"));
        assert!(after.owner_local_civil.starts_with("2024-03-10T03:01:00"));
        assert_eq!(after.previous_owner_gap.as_deref(), Some("1 week"));
    }

    #[test]
    fn relative_dates_use_source_timestamp_and_dst_safe_local_midnights() {
        let range = resolve_relative_date(
            RelativeDate::LastWeek,
            millis("2024-03-13T18:00:00Z"),
            "America/New_York",
        )
        .expect("last week");
        assert_eq!(range.local_start_date, "2024-03-04");
        assert_eq!(range.local_end_date_exclusive, "2024-03-11");
        assert_eq!(range.end_utc_ms - range.start_utc_ms, 167 * 60 * 60 * 1000);
    }

    #[test]
    fn wall_clock_rollback_is_explicit_not_a_negative_duration_claim() {
        let context = build_time_context(&TimeContextInput {
            observed_utc_ms: 1_000,
            owner_iana_zone: "UTC".into(),
            session_started_at_ms: 500,
            previous_owner_interaction_at_ms: Some(11_000),
        })
        .expect("rollback observation");
        assert_eq!(
            context.previous_owner_gap.as_deref(),
            Some("wall clock moved backward by 10 seconds")
        );
    }
}
