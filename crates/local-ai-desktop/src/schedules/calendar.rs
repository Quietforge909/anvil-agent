//! Retained schedule calendar. Holiday and early-close dates are copied from
//! `desktop_schedules.py`, not inferred by the model or extended speculatively.
use super::{bad, invalid, stamp, text};
use jiff::{
    SignedDuration, Timestamp,
    civil::{Date, Time},
    tz::TimeZone,
};
use serde_json::{Value, json};
use std::io;
use uuid::Uuid;

const HOLIDAYS: &[(i16, &[&str])] = &[
    (
        2026,
        &[
            "01-01", "01-19", "02-16", "04-03", "05-25", "06-19", "07-03", "09-07", "11-26",
            "12-25",
        ],
    ),
    (
        2027,
        &[
            "01-01", "01-18", "02-15", "03-26", "05-31", "06-18", "07-05", "09-06", "11-25",
            "12-24",
        ],
    ),
    (
        2028,
        &[
            "01-17", "02-21", "04-14", "05-29", "06-19", "07-04", "09-04", "11-23", "12-25",
        ],
    ),
];
const EARLY_CLOSES: &[&str] = &[
    "2026-11-27",
    "2026-12-24",
    "2027-11-26",
    "2028-07-03",
    "2028-11-24",
];
fn market(trigger: &str) -> bool {
    matches!(trigger, "midday" | "after-close")
}

fn schedule_time(schedule: &Value, day: Date) -> io::Result<Option<Timestamp>> {
    let trigger = text(schedule, "trigger")?;
    let (clock, delay) = if market(trigger) {
        let Some((_, holidays)) = HOLIDAYS.iter().find(|(year, _)| *year == day.year()) else {
            return Ok(None);
        };
        let monthday = format!("{:02}-{:02}", day.month(), day.day());
        if day.weekday().to_monday_zero_offset() >= 5 || holidays.contains(&monthday.as_str()) {
            return Ok(None);
        }
        if trigger == "midday" {
            (Time::new(12, 0, 0, 0).map_err(bad)?, 0)
        } else {
            (
                Time::new(
                    if EARLY_CLOSES.contains(&day.to_string().as_str()) {
                        13
                    } else {
                        16
                    },
                    0,
                    0,
                    0,
                )
                .map_err(bad)?,
                schedule["delay"]
                    .as_i64()
                    .ok_or_else(|| invalid("Invalid schedule delay"))?,
            )
        }
    } else {
        if trigger == "weekly"
            && schedule["weekday"].as_i64()
                != Some(i64::from(day.weekday().to_monday_zero_offset()))
        {
            return Ok(None);
        }
        (text(schedule, "time")?.parse::<Time>().map_err(bad)?, 0)
    };
    let zone = TimeZone::get(text(schedule, "timezone")?).map_err(bad)?;
    // Python performs wall-clock arithmetic before assigning UTC. Preserve that
    // ordering even when after-close's delay crosses an offset transition.
    let local = day
        .to_datetime(clock)
        .checked_add(SignedDuration::from_secs(delay * 60))
        .map_err(bad)?;
    let at = zone
        .to_ambiguous_timestamp(local)
        .compatible()
        .map_err(bad)?;
    Ok(Some(at))
}

pub(super) fn occurrences(
    schedule: &Value,
    instant: Timestamp,
    direction: i32,
) -> io::Result<Vec<Timestamp>> {
    let matches = |at: Timestamp| {
        if direction > 0 {
            at > instant
        } else {
            at <= instant
        }
    };
    if text(schedule, "trigger")? == "once" {
        let day = text(schedule, "date")?.parse::<Date>().map_err(bad)?;
        return Ok(schedule_time(schedule, day)?
            .into_iter()
            .filter(|at| matches(*at))
            .collect());
    }
    let zone = TimeZone::get(text(schedule, "timezone")?).map_err(bad)?;
    let mut day = zone.to_datetime(instant).date();
    if direction > 0 {
        day = day.checked_add(jiff::ToSpan::days(-1)).map_err(bad)?;
    }
    let mut result = Vec::new();
    for _ in 0..16 {
        if let Some(at) = schedule_time(schedule, day)?.filter(|at| matches(*at)) {
            result.push(at);
        }
        day = day
            .checked_add(jiff::ToSpan::days(direction))
            .map_err(bad)?;
    }
    Ok(result)
}

pub(super) fn validate(
    raw: &Value,
    now: Timestamp,
    linked_projects: &[String],
) -> io::Result<Value> {
    let string = |key: &str, limit: usize| -> io::Result<String> {
        let value = raw[key]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= limit);
        value
            .map(str::to_owned)
            .ok_or_else(|| invalid(&format!("Enter a valid schedule {key}.")))
    };
    let id = raw["id"]
        .as_str()
        .ok_or_else(|| invalid("Invalid schedule ID."))?;
    let parsed = Uuid::parse_str(id).map_err(|_| invalid("Invalid schedule ID."))?;
    if parsed.get_version_num() != 4 || parsed.to_string() != id {
        return Err(invalid("Invalid schedule ID."));
    }
    let project = raw["project"].as_str().ok_or_else(|| {
        invalid("Choose General or Portfolio. Windows project folders need a host link.")
    })?;
    if !matches!(project, "General" | "Portfolio") && !linked_projects.iter().any(|p| p == project)
    {
        return Err(invalid(
            "Choose General or Portfolio. Windows project folders need a host link.",
        ));
    }
    let trigger = raw["trigger"]
        .as_str()
        .filter(|s| matches!(*s, "once" | "daily" | "weekly" | "midday" | "after-close"))
        .ok_or_else(|| invalid("Choose a schedule trigger."))?;
    let zone = if market(trigger) {
        "America/New_York".into()
    } else {
        string("timezone", 80)?
    };
    // Only named IANA zones: do not accept Jiff's additional POSIX TZ syntax
    // where the previous ZoneInfo contract would reject it.
    if zone.starts_with(':') || zone.contains(',') || TimeZone::get(&zone).is_err() {
        return Err(invalid("Choose a valid timezone."));
    }
    let missed = raw["missed"]
        .as_str()
        .filter(|s| matches!(*s, "skip" | "catch-up"))
        .ok_or_else(|| invalid("Choose when the schedule should run."))?;
    let enabled = raw["enabled"]
        .as_bool()
        .ok_or_else(|| invalid("Choose when the schedule should run."))?;
    let mut schedule = json!({"id":id,"name":string("name",80)?,"prompt":string("prompt",8000)?,"project":project,"trigger":trigger,"timezone":zone,"missed":missed,"enabled":enabled});
    if trigger == "after-close" {
        let delay = raw["delay"]
            .as_u64()
            .filter(|v| *v <= 720)
            .ok_or_else(|| invalid("Choose a delay from 0 to 720 minutes."))?;
        schedule["delay"] = json!(delay);
    }
    if !market(trigger) {
        let value = string("time", 5)?;
        let bytes = value.as_bytes();
        if bytes.len() != 5
            || bytes[2] != b':'
            || ![0, 1, 3, 4].iter().all(|i| bytes[*i].is_ascii_digit())
            || value.parse::<Time>().is_err()
        {
            return Err(invalid("Choose a time of day."));
        }
        schedule["time"] = json!(value);
    }
    if trigger == "weekly" {
        schedule["weekday"] = json!(
            raw["weekday"]
                .as_u64()
                .filter(|v| *v <= 6)
                .ok_or_else(|| invalid("Choose a day of the week."))?
        );
    }
    if trigger == "once" {
        let date = string("date", 10)?.parse::<Date>().map_err(bad)?;
        schedule["date"] = json!(date.to_string());
    }
    let upcoming = occurrences(&schedule, now, 1)?.first().copied();
    if trigger == "once" && upcoming.is_none() {
        return Err(invalid("Choose a future date and time."));
    }
    schedule["next_at"] = upcoming.map_or(Value::Null, |at| json!(stamp(at)));
    Ok(schedule)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn full_market_calendar_matches_retained_reference() {
        let fixture: Value = serde_json::from_slice(include_bytes!(
            "../../tests/fixtures/schedules-calendar-v1.json"
        ))
        .unwrap();
        let holidays: serde_json::Map<String, Value> = HOLIDAYS
            .iter()
            .map(|(year, dates)| (year.to_string(), json!(dates)))
            .collect();
        assert_eq!(json!(holidays), fixture["calendar"]["MARKET_HOLIDAYS"]);
        assert_eq!(json!(EARLY_CLOSES), fixture["calendar"]["EARLY_CLOSES"]);
    }
    fn daily(zone: &str, time: &str) -> Value {
        json!({"id":"00000000-0000-4000-8000-000000000001","name":"Task","prompt":"Do work","project":"General","trigger":"daily","timezone":zone,"missed":"skip","enabled":true,"time":time})
    }
    #[test]
    fn dst_gap_advances_and_fold_uses_first_occurrence() {
        let row = validate(
            &daily("America/New_York", "02:30"),
            "2027-03-14T00:00:00Z".parse().unwrap(),
            &[],
        )
        .unwrap();
        assert_eq!(row["next_at"], "2027-03-14T07:30:00+00:00");
        let row = validate(
            &daily("America/New_York", "01:30"),
            "2027-11-07T00:00:00Z".parse().unwrap(),
            &[],
        )
        .unwrap();
        assert_eq!(row["next_at"], "2027-11-07T05:30:00+00:00");
    }
    #[test]
    fn project_link_and_strict_numbers_preserve_contract() {
        let now = "2026-12-01T00:00:00Z".parse().unwrap();
        let mut raw = daily("America/Phoenix", "10:00");
        raw["project"] = json!("Owner project");
        assert!(validate(&raw, now, &[]).is_err());
        assert!(validate(&raw, now, &["Owner project".into()]).is_ok());
        raw["project"] = json!("General");
        raw["trigger"] = json!("weekly");
        for value in [json!(true), json!("1"), json!(7), json!(-1), json!(1.0)] {
            raw["weekday"] = value;
            assert!(validate(&raw, now, &[]).is_err());
        }
    }
    #[test]
    fn retains_market_holidays_and_early_close() {
        let mut raw = daily("America/Phoenix", "10:00");
        raw["trigger"] = json!("after-close");
        raw["delay"] = json!(15);
        let row = validate(&raw, "2026-11-26T00:00:00Z".parse().unwrap(), &[]).unwrap();
        assert_eq!(row["timezone"], "America/New_York");
        assert_eq!(row["next_at"], "2026-11-27T18:15:00+00:00");
        assert_eq!(
            occurrences(&row, "2029-01-01T00:00:00Z".parse().unwrap(), 1)
                .unwrap()
                .len(),
            0
        );
    }
}
