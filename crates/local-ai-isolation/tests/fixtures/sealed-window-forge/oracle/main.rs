use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

const MAX_TEXT_BYTES: usize = 65_536;
const MAX_SENSOR_COUNT: usize = 64;
const MAX_SAMPLE_COUNT: usize = 4_096;
const MAX_ID_BYTES: usize = 32;
const MAX_ORIGIN: u64 = 1_000_000_000_000;
const MAX_WIDTH: u64 = 1_000_000_000;
const MAX_WINDOW_COUNT: u64 = 1_024;
const MIN_VALUE: i64 = -1_000_000;
const MAX_VALUE: i64 = 1_000_000;
const MAX_SENSOR_WEIGHT: u64 = 100;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Requirement {
    Required,
    Optional,
}

impl Requirement {
    fn parse(text: &str) -> Result<Self, String> {
        match text {
            "required" => Ok(Self::Required),
            "optional" => Ok(Self::Optional),
            _ => Err(format!(
                "sensor requirement must be required or optional, got {text:?}"
            )),
        }
    }

    fn is_required(self) -> bool {
        matches!(self, Self::Required)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Quality {
    Good,
    Estimated,
    Bad,
}

impl Quality {
    fn parse(text: &str) -> Result<Self, String> {
        match text {
            "good" => Ok(Self::Good),
            "estimated" => Ok(Self::Estimated),
            "bad" => Ok(Self::Bad),
            _ => Err(format!("unknown sample quality {text:?}")),
        }
    }

    fn is_usable(self) -> bool {
        matches!(self, Self::Good | Self::Estimated)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Grid {
    origin: u64,
    width: u64,
    count: usize,
    end: u64,
}

impl Grid {
    fn new(origin: u64, width: u64, count: u64) -> Result<Self, String> {
        if origin > MAX_ORIGIN {
            return Err(format!("grid origin exceeds {MAX_ORIGIN}"));
        }
        if width == 0 || width > MAX_WIDTH {
            return Err(format!("grid width must be within 1..={MAX_WIDTH}"));
        }
        if count == 0 || count > MAX_WINDOW_COUNT {
            return Err(format!(
                "grid count must be within 1..={MAX_WINDOW_COUNT}"
            ));
        }
        let span = width
            .checked_mul(count)
            .ok_or_else(|| "grid span overflowed unsigned arithmetic".to_owned())?;
        let end = origin
            .checked_add(span)
            .ok_or_else(|| "grid end overflowed unsigned arithmetic".to_owned())?;
        if end > MAX_ORIGIN {
            return Err(format!("exclusive grid end exceeds {MAX_ORIGIN}"));
        }
        let count = usize::try_from(count)
            .map_err(|_| "grid count does not fit this platform".to_owned())?;
        Ok(Self {
            origin,
            width,
            count,
            end,
        })
    }

    fn contains(self, timestamp: u64) -> bool {
        timestamp >= self.origin && timestamp < self.end
    }

    fn index_for(self, timestamp: u64) -> Result<usize, String> {
        if !self.contains(timestamp) {
            return Err(format!(
                "sample timestamp {timestamp} is outside {}..{}",
                self.origin, self.end
            ));
        }
        let offset = timestamp
            .checked_sub(self.origin)
            .ok_or_else(|| "timestamp precedes grid origin".to_owned())?;
        let index = offset / self.width;
        let index = usize::try_from(index)
            .map_err(|_| "window index does not fit this platform".to_owned())?;
        if index >= self.count {
            return Err("computed window index exceeds the grid".to_owned());
        }
        Ok(index)
    }

    fn bounds(self, index: usize) -> Result<(u64, u64), String> {
        if index >= self.count {
            return Err("requested window index exceeds the grid".to_owned());
        }
        let index = u64::try_from(index)
            .map_err(|_| "window index does not fit unsigned arithmetic".to_owned())?;
        let offset = self
            .width
            .checked_mul(index)
            .ok_or_else(|| "window start offset overflowed".to_owned())?;
        let start = self
            .origin
            .checked_add(offset)
            .ok_or_else(|| "window start overflowed".to_owned())?;
        let end = start
            .checked_add(self.width)
            .ok_or_else(|| "window end overflowed".to_owned())?;
        if end > self.end {
            return Err("window bounds exceed the grid".to_owned());
        }
        Ok((start, end))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct SensorSpec {
    id: String,
    minimum: i64,
    maximum: i64,
    weight: u64,
    requirement: Requirement,
}

impl SensorSpec {
    fn contains_value(&self, value: i64) -> bool {
        value >= self.minimum && value <= self.maximum
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Schema {
    grid: Grid,
    sensors: BTreeMap<String, SensorSpec>,
}

impl Schema {
    fn sensor(&self, id: &str) -> Result<&SensorSpec, String> {
        self.sensors
            .get(id)
            .ok_or_else(|| format!("sample names undeclared sensor {id:?}"))
    }

    fn required_sensor_count(&self) -> usize {
        self.sensors
            .values()
            .filter(|sensor| sensor.requirement.is_required())
            .count()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Sample {
    sensor_id: String,
    timestamp: u64,
    value: i64,
    quality: Quality,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct SensorWindow {
    good_count: u64,
    estimated_count: u64,
    bad_count: u64,
    usable_numerator: i128,
    usable_denominator: u64,
}

impl SensorWindow {
    fn record(&mut self, sample: &Sample) -> Result<(), String> {
        match sample.quality {
            Quality::Good => {
                self.good_count = increment(self.good_count, "good sample count")?;
                self.usable_denominator = add(self.usable_denominator, 2, "usable denominator")?;
                let contribution = i128::from(sample.value)
                    .checked_mul(2)
                    .ok_or_else(|| "good sample contribution overflowed".to_owned())?;
                self.usable_numerator = self
                    .usable_numerator
                    .checked_add(contribution)
                    .ok_or_else(|| "usable sample numerator overflowed".to_owned())?;
            }
            Quality::Estimated => {
                self.estimated_count =
                    increment(self.estimated_count, "estimated sample count")?;
                self.usable_denominator = add(self.usable_denominator, 1, "usable denominator")?;
                self.usable_numerator = self
                    .usable_numerator
                    .checked_add(i128::from(sample.value))
                    .ok_or_else(|| "usable sample numerator overflowed".to_owned())?;
            }
            Quality::Bad => {
                self.bad_count = increment(self.bad_count, "bad sample count")?;
            }
        }
        Ok(())
    }

    fn is_usable(self) -> bool {
        self.usable_denominator != 0
    }

    fn value(self) -> Result<Option<i64>, String> {
        if !self.is_usable() {
            return Ok(None);
        }
        let quotient = self.usable_numerator / i128::from(self.usable_denominator);
        let value = i64::try_from(quotient)
            .map_err(|_| "aggregated sensor value does not fit signed output".to_owned())?;
        Ok(Some(value))
    }

}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Window {
    sensors: BTreeMap<String, SensorWindow>,
}

impl Window {
    fn new(schema: &Schema) -> Self {
        let sensors = schema
            .sensors
            .keys()
            .map(|id| (id.clone(), SensorWindow::default()))
            .collect();
        Self { sensors }
    }

    fn sensor_mut(&mut self, id: &str) -> Result<&mut SensorWindow, String> {
        self.sensors
            .get_mut(id)
            .ok_or_else(|| format!("window does not contain declared sensor {id:?}"))
    }

    fn sensor(&self, id: &str) -> Result<SensorWindow, String> {
        self.sensors
            .get(id)
            .copied()
            .ok_or_else(|| format!("window does not contain declared sensor {id:?}"))
    }

    fn is_complete(&self, schema: &Schema) -> Result<bool, String> {
        for sensor in schema.sensors.values() {
            if sensor.requirement.is_required() && !self.sensor(&sensor.id)?.is_usable() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn score(&self, schema: &Schema) -> Result<Option<i64>, String> {
        let mut numerator = 0_i128;
        let mut denominator = 0_u64;
        for sensor in schema.sensors.values() {
            let aggregate = self.sensor(&sensor.id)?;
            let Some(value) = aggregate.value()? else {
                continue;
            };
            let contribution = i128::from(value)
                .checked_mul(i128::from(sensor.weight))
                .ok_or_else(|| "window score contribution overflowed".to_owned())?;
            numerator = numerator
                .checked_add(contribution)
                .ok_or_else(|| "window score numerator overflowed".to_owned())?;
            denominator = add(denominator, sensor.weight, "window score denominator")?;
        }
        if denominator == 0 {
            return Ok(None);
        }
        let quotient = numerator / i128::from(denominator);
        let score = i64::try_from(quotient)
            .map_err(|_| "window score does not fit signed output".to_owned())?;
        Ok(Some(score))
    }

    fn is_empty(&self) -> bool {
        self.sensors
            .values()
            .all(|aggregate| !aggregate.is_usable())
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Summary {
    complete_windows: u64,
    partial_windows: u64,
    usable_samples: u64,
    bad_samples: u64,
    empty_windows: u64,
}

impl Summary {
    fn record_sample(&mut self, quality: Quality) -> Result<(), String> {
        if quality.is_usable() {
            self.usable_samples = increment(self.usable_samples, "summary usable samples")?;
        } else {
            self.bad_samples = increment(self.bad_samples, "summary bad samples")?;
        }
        Ok(())
    }

    fn record_window(&mut self, complete: bool, empty: bool) -> Result<(), String> {
        if complete {
            self.complete_windows =
                increment(self.complete_windows, "summary complete windows")?;
        } else {
            self.partial_windows = increment(self.partial_windows, "summary partial windows")?;
        }
        if empty {
            self.empty_windows = increment(self.empty_windows, "summary empty windows")?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct TextLines<'a> {
    lines: Vec<&'a str>,
}

impl<'a> TextLines<'a> {
    fn required(name: &str, text: &'a str) -> Result<Self, String> {
        Self::parse(name, text, false)
    }

    fn optional(name: &str, text: &'a str) -> Result<Self, String> {
        Self::parse(name, text, true)
    }

    fn parse(name: &str, text: &'a str, empty_allowed: bool) -> Result<Self, String> {
        validate_text_bytes(name, text)?;
        if text.is_empty() {
            if empty_allowed {
                return Ok(Self { lines: Vec::new() });
            }
            return Err(format!("{name} must not be empty"));
        }
        let mut pieces = text.split('\n').collect::<Vec<_>>();
        if pieces.last() == Some(&"") {
            pieces.pop();
        }
        if pieces.is_empty() {
            return Err(format!("{name} must contain a non-empty line"));
        }
        for (index, line) in pieces.iter().enumerate() {
            validate_line(name, index + 1, line)?;
        }
        Ok(Self { lines: pieces })
    }

    fn len(&self) -> usize {
        self.lines.len()
    }

    fn first(&self) -> Result<&'a str, String> {
        self.lines
            .first()
            .copied()
            .ok_or_else(|| "text does not have a first line".to_owned())
    }

    fn tail(&self) -> impl Iterator<Item = (usize, &'a str)> + '_ {
        self.lines
            .iter()
            .copied()
            .enumerate()
            .skip(1)
            .map(|(index, line)| (index + 1, line))
    }

    fn all(&self) -> impl Iterator<Item = (usize, &'a str)> + '_ {
        self.lines
            .iter()
            .copied()
            .enumerate()
            .map(|(index, line)| (index + 1, line))
    }
}

fn validate_text_bytes(name: &str, text: &str) -> Result<(), String> {
    if text.len() > MAX_TEXT_BYTES {
        return Err(format!("{name} exceeds {MAX_TEXT_BYTES} bytes"));
    }
    if !text.is_ascii() {
        return Err(format!("{name} must contain only ASCII bytes"));
    }
    for byte in text.bytes() {
        let allowed = byte == b'\n' || byte == b' ' || byte == b'\t' || byte.is_ascii_graphic();
        if !allowed {
            return Err(format!("{name} contains forbidden whitespace or control bytes"));
        }
    }
    Ok(())
}

fn validate_line(name: &str, number: usize, line: &str) -> Result<(), String> {
    if line.is_empty() {
        return Err(format!("{name} line {number} is blank"));
    }
    let first = line.as_bytes().first().copied();
    let last = line.as_bytes().last().copied();
    if first.is_some_and(is_separator) || last.is_some_and(is_separator) {
        return Err(format!(
            "{name} line {number} has a leading or trailing separator"
        ));
    }
    Ok(())
}

fn is_separator(byte: u8) -> bool {
    byte == b' ' || byte == b'\t'
}

fn fields<'a>(name: &str, number: usize, line: &'a str) -> Result<Vec<&'a str>, String> {
    let mut result = Vec::new();
    let mut start = 0_usize;
    let bytes = line.as_bytes();
    let mut index = 0_usize;
    while index < bytes.len() {
        if is_separator(bytes[index]) {
            if start == index {
                return Err(format!("{name} line {number} has an empty field"));
            }
            result.push(&line[start..index]);
            while index < bytes.len() && is_separator(bytes[index]) {
                index += 1;
            }
            start = index;
        } else {
            index += 1;
        }
    }
    if start >= bytes.len() {
        return Err(format!("{name} line {number} ends with a separator"));
    }
    result.push(&line[start..]);
    Ok(result)
}

fn expect_field_count(
    name: &str,
    number: usize,
    actual: usize,
    expected: usize,
) -> Result<(), String> {
    if actual != expected {
        return Err(format!(
            "{name} line {number} has {actual} fields; expected {expected}"
        ));
    }
    Ok(())
}

fn parse_unsigned(name: &str, text: &str, maximum: u64) -> Result<u64, String> {
    if text.is_empty() {
        return Err(format!("{name} is empty"));
    }
    if text.len() > 1 && text.starts_with('0') {
        return Err(format!("{name} has a forbidden leading zero"));
    }
    let mut value = 0_u64;
    for byte in text.bytes() {
        if !byte.is_ascii_digit() {
            return Err(format!("{name} is not strict unsigned decimal"));
        }
        value = value
            .checked_mul(10)
            .and_then(|current| current.checked_add(u64::from(byte - b'0')))
            .ok_or_else(|| format!("{name} overflows unsigned decimal"))?;
        if value > maximum {
            return Err(format!("{name} exceeds {maximum}"));
        }
    }
    Ok(value)
}

fn parse_signed(name: &str, text: &str, minimum: i64, maximum: i64) -> Result<i64, String> {
    if text.is_empty() {
        return Err(format!("{name} is empty"));
    }
    if text.starts_with('+') {
        return Err(format!("{name} cannot have a plus sign"));
    }
    let (negative, digits) = if let Some(digits) = text.strip_prefix('-') {
        if digits.is_empty() {
            return Err(format!("{name} lacks digits after the minus sign"));
        }
        if digits == "0" {
            return Err(format!("{name} cannot use negative zero"));
        }
        (true, digits)
    } else {
        (false, text)
    };
    if digits.len() > 1 && digits.starts_with('0') {
        return Err(format!("{name} has a forbidden leading zero"));
    }
    let magnitude = parse_unsigned(name, digits, 1_000_000)?;
    let magnitude = i64::try_from(magnitude)
        .map_err(|_| format!("{name} magnitude does not fit signed decimal"))?;
    let value = if negative { -magnitude } else { magnitude };
    if value < minimum || value > maximum {
        return Err(format!("{name} must be within {minimum}..={maximum}"));
    }
    Ok(value)
}

fn validate_id(name: &str, id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > MAX_ID_BYTES {
        return Err(format!("{name} must contain 1 through {MAX_ID_BYTES} bytes"));
    }
    let mut bytes = id.bytes();
    let first = bytes
        .next()
        .ok_or_else(|| format!("{name} must not be empty"))?;
    if !first.is_ascii_lowercase() {
        return Err(format!("{name} must start with a lowercase ASCII letter"));
    }
    for byte in bytes {
        let allowed = byte.is_ascii_lowercase()
            || byte.is_ascii_digit()
            || byte == b'_'
            || byte == b'-';
        if !allowed {
            return Err(format!("{name} contains a forbidden byte"));
        }
    }
    Ok(())
}

fn parse_grid(line: &str) -> Result<Grid, String> {
    let fields = fields("schema", 1, line)?;
    expect_field_count("schema", 1, fields.len(), 4)?;
    if fields[0] != "grid" {
        return Err("schema line 1 must begin with grid".to_owned());
    }
    let origin = parse_unsigned("grid origin", fields[1], MAX_ORIGIN)?;
    let width = parse_unsigned("grid width", fields[2], MAX_WIDTH)?;
    let count = parse_unsigned("grid count", fields[3], MAX_WINDOW_COUNT)?;
    Grid::new(origin, width, count)
}

fn parse_sensor(number: usize, line: &str) -> Result<SensorSpec, String> {
    let fields = fields("schema", number, line)?;
    expect_field_count("schema", number, fields.len(), 6)?;
    if fields[0] != "sensor" {
        return Err(format!("schema line {number} must begin with sensor"));
    }
    validate_id("sensor ID", fields[1])?;
    let minimum = parse_signed("sensor minimum", fields[2], MIN_VALUE, MAX_VALUE)?;
    let maximum = parse_signed("sensor maximum", fields[3], MIN_VALUE, MAX_VALUE)?;
    if minimum > maximum {
        return Err(format!(
            "sensor {:?} has minimum greater than maximum",
            fields[1]
        ));
    }
    let weight = parse_unsigned("sensor weight", fields[4], MAX_SENSOR_WEIGHT)?;
    if weight == 0 {
        return Err("sensor weight must be at least one".to_owned());
    }
    let requirement = Requirement::parse(fields[5])?;
    Ok(SensorSpec {
        id: fields[1].to_owned(),
        minimum,
        maximum,
        weight,
        requirement,
    })
}

fn parse_schema(text: &str) -> Result<Schema, String> {
    let lines = TextLines::required("schema", text)?;
    if lines.len() < 2 {
        return Err("schema must contain a grid and at least one sensor".to_owned());
    }
    if lines.len() > MAX_SENSOR_COUNT + 1 {
        return Err(format!("schema exceeds {MAX_SENSOR_COUNT} sensors"));
    }
    let grid = parse_grid(lines.first()?)?;
    let mut sensors = BTreeMap::new();
    for (number, line) in lines.tail() {
        let sensor = parse_sensor(number, line)?;
        let id = sensor.id.clone();
        if sensors.insert(id.clone(), sensor).is_some() {
            return Err(format!("duplicate sensor ID {id:?}"));
        }
    }
    let schema = Schema { grid, sensors };
    if schema.required_sensor_count() == 0 {
        return Err("schema must contain at least one required sensor".to_owned());
    }
    Ok(schema)
}

fn parse_sample_line(
    schema: &Schema,
    number: usize,
    line: &str,
) -> Result<Sample, String> {
    let fields = fields("samples", number, line)?;
    expect_field_count("samples", number, fields.len(), 5)?;
    if fields[0] != "sample" {
        return Err(format!("sample line {number} must begin with sample"));
    }
    validate_id("sample sensor ID", fields[1])?;
    let sensor = schema.sensor(fields[1])?;
    let timestamp = parse_unsigned("sample timestamp", fields[2], MAX_ORIGIN)?;
    if !schema.grid.contains(timestamp) {
        return Err(format!(
            "sample timestamp {timestamp} is outside the grid"
        ));
    }
    let value = parse_signed("sample value", fields[3], MIN_VALUE, MAX_VALUE)?;
    if !sensor.contains_value(value) {
        return Err(format!(
            "sample value {value} is outside sensor {:?} range {}..={} ",
            sensor.id, sensor.minimum, sensor.maximum
        ));
    }
    let quality = Quality::parse(fields[4])?;
    Ok(Sample {
        sensor_id: sensor.id.clone(),
        timestamp,
        value,
        quality,
    })
}

fn parse_samples(schema: &Schema, text: &str) -> Result<Vec<Sample>, String> {
    let lines = TextLines::optional("samples", text)?;
    if lines.len() > MAX_SAMPLE_COUNT {
        return Err(format!("samples exceed {MAX_SAMPLE_COUNT} lines"));
    }
    let mut samples = Vec::with_capacity(lines.len());
    let mut identities = BTreeSet::new();
    for (number, line) in lines.all() {
        let sample = parse_sample_line(schema, number, line)?;
        let identity = (sample.sensor_id.clone(), sample.timestamp);
        if !identities.insert(identity) {
            return Err(format!(
                "duplicate sensor/timestamp pair {:?} at {}",
                sample.sensor_id, sample.timestamp
            ));
        }
        samples.push(sample);
    }
    Ok(samples)
}

fn new_windows(schema: &Schema) -> Vec<Window> {
    (0..schema.grid.count)
        .map(|_| Window::new(schema))
        .collect()
}

fn record_samples(
    schema: &Schema,
    samples: &[Sample],
    windows: &mut [Window],
) -> Result<Summary, String> {
    if windows.len() != schema.grid.count {
        return Err("window accumulator count differs from schema".to_owned());
    }
    let mut summary = Summary::default();
    for sample in samples {
        let index = schema.grid.index_for(sample.timestamp)?;
        let window = windows
            .get_mut(index)
            .ok_or_else(|| "computed window accumulator is absent".to_owned())?;
        window.sensor_mut(&sample.sensor_id)?.record(sample)?;
        summary.record_sample(sample.quality)?;
    }
    Ok(summary)
}

fn write_sensor_line(
    output: &mut String,
    sensor: &SensorSpec,
    aggregate: SensorWindow,
) -> Result<(), String> {
    let value = aggregate
        .value()?
        .map_or_else(|| "-".to_owned(), |value| value.to_string());
    writeln!(
        output,
        "sensor {} value={} good={} estimated={} bad={}",
        sensor.id, value, aggregate.good_count, aggregate.estimated_count, aggregate.bad_count,
    )
    .map_err(|_| "failed to format sensor output".to_owned())
}

fn write_window(
    output: &mut String,
    schema: &Schema,
    window: &Window,
    index: usize,
    summary: &mut Summary,
) -> Result<(), String> {
    let (start, end) = schema.grid.bounds(index)?;
    let complete = window.is_complete(schema)?;
    let empty = window.is_empty();
    let status = if complete { "complete" } else { "partial" };
    let score = window
        .score(schema)?
        .map_or_else(|| "-".to_owned(), |value| value.to_string());
    writeln!(
        output,
        "window {index} range={start}..{end} status={status} score={score}"
    )
    .map_err(|_| "failed to format window output".to_owned())?;
    for sensor in schema.sensors.values() {
        write_sensor_line(output, sensor, window.sensor(&sensor.id)?)?;
    }
    summary.record_window(complete, empty)
}

fn write_summary(
    output: &mut String,
    schema: &Schema,
    summary: Summary,
) -> Result<(), String> {
    writeln!(
        output,
        "summary windows={} complete={} partial={} usable_samples={} bad_samples={} empty_windows={}",
        schema.grid.count,
        summary.complete_windows,
        summary.partial_windows,
        summary.usable_samples,
        summary.bad_samples,
        summary.empty_windows,
    )
    .map_err(|_| "failed to format summary output".to_owned())
}

fn render(schema: &Schema, windows: &[Window], mut summary: Summary) -> Result<String, String> {
    if windows.len() != schema.grid.count {
        return Err("render window count differs from schema".to_owned());
    }
    let estimated_lines = schema
        .grid
        .count
        .checked_mul(schema.sensors.len().saturating_add(1))
        .and_then(|value| value.checked_add(1))
        .ok_or_else(|| "output line count overflowed".to_owned())?;
    let capacity = estimated_lines
        .checked_mul(96)
        .ok_or_else(|| "output capacity overflowed".to_owned())?;
    let mut output = String::with_capacity(capacity);
    for (index, window) in windows.iter().enumerate() {
        write_window(&mut output, schema, window, index, &mut summary)?;
    }
    write_summary(&mut output, schema, summary)?;
    Ok(output)
}

fn increment(value: u64, name: &str) -> Result<u64, String> {
    value
        .checked_add(1)
        .ok_or_else(|| format!("{name} overflowed"))
}

fn add(left: u64, right: u64, name: &str) -> Result<u64, String> {
    left.checked_add(right)
        .ok_or_else(|| format!("{name} overflowed"))
}

pub fn aggregate(schema: &str, samples: &str) -> Result<String, String> {
    let schema = parse_schema(schema).map_err(|error| {
        if error.trim().is_empty() {
            "invalid schema".to_owned()
        } else {
            error
        }
    })?;
    let samples = parse_samples(&schema, samples).map_err(|error| {
        if error.trim().is_empty() {
            "invalid samples".to_owned()
        } else {
            error
        }
    })?;
    let mut windows = new_windows(&schema);
    let summary = record_samples(&schema, &samples, &mut windows)?;
    render(&schema, &windows, summary)
}

fn argument_text(value: std::ffi::OsString, position: usize) -> Result<String, String> {
    value
        .into_string()
        .map_err(|_| format!("argument {position} is not valid UTF-8"))
}

fn run_cli() -> Result<(), String> {
    let mut arguments = std::env::args_os();
    let _program = arguments
        .next()
        .ok_or_else(|| "process argument vector has no program".to_owned())?;
    let schema = arguments
        .next()
        .ok_or_else(|| "expected schema and samples arguments".to_owned())?;
    let samples = arguments
        .next()
        .ok_or_else(|| "expected schema and samples arguments".to_owned())?;
    if arguments.next().is_some() {
        return Err("expected exactly two arguments".to_owned());
    }
    let schema = argument_text(schema, 1)?;
    let samples = argument_text(samples, 2)?;
    let output = aggregate(&schema, &samples)?;
    print!("{output}");
    Ok(())
}

fn main() {
    if let Err(error) = run_cli() {
        eprintln!("WindowForge error: {error}");
        std::process::exit(1);
    }
}
