use std::io::{self, BufRead};
use thiserror::Error;

const READY: &[u8] = b"\x01\x01READY\x01\x01";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WireLimits {
    pub max_line_bytes: usize,
    pub max_data_frame_bytes: usize,
}

impl Default for WireLimits {
    fn default() -> Self {
        Self {
            max_line_bytes: 64 * 1024,
            max_data_frame_bytes: 64 * 1024,
        }
    }
}

impl WireLimits {
    /// Validate and return bounded wire-decoder limits.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::InvalidLimits`] when either bound is outside
    /// its supported range.
    pub fn validate(self) -> Result<Self, ProtocolError> {
        if !(64..=1024 * 1024).contains(&self.max_line_bytes) {
            return Err(ProtocolError::InvalidLimits(
                "max_line_bytes must be between 64 and 1048576",
            ));
        }
        if !(1..=1024 * 1024).contains(&self.max_data_frame_bytes) {
            return Err(ProtocolError::InvalidLimits(
                "max_data_frame_bytes must be between 1 and 1048576",
            ));
        }
        Ok(self)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ColibriStats {
    pub completion_tokens: u64,
    pub tokens_per_second: f64,
    pub cache_hit_percent: f64,
    pub rss_gb: f64,
    pub prompt_tokens: Option<u64>,
    pub length_limited: Option<bool>,
    pub prefix_reused_tokens: Option<u64>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum WireFrame {
    Ready,
    Accept {
        request_id: String,
        prompt_tokens: u64,
    },
    Data {
        request_id: String,
        bytes: Vec<u8>,
    },
    Done {
        request_id: String,
        stats: ColibriStats,
    },
    Error {
        request_id: String,
        message: String,
    },
    Telemetry {
        kind: String,
        line: String,
    },
}

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("invalid wire limits: {0}")]
    InvalidLimits(&'static str),
    #[error("engine stream ended unexpectedly")]
    UnexpectedEof,
    #[error("engine emitted an unterminated control line")]
    UnterminatedLine,
    #[error("engine control line exceeded {limit} bytes")]
    LineTooLarge { limit: usize },
    #[error("engine DATA frame exceeded {limit} bytes")]
    DataTooLarge { limit: usize },
    #[error("engine DATA frame had a truncated payload")]
    TruncatedData,
    #[error("engine DATA frame did not end with a newline")]
    InvalidDataTerminator,
    #[error("engine control line was not UTF-8")]
    NonUtf8Control,
    #[error("invalid engine frame: {0}")]
    InvalidFrame(String),
    #[error("engine I/O failed: {0}")]
    Io(#[from] io::Error),
}

pub struct WireDecoder<R> {
    input: R,
    limits: WireLimits,
    line: Vec<u8>,
}

impl<R: BufRead> WireDecoder<R> {
    /// Construct a decoder after validating its resource limits.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError`] when the supplied limits are invalid.
    pub fn new(input: R, limits: WireLimits) -> Result<Self, ProtocolError> {
        Ok(Self {
            input,
            limits: limits.validate()?,
            line: Vec::with_capacity(256),
        })
    }

    /// Decode the next complete frame from the runtime stream.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError`] for I/O failure, premature EOF, malformed
    /// control data, invalid UTF-8, or a frame that exceeds configured bounds.
    pub fn read_frame(&mut self) -> Result<WireFrame, ProtocolError> {
        read_bounded_line(&mut self.input, &mut self.line, self.limits.max_line_bytes)?;
        if self.line == READY {
            return Ok(WireFrame::Ready);
        }
        let line = std::str::from_utf8(&self.line)
            .map_err(|_| ProtocolError::NonUtf8Control)?
            .to_owned();
        let fields: Vec<&str> = line.split_ascii_whitespace().collect();
        let kind = fields
            .first()
            .copied()
            .ok_or_else(|| ProtocolError::InvalidFrame("empty line".to_owned()))?;

        match kind {
            "ACCEPT" => {
                require_len(&fields, 3, "ACCEPT")?;
                let request_id = parse_request_id(fields[1])?;
                let prompt_tokens = parse_u64(fields[2], "prompt token count")?;
                Ok(WireFrame::Accept {
                    request_id,
                    prompt_tokens,
                })
            }
            "DATA" => {
                require_len(&fields, 3, "DATA")?;
                let request_id = parse_request_id(fields[1])?;
                let size = fields[2]
                    .parse::<usize>()
                    .map_err(|_| invalid("invalid DATA byte count"))?;
                if size > self.limits.max_data_frame_bytes {
                    return Err(ProtocolError::DataTooLarge {
                        limit: self.limits.max_data_frame_bytes,
                    });
                }
                let mut bytes = vec![0; size];
                self.input
                    .read_exact(&mut bytes)
                    .map_err(|error| match error.kind() {
                        io::ErrorKind::UnexpectedEof => ProtocolError::TruncatedData,
                        _ => ProtocolError::Io(error),
                    })?;
                let mut terminator = [0_u8; 1];
                self.input
                    .read_exact(&mut terminator)
                    .map_err(|error| match error.kind() {
                        io::ErrorKind::UnexpectedEof => ProtocolError::TruncatedData,
                        _ => ProtocolError::Io(error),
                    })?;
                if terminator != *b"\n" {
                    return Err(ProtocolError::InvalidDataTerminator);
                }
                Ok(WireFrame::Data { request_id, bytes })
            }
            "DONE" => parse_done(&fields),
            "ERROR" => {
                if fields.len() < 2 {
                    return Err(invalid("ERROR frame omitted request id"));
                }
                let request_id = parse_request_id(fields[1])?;
                let message = fields[2..].join(" ");
                Ok(WireFrame::Error {
                    request_id,
                    message: if message.is_empty() {
                        "engine request failed".to_owned()
                    } else {
                        message
                    },
                })
            }
            "STAT" | "HWINFO" | "EMAP" | "HITS" | "PROF" | "PERF" | "TIERS" | "ENTROPY"
            | "GPUS" | "TOPK" | "REPIN" => Ok(WireFrame::Telemetry {
                kind: kind.to_owned(),
                line,
            }),
            _ => Err(invalid(format!("unknown frame kind {kind:?}"))),
        }
    }
}

fn parse_done(fields: &[&str]) -> Result<WireFrame, ProtocolError> {
    if fields.len() < 7 || fields[2] != "STAT" {
        return Err(invalid("invalid DONE frame"));
    }
    let request_id = parse_request_id(fields[1])?;
    let completion_tokens = parse_u64(fields[3], "completion token count")?;
    let tokens_per_second = parse_nonnegative_f64(fields[4], "tokens per second")?;
    let cache_hit_percent = parse_nonnegative_f64(fields[5], "cache hit percent")?;
    if cache_hit_percent > 100.0 {
        return Err(invalid("cache hit percent exceeded 100"));
    }
    let rss_gb = parse_nonnegative_f64(fields[6], "RSS GiB")?;
    let prompt_tokens = fields
        .get(7)
        .map(|value| parse_u64(value, "prompt token count"))
        .transpose()?;
    let length_limited = fields
        .get(8)
        .map(|value| parse_bool01(value, "length-limited flag"))
        .transpose()?;
    let prefix_reused_tokens = fields
        .get(9)
        .map(|value| parse_u64(value, "prefix reuse count"))
        .transpose()?;
    if fields.len() > 10 {
        return Err(invalid("DONE frame had unexpected trailing fields"));
    }
    Ok(WireFrame::Done {
        request_id,
        stats: ColibriStats {
            completion_tokens,
            tokens_per_second,
            cache_hit_percent,
            rss_gb,
            prompt_tokens,
            length_limited,
            prefix_reused_tokens,
        },
    })
}

fn read_bounded_line<R: BufRead>(
    input: &mut R,
    output: &mut Vec<u8>,
    limit: usize,
) -> Result<(), ProtocolError> {
    output.clear();
    loop {
        let available = input.fill_buf()?;
        if available.is_empty() {
            return if output.is_empty() {
                Err(ProtocolError::UnexpectedEof)
            } else {
                Err(ProtocolError::UnterminatedLine)
            };
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let take = newline.map_or(available.len(), |index| index);
        if output.len().saturating_add(take) > limit {
            return Err(ProtocolError::LineTooLarge { limit });
        }
        output.extend_from_slice(&available[..take]);
        input.consume(take + usize::from(newline.is_some()));
        if newline.is_some() {
            return Ok(());
        }
    }
}

fn require_len(fields: &[&str], expected: usize, kind: &str) -> Result<(), ProtocolError> {
    if fields.len() == expected {
        Ok(())
    } else {
        Err(invalid(format!("invalid {kind} field count")))
    }
}

fn parse_request_id(value: &str) -> Result<String, ProtocolError> {
    if value.is_empty()
        || value.len() > 63
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
    {
        return Err(invalid("invalid request id"));
    }
    Ok(value.to_owned())
}

fn parse_u64(value: &str, name: &str) -> Result<u64, ProtocolError> {
    value
        .parse()
        .map_err(|_| invalid(format!("invalid {name}")))
}

fn parse_nonnegative_f64(value: &str, name: &str) -> Result<f64, ProtocolError> {
    let parsed: f64 = value
        .parse()
        .map_err(|_| invalid(format!("invalid {name}")))?;
    if !parsed.is_finite() || parsed < 0.0 {
        return Err(invalid(format!("invalid {name}")));
    }
    Ok(parsed)
}

fn parse_bool01(value: &str, name: &str) -> Result<bool, ProtocolError> {
    match value {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(invalid(format!("invalid {name}"))),
    }
}

fn invalid(message: impl Into<String>) -> ProtocolError {
    ProtocolError::InvalidFrame(message.into())
}

#[cfg(test)]
mod tests {
    use super::{ProtocolError, WireDecoder, WireFrame, WireLimits};
    use proptest::prelude::*;
    use std::io::{BufReader, Cursor};

    fn parse(bytes: &[u8]) -> Result<WireFrame, ProtocolError> {
        WireDecoder::new(BufReader::new(Cursor::new(bytes)), WireLimits::default())?.read_frame()
    }

    #[test]
    fn reads_ready_and_binary_data() {
        assert_eq!(parse(b"\x01\x01READY\x01\x01\n").unwrap(), WireFrame::Ready);
        assert_eq!(
            parse(b"DATA req-1 4\n\xf0\x9f\x8c\x8d\n").unwrap(),
            WireFrame::Data {
                request_id: "req-1".to_owned(),
                bytes: "🌍".as_bytes().to_vec(),
            }
        );
    }

    #[test]
    fn rejects_unbounded_and_malformed_input() {
        let tiny = WireLimits {
            max_line_bytes: 64,
            max_data_frame_bytes: 3,
        };
        let mut reader =
            WireDecoder::new(BufReader::new(Cursor::new(b"DATA x 4\nabcd\n")), tiny).unwrap();
        assert!(matches!(
            reader.read_frame(),
            Err(ProtocolError::DataTooLarge { limit: 3 })
        ));
        assert!(matches!(
            parse(b"DATA x 1\naX"),
            Err(ProtocolError::InvalidDataTerminator)
        ));
        assert!(matches!(
            parse(b"SURPRISE x\n"),
            Err(ProtocolError::InvalidFrame(_))
        ));
    }

    #[test]
    fn validates_done_numbers_and_flags() {
        let frame = parse(b"DONE abc STAT 4 2.5 75.0 1.25 12 1 3\n").unwrap();
        let WireFrame::Done { stats, .. } = frame else {
            panic!("expected done");
        };
        assert_eq!(stats.completion_tokens, 4);
        assert_eq!(stats.prompt_tokens, Some(12));
        assert_eq!(stats.length_limited, Some(true));
        assert!(matches!(
            parse(b"DONE abc STAT 4 NaN 75.0 1.25\n"),
            Err(ProtocolError::InvalidFrame(_))
        ));
        assert!(matches!(
            parse(b"DONE abc STAT 4 2.5 101 1.25\n"),
            Err(ProtocolError::InvalidFrame(_))
        ));
    }

    #[test]
    fn accepts_documented_v4_advisory_telemetry() {
        for line in [
            b"PERF req 1.0 0.1 0.2 0.3 0.4 0.5 0.6\n".as_slice(),
            b"ENTROPY 1.0 2.0\n",
            b"GPUS 1 2.0 8.0 4\n",
            b"TOPK req 1 -0.1 61\n",
            b"REPIN 1 2 0 0\n",
        ] {
            assert!(matches!(parse(line), Ok(WireFrame::Telemetry { .. })));
        }
    }

    proptest! {
        #[test]
        fn arbitrary_wire_input_never_panics(
            input in prop::collection::vec(any::<u8>(), 0..200_000)
        ) {
            let _ = parse(&input);
        }
    }
}
