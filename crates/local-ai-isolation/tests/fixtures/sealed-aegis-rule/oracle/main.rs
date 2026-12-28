use std::env;
use std::ffi::OsString;
use std::fmt;
use std::process::ExitCode;

const MAX_RULE_BYTES: usize = 4_096;
const MAX_PACKET_BYTES: usize = 2_048;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Protocol {
    Tcp,
    Udp,
    Icmp,
}

impl Protocol {
    fn parse(text: &str) -> Result<Self, AegisError> {
        match text {
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            "icmp" => Ok(Self::Icmp),
            _ => Err(AegisError::new("unknown protocol")),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AddressField {
    Source,
    Destination,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NumericField {
    SourcePort,
    DestinationPort,
    Length,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Comparison {
    Equal,
    NotEqual,
    Less,
    LessEqual,
    Greater,
    GreaterEqual,
}

impl Comparison {
    fn evaluate(self, left: u16, right: u16) -> bool {
        match self {
            Self::Equal => left == right,
            Self::NotEqual => left != right,
            Self::Less => left < right,
            Self::LessEqual => left <= right,
            Self::Greater => left > right,
            Self::GreaterEqual => left >= right,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Flag {
    Syn,
    Ack,
    Rst,
    Fin,
    Psh,
    Urg,
}

impl Flag {
    fn parse(text: &str) -> Result<Self, AegisError> {
        match text {
            "syn" => Ok(Self::Syn),
            "ack" => Ok(Self::Ack),
            "rst" => Ok(Self::Rst),
            "fin" => Ok(Self::Fin),
            "psh" => Ok(Self::Psh),
            "urg" => Ok(Self::Urg),
            _ => Err(AegisError::new("unknown TCP flag")),
        }
    }

    const fn bit(self) -> u8 {
        match self {
            Self::Syn => 1 << 0,
            Self::Ack => 1 << 1,
            Self::Rst => 1 << 2,
            Self::Fin => 1 << 3,
            Self::Psh => 1 << 4,
            Self::Urg => 1 << 5,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Ipv4Network {
    address: u32,
    prefix: u8,
}

impl Ipv4Network {
    fn new(address: u32, prefix: u8) -> Result<Self, AegisError> {
        if prefix > 32 {
            return Err(AegisError::new("CIDR prefix exceeds 32"));
        }
        let mask = prefix_mask(prefix);
        Ok(Self {
            address: address & mask,
            prefix,
        })
    }

    fn contains(self, address: u32) -> bool {
        let mask = prefix_mask(self.prefix);
        address & mask == self.address
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Packet {
    protocol: Protocol,
    source: u32,
    destination: u32,
    source_port: u16,
    destination_port: u16,
    length: u16,
    flags: u8,
}

impl Packet {
    fn address(&self, field: AddressField) -> u32 {
        match field {
            AddressField::Source => self.source,
            AddressField::Destination => self.destination,
        }
    }

    fn number(&self, field: NumericField) -> u16 {
        match field {
            NumericField::SourcePort => self.source_port,
            NumericField::DestinationPort => self.destination_port,
            NumericField::Length => self.length,
        }
    }

    fn has_flag(&self, flag: Flag) -> bool {
        self.flags & flag.bit() != 0
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Expression {
    Protocol(Protocol),
    AddressEquals {
        field: AddressField,
        address: u32,
    },
    AddressIn {
        field: AddressField,
        network: Ipv4Network,
    },
    Numeric {
        field: NumericField,
        comparison: Comparison,
        value: u16,
    },
    HasFlag(Flag),
    Not(Box<Expression>),
    And(Box<Expression>, Box<Expression>),
    Or(Box<Expression>, Box<Expression>),
}

impl Expression {
    fn evaluate(&self, packet: &Packet) -> bool {
        match self {
            Self::Protocol(protocol) => packet.protocol == *protocol,
            Self::AddressEquals { field, address } => packet.address(*field) == *address,
            Self::AddressIn { field, network } => network.contains(packet.address(*field)),
            Self::Numeric {
                field,
                comparison,
                value,
            } => comparison.evaluate(packet.number(*field), *value),
            Self::HasFlag(flag) => packet.has_flag(*flag),
            Self::Not(inner) => !inner.evaluate(packet),
            Self::And(left, right) => left.evaluate(packet) && right.evaluate(packet),
            Self::Or(left, right) => left.evaluate(packet) || right.evaluate(packet),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Token {
    Word(String),
    Equal,
    NotEqual,
    Less,
    LessEqual,
    Greater,
    GreaterEqual,
    LeftParenthesis,
    RightParenthesis,
}

impl Token {
    fn description(&self) -> &'static str {
        match self {
            Self::Word(_) => "word",
            Self::Equal => "==",
            Self::NotEqual => "!=",
            Self::Less => "<",
            Self::LessEqual => "<=",
            Self::Greater => ">",
            Self::GreaterEqual => ">=",
            Self::LeftParenthesis => "(",
            Self::RightParenthesis => ")",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct AegisError {
    message: String,
}

impl AegisError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    fn expected(expected: &str, actual: Option<&Token>) -> Self {
        match actual {
            Some(token) => Self::new(format!(
                "expected {expected}, found {}",
                token.description()
            )),
            None => Self::new(format!("expected {expected}, found end of rule")),
        }
    }
}

impl fmt::Display for AegisError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

struct Parser {
    tokens: Vec<Token>,
    position: usize,
}

impl Parser {
    fn new(tokens: Vec<Token>) -> Self {
        Self {
            tokens,
            position: 0,
        }
    }

    fn parse(mut self) -> Result<Expression, AegisError> {
        if self.tokens.is_empty() {
            return Err(AegisError::new("rule is empty"));
        }
        let expression = self.parse_or()?;
        if let Some(token) = self.peek() {
            return Err(AegisError::new(format!(
                "unexpected trailing {}",
                token.description()
            )));
        }
        Ok(expression)
    }

    fn parse_or(&mut self) -> Result<Expression, AegisError> {
        let mut expression = self.parse_and()?;
        while self.consume_word("or") {
            let right = self.parse_and()?;
            expression = Expression::Or(Box::new(expression), Box::new(right));
        }
        Ok(expression)
    }

    fn parse_and(&mut self) -> Result<Expression, AegisError> {
        let mut expression = self.parse_unary()?;
        while self.consume_word("and") {
            let right = self.parse_unary()?;
            expression = Expression::And(Box::new(expression), Box::new(right));
        }
        Ok(expression)
    }

    fn parse_unary(&mut self) -> Result<Expression, AegisError> {
        if self.consume_word("not") {
            let inner = self.parse_unary()?;
            return Ok(Expression::Not(Box::new(inner)));
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<Expression, AegisError> {
        if self.consume_token(&Token::LeftParenthesis) {
            let expression = self.parse_or()?;
            if !self.consume_token(&Token::RightParenthesis) {
                return Err(AegisError::expected(")", self.peek()));
            }
            return Ok(expression);
        }
        self.parse_predicate()
    }

    fn parse_predicate(&mut self) -> Result<Expression, AegisError> {
        let field = self.take_word()?;
        match field.as_str() {
            "proto" => self.parse_protocol_predicate(),
            "src" => self.parse_address_predicate(AddressField::Source),
            "dst" => self.parse_address_predicate(AddressField::Destination),
            "sport" => self.parse_numeric_predicate(NumericField::SourcePort),
            "dport" => self.parse_numeric_predicate(NumericField::DestinationPort),
            "len" => self.parse_numeric_predicate(NumericField::Length),
            "flags" => self.parse_flag_predicate(),
            _ => Err(AegisError::new("unknown predicate field")),
        }
    }

    fn parse_protocol_predicate(&mut self) -> Result<Expression, AegisError> {
        self.expect_token(Token::Equal, "==")?;
        let protocol = Protocol::parse(&self.take_word()?)?;
        Ok(Expression::Protocol(protocol))
    }

    fn parse_address_predicate(&mut self, field: AddressField) -> Result<Expression, AegisError> {
        if self.consume_token(&Token::Equal) {
            let address = parse_ipv4(&self.take_word()?)?;
            return Ok(Expression::AddressEquals { field, address });
        }
        if self.consume_word("in") {
            let network = parse_network(&self.take_word()?)?;
            return Ok(Expression::AddressIn { field, network });
        }
        Err(AegisError::new("address predicate requires == or in"))
    }

    fn parse_numeric_predicate(&mut self, field: NumericField) -> Result<Expression, AegisError> {
        let comparison = self.take_comparison()?;
        let value = parse_decimal_u16(&self.take_word()?)?;
        Ok(Expression::Numeric {
            field,
            comparison,
            value,
        })
    }

    fn parse_flag_predicate(&mut self) -> Result<Expression, AegisError> {
        if !self.consume_word("has") {
            return Err(AegisError::new("flags predicate requires has"));
        }
        let flag = Flag::parse(&self.take_word()?)?;
        Ok(Expression::HasFlag(flag))
    }

    fn take_comparison(&mut self) -> Result<Comparison, AegisError> {
        let comparison = match self.peek() {
            Some(Token::Equal) => Comparison::Equal,
            Some(Token::NotEqual) => Comparison::NotEqual,
            Some(Token::Less) => Comparison::Less,
            Some(Token::LessEqual) => Comparison::LessEqual,
            Some(Token::Greater) => Comparison::Greater,
            Some(Token::GreaterEqual) => Comparison::GreaterEqual,
            actual => return Err(AegisError::expected("numeric comparison", actual)),
        };
        self.position += 1;
        Ok(comparison)
    }

    fn take_word(&mut self) -> Result<String, AegisError> {
        match self.tokens.get(self.position).cloned() {
            Some(Token::Word(word)) => {
                self.position += 1;
                Ok(word)
            }
            actual => Err(AegisError::expected("word", actual.as_ref())),
        }
    }

    fn expect_token(&mut self, token: Token, description: &str) -> Result<(), AegisError> {
        if self.consume_token(&token) {
            Ok(())
        } else {
            Err(AegisError::expected(description, self.peek()))
        }
    }

    fn consume_word(&mut self, expected: &str) -> bool {
        let matches = matches!(
            self.tokens.get(self.position),
            Some(Token::Word(word)) if word == expected
        );
        if matches {
            self.position += 1;
        }
        matches
    }

    fn consume_token(&mut self, expected: &Token) -> bool {
        let matches = self.tokens.get(self.position) == Some(expected);
        if matches {
            self.position += 1;
        }
        matches
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.position)
    }
}

pub fn evaluate(rule: &str, packet: &str) -> Result<bool, String> {
    evaluate_inner(rule, packet).map_err(|error| error.to_string())
}

fn evaluate_inner(rule: &str, packet: &str) -> Result<bool, AegisError> {
    validate_text(rule, MAX_RULE_BYTES, "rule")?;
    validate_text(packet, MAX_PACKET_BYTES, "packet")?;
    let expression = Parser::new(lex_rule(rule)?).parse()?;
    let packet = parse_packet(packet)?;
    Ok(expression.evaluate(&packet))
}

fn validate_text(text: &str, maximum: usize, name: &str) -> Result<(), AegisError> {
    if text.is_empty() {
        return Err(AegisError::new(format!("{name} is empty")));
    }
    if text.len() > maximum {
        return Err(AegisError::new(format!("{name} is too large")));
    }
    if !text.is_ascii() {
        return Err(AegisError::new(format!("{name} is not ASCII")));
    }
    if text
        .bytes()
        .any(|byte| byte.is_ascii_control() && byte != b'\t')
    {
        return Err(AegisError::new(format!(
            "{name} contains forbidden control characters"
        )));
    }
    Ok(())
}

fn lex_rule(rule: &str) -> Result<Vec<Token>, AegisError> {
    let bytes = rule.as_bytes();
    let mut tokens = Vec::new();
    let mut position = 0;
    while position < bytes.len() {
        match bytes[position] {
            b' ' | b'\t' => {
                position += 1;
            }
            b'(' => {
                tokens.push(Token::LeftParenthesis);
                position += 1;
            }
            b')' => {
                tokens.push(Token::RightParenthesis);
                position += 1;
            }
            b'=' => {
                if bytes.get(position + 1) != Some(&b'=') {
                    return Err(AegisError::new("single equals is invalid"));
                }
                tokens.push(Token::Equal);
                position += 2;
            }
            b'!' => {
                if bytes.get(position + 1) != Some(&b'=') {
                    return Err(AegisError::new("bare exclamation mark is invalid"));
                }
                tokens.push(Token::NotEqual);
                position += 2;
            }
            b'<' => {
                if bytes.get(position + 1) == Some(&b'=') {
                    tokens.push(Token::LessEqual);
                    position += 2;
                } else {
                    tokens.push(Token::Less);
                    position += 1;
                }
            }
            b'>' => {
                if bytes.get(position + 1) == Some(&b'=') {
                    tokens.push(Token::GreaterEqual);
                    position += 2;
                } else {
                    tokens.push(Token::Greater);
                    position += 1;
                }
            }
            byte if is_word_byte(byte) => {
                let start = position;
                while position < bytes.len() && is_word_byte(bytes[position]) {
                    position += 1;
                }
                let word = &rule[start..position];
                tokens.push(Token::Word(word.to_owned()));
            }
            _ => {
                return Err(AegisError::new("rule contains an invalid character"));
            }
        }
    }
    Ok(tokens)
}

fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'/' | b'_')
}

fn parse_packet(text: &str) -> Result<Packet, AegisError> {
    let mut protocol = None;
    let mut source = None;
    let mut destination = None;
    let mut source_port = None;
    let mut destination_port = None;
    let mut length = None;
    let mut flags = None;

    for field in text.split([' ', '\t']).filter(|field| !field.is_empty()) {
        let (name, value) = split_packet_field(field)?;
        if value.is_empty() {
            return Err(AegisError::new("packet field value is empty"));
        }
        match name {
            "proto" => set_once(&mut protocol, Protocol::parse(value)?, name)?,
            "src" => set_once(&mut source, parse_ipv4(value)?, name)?,
            "dst" => set_once(&mut destination, parse_ipv4(value)?, name)?,
            "sport" => set_once(&mut source_port, parse_decimal_u16(value)?, name)?,
            "dport" => set_once(&mut destination_port, parse_decimal_u16(value)?, name)?,
            "len" => set_once(&mut length, parse_decimal_u16(value)?, name)?,
            "flags" => set_once(&mut flags, parse_flags(value)?, name)?,
            _ => return Err(AegisError::new("unknown packet field")),
        }
    }

    Ok(Packet {
        protocol: require_field(protocol, "proto")?,
        source: require_field(source, "src")?,
        destination: require_field(destination, "dst")?,
        source_port: require_field(source_port, "sport")?,
        destination_port: require_field(destination_port, "dport")?,
        length: require_field(length, "len")?,
        flags: require_field(flags, "flags")?,
    })
}

fn split_packet_field(field: &str) -> Result<(&str, &str), AegisError> {
    let mut pieces = field.split('=');
    let name = pieces.next().unwrap_or_default();
    let value = pieces
        .next()
        .ok_or_else(|| AegisError::new("packet field lacks equals"))?;
    if name.is_empty() || pieces.next().is_some() {
        return Err(AegisError::new("packet field has invalid equals"));
    }
    Ok((name, value))
}

fn set_once<T>(slot: &mut Option<T>, value: T, name: &str) -> Result<(), AegisError> {
    if slot.replace(value).is_some() {
        return Err(AegisError::new(format!("duplicate packet field {name}")));
    }
    Ok(())
}

fn require_field<T>(slot: Option<T>, name: &str) -> Result<T, AegisError> {
    slot.ok_or_else(|| AegisError::new(format!("missing packet field {name}")))
}

fn parse_flags(text: &str) -> Result<u8, AegisError> {
    if text == "none" {
        return Ok(0);
    }
    if text.is_empty() || text.starts_with(',') || text.ends_with(',') {
        return Err(AegisError::new("flags list is malformed"));
    }
    let mut bits = 0;
    for name in text.split(',') {
        if name.is_empty() || name == "none" {
            return Err(AegisError::new("flags list contains an invalid element"));
        }
        let flag = Flag::parse(name)?;
        if bits & flag.bit() != 0 {
            return Err(AegisError::new("flags list contains a duplicate"));
        }
        bits |= flag.bit();
    }
    Ok(bits)
}

fn parse_network(text: &str) -> Result<Ipv4Network, AegisError> {
    let mut pieces = text.split('/');
    let address_text = pieces.next().unwrap_or_default();
    let prefix_text = pieces
        .next()
        .ok_or_else(|| AegisError::new("CIDR is missing its prefix"))?;
    if pieces.next().is_some() {
        return Err(AegisError::new("CIDR contains multiple slashes"));
    }
    let address = parse_ipv4(address_text)?;
    let prefix = parse_decimal_u8(prefix_text)?;
    Ipv4Network::new(address, prefix)
}

fn parse_ipv4(text: &str) -> Result<u32, AegisError> {
    let mut octets = [0_u8; 4];
    let mut count = 0;
    for piece in text.split('.') {
        if count == octets.len() {
            return Err(AegisError::new("IPv4 address has too many octets"));
        }
        octets[count] = parse_decimal_u8(piece)?;
        count += 1;
    }
    if count != octets.len() {
        return Err(AegisError::new("IPv4 address must have four octets"));
    }
    Ok(u32::from_be_bytes(octets))
}

fn parse_decimal_u8(text: &str) -> Result<u8, AegisError> {
    let value = parse_decimal(text, u64::from(u8::MAX))?;
    u8::try_from(value).map_err(|_| AegisError::new("number exceeds u8"))
}

fn parse_decimal_u16(text: &str) -> Result<u16, AegisError> {
    let value = parse_decimal(text, u64::from(u16::MAX))?;
    u16::try_from(value).map_err(|_| AegisError::new("number exceeds u16"))
}

fn parse_decimal(text: &str, maximum: u64) -> Result<u64, AegisError> {
    if text.is_empty() {
        return Err(AegisError::new("decimal number is empty"));
    }
    if text.len() > 1 && text.starts_with('0') {
        return Err(AegisError::new("decimal number has a leading zero"));
    }
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(AegisError::new("decimal number contains a nondigit"));
    }
    let mut value = 0_u64;
    for digit in text.bytes() {
        value = value
            .checked_mul(10)
            .and_then(|current| current.checked_add(u64::from(digit - b'0')))
            .ok_or_else(|| AegisError::new("decimal number overflowed"))?;
        if value > maximum {
            return Err(AegisError::new("decimal number exceeds its range"));
        }
    }
    Ok(value)
}

const fn prefix_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

fn run(arguments: Vec<OsString>) -> Result<(), AegisError> {
    let [rule, packet] = arguments.as_slice() else {
        return Err(AegisError::new("usage: aegis-rule <rule> <packet>"));
    };
    let rule = rule
        .to_str()
        .ok_or_else(|| AegisError::new("rule argument is not UTF-8"))?;
    let packet = packet
        .to_str()
        .ok_or_else(|| AegisError::new("packet argument is not UTF-8"))?;
    if evaluate_inner(rule, packet)? {
        println!("MATCH");
    } else {
        println!("NO_MATCH");
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(env::args_os().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("aegis-rule: {error}");
            ExitCode::from(2)
        }
    }
}
