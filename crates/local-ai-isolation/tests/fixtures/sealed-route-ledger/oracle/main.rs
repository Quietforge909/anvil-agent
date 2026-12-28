use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::fmt::Write as _;

const MAX_TEXT_BYTES: usize = 65_536;
const MAX_ID_BYTES: usize = 24;
const MAX_NODES: usize = 64;
const MAX_EDGES: usize = 256;
const MAX_REQUESTS: usize = 512;
const MAX_NUMBER: u64 = 1_000_000;

#[derive(Clone, Debug, Eq, PartialEq)]
struct Node {
    zone: String,
    capacity: u64,
}

impl Node {
    fn eligible(&self, minimum_capacity: u64, avoided_zone: Option<&str>) -> bool {
        self.capacity >= minimum_capacity
            && avoided_zone.is_none_or(|avoided| self.zone != avoided)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Edge {
    to: String,
    cost: u64,
    latency: u64,
}

impl Edge {
    fn new(to: &str, cost: u64, latency: u64) -> Self {
        Self {
            to: to.to_owned(),
            cost,
            latency,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Network {
    nodes: BTreeMap<String, Node>,
    outgoing: BTreeMap<String, Vec<Edge>>,
    zones: BTreeSet<String>,
}

impl Network {
    fn node(&self, id: &str) -> Result<&Node, String> {
        self.nodes
            .get(id)
            .ok_or_else(|| format!("unknown node {id:?}"))
    }

    fn outgoing(&self, id: &str) -> &[Edge] {
        self.outgoing.get(id).map_or(&[], Vec::as_slice)
    }

    fn has_zone(&self, zone: &str) -> bool {
        self.zones.contains(zone)
    }

    fn sort_edges(&mut self) {
        for edges in self.outgoing.values_mut() {
            edges.sort_by(|left, right| {
                left.to
                    .cmp(&right.to)
                    .then_with(|| left.cost.cmp(&right.cost))
                    .then_with(|| left.latency.cmp(&right.latency))
            });
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Request {
    id: String,
    source: String,
    target: String,
    minimum_capacity: u64,
    avoided_zone: Option<String>,
}

impl Request {
    fn avoided_zone(&self) -> Option<&str> {
        self.avoided_zone.as_deref()
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct RouteScore {
    cost: u64,
    latency: u64,
    hops: usize,
    path: Vec<String>,
}

impl RouteScore {
    fn start(source: &str) -> Self {
        Self {
            cost: 0,
            latency: 0,
            hops: 0,
            path: vec![source.to_owned()],
        }
    }

    fn extend(&self, edge: &Edge) -> Result<Self, String> {
        let cost = self
            .cost
            .checked_add(edge.cost)
            .ok_or_else(|| "route cost overflowed".to_owned())?;
        let latency = self
            .latency
            .checked_add(edge.latency)
            .ok_or_else(|| "route latency overflowed".to_owned())?;
        let hops = self
            .hops
            .checked_add(1)
            .ok_or_else(|| "route hop count overflowed".to_owned())?;
        let mut path = self.path.clone();
        path.push(edge.to.clone());
        Ok(Self {
            cost,
            latency,
            hops,
            path,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RouteResult {
    request_id: String,
    score: Option<RouteScore>,
}

impl RouteResult {
    fn reachable(request: &Request, score: RouteScore) -> Self {
        Self {
            request_id: request.id.clone(),
            score: Some(score),
        }
    }

    fn unreachable(request: &Request) -> Self {
        Self {
            request_id: request.id.clone(),
            score: None,
        }
    }

}

fn parse_network(text: &str) -> Result<Network, String> {
    let lines = strict_lines("network", text, false)?;
    let mut nodes = BTreeMap::new();
    let mut outgoing: BTreeMap<String, Vec<Edge>> = BTreeMap::new();
    let mut zones = BTreeSet::new();
    let mut edge_pairs = BTreeSet::new();
    let mut saw_edge = false;
    let mut edge_count = 0_usize;
    for (index, line) in lines.iter().enumerate() {
        let fields = strict_fields("network", index + 1, line)?;
        match fields.first().copied() {
            Some("node") => {
                if saw_edge {
                    return Err(format!(
                        "network line {} declares a node after an edge",
                        index + 1
                    ));
                }
                parse_node_line(index + 1, &fields, &mut nodes, &mut zones)?;
            }
            Some("edge") => {
                saw_edge = true;
                parse_edge_line(
                    index + 1,
                    &fields,
                    &nodes,
                    &mut outgoing,
                    &mut edge_pairs,
                )?;
                edge_count = edge_count
                    .checked_add(1)
                    .ok_or_else(|| "edge count overflowed".to_owned())?;
                if edge_count > MAX_EDGES {
                    return Err(format!("network has more than {MAX_EDGES} edges"));
                }
            }
            Some(other) => {
                return Err(format!(
                    "network line {} has unknown record type {other:?}",
                    index + 1
                ));
            }
            None => return Err(format!("network line {} is empty", index + 1)),
        }
    }
    if nodes.len() < 2 || nodes.len() > MAX_NODES {
        return Err(format!("network must contain 2 through {MAX_NODES} nodes"));
    }
    if edge_count == 0 {
        return Err("network must contain at least one edge".to_owned());
    }
    let mut network = Network {
        nodes,
        outgoing,
        zones,
    };
    network.sort_edges();
    Ok(network)
}

fn parse_node_line(
    line_number: usize,
    fields: &[&str],
    nodes: &mut BTreeMap<String, Node>,
    zones: &mut BTreeSet<String>,
) -> Result<(), String> {
    if fields.len() != 4 {
        return Err(format!(
            "network node line {line_number} must contain exactly four fields"
        ));
    }
    let id = fields[1];
    let zone = fields[2];
    validate_id("node ID", id)?;
    validate_id("zone ID", zone)?;
    let capacity = parse_bounded_positive("node capacity", fields[3])?;
    if nodes.contains_key(id) {
        return Err(format!("duplicate node ID {id:?}"));
    }
    if nodes.len() >= MAX_NODES {
        return Err(format!("network has more than {MAX_NODES} nodes"));
    }
    nodes.insert(
        id.to_owned(),
        Node {
            zone: zone.to_owned(),
            capacity,
        },
    );
    zones.insert(zone.to_owned());
    Ok(())
}

fn parse_edge_line(
    line_number: usize,
    fields: &[&str],
    nodes: &BTreeMap<String, Node>,
    outgoing: &mut BTreeMap<String, Vec<Edge>>,
    edge_pairs: &mut BTreeSet<(String, String)>,
) -> Result<(), String> {
    if fields.len() != 5 {
        return Err(format!(
            "network edge line {line_number} must contain exactly five fields"
        ));
    }
    let from = fields[1];
    let to = fields[2];
    validate_id("edge source", from)?;
    validate_id("edge target", to)?;
    if from == to {
        return Err(format!("network edge line {line_number} is a self edge"));
    }
    if !nodes.contains_key(from) || !nodes.contains_key(to) {
        return Err(format!(
            "network edge line {line_number} names an undeclared endpoint"
        ));
    }
    let cost = parse_bounded_positive("edge cost", fields[3])?;
    let latency = parse_bounded_positive("edge latency", fields[4])?;
    let pair = (from.to_owned(), to.to_owned());
    if !edge_pairs.insert(pair) {
        return Err(format!("duplicate directed edge {from:?} to {to:?}"));
    }
    outgoing
        .entry(from.to_owned())
        .or_default()
        .push(Edge::new(to, cost, latency));
    Ok(())
}

fn parse_requests(text: &str, network: &Network) -> Result<Vec<Request>, String> {
    let lines = strict_lines("requests", text, true)?;
    if lines.len() > MAX_REQUESTS {
        return Err(format!("request set has more than {MAX_REQUESTS} lines"));
    }
    let mut requests = BTreeMap::new();
    for (index, line) in lines.iter().enumerate() {
        let fields = strict_fields("requests", index + 1, line)?;
        if fields.len() != 6 || fields[0] != "request" {
            return Err(format!(
                "request line {} must use the six-field request form",
                index + 1
            ));
        }
        let request = parse_request_line(index + 1, &fields, network)?;
        let id = request.id.clone();
        if requests.insert(id.clone(), request).is_some() {
            return Err(format!("duplicate request ID {id:?}"));
        }
    }
    Ok(requests.into_values().collect())
}

fn parse_request_line(
    line_number: usize,
    fields: &[&str],
    network: &Network,
) -> Result<Request, String> {
    let id = fields[1];
    let source = fields[2];
    let target = fields[3];
    validate_id("request ID", id)?;
    validate_id("request source", source)?;
    validate_id("request target", target)?;
    network.node(source).map_err(|_| {
        format!("request line {line_number} names undeclared source {source:?}")
    })?;
    network.node(target).map_err(|_| {
        format!("request line {line_number} names undeclared target {target:?}")
    })?;
    let minimum_capacity = parse_bounded_positive("minimum capacity", fields[4])?;
    let avoided_zone = if fields[5] == "-" {
        None
    } else {
        validate_id("avoided zone", fields[5])?;
        if !network.has_zone(fields[5]) {
            return Err(format!(
                "request line {line_number} names undeclared zone {:?}",
                fields[5]
            ));
        }
        Some(fields[5].to_owned())
    };
    Ok(Request {
        id: id.to_owned(),
        source: source.to_owned(),
        target: target.to_owned(),
        minimum_capacity,
        avoided_zone,
    })
}

fn strict_lines<'a>(name: &str, text: &'a str, allow_empty: bool) -> Result<Vec<&'a str>, String> {
    if text.len() > MAX_TEXT_BYTES {
        return Err(format!("{name} exceeds {MAX_TEXT_BYTES} bytes"));
    }
    if !text.is_ascii() {
        return Err(format!("{name} must be ASCII"));
    }
    if text.is_empty() {
        return if allow_empty {
            Ok(Vec::new())
        } else {
            Err(format!("{name} cannot be empty"))
        };
    }
    let body = text.strip_suffix('\n').unwrap_or(text);
    if body.is_empty() || body.ends_with('\n') {
        return Err(format!("{name} contains a blank line"));
    }
    let mut lines = Vec::new();
    for (index, line) in body.split('\n').enumerate() {
        validate_line(name, index + 1, line)?;
        lines.push(line);
    }
    Ok(lines)
}

fn validate_line(name: &str, line_number: usize, line: &str) -> Result<(), String> {
    if line.is_empty() {
        return Err(format!("{name} line {line_number} is blank"));
    }
    let bytes = line.as_bytes();
    if matches!(bytes.first(), Some(b' ' | b'\t'))
        || matches!(bytes.last(), Some(b' ' | b'\t'))
    {
        return Err(format!(
            "{name} line {line_number} has a leading or trailing separator"
        ));
    }
    if bytes
        .iter()
        .any(|byte| byte.is_ascii_control() && *byte != b'\t')
    {
        return Err(format!(
            "{name} line {line_number} contains invalid whitespace"
        ));
    }
    Ok(())
}

fn strict_fields<'a>(
    name: &str,
    line_number: usize,
    line: &'a str,
) -> Result<Vec<&'a str>, String> {
    let fields = line
        .split([' ', '\t'])
        .filter(|field| !field.is_empty())
        .collect::<Vec<_>>();
    if fields.is_empty() {
        return Err(format!("{name} line {line_number} contains no fields"));
    }
    Ok(fields)
}

fn validate_id(kind: &str, text: &str) -> Result<(), String> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_ID_BYTES {
        return Err(format!(
            "{kind} must contain 1 through {MAX_ID_BYTES} bytes"
        ));
    }
    if !matches!(bytes.first(), Some(b'a'..=b'z')) {
        return Err(format!("{kind} must start with a lowercase ASCII letter"));
    }
    if bytes.iter().skip(1).any(|byte| {
        !matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-')
    }) {
        return Err(format!("{kind} contains an invalid byte"));
    }
    Ok(())
}

fn parse_bounded_positive(kind: &str, text: &str) -> Result<u64, String> {
    let value = parse_strict_unsigned(kind, text)?;
    if value == 0 || value > MAX_NUMBER {
        return Err(format!("{kind} must be within 1..={MAX_NUMBER}"));
    }
    Ok(value)
}

fn parse_strict_unsigned(kind: &str, text: &str) -> Result<u64, String> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("{kind} must be strict unsigned decimal"));
    }
    if text.len() > 1 && text.starts_with('0') {
        return Err(format!("{kind} cannot contain a leading zero"));
    }
    text.parse::<u64>()
        .map_err(|_| format!("{kind} does not fit unsigned arithmetic"))
}

fn find_route(network: &Network, request: &Request) -> Result<Option<RouteScore>, String> {
    let avoided_zone = request.avoided_zone();
    let source = network.node(&request.source)?;
    let target = network.node(&request.target)?;
    if !source.eligible(request.minimum_capacity, avoided_zone)
        || !target.eligible(request.minimum_capacity, avoided_zone)
    {
        return Ok(None);
    }
    let start = RouteScore::start(&request.source);
    let mut best = BTreeMap::new();
    best.insert(request.source.clone(), start.clone());
    let mut frontier = BinaryHeap::new();
    frontier.push(Reverse((start, request.source.clone())));
    while let Some(Reverse((score, node_id))) = frontier.pop() {
        if best.get(&node_id) != Some(&score) {
            continue;
        }
        if node_id == request.target {
            return Ok(Some(score));
        }
        for edge in network.outgoing(&node_id) {
            let next_node = network.node(&edge.to)?;
            if !next_node.eligible(request.minimum_capacity, avoided_zone) {
                continue;
            }
            let candidate = score.extend(edge)?;
            let should_replace = best
                .get(&edge.to)
                .is_none_or(|current| candidate < *current);
            if should_replace {
                best.insert(edge.to.clone(), candidate.clone());
                frontier.push(Reverse((candidate, edge.to.clone())));
            }
        }
    }
    Ok(None)
}

fn solve(network: &Network, requests: &[Request]) -> Result<Vec<RouteResult>, String> {
    let mut results = Vec::with_capacity(requests.len());
    for request in requests {
        let result = match find_route(network, request)? {
            Some(score) => RouteResult::reachable(request, score),
            None => RouteResult::unreachable(request),
        };
        results.push(result);
    }
    Ok(results)
}

fn render(results: &[RouteResult]) -> Result<String, String> {
    let mut output = String::new();
    let mut reachable = 0_usize;
    let mut total_cost = 0_u64;
    let mut total_latency = 0_u64;
    let mut max_hops = 0_usize;
    for result in results {
        match &result.score {
            Some(score) => {
                reachable = reachable
                    .checked_add(1)
                    .ok_or_else(|| "reachable count overflowed".to_owned())?;
                total_cost = total_cost
                    .checked_add(score.cost)
                    .ok_or_else(|| "summary cost overflowed".to_owned())?;
                total_latency = total_latency
                    .checked_add(score.latency)
                    .ok_or_else(|| "summary latency overflowed".to_owned())?;
                max_hops = max_hops.max(score.hops);
                writeln!(
                    output,
                    "route {} status=ok cost={} latency={} hops={} path={}",
                    result.request_id,
                    score.cost,
                    score.latency,
                    score.hops,
                    score.path.join(",")
                )
                .map_err(|_| "failed to render reachable route".to_owned())?;
            }
            None => {
                writeln!(
                    output,
                    "route {} status=unreachable",
                    result.request_id
                )
                .map_err(|_| "failed to render unreachable route".to_owned())?;
            }
        }
    }
    let unreachable = results
        .len()
        .checked_sub(reachable)
        .ok_or_else(|| "unreachable count underflowed".to_owned())?;
    writeln!(
        output,
        "summary requests={} reachable={} unreachable={} total_cost={} total_latency={} max_hops={}",
        results.len(),
        reachable,
        unreachable,
        total_cost,
        total_latency,
        max_hops
    )
    .map_err(|_| "failed to render summary".to_owned())?;
    Ok(output)
}

pub fn plan(network: &str, requests: &str) -> Result<String, String> {
    let network = parse_network(network)?;
    let requests = parse_requests(requests, &network)?;
    let results = solve(&network, &requests)?;
    render(&results)
}

fn run_cli() -> Result<(), String> {
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    if arguments.len() != 2 {
        return Err("usage: route-ledger <network> <requests>".to_owned());
    }
    let result = plan(&arguments[0], &arguments[1])?;
    print!("{result}");
    Ok(())
}

fn main() {
    if let Err(error) = run_cli() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
