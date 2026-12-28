use std::sync::atomic::{AtomicUsize, Ordering};

static TEST_COUNT: AtomicUsize = AtomicUsize::new(0);

fn packet(
    proto: &str,
    src: &str,
    dst: &str,
    sport: u16,
    dport: u16,
    len: u16,
    flags: &str,
) -> String {
    format!("proto={proto} src={src} dst={dst} sport={sport} dport={dport} len={len} flags={flags}")
}

fn expect(rule: &str, packet: &str, expected: bool) {
    TEST_COUNT.fetch_add(1, Ordering::Relaxed);
    match candidate::evaluate(rule, packet) {
        Ok(actual) => assert_eq!(actual, expected, "rule={rule:?} packet={packet:?}"),
        Err(error) => panic!("valid input failed: rule={rule:?} packet={packet:?}: {error}"),
    }
}

fn expect_error(rule: &str, packet: &str) {
    TEST_COUNT.fetch_add(1, Ordering::Relaxed);
    match candidate::evaluate(rule, packet) {
        Ok(value) => panic!("invalid input returned {value}: rule={rule:?} packet={packet:?}"),
        Err(error) => assert!(!error.trim().is_empty(), "error must be informative"),
    }
}

fn main() {
    let tcp = packet(
        "tcp",
        "192.0.2.1",
        "198.51.100.8",
        51_515,
        443,
        60,
        "syn,ack",
    );
    let udp = packet("udp", "10.1.2.3", "10.9.8.7", 53, 53_000, 512, "none");
    let icmp = packet("icmp", "0.0.0.0", "255.255.255.255", 0, 0, 84, "none");

    expect("proto==tcp", &tcp, true);
    expect("proto == udp", &tcp, false);
    expect("proto==udp", &udp, true);
    expect("proto==icmp", &icmp, true);
    expect("src==192.0.2.1", &tcp, true);
    expect("dst==192.0.2.1", &tcp, false);
    expect("src in 192.0.2.99/24", &tcp, true);
    expect("src in 0.0.0.0/0", &tcp, true);
    expect("src in 192.0.2.1/32", &tcp, true);
    expect("src in 192.0.2.0/31", &tcp, true);
    expect("src in 192.0.2.2/31", &tcp, false);
    expect("dst in 198.51.100.0/25", &tcp, true);
    expect("dst in 198.51.100.128/25", &tcp, false);

    expect("sport==51515", &tcp, true);
    expect("sport!=51515", &tcp, false);
    expect("sport<51516", &tcp, true);
    expect("sport<=51515", &tcp, true);
    expect("sport>51514", &tcp, true);
    expect("sport>=51515", &tcp, true);
    expect("dport==443", &tcp, true);
    expect("len==60", &tcp, true);
    expect("len<60", &tcp, false);
    expect("len>=60", &tcp, true);
    expect("flags has syn", &tcp, true);
    expect("flags has ack", &tcp, true);
    expect("flags has rst", &tcp, false);
    expect("flags has fin", &udp, false);

    expect("not proto==udp", &tcp, true);
    expect("not not proto==tcp", &tcp, true);
    expect("proto==tcp and dport==443", &tcp, true);
    expect("proto==tcp and dport==80", &tcp, false);
    expect("proto==udp or proto==icmp and len<100", &icmp, true);
    expect("proto==udp or proto==icmp and len<80", &icmp, false);
    expect("(proto==udp or proto==icmp) and len<100", &icmp, true);
    expect("not (proto==tcp or dport==443)", &tcp, false);
    expect(
        "src in 192.0.2.0/24 and (dport==443 or dport==8443) and not flags has rst",
        &tcp,
        true,
    );
    expect("\tproto==tcp\tand\tlen>=60\t", &tcp, true);

    let reordered =
        "flags=urg,psh,fin,rst,ack,syn len=65535 dport=65535 sport=0 dst=0.0.0.0 src=255.255.255.255 proto=tcp";
    expect("sport==0 and dport==65535 and len==65535", reordered, true);
    expect(
        "flags has urg and flags has psh and flags has fin",
        reordered,
        true,
    );
    expect("src==255.255.255.255 and dst==0.0.0.0", reordered, true);

    for rule in [
        "",
        "   ",
        "PROTO==tcp",
        "proto= tcp",
        "proto==TCP",
        "proto==sctp",
        "source==192.0.2.1",
        "src=192.0.2.1",
        "src in 192.0.2.1",
        "src in 192.0.2.1/33",
        "src in 192.0.2.1/-1",
        "src in 192.0.2.1/24x",
        "src==192.0.2.01",
        "src==256.0.0.1",
        "src==1.2.3",
        "sport==65536",
        "sport==-1",
        "sport==01",
        "len>65536",
        "flags has none",
        "flags has SYN",
        "flags contains syn",
        "proto==tcp trailing",
        "proto==tcp and",
        "or proto==tcp",
        "not",
        "()",
        "(proto==tcp",
        "proto==tcp)",
        "proto==tcp && dport==443",
        "proto==tcp\n",
    ] {
        expect_error(rule, &tcp);
    }

    for bad_packet in [
        "",
        "proto=tcp",
        "proto=tcp src=192.0.2.1 dst=198.51.100.8 sport=1 dport=2 len=3",
        "proto=tcp src=192.0.2.1 dst=198.51.100.8 sport=1 dport=2 len=3 flags=none extra=x",
        "proto=tcp proto=udp src=192.0.2.1 dst=198.51.100.8 sport=1 dport=2 len=3 flags=none",
        "proto=sctp src=192.0.2.1 dst=198.51.100.8 sport=1 dport=2 len=3 flags=none",
        "proto=tcp src=192.0.2.01 dst=198.51.100.8 sport=1 dport=2 len=3 flags=none",
        "proto=tcp src=192.0.2.1 dst=198.51.100.8 sport=65536 dport=2 len=3 flags=none",
        "proto=tcp src=192.0.2.1 dst=198.51.100.8 sport=-1 dport=2 len=3 flags=none",
        "proto=tcp src=192.0.2.1 dst=198.51.100.8 sport=1 dport=2 len=65536 flags=none",
        "proto=tcp src=192.0.2.1 dst=198.51.100.8 sport=1 dport=2 len=3 flags=",
        "proto=tcp src=192.0.2.1 dst=198.51.100.8 sport=1 dport=2 len=3 flags=none,ack",
        "proto=tcp src=192.0.2.1 dst=198.51.100.8 sport=1 dport=2 len=3 flags=syn,syn",
        "proto=tcp src=192.0.2.1 dst=198.51.100.8 sport=1 dport=2 len=3 flags=,syn",
        "proto=tcp src=192.0.2.1 dst=198.51.100.8 sport=1 dport=2 len=3 flags=syn,",
        "proto=tcp\nsrc=192.0.2.1 dst=198.51.100.8 sport=1 dport=2 len=3 flags=none",
    ] {
        expect_error("proto==tcp", bad_packet);
    }

    expect_error(&"x".repeat(4_097), &tcp);
    expect_error("proto==tcp", &"x".repeat(2_049));

    let count = TEST_COUNT.load(Ordering::Relaxed);
    assert_eq!(count, 89, "hidden test inventory changed");
    println!("aegis-rule: {count} tests passed");
}
