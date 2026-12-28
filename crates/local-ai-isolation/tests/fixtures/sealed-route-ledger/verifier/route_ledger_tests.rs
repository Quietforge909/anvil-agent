use std::sync::atomic::{AtomicUsize, Ordering};

static TEST_COUNT: AtomicUsize = AtomicUsize::new(0);
const EXPECTED_TEST_COUNT: usize = 90;

fn expect_ok(network: &str, requests: &str, expected: &str) {
    TEST_COUNT.fetch_add(1, Ordering::Relaxed);
    match candidate::plan(network, requests) {
        Ok(actual) => assert_eq!(actual, expected, "network={network:?} requests={requests:?}"),
        Err(error) => {
            panic!("valid input failed: network={network:?} requests={requests:?}: {error}")
        }
    }
}

fn expect_error(network: &str, requests: &str) {
    TEST_COUNT.fetch_add(1, Ordering::Relaxed);
    match candidate::plan(network, requests) {
        Ok(value) => {
            panic!("invalid input returned {value:?}: network={network:?} requests={requests:?}")
        }
        Err(error) => assert!(!error.trim().is_empty(), "error must be informative"),
    }
}

fn expect_same(network_left: &str, network_right: &str, requests: &str) {
    TEST_COUNT.fetch_add(1, Ordering::Relaxed);
    let left = candidate::plan(network_left, requests).expect("left ordering is valid");
    let right = candidate::plan(network_right, requests).expect("right ordering is valid");
    assert_eq!(left, right, "declaration order changed canonical result");
}

fn main() {
    expect_ok(
        "node a red 1\nnode b blue 1\nedge a b 1 1",
        "",
        "summary requests=0 reachable=0 unreachable=0 total_cost=0 total_latency=0 max_hops=0\n",
    );
    expect_ok(
        "node a red 5\nnode b blue 5\nedge a b 4 7",
        "request direct a b 5 -\nrequest blocked a b 6 -",
        concat!(
            "route blocked status=unreachable\n",
            "route direct status=ok cost=4 latency=7 hops=1 path=a,b\n",
            "summary requests=2 reachable=1 unreachable=1 total_cost=4 total_latency=7 max_hops=1\n",
        ),
    );
    expect_ok(
        "node a z0 9\nnode b z1 9\nnode c z2 9\nedge a c 9 1\nedge a b 2 4\nedge b c 3 5",
        "request r a c 1 -",
        concat!(
            "route r status=ok cost=5 latency=9 hops=2 path=a,b,c\n",
            "summary requests=1 reachable=1 unreachable=0 total_cost=5 total_latency=9 max_hops=2\n",
        ),
    );
    expect_ok(
        "node a z0 9\nnode b z1 9\nnode c z2 9\nedge a c 3 100\nedge a b 2 1\nedge b c 2 1",
        "request cost_first a c 1 -",
        concat!(
            "route cost_first status=ok cost=3 latency=100 hops=1 path=a,c\n",
            "summary requests=1 reachable=1 unreachable=0 total_cost=3 total_latency=100 max_hops=1\n",
        ),
    );
    expect_ok(
        "node a z0 9\nnode b z1 9\nnode c z1 9\nnode d z2 9\nedge a b 2 5\nedge b d 2 5\nedge a c 2 3\nedge c d 2 5",
        "request latency a d 1 -",
        concat!(
            "route latency status=ok cost=4 latency=8 hops=2 path=a,c,d\n",
            "summary requests=1 reachable=1 unreachable=0 total_cost=4 total_latency=8 max_hops=2\n",
        ),
    );
    expect_ok(
        "node a z0 9\nnode b z1 9\nnode c z1 9\nnode d z2 9\nedge a d 4 8\nedge a b 1 2\nedge b c 1 2\nedge c d 2 4",
        "request hops a d 1 -",
        concat!(
            "route hops status=ok cost=4 latency=8 hops=1 path=a,d\n",
            "summary requests=1 reachable=1 unreachable=0 total_cost=4 total_latency=8 max_hops=1\n",
        ),
    );
    expect_ok(
        "node a z0 9\nnode b z1 9\nnode c z1 9\nnode d z2 9\nedge a c 2 4\nedge c d 2 6\nedge a b 2 5\nedge b d 2 5",
        "request lexical a d 1 -",
        concat!(
            "route lexical status=ok cost=4 latency=10 hops=2 path=a,b,d\n",
            "summary requests=1 reachable=1 unreachable=0 total_cost=4 total_latency=10 max_hops=2\n",
        ),
    );
    expect_ok(
        "node a z0 10\nnode b low 4\nnode c high 8\nnode d z2 10\nedge a b 1 1\nedge b d 1 1\nedge a c 3 3\nedge c d 3 3",
        "request capacity a d 5 -",
        concat!(
            "route capacity status=ok cost=6 latency=6 hops=2 path=a,c,d\n",
            "summary requests=1 reachable=1 unreachable=0 total_cost=6 total_latency=6 max_hops=2\n",
        ),
    );
    expect_ok(
        "node a z0 10\nnode b avoid 10\nnode c keep 10\nnode d z2 10\nedge a b 1 1\nedge b d 1 1\nedge a c 3 3\nedge c d 3 3",
        "request avoid_mid a d 1 avoid\nrequest avoid_source a d 1 z0",
        concat!(
            "route avoid_mid status=ok cost=6 latency=6 hops=2 path=a,c,d\n",
            "route avoid_source status=unreachable\n",
            "summary requests=2 reachable=1 unreachable=1 total_cost=6 total_latency=6 max_hops=2\n",
        ),
    );
    expect_ok(
        "node a z0 7\nnode b z1 7\nedge a b 1 1",
        "request same a a 7 -\nrequest same_blocked a a 8 -",
        concat!(
            "route same status=ok cost=0 latency=0 hops=0 path=a\n",
            "route same_blocked status=unreachable\n",
            "summary requests=2 reachable=1 unreachable=1 total_cost=0 total_latency=0 max_hops=0\n",
        ),
    );
    expect_ok(
        "node a z0 5\nnode b z1 5\nedge a b 1 1",
        "request reverse b a 1 -",
        concat!(
            "route reverse status=unreachable\n",
            "summary requests=1 reachable=0 unreachable=1 total_cost=0 total_latency=0 max_hops=0\n",
        ),
    );
    expect_ok(
        "node\ta\tz0\t1000000\nnode\tb\tz1\t1000000\nedge\ta\tb\t1000000\t1000000\n",
        "request\tlimit\ta\tb\t1000000\t-\n",
        concat!(
            "route limit status=ok cost=1000000 latency=1000000 hops=1 path=a,b\n",
            "summary requests=1 reachable=1 unreachable=0 total_cost=1000000 total_latency=1000000 max_hops=1\n",
        ),
    );
    expect_ok(
        "node a z0 9\nnode b z1 9\nnode c z2 9\nedge a b 2 3\nedge b c 4 5\nedge a c 10 1",
        "request zed a c 1 -\nrequest alpha a b 1 -",
        concat!(
            "route alpha status=ok cost=2 latency=3 hops=1 path=a,b\n",
            "route zed status=ok cost=6 latency=8 hops=2 path=a,b,c\n",
            "summary requests=2 reachable=2 unreachable=0 total_cost=8 total_latency=11 max_hops=2\n",
        ),
    );
    expect_same(
        "node a z0 9\nnode b z1 9\nnode c z2 9\nedge a b 2 3\nedge b c 4 5\nedge a c 10 1",
        "node c z2 9\nnode a z0 9\nnode b z1 9\nedge b c 4 5\nedge a c 10 1\nedge a b 2 3",
        "request zed a c 1 -\nrequest alpha a b 1 -",
    );
    expect_same(
        "node a z0 9\nnode b z1 9\nnode c z1 9\nnode d z2 9\nedge a b 2 5\nedge b d 2 5\nedge a c 2 4\nedge c d 2 6",
        "node d z2 9\nnode c z1 9\nnode b z1 9\nnode a z0 9\nedge c d 2 6\nedge a c 2 4\nedge b d 2 5\nedge a b 2 5",
        "request tie a d 1 -",
    );

    let invalid_networks = [
        "",
        "\n",
        " ",
        "\t",
        "node a z0 1",
        "edge a b 1 1",
        "node a z0 1\nnode b z1 1",
        "node a z0 1\nnode b z1 1\nedge a b 1 1\n\n",
        " node a z0 1\nnode b z1 1\nedge a b 1 1",
        "node a z0 1 \nnode b z1 1\nedge a b 1 1",
        "node a z0 1\r\nnode b z1 1\nedge a b 1 1",
        "node 1a z0 1\nnode b z1 1\nedge 1a b 1 1",
        "node A z0 1\nnode b z1 1\nedge A b 1 1",
        "node a Z0 1\nnode b z1 1\nedge a b 1 1",
        "node a z.0 1\nnode b z1 1\nedge a b 1 1",
        "node aaaaaaaaaaaaaaaaaaaaaaaaa z0 1\nnode b z1 1\nedge aaaaaaaaaaaaaaaaaaaaaaaaa b 1 1",
        "node a z0 0\nnode b z1 1\nedge a b 1 1",
        "node a z0 01\nnode b z1 1\nedge a b 1 1",
        "node a z0 +1\nnode b z1 1\nedge a b 1 1",
        "node a z0 1000001\nnode b z1 1\nedge a b 1 1",
        "node a z0 1\nnode a z1 1\nedge a a 1 1",
        "node a z0 1\nnode b z1 1\nnode a z2 1\nedge a b 1 1",
        "node a z0 1 extra\nnode b z1 1\nedge a b 1 1",
        "node a z0\nnode b z1 1\nedge a b 1 1",
        "node a z0 1\nnode b z1 1\nlink a b 1 1",
        "node a z0 1\nnode b z1 1\nedge a b 1",
        "node a z0 1\nnode b z1 1\nedge a b 1 1 extra",
        "node a z0 1\nnode b z1 1\nedge a a 1 1",
        "node a z0 1\nnode b z1 1\nedge a c 1 1",
        "node a z0 1\nnode b z1 1\nedge c b 1 1",
        "node a z0 1\nnode b z1 1\nedge a b 0 1",
        "node a z0 1\nnode b z1 1\nedge a b 01 1",
        "node a z0 1\nnode b z1 1\nedge a b +1 1",
        "node a z0 1\nnode b z1 1\nedge a b 1000001 1",
        "node a z0 1\nnode b z1 1\nedge a b 1 0",
        "node a z0 1\nnode b z1 1\nedge a b 1 01",
        "node a z0 1\nnode b z1 1\nedge a b 1 1000001",
        "node a z0 1\nnode b z1 1\nedge a b 1 1\nedge a b 2 2",
        "node a z0 1\nnode b z1 1\nedge a b 1 1\nnode c z2 1",
        "node café z0 1\nnode b z1 1\nedge café b 1 1",
    ];
    for network in invalid_networks {
        expect_error(network, "");
    }

    let basic_network =
        "node a z0 5\nnode b z1 5\nnode c z2 5\nedge a b 1 2\nedge b c 3 4";
    let invalid_requests = [
        "\n",
        " ",
        "\t",
        " request r a b 1 -",
        "request r a b 1 - ",
        "request r a b 1 -\n\n",
        "request r a b 1 -\r",
        "route r a b 1 -",
        "request r a b 1",
        "request r a b 1 - extra",
        "request 1r a b 1 -",
        "request R a b 1 -",
        "request r A b 1 -",
        "request r a B 1 -",
        "request r missing b 1 -",
        "request r a missing 1 -",
        "request r a b 0 -",
        "request r a b 01 -",
        "request r a b +1 -",
        "request r a b -1 -",
        "request r a b 1000001 -",
        "request r a b 1 unknown",
        "request r a b 1 Z0",
        "request r a b 1 z.0",
        "request r a b 1 --",
        "request r a b 1 -\nrequest r b c 1 -",
        "request aaaaaaaaaaaaaaaaaaaaaaaaa a b 1 -",
        "request r a b 1 café",
        "request r\ta\tb\t1\t-\n\n",
        "request r a b 18446744073709551616 -",
        "request r a b 1 z0\nrequest s b c 1 absent",
        "request r a b 1 _bad",
        "request r a b 1 z0\t",
        "request r a b 1 -\n request s b c 1 -",
        "request r a b 1 -\nrequest s b c 1 -\r",
    ];
    for requests in invalid_requests {
        expect_error(basic_network, requests);
    }

    let count = TEST_COUNT.load(Ordering::Relaxed);
    assert_eq!(count, EXPECTED_TEST_COUNT, "hidden test count drifted");
    println!("route-ledger: {count} tests passed");
}
