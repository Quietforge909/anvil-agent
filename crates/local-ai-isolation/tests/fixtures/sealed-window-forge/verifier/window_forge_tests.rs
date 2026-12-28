use std::sync::atomic::{AtomicUsize, Ordering};

static TEST_COUNT: AtomicUsize = AtomicUsize::new(0);
const EXPECTED_TEST_COUNT: usize = 98;

fn expect_ok(schema: &str, samples: &str, expected: &str) {
    TEST_COUNT.fetch_add(1, Ordering::Relaxed);
    match candidate::aggregate(schema, samples) {
        Ok(actual) => assert_eq!(actual, expected, "schema={schema:?} samples={samples:?}"),
        Err(error) => panic!("valid input failed: schema={schema:?} samples={samples:?}: {error}"),
    }
}

fn expect_error(schema: &str, samples: &str) {
    TEST_COUNT.fetch_add(1, Ordering::Relaxed);
    match candidate::aggregate(schema, samples) {
        Ok(value) => panic!("invalid input returned {value:?}: schema={schema:?} samples={samples:?}"),
        Err(error) => assert!(!error.trim().is_empty(), "error must be informative"),
    }
}

fn expect_same(schema: &str, left: &str, right: &str) {
    TEST_COUNT.fetch_add(1, Ordering::Relaxed);
    let left = candidate::aggregate(schema, left).expect("left ordering must be valid");
    let right = candidate::aggregate(schema, right).expect("right ordering must be valid");
    assert_eq!(left, right, "sample order changed canonical output");
}

fn main() {
    expect_ok(
        "grid 0 10 1\nsensor temp -100 100 2 required",
        "",
        concat!(
            "window 0 range=0..10 status=partial score=-\n",
            "sensor temp value=- good=0 estimated=0 bad=0\n",
            "summary windows=1 complete=0 partial=1 usable_samples=0 bad_samples=0 empty_windows=1\n",
        ),
    );
    expect_ok(
        "grid 0 10 2\nsensor temp -100 100 2 required",
        "sample temp 0 10 good\nsample temp 5 4 estimated\nsample temp 10 8 bad",
        concat!(
            "window 0 range=0..10 status=complete score=8\n",
            "sensor temp value=8 good=1 estimated=1 bad=0\n",
            "window 1 range=10..20 status=partial score=-\n",
            "sensor temp value=- good=0 estimated=0 bad=1\n",
            "summary windows=2 complete=1 partial=1 usable_samples=2 bad_samples=1 empty_windows=1\n",
        ),
    );
    expect_ok(
        "grid 100 5 1\nsensor beta -10 10 3 optional\nsensor alpha -10 10 1 required",
        "sample beta 102 6 good\nsample alpha 100 2 good",
        concat!(
            "window 0 range=100..105 status=complete score=5\n",
            "sensor alpha value=2 good=1 estimated=0 bad=0\n",
            "sensor beta value=6 good=1 estimated=0 bad=0\n",
            "summary windows=1 complete=1 partial=0 usable_samples=2 bad_samples=0 empty_windows=0\n",
        ),
    );
    expect_ok(
        "grid 0 10 1\nsensor signed -10 10 1 required",
        "sample signed 1 -5 good\nsample signed 2 -4 estimated",
        concat!(
            "window 0 range=0..10 status=complete score=-4\n",
            "sensor signed value=-4 good=1 estimated=1 bad=0\n",
            "summary windows=1 complete=1 partial=0 usable_samples=2 bad_samples=0 empty_windows=0\n",
        ),
    );
    expect_ok(
        "grid 10 5 3\nsensor edge 0 100 1 required",
        "sample edge 10 10 good\nsample edge 14 14 good\nsample edge 15 15 good\nsample edge 24 24 good",
        concat!(
            "window 0 range=10..15 status=complete score=12\n",
            "sensor edge value=12 good=2 estimated=0 bad=0\n",
            "window 1 range=15..20 status=complete score=15\n",
            "sensor edge value=15 good=1 estimated=0 bad=0\n",
            "window 2 range=20..25 status=complete score=24\n",
            "sensor edge value=24 good=1 estimated=0 bad=0\n",
            "summary windows=3 complete=3 partial=0 usable_samples=4 bad_samples=0 empty_windows=0\n",
        ),
    );
    expect_ok(
        "grid 0 1 1\nsensor bad_only -1 1 1 required",
        "sample bad_only 0 1 bad",
        concat!(
            "window 0 range=0..1 status=partial score=-\n",
            "sensor bad_only value=- good=0 estimated=0 bad=1\n",
            "summary windows=1 complete=0 partial=1 usable_samples=0 bad_samples=1 empty_windows=1\n",
        ),
    );
    expect_ok(
        "grid 0 2 1\nsensor required_sensor 0 9 1 required\nsensor optional_sensor 0 9 9 optional",
        "sample required_sensor 0 3 estimated",
        concat!(
            "window 0 range=0..2 status=complete score=3\n",
            "sensor optional_sensor value=- good=0 estimated=0 bad=0\n",
            "sensor required_sensor value=3 good=0 estimated=1 bad=0\n",
            "summary windows=1 complete=1 partial=0 usable_samples=1 bad_samples=0 empty_windows=0\n",
        ),
    );
    expect_ok(
        "grid 0 2 1\nsensor req 0 10 1 required\nsensor opt 0 10 3 optional",
        "sample req 0 2 good\nsample opt 1 10 estimated",
        concat!(
            "window 0 range=0..2 status=complete score=8\n",
            "sensor opt value=10 good=0 estimated=1 bad=0\n",
            "sensor req value=2 good=1 estimated=0 bad=0\n",
            "summary windows=1 complete=1 partial=0 usable_samples=2 bad_samples=0 empty_windows=0\n",
        ),
    );
    expect_ok(
        "grid 0 3 1\nsensor a 0 10 1 required\nsensor b 0 10 1 required",
        "sample a 0 7 good",
        concat!(
            "window 0 range=0..3 status=partial score=7\n",
            "sensor a value=7 good=1 estimated=0 bad=0\n",
            "sensor b value=- good=0 estimated=0 bad=0\n",
            "summary windows=1 complete=0 partial=1 usable_samples=1 bad_samples=0 empty_windows=0\n",
        ),
    );
    expect_ok(
        "grid 0 9 1\nsensor a -100 100 2 required\nsensor b -100 100 5 optional",
        "sample a 0 8 good\nsample a 1 2 estimated\nsample b 2 -4 good\nsample b 3 -1 estimated\nsample b 4 90 bad",
        concat!(
            "window 0 range=0..9 status=complete score=0\n",
            "sensor a value=6 good=1 estimated=1 bad=0\n",
            "sensor b value=-3 good=1 estimated=1 bad=1\n",
            "summary windows=1 complete=1 partial=0 usable_samples=4 bad_samples=1 empty_windows=0\n",
        ),
    );
    expect_ok(
        "grid\t0\t10\t1\nsensor\talpha_1\t-5\t5\t1\trequired",
        "sample\talpha_1\t0\t0\testimated\n",
        concat!(
            "window 0 range=0..10 status=complete score=0\n",
            "sensor alpha_1 value=0 good=0 estimated=1 bad=0\n",
            "summary windows=1 complete=1 partial=0 usable_samples=1 bad_samples=0 empty_windows=0\n",
        ),
    );
    expect_ok(
        "grid  0\t10  1\nsensor  alpha  -5\t5  1\trequired\n",
        "sample  alpha\t9  -5\tgood\n",
        concat!(
            "window 0 range=0..10 status=complete score=-5\n",
            "sensor alpha value=-5 good=1 estimated=0 bad=0\n",
            "summary windows=1 complete=1 partial=0 usable_samples=1 bad_samples=0 empty_windows=0\n",
        ),
    );
    expect_ok(
        "grid 999999999999 1 1\nsensor z-9 -1000000 1000000 100 required",
        "sample z-9 999999999999 1000000 good",
        concat!(
            "window 0 range=999999999999..1000000000000 status=complete score=1000000\n",
            "sensor z-9 value=1000000 good=1 estimated=0 bad=0\n",
            "summary windows=1 complete=1 partial=0 usable_samples=1 bad_samples=0 empty_windows=0\n",
        ),
    );
    expect_ok(
        "grid 0 4 1\nsensor zero 0 0 1 required",
        "sample zero 0 0 good\nsample zero 1 0 estimated\nsample zero 2 0 bad",
        concat!(
            "window 0 range=0..4 status=complete score=0\n",
            "sensor zero value=0 good=1 estimated=1 bad=1\n",
            "summary windows=1 complete=1 partial=0 usable_samples=2 bad_samples=1 empty_windows=0\n",
        ),
    );
    expect_same(
        "grid 0 10 1\nsensor beta -10 10 1 optional\nsensor alpha -10 10 2 required",
        "sample beta 3 4 estimated\nsample alpha 2 -2 good\nsample alpha 1 8 estimated",
        "sample alpha 1 8 estimated\nsample alpha 2 -2 good\nsample beta 3 4 estimated",
    );

    let invalid_schemas = [
        "",
        " ",
        "\n",
        "\t",
        "grid 0 1 1",
        "sensor a 0 1 1 required",
        "grit 0 1 1\nsensor a 0 1 1 required",
        "grid 0 1\nsensor a 0 1 1 required",
        "grid 0 1 1 extra\nsensor a 0 1 1 required",
        "grid 0 1 1\ngrid 0 1 1\nsensor a 0 1 1 required",
        "grid 0 1 1\nsensor a 0 1 1 optional",
        "grid 0 1 1\nsensor a 0 1 1 required\nsensor a 0 1 1 optional",
        "grid 0 1 1\nsensor A 0 1 1 required",
        "grid 0 1 1\nsensor 1a 0 1 1 required",
        "grid 0 1 1\nsensor a.b 0 1 1 required",
        "grid 0 1 1\nsensor aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 0 1 1 required",
        "grid 0 1 1\nsensor a 0 1 1 REQUIRED",
        "grid 0 1 1\nsensor a 0 1 1 maybe",
        "grid 0 1 1\nsensor a 0 1 required",
        "grid 0 1 1\nsensor a 0 1 1 required extra",
        "grid 00 1 1\nsensor a 0 1 1 required",
        "grid +0 1 1\nsensor a 0 1 1 required",
        "grid -1 1 1\nsensor a 0 1 1 required",
        "grid 0 0 1\nsensor a 0 1 1 required",
        "grid 0 01 1\nsensor a 0 1 1 required",
        "grid 0 1000000001 1\nsensor a 0 1 1 required",
        "grid 0 1 0\nsensor a 0 1 1 required",
        "grid 0 1 1025\nsensor a 0 1 1 required",
        "grid 1000000000000 1 1\nsensor a 0 1 1 required",
        "grid 1000000000001 1 1\nsensor a 0 1 1 required",
        "grid 999999999999 2 1\nsensor a 0 1 1 required",
        "grid 0 1 1\nsensor a -0 1 1 required",
        "grid 0 1 1\nsensor a +0 1 1 required",
        "grid 0 1 1\nsensor a 00 1 1 required",
        "grid 0 1 1\nsensor a -1000001 1 1 required",
        "grid 0 1 1\nsensor a 0 1000001 1 required",
        "grid 0 1 1\nsensor a 2 1 1 required",
        "grid 0 1 1\nsensor a 0 1 0 required",
        "grid 0 1 1\nsensor a 0 1 101 required",
        " grid 0 1 1\nsensor a 0 1 1 required",
        "grid 0 1 1 \nsensor a 0 1 1 required",
        "grid 0 1 1\n sensor a 0 1 1 required",
        "grid 0 1 1\nsensor a 0 1 1 required ",
        "grid 0 1 1\n\nsensor a 0 1 1 required",
        "grid 0 1 1\r\nsensor a 0 1 1 required",
        "grid 0 1 1\nsensor café 0 1 1 required",
    ];
    for schema in invalid_schemas {
        expect_error(schema, "");
    }

    let basic_schema = "grid 10 5 2\nsensor alpha -10 10 1 required\nsensor beta 0 100 2 optional";
    let invalid_samples = [
        "\n",
        " ",
        "\t",
        " sample alpha 10 0 good",
        "sample alpha 10 0 good ",
        "sample alpha 10 0 good\n\n",
        "sample alpha 10 0 good\r",
        "point alpha 10 0 good",
        "sample alpha 10 0",
        "sample alpha 10 0 good extra",
        "sample missing 10 0 good",
        "sample Alpha 10 0 good",
        "sample 1alpha 10 0 good",
        "sample alpha 09 0 good",
        "sample alpha +10 0 good",
        "sample alpha -10 0 good",
        "sample alpha 9 0 good",
        "sample alpha 20 0 good",
        "sample alpha 010 0 good",
        "sample alpha 10 -0 good",
        "sample alpha 10 +0 good",
        "sample alpha 10 00 good",
        "sample alpha 10 -11 good",
        "sample alpha 10 11 good",
        "sample beta 10 -1 good",
        "sample beta 10 101 good",
        "sample alpha 10 0 GOOD",
        "sample alpha 10 0 unknown",
        "sample alpha 10 0 good\nsample alpha 10 1 bad",
        "sample beta 11 20 bad\nsample beta 11 20 bad",
        "sample alpha 10 0 good\n\nsample beta 11 1 estimated",
        "sample alpha 10 0 good\npoint beta 11 1 estimated",
        "sample café 10 0 good",
    ];
    for samples in invalid_samples {
        expect_error(basic_schema, samples);
    }

    expect_error(&"x".repeat(65_537), "");
    expect_error(basic_schema, &"x".repeat(65_537));

    let mut too_many_sensors = String::from("grid 0 1 1\n");
    for index in 0..65 {
        let requirement = if index == 0 { "required" } else { "optional" };
        too_many_sensors.push_str(&format!(
            "sensor s{index} 0 1 1 {requirement}\n"
        ));
    }
    expect_error(&too_many_sensors, "");

    let mut too_many_samples = String::new();
    let large_schema = "grid 0 5000 1\nsensor alpha 0 1 1 required";
    for timestamp in 0..4097 {
        too_many_samples.push_str(&format!("sample alpha {timestamp} 0 good\n"));
    }
    expect_error(large_schema, &too_many_samples);

    let count = TEST_COUNT.load(Ordering::Relaxed);
    assert_eq!(count, EXPECTED_TEST_COUNT, "hidden test inventory changed");
    println!("window-forge: {count} tests passed");
}
