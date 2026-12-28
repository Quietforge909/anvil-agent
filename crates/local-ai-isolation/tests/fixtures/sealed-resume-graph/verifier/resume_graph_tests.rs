use std::sync::atomic::{AtomicUsize, Ordering};

static TEST_COUNT: AtomicUsize = AtomicUsize::new(0);
const EXPECTED_TEST_COUNT: usize = 78;

fn expect_ok(plan: &str, events: &str, slots: usize, expected: &str) {
    TEST_COUNT.fetch_add(1, Ordering::Relaxed);
    match candidate::reconcile(plan, events, slots) {
        Ok(actual) => assert_eq!(actual, expected, "plan={plan:?} events={events:?}"),
        Err(error) => panic!("valid input failed: plan={plan:?} events={events:?}: {error}"),
    }
}

fn expect_error(plan: &str, events: &str, slots: usize) {
    TEST_COUNT.fetch_add(1, Ordering::Relaxed);
    match candidate::reconcile(plan, events, slots) {
        Ok(value) => panic!(
            "invalid input returned {value:?}: plan={plan:?} events={events:?} slots={slots}"
        ),
        Err(error) => assert!(!error.trim().is_empty(), "error must be informative"),
    }
}

fn main() {
    expect_ok(
        "task build 5 2 -",
        "",
        1,
        concat!(
            "task build ready 0\n",
            "dispatch build\n",
            "summary tasks=1 finished=0 running=0 ready=1 retryable=0 pending=0 exhausted=0 cancelled=0 blocked=0\n",
        ),
    );
    expect_ok(
        "task zed 4 1 -\ntask alpha 4 1 -\ntask urgent 9 1 -",
        "",
        2,
        concat!(
            "task alpha ready 0\n",
            "task urgent ready 0\n",
            "task zed ready 0\n",
            "dispatch urgent,alpha\n",
            "summary tasks=3 finished=0 running=0 ready=3 retryable=0 pending=0 exhausted=0 cancelled=0 blocked=0\n",
        ),
    );
    expect_ok(
        "task test 8 1 build\ntask build 4 2 -",
        "",
        2,
        concat!(
            "task build ready 0\n",
            "task test pending 0\n",
            "dispatch build\n",
            "summary tasks=2 finished=0 running=0 ready=1 retryable=0 pending=1 exhausted=0 cancelled=0 blocked=0\n",
        ),
    );
    expect_ok(
        "task test 8 1 build\ntask build 4 2 -",
        "1 start build 1\n2 finish build 1",
        2,
        concat!(
            "task build finished 1\n",
            "task test ready 0\n",
            "dispatch test\n",
            "summary tasks=2 finished=1 running=0 ready=1 retryable=0 pending=0 exhausted=0 cancelled=0 blocked=0\n",
        ),
    );
    expect_ok(
        "task build 5 2 -\ntask lint 4 1 -",
        "1 start build 1",
        1,
        concat!(
            "task build running 1\n",
            "task lint ready 0\n",
            "dispatch -\n",
            "summary tasks=2 finished=0 running=1 ready=1 retryable=0 pending=0 exhausted=0 cancelled=0 blocked=0\n",
        ),
    );
    expect_ok(
        "task build 5 2 -",
        "1 start build 1\n2 fail build 1",
        1,
        concat!(
            "task build retryable 1\n",
            "dispatch build\n",
            "summary tasks=1 finished=0 running=0 ready=0 retryable=1 pending=0 exhausted=0 cancelled=0 blocked=0\n",
        ),
    );
    expect_ok(
        "task build 5 2 -",
        "1 start build 1\n2 fail build 1\n3 start build 2\n4 fail build 2",
        1,
        concat!(
            "task build exhausted 2\n",
            "dispatch -\n",
            "summary tasks=1 finished=0 running=0 ready=0 retryable=0 pending=0 exhausted=1 cancelled=0 blocked=0\n",
        ),
    );
    expect_ok(
        "task deploy 9 1 build\ntask build 5 2 -",
        "1 start build 1\n2 cancel build 1",
        2,
        concat!(
            "task build cancelled 1\n",
            "task deploy blocked 0\n",
            "dispatch -\n",
            "summary tasks=2 finished=0 running=0 ready=0 retryable=0 pending=0 exhausted=0 cancelled=1 blocked=1\n",
        ),
    );
    expect_ok(
        "task package 7 1 test\ntask test 8 1 build\ntask build 5 1 -",
        "1 start build 1\n2 fail build 1",
        3,
        concat!(
            "task build exhausted 1\n",
            "task package blocked 0\n",
            "task test blocked 0\n",
            "dispatch -\n",
            "summary tasks=3 finished=0 running=0 ready=0 retryable=0 pending=0 exhausted=1 cancelled=0 blocked=2\n",
        ),
    );
    expect_ok(
        "task test 8 1 build\ntask build 4 2 -",
        "1 start build 1\n1 start build 1\n2 finish build 1",
        1,
        concat!(
            "task build finished 1\n",
            "task test ready 0\n",
            "dispatch test\n",
            "summary tasks=2 finished=1 running=0 ready=1 retryable=0 pending=0 exhausted=0 cancelled=0 blocked=0\n",
        ),
    );
    expect_ok(
        "task alpha 1 1 -\ntask beta 1 1 -\ntask gamma 1 1 -",
        "1 start alpha 1\n2 start beta 1",
        3,
        concat!(
            "task alpha running 1\n",
            "task beta running 1\n",
            "task gamma ready 0\n",
            "dispatch gamma\n",
            "summary tasks=3 finished=0 running=2 ready=1 retryable=0 pending=0 exhausted=0 cancelled=0 blocked=0\n",
        ),
    );
    expect_ok(
        "task alpha 1 3 -",
        "1 start alpha 1\n2 fail alpha 1\n3 start alpha 2\n4 fail alpha 2",
        1,
        concat!(
            "task alpha retryable 2\n",
            "dispatch alpha\n",
            "summary tasks=1 finished=0 running=0 ready=0 retryable=1 pending=0 exhausted=0 cancelled=0 blocked=0\n",
        ),
    );
    expect_ok(
        "task\tchild\t7\t1\troot\ntask   root  2  1  -\n",
        "1\tstart\troot\t1\n2  finish  root  1\n",
        4,
        concat!(
            "task child ready 0\n",
            "task root finished 1\n",
            "dispatch child\n",
            "summary tasks=2 finished=1 running=0 ready=1 retryable=0 pending=0 exhausted=0 cancelled=0 blocked=0\n",
        ),
    );
    expect_ok(
        "task c 2 1 a,b\ntask b 3 1 a\ntask a 1 1 -",
        "1 start a 1\n2 finish a 1\n3 start b 1\n4 finish b 1\n5 start c 1\n6 finish c 1",
        64,
        concat!(
            "task a finished 1\n",
            "task b finished 1\n",
            "task c finished 1\n",
            "dispatch -\n",
            "summary tasks=3 finished=3 running=0 ready=0 retryable=0 pending=0 exhausted=0 cancelled=0 blocked=0\n",
        ),
    );
    expect_ok(
        "task c 5 1 a,b\ntask b 4 1 -\ntask a 3 1 -",
        "1 start a 1\n2 finish a 1",
        3,
        concat!(
            "task a finished 1\n",
            "task b ready 0\n",
            "task c pending 0\n",
            "dispatch b\n",
            "summary tasks=3 finished=1 running=0 ready=1 retryable=0 pending=1 exhausted=0 cancelled=0 blocked=0\n",
        ),
    );

    let invalid_plans = [
        "",
        " ",
        "\n",
        "task a 1 1 -\n\ntask b 1 1 -",
        "job a 1 1 -",
        "task a 1 1",
        "task a 1 1 - extra",
        "task A 1 1 -",
        "task 1a 1 1 -",
        "task a.b 1 1 -",
        "task aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 1 1 -",
        "task a 10 1 -",
        "task a 01 1 -",
        "task a x 1 -",
        "task a 1 0 -",
        "task a 1 4 -",
        "task a 1 01 -",
        "task a 1 1 -\ntask a 2 1 -",
        "task a 1 1 missing",
        "task a 1 1 a",
        "task a 1 1 b,b\ntask b 1 1 -",
        "task a 1 1 ,b\ntask b 1 1 -",
        "task a 1 1 b,\ntask b 1 1 -",
        "task a 1 1 b\ntask b 1 1 a",
        "task a 1 1 b\ntask b 1 1 c\ntask c 1 1 a",
        "task a 1 1 -\r",
        "task a 1 1 -\u{00a0}",
        "task a 1 1 --",
    ];
    for plan in invalid_plans {
        expect_error(plan, "", 1);
    }

    let basic_plan = "task child 8 1 root\ntask root 5 2 -";
    let invalid_events = [
        "0 start root 1",
        "01 start root 1",
        "2 start root 1",
        "1 begin root 1",
        "1 start missing 1",
        "1 start root 0",
        "1 start root 01",
        "1 start root 2",
        "1 finish root 1",
        "1 fail root 1",
        "1 cancel root 1",
        "1 start child 1",
        "1 start root 1\n2 start root 2",
        "1 start root 1\n2 finish root 2",
        "1 start root 1\n2 fail root 2",
        "1 start root 1\n2 cancel root 2",
        "1 start root 1\n3 finish root 1",
        "1 start root 1\n1 finish root 1",
        "1 start root 1\n2 finish root 1\n1 start root 1",
        "1 start root 1\n2 finish root 1\n3 start root 2",
        "1 start root 1\n2 fail root 1\n3 start root 1",
        "1 start root 1\n2 fail root 1\n3 start root 2\n4 fail root 2\n5 start root 3",
        "1 start root 1 extra",
        "1 start root",
        "1\tstart\troot\t1\r",
        "1 START root 1",
        "1 start Root 1",
        "1 start root -1",
        "\n1 start root 1",
        "1 start root 1\n\n2 finish root 1",
    ];
    for events in invalid_events {
        expect_error(basic_plan, events, 1);
    }

    expect_error("task a 1 1 -", "", 0);
    expect_error("task a 1 1 -", "", 65);
    expect_error(&"x".repeat(65_537), "", 1);
    expect_error("task a 1 1 -", &"x".repeat(65_537), 1);

    let mut too_many = String::new();
    for index in 0..257 {
        too_many.push_str(&format!("task t{index} 1 1 -\n"));
    }
    expect_error(&too_many, "", 1);

    let count = TEST_COUNT.load(Ordering::Relaxed);
    assert_eq!(count, EXPECTED_TEST_COUNT, "hidden test inventory changed");
    println!("resume-graph: {count} tests passed");
}
