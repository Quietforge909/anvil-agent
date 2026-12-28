use super::{ContextPatchHunk, apply_contextual_patches};

fn hunk(
    context_before: &[&str],
    old_lines: &[&str],
    new_lines: &[&str],
    context_after: &[&str],
) -> ContextPatchHunk {
    ContextPatchHunk {
        context_before: context_before.iter().map(|line| (*line).into()).collect(),
        old_lines: old_lines.iter().map(|line| (*line).into()).collect(),
        new_lines: new_lines.iter().map(|line| (*line).into()).collect(),
        context_after: context_after.iter().map(|line| (*line).into()).collect(),
    }
}

#[test]
fn one_thousand_contextual_edits_survive_whitespace_drift_and_duplicate_old_lines() {
    for case in 0..1_000_u16 {
        let actual_indent = match case % 3 {
            0 => "  ",
            1 => "    ",
            _ => "\t",
        };
        let trailing = if case % 2 == 0 { "   " } else { "" };
        let before = format!(
            "fn duplicate() {{\n    let value = {case};\n}}\n\nfn target_{case}() {{{trailing}\n{actual_indent}let value = {case};{trailing}\n{actual_indent}keep();\n}}\n\nfn another() {{\n    let value = {case};\n}}\n"
        );
        let expected = format!(
            "fn duplicate() {{\n    let value = {case};\n}}\n\nfn target_{case}() {{{trailing}\n    let value = {};\n{actual_indent}keep();\n}}\n\nfn another() {{\n    let value = {case};\n}}\n",
            case + 1
        );
        let result = apply_contextual_patches(
            &before,
            &[hunk(
                &[&format!("fn target_{case}() {{")],
                &[&format!("let value = {case};")],
                &[&format!("    let value = {};", case + 1)],
                &["keep();"],
            )],
        )
        .expect("unique contextual patch");
        assert_eq!(result, expected, "case {case}");
    }
}

#[test]
fn multiple_hunks_insert_delete_and_replace_atomically_with_crlf_and_unicode() {
    let before = "header\r\nα = 1\r\nremove me\r\nfooter\r\n";
    let result = apply_contextual_patches(
        before,
        &[
            hunk(&["header"], &["α = 1"], &["α = 2", "β = 3"], &[]),
            hunk(&[], &["remove me"], &[], &["footer"]),
            hunk(&["footer"], &[], &["tail"], &[]),
        ],
    )
    .expect("atomic mixed patch");
    assert_eq!(result, "header\r\nα = 2\r\nβ = 3\r\nfooter\r\ntail\r\n");
}

#[test]
fn newline_delimited_patch_chunks_are_normalized_before_matching() {
    let before = "header\r\nknown = 1\r\ncanonical = 2\r\n\r\nresource = 3\r\nfooter\r\n";
    let result = apply_contextual_patches(
        before,
        &[hunk(
            &["header"],
            &["known = 1\r\ncanonical = 2\r\n\r\nresource = 3"],
            &["known = 1\n\nresource = 4"],
            &["footer"],
        )],
    )
    .expect("newline-delimited chunks normalize to physical lines");
    assert_eq!(
        result,
        "header\r\nknown = 1\r\n\r\nresource = 4\r\nfooter\r\n"
    );
}

#[test]
fn normalized_patch_chunks_still_obey_physical_line_limits() {
    let before = "anchor\n";
    let oversized = (0..129)
        .map(|index| format!("line {index}"))
        .collect::<Vec<_>>()
        .join("\n");
    let error = apply_contextual_patches(
        before,
        &[ContextPatchHunk {
            context_before: Vec::new(),
            old_lines: vec!["anchor".into()],
            new_lines: vec![oversized],
            context_after: Vec::new(),
        }],
    )
    .expect_err("expanded blocks must retain the 128-line bound");
    assert_eq!(error.reason, "invalid_hunk");
}

#[test]
fn ambiguous_missing_overlapping_and_invalid_hunks_fail_closed() {
    let cases = [
        (
            "same\nsame\n",
            vec![hunk(&[], &["same"], &["changed"], &[])],
            "ambiguous_context",
        ),
        (
            "alpha\nbeta\n",
            vec![hunk(&[], &["missing"], &["changed"], &[])],
            "context_not_found",
        ),
        (
            "a\nb\nc\nd\n",
            vec![
                hunk(&[], &["b", "c"], &["x"], &[]),
                hunk(&[], &["c", "d"], &["y"], &[]),
            ],
            "overlapping_hunks",
        ),
        (
            "alpha\n",
            vec![hunk(&[], &[], &["orphan"], &[])],
            "invalid_hunk",
        ),
        (
            "alpha\n",
            vec![hunk(&[], &["alpha\rbeta"], &["changed"], &[])],
            "invalid_hunk",
        ),
    ];
    for (before, hunks, reason) in cases {
        let error = apply_contextual_patches(before, &hunks).expect_err(reason);
        assert_eq!(error.reason, reason);
    }
}

#[test]
fn a_failed_later_hunk_never_returns_a_partial_postimage() {
    let before = "first = 1\nsecond = 2\n";
    let error = apply_contextual_patches(
        before,
        &[
            hunk(&[], &["first = 1"], &["first = 9"], &[]),
            hunk(&[], &["absent = 0"], &["absent = 1"], &[]),
        ],
    )
    .expect_err("whole batch must reject");
    assert_eq!(error.hunk_index, 1);
    assert_eq!(error.reason, "context_not_found");
}

#[test]
fn single_text_form_uses_the_same_atomic_engine_for_lf_crlf_and_deletion() {
    use super::{PatchArguments,apply_patch_arguments};
    use serde_json::json;
    for (before,old,new,expected) in [
        ("a = 1\n", "a = 1", "a = 2", "a = 2\n"),
        ("α = 1\r\nβ = 2\r\n", "α = 1\nβ = 2", "α = 3\nβ = 4", "α = 3\r\nβ = 4\r\n"),
        ("remove\nkeep\n", "remove\n", "", "keep\n"),
    ] {
        let single:PatchArguments=serde_json::from_value(json!({"path":"a.py","old_text":old,"new_text":new})).unwrap();
        let batch:PatchArguments=serde_json::from_value(json!({"path":"a.py","edits":[{"old":old,"new":new}]})).unwrap();
        assert_eq!(super::apply_patch_arguments(before,&single).unwrap().0,expected);
        assert_eq!(apply_patch_arguments(before,&single).unwrap(),apply_patch_arguments(before,&batch).unwrap());
    }
    for value in [json!({"path":"a","old_text":"x"}),json!({"path":"a","new_text":"y"}),
        json!({"path":"a","old_text":null,"new_text":"y"}),json!({"path":"a","old_text":"","new_text":"y"}),
        json!({"path":"a","old_text":"x","new_text":"y","edits":[]}),
        json!({"path":"a","old_text":"x","new_text":"y","ranges":[]}),
        json!({"path":"a","old_text":"x","new_text":"y","hunks":[]}),
        json!({"path":"a","old_text":"x","new_text":"y","extra":true})] {
        assert!(serde_json::from_value::<PatchArguments>(value).is_err());
    }
    let repeated:PatchArguments=serde_json::from_value(json!({"path":"a","old_text":"x","new_text":"z"})).unwrap();
    assert!(apply_patch_arguments("x x",&repeated).is_err());
    assert_eq!(apply_patch_arguments("unrelated",&repeated).unwrap_err().reason,"text_not_found");
}

#[test]
fn existing_patch_batches_bounds_ranges_and_legacy_hunks_still_work() {
    use super::{PatchArguments,apply_patch_arguments};use serde_json::json;
    for (args,expected) in [
        (json!({"edits":[{"old":"x","new":"a","start_line":1},{"old":"x","new":"b","start_line":2}]}),"a\nb\n"),
        (json!({"ranges":[{"start_line":1,"new_lines":["a"]},{"start_line":2,"mode":"insert_after","new_lines":["b"]}]}),"a\nx\nb\n"),
        (json!({"hunks":[{"old_lines":["x","x"],"new_lines":["a"]}]}),"a\n"),
    ] {
        let mut args=args;args["path"]=json!("a");let parsed:PatchArguments=serde_json::from_value(args).unwrap();
        assert_eq!(apply_patch_arguments("x\nx\n",&parsed).unwrap().0,expected);
    }
    let bad:PatchArguments=serde_json::from_value(json!({"path":"a","edits":[{"old":"x","new":"a","start_line":1},{"old":"missing","new":"b"}]})).unwrap();
    let before="x\nx\n";assert!(apply_patch_arguments(before,&bad).is_err());assert_eq!(before,"x\nx\n");
}
