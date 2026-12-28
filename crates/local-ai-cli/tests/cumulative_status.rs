use std::path::Path;
use std::process::Command;

#[test]
fn retained_inventory_sources_and_focused_proofs_exist() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let inventory = local_ai_cli::cumulative::cumulative_capability_inventory()
        .expect("load cumulative capability inventory");
    for capability in &inventory.capabilities {
        for path in capability
            .implementation
            .iter()
            .chain(capability.focused_proof.iter())
        {
            assert!(
                workspace.join(path).exists(),
                "{} path does not exist: {path}",
                capability.id
            );
        }
    }
}

#[test]
fn shipped_cli_reports_connected_composition_with_live_gates_blocked() {
    let output = Command::new(env!("CARGO_BIN_EXE_local-ai"))
        .arg("cumulative-status")
        .output()
        .expect("run shipped cumulative status command");
    assert!(
        output.status.success(),
        "cumulative status command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse cumulative report");
    assert_eq!(report["status"], "blocked");
    assert_eq!(report["ready_for_main_tests"], false);
    assert_eq!(report["capability_count"], 2);
    assert_eq!(
        report["inventory"]["accepted_capabilities_remain_registered"],
        true
    );
    assert_eq!(
        report["inventory"]["runtime_activation_policy"],
        "controller-owned-on-demand-v1"
    );
    assert_eq!(
        report["disconnected_capabilities"]
            .as_array()
            .expect("disconnected capability array")
            .len(),
        0
    );
}

#[test]
fn shipped_cli_refuses_partial_platform_main_test_admission() {
    let output = Command::new(env!("CARGO_BIN_EXE_local-ai"))
        .arg("cumulative-check")
        .output()
        .expect("run shipped cumulative admission check");
    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains("Blocked")
            && error.contains("disconnected: 0")
            && error.contains("host_pending: 2")
            && error.contains("model_pending: 2"),
        "unexpected cumulative admission error: {error}"
    );
}
