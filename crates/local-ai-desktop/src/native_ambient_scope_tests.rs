//! Source/component isolation only; no model, live mail or owner state.
use super::*;
use crate::{
    native_session_policy::{self, NativeSessionPolicy},
    owner_intent::DesktopOwnerIntent,
};

#[test]
fn explicit_native_scopes_defeat_poisoned_legacy_environment_and_restore() {
    const CHILD: &str = "LOCAL_AI_NATIVE_AMBIENT_TEST_CHILD";
    if std::env::var_os(CHILD).is_none() {
        for goal_mode in [None, Some("owner"), Some("ordinary")] {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap());
            child.arg("--exact").arg("platform::instruction_contract::ambient_scope_tests::explicit_native_scopes_defeat_poisoned_legacy_environment_and_restore").arg("--nocapture")
                .env(CHILD,"1").env("LOCAL_AI_PLANNING_TOOLS_LOCKED","0")
                .env("LOCAL_AI_PROJECT_PREVIEW_URL","https://unrelated-project.invalid/old-preview");
            match goal_mode {
                Some(mode) => {
                    child.env("LOCAL_AI_DESKTOP_GOAL_MODE", mode);
                }
                None => {
                    child.env_remove("LOCAL_AI_DESKTOP_GOAL_MODE");
                }
            }
            let output = child.output().unwrap();
            assert!(
                output.status.success(),
                "child failed: {} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "exact child filter must execute one test"
            );
        }
        return;
    }
    assert!(native_session_policy::current().is_none());
    assert!(
        !crate::cumulative_planning_lock::enabled(),
        "unscoped legacy value0 remains honored"
    );
    let legacy = legacy_project_preview().unwrap();
    assert_eq!(
        legacy["url"],
        "https://unrelated-project.invalid/old-preview"
    );
    assert_eq!(legacy["socket_env"], "SOCKET_PATH");
    {
        let _native = native_session_policy::enter(Some(NativeSessionPolicy::accepted()));
        let _ordinary = DesktopOwnerIntent::Ordinary.enter();
        assert_eq!(crate::owner_intent::authorization(), Some(false));
        assert!(crate::cumulative_planning_lock::enabled());
        assert!(legacy_project_preview().is_none());
        {
            let _nested = native_session_policy::enter(None);
            let _durable = DesktopOwnerIntent::DurableOwner.enter();
            assert_eq!(crate::owner_intent::authorization(), Some(true));
            assert!(!crate::cumulative_planning_lock::enabled());
            assert!(legacy_project_preview().is_some());
        }
        assert_eq!(crate::owner_intent::authorization(), Some(false));
        assert!(crate::cumulative_planning_lock::enabled());
        assert!(legacy_project_preview().is_none());
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let threads: Vec<_> = [true, false]
            .into_iter()
            .map(|native| {
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    let _scope = native_session_policy::enter(
                        native.then_some(NativeSessionPolicy::accepted()),
                    );
                    let _intent = if native {
                        DesktopOwnerIntent::Ordinary
                    } else {
                        DesktopOwnerIntent::DurableOwner
                    }
                    .enter();
                    barrier.wait();
                    assert_eq!(crate::cumulative_planning_lock::enabled(), native);
                    assert_eq!(legacy_project_preview().is_none(), native);
                    assert_eq!(crate::owner_intent::authorization(), Some(!native));
                    barrier.wait();
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
    }
    assert!(native_session_policy::current().is_none());
    assert!(!crate::cumulative_planning_lock::enabled());
    assert!(legacy_project_preview().is_some());
}
