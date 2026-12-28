//! Genuine selected Core turn from the complete native synthetic-transport fixture.
//! No real inference, live owner mail, or model-facing owner goal is created.
use super::*;
use local_ai_desktop::{
    communication::{self, CommunicationBinding, CommunicationResources},
    cumulative_agent_session::{
        CumulativeAgentSessionCompletionDisposition, CumulativeAgentSessionStep,
    },
};

pub(super) fn check(control: &mut CumulativeDirectoryToolControl<'_>, root: &Path) -> Value {
    let original = control.current_agent_session().unwrap().unwrap();
    assert!(
        original
            .record
            .last_step
            .as_ref()
            .unwrap()
            .proposes_completion(),
        "use an actual settled ordinary completion, not a fabricated turn"
    );
    assert!(control.current_durable_goal().unwrap().is_none());
    let db = root.join("peer-regression.sqlite3");
    for (id, session) in [("D1", "component-recipient"), ("W1", "component-sender")] {
        communication::administer(&db,&json!({"action":"register","id":id,"session":session,"project":"component-peer-scope","label":id,"host":"component-fixture","state":"available"})).unwrap();
    }
    let selected = CommunicationBinding::Selected(Arc::new(
        CommunicationResources::open(&db, "D1", "component-recipient", "component-peer-scope")
            .unwrap(),
    ));
    let _mail = selected.enter();
    assert!(!communication::has_pending());
    control.prepare_communication(now()).unwrap();
    assert_eq!(
        control.current_agent_session().unwrap().unwrap(),
        original,
        "missing mail changes nothing"
    );
    let sent = communication::send_at(
        &db,
        "W1",
        "component-first-pending",
        &json!({"to":["D1"],"message":"Synthetic peer continuation regression only."}),
    )
    .unwrap();
    assert_eq!(sent["accepted_count"], 1);
    assert!(communication::has_pending());
    {
        let _durable = DesktopOwnerIntent::DurableOwner.enter();
        control.prepare_communication(now()).unwrap();
        assert_eq!(
            control.current_agent_session().unwrap().unwrap(),
            original,
            "peer cannot reopen durable owner scope"
        );
    }
    {
        let _ordinary = DesktopOwnerIntent::Ordinary.enter();
        control.prepare_communication(now()).unwrap();
    }
    let reopened = control.current_agent_session().unwrap().unwrap();
    assert_eq!(reopened.record.revision, original.record.revision + 1);
    assert!(matches!(
        reopened.record.last_step,
        Some(CumulativeAgentSessionStep::CompletionResolved {
            disposition: CumulativeAgentSessionCompletionDisposition::ReturnedToWork,
            ..
        })
    ));
    control.prepare_communication(now()).unwrap();
    assert_eq!(
        control.current_agent_session().unwrap().unwrap(),
        reopened,
        "pending mail must not duplicate completion resolution"
    );
    let inspected = communication::administer(&db, &json!({"action":"inspect"})).unwrap();
    // This guard only reopens; it never consumes peer delivery or dispatches work.
    assert!(communication::has_pending());
    let goal = {
        let _durable = DesktopOwnerIntent::DurableOwner.enter();
        control.initialize_owner_task_goal(now()).unwrap()
    };
    let paused = {
        let _durable = DesktopOwnerIntent::DurableOwner.enter();
        control.apply_owner_goal_control(&ToolCallProposal{call_id:MessageId::new(),name:"goal.pause".into(),arguments:json!({"reason":"Synthetic CPU regression: peer mail cannot resume a paused goal."})},now()).unwrap()
    };
    assert_eq!(paused["status"], "settled");
    let before_goal = control.current_durable_goal().unwrap().unwrap();
    assert_eq!(
        before_goal.state,
        local_ai_desktop::cumulative_goal_control::GoalState::Paused
    );
    control.prepare_communication(now()).unwrap();
    assert_eq!(
        control.current_durable_goal().unwrap().unwrap(),
        before_goal
    );
    assert_eq!(control.current_agent_session().unwrap().unwrap(), reopened);
    json!({"scope":"complete native composition, synthetic CPU model transport, disposable selected mail and goal stores only","ordinary_reopened_once":true,"missing_mail_unchanged":true,"durable_intent_unchanged":true,"paused_goal_unchanged":true,"original_session_revision":original.record.revision,"reopened_session_revision":reopened.record.revision,"mail":inspected,"disposable_goal_id":goal.goal_id})
}
