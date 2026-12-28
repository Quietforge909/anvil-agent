//! Selection history is independent of the canonical outcome checklist.
use super::*;

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NavigationVisit {
    pub stage: usize,
    pub step: Option<usize>,
    pub status: NavigationStatus,
    pub visits: u64,
    pub selected_turn: Option<i64>,
    pub selected_at_ms: i64,
    pub processed_turn: Option<i64>,
    pub processed_at_ms: Option<i64>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum NavigationStatus {
    Processing,
    Processed,
    Finished,
    Reviewing,
}

impl WorkflowBinding {
    /// Called only after validation of an explicit successful section selection.
    /// Overview/status/repeated loads do not advance or manufacture completion.
    pub fn track_navigation(&mut self, at: i64) {
        if self.overview {
            return;
        }
        for visit in &mut self.navigation {
            let leaving =
                visit.stage != self.stage || visit.step.is_some() && visit.step != self.step;
            if !leaving {
                continue;
            }
            if visit.status == NavigationStatus::Reviewing {
                visit.status = NavigationStatus::Finished;
            } else if visit.status == NavigationStatus::Processing {
                let forward = self.stage > visit.stage
                    || self.stage == visit.stage
                        && matches!((visit.step, self.step), (Some(old),Some(new)) if new > old);
                visit.status = if forward {
                    NavigationStatus::Finished
                } else {
                    NavigationStatus::Processed
                };
                visit.processed_turn = self.updated_turn;
                visit.processed_at_ms = Some(at);
            }
        }
        let sections = std::iter::once(None).chain(self.step.map(Some));
        for step in sections {
            if let Some(visit) = self
                .navigation
                .iter_mut()
                .find(|v| v.stage == self.stage && v.step == step)
            {
                if matches!(
                    visit.status,
                    NavigationStatus::Processing | NavigationStatus::Reviewing
                ) {
                    continue;
                }
                visit.status = if visit.status == NavigationStatus::Finished {
                    NavigationStatus::Reviewing
                } else {
                    NavigationStatus::Processing
                };
                visit.visits = visit.visits.saturating_add(1);
                visit.selected_turn = self.updated_turn;
                visit.selected_at_ms = at;
                // Preserve the last move-away record across revisits.
            } else {
                self.navigation.push(NavigationVisit {
                    stage: self.stage,
                    step,
                    status: NavigationStatus::Processing,
                    visits: 1,
                    selected_turn: self.updated_turn,
                    selected_at_ms: at,
                    processed_turn: None,
                    processed_at_ms: None,
                });
            }
        }
    }

    pub fn navigation_status(&self, stage: usize, step: Option<usize>) -> &'static str {
        match self
            .navigation
            .iter()
            .find(|v| v.stage == stage && v.step == step)
            .map(|v| v.status)
        {
            Some(NavigationStatus::Processing) => "processing",
            Some(NavigationStatus::Processed) => "processed",
            Some(NavigationStatus::Finished) => "finished",
            Some(NavigationStatus::Reviewing) => "finished_reviewing",
            None => "pending",
        }
    }
}
