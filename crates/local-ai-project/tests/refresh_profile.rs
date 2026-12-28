
use std::{fs, path::PathBuf, time::Instant};

use local_ai_core::ProjectId;
use local_ai_project::{ProjectCatalog, ProjectIndexLimits, ProjectRetriever};
use serde::Deserialize;

#[derive(Deserialize)]
struct ProfileInput {
    catalog: PathBuf,
    workspace: PathBuf,
    project_id: ProjectId,
    output: PathBuf,
}

/// Uses a copied catalog and read-only source files; no model or live database.
#[test]
#[ignore = "requires an explicit copied catalog and source fixture"]
fn profile_retained_project_refresh_and_map() {
    let path = std::env::var_os("LOCAL_AI_PROJECT_REFRESH_PROFILE").expect("profile input");
    let input: ProfileInput = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    let mut rows = Vec::new();
    for ordinal in 0..3 {
        let opened = Instant::now();
        let mut catalog = ProjectCatalog::open(
            &input.catalog, input.project_id, &input.workspace,
            ProjectIndexLimits::default(), "2026-10-25T23:00:00Z",
        ).unwrap();
        let open_ms = opened.elapsed().as_millis();
        let refreshed = Instant::now();
        let report = catalog.refresh("2026-10-25T23:00:00Z").unwrap();
        let refresh_ms = refreshed.elapsed().as_millis();
        let snapshot = catalog.current_snapshot().unwrap().unwrap();
        let mapped = Instant::now();
        let map = ProjectRetriever::new(&catalog).compile_task_project_map(
            "Repair unicode text search and artifact tree comparison regressions",
            snapshot.workspace_revision, 1024, 16, &[], &[],
        ).unwrap();
        let map_ms = mapped.elapsed().as_millis();
        rows.push(serde_json::json!({
            "ordinal":ordinal,"open_ms":open_ms,"refresh_ms":refresh_ms,"map_ms":map_ms,
            "report":report,"snapshot_sha256":snapshot.snapshot_sha256,
            "workspace_revision":snapshot.workspace_revision,
            "snapshot_json_sha256":local_ai_core::Sha256Digest::hash(&serde_json::to_vec(&snapshot).unwrap()),
            "map":map,
        }));
        println!("iteration {ordinal}: open={open_ms}ms refresh={refresh_ms}ms map={map_ms}ms");
    }
    fs::write(input.output, serde_json::to_vec_pretty(&rows).unwrap()).unwrap();
    for row in rows {
        println!("{}", serde_json::json!({"open_ms":row["open_ms"],"refresh_ms":row["refresh_ms"],"map_ms":row["map_ms"],"report":row["report"]}));
    }
}
