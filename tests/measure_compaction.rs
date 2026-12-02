//! Bench-rig class measurement: LIKE-scan latency before/after `optimize_database`.
//! Runs ONLY when SEMCODE_MEASURE_COMPACT points at a scratch COPY of a DB
//! (never the original). Without the env var this test passes trivially so
//! the normal suite is unaffected.
//!
//! Usage:
//!   cp -r <frozen-db> /tmp/compact-probe.db
//!   SEMCODE_MEASURE_COMPACT=/tmp/compact-probe.db \
//!     cargo test --offline --test measure_compaction -- --nocapture

use std::sync::Arc;
use std::time::Instant;

use semcode::DatabaseManager;

#[tokio::test]
async fn measure_compaction_effect() {
    let db_copy = match std::env::var("SEMCODE_MEASURE_COMPACT") {
        Ok(p) => p,
        Err(_) => {
            println!("SEMCODE_MEASURE_COMPACT unset: skipping (bench-rig only)");
            return;
        }
    };
    let repo = "/source/upstream/linux";
    let sha = semcode::git::get_git_sha(std::path::Path::new(repo))
        .expect("git sha")
        .expect("sha present");

    // Phase 0 = before optimize (fresh handle), phase 1 = after (reopened).
    // Loop bodies are identical; concrete manifest type is inferred, never named.
    let mut medians = Vec::new();
    for (phase, warmup) in ["dput", "kfree"].iter().enumerate() {
        if phase == 1 {
            let db = DatabaseManager::new(&format!("{db_copy}/.semcode.db"), repo.to_string())
                .await
                .expect("open copy");
            let t = Instant::now();
            db.optimize_database().await.expect("optimize must succeed");
            println!("optimize_database took {:.1}s", t.elapsed().as_secs_f64());
        }
        let db = Arc::new(
            DatabaseManager::new(&format!("{db_copy}/.semcode.db"), repo.to_string())
                .await
                .expect("open copy"),
        );
        let manifest = db.generate_git_manifest(&sha).await.expect("manifest");
        // Every name triggers a full LIKE scan of the calls column; result
        // size is irrelevant to scan cost. Distinct names per iteration defeat
        // the per-process caller memo; the untimed warmup settles page cache
        // so before/after medians compare warm scans, not cold reads.
        const NAMES: [&str; 3] = ["printk", "ip_output", "tcp_v4_rcv"];
        let _ = db
            .get_function_callers_with_manifest(warmup, &manifest)
            .await
            .expect("warmup scan must succeed");
        let mut times = Vec::new();
        for name in NAMES {
            let t = Instant::now();
            let callers = db
                .get_function_callers_with_manifest(name, &manifest)
                .await
                .expect("scan must succeed");
            let dt = t.elapsed().as_secs_f64();
            println!(
                "phase {phase} scan {name}: {dt:.2}s ({} callers)",
                callers.len()
            );
            times.push(dt);
        }
        times.sort_by(|a, b| a.partial_cmp(b).unwrap());
        medians.push(times[1]);
    }
    println!(
        "MEDIAN before={:.2}s after={:.2}s (n=3 each)",
        medians[0], medians[1]
    );
}
