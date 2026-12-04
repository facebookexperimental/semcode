// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Bench-rig class measurement: LIKE-scan latency before/after
// `optimize_database`. Run it ONLY against a scratch COPY of a DB, never the
// original.
//
// Usage:
//   cp -r <frozen-db> /tmp/compact-probe.db
//   cargo run --release --example measure_compaction -- \
//     /tmp/compact-probe.db /path/to/git/repo
//
// The DB copy may also be given in SEMCODE_MEASURE_COMPACT.
use anyhow::{Context, Result};
use std::sync::Arc;
use std::time::Instant;

use semcode::DatabaseManager;

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let db_copy = args
        .next()
        .or_else(|| std::env::var("SEMCODE_MEASURE_COMPACT").ok());
    let repo = args.next();
    let (Some(db_copy), Some(repo)) = (db_copy, repo) else {
        eprintln!(
            "usage: measure_compaction <scratch-db-copy> <git-repo>\n\
             (the DB copy may also come from SEMCODE_MEASURE_COMPACT)"
        );
        std::process::exit(2);
    };
    let sha = semcode::git::get_git_sha(std::path::Path::new(&repo))?
        .context("repository has no HEAD commit")?;

    // Phase 0 = before optimize (fresh handle), phase 1 = after (reopened).
    // Loop bodies are identical; concrete manifest type is inferred, never named.
    let mut medians = Vec::new();
    for (phase, warmup) in ["dput", "kfree"].iter().enumerate() {
        if phase == 1 {
            let db = DatabaseManager::new(&format!("{db_copy}/.semcode.db"), repo.clone())
                .await
                .context("open copy")?;
            let t = Instant::now();
            db.optimize_database()
                .await
                .context("optimize must succeed")?;
            println!("optimize_database took {:.1}s", t.elapsed().as_secs_f64());
        }
        let db = Arc::new(
            DatabaseManager::new(&format!("{db_copy}/.semcode.db"), repo.clone())
                .await
                .context("open copy")?,
        );
        let manifest = db.generate_git_manifest(&sha).await.context("manifest")?;
        // Every name triggers a full LIKE scan of the calls column; result
        // size is irrelevant to scan cost. Distinct names per iteration defeat
        // the per-process caller memo; the untimed warmup settles page cache
        // so before/after medians compare warm scans, not cold reads.
        const NAMES: [&str; 3] = ["printk", "ip_output", "tcp_v4_rcv"];
        let _ = db
            .get_function_callers_with_manifest(warmup, &manifest)
            .await
            .context("warmup scan must succeed")?;
        let mut times = Vec::new();
        for name in NAMES {
            let t = Instant::now();
            let callers = db
                .get_function_callers_with_manifest(name, &manifest)
                .await
                .context("scan must succeed")?;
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
    Ok(())
}
