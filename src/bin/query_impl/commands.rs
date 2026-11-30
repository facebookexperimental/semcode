// SPDX-License-Identifier: MIT OR Apache-2.0
use anstream::stdout;
use anyhow::Result;
use chrono::{TimeZone, Utc};
use colored::*;
use regex;
use semcode::{git, DatabaseManager, LoreEmailFilters};

use owo_colors::OwoColorize as _;
use semcode::callchain::{
    find_all_paths, show_callees, show_data_accesses, show_implementors, show_registrations,
};
use semcode::display::print_help;
use semcode::file_survey::survey_file_json_with_references;
use semcode::lore_writers::{
    decode_email_body, dig_lore_by_commit_to_writer, lore_get_by_message_id_to_writer,
    lore_search_multi_field_to_writer, lore_search_with_thread_to_writer,
};
use semcode::search::{
    dump_calls, dump_content, dump_functions, dump_git_commits, dump_lore, dump_macros,
    dump_processed_files, dump_symbol_filename, dump_typedefs, dump_types,
    lore_get_by_message_id_with_options, lore_search_by_commit, lore_search_multi_field,
    lore_search_with_thread, query_function_or_macro_verbose, query_type_or_typedef, show_tables,
    LoreSearchOptions,
};

/// Parameters for vector-based commit similarity search
struct VCommitParams<'a> {
    query_text: &'a str,
    limit: usize,
    author_patterns: &'a [String],
    subject_patterns: &'a [String],
    regex_patterns: &'a [String],
    symbol_patterns: &'a [String],
    path_patterns: &'a [String],
    git_range: Option<&'a str>,
    reachable_sha: Option<&'a str>,
    git_repo_path: &'a str,
    model_path: &'a Option<String>,
}

/// Parameters for vector-based lore email similarity search
struct VLoreParams<'a> {
    query_text: &'a str,
    limit: usize,
    from_patterns: &'a [String],
    subject_patterns: &'a [String],
    body_patterns: &'a [String],
    symbols_patterns: &'a [String],
    recipients_patterns: &'a [String],
    since_date: Option<&'a str>,
    until_date: Option<&'a str>,
    model_path: &'a Option<String>,
}

/// Parameters for commit summary display
struct CommitSummaryParams<'a> {
    total_commits: usize,
    matched_count: usize,
    displayed_count: usize,
    limit: usize,
    author_patterns: &'a [String],
    subject_patterns: &'a [String],
    regex_patterns: &'a [String],
    symbol_patterns: &'a [String],
    path_patterns: &'a [String],
}

/// Parameters for show all commits operations
struct ShowAllCommitsParams<'a> {
    verbose: bool,
    author_patterns: &'a [String],
    subject_patterns: &'a [String],
    regex_patterns: &'a [String],
    symbol_patterns: &'a [String],
    path_patterns: &'a [String],
    limit: usize,
    reachable_sha: Option<&'a str>,
    git_repo_path: &'a str,
}

/// Parameters for show commit metadata operations
struct ShowCommitMetadataParams<'a> {
    verbose: bool,
    author_patterns: &'a [String],
    subject_patterns: &'a [String],
    regex_patterns: &'a [String],
    symbol_patterns: &'a [String],
    path_patterns: &'a [String],
    reachable_sha: Option<&'a str>,
    git_repo_path: &'a str,
}

/// Parse a potential git SHA from command arguments or default to current HEAD
/// Returns (remaining_args, git_sha)
/// The build a question is asked from, if the reader named one.
///
/// `--arch x86` is to architecture what `--git` is to revision: without it a
/// name with one definition per architecture is answered from whichever the
/// chooser lands on, which is a coin flip presented as a fact.
fn parse_arch_pin<'a>(parts: &'a [&'a str]) -> (Vec<&'a str>, Option<String>) {
    let mut pin = None;
    let mut remaining = Vec::new();
    let mut index = 0;
    while index < parts.len() {
        if parts[index] == "--arch" && index + 1 < parts.len() {
            pin = Some(parts[index + 1].to_string());
            index += 2;
            continue;
        }
        remaining.push(parts[index]);
        index += 1;
    }
    (remaining, pin)
}

/// The context a pin names, or no constraint at all.
///
/// A pin that names no architecture this build knows is refused rather than
/// ignored: a typo that silently answers about everything is the failure
/// this whole series is about.
fn context_for_pin(pin: Option<&str>) -> Result<semcode::domain::Context> {
    let Some(arch) = pin else {
        return Ok(semcode::domain::Context::Any);
    };
    match semcode::domain::kernel_arch(arch) {
        Some(domain) => Ok(semcode::domain::Context::In(domain)),
        None => Err(anyhow::anyhow!(
            "'{arch}' is not an architecture in this tree"
        )),
    }
}

/// Now always returns a git SHA - either from --git flag, target branch, current HEAD, or a default
fn parse_git_sha<'a>(
    parts: &'a [&'a str],
    git_repo_path: &str,
    target_branch: &Option<String>,
) -> Result<(Vec<&'a str>, String)> {
    if parts.len() >= 3 && parts[1] == "--git" {
        let git_sha = parts[2].to_string();
        let remaining: Vec<&str> = [&parts[0..1], &parts[3..]].concat();
        Ok((remaining, git_sha))
    } else if let Some(branch) = target_branch {
        // Use the target branch to resolve to a specific commit
        match git::resolve_branch(git_repo_path, branch) {
            Ok(sha) => {
                tracing::debug!(
                    "Using branch '{}' as git SHA: {}",
                    branch,
                    &sha[..8.min(sha.len())]
                );
                Ok((parts.to_vec(), sha))
            }
            Err(e) => {
                tracing::warn!(
                    "Failed to resolve branch '{}': {}, falling back to HEAD",
                    branch,
                    e
                );
                // Fall back to HEAD
                match git::get_git_sha(git_repo_path) {
                    Ok(Some(head_sha)) => Ok((parts.to_vec(), head_sha)),
                    _ => Ok((
                        parts.to_vec(),
                        "0000000000000000000000000000000000000000".to_string(),
                    )),
                }
            }
        }
    } else {
        // No --git flag or target branch provided, try to get current HEAD
        match git::get_git_sha(git_repo_path) {
            Ok(Some(head_sha)) => {
                tracing::debug!("Using current HEAD as default git SHA: {}", head_sha);
                Ok((parts.to_vec(), head_sha))
            }
            Ok(None) => {
                // Not in a git repository, use a placeholder
                tracing::debug!("Not in a git repository, using placeholder SHA");
                Ok((
                    parts.to_vec(),
                    "0000000000000000000000000000000000000000".to_string(),
                ))
            }
            Err(e) => {
                tracing::warn!("Failed to get current HEAD SHA: {}, using placeholder", e);
                Ok((
                    parts.to_vec(),
                    "0000000000000000000000000000000000000000".to_string(),
                ))
            }
        }
    }
}

/// Parse verbose flag from command arguments
/// Returns (remaining_args, verbose_flag)
fn parse_verbose_flag<'a>(parts: &'a [&'a str]) -> (Vec<&'a str>, bool) {
    let mut verbose = false;
    let mut remaining = Vec::new();

    // Add the command name first
    remaining.push(parts[0]);
    let mut i = 1;

    // Parse flags
    while i < parts.len() {
        match parts[i] {
            "-v" => {
                verbose = true;
                i += 1;
            }
            _ => {
                // This is the function name and any additional arguments
                remaining.extend_from_slice(&parts[i..]);
                break;
            }
        }
    }

    (remaining, verbose)
}

/// Show callchain using git-aware methods directly (same approach as working MCP tool)
/// Hop three of the reverse display: macro edges recurse with the extended
/// via chain, function edges show ordinary callers carrying the chain they
/// arrived on. Present at `--up=3`, absent at `--up=2`: display truncation
/// and the depth cutoff are different markers.
async fn show_third_level(
    db: &semcode::DatabaseManager,
    git_sha: &str,
    second_name: &str,
    via_chain: &[String],
    chain_context: semcode::domain::Context,
    calls_limit: usize,
    snapshot: &semcode::ViaSnapshot,
) {
    if let Ok((is_macro, edges)) =
        semcode::callchain::caller_level_edges(db, snapshot, second_name, via_chain, chain_context)
            .await
    {
        if is_macro {
            for edge in edges.iter().take(3) {
                println!(
                    "        └─ {}{}",
                    edge.name.bright_black(),
                    edge.via_suffix().yellow()
                );
            }
            if edges.len() > 3 {
                println!("        └─ ... and {} more", edges.len() - 3);
            }
            return;
        }
    }
    // A spent budget leaves the names below unproven, and the raw
    // fallback below would list them with the inherited via chain, so
    // it runs only where the budget still has room. The loop-level
    // marker reports the cut once for the whole level.
    if snapshot.exhausted() {
        return;
    }
    if let Ok(third) = db
        .get_function_callers_in(second_name, git_sha, chain_context)
        .await
    {
        let shown: Vec<_> = if calls_limit == 0 {
            third
        } else {
            third.into_iter().take(calls_limit).collect()
        };
        let via = if via_chain.is_empty() {
            String::new()
        } else {
            let chain: Vec<String> = via_chain.iter().map(|m| format!("via {m}")).collect();
            format!(" [{}]", chain.join(" "))
        };
        for name in shown.iter().take(3) {
            println!("        └─ {}{}", name.bright_black(), via.yellow());
        }
        if shown.len() > 3 {
            println!("        └─ ... and {} more", shown.len() - 3);
        }
    }
}

async fn show_callchain_with_limits(
    db: &DatabaseManager,
    function_name: &str,
    git_sha: &str,
    up_levels: usize,
    down_levels: usize,
    calls_limit: usize,
    pin: semcode::domain::Context,
) -> Result<()> {
    println!("Building call chain for: {}", function_name.cyan());
    println!("Git SHA: {}", git_sha.bright_black());
    println!(
        "Configuration: up_levels={}, down_levels={}, calls_limit={}\n",
        up_levels, down_levels, calls_limit
    );

    // First, check if function exists using git-aware query
    let chosen_opt = db
        .find_function_git_aware_reporting(function_name, git_sha, pin)
        .await?
        .chosen();

    let chosen = match chosen_opt {
        Some(chosen) => chosen,
        None => {
            println!(
                "{} Function '{}' not found in database at git SHA {}",
                "Error:".red(),
                function_name,
                git_sha
            );
            return Ok(());
        }
    };
    // One chain, so one definition. Say so rather than presenting the choice
    // as the tree's only answer.
    if let Some(note) = chosen.ambiguity_note(semcode::Surface::Repl) {
        println!("{} {}", "Ambiguous:".bold().yellow(), note);
    }
    let func = chosen.function;
    // What every arm of the root asserts: the root's callees are the union
    // over those arms, so only these facts hold on all of their paths.
    let root_facts = semcode::guard::shared_facts(
        db.get_callee_arms_in(
            function_name,
            git_sha,
            semcode::domain::Context::In(semcode::domain::domain_of(&func.file_path)),
        )
        .await?
        .iter()
        .map(|arm| arm.guard.as_deref()),
    );

    println!("{}", "=== Function Information ===".bold().green());
    println!(
        "Function: {} ({}:{})",
        func.name, func.file_path, func.line_start
    );
    println!("Return Type: {}", func.return_type);

    if !func.parameters.is_empty() {
        println!("Parameters:");
        for param in &func.parameters {
            println!("  - {} {}", param.type_name, param.name);
        }
    }

    // Every hop of this chain is about the definition the root resolved to,
    // so it is answered within that definition's build. Sticky: a hop into
    // generic code keeps the architecture, because generic code calls
    // whichever definition the build selects.
    let chain_context = semcode::domain::Context::In(semcode::domain::domain_of(&func.file_path));

    // Get callers and callees using git-aware methods (same as MCP tool)
    let callers = db
        .get_function_callers_in(function_name, git_sha, chain_context)
        .await?;
    let callees = db
        .get_function_callees_in(function_name, git_sha, chain_context)
        .await?;

    // A function reached only through a pointer has no direct callers, so
    // without this the reverse side is silent about it while `callers`
    // answers from the same index.
    let reached_through_pointer = if up_levels > 0 {
        let mut out = std::io::stdout();
        semcode::callchain::write_indirect_reverse_chain(
            db,
            function_name,
            git_sha,
            up_levels.saturating_sub(1),
            if calls_limit == 0 {
                usize::MAX
            } else {
                calls_limit
            },
            &mut out,
        )
        .await?
    } else {
        semcode::callchain::IndirectChainSummary::default()
    };

    // Show callers with depth and limit control
    if !callers.is_empty() && up_levels > 0 {
        println!(
            "\n{} ({} levels)",
            "=== Reverse Chain (Callers) ===".bold().magenta(),
            up_levels
        );

        let limited_callers: Vec<_> = if calls_limit == 0 {
            callers.clone()
        } else {
            callers.iter().take(calls_limit).cloned().collect()
        };

        // One batched pass for the whole level: macro callers expand
        // through their admitted second level below, thousands of names
        // in one classification rather than one query per caller.
        let caller_names: Vec<String> = limited_callers.clone();
        let (macro_levels, second_truncated) =
            semcode::callchain::macro_second_levels(db, git_sha, &caller_names, chain_context)
                .await
                .unwrap_or_default();

        // One snapshot for the whole third level below: its budget is
        // shared across every edge, so per-edge budgets cannot re-arm
        // the limit and hot callers trip it.
        let third_snapshot = semcode::snapshot_for(db, git_sha).await?;
        for (i, caller) in limited_callers.iter().enumerate() {
            println!("{}. {}", (i + 1).to_string().yellow(), caller.cyan());

            // Show caller details if available
            if let Ok(Some(chosen)) = db
                .find_function_git_aware_reporting(caller, git_sha, chain_context)
                .await
                .map(|resolution| resolution.chosen())
            {
                // One of several definitions, where the name has several. A
                // row of a list has no other room to say so.
                // One of several definitions, where the name has several.
                // The owner says which one this is.
                let marker = match chosen.others.len() {
                    0 => String::new(),
                    others => format!(
                        " [1 of {} definitions{}]",
                        others + 1,
                        chosen
                            .function
                            .qualifier
                            .as_deref()
                            .map_or_else(String::new, |owner| format!(": {owner}")),
                    ),
                };
                let caller_func = chosen.function;
                println!(
                    "   └─ {} ({}:{}){}",
                    caller_func.return_type.bright_black(),
                    caller_func.file_path.bright_black(),
                    caller_func.line_start.to_string().bright_black(),
                    marker.yellow()
                );
            }

            // For multi-level depth, show second-level callers. A macro
            // caller expands through its admitted second level with the
            // via chain on every line; admission and depth apply before
            // anything renders, so an x86 caller never shows under an
            // asm-generic hop.
            if up_levels > 1 {
                if let Some(edges) = macro_levels.get(caller) {
                    let shown: Vec<_> = if calls_limit == 0 {
                        edges.clone()
                    } else {
                        edges.iter().take(calls_limit).cloned().collect()
                    };
                    for edge in shown.iter().take(3) {
                        println!(
                            "      └─ {}{}",
                            edge.name.bright_black(),
                            edge.via_suffix().yellow()
                        );
                        // Hop three renders where asked: macro edges
                        // recurse with the extended chain, function edges
                        // show ordinary callers. Absent at `--up=2`.
                        if up_levels > 2 {
                            show_third_level(
                                db,
                                git_sha,
                                &edge.name,
                                &edge.via,
                                chain_context,
                                calls_limit,
                                &third_snapshot,
                            )
                            .await;
                        }
                    }
                    if shown.len() > 3 {
                        println!("      └─ ... and {} more", shown.len() - 3);
                    }
                } else if let Ok(second_level_callers) = if second_truncated {
                    // A spent budget leaves the names below unproven, so no
                    // raw edges render. The loop marker after the loop
                    // reports the cut once.
                    Ok(Vec::new())
                } else {
                    db.get_function_callers_in(caller, git_sha, chain_context)
                        .await
                } {
                    let limited_second: Vec<_> = if calls_limit == 0 {
                        second_level_callers
                    } else {
                        second_level_callers
                            .iter()
                            .take(calls_limit)
                            .cloned()
                            .collect()
                    };

                    for second_caller in limited_second.iter().take(3) {
                        println!("      └─ {}", second_caller.bright_black());
                        if up_levels > 2 {
                            show_third_level(
                                db,
                                git_sha,
                                second_caller,
                                &[],
                                chain_context,
                                calls_limit,
                                &third_snapshot,
                            )
                            .await;
                        }
                    }
                    if limited_second.len() > 3 {
                        println!("      └─ ... and {} more", limited_second.len() - 3);
                    }
                }
            }
        }
        // One marker for the whole second level: where the budget trips,
        // edges drop and every name stays unproven, which the raw
        // fallback above then skips.
        if second_truncated {
            println!("      └─ {}", semcode::TRUNCATED_WORK_MARKER);
        }
        // One marker for the whole third level, however the cut landed:
        // a trip inside the macro branch above returns before any
        // per-call marker could render, and later siblings must not
        // re-report a trip that already happened.
        if third_snapshot.exhausted() {
            println!("        └─ {}", semcode::TRUNCATED_WORK_MARKER);
        }

        if calls_limit > 0 && callers.len() > calls_limit {
            println!(
                "... and {} more callers (limited by calls_limit={})",
                callers.len() - calls_limit,
                calls_limit
            );
        }
    }

    // Show callees with depth and limit control
    if !callees.is_empty() && down_levels > 0 {
        println!(
            "\n{} ({} levels)",
            "=== Forward Chain (Callees) ===".bold().blue(),
            down_levels
        );

        let limited_callees: Vec<_> = if calls_limit == 0 {
            callees.clone()
        } else {
            callees.iter().take(calls_limit).cloned().collect()
        };

        for (i, callee) in limited_callees.iter().enumerate() {
            println!("{}. {}", (i + 1).to_string().yellow(), callee.cyan());

            // A callee its file defines once per configuration: every arm,
            // under its guard, with what that arm calls. Showing one arm
            // here is how a chain reads as a dead end at `return 0;`.
            let arms = db
                .get_callee_arms_in(callee, git_sha, chain_context)
                .await
                .unwrap_or_default();
            if arms.len() > 1 {
                semcode::callchain::write_callee_arms(
                    &mut std::io::stdout(),
                    &arms,
                    &root_facts,
                    down_levels,
                    true,
                )?;
                continue;
            }

            // Show callee details if available
            if let Ok(Some(chosen)) = db
                .find_function_git_aware_reporting(callee, git_sha, chain_context)
                .await
                .map(|resolution| resolution.chosen())
            {
                // One of several definitions, where the name has several.
                // The owner says which one this is.
                let marker = match chosen.others.len() {
                    0 => String::new(),
                    others => format!(
                        " [1 of {} definitions{}]",
                        others + 1,
                        chosen
                            .function
                            .qualifier
                            .as_deref()
                            .map_or_else(String::new, |owner| format!(": {owner}")),
                    ),
                };
                let callee_func = chosen.function;
                println!(
                    "   └─ {} ({}:{}){}",
                    callee_func.return_type.bright_black(),
                    callee_func.file_path.bright_black(),
                    callee_func.line_start.to_string().bright_black(),
                    marker.yellow()
                );
            }

            // For multi-level depth, show second-level callees
            if down_levels > 1 {
                if let Ok(second_level_callees) = db
                    .get_function_callees_in(callee, git_sha, chain_context)
                    .await
                {
                    let limited_second: Vec<_> = if calls_limit == 0 {
                        second_level_callees
                    } else {
                        second_level_callees
                            .iter()
                            .take(calls_limit)
                            .cloned()
                            .collect()
                    };

                    for second_callee in limited_second.iter().take(3) {
                        println!("      └─ {}", second_callee.bright_black());
                        // Macro callees invoke their parameters: legs at
                        // the live sites, same as the first level.
                        if let Ok((legs, total, truncated)) =
                            semcode::callchain::forward_handover_display(db, git_sha, second_callee)
                                .await
                        {
                            for (actual, site_file, site_line, via, guard) in &legs {
                                let guard_text = if guard.is_empty() {
                                    String::new()
                                } else {
                                    format!(" [{guard}]")
                                };
                                println!(
                                    "        └─ {} ({}:{}) {}{}",
                                    actual.bright_black(),
                                    site_file.bright_black(),
                                    site_line,
                                    via.yellow(),
                                    guard_text.yellow()
                                );
                            }
                            let more = total.saturating_sub(legs.len());
                            // A trip shortens the total itself: the count
                            // is a lower bound, so it prints with its
                            // marker, never the count alone.
                            if more > 0 {
                                println!("        └─ ... and {more} more");
                            }
                            if truncated {
                                println!("        └─ ... (forward legs truncated by work limit)");
                            }
                        }
                    }
                    if limited_second.len() > 3 {
                        println!("      └─ ... and {} more", limited_second.len() - 3);
                    }
                }
            }

            // A macro callee invokes its parameters: the handover legs at
            // its live sites, with their call-site evidence.
            if let Ok((legs, total, truncated)) =
                semcode::callchain::forward_handover_display(db, git_sha, callee).await
            {
                for (actual, site_file, site_line, via, guard) in &legs {
                    let guard_text = if guard.is_empty() {
                        String::new()
                    } else {
                        format!(" [{guard}]")
                    };
                    println!(
                        "      └─ {} ({}:{}) {}{}",
                        actual.bright_black(),
                        site_file.bright_black(),
                        site_line,
                        via.yellow(),
                        guard_text.yellow()
                    );
                }
                let more = total.saturating_sub(legs.len());
                // A trip shortens the total itself: the count is a lower
                // bound, so it prints with its marker, never the
                // count alone.
                if more > 0 {
                    println!("      └─ ... and {more} more");
                }
                if truncated {
                    println!("      └─ ... (forward legs truncated by work limit)");
                }
            }
        }

        if calls_limit > 0 && callees.len() > calls_limit {
            println!(
                "... and {} more callees (limited by calls_limit={})",
                callees.len() - calls_limit,
                calls_limit
            );
        }
    }

    // Where the chain leaves by a member rather than by name. Without this
    // the chain simply stops: svc_handle_xprt appears with its callees and
    // nothing says that the work happens in whatever is installed in
    // svc_xprt_ops::xpo_recvfrom.
    let mut reachable: Vec<String> = vec![function_name.to_string()];
    reachable.extend(callees.iter().cloned());
    let dispatched = db.resolve_dispatches_in(&reachable, git_sha).await?;

    if !dispatched.is_empty() {
        println!("\n{}", "=== Dispatches ===".bold().blue());

        for from in &reachable {
            let Some(sites) = dispatched.get(from) else {
                continue;
            };

            for site in sites {
                let where_ = format!("{}:{}", site.file_path, site.line);
                println!(
                    "{} {}->{} ({})",
                    if from == function_name {
                        from.cyan().to_string()
                    } else {
                        from.bright_black().to_string()
                    },
                    site.receiver_expr.bright_black(),
                    site.member.cyan(),
                    where_.bright_black()
                );
                if let Some(kind) = site.lsm_kind {
                    println!(
                        "      {}",
                        semcode::callchain::lsm_dispatch_phrase(kind).bright_black()
                    );
                }

                for target in site.targets.iter().take(3) {
                    println!("   └─ {}", target.yellow());
                }
                if site.targets.len() > 3 {
                    // A typed row names definitions, never installations.
                    if site.typed_method {
                        println!(
                            "   └─ {} more of {} defined as {}::{}, see `func {}::{}`",
                            (site.targets.len() - 3).to_string().yellow(),
                            site.targets.len(),
                            site.container_type,
                            site.member,
                            site.container_type,
                            site.member
                        );
                    } else {
                        println!(
                            "   └─ {} more of {} installed in {}::{}, see `implementors {}.{}`",
                            (site.targets.len() - 3).to_string().yellow(),
                            site.targets.len(),
                            site.container_type,
                            site.member,
                            site.container_type,
                            site.member
                        );
                    }
                }
            }
        }
    }

    // Summary
    println!("\n{}", "=== Summary ===".bold().green());
    println!("Total direct callers: {}", callers.len());
    println!("Total direct callees: {}", callees.len());

    // Typed rows are direct calls, not dispatches: dispatching sites
    // and method call sites get their own summary lines.
    let dispatching = reached_through_pointer
        .shown
        .saturating_sub(reached_through_pointer.direct_shown);
    if dispatching > 0 {
        println!("Dispatching sites that reach it: {dispatching}");
    }
    if reached_through_pointer.direct_shown > 0 {
        println!(
            "Method call sites that reach it: {}",
            reached_through_pointer.direct_shown
        );
    }

    if callers.is_empty()
        && callees.is_empty()
        && dispatched.is_empty()
        && reached_through_pointer.shown == 0
        && reached_through_pointer.by_name_only == 0
        && dispatched.is_empty()
    {
        println!(
            "{} This function is isolated (no callers or callees)",
            "Info:".yellow()
        );
    }

    Ok(())
}

pub async fn handle_command(
    parts: &[&str],
    db: &DatabaseManager,
    git_repo_path: &str,
    model_path: &Option<String>,
    target_branch: &Option<String>,
) -> Result<bool> {
    // Handle commit command first (before parse_git_sha) since it uses --git differently
    if parts[0] == "commit" {
        // Check for help flag first
        if parts.len() > 1 && (parts[1] == "-h" || parts[1] == "--help") {
            println!("{}", "Usage: commit [-v] [--git <range>] [-f <regex>] [-s <regex>] [-r <regex>] [-g <regex>] [-p <path_regex>] [--limit <N>] [--reachable <sha>] [<git_ref>]".cyan());
            println!("  Query git commit metadata from the database\n");
            println!("{}", "Modes:".bold());
            println!("  commit                    - Show all commits from database");
            println!(
                "  commit --git <range>      - Show commits in git range (e.g., HEAD~10..HEAD)"
            );
            println!(
                "  commit <git_ref>          - Show specific commit (e.g., HEAD, abc123, v1.0)\n"
            );
            println!("{}", "Options:".bold());
            println!("  -v                        - Show verbose output with full diff");
            println!("  -f <regex>                - Filter by regex pattern on author name/email");
            println!("                              (can be used multiple times for OR logic)");
            println!("  -s <regex>                - Filter by regex pattern on subject");
            println!("                              (can be used multiple times for OR logic)");
            println!("  -r <regex>                - Filter by regex pattern on message + diff");
            println!("                              (can be used multiple times for AND logic)");
            println!("  -g <regex>                - Filter by regex pattern on symbol list");
            println!("                              (can be used multiple times for AND logic)");
            println!("  -p <path_regex>           - Filter by regex pattern on file paths");
            println!("                              (can be used multiple times for OR logic)");
            println!("  --limit <N>               - Limit number of results (default: 50, 0 = unlimited)");
            println!(
                "  --reachable <sha>         - Filter to commits reachable from the given SHA"
            );
            println!("  -h, --help                - Show this help message\n");
            println!("{}", "Examples:".bold());
            println!(
                "  commit                                      # Show all commits (limited to 50)"
            );
            println!("  commit --limit 100                          # Show first 100 commits");
            println!(
                "  commit --limit 0                            # Show all commits (unlimited)"
            );
            println!("  commit HEAD                                 # Show HEAD commit metadata");
            println!("  commit abc123                               # Show specific commit");
            println!("  commit -v HEAD                              # Show HEAD with full diff");
            println!("  commit --git HEAD~10..HEAD                  # Show commits in range");
            println!(
                "  commit -f \"torvalds\"                        # Show commits by Linus Torvalds"
            );
            println!("  commit -f \"@kernel.org\"                     # Show commits from kernel.org authors");
            println!("  commit -s \"fix\"                             # Show commits with 'fix' in subject");
            println!("  commit --git HEAD~100..HEAD -r \"malloc\"     # Filter range by regex");
            println!("  commit -r \"bug\" -r \"fix\"                     # Show commits matching both patterns");
            println!("  commit -g \"malloc\" -g \"free\"                # Show commits with both symbols");
            println!("  commit -p \"mm/.*\\.c\"                        # Show commits touching mm/*.c files");
            println!(
                "  commit --reachable HEAD                     # Show commits reachable from HEAD"
            );
            println!("  commit --git HEAD~50..HEAD -r \"memory leak\" # Filter range by pattern");
            println!("\n{}", "Notes:".bold());
            println!("  - Author filters (-f): ANY pattern must match (OR logic)");
            println!("  - Subject filters (-s): ANY pattern must match (OR logic)");
            println!("  - Regex filters (-r): ALL patterns must match (AND logic)");
            println!("  - Symbol filters (-g): ALL patterns must match (AND logic)");
            println!("  - Path filters (-p): ANY pattern must match (OR logic)");
            println!("  - Use --limit 0 for unlimited results");
            return Ok(false);
        }

        // Parse -v, --git, -f, -s, -r, -g, -p, --limit, and --reachable flags
        let mut verbose = false;
        let mut git_range = None;
        let mut author_patterns = Vec::new();
        let mut subject_patterns = Vec::new();
        let mut regex_patterns = Vec::new();
        let mut symbol_patterns = Vec::new();
        let mut path_patterns = Vec::new();
        let mut limit = 50; // Default display limit
        let mut reachable_sha = None;
        let mut git_ref_parts = Vec::new();
        let mut i = 1;

        while i < parts.len() {
            if parts[i] == "-v" {
                verbose = true;
                i += 1;
            } else if parts[i] == "--git" && i + 1 < parts.len() {
                git_range = Some(parts[i + 1].to_string());
                i += 2;
            } else if parts[i] == "-f" && i + 1 < parts.len() {
                author_patterns.push(parts[i + 1].to_string());
                i += 2;
            } else if parts[i] == "-s" && i + 1 < parts.len() {
                subject_patterns.push(parts[i + 1].to_string());
                i += 2;
            } else if parts[i] == "-r" && i + 1 < parts.len() {
                regex_patterns.push(parts[i + 1].to_string());
                i += 2;
            } else if parts[i] == "-g" && i + 1 < parts.len() {
                symbol_patterns.push(parts[i + 1].to_string());
                i += 2;
            } else if parts[i] == "-p" && i + 1 < parts.len() {
                path_patterns.push(parts[i + 1].to_string());
                i += 2;
            } else if parts[i] == "--limit" && i + 1 < parts.len() {
                match parts[i + 1].parse::<usize>() {
                    Ok(n) => {
                        limit = n;
                        i += 2;
                    }
                    Err(_) => {
                        println!("{} Invalid limit value: {}", "Error:".red(), parts[i + 1]);
                        return Ok(false);
                    }
                }
            } else if parts[i] == "--reachable" && i + 1 < parts.len() {
                reachable_sha = Some(parts[i + 1].to_string());
                i += 2;
            } else {
                git_ref_parts.extend_from_slice(&parts[i..]);
                break;
            }
        }

        if git_ref_parts.is_empty() && git_range.is_none() {
            // No arguments provided - show all commits from database
            let params = ShowAllCommitsParams {
                verbose,
                author_patterns: &author_patterns,
                subject_patterns: &subject_patterns,
                regex_patterns: &regex_patterns,
                symbol_patterns: &symbol_patterns,
                path_patterns: &path_patterns,
                limit,
                reachable_sha: reachable_sha.as_deref(),
                git_repo_path,
            };
            show_all_commits(db, &params).await?;
        } else if let Some(range) = git_range {
            let range_params = ShowAllCommitsParams {
                verbose,
                author_patterns: &author_patterns,
                subject_patterns: &subject_patterns,
                regex_patterns: &regex_patterns,
                symbol_patterns: &symbol_patterns,
                path_patterns: &path_patterns,
                limit,
                reachable_sha: reachable_sha.as_deref(),
                git_repo_path,
            };
            show_commit_range(db, &range, &range_params).await?;
        } else {
            let git_ref = git_ref_parts.join(" ");
            let metadata_params = ShowCommitMetadataParams {
                verbose,
                author_patterns: &author_patterns,
                subject_patterns: &subject_patterns,
                regex_patterns: &regex_patterns,
                symbol_patterns: &symbol_patterns,
                path_patterns: &path_patterns,
                reachable_sha: reachable_sha.as_deref(),
                git_repo_path,
            };
            show_commit_metadata(db, &git_ref, &metadata_params).await?;
        }

        return Ok(false); // Continue the loop
    }

    // Parse potential git SHA first (for all other commands)
    let (parts, git_sha) = parse_git_sha(parts, git_repo_path, target_branch)?;

    match parts[0] {
        "quit" | "exit" | "q" => {
            println!("Goodbye!");
            return Ok(true); // Signal to exit
        }
        "help" | "h" | "?" => {
            print_help();
        }
        "func" | "function" | "f" => {
            // Parse only -v flag (git_sha already parsed by main handler)
            let (parsed_parts, verbose) = parse_verbose_flag(&parts);

            if parsed_parts.len() < 2 {
                println!("{}", "Usage: func [-v] [--git <sha>] <name>".red());
                println!("  Search for a function by name, optionally at a specific git commit");
                println!(
                    "  -v: Show verbose output with all calls/callers (default: truncate at 25)"
                );
            } else {
                let name = parsed_parts[1..].join(" ");
                query_function_or_macro_verbose(db, &name, &git_sha, verbose).await?;
            }
        }
        "type" | "ty" => {
            if parts.len() < 2 {
                println!("{}", "Usage: type [--git <sha>] <name>".red());
                println!("  Search for a type by name, optionally at a specific git commit");
            } else {
                let name = parts[1..].join(" ");
                query_type_or_typedef(db, &name, &git_sha).await?;
            }
        }
        "file_survey" | "survey" => {
            if parts.len() < 2 {
                println!("{}", "Usage: file_survey <path>".red());
                println!("  Show compact syntactic structure for one source file");
            } else {
                let path = parts[1..].join(" ");
                let output = survey_file_json_with_references(
                    std::path::Path::new(git_repo_path),
                    std::path::Path::new(&path),
                    db,
                    &git_sha,
                )
                .await?;
                println!("{output}");
            }
        }
        "grep" => {
            if parts.len() < 2 {
                println!("{}", "Usage: grep [--git <sha>] [-v] [-p <path_regex>] [--limit <N>] <regex_pattern>".red());
                println!("  Search function bodies using regex patterns, optionally at a specific git commit");
                println!(
                    "  --git <sha>: Search at specific git commit (defaults to current git HEAD)"
                );
                println!("  -v: Show full function body (default shows only matching lines)");
                println!("  -p <path_regex>: Filter results to files matching the path regex (defaults to unlimited)");
                println!("  --limit <N>: Limit number of results (default: 100, 0 = unlimited)");
                println!("  Example: grep \"malloc\\\\(.*\\\\)\"");
                println!("  Example: grep --git abc123 \"malloc\"");
                println!("  Example: grep -v \"if.*==.*NULL\"");
                println!("  Example: grep -p \"src/.*\\\\.c\" \"malloc\"");
                println!("  Example: grep --limit 50 \"function_call\"");
                println!("  Example: grep --limit 0 \"unlimited_search\"");
                println!("  Example: grep -p \"src/.*\\\\.c\" --limit 25 \"malloc\" # limit applies to filtered results");
            } else {
                // Parse -v, -p, and --limit flags
                let mut verbose = false;
                let mut path_pattern = None;
                let mut limit = 100; // Default limit
                let mut explicit_limit = false;
                let mut pattern_parts = Vec::new();
                let mut i = 1;

                while i < parts.len() {
                    if parts[i] == "-v" {
                        verbose = true;
                        i += 1;
                    } else if parts[i] == "-p" && i + 1 < parts.len() {
                        path_pattern = Some(parts[i + 1].to_string());
                        i += 2;
                    } else if parts[i] == "--limit" && i + 1 < parts.len() {
                        match parts[i + 1].parse::<usize>() {
                            Ok(n) => {
                                limit = n;
                                explicit_limit = true;
                                i += 2;
                            }
                            Err(_) => {
                                println!(
                                    "{} Invalid limit value: {}",
                                    "Error:".red(),
                                    parts[i + 1]
                                );
                                return Ok(false);
                            }
                        }
                    } else {
                        pattern_parts.extend_from_slice(&parts[i..]);
                        break;
                    }
                }

                // If -p is used and no explicit limit was set, use unlimited (0)
                // When -p is used, any limit applies to the path-filtered results
                if path_pattern.is_some() && !explicit_limit {
                    limit = 0;
                }

                if pattern_parts.is_empty() {
                    println!("{}", "Usage: grep [--git <sha>] [-v] [-p <path_regex>] [--limit <N>] <regex_pattern>".red());
                } else {
                    let pattern = pattern_parts.join(" ");
                    match grep_function_bodies(
                        db,
                        &pattern,
                        verbose,
                        path_pattern.as_deref(),
                        limit,
                        &git_sha,
                    )
                    .await
                    {
                        Ok(()) => {}
                        Err(e) => {
                            println!("{} {}", "Error:".red(), e);
                            println!(
                                "{} Check your regex pattern syntax and try again.",
                                "Hint:".yellow()
                            );
                        }
                    }
                }
            }
        }
        "vgrep" => {
            if parts.len() < 2 {
                println!(
                    "{}",
                    "Usage: vgrep [--git <sha>] [-p <path_regex>] [--limit <N>] <query_text>".red()
                );
                println!(
                    "  Search for functions similar to the provided text using semantic vectors"
                );
                println!(
                    "  --git <sha>: Search at specific git commit (defaults to current git HEAD)"
                );
                println!("  -p <path_regex>: Filter results to files matching the path regex");
                println!("  --limit <N>: Limit number of results (default: 10, max: 100)");
                println!("  Example: vgrep \"memory allocation function\"");
                println!("  Example: vgrep --limit 5 \"string comparison\"");
                println!("  Example: vgrep -p \"src/.*\\\\.c\" \"hash table lookup\"");
                println!("  Example: vgrep --git abc123 \"hash table lookup\"");
                println!(
                    "  Note: Requires vectors to be generated first with 'semcode-index --vectors'"
                );
            } else {
                // Parse --limit and -p flags
                let mut limit = 10; // default
                let mut file_pattern = None;
                let mut query_parts = Vec::new();
                let mut i = 1;

                while i < parts.len() {
                    if parts[i] == "--limit" && i + 1 < parts.len() {
                        match parts[i + 1].parse::<usize>() {
                            Ok(n) => {
                                limit = n.min(100); // Cap at 100
                                i += 2;
                            }
                            Err(_) => {
                                println!(
                                    "{} Invalid limit value: {}",
                                    "Error:".red(),
                                    parts[i + 1]
                                );
                                return Ok(false);
                            }
                        }
                    } else if parts[i] == "-p" && i + 1 < parts.len() {
                        file_pattern = Some(parts[i + 1].to_string());
                        i += 2;
                    } else {
                        query_parts.extend_from_slice(&parts[i..]);
                        break;
                    }
                }

                if query_parts.is_empty() {
                    println!(
                        "{}",
                        "Usage: vgrep [--git <sha>] [-p <path_regex>] [--limit <N>] <query_text>"
                            .red()
                    );
                } else {
                    let query_text = query_parts.join(" ");
                    vgrep_similar_functions(
                        db,
                        &query_text,
                        limit,
                        file_pattern.as_deref(),
                        model_path,
                    )
                    .await?;
                }
            }
        }
        "vcommit" => {
            if parts.len() < 2 {
                println!(
                    "{}",
                    "Usage: vcommit [--git <range>] [-f <regex>] [-s <regex>] [-r <regex>] [-g <regex>] [-p <path_regex>] [--limit <N=200>] [--reachable <sha>] <query_text>".red()
                );
                println!(
                    "  Search for commits similar to the provided text using semantic vectors"
                );
                println!("  --git <range>: Filter to commits in git range (e.g., HEAD~100..HEAD)");
                println!("  -f <regex>: Filter results by regex pattern on author name/email (can be used multiple times for OR logic)");
                println!("  -s <regex>: Filter results by regex pattern on subject (can be used multiple times for OR logic)");
                println!("  -r <regex>: Filter results by regex pattern on message + diff (can be used multiple times for AND logic)");
                println!("  -g <regex>: Filter results by regex pattern on symbol list (can be used multiple times for AND logic)");
                println!("  -p <path_regex>: Filter results by regex pattern on file paths (can be used multiple times for OR logic)");
                println!("  --limit <N>: Limit number of results (default: 200, max: 500)");
                println!("  --reachable <sha>: Filter to commits reachable from the given SHA");
                println!("  Example: vcommit \"fix memory leak\"");
                println!("  Example: vcommit --limit 5 \"refactor parser\"");
                println!("  Example: vcommit -f \"torvalds\" \"kernel patch\"");
                println!("  Example: vcommit -s \"fix\" \"bug fix\"");
                println!("  Example: vcommit -r \"buffer.*overflow\" \"security fix\"");
                println!("  Example: vcommit -g \"malloc\" -g \"free\" \"memory management\"  # Both symbols must be in commit");
                println!("  Example: vcommit -p \"mm/.*\\\\.c\" \"memory subsystem changes\"  # Only commits touching mm/*.c files");
                println!("  Example: vcommit --git HEAD~50..HEAD \"performance\"");
                println!("  Example: vcommit --reachable HEAD \"performance\"  # Only commits reachable from HEAD");
                println!("  Example: vcommit --git HEAD~100..HEAD -r \"malloc\" -r \"free\" --limit 20 \"memory management\"  # Both patterns must match");
                println!(
                    "  Note: Requires commit vectors to be generated first with 'semcode-index --vectors'"
                );
            } else {
                // Parse --git, --limit, -f, -s, -r, -g, -p, and --reachable flags
                let mut limit = 200; // default
                let mut author_patterns = Vec::new();
                let mut subject_patterns = Vec::new();
                let mut regex_patterns = Vec::new();
                let mut symbol_patterns = Vec::new();
                let mut path_patterns = Vec::new();
                let mut git_range = None;
                let mut reachable_sha = None;
                let mut query_parts = Vec::new();
                let mut i = 1;

                while i < parts.len() {
                    if parts[i] == "--limit" && i + 1 < parts.len() {
                        match parts[i + 1].parse::<usize>() {
                            Ok(n) => {
                                limit = n.min(500); // Cap at 500
                                i += 2;
                            }
                            Err(_) => {
                                println!(
                                    "{} Invalid limit value: {}",
                                    "Error:".red(),
                                    parts[i + 1]
                                );
                                return Ok(false);
                            }
                        }
                    } else if parts[i] == "-f" && i + 1 < parts.len() {
                        author_patterns.push(parts[i + 1].to_string());
                        i += 2;
                    } else if parts[i] == "-s" && i + 1 < parts.len() {
                        subject_patterns.push(parts[i + 1].to_string());
                        i += 2;
                    } else if parts[i] == "-r" && i + 1 < parts.len() {
                        regex_patterns.push(parts[i + 1].to_string());
                        i += 2;
                    } else if parts[i] == "-g" && i + 1 < parts.len() {
                        symbol_patterns.push(parts[i + 1].to_string());
                        i += 2;
                    } else if parts[i] == "-p" && i + 1 < parts.len() {
                        path_patterns.push(parts[i + 1].to_string());
                        i += 2;
                    } else if parts[i] == "--git" && i + 1 < parts.len() {
                        git_range = Some(parts[i + 1].to_string());
                        i += 2;
                    } else if parts[i] == "--reachable" && i + 1 < parts.len() {
                        reachable_sha = Some(parts[i + 1].to_string());
                        i += 2;
                    } else {
                        query_parts.extend_from_slice(&parts[i..]);
                        break;
                    }
                }

                if query_parts.is_empty() {
                    println!(
                        "{}",
                        "Usage: vcommit [--git <range>] [-f <regex>] [-s <regex>] [-r <regex>] [-g <regex>] [-p <path_regex>] [--limit <N=200>] [--reachable <sha>] <query_text>"
                            .red()
                    );
                } else {
                    let query_text = query_parts.join(" ");
                    let params = VCommitParams {
                        query_text: &query_text,
                        limit,
                        author_patterns: &author_patterns,
                        subject_patterns: &subject_patterns,
                        regex_patterns: &regex_patterns,
                        symbol_patterns: &symbol_patterns,
                        path_patterns: &path_patterns,
                        git_range: git_range.as_deref(),
                        reachable_sha: reachable_sha.as_deref(),
                        git_repo_path,
                        model_path,
                    };
                    vcommit_similar_commits(db, &params).await?;
                }
            }
        }
        "vlore" => {
            if parts.len() < 2 {
                println!(
                    "{}",
                    "Usage: vlore [-v] [-f <from_regex>] [-s <subject_regex>] [-b <body_regex>] [-g <symbols_regex>] [-o <output_file>] [--limit <N=20>] [--since <date>] [--until <date>] <query_text>"
                        .red()
                );
                println!(
                    "  Search for lore emails similar to the provided text using semantic vectors"
                );
                println!("  -v: Show full message body (default shows first 10 lines)");
                println!(
                    "  -f <regex>: Filter results by regex pattern on from field (can be used multiple times for OR logic)"
                );
                println!(
                    "  -s <regex>: Filter results by regex pattern on subject (can be used multiple times for OR logic)"
                );
                println!(
                    "  -b <regex>: Filter results by regex pattern on message body (can be used multiple times for OR logic)"
                );
                println!(
                    "  -g <regex>: Filter results by regex pattern on symbols (can be used multiple times for OR logic)"
                );
                println!("  -o <file>: Write output to file instead of stdout");
                println!("  --limit <N>: Limit number of results (default: 20, max: 100)");
                println!("  --since <date>: Only show emails from this date onwards");
                println!("  --until <date>: Only show emails up to this date");
                println!("  Date formats: 'yesterday', 'N days ago', 'N weeks ago', 'YYYY-MM-DD'");
                println!("  Example: vlore \"memory leak fix\"");
                println!("  Example: vlore -v --limit 10 \"performance optimization\"");
                println!("  Example: vlore -f \"torvalds\" \"merge pull request\"");
                println!("  Example: vlore --since \"1 week ago\" \"kernel patch\"");
                println!(
                    "  Example: vlore --since \"2024-01-01\" --until \"2024-11-13\" \"bug fix\""
                );
                println!("  Example: vlore -s \"RFC\" -s \"PATCH\" \"new feature\"");
                println!("  Example: vlore -b \"Signed-off-by.*Linus\" \"kernel patch\"");
                println!("  Example: vlore -g \"malloc\" \"memory management\"");
                println!("  Example: vlore -t \"netdev@vger.kernel.org\" \"network patch\"");
                println!("  Example: vlore -v -o results.txt \"memory management\"");
                println!(
                    "  Note: Requires lore vectors to be generated first with 'semcode-index --lore <url> --vectors'"
                );
            } else {
                // Parse -v, -f, -s, -b, -g, -t, -o, --limit, --since, and --until flags
                let mut verbose = false;
                let mut limit = 20; // default
                let mut from_patterns = Vec::new();
                let mut subject_patterns = Vec::new();
                let mut body_patterns = Vec::new();
                let mut symbols_patterns = Vec::new();
                let mut recipients_patterns = Vec::new();
                let mut output_file: Option<String> = None;
                let mut since_date_str: Option<String> = None;
                let mut until_date_str: Option<String> = None;
                let mut query_parts = Vec::new();
                let mut i = 1;

                while i < parts.len() {
                    if parts[i] == "-v" {
                        verbose = true;
                        i += 1;
                    } else if parts[i] == "--limit" && i + 1 < parts.len() {
                        match parts[i + 1].parse::<usize>() {
                            Ok(n) => {
                                limit = n.min(100); // Cap at 100
                                i += 2;
                            }
                            Err(_) => {
                                println!(
                                    "{} Invalid limit value: {}",
                                    "Error:".red(),
                                    parts[i + 1]
                                );
                                return Ok(false);
                            }
                        }
                    } else if parts[i] == "--since" && i + 1 < parts.len() {
                        since_date_str = Some(parts[i + 1].to_string());
                        i += 2;
                    } else if parts[i] == "--until" && i + 1 < parts.len() {
                        until_date_str = Some(parts[i + 1].to_string());
                        i += 2;
                    } else if parts[i] == "-f" && i + 1 < parts.len() {
                        from_patterns.push(parts[i + 1].to_string());
                        i += 2;
                    } else if parts[i] == "-s" && i + 1 < parts.len() {
                        subject_patterns.push(parts[i + 1].to_string());
                        i += 2;
                    } else if parts[i] == "-b" && i + 1 < parts.len() {
                        body_patterns.push(parts[i + 1].to_string());
                        i += 2;
                    } else if parts[i] == "-g" && i + 1 < parts.len() {
                        symbols_patterns.push(parts[i + 1].to_string());
                        i += 2;
                    } else if parts[i] == "-t" && i + 1 < parts.len() {
                        recipients_patterns.push(parts[i + 1].to_string());
                        i += 2;
                    } else if parts[i] == "-o" && i + 1 < parts.len() {
                        output_file = Some(parts[i + 1].to_string());
                        i += 2;
                    } else {
                        query_parts.extend_from_slice(&parts[i..]);
                        break;
                    }
                }

                if query_parts.is_empty() {
                    println!(
                        "{}",
                        "Usage: vlore [-v] [-f <from_regex>] [-s <subject_regex>] [-b <body_regex>] [-g <symbols_regex>] [-t <recipients_regex>] [-o <output_file>] [--limit <N=20>] <query_text>"
                            .red()
                    );
                } else {
                    let query_text = query_parts.join(" ");

                    // Parse date strings if provided
                    let since_date = if let Some(ref date_str) = since_date_str {
                        match semcode::date_utils::parse_date(date_str) {
                            Ok(parsed) => {
                                println!("Parsed --since '{}' to '{}'", date_str, parsed);
                                Some(parsed)
                            }
                            Err(e) => {
                                println!("{} Invalid --since date: {}", "Error:".red(), e);
                                return Ok(false);
                            }
                        }
                    } else {
                        None
                    };

                    let until_date = if let Some(ref date_str) = until_date_str {
                        match semcode::date_utils::parse_date(date_str) {
                            Ok(parsed) => {
                                println!("Parsed --until '{}' to '{}'", date_str, parsed);
                                Some(parsed)
                            }
                            Err(e) => {
                                println!("{} Invalid --until date: {}", "Error:".red(), e);
                                return Ok(false);
                            }
                        }
                    } else {
                        None
                    };

                    // Handle output file if specified
                    use std::fs::File;

                    let mut file_writer: Option<File> = None;
                    if let Some(ref path) = output_file {
                        match File::create(path) {
                            Ok(f) => {
                                file_writer = Some(f);
                                println!("Writing output to: {}", path);
                            }
                            Err(e) => {
                                println!(
                                    "{} Failed to create output file '{}': {}",
                                    "Error:".red(),
                                    path,
                                    e
                                );
                                return Ok(false);
                            }
                        }
                    }

                    let params = VLoreParams {
                        query_text: &query_text,
                        limit,
                        from_patterns: &from_patterns,
                        subject_patterns: &subject_patterns,
                        body_patterns: &body_patterns,
                        symbols_patterns: &symbols_patterns,
                        recipients_patterns: &recipients_patterns,
                        since_date: since_date.as_deref(),
                        until_date: until_date.as_deref(),
                        model_path,
                    };

                    if let Some(ref mut writer) = file_writer {
                        vlore_similar_emails(db, &params, verbose, writer).await?;
                    } else {
                        vlore_similar_emails(db, &params, verbose, &mut anstream::stdout()).await?;
                    }

                    if file_writer.is_some() {
                        println!("Output written to: {}", output_file.as_ref().unwrap());
                    }
                }
            }
        }
        "callers" => {
            // Parse only -v flag (git_sha already parsed by main handler)
            let (parts, arch_pin) = parse_arch_pin(&parts);
            let (parsed_parts, verbose) = parse_verbose_flag(&parts);

            if parsed_parts.len() < 2 {
                println!(
                    "{}",
                    "Usage: callers [-v] [--git <sha>] [--arch <arch>] <function_name>".red()
                );
                println!("  Find functions that call the given function, optionally at a specific git commit");
                println!(
                    "  -v: Show verbose output with file paths, line numbers, and git file hashes"
                );
                println!("  Defaults to current git commit when in a git repository");
            } else {
                let name = parsed_parts[1..].join(" ");
                match context_for_pin(arch_pin.as_deref()) {
                    Ok(pinned) => {
                        semcode::callchain::show_callers_in(db, &name, verbose, &git_sha, pinned)
                            .await?
                    }
                    Err(e) => println!("{}", e.to_string().red()),
                }
            }
        }
        "implementors" => {
            let (parsed_parts, _verbose) = parse_verbose_flag(&parts);

            // `type.member`, or the two written separately.
            let slot: Option<(String, String)> = match parsed_parts.len() {
                2 => parsed_parts[1]
                    .split_once('.')
                    .map(|(t, m)| (t.to_string(), m.to_string())),
                3 => Some((parsed_parts[1].to_string(), parsed_parts[2].to_string())),
                _ => None,
            };

            match slot {
                Some((container_type, member))
                    if !container_type.is_empty() && !member.is_empty() =>
                {
                    // `struct file_operations` and `file_operations` name the
                    // same type; registrations are keyed by the bare name.
                    let container_type = container_type
                        .strip_prefix("struct ")
                        .unwrap_or(&container_type)
                        .to_string();
                    show_implementors(db, &container_type, &member, &git_sha).await?;
                }
                _ => {
                    println!(
                        "{}",
                        "Usage: implementors [--git <sha>] <type>.<member>".red()
                    );
                    println!("  Show the functions installed in a struct member");
                    println!("  Example: implementors file_operations.read");
                }
            }
        }
        "registrations" => {
            let (parsed_parts, _verbose) = parse_verbose_flag(&parts);

            if parsed_parts.len() < 2 {
                println!(
                    "{}",
                    "Usage: registrations [--git <sha>] <function_name>".red()
                );
                println!("  Show the struct members a function is installed in");
            } else {
                let name = parsed_parts[1..].join(" ");
                show_registrations(db, &name, &git_sha).await?;
            }
        }
        "accesses" => {
            let (parsed_parts, _verbose) = parse_verbose_flag(&parts);

            if parsed_parts.len() < 2 || parsed_parts.len() > 3 {
                println!(
                    "{}",
                    "Usage: accesses [--git <sha>] [<container>] <name>".red()
                );
                println!("  Show every recorded access of named data");
                println!("  Example: accesses ki_complete");
                println!("  Example: accesses page flags");
            } else {
                let (container, name) = if parsed_parts.len() == 3 {
                    (Some(parsed_parts[1]), parsed_parts[2].to_string())
                } else {
                    (None, parsed_parts[1].to_string())
                };
                show_data_accesses(db, &name, container, &git_sha).await?;
            }
        }
        "calls" => {
            // Parse only -v flag (git_sha already parsed by main handler)
            let (parsed_parts, verbose) = parse_verbose_flag(&parts);

            if parsed_parts.len() < 2 {
                println!(
                    "{}",
                    "Usage: calls [-v] [--git <sha>] <function_name>".red()
                );
                println!("  Find functions called by the given function, optionally at a specific git commit");
                println!(
                    "  -v: Show verbose output with file paths, line numbers, and git file hashes"
                );
                println!("  Defaults to current git commit when in a git repository");
            } else {
                let name = parsed_parts[1..].join(" ");
                show_callees(db, &name, verbose, &git_sha).await?;
            }
        }
        "callchain" => {
            let (parts, arch_pin) = parse_arch_pin(&parts);
            if parts.len() < 2 {
                println!("{}", "Usage: callchain [--git <sha>] [--up <levels>] [--down <levels>] [--calls <limit>] <function_name>".red());
                println!(
                    "  Show call chain for the given function, optionally at a specific git commit"
                );
                println!(
                    "  --up <levels>:   Number of caller levels to show (default: 2, 0 = no limit)"
                );
                println!(
                    "  --down <levels>: Number of callee levels to show (default: 5, 0 = no limit)"
                );
                println!("  --calls <limit>: Maximum calls to show per level (default: 15, 0 = no limit)");
                println!("  --arch <arch>:   Ask from one architecture, rather than from whichever definition is chosen");
            } else {
                let pinned_context = match context_for_pin(arch_pin.as_deref()) {
                    Ok(pinned) => pinned,
                    Err(e) => {
                        println!("{}", e.to_string().red());
                        return Ok(true);
                    }
                };
                // Parse --up, --down, and --calls arguments
                let mut up_levels = 2; // default
                let mut down_levels = 3; // default
                let mut calls_limit = 15; // default
                let mut function_name = String::new();
                let mut i = 1;

                while i < parts.len() {
                    if parts[i] == "--up" && i + 1 < parts.len() {
                        if let Ok(levels) = parts[i + 1].parse::<usize>() {
                            up_levels = if levels == 0 { 15 } else { levels }; // 0 means no limit (use 15 as practical max)
                            i += 2;
                        } else {
                            println!(
                                "{} Invalid number for --up: {}",
                                "Error:".red(),
                                parts[i + 1]
                            );
                            return Ok(false);
                        }
                    } else if parts[i] == "--down" && i + 1 < parts.len() {
                        if let Ok(levels) = parts[i + 1].parse::<usize>() {
                            down_levels = if levels == 0 { 15 } else { levels }; // 0 means no limit (use 15 as practical max)
                            i += 2;
                        } else {
                            println!(
                                "{} Invalid number for --down: {}",
                                "Error:".red(),
                                parts[i + 1]
                            );
                            return Ok(false);
                        }
                    } else if parts[i] == "--calls" && i + 1 < parts.len() {
                        if let Ok(limit) = parts[i + 1].parse::<usize>() {
                            calls_limit = limit; // 0 means no limit (keep as 0)
                            i += 2;
                        } else {
                            println!(
                                "{} Invalid number for --calls: {}",
                                "Error:".red(),
                                parts[i + 1]
                            );
                            return Ok(false);
                        }
                    } else {
                        if !function_name.is_empty() {
                            function_name.push(' ');
                        }
                        function_name.push_str(parts[i]);
                        i += 1;
                    }
                }

                if function_name.is_empty() {
                    println!("{} No function name specified", "Error:".red());
                    return Ok(false);
                }

                // Use the same approach as the working MCP tool - call git-aware methods directly
                match show_callchain_with_limits(
                    db,
                    &function_name,
                    &git_sha,
                    up_levels,
                    down_levels,
                    calls_limit,
                    pinned_context,
                )
                .await
                {
                    Ok(()) => {}
                    Err(e) => {
                        println!("{} Failed to show callchain: {}", "Error:".red(), e);
                    }
                }
            }
        }
        "paths" => {
            if parts.len() < 2 {
                println!("{}", "Usage: paths [--git <sha>] <function_name>".red());
                println!(
                    "  Find all paths to the given function, optionally at a specific git commit"
                );
            } else {
                let name = parts[1..].join(" ");
                find_all_paths(db, &name, &git_sha).await?;
            }
        }
        "tables" | "t" => {
            show_tables(db).await?;
        }
        "dump-functions" | "df" => {
            if parts.len() < 2 {
                println!("{}", "Usage: dump-functions <output_file>".red());
            } else {
                let output_file = parts[1..].join(" ");
                dump_functions(db, &output_file).await?;
            }
        }
        "dump-types" | "dt" => {
            if parts.len() < 2 {
                println!("{}", "Usage: dump-types <output_file>".red());
            } else {
                let output_file = parts[1..].join(" ");
                dump_types(db, &output_file).await?;
            }
        }
        "dump-typedefs" | "dtd" => {
            if parts.len() < 2 {
                println!("{}", "Usage: dump-typedefs <output_file>".red());
            } else {
                let output_file = parts[1..].join(" ");
                dump_typedefs(db, &output_file).await?;
            }
        }
        "dump-macros" | "dm" => {
            if parts.len() < 2 {
                println!("{}", "Usage: dump-macros <output_file>".red());
            } else {
                let output_file = parts[1..].join(" ");
                dump_macros(db, &output_file).await?;
            }
        }
        "dump-calls" | "dc" => {
            if parts.len() < 2 {
                println!("{}", "Usage: dump-calls <output_file>".red());
            } else {
                let output_file = parts[1..].join(" ");
                dump_calls(db, &output_file).await?;
            }
        }
        "dump-processed-files" | "dpf" => {
            if parts.len() < 2 {
                println!("{}", "Usage: dump-processed-files <output_file>".red());
            } else {
                let output_file = parts[1..].join(" ");
                dump_processed_files(db, &output_file).await?;
            }
        }
        "dump-content" | "dcont" => {
            if parts.len() < 2 {
                println!("{}", "Usage: dump-content <output_file>".red());
                println!("  Export the content table to JSON with hashes converted to hex strings");
            } else {
                let output_file = parts[1..].join(" ");
                dump_content(db, &output_file).await?;
            }
        }
        "dump-symbol-filename" | "dsf" => {
            if parts.len() < 2 {
                println!("{}", "Usage: dump-symbol-filename <output_file>".red());
                println!("  Export all symbol-filename pairs to JSON");
            } else {
                let output_file = parts[1..].join(" ");
                dump_symbol_filename(db, &output_file).await?;
            }
        }
        "dump-git-commits" | "dgc" => {
            if parts.len() < 2 {
                println!("{}", "Usage: dump-git-commits <output_file>".red());
                println!("  Export all git commit metadata to JSON");
            } else {
                let output_file = parts[1..].join(" ");
                dump_git_commits(db, &output_file).await?;
            }
        }
        "dump-lore" | "dlore" => {
            if parts.len() < 2 {
                println!("{}", "Usage: dump-lore <output_file>".red());
                println!("  Export all lore emails to JSON");
            } else {
                let output_file = parts[1..].join(" ");
                dump_lore(db, &output_file).await?;
            }
        }
        "lore-info" => {
            // Show lore table and index information
            match db.get_lore_table_info().await {
                Ok(info) => println!("{}", info),
                Err(e) => println!("{} Failed to get lore info: {}", "Error:".red(), e),
            }
        }
        "dig" => {
            if parts.len() < 2 {
                println!(
                    "{}",
                    "Usage: dig [-v] [-a] [--thread] [--replies] [--replies-only] [--snip] [--since <date>] [--until <date>] [--mbox] [-o <file>] <commit>"
                        .red()
                );
                println!("  Search for lore emails related to a git commit");
                println!("  Orders results by date, newest first");
                println!("  Options:");
                println!("    -v              Show full message body");
                println!("    -a              Show all duplicate results (not just most recent)");
                println!("    --thread        Show full thread for each result (use with -a)");
                println!(
                    "    --replies       Show only replies to the commit email (not full thread)"
                );
                println!(
                    "    --replies-only  Output ONLY the reply emails (skip original patches)"
                );
                println!("    --since <date>  Only show emails from this date onwards");
                println!("    --until <date>  Only show emails up to this date");
                println!("    --mbox          Output in MBOX format (full headers and body)");
                println!("    --snip          Snip quoted text, keeping 6 lines of context");
                println!("    -o <file>       Write output to file instead of stdout");
                println!("  Date formats: 'yesterday', 'N days ago', 'N weeks ago', 'YYYY-MM-DD'");
                println!("  Examples:");
                println!("    dig HEAD                    # Show most recent match thread");
                println!("    dig -v abc123               # Show most recent match with body");
                println!("    dig -a v6.5                 # Show all matches (summary)");
                println!("    dig -a --thread HEAD        # Show all matches with full threads");
                println!(
                    "    dig -v -a --thread abc123   # Show all matches with threads and bodies"
                );
                println!(
                    "    dig --since \"1 week ago\" HEAD  # Show recent emails for HEAD commit"
                );
                println!("    dig --mbox -o emails.mbox HEAD  # Export to MBOX file");
            } else {
                // Parse flags directly in a loop
                let mut verbose_level = 0;
                let mut show_all = false;
                let mut show_thread = false;
                let mut show_replies = false;
                let mut replies_only = false;
                let mut snip_output = false;
                let mut since_date_str: Option<String> = None;
                let mut until_date_str: Option<String> = None;
                let mut mbox_output = false;
                let mut output_file: Option<String> = None;
                let mut commit_ish: Option<&str> = None;
                let mut i = 1;

                while i < parts.len() {
                    match parts[i] {
                        "-v" => {
                            verbose_level = 1;
                            i += 1;
                        }
                        "-a" => {
                            show_all = true;
                            i += 1;
                        }
                        "--thread" => {
                            show_thread = true;
                            i += 1;
                        }
                        "--replies" => {
                            show_replies = true;
                            i += 1;
                        }
                        "--replies-only" => {
                            replies_only = true;
                            i += 1;
                        }
                        "--since" if i + 1 < parts.len() => {
                            since_date_str = Some(parts[i + 1].to_string());
                            i += 2;
                        }
                        "--until" if i + 1 < parts.len() => {
                            until_date_str = Some(parts[i + 1].to_string());
                            i += 2;
                        }
                        "--mbox" => {
                            mbox_output = true;
                            i += 1;
                        }
                        "--snip" => {
                            snip_output = true;
                            i += 1;
                        }
                        "-o" if i + 1 < parts.len() => {
                            output_file = Some(parts[i + 1].to_string());
                            i += 2;
                        }
                        _ => {
                            // Assume it's the commit argument
                            commit_ish = Some(parts[i]);
                            i += 1;
                        }
                    }
                }

                if let Some(commit_ref) = commit_ish {
                    // Parse dates using the date_utils module
                    let since_date = if let Some(date_str) = since_date_str {
                        match semcode::date_utils::parse_date(&date_str) {
                            Ok(parsed) => Some(parsed),
                            Err(e) => {
                                println!(
                                    "{} Invalid --since date '{}': {}",
                                    "Error:".red(),
                                    date_str,
                                    e
                                );
                                return Ok(false);
                            }
                        }
                    } else {
                        None
                    };

                    let until_date = if let Some(date_str) = until_date_str {
                        match semcode::date_utils::parse_date(&date_str) {
                            Ok(parsed) => Some(parsed),
                            Err(e) => {
                                println!(
                                    "{} Invalid --until date '{}': {}",
                                    "Error:".red(),
                                    date_str,
                                    e
                                );
                                return Ok(false);
                            }
                        }
                    } else {
                        None
                    };

                    // Handle output file if specified
                    use std::fs::File;

                    let mut file_writer: Option<File> = None;
                    if let Some(ref path) = output_file {
                        match File::create(path) {
                            Ok(f) => {
                                file_writer = Some(f);
                                println!("Writing output to: {}", path);
                            }
                            Err(e) => {
                                println!(
                                    "{} Failed to create output file '{}': {}",
                                    "Error:".red(),
                                    path,
                                    e
                                );
                                return Ok(false);
                            }
                        }
                    }

                    // --thread and --replies are mutually exclusive
                    if show_thread && show_replies {
                        println!(
                            "{} --thread and --replies are mutually exclusive",
                            "Error:".red()
                        );
                        return Ok(false);
                    }

                    let options = LoreSearchOptions {
                        verbose: verbose_level,
                        show_thread,
                        show_replies,
                        replies_only,
                        since_date: since_date.as_deref(),
                        until_date: until_date.as_deref(),
                        mbox_output,
                        snip_output,
                    };

                    if let Some(ref mut writer) = file_writer {
                        dig_lore_by_commit_to_writer(
                            db,
                            commit_ref,
                            git_repo_path,
                            show_all,
                            &options,
                            writer,
                        )
                        .await?;
                    } else {
                        lore_search_by_commit(db, commit_ref, git_repo_path, show_all, &options)
                            .await?;
                    }
                } else {
                    println!("{}", "Usage: dig [-v] [-a] [--thread] [--replies] [--replies-only] [--snip] [--since <date>] [--until <date>] [--mbox] [-o <file>] <commit>".red());
                    println!("  Missing commit argument");
                }
            }
        }
        "lore" => {
            if parts.len() < 2 {
                println!("{}", "Usage: lore [-v] [-m <message_id>] [-f <regex>] [-s <regex>] [-b <regex>] [-t <regex>] [-g <regex>] [--limit <N>] [--since <date>] [--until <date>] [--thread] [--replies] [--mbox] [-o <output_file>]".red());
                println!("  Search lore emails with regex filters");
                println!("  Options:");
                println!("    -v              Show full message body");
                println!("    -m <msg_id>     Get email by exact message_id (no regex)");
                println!(
                    "    -f <regex>      Filter by from field (can use multiple times for OR)"
                );
                println!(
                    "    -s <regex>      Filter by subject field (can use multiple times for OR)"
                );
                println!(
                    "    -b <regex>      Filter by body field (can use multiple times for OR)"
                );
                println!("    -t <regex>      Filter by recipients field (can use multiple times for OR)");
                println!(
                    "    -g <regex>      Filter by symbols field (can use multiple times for OR)"
                );
                println!("    --limit <N>     Limit number of results (0=unlimited, default: 100)");
                println!("    --since <date>  Only show emails from this date onwards");
                println!("    --until <date>  Only show emails up to this date");
                println!("    --thread        Show full thread (root to all descendants) for each matching email");
                println!(
                    "    --replies       Show all replies/subthreads under each matching email"
                );
                println!("    --mbox          Output in MBOX format (full headers and body)");
                println!("    -o <file>       Write output to file instead of stdout");
                println!("  Date formats: 'yesterday', 'N days ago', 'N weeks ago', 'YYYY-MM-DD'");
                println!("  Multiple conditions:");
                println!("    Same field (OR):   lore -f torvalds -f gregkh     - From torvalds OR gregkh");
                println!("    Different fields:  lore -f torvalds -b btrfs      - From torvalds AND body contains btrfs");
                println!("  Examples:");
                println!("    lore -s \"memory leak\"");
                println!("    lore -v -s \"performance\" --limit 50");
                println!("    lore --since \"1 week ago\" -s \"PATCH\"");
                println!("    lore --since \"2024-01-01\" --until \"2024-11-13\" -b \"bug fix\"");
                println!("    lore -f \"torvalds@linux-foundation.org\"");
                println!("    lore -t \"netdev@vger.kernel.org\"");
                println!("    lore -b \"Signed-off-by.*Linus\"");
                println!("    lore -g \"malloc\"");
                println!("    lore -g \"struct.*page\"");
                println!("    lore -m \"<20241201120000.12345@kernel.org>\"");
                println!("    lore -m \"<msg-id>\" --replies             - Show all replies under this message");
                println!("    lore -v -f \"torvalds\" --thread            - Show full threads for matches");
                println!("    lore -s \"memory leak\" --replies           - Show replies to matching messages");
                println!("    lore -v -s \"memory leak\" --thread --limit 5");
                println!("    lore -o results.txt -s \"memory leak\"");
                println!("    lore -b btrfs -f clm@meta.com              - Body contains btrfs AND from clm@meta.com");
                println!("    lore -f torvalds -f gregkh -b \"memory leak\" - From torvalds OR gregkh AND body contains memory leak");
                println!("  Related commands:");
                println!("    dump-lore <file> - Export all emails to JSON");
                println!("    dig <commit>     - Find emails for a git commit");
            } else {
                // Parse flags: -v, -m, -f, -s, -b, -t, -g, --limit, --since, --until, --thread, --replies, --mbox, -o
                let mut verbose: usize = 0;
                let mut message_id: Option<String> = None;
                let mut from_patterns = Vec::new();
                let mut subject_patterns = Vec::new();
                let mut body_patterns = Vec::new();
                let mut recipients_patterns = Vec::new();
                let mut symbols_patterns = Vec::new();
                let mut limit = 100;
                let mut since_date_str: Option<String> = None;
                let mut until_date_str: Option<String> = None;
                let mut show_thread = false;
                let mut show_replies = false;
                let mut mbox_output = false;
                let mut output_file: Option<String> = None;
                let mut i = 1;

                while i < parts.len() {
                    match parts[i] {
                        "-v" => {
                            verbose = 1;
                            i += 1;
                        }
                        "-m" if i + 1 < parts.len() => {
                            message_id = Some(parts[i + 1].to_string());
                            i += 2;
                        }
                        "-f" if i + 1 < parts.len() => {
                            from_patterns.push(parts[i + 1].to_string());
                            i += 2;
                        }
                        "-s" if i + 1 < parts.len() => {
                            subject_patterns.push(parts[i + 1].to_string());
                            i += 2;
                        }
                        "-b" if i + 1 < parts.len() => {
                            body_patterns.push(parts[i + 1].to_string());
                            i += 2;
                        }
                        "-t" if i + 1 < parts.len() => {
                            recipients_patterns.push(parts[i + 1].to_string());
                            i += 2;
                        }
                        "-g" if i + 1 < parts.len() => {
                            symbols_patterns.push(parts[i + 1].to_string());
                            i += 2;
                        }
                        "--limit" if i + 1 < parts.len() => {
                            match parts[i + 1].parse::<usize>() {
                                Ok(n) => limit = n,
                                Err(_) => {
                                    println!(
                                        "{} Invalid limit value: {}",
                                        "Error:".red(),
                                        parts[i + 1]
                                    );
                                    return Ok(false);
                                }
                            }
                            i += 2;
                        }
                        "--since" if i + 1 < parts.len() => {
                            since_date_str = Some(parts[i + 1].to_string());
                            i += 2;
                        }
                        "--until" if i + 1 < parts.len() => {
                            until_date_str = Some(parts[i + 1].to_string());
                            i += 2;
                        }
                        "--thread" => {
                            show_thread = true;
                            i += 1;
                        }
                        "--replies" => {
                            show_replies = true;
                            i += 1;
                        }
                        "--mbox" => {
                            mbox_output = true;
                            i += 1;
                        }
                        "-o" if i + 1 < parts.len() => {
                            output_file = Some(parts[i + 1].to_string());
                            i += 2;
                        }
                        _ => {
                            println!(
                                "{} Unknown option or missing value: {}",
                                "Error:".red(),
                                parts[i]
                            );
                            println!("Use 'lore' without arguments for usage information");
                            return Ok(false);
                        }
                    }
                }

                // Parse date strings if provided
                let since_date = if let Some(ref date_str) = since_date_str {
                    match semcode::date_utils::parse_date(date_str) {
                        Ok(parsed) => {
                            println!("Parsed --since '{}' to '{}'", date_str, parsed);
                            Some(parsed)
                        }
                        Err(e) => {
                            println!("{} Invalid --since date: {}", "Error:".red(), e);
                            return Ok(false);
                        }
                    }
                } else {
                    None
                };

                let until_date = if let Some(ref date_str) = until_date_str {
                    match semcode::date_utils::parse_date(date_str) {
                        Ok(parsed) => {
                            println!("Parsed --until '{}' to '{}'", date_str, parsed);
                            Some(parsed)
                        }
                        Err(e) => {
                            println!("{} Invalid --until date: {}", "Error:".red(), e);
                            return Ok(false);
                        }
                    }
                } else {
                    None
                };

                // Handle output file if specified
                use std::fs::File;

                let mut file_writer: Option<File> = None;
                if let Some(ref path) = output_file {
                    match File::create(path) {
                        Ok(f) => {
                            file_writer = Some(f);
                            println!("Writing output to: {}", path);
                        }
                        Err(e) => {
                            println!(
                                "{} Failed to create output file '{}': {}",
                                "Error:".red(),
                                path,
                                e
                            );
                            return Ok(false);
                        }
                    }
                }

                // Validate --replies and --thread are mutually exclusive
                if show_replies && show_thread {
                    println!(
                        "{} Cannot use both --thread and --replies together",
                        "Error:".red()
                    );
                    return Ok(false);
                }

                // Handle -m flag for exact message_id lookup
                if let Some(msg_id) = message_id {
                    if let Some(ref mut writer) = file_writer {
                        let options = LoreSearchOptions {
                            verbose,
                            show_thread,
                            show_replies,
                            replies_only: false,
                            since_date: None,
                            until_date: None,
                            mbox_output,
                            snip_output: false,
                        };
                        lore_get_by_message_id_to_writer(db, &msg_id, &options, writer).await?;
                    } else {
                        let options = LoreSearchOptions {
                            verbose,
                            show_thread,
                            show_replies,
                            replies_only: false,
                            since_date: None,
                            until_date: None,
                            mbox_output,
                            snip_output: false,
                        };
                        lore_get_by_message_id_with_options(db, &msg_id, &options).await?;
                    }
                } else {
                    // Build field_patterns from the collected patterns
                    let mut field_patterns = Vec::new();
                    for pattern in &from_patterns {
                        field_patterns.push(("from", pattern.as_str()));
                    }
                    for pattern in &subject_patterns {
                        field_patterns.push(("subject", pattern.as_str()));
                    }
                    for pattern in &body_patterns {
                        field_patterns.push(("body", pattern.as_str()));
                    }
                    for pattern in &recipients_patterns {
                        field_patterns.push(("recipients", pattern.as_str()));
                    }
                    for pattern in &symbols_patterns {
                        field_patterns.push(("symbols", pattern.as_str()));
                    }

                    if field_patterns.is_empty() {
                        println!("{} No search filters specified", "Error:".red());
                        println!("Use at least one of: -m, -f, -s, -b, -t, or -g");
                        return Ok(false);
                    }

                    // Use multi-field search if multiple patterns, otherwise use single-field
                    if let Some(ref mut writer) = file_writer {
                        let options = LoreSearchOptions {
                            verbose,
                            show_thread,
                            show_replies,
                            replies_only: false,
                            since_date: since_date.as_deref(),
                            until_date: until_date.as_deref(),
                            mbox_output,
                            snip_output: false,
                        };
                        if field_patterns.len() == 1 {
                            let (field, pattern) = field_patterns[0];
                            lore_search_with_thread_to_writer(
                                db, field, pattern, limit, &options, writer,
                            )
                            .await?;
                        } else {
                            lore_search_multi_field_to_writer(
                                db,
                                field_patterns,
                                limit,
                                &options,
                                writer,
                            )
                            .await?;
                        }
                    } else {
                        let options = LoreSearchOptions {
                            verbose,
                            show_thread,
                            show_replies,
                            replies_only: false,
                            since_date: since_date.as_deref(),
                            until_date: until_date.as_deref(),
                            mbox_output,
                            snip_output: false,
                        };
                        if field_patterns.len() == 1 {
                            let (field, pattern) = field_patterns[0];
                            lore_search_with_thread(db, field, pattern, limit, &options).await?;
                        } else {
                            lore_search_multi_field(db, field_patterns, limit, &options).await?;
                        }
                    }
                }

                if file_writer.is_some() {
                    println!("Output written to: {}", output_file.as_ref().unwrap());
                }
            }
        }
        "diffinfo" | "di" => {
            // Parse arguments for -i input_file flag and --json flag
            let mut input_file = None;
            let mut json_output = false;
            let mut i = 1;

            while i < parts.len() {
                if parts[i] == "-i" && i + 1 < parts.len() {
                    input_file = Some(parts[i + 1].to_string());
                    i += 2;
                } else if parts[i] == "--json" {
                    json_output = true;
                    i += 1;
                } else {
                    println!("{}", "Usage: diffinfo [--json] [-i <diff_file>]".red());
                    println!("  If -i is not specified, reads diff from stdin");
                    println!("  --json: Output per-hunk JSON with types, callers, and calls");
                    return Ok(false);
                }
            }

            if json_output {
                // Read diff content
                let diff_content = if let Some(ref path) = input_file {
                    // Resolve path (handle ~ expansion)
                    let expanded_path = if let Some(stripped) = path.strip_prefix("~/") {
                        if let Some(home_dir) = std::env::var_os("HOME") {
                            std::path::Path::new(&home_dir)
                                .join(stripped)
                                .to_string_lossy()
                                .to_string()
                        } else {
                            path.to_string()
                        }
                    } else {
                        path.to_string()
                    };

                    match std::fs::read_to_string(&expanded_path) {
                        Ok(content) => content,
                        Err(e) => {
                            println!(
                                "{} Failed to read diff file '{}': {}",
                                "Error:".red(),
                                expanded_path,
                                e
                            );
                            return Ok(false);
                        }
                    }
                } else {
                    // Read from stdin
                    let mut content = String::new();
                    if let Err(e) =
                        std::io::Read::read_to_string(&mut std::io::stdin(), &mut content)
                    {
                        println!("{} Failed to read from stdin: {}", "Error:".red(), e);
                        return Ok(false);
                    }
                    content
                };

                // Parse the diff to get per-hunk information
                let hunks = match semcode::diffdump::parse_unified_diff_hunks(&diff_content) {
                    Ok(h) => h,
                    Err(e) => {
                        println!("{} Failed to parse diff: {}", "Error:".red(), e);
                        return Ok(false);
                    }
                };

                // Generate git manifest ONCE for all lookups
                let git_manifest = db.generate_git_manifest(&git_sha).await?;

                // Build caller index ONCE with one table scan (instead of N LIKE queries)
                let caller_index = db.build_caller_index_with_manifest(&git_manifest).await?;

                // Cache for function lookups to avoid duplicate database queries
                // Key: function name, Value: (types, calls)
                #[allow(clippy::type_complexity)]
                let mut func_cache: std::collections::HashMap<
                    String,
                    (Vec<String>, Vec<String>),
                > = std::collections::HashMap::new();

                // For each hunk, output JSON with function info
                for (idx, hunk) in hunks.iter().enumerate() {
                    if let Some(func_name) = &hunk.modifies {
                        // Callers come from pre-built index (instant O(1) lookup)
                        let callers = caller_index.get(func_name).cloned().unwrap_or_default();

                        // Check cache for types and calls
                        let (types, calls) = if let Some(cached) = func_cache.get(func_name) {
                            cached.clone()
                        } else {
                            // Get types directly without fetching body (very fast)
                            let types = db
                                .get_function_types_with_manifest(func_name, &git_manifest)
                                .await
                                .unwrap_or_default();

                            // Get callees with manifest (fast - no manifest regeneration)
                            let calls = db
                                .get_function_callees_with_manifest(func_name, &git_manifest)
                                .await
                                .unwrap_or_default();

                            // Cache the results
                            func_cache.insert(func_name.clone(), (types.clone(), calls.clone()));

                            (types, calls)
                        };

                        // Build JSON output with hunk number first
                        let mut output = serde_json::Map::new();
                        output.insert("hunk".to_string(), serde_json::json!(idx));
                        output.insert("filename".to_string(), serde_json::json!(hunk.file_path));
                        output.insert("modifies".to_string(), serde_json::json!(func_name));
                        output.insert("types".to_string(), serde_json::json!(types));
                        output.insert("callers".to_string(), serde_json::json!(callers));
                        output.insert("calls".to_string(), serde_json::json!(calls));

                        println!("{}", serde_json::to_string(&output).unwrap_or_default());
                    } else {
                        // Hunk doesn't modify a known function (e.g., global scope changes)
                        let mut output = serde_json::Map::new();
                        output.insert("hunk".to_string(), serde_json::json!(idx));
                        output.insert("filename".to_string(), serde_json::json!(hunk.file_path));
                        output.insert("modifies".to_string(), serde_json::Value::Null);
                        output.insert("types".to_string(), serde_json::json!(Vec::<String>::new()));
                        output.insert(
                            "callers".to_string(),
                            serde_json::json!(Vec::<String>::new()),
                        );
                        output.insert("calls".to_string(), serde_json::json!(Vec::<String>::new()));

                        println!("{}", serde_json::to_string(&output).unwrap_or_default());
                    }
                }

                if hunks.is_empty() {
                    println!("{}", "No C/C++ hunks found in diff".yellow());
                }
            } else {
                use semcode::diffdump::diffinfo;
                diffinfo(input_file.as_deref()).await?;
            }
        }
        "check_health" | "health" | "check_db" => match db.check_optimization_health().await {
            Ok((needs_optimization, message)) => {
                println!("{}", message);
                if needs_optimization {
                    println!(
                        "{}",
                        "Run 'optimize_db' to optimize the database.".bright_black()
                    );
                }
            }
            Err(e) => {
                println!("{} Failed to check database health: {}", "Error:".red(), e);
            }
        },
        "optimize_db" | "optimize" | "opt" => {
            println!(
                "{}",
                "Optimizing database (rebuilding indices and compacting tables)...".yellow()
            );
            match db.optimize_database().await {
                Ok(_) => {
                    println!("{}", "✓ Database optimization complete".green());
                    println!("  - Rebuilt all scalar indices for faster queries");
                    println!(
                        "  - Compacted tables to reduce storage overhead and improve compression"
                    );
                    println!("  - Call chain queries should now perform better");
                }
                Err(e) => {
                    println!("{} Failed to optimize database: {}", "Error:".red(), e);
                }
            }
        }
        "storage_stats" | "stats" | "size" => {
            match db.get_storage_stats().await {
                Ok(_) => {
                    // Stats are printed by the method
                }
                Err(e) => {
                    println!("{} Failed to get storage stats: {}", "Error:".red(), e);
                }
            }
        }
        "compact_db" | "compact" => {
            println!(
                "{}",
                "Running LanceDB optimization with proper handle management...".yellow()
            );
            match db.compact_database().await {
                Ok(_) => {
                    println!("{}", "✓ LanceDB optimization complete".green());
                    println!("  - Optimized tables (compacted files and indices)");
                    println!("  - Checked out latest versions to release old handles");
                    println!("  - Dropped and recreated table handles to trigger cleanup");
                    println!("  - Note: Advanced cleanup methods may not be available in this LanceDB version");
                }
                Err(e) => {
                    println!("{} Failed to optimize database: {}", "Error:".red(), e);
                }
            }
        }
        "scan_duplicates" | "duplicates" | "dupe" => {
            println!(
                "{}",
                "Scanning database for 100% duplicate entries...".yellow()
            );
            match db.scan_for_duplicates().await {
                Ok(_) => {
                    // Results are printed by the method
                }
                Err(e) => {
                    println!("{} Failed to scan for duplicates: {}", "Error:".red(), e);
                }
            }
        }
        "drop_recreate_db" | "drop_recreate" | "recreate_all" => {
            println!(
                "{}",
                "WARNING: This will drop and recreate ALL tables for maximum space savings!"
                    .yellow()
            );
            println!("This operation:");
            println!("  - Exports all data from all tables");
            println!("  - Drops all tables completely");
            println!("  - Recreates tables with fresh schemas");
            println!("  - Re-imports all data");
            println!("  - Rebuilds all indices");
            println!();
            print!("Are you sure you want to continue? (type 'yes' to confirm): ");
            use std::io::{self, Write};
            stdout().flush().unwrap();

            let mut input = String::new();
            io::stdin().read_line(&mut input).unwrap();

            if input.trim().to_lowercase() == "yes" {
                println!("{}", "Starting drop and recreate operation...".yellow());
                match db.drop_and_recreate_tables().await {
                    Ok(_) => {
                        println!("{}", "✓ Drop and recreate operation complete!".green());
                        println!("  - All tables have been dropped and recreated");
                        println!("  - All data has been preserved");
                        println!("  - Maximum space savings achieved");
                        println!("  - All indices have been rebuilt");
                    }
                    Err(e) => {
                        println!(
                            "{} Failed to drop and recreate tables: {}",
                            "Error:".red(),
                            e
                        );
                        println!("Database may be in an inconsistent state - consider restoring from backup");
                    }
                }
            } else {
                println!("Operation cancelled.");
            }
        }
        "drop_recreate_table" | "recreate_table" => {
            if parts.len() < 2 {
                println!("{}", "Usage: drop_recreate_table <table_name>".red());
                println!("Available tables: functions, types, macros, processed_files");
            } else {
                let table_name = parts[1];
                let valid_tables = ["functions", "types", "macros", "processed_files"];

                if !valid_tables.contains(&table_name) {
                    println!("{} Invalid table name: {}", "Error:".red(), table_name);
                    println!("Available tables: {}", valid_tables.join(", "));
                } else {
                    println!(
                        "{}",
                        format!("WARNING: This will drop and recreate the '{table_name}' table!")
                            .yellow()
                    );
                    println!("This operation:");
                    println!("  - Exports all data from the {table_name} table");
                    println!("  - Drops the table completely");
                    println!("  - Recreates the table with fresh schema");
                    println!("  - Re-imports all data");
                    println!("  - Rebuilds indices for this table");
                    println!();
                    print!("Are you sure you want to continue? (type 'yes' to confirm): ");
                    use std::io::{self, Write};
                    stdout().flush().unwrap();

                    let mut input = String::new();
                    io::stdin().read_line(&mut input).unwrap();

                    if input.trim().to_lowercase() == "yes" {
                        println!(
                            "{}",
                            format!("Starting drop and recreate for table '{table_name}'...")
                                .yellow()
                        );
                        match db.drop_and_recreate_table(table_name).await {
                            Ok(_) => {
                                println!(
                                    "{}",
                                    format!(
                                        "✓ Drop and recreate operation complete for table '{table_name}'!"
                                    )
                                    .green()
                                );
                                println!("  - Table has been dropped and recreated");
                                println!("  - All data has been preserved");
                                println!("  - Maximum space savings achieved for this table");
                                println!("  - Indices have been rebuilt");
                            }
                            Err(e) => {
                                println!(
                                    "{} Failed to drop and recreate table '{}': {}",
                                    "Error:".red(),
                                    table_name,
                                    e
                                );
                                println!("Table may be in an inconsistent state - consider running 'optimize_db' to fix indices");
                            }
                        }
                    } else {
                        println!("Operation cancelled.");
                    }
                }
            }
        }
        "branches" | "br" => {
            // List indexed branches
            match db.list_indexed_branches().await {
                Ok(branches) => {
                    if branches.is_empty() {
                        println!("{}", "No branches have been indexed yet.".yellow());
                        println!("Use 'semcode-index --branch <name>' to index a branch.");
                    } else {
                        println!("{}", "Indexed Branches:".bold().cyan());
                        println!("{:─<70}", "".bright_black());

                        // Get current git branch for comparison
                        let current_branch = git::get_current_branch(git_repo_path).ok().flatten();

                        for branch in &branches {
                            let is_current = current_branch.as_ref() == Some(&branch.branch_name);
                            let current_marker = if is_current { " (current)" } else { "" };
                            let remote_info = branch
                                .remote
                                .as_ref()
                                .map(|r| format!(" [{}]", r))
                                .unwrap_or_default();

                            // Check if branch is up-to-date with repo
                            let status =
                                match git::resolve_branch(git_repo_path, &branch.branch_name) {
                                    Ok(current_tip) => {
                                        if current_tip == branch.tip_commit {
                                            "up-to-date".green().to_string()
                                        } else {
                                            "outdated".yellow().to_string()
                                        }
                                    }
                                    Err(_) => "unknown".bright_black().to_string(),
                                };

                            println!(
                                "  {} {}{}{}",
                                branch.branch_name.yellow(),
                                format!(
                                    "({})",
                                    &branch.tip_commit[..8.min(branch.tip_commit.len())]
                                )
                                .bright_black(),
                                remote_info.cyan(),
                                current_marker.green()
                            );
                            let indexed_time = Utc
                                .timestamp_opt(branch.indexed_at, 0)
                                .single()
                                .map(|dt| dt.format("%Y-%m-%d %H:%M:%S").to_string())
                                .unwrap_or_else(|| "unknown".to_string());
                            println!(
                                "    Status: {} | Indexed: {}",
                                status,
                                indexed_time.bright_black()
                            );
                        }

                        println!("{:─<70}", "".bright_black());
                        println!("Total: {} branch(es) indexed", branches.len());
                    }
                }
                Err(e) => {
                    println!("{} Failed to list branches: {}", "Error:".red(), e);
                }
            }
        }
        "branch" => {
            // Show current branch info
            println!("{}", "Branch Information:".bold().cyan());
            println!("{:─<70}", "".bright_black());

            // Show current git branch
            match git::get_current_branch(git_repo_path) {
                Ok(Some(branch)) => {
                    println!("  Current git branch: {}", branch.yellow());
                }
                Ok(None) => {
                    println!(
                        "  Current git branch: {} (detached HEAD)",
                        "none".bright_black()
                    );
                }
                Err(e) => {
                    println!("  Current git branch: {} ({})", "unknown".red(), e);
                }
            }

            // Show current HEAD SHA
            match git::get_git_sha(git_repo_path) {
                Ok(Some(sha)) => {
                    println!(
                        "  Current HEAD: {}",
                        sha[..12.min(sha.len())].bright_black()
                    );
                }
                Ok(None) => {
                    println!("  Current HEAD: {}", "not in a git repo".bright_black());
                }
                Err(e) => {
                    println!("  Current HEAD: {} ({})", "unknown".red(), e);
                }
            }

            // Show query target branch if set
            if let Some(target) = target_branch {
                println!("  Query target branch: {}", target.green());
                match git::resolve_branch(git_repo_path, target) {
                    Ok(sha) => {
                        println!("  Target SHA: {}", sha[..12.min(sha.len())].bright_black());
                    }
                    Err(e) => {
                        println!("  Target SHA: {} ({})", "unknown".red(), e);
                    }
                }
            } else {
                println!(
                    "  Query target branch: {} (using HEAD)",
                    "none".bright_black()
                );
            }

            println!("{:─<70}", "".bright_black());
        }
        "compare" => {
            // Compare branches
            if parts.len() < 3 {
                println!("{}", "Usage: compare <branch1> <branch2>".red());
                println!("  Compare two branches and show their relationship");
                println!("  Example: compare main feature-branch");
                println!("  Example: compare origin/main develop");
            } else {
                let branch1 = parts[1];
                let branch2 = parts[2];

                // Resolve both branches to SHAs
                let sha1 = match git::resolve_branch(git_repo_path, branch1) {
                    Ok(sha) => sha,
                    Err(e) => {
                        println!(
                            "{} Cannot resolve branch '{}': {}",
                            "Error:".red(),
                            branch1,
                            e
                        );
                        return Ok(false);
                    }
                };
                let sha2 = match git::resolve_branch(git_repo_path, branch2) {
                    Ok(sha) => sha,
                    Err(e) => {
                        println!(
                            "{} Cannot resolve branch '{}': {}",
                            "Error:".red(),
                            branch2,
                            e
                        );
                        return Ok(false);
                    }
                };

                println!(
                    "{}",
                    format!("Branch Comparison: {} vs {}", branch1, branch2)
                        .bold()
                        .cyan()
                );
                println!("{:─<70}", "".bright_black());

                // Show branch tips
                println!("\n{}", "Branch Tips:".bold());
                println!(
                    "  {}: {}",
                    branch1.yellow(),
                    sha1[..12.min(sha1.len())].bright_black()
                );
                println!(
                    "  {}: {}",
                    branch2.yellow(),
                    sha2[..12.min(sha2.len())].bright_black()
                );

                // Try to find merge base
                match git::find_merge_base(git_repo_path, &sha1, &sha2) {
                    Ok(merge_base) => {
                        println!("\n{}", "Merge Base:".bold());
                        println!(
                            "  {}",
                            merge_base[..12.min(merge_base.len())].bright_black()
                        );

                        // Show which branch is ahead
                        if merge_base == sha1 {
                            println!(
                                "\n{}",
                                format!("{} is behind {}", branch1, branch2).yellow()
                            );
                        } else if merge_base == sha2 {
                            println!(
                                "\n{}",
                                format!("{} is behind {}", branch2, branch1).yellow()
                            );
                        } else {
                            println!("\n{}", "Branches have diverged from merge base".yellow());
                        }
                    }
                    Err(e) => {
                        println!("\n{} Could not find merge base: {}", "Warning:".yellow(), e);
                    }
                }

                // Check indexing status for both branches
                println!("\n{}", "Indexing Status:".bold());
                match db.get_indexed_branch_info(branch1).await {
                    Ok(Some(info)) => {
                        let status = if info.tip_commit == sha1 {
                            "up-to-date".green().to_string()
                        } else {
                            "outdated".yellow().to_string()
                        };
                        println!(
                            "  {}: {} (indexed at {})",
                            branch1.yellow(),
                            status,
                            info.tip_commit[..8.min(info.tip_commit.len())].bright_black()
                        );
                    }
                    Ok(None) => {
                        println!("  {}: {}", branch1.yellow(), "not indexed".red());
                    }
                    Err(_) => {
                        println!("  {}: {}", branch1.yellow(), "unknown".bright_black());
                    }
                }
                match db.get_indexed_branch_info(branch2).await {
                    Ok(Some(info)) => {
                        let status = if info.tip_commit == sha2 {
                            "up-to-date".green().to_string()
                        } else {
                            "outdated".yellow().to_string()
                        };
                        println!(
                            "  {}: {} (indexed at {})",
                            branch2.yellow(),
                            status,
                            info.tip_commit[..8.min(info.tip_commit.len())].bright_black()
                        );
                    }
                    Ok(None) => {
                        println!("  {}: {}", branch2.yellow(), "not indexed".red());
                    }
                    Err(_) => {
                        println!("  {}: {}", branch2.yellow(), "unknown".bright_black());
                    }
                }

                println!("\n{:─<70}", "".bright_black());
                println!(
                    "{}",
                    "Hint: Use --branch <name> to query at a specific branch".bright_black()
                );
            }
        }
        _ => {
            println!(
                "{} Unknown command: '{}'. Type 'help' for available commands.",
                "Error:".red(),
                parts[0]
            );
        }
    }

    Ok(false) // Continue the loop
}

/// Search function bodies using regex patterns
async fn grep_function_bodies(
    db: &DatabaseManager,
    pattern: &str,
    verbose: bool,
    path_pattern: Option<&str>,
    limit: usize,
    git_sha: &str,
) -> Result<()> {
    match (path_pattern, limit) {
        (Some(path_regex), 0) => println!(
            "Searching function bodies for pattern: {} (filtering paths matching: {}, unlimited) at git commit {}",
            pattern.yellow(),
            path_regex.cyan(),
            git_sha.bright_black()
        ),
        (Some(path_regex), n) => println!(
            "Searching function bodies for pattern: {} (filtering paths matching: {}, limit: {}) at git commit {}",
            pattern.yellow(),
            path_regex.cyan(),
            n,
            git_sha.bright_black()
        ),
        (None, 0) => println!(
            "Searching function bodies for pattern: {} (unlimited) at git commit {}",
            pattern.yellow(),
            git_sha.bright_black()
        ),
        (None, n) => println!(
            "Searching function bodies for pattern: {} (limit: {}) at git commit {}",
            pattern.yellow(),
            n,
            git_sha.bright_black()
        ),
    }

    // Perform regex search on function bodies using LanceDB (git-aware)
    let (matching_functions, limit_hit) = db
        .grep_function_bodies_git_aware(pattern, path_pattern, limit, git_sha)
        .await?;

    if matching_functions.is_empty() {
        println!(
            "{} No functions found matching pattern '{}'",
            "Info:".yellow(),
            pattern
        );
        return Ok(());
    }

    // Show warning if limit was hit
    if limit_hit {
        println!(
            "{} grep warning: limit hit ({} results)",
            "Warning:".yellow(),
            matching_functions.len()
        );
    }

    if verbose {
        // Verbose mode: show full function bodies (original behavior)
        println!(
            "\nFound {} function(s) matching pattern:",
            matching_functions.len()
        );
        println!("{}", "=".repeat(60));

        for func in &matching_functions {
            println!(
                "\n{} {}:{}",
                "Function:".bold().green(),
                func.name.cyan(),
                func.line_start.to_string().bright_black()
            );
            println!(
                "{} {}",
                "File:".bold().blue(),
                func.file_path.bright_black()
            );
            println!(
                "{} {}",
                "File SHA:".bold().blue(),
                func.git_file_hash.bright_black()
            );

            // Show the function body with the matching pattern highlighted
            println!("\n{}", "Function Body:".bold().magenta());
            println!("{}", "─".repeat(60).bright_black());

            // Split function body into lines and show with line numbers relative to function start
            let lines: Vec<&str> = func.body.lines().collect();
            for (i, line) in lines.iter().enumerate() {
                let line_num = func.line_start + i as u32;
                println!("{:4}: {}", line_num.to_string().bright_black(), line);
            }

            println!("{}", "─".repeat(60).bright_black());
        }
    } else {
        // Default mode: show only matching lines with file:function: prefix
        println!("\nFound {} matching line(s):", matching_functions.len());

        // Compile regex for line matching
        let regex = match regex::Regex::new(pattern) {
            Ok(re) => re,
            Err(e) => {
                println!(
                    "{} Invalid regex pattern '{}': {}",
                    "Error:".red(),
                    pattern,
                    e
                );
                return Ok(());
            }
        };

        let mut total_matches = 0;

        for func in &matching_functions {
            let lines: Vec<&str> = func.body.lines().collect();

            for (i, line) in lines.iter().enumerate() {
                if regex.is_match(line) {
                    let line_num = func.line_start + i as u32;
                    println!(
                        "{}:{}:{}: {}",
                        func.file_path.bright_black(),
                        func.name.cyan(),
                        line_num.to_string().bright_black(),
                        line.trim()
                    );
                    total_matches += 1;
                }
            }
        }

        if total_matches == 0 {
            println!(
                "{} Functions matched pattern but no individual lines matched",
                "Info:".yellow()
            );
        }
    }

    println!(
        "\n{} Total function matches: {}",
        "Summary:".bold().green(),
        matching_functions.len()
    );
    Ok(())
}

/// Search for functions similar to given query text using vector embeddings
async fn vgrep_similar_functions(
    db: &DatabaseManager,
    query_text: &str,
    limit: usize,
    file_pattern: Option<&str>,
    model_path: &Option<String>,
) -> Result<()> {
    use semcode::CodeVectorizer;

    match file_pattern {
        Some(pattern) => println!(
            "Searching for functions similar to: {} (filtering files matching: {}, limit: {})",
            query_text.yellow(),
            pattern.cyan(),
            limit
        ),
        None => println!(
            "Searching for functions similar to: {} (limit: {})",
            query_text.yellow(),
            limit
        ),
    }

    // Initialize vectorizer
    println!("Initializing vectorizer...");
    let vectorizer = match CodeVectorizer::new_with_config(false, model_path.clone()).await {
        Ok(v) => v,
        Err(e) => {
            println!("{} Failed to initialize vectorizer: {}", "Error:".red(), e);
            println!(
                "Make sure you have a model available. Use --model-path to specify a custom model."
            );
            return Ok(());
        }
    };

    // Generate vector for query text
    println!("Generating query vector...");
    let query_vector = match vectorizer.vectorize_code(query_text) {
        Ok(v) => v,
        Err(e) => {
            println!(
                "{} Failed to generate vector for query: {}",
                "Error:".red(),
                e
            );
            return Ok(());
        }
    };

    // Search for similar functions with scores (no database-level filtering)
    // We'll apply path filtering as post-processing, same as grep command
    let search_limit = if file_pattern.is_some() {
        // When path filtering, get many more results initially since we'll filter them down
        // Use a large limit to ensure we find enough matches after filtering
        1000
    } else {
        limit
    };

    match db
        .search_similar_functions_with_scores(&query_vector, search_limit, None)
        .await
    {
        Ok(matches) if matches.is_empty() => {
            println!("{} No similar functions found", "Info:".yellow());
            println!("Make sure vectors have been generated with 'semcode-index --vectors'");
        }
        Ok(matches) => {
            // Apply path filtering if provided (same approach as grep command)
            let final_matches = if let Some(path_regex) = file_pattern {
                match regex::Regex::new(path_regex) {
                    Ok(path_re) => {
                        let original_count = matches.len();
                        let filtered: Vec<_> = matches
                            .into_iter()
                            .filter(|m| path_re.is_match(&m.function.file_path))
                            .take(limit) // Apply the original limit to filtered results
                            .collect();

                        tracing::debug!(
                            "Path filter '{}' reduced results from {} to {} functions",
                            path_regex,
                            original_count,
                            filtered.len()
                        );

                        filtered
                    }
                    Err(e) => {
                        println!(
                            "{} Invalid regex pattern '{}': {}",
                            "Error:".red(),
                            path_regex,
                            e
                        );
                        return Ok(());
                    }
                }
            } else {
                matches
            };

            if final_matches.is_empty() {
                println!("{} No similar functions found", "Info:".yellow());
                if file_pattern.is_some() {
                    println!("Try adjusting the file pattern or removing the -p filter");
                } else {
                    println!(
                        "Make sure vectors have been generated with 'semcode-index --vectors'"
                    );
                }
                return Ok(());
            }

            println!(
                "\n{} Found {} similar function(s):",
                "Results:".bold().green(),
                final_matches.len()
            );
            println!("{}", "=".repeat(80));

            for (i, match_result) in final_matches.iter().enumerate() {
                let func = &match_result.function;
                println!(
                    "\n{}. {} {} {} {}%",
                    (i + 1).to_string().yellow(),
                    "Function:".bold(),
                    func.name.cyan(),
                    "Similarity:".bold(),
                    format!("{:.1}", match_result.similarity_score * 100.0).bright_green()
                );
                println!(
                    "   {} {}:{}",
                    "Location:".bold(),
                    func.file_path.bright_black(),
                    func.line_start.to_string().bright_black()
                );
                println!("   {} {}", "Return:".bold(), func.return_type.magenta());

                // Show parameters if any
                if !func.parameters.is_empty() {
                    let param_strings: Vec<String> = func
                        .parameters
                        .iter()
                        .map(|p| format!("{} {}", p.type_name, p.name))
                        .collect();
                    println!(
                        "   {} ({})",
                        "Parameters:".bold(),
                        param_strings.join(", ").bright_black()
                    );
                }

                // Show a preview of the function body (first 3 lines)
                if !func.body.is_empty() {
                    let lines: Vec<&str> = func.body.lines().take(3).collect();
                    if !lines.is_empty() {
                        println!("   {} ", "Preview:".bold());
                        for line in lines {
                            let trimmed = line.trim();
                            if !trimmed.is_empty() {
                                println!("     {}", trimmed.bright_black());
                            }
                        }
                        if func.body.lines().count() > 3 {
                            println!("     {}", "...".bright_black());
                        }
                    }
                }
            }

            println!("\n{}", "=".repeat(80));
            println!(
                "{} Use 'func <name>' to see full details of a specific function",
                "Tip:".bold().blue()
            );
        }
        Err(e) => {
            println!("{} Vector search failed: {}", "Error:".red(), e);
            println!("Make sure vectors have been generated with 'semcode-index --vectors'");
        }
    }

    Ok(())
}

/// Search for commits similar to given query text using vector embeddings
async fn vcommit_similar_commits(db: &DatabaseManager, params: &VCommitParams<'_>) -> Result<()> {
    use semcode::CodeVectorizer;

    let has_filters = !params.author_patterns.is_empty()
        || !params.subject_patterns.is_empty()
        || !params.regex_patterns.is_empty()
        || !params.symbol_patterns.is_empty()
        || !params.path_patterns.is_empty();
    match (params.git_range, has_filters) {
        (Some(range), true) => {
            let mut filter_parts = Vec::new();
            if !params.author_patterns.is_empty() {
                filter_parts.push(format!(
                    "{} author pattern(s)",
                    params.author_patterns.len()
                ));
            }
            if !params.subject_patterns.is_empty() {
                filter_parts.push(format!(
                    "{} subject pattern(s)",
                    params.subject_patterns.len()
                ));
            }
            if !params.regex_patterns.is_empty() {
                filter_parts.push(format!("{} regex pattern(s)", params.regex_patterns.len()));
            }
            if !params.symbol_patterns.is_empty() {
                filter_parts.push(format!(
                    "{} symbol pattern(s)",
                    params.symbol_patterns.len()
                ));
            }
            if !params.path_patterns.is_empty() {
                filter_parts.push(format!("{} path pattern(s)", params.path_patterns.len()));
            }
            let filter_desc = format!("filtering with {}", filter_parts.join(" and "));
            println!(
                "Searching for commits similar to: {} (git range: {}, {}, params.limit: {})",
                params.query_text.yellow(),
                range.cyan(),
                filter_desc,
                params.limit
            );
        }
        (Some(range), false) => println!(
            "Searching for commits similar to: {} (git range: {}, params.limit: {})",
            params.query_text.yellow(),
            range.cyan(),
            params.limit
        ),
        (None, true) => {
            let mut filter_parts = Vec::new();
            if !params.author_patterns.is_empty() {
                filter_parts.push(format!(
                    "{} author pattern(s)",
                    params.author_patterns.len()
                ));
            }
            if !params.subject_patterns.is_empty() {
                filter_parts.push(format!(
                    "{} subject pattern(s)",
                    params.subject_patterns.len()
                ));
            }
            if !params.regex_patterns.is_empty() {
                filter_parts.push(format!("{} regex pattern(s)", params.regex_patterns.len()));
            }
            if !params.symbol_patterns.is_empty() {
                filter_parts.push(format!(
                    "{} symbol pattern(s)",
                    params.symbol_patterns.len()
                ));
            }
            if !params.path_patterns.is_empty() {
                filter_parts.push(format!("{} path pattern(s)", params.path_patterns.len()));
            }
            let filter_desc = format!("filtering with {}", filter_parts.join(" and "));
            println!(
                "Searching for commits similar to: {} ({}, params.limit: {})",
                params.query_text.yellow(),
                filter_desc,
                params.limit
            );
        }
        (None, false) => println!(
            "Searching for commits similar to: {} (params.limit: {})",
            params.query_text.yellow(),
            params.limit
        ),
    }

    // Initialize vectorizer
    println!("Initializing vectorizer...");
    let vectorizer = match CodeVectorizer::new_with_config(false, params.model_path.clone()).await {
        Ok(v) => v,
        Err(e) => {
            println!("{} Failed to initialize vectorizer: {}", "Error:".red(), e);
            println!(
                "Make sure you have a model available. Use --model-path to specify a custom model."
            );
            return Ok(());
        }
    };

    // Generate vector for query text
    println!("Generating query vector...");
    let query_vector = match vectorizer.vectorize_code(params.query_text) {
        Ok(v) => v,
        Err(e) => {
            println!(
                "{} Failed to generate vector for query: {}",
                "Error:".red(),
                e
            );
            return Ok(());
        }
    };

    // Resolve git range to a set of commit SHAs if provided
    let git_range_shas = if let Some(range) = params.git_range {
        match gix::discover(params.git_repo_path) {
            Ok(repo) => {
                // Resolve the git range using gitoxide
                let range_parts: Vec<&str> = range.split("..").collect();
                if range_parts.len() != 2 {
                    println!(
                        "{} Invalid git range format: '{}'. Expected format: FROM..TO (e.g., HEAD~100..HEAD)",
                        "Error:".red(),
                        range
                    );
                    return Ok(());
                }

                let from_ref = range_parts[0];
                let to_ref = range_parts[1];

                let from_commit = match git::resolve_to_commit(&repo, from_ref) {
                    Ok(c) => c,
                    Err(e) => {
                        println!(
                            "{} Failed to resolve git reference '{}': {}",
                            "Error:".red(),
                            from_ref,
                            e
                        );
                        return Ok(());
                    }
                };

                let to_commit = match git::resolve_to_commit(&repo, to_ref) {
                    Ok(c) => c,
                    Err(e) => {
                        println!(
                            "{} Failed to resolve git reference '{}': {}",
                            "Error:".red(),
                            to_ref,
                            e
                        );
                        return Ok(());
                    }
                };

                // Get all commits in the range using gitoxide
                let mut range_commits = std::collections::HashSet::new();

                // Walk from to_commit back to from_commit
                let to_id = to_commit.id().detach();
                let from_id = from_commit.id().detach();

                // Use rev_walk with proper include/exclude (same as in index.rs)
                match repo
                    .rev_walk([to_id])
                    .with_hidden([from_id])
                    .sorting(gix::revision::walk::Sorting::ByCommitTime(
                        Default::default(),
                    ))
                    .all()
                {
                    Ok(walk) => {
                        let mut commit_count = 0;
                        const MAX_COMMITS: usize = 1000000; // Safety params.limit

                        for commit_result in walk {
                            match commit_result {
                                Ok(commit_info) => {
                                    commit_count += 1;
                                    if commit_count > MAX_COMMITS {
                                        println!(
                                            "{} Git range {} is too large (>{} commits)",
                                            "Error:".red(),
                                            range,
                                            MAX_COMMITS
                                        );
                                        return Ok(());
                                    }

                                    let commit_id = commit_info.id();
                                    range_commits.insert(commit_id.to_string());
                                }
                                Err(e) => {
                                    tracing::warn!("Error walking commits: {}", e);
                                    break;
                                }
                            }
                        }
                        tracing::info!(
                            "Git range {} resolved to {} commits",
                            range,
                            range_commits.len()
                        );
                        Some(range_commits)
                    }
                    Err(e) => {
                        println!("{} Failed to walk git history: {}", "Error:".red(), e);
                        return Ok(());
                    }
                }
            }
            Err(e) => {
                println!("{} Not in a git repository: {}", "Error:".red(), e);
                return Ok(());
            }
        }
    } else {
        None
    };

    // Search for similar commits with higher params.limit if filtering
    let search_limit = if !params.author_patterns.is_empty()
        || !params.subject_patterns.is_empty()
        || !params.regex_patterns.is_empty()
        || !params.symbol_patterns.is_empty()
        || !params.path_patterns.is_empty()
        || params.git_range.is_some()
        || params.reachable_sha.is_some()
    {
        // When filtering (author, subject, regex, symbols, paths, git range, or reachability), always fetch many results since we'll filter them down
        // Use a large params.limit to ensure we find enough matches after filtering
        // Increased to 2M to handle very large repositories like Linux kernel (~1.2M commits)
        2_000_000
    } else {
        params.limit
    };

    // Search for similar commits
    match db.search_similar_commits(&query_vector, search_limit).await {
        Ok(results) if results.is_empty() => {
            println!("{} No similar commits found", "Info:".yellow());
            println!("Make sure commit vectors have been generated with 'semcode-index --vectors'");
        }
        Ok(results) => {
            // Apply git range filtering if provided
            let filtered_by_range = if let Some(ref range_shas) = git_range_shas {
                let original_count = results.len();
                let filtered: Vec<_> = results
                    .into_iter()
                    .filter(|(commit, _)| range_shas.contains(&commit.git_sha))
                    .collect();

                tracing::info!(
                    "Git range filter reduced results from {} to {} commits",
                    original_count,
                    filtered.len()
                );

                filtered
            } else {
                results
            };

            // Apply author filtering if provided (ANY must match - OR logic)
            let filtered_by_author = if !params.author_patterns.is_empty() {
                // Compile all author regex patterns (case-insensitive)
                let mut author_regexes = Vec::new();
                for pattern in params.author_patterns {
                    match regex::RegexBuilder::new(pattern)
                        .case_insensitive(true)
                        .build()
                    {
                        Ok(re) => author_regexes.push(re),
                        Err(e) => {
                            println!(
                                "{} Invalid author regex pattern '{}': {}",
                                "Error:".red(),
                                pattern,
                                e
                            );
                            return Ok(());
                        }
                    }
                }

                let original_count = filtered_by_range.len();
                let filtered: Vec<_> = filtered_by_range
                    .into_iter()
                    .filter(|(commit, _)| {
                        // Check if ANY author pattern matches
                        author_regexes.iter().any(|re| re.is_match(&commit.author))
                    })
                    .collect();

                tracing::info!(
                    "Author filters ({} pattern(s)) reduced results from {} to {} commits",
                    params.author_patterns.len(),
                    original_count,
                    filtered.len()
                );

                filtered
            } else {
                filtered_by_range
            };

            // Apply subject filtering if provided (ANY must match - OR logic)
            let filtered_by_subject = if !params.subject_patterns.is_empty() {
                // Compile all subject regex patterns (case-insensitive)
                let mut subject_regexes = Vec::new();
                for pattern in params.subject_patterns {
                    match regex::RegexBuilder::new(pattern)
                        .case_insensitive(true)
                        .build()
                    {
                        Ok(re) => subject_regexes.push(re),
                        Err(e) => {
                            println!(
                                "{} Invalid subject regex pattern '{}': {}",
                                "Error:".red(),
                                pattern,
                                e
                            );
                            return Ok(());
                        }
                    }
                }

                let original_count = filtered_by_author.len();
                let filtered: Vec<_> = filtered_by_author
                    .into_iter()
                    .filter(|(commit, _)| {
                        // Check if ANY subject pattern matches
                        subject_regexes
                            .iter()
                            .any(|re| re.is_match(&commit.subject))
                    })
                    .collect();

                tracing::info!(
                    "Subject filters ({} pattern(s)) reduced results from {} to {} commits",
                    params.subject_patterns.len(),
                    original_count,
                    filtered.len()
                );

                filtered
            } else {
                filtered_by_author
            };

            // Apply regex filtering if provided (ALL patterns must match)
            let filtered_by_regex = if !params.regex_patterns.is_empty() {
                // Compile all regex patterns (case-insensitive)
                let mut regexes = Vec::new();
                for pattern in params.regex_patterns {
                    match regex::RegexBuilder::new(pattern)
                        .case_insensitive(true)
                        .build()
                    {
                        Ok(re) => regexes.push(re),
                        Err(e) => {
                            println!(
                                "{} Invalid regex pattern '{}': {}",
                                "Error:".red(),
                                pattern,
                                e
                            );
                            return Ok(());
                        }
                    }
                }

                let original_count = filtered_by_subject.len();
                let filtered: Vec<_> = filtered_by_subject
                    .into_iter()
                    .filter(|(commit, _)| {
                        // Combine message and diff for regex matching
                        let combined = format!("{}\n\n{}", commit.message, commit.diff);
                        // Check if ALL patterns match
                        regexes.iter().all(|re| re.is_match(&combined))
                    })
                    .collect();

                tracing::info!(
                    "Regex filters ({} pattern(s)) reduced results from {} to {} commits",
                    params.regex_patterns.len(),
                    original_count,
                    filtered.len()
                );

                filtered
            } else {
                filtered_by_subject
            };

            // Apply symbol filtering if provided (ALL patterns must match)
            let filtered_by_symbol = if !params.symbol_patterns.is_empty() {
                // Compile all symbol regex patterns (case-insensitive)
                let mut symbol_regexes = Vec::new();
                for pattern in params.symbol_patterns {
                    match regex::RegexBuilder::new(pattern)
                        .case_insensitive(true)
                        .build()
                    {
                        Ok(re) => symbol_regexes.push(re),
                        Err(e) => {
                            println!(
                                "{} Invalid symbol regex pattern '{}': {}",
                                "Error:".red(),
                                pattern,
                                e
                            );
                            return Ok(());
                        }
                    }
                }

                let original_count = filtered_by_regex.len();
                let filtered: Vec<_> = filtered_by_regex
                    .into_iter()
                    .filter(|(commit, _)| {
                        // Check if ALL symbol patterns match (at least one symbol matches each pattern)
                        symbol_regexes
                            .iter()
                            .all(|re| commit.symbols.iter().any(|symbol| re.is_match(symbol)))
                    })
                    .collect();

                tracing::info!(
                    "Symbol filters ({} pattern(s)) reduced results from {} to {} commits",
                    params.symbol_patterns.len(),
                    original_count,
                    filtered.len()
                );

                filtered
            } else {
                filtered_by_regex
            };

            // Apply path filtering if provided (ANY pattern must match - OR logic)
            let filtered_by_path = if !params.path_patterns.is_empty() {
                // Compile all path regex patterns (case-insensitive)
                let mut path_regexes = Vec::new();
                for pattern in params.path_patterns {
                    match regex::RegexBuilder::new(pattern)
                        .case_insensitive(true)
                        .build()
                    {
                        Ok(re) => path_regexes.push(re),
                        Err(e) => {
                            println!(
                                "{} Invalid path regex pattern '{}': {}",
                                "Error:".red(),
                                pattern,
                                e
                            );
                            return Ok(());
                        }
                    }
                }

                let original_count = filtered_by_symbol.len();
                let filtered: Vec<_> = filtered_by_symbol
                    .into_iter()
                    .filter(|(commit, _)| {
                        // Check if ANY path pattern matches any file (OR logic)
                        path_regexes
                            .iter()
                            .any(|re| commit.files.iter().any(|file| re.is_match(file)))
                    })
                    .collect();

                tracing::info!(
                    "Path filters ({} pattern(s)) reduced results from {} to {} commits",
                    params.path_patterns.len(),
                    original_count,
                    filtered.len()
                );

                filtered
            } else {
                filtered_by_symbol
            };

            // Apply reachability filtering if provided
            let final_results = if let Some(reachable_from) = params.reachable_sha {
                let original_count = filtered_by_path.len();

                // For > 10 commits, use hashset approach for better performance
                let filtered: Vec<_> = if original_count > 10 {
                    match git::get_reachable_commits(params.git_repo_path, reachable_from) {
                        Ok(reachable_set) => filtered_by_path
                            .into_iter()
                            .filter(|(commit, _)| reachable_set.contains(&commit.git_sha))
                            .take(params.limit)
                            .collect(),
                        Err(e) => {
                            tracing::warn!(
                                "Failed to build reachable commits set: {}. Falling back to individual checks",
                                e
                            );
                            // Fallback to individual checks
                            filtered_by_path
                                .into_iter()
                                .filter(|(commit, _)| {
                                    match git::is_commit_reachable(
                                        params.git_repo_path,
                                        reachable_from,
                                        &commit.git_sha,
                                    ) {
                                        Ok(true) => true,
                                        Ok(false) => false,
                                        Err(e) => {
                                            tracing::warn!(
                                                "Failed to check reachability for commit {}: {}",
                                                commit.git_sha,
                                                e
                                            );
                                            false
                                        }
                                    }
                                })
                                .take(params.limit)
                                .collect()
                        }
                    }
                } else {
                    // For <= 10 commits, use individual checks
                    filtered_by_path
                        .into_iter()
                        .filter(|(commit, _)| {
                            match git::is_commit_reachable(
                                params.git_repo_path,
                                reachable_from,
                                &commit.git_sha,
                            ) {
                                Ok(true) => true,
                                Ok(false) => false,
                                Err(e) => {
                                    tracing::warn!(
                                        "Failed to check reachability for commit {}: {}",
                                        commit.git_sha,
                                        e
                                    );
                                    false
                                }
                            }
                        })
                        .take(params.limit)
                        .collect()
                };

                tracing::info!(
                    "Reachability filter reduced results from {} to {} commits",
                    original_count,
                    filtered.len()
                );

                filtered
            } else {
                filtered_by_path.into_iter().take(params.limit).collect()
            };

            if final_results.is_empty() {
                println!("{} No similar commits found", "Info:".yellow());
                if !params.author_patterns.is_empty()
                    || !params.subject_patterns.is_empty()
                    || !params.regex_patterns.is_empty()
                    || !params.symbol_patterns.is_empty()
                    || !params.path_patterns.is_empty()
                    || params.git_range.is_some()
                {
                    println!(
                        "Try adjusting the filters or removing the -f/-s/-r/-g/-p/--git options"
                    );
                } else {
                    println!(
                        "Make sure commit vectors have been generated with 'semcode-index --vectors'"
                    );
                }
                return Ok(());
            }

            println!(
                "\n{} Found {} similar commit(s):",
                "Results:".bold().green(),
                final_results.len()
            );
            println!("{}", "=".repeat(80));

            for (i, (commit, similarity)) in final_results.iter().enumerate() {
                println!(
                    "\n{}. {} {} %",
                    (i + 1).to_string().yellow(),
                    "Similarity:".bold(),
                    format!("{:.1}", similarity * 100.0).bright_green()
                );
                println!(
                    "   {} {}",
                    "Commit:".bold(),
                    commit.git_sha[..12].to_string().bright_black()
                );
                println!("   {} {}", "Author:".bold(), commit.author.cyan());
                println!("   {} {}", "Subject:".bold(), commit.subject);

                // Show modified symbols if any (limited to first 5)
                if !commit.symbols.is_empty() {
                    let symbol_count = commit.symbols.len();
                    let display_symbols: Vec<_> = commit.symbols.iter().take(5).collect();
                    println!(
                        "   {} ({})",
                        "Modified Symbols:".bold(),
                        symbol_count.to_string().bright_black()
                    );
                    for symbol in display_symbols {
                        println!("     {}", symbol.yellow());
                    }
                    if symbol_count > 5 {
                        println!(
                            "     {} ... and {} more",
                            "".bright_black(),
                            symbol_count - 5
                        );
                    }
                }

                // Show preview of commit message (first 10 lines beyond subject)
                if !commit.message.is_empty() {
                    let message_lines: Vec<&str> = commit
                        .message
                        .lines()
                        .filter(|line| !line.trim().is_empty())
                        .take(11)
                        .collect();
                    if !message_lines.is_empty() && message_lines.len() > 1 {
                        // Only show if there's more than the subject
                        println!("   {} ", "Message Preview:".bold());
                        for line in message_lines.iter().skip(1) {
                            // Skip subject line
                            println!("     {}", line.trim().bright_black());
                        }
                        if commit.message.lines().count() > 11 {
                            println!("     {}", "...".bright_black());
                        }
                    }
                }
            }

            println!("\n{}", "=".repeat(80));
            println!(
                "{} Use 'commit <sha>' to see full details of a specific commit",
                "Tip:".bold().blue()
            );
        }
        Err(e) => {
            println!("{} Commit vector search failed: {}", "Error:".red(), e);
            println!("Make sure commit vectors have been generated with 'semcode-index --vectors'");
        }
    }

    Ok(())
}

/// Helper function for vlore that writes output to a generic writer
async fn vlore_similar_emails(
    db: &DatabaseManager,
    params: &VLoreParams<'_>,
    verbose: bool,
    writer: &mut dyn std::io::Write,
) -> Result<()> {
    use semcode::CodeVectorizer;

    let has_filters = !params.from_patterns.is_empty()
        || !params.subject_patterns.is_empty()
        || !params.body_patterns.is_empty()
        || !params.symbols_patterns.is_empty()
        || !params.recipients_patterns.is_empty();

    // Note: params.since_date and params.until_date are applied at SQL level, not as FTS filters
    if has_filters || params.since_date.is_some() || params.until_date.is_some() {
        let mut filter_parts = Vec::new();
        if !params.from_patterns.is_empty() {
            filter_parts.push(format!("{} from pattern(s)", params.from_patterns.len()));
        }
        if !params.subject_patterns.is_empty() {
            filter_parts.push(format!(
                "{} subject pattern(s)",
                params.subject_patterns.len()
            ));
        }
        if !params.body_patterns.is_empty() {
            filter_parts.push(format!("{} body pattern(s)", params.body_patterns.len()));
        }
        if !params.symbols_patterns.is_empty() {
            filter_parts.push(format!(
                "{} symbols pattern(s)",
                params.symbols_patterns.len()
            ));
        }
        if !params.recipients_patterns.is_empty() {
            filter_parts.push(format!(
                "{} recipients pattern(s)",
                params.recipients_patterns.len()
            ));
        }
        let filter_desc = format!("filtering with {}", filter_parts.join(" and "));
        writeln!(
            writer,
            "{}",
            format!(
                "Searching for lore emails similar to: {} ({}, params.limit: {})",
                params.query_text, filter_desc, params.limit
            )
            .yellow()
        )?;
    } else {
        writeln!(
            writer,
            "{}",
            format!(
                "Searching for lore emails similar to: {} (params.limit: {})",
                params.query_text, params.limit
            )
            .yellow()
        )?;
    }

    // Initialize vectorizer
    writeln!(writer, "Initializing vectorizer...")?;
    let vectorizer = match CodeVectorizer::new_with_config(false, params.model_path.clone()).await {
        Ok(v) => v,
        Err(e) => {
            writeln!(
                writer,
                "{} Failed to initialize vectorizer: {}",
                "Error:".red(),
                e
            )?;
            writeln!(
                writer,
                "Make sure you have a model available. Use --model-path to specify a custom model."
            )?;
            return Ok(());
        }
    };

    // Generate vector for query text
    writeln!(writer, "Generating query vector...")?;
    let query_vector = match vectorizer.vectorize_code(params.query_text) {
        Ok(v) => v,
        Err(e) => {
            writeln!(
                writer,
                "{} Failed to generate vector for query: {}",
                "Error:".red(),
                e
            )?;
            return Ok(());
        }
    };

    // Prepare filter patterns for database-level filtering
    let from_filter = if !params.from_patterns.is_empty() {
        Some(params.from_patterns)
    } else {
        None
    };

    let subject_filter = if !params.subject_patterns.is_empty() {
        Some(params.subject_patterns)
    } else {
        None
    };

    let body_filter = if !params.body_patterns.is_empty() {
        Some(params.body_patterns)
    } else {
        None
    };

    let symbols_filter = if !params.symbols_patterns.is_empty() {
        Some(params.symbols_patterns)
    } else {
        None
    };

    let recipients_filter = if !params.recipients_patterns.is_empty() {
        Some(params.recipients_patterns)
    } else {
        None
    };

    // Search for similar lore emails with database-level filtering
    let filters = LoreEmailFilters {
        from_patterns: from_filter,
        subject_patterns: subject_filter,
        body_patterns: body_filter,
        symbols_patterns: symbols_filter,
        recipients_patterns: recipients_filter,
        since_date: params.since_date,
        until_date: params.until_date,
    };
    match db
        .search_similar_lore_emails(&query_vector, params.limit, &filters)
        .await
    {
        Ok(results) if results.is_empty() => {
            writeln!(writer, "{} No similar lore emails found", "Info:".yellow())?;
            if has_filters {
                writeln!(
                    writer,
                    "Try adjusting the filters or removing the -f/-s/-b/-g options"
                )?;
            } else {
                writeln!(
                    writer,
                    "Make sure lore vectors have been generated with 'semcode-index --lore <url> --vectors'"
                )?;
            }
        }
        Ok(final_results) => {
            if final_results.is_empty() {
                writeln!(writer, "{} No similar lore emails found", "Info:".yellow())?;
                if has_filters {
                    writeln!(
                        writer,
                        "Try adjusting the filters or removing the -f/-s/-b/-g options"
                    )?;
                } else {
                    writeln!(
                        writer,
                        "Make sure lore vectors have been generated with 'semcode-index --lore <url> --vectors'"
                    )?;
                }
                return Ok(());
            }

            writeln!(
                writer,
                "{}",
                format!("\nResults: Found {} similar email(s):", final_results.len())
                    .bold()
                    .green()
            )?;
            writeln!(writer, "{}", "=".repeat(80))?;

            for (i, (email, similarity)) in final_results.iter().enumerate() {
                writeln!(
                    writer,
                    "\n{}. {} {}%",
                    (i + 1).to_string().yellow(),
                    "Similarity:".bold(),
                    format!("{:.1}", similarity * 100.0).bright_green()
                )?;

                writeln!(
                    writer,
                    "   {} {}",
                    "Message-ID:".bold(),
                    email.message_id.bright_black()
                )?;
                writeln!(writer, "   {} {}", "From:".bold(), email.from.cyan())?;
                writeln!(
                    writer,
                    "   {} {}",
                    "Date:".bold(),
                    email.date.bright_black()
                )?;
                writeln!(writer, "   {} {}", "Subject:".bold(), email.subject.white())?;

                // Show message body (full if verbose, first 10 lines otherwise)
                let body = decode_email_body(email);
                let line_limit = if verbose { usize::MAX } else { 10 };
                let total_lines = body.lines().count();

                writeln!(writer, "   {}:", "Message:".bold())?;
                for (idx, line) in body.lines().take(line_limit).enumerate() {
                    if idx == 0 {
                        writeln!(writer, "     {}", line.bright_white())?;
                    } else {
                        writeln!(writer, "     {}", line)?;
                    }
                }
                if !verbose && total_lines > 10 {
                    writeln!(writer, "     {}", "...".bright_black())?;
                }
            }

            writeln!(writer, "\n{}", "=".repeat(80))?;
            writeln!(
                writer,
                "{} Use 'lore <message_id>' to see full details of a specific email",
                "Tip:".bold().blue()
            )?;
        }
        Err(e) => {
            writeln!(
                writer,
                "{} Lore email vector search failed: {}",
                "Error:".red(),
                e
            )?;
            writeln!(
                writer,
                "Make sure lore vectors have been generated with 'semcode-index --lore <url> --vectors'"
            )?;
        }
    }

    Ok(())
}

/// Compile regex filters from patterns (case-insensitive)
fn compile_regex_filters(patterns: &[String]) -> Result<Vec<regex::Regex>> {
    let mut filters = Vec::new();
    for pattern in patterns {
        match regex::RegexBuilder::new(pattern)
            .case_insensitive(true)
            .build()
        {
            Ok(re) => filters.push(re),
            Err(e) => {
                println!(
                    "{} Invalid regex pattern '{}': {}",
                    "Error:".red(),
                    pattern,
                    e
                );
                anyhow::bail!("Invalid regex pattern");
            }
        }
    }
    Ok(filters)
}

/// Compile symbol regex filters from patterns (case-insensitive)
fn compile_symbol_filters(patterns: &[String]) -> Result<Vec<regex::Regex>> {
    let mut filters = Vec::new();
    for pattern in patterns {
        match regex::RegexBuilder::new(pattern)
            .case_insensitive(true)
            .build()
        {
            Ok(re) => filters.push(re),
            Err(e) => {
                println!(
                    "{} Invalid symbol regex pattern '{}': {}",
                    "Error:".red(),
                    pattern,
                    e
                );
                anyhow::bail!("Invalid symbol regex pattern");
            }
        }
    }
    Ok(filters)
}

/// Compile path regex filters from patterns (case-insensitive)
fn compile_path_filters(patterns: &[String]) -> Result<Vec<regex::Regex>> {
    let mut filters = Vec::new();
    for pattern in patterns {
        match regex::RegexBuilder::new(pattern)
            .case_insensitive(true)
            .build()
        {
            Ok(re) => filters.push(re),
            Err(e) => {
                println!(
                    "{} Invalid path regex pattern '{}': {}",
                    "Error:".red(),
                    pattern,
                    e
                );
                anyhow::bail!("Invalid path regex pattern");
            }
        }
    }
    Ok(filters)
}

/// Check if a commit matches all author, subject, regex, symbol, and path filters
fn commit_matches_filters(
    commit: &semcode::GitCommitInfo,
    author_filters: &[regex::Regex],
    subject_filters: &[regex::Regex],
    regex_filters: &[regex::Regex],
    symbol_filters: &[regex::Regex],
    path_filters: &[regex::Regex],
) -> bool {
    // Apply author filters (ANY must match - OR logic)
    if !author_filters.is_empty() {
        let matches_any = author_filters.iter().any(|re| re.is_match(&commit.author));
        if !matches_any {
            return false;
        }
    }

    // Apply subject filters (ANY must match - OR logic)
    if !subject_filters.is_empty() {
        let matches_any = subject_filters
            .iter()
            .any(|re| re.is_match(&commit.subject));
        if !matches_any {
            return false;
        }
    }

    // Apply regex filters (ALL must match)
    if !regex_filters.is_empty() {
        let combined = format!("{}\n\n{}", commit.message, commit.diff);
        for re in regex_filters {
            if !re.is_match(&combined) {
                return false;
            }
        }
    }

    // Apply symbol filters (ALL must match)
    if !symbol_filters.is_empty() {
        for re in symbol_filters {
            // Check if ANY symbol matches this pattern
            let matches_any = commit.symbols.iter().any(|symbol| re.is_match(symbol));
            if !matches_any {
                return false;
            }
        }
    }

    // Apply path filters (ANY must match - OR logic)
    if !path_filters.is_empty() {
        let matches_any_pattern = path_filters
            .iter()
            .any(|re| commit.files.iter().any(|file| re.is_match(file)));
        if !matches_any_pattern {
            return false;
        }
    }

    true
}

/// Display a single commit (verbose or compact mode)
fn display_commit(commit: &semcode::GitCommitInfo, index: usize, verbose: bool) {
    if verbose {
        // Verbose mode: show full details for each commit
        println!("\n{}", "─".repeat(80).bright_black());
        println!(
            "{}. {} {}",
            index.to_string().yellow(),
            "Commit:".bold(),
            commit.git_sha.yellow()
        );
        println!("   {} {}", "Author:".bold(), commit.author.cyan());
        println!("   {} {}", "Subject:".bold(), commit.subject);

        // Show modified symbols if any (limited to first 5)
        if !commit.symbols.is_empty() {
            let symbol_count = commit.symbols.len();
            let display_symbols: Vec<_> = commit.symbols.iter().take(5).collect();
            println!(
                "   {} ({})",
                "Modified Symbols:".bold().cyan(),
                symbol_count
            );
            for symbol in display_symbols {
                println!("     {}", symbol.yellow());
            }
            if symbol_count > 5 {
                println!("     ... and {} more", symbol_count - 5);
            }
        }

        // Show full message
        if !commit.message.is_empty() && commit.message != commit.subject {
            println!("\n   {}", "Message:".bold());
            for line in commit.message.lines() {
                println!("   {}", line);
            }
        }

        // Show diff if verbose
        if !commit.diff.is_empty() {
            println!("\n   {}", "Diff:".bold().blue());
            println!("   {}", "─".repeat(76).bright_black());
            for line in commit.diff.lines() {
                println!("   {}", line);
            }
            println!("   {}", "─".repeat(76).bright_black());
        }
    } else {
        // Default mode: show compact summary
        println!(
            "{}. {} {} - {}",
            index.to_string().yellow(),
            commit.git_sha[..12].to_string().bright_black(),
            commit.author.cyan(),
            commit.subject
        );
    }
}

/// Show summary statistics for commit display
fn show_commit_summary(params: &CommitSummaryParams) {
    println!("\n{}", "=".repeat(80));

    // Show summary with filtering/limiting info
    if !params.author_patterns.is_empty()
        || !params.subject_patterns.is_empty()
        || !params.regex_patterns.is_empty()
        || !params.symbol_patterns.is_empty()
        || !params.path_patterns.is_empty()
        || params.limit > 0
    {
        println!("{} ", "Summary:".bold().green());
        println!("  Total commits: {}", params.total_commits);
        if !params.author_patterns.is_empty()
            || !params.subject_patterns.is_empty()
            || !params.regex_patterns.is_empty()
            || !params.symbol_patterns.is_empty()
            || !params.path_patterns.is_empty()
        {
            println!("  Matched by filters: {}", params.matched_count);
        }
        println!("  Displayed: {}", params.displayed_count);
        if params.limit > 0 && params.matched_count > params.limit {
            println!(
                "  {} {} additional matching commits not shown (limited to {})",
                "Note:".yellow(),
                params.matched_count - params.displayed_count,
                params.limit
            );
        }
    } else {
        println!(
            "{} Total: {} commits",
            "Summary:".bold().green(),
            params.displayed_count
        );
    }

    if params.displayed_count == 0 {
        let filter_count = (!params.author_patterns.is_empty() as usize)
            + (!params.subject_patterns.is_empty() as usize)
            + (!params.regex_patterns.is_empty() as usize)
            + (!params.symbol_patterns.is_empty() as usize)
            + (!params.path_patterns.is_empty() as usize);

        if filter_count >= 2 {
            let mut filter_types = Vec::new();
            if !params.author_patterns.is_empty() {
                filter_types.push(format!(
                    "{} author pattern(s)",
                    params.author_patterns.len()
                ));
            }
            if !params.subject_patterns.is_empty() {
                filter_types.push(format!(
                    "{} subject pattern(s)",
                    params.subject_patterns.len()
                ));
            }
            if !params.regex_patterns.is_empty() {
                filter_types.push(format!("{} regex pattern(s)", params.regex_patterns.len()));
            }
            if !params.symbol_patterns.is_empty() {
                filter_types.push(format!(
                    "{} symbol pattern(s)",
                    params.symbol_patterns.len()
                ));
            }
            if !params.path_patterns.is_empty() {
                filter_types.push(format!("{} path pattern(s)", params.path_patterns.len()));
            }
            println!(
                "\n{} No commits matched ALL {}",
                "Info:".yellow(),
                filter_types.join(" and ")
            );
        } else if !params.author_patterns.is_empty() {
            println!(
                "\n{} No commits matched ANY {} author pattern(s): {}",
                "Info:".yellow(),
                params.author_patterns.len(),
                params.author_patterns.join(", ")
            );
        } else if !params.subject_patterns.is_empty() {
            println!(
                "\n{} No commits matched ANY {} subject pattern(s): {}",
                "Info:".yellow(),
                params.subject_patterns.len(),
                params.subject_patterns.join(", ")
            );
        } else if !params.regex_patterns.is_empty() {
            println!(
                "\n{} No commits matched ALL {} regex pattern(s): {}",
                "Info:".yellow(),
                params.regex_patterns.len(),
                params.regex_patterns.join(", ")
            );
        } else if !params.symbol_patterns.is_empty() {
            println!(
                "\n{} No commits matched ALL {} symbol pattern(s): {}",
                "Info:".yellow(),
                params.symbol_patterns.len(),
                params.symbol_patterns.join(", ")
            );
        } else if !params.path_patterns.is_empty() {
            println!(
                "\n{} No commits matched ANY {} path pattern(s): {}",
                "Info:".yellow(),
                params.path_patterns.len(),
                params.path_patterns.join(", ")
            );
        }
    }
}

/// Show all commits from database with optional filters
async fn show_all_commits(db: &DatabaseManager, params: &ShowAllCommitsParams<'_>) -> Result<()> {
    // Step 1: Get all commits from database
    let all_commits = db.get_all_git_commits().await?;

    if all_commits.is_empty() {
        println!("{} No commits found in database", "Info:".yellow());
        return Ok(());
    }

    // Step 2: Compile filters
    let author_filters = if !params.author_patterns.is_empty() {
        compile_regex_filters(params.author_patterns)?
    } else {
        Vec::new()
    };

    let subject_filters = if !params.subject_patterns.is_empty() {
        compile_regex_filters(params.subject_patterns)?
    } else {
        Vec::new()
    };

    let regex_filters = if !params.regex_patterns.is_empty() {
        compile_regex_filters(params.regex_patterns)?
    } else {
        Vec::new()
    };

    let symbol_filters = if !params.symbol_patterns.is_empty() {
        compile_symbol_filters(params.symbol_patterns)?
    } else {
        Vec::new()
    };

    let path_filters = if !params.path_patterns.is_empty() {
        compile_path_filters(params.path_patterns)?
    } else {
        Vec::new()
    };

    println!(
        "\n{} Found {} commit(s) in database:",
        "All Commits:".bold().green(),
        all_commits.len()
    );
    println!("{}", "=".repeat(80));

    // Step 3: Apply author/subject/regex/symbol/path filters first
    let filtered_commits: Vec<_> = all_commits
        .iter()
        .filter(|commit| {
            commit_matches_filters(
                commit,
                &author_filters,
                &subject_filters,
                &regex_filters,
                &symbol_filters,
                &path_filters,
            )
        })
        .collect();

    // Step 4: Build reachable commits set if needed (for > 10 filtered commits)
    let reachable_set = if let Some(reachable_from) = params.reachable_sha {
        if filtered_commits.len() > 10 {
            match git::get_reachable_commits(params.git_repo_path, reachable_from) {
                Ok(set) => Some(set),
                Err(e) => {
                    println!(
                        "{} Failed to build reachable commits set: {}. Using individual checks",
                        "Warning:".yellow(),
                        e
                    );
                    None
                }
            }
        } else {
            None
        }
    } else {
        None
    };

    // Step 5: Apply reachability filter and display commits
    let mut displayed_count = 0;
    let mut matched_count = 0;

    for commit in &filtered_commits {
        // Apply reachability filter if provided
        if let Some(reachable_from) = params.reachable_sha {
            // Use hashset if available, otherwise do individual check
            let is_reachable = if let Some(ref set) = reachable_set {
                set.contains(&commit.git_sha)
            } else {
                match git::is_commit_reachable(
                    params.git_repo_path,
                    reachable_from,
                    &commit.git_sha,
                ) {
                    Ok(true) => true,
                    Ok(false) => false,
                    Err(e) => {
                        println!(
                            "{} Failed to check reachability for commit {}: {}",
                            "Warning:".yellow(),
                            commit.git_sha,
                            e
                        );
                        false
                    }
                }
            };

            if !is_reachable {
                continue;
            }
        }

        matched_count += 1;

        // Apply params.limit
        if params.limit > 0 && displayed_count >= params.limit {
            continue;
        }

        displayed_count += 1;
        display_commit(commit, displayed_count, params.verbose);
    }

    // Step 5: Show summary
    let summary_params = CommitSummaryParams {
        total_commits: all_commits.len(),
        matched_count,
        displayed_count,
        limit: params.limit,
        author_patterns: params.author_patterns,
        subject_patterns: params.subject_patterns,
        regex_patterns: params.regex_patterns,
        symbol_patterns: params.symbol_patterns,
        path_patterns: params.path_patterns,
    };
    show_commit_summary(&summary_params);

    Ok(())
}

/// Show metadata for a git commit
async fn show_commit_metadata(
    db: &DatabaseManager,
    git_ref: &str,
    params: &ShowCommitMetadataParams<'_>,
) -> Result<()> {
    // Step 1: Resolve git reference to full SHA using gitoxide
    let resolved_sha = match gix::discover(params.git_repo_path) {
        Ok(repo) => match git::resolve_to_commit(&repo, git_ref) {
            Ok(commit) => commit.id().to_string(),
            Err(e) => {
                let err_msg = e.to_string();
                println!(
                    "{} Failed to resolve git reference '{}': {}",
                    "Error:".red(),
                    git_ref,
                    err_msg
                );

                // Provide helpful hint for common errors
                if err_msg.contains("0 ancestors") || err_msg.contains("out of range") {
                    println!(
                        "{} The reference points to a root commit (no parents). Cannot go back further in history.",
                        "Hint:".yellow()
                    );
                } else {
                    println!(
                        "{} Make sure the reference exists in the repository",
                        "Hint:".yellow()
                    );
                }
                return Ok(());
            }
        },
        Err(e) => {
            println!("{} Not in a git repository: {}", "Error:".red(), e);
            return Ok(());
        }
    };

    println!(
        "Resolved '{}' to commit: {}",
        git_ref.cyan(),
        resolved_sha.bright_black()
    );

    // Step 2: Query database for commit metadata
    let commit_opt = db.get_git_commit_by_sha(&resolved_sha).await?;

    // Try to get from database, fall back to git if not indexed
    let (
        commit_sha,
        commit_author,
        commit_subject,
        commit_message,
        commit_parent_sha,
        commit_symbols,
        commit_files,
        commit_tags,
        commit_diff,
        is_indexed,
    ) = match commit_opt {
        Some(c) => (
            c.git_sha.clone(),
            c.author.clone(),
            c.subject.clone(),
            c.message.clone(),
            c.parent_sha.clone(),
            c.symbols.clone(),
            c.files.clone(),
            c.tags.clone(),
            c.diff.clone(),
            true,
        ),
        None => {
            // Commit not indexed - fall back to reading from git
            println!(
                "{} Commit {} not found in index - reading from git",
                "⚠️ Warning:".yellow(),
                resolved_sha.bright_black()
            );

            match git::get_commit_info_from_git(params.git_repo_path, &resolved_sha) {
                Ok(git_commit) => {
                    (
                        git_commit.git_sha,
                        git_commit.author,
                        git_commit.subject,
                        git_commit.message,
                        git_commit.parent_sha,
                        git_commit.symbols, // Symbols extracted from diff
                        git_commit.files,   // Files changed in commit
                        std::collections::HashMap::new(), // No tags extracted from git
                        git_commit.diff,
                        false,
                    )
                }
                Err(e) => {
                    println!("{} Failed to read commit from git: {}", "Error:".red(), e);
                    return Ok(());
                }
            }
        }
    };

    // Step 2b: Apply reachability filter if provided
    if let Some(reachable_from) = params.reachable_sha {
        match git::is_commit_reachable(params.git_repo_path, reachable_from, &resolved_sha) {
            Ok(true) => {
                // Commit is reachable, continue processing
            }
            Ok(false) => {
                println!(
                    "{} Commit {} is not reachable from {}",
                    "Info:".yellow(),
                    resolved_sha.bright_black(),
                    reachable_from
                );
                return Ok(());
            }
            Err(e) => {
                println!("{} Failed to check reachability: {}", "Error:".red(), e);
                return Ok(());
            }
        }
    }

    // Step 2c: Apply author filters if provided (ANY must match - OR logic)
    if !params.author_patterns.is_empty() {
        let mut author_regexes = Vec::new();
        for pattern in params.author_patterns {
            match regex::Regex::new(pattern) {
                Ok(re) => author_regexes.push(re),
                Err(e) => {
                    println!(
                        "{} Invalid author regex pattern '{}': {}",
                        "Error:".red(),
                        pattern,
                        e
                    );
                    return Ok(());
                }
            }
        }

        // Check if ANY author pattern matches
        let matches_any = author_regexes.iter().any(|re| re.is_match(&commit_author));
        if !matches_any {
            println!(
                "{} Commit {} does not match any of {} author pattern(s): {}",
                "Info:".yellow(),
                resolved_sha.bright_black(),
                params.author_patterns.len(),
                params.author_patterns.join(", ")
            );
            return Ok(());
        }
    }

    // Step 2d: Apply subject filters if provided (ANY must match - OR logic)
    if !params.subject_patterns.is_empty() {
        let mut subject_regexes = Vec::new();
        for pattern in params.subject_patterns {
            match regex::Regex::new(pattern) {
                Ok(re) => subject_regexes.push(re),
                Err(e) => {
                    println!(
                        "{} Invalid subject regex pattern '{}': {}",
                        "Error:".red(),
                        pattern,
                        e
                    );
                    return Ok(());
                }
            }
        }

        // Check if ANY subject pattern matches
        let matches_any = subject_regexes
            .iter()
            .any(|re| re.is_match(&commit_subject));
        if !matches_any {
            println!(
                "{} Commit {} does not match any of {} subject pattern(s): {}",
                "Info:".yellow(),
                resolved_sha.bright_black(),
                params.subject_patterns.len(),
                params.subject_patterns.join(", ")
            );
            return Ok(());
        }
    }

    // Step 3: Apply regex filters if provided (ALL must match)
    if !params.regex_patterns.is_empty() {
        // Compile all regex patterns
        let mut regexes = Vec::new();
        for pattern in params.regex_patterns {
            match regex::Regex::new(pattern) {
                Ok(re) => regexes.push(re),
                Err(e) => {
                    println!(
                        "{} Invalid regex pattern '{}': {}",
                        "Error:".red(),
                        pattern,
                        e
                    );
                    return Ok(());
                }
            }
        }

        // Check if commit message or diff matches ALL regex patterns
        let combined = format!("{}\n\n{}", commit_message, commit_diff);
        let mut failed_patterns = Vec::new();
        for (i, re) in regexes.iter().enumerate() {
            if !re.is_match(&combined) {
                failed_patterns.push(params.regex_patterns[i].as_str());
            }
        }

        if !failed_patterns.is_empty() {
            println!(
                "{} Commit {} does not match {} regex pattern(s): {}",
                "Info:".yellow(),
                resolved_sha.bright_black(),
                failed_patterns.len(),
                failed_patterns.join(", ")
            );
            return Ok(());
        }
    }

    // Step 3b: Apply symbol filters if provided (ALL must match)
    if !params.symbol_patterns.is_empty() {
        // Compile all symbol regex patterns
        let mut symbol_regexes = Vec::new();
        for pattern in params.symbol_patterns {
            match regex::Regex::new(pattern) {
                Ok(re) => symbol_regexes.push(re),
                Err(e) => {
                    println!(
                        "{} Invalid symbol regex pattern '{}': {}",
                        "Error:".red(),
                        pattern,
                        e
                    );
                    return Ok(());
                }
            }
        }

        // Check if commit symbols match ALL symbol patterns
        let mut failed_symbol_patterns = Vec::new();
        for (i, re) in symbol_regexes.iter().enumerate() {
            // Check if ANY symbol matches this pattern
            let matches_any = commit_symbols.iter().any(|symbol| re.is_match(symbol));
            if !matches_any {
                failed_symbol_patterns.push(params.symbol_patterns[i].as_str());
            }
        }

        if !failed_symbol_patterns.is_empty() {
            println!(
                "{} Commit {} does not match {} symbol pattern(s): {}",
                "Info:".yellow(),
                resolved_sha.bright_black(),
                failed_symbol_patterns.len(),
                failed_symbol_patterns.join(", ")
            );
            return Ok(());
        }
    }

    // Step 3c: Apply path filters if provided (ANY must match - OR logic)
    if !params.path_patterns.is_empty() {
        // Compile all path regex patterns
        let mut path_regexes = Vec::new();
        for pattern in params.path_patterns {
            match regex::Regex::new(pattern) {
                Ok(re) => path_regexes.push(re),
                Err(e) => {
                    println!(
                        "{} Invalid path regex pattern '{}': {}",
                        "Error:".red(),
                        pattern,
                        e
                    );
                    return Ok(());
                }
            }
        }

        // Check if commit files match ANY path pattern
        let matches_any_pattern = path_regexes
            .iter()
            .any(|re| commit_files.iter().any(|file| re.is_match(file)));

        if !matches_any_pattern {
            println!(
                "{} Commit {} does not match any of {} path pattern(s): {}",
                "Info:".yellow(),
                resolved_sha.bright_black(),
                params.path_patterns.len(),
                params.path_patterns.join(", ")
            );
            return Ok(());
        }
    }

    // Step 4: Display commit metadata
    if !is_indexed {
        println!(
            "\n{}",
            "⚠️  COMMIT NOT INDEXED - SHOWING GIT DATA".bold().yellow()
        );
    }
    println!("\n{}", "=== Git Commit Metadata ===".bold().green());
    println!("{} {}", "Commit:".bold(), commit_sha.yellow());
    println!("{} {}", "Author:".bold(), commit_author.cyan());
    println!("{} {}", "Subject:".bold(), commit_subject);

    // Show parent commits if any
    if !commit_parent_sha.is_empty() {
        println!("\n{}", "Parents:".bold());
        for parent in &commit_parent_sha {
            println!("  {}", parent.bright_black());
        }
    }

    // Show tags if any
    if !commit_tags.is_empty() {
        println!("\n{}", "Tags:".bold());
        for (tag_name, tag_values) in &commit_tags {
            for value in tag_values {
                println!("  {}: {}", tag_name.magenta(), value);
            }
        }
    }

    // Show symbols if any
    if !commit_symbols.is_empty() {
        println!(
            "\n{} ({} symbols)",
            "Modified Symbols:".bold().cyan(),
            commit_symbols.len()
        );
        let mut sorted_symbols = commit_symbols.clone();
        sorted_symbols.sort();
        for symbol in &sorted_symbols {
            println!("  {}", symbol.yellow());
        }
    }

    // Show full message
    if !commit_message.is_empty() && commit_message != commit_subject {
        println!("\n{}", "Message:".bold());
        println!("{}", "─".repeat(60).bright_black());
        println!("{}", commit_message);
        println!("{}", "─".repeat(60).bright_black());
    }

    // Show diff if params.verbose flag is set
    if params.verbose {
        if !commit_diff.is_empty() {
            println!("\n{}", "Diff:".bold().blue());
            println!("{}", "─".repeat(80).bright_black());
            println!("{}", commit_diff);
            println!("{}", "─".repeat(80).bright_black());
        } else {
            println!("\n{} No diff available for this commit", "Info:".yellow());
        }
    }

    Ok(())
}

/// Show metadata for commits in a git range
async fn show_commit_range(
    db: &DatabaseManager,
    range: &str,
    params: &ShowAllCommitsParams<'_>,
) -> Result<()> {
    // Step 1: Resolve git range using gitoxide
    let range_commits = match gix::discover(params.git_repo_path) {
        Ok(repo) => {
            // Parse the range (FROM..TO)
            let range_parts: Vec<&str> = range.split("..").collect();
            if range_parts.len() != 2 {
                println!(
                    "{} Invalid git range format: '{}'. Expected format: FROM..TO (e.g., HEAD~10..HEAD)",
                    "Error:".red(),
                    range
                );
                return Ok(());
            }

            let from_ref = range_parts[0];
            let to_ref = range_parts[1];

            // Resolve both references
            let from_commit = match git::resolve_to_commit(&repo, from_ref) {
                Ok(c) => c,
                Err(e) => {
                    let err_msg = e.to_string();
                    println!(
                        "{} Failed to resolve git reference '{}': {}",
                        "Error:".red(),
                        from_ref,
                        err_msg
                    );

                    // Provide helpful hint for common errors
                    if err_msg.contains("0 ancestors") || err_msg.contains("out of range") {
                        println!(
                            "{} The reference points to a root commit (no parents). Cannot go back further in history.",
                            "Hint:".yellow()
                        );
                    }
                    return Ok(());
                }
            };

            let to_commit = match git::resolve_to_commit(&repo, to_ref) {
                Ok(c) => c,
                Err(e) => {
                    let err_msg = e.to_string();
                    println!(
                        "{} Failed to resolve git reference '{}': {}",
                        "Error:".red(),
                        to_ref,
                        err_msg
                    );

                    // Provide helpful hint for common errors
                    if err_msg.contains("0 ancestors") || err_msg.contains("out of range") {
                        println!(
                            "{} The reference points to a root commit (no parents). Cannot go back further in history.",
                            "Hint:".yellow()
                        );
                    }
                    return Ok(());
                }
            };

            // Walk the commit history
            let to_id = to_commit.id().detach();
            let from_id = from_commit.id().detach();

            match repo
                .rev_walk([to_id])
                .with_hidden([from_id])
                .sorting(gix::revision::walk::Sorting::ByCommitTime(
                    Default::default(),
                ))
                .all()
            {
                Ok(walk) => {
                    let mut commits = Vec::new();
                    // Higher params.limit when any filtering is active, since results will be filtered down
                    let max_commits = if !params.author_patterns.is_empty()
                        || !params.subject_patterns.is_empty()
                        || !params.regex_patterns.is_empty()
                        || !params.symbol_patterns.is_empty()
                    {
                        1_000_000 // Allow larger ranges when filtering
                    } else {
                        10_000 // Standard safety params.limit
                    };

                    for commit_result in walk {
                        match commit_result {
                            Ok(commit_info) => {
                                if commits.len() >= max_commits {
                                    println!(
                                        "{} Git range {} is too large (>{} commits)",
                                        "Error:".red(),
                                        range,
                                        max_commits
                                    );
                                    if params.author_patterns.is_empty()
                                        && params.subject_patterns.is_empty()
                                        && params.regex_patterns.is_empty()
                                        && params.symbol_patterns.is_empty()
                                    {
                                        println!(
                                            "{} Try using -f, -s, -r, or -g <regex> to filter results, or use a smaller range",
                                            "Hint:".yellow()
                                        );
                                    } else {
                                        println!(
                                            "{} Try using a smaller range or more specific filter patterns",
                                            "Hint:".yellow()
                                        );
                                    }
                                    return Ok(());
                                }

                                let commit_id = commit_info.id().to_string();
                                commits.push(commit_id);
                            }
                            Err(e) => {
                                tracing::warn!("Error walking commits: {}", e);
                                break;
                            }
                        }
                    }

                    commits
                }
                Err(e) => {
                    println!("{} Failed to walk git history: {}", "Error:".red(), e);
                    return Ok(());
                }
            }
        }
        Err(e) => {
            println!("{} Not in a git repository: {}", "Error:".red(), e);
            return Ok(());
        }
    };

    if range_commits.is_empty() {
        println!("{} No commits found in range {}", "Info:".yellow(), range);
        return Ok(());
    }

    // Step 2: Compile filters
    let author_filters = if !params.author_patterns.is_empty() {
        compile_regex_filters(params.author_patterns)?
    } else {
        Vec::new()
    };

    let subject_filters = if !params.subject_patterns.is_empty() {
        compile_regex_filters(params.subject_patterns)?
    } else {
        Vec::new()
    };

    let regex_filters = if !params.regex_patterns.is_empty() {
        compile_regex_filters(params.regex_patterns)?
    } else {
        Vec::new()
    };

    let symbol_filters = if !params.symbol_patterns.is_empty() {
        compile_symbol_filters(params.symbol_patterns)?
    } else {
        Vec::new()
    };

    let path_filters = if !params.path_patterns.is_empty() {
        compile_path_filters(params.path_patterns)?
    } else {
        Vec::new()
    };

    println!(
        "\n{} Found {} commit(s) in range {}:",
        "Git Range:".bold().green(),
        range_commits.len(),
        range.cyan()
    );
    println!("{}", "=".repeat(80));

    // Step 3: Process commits in chunks of 256 with database-level filtering
    const CHUNK_SIZE: usize = 256;

    // Convert regex and symbol patterns to strings for database filtering
    let regex_filter_patterns: Vec<String> = regex_filters
        .iter()
        .map(|re| re.as_str().to_string())
        .collect();
    let symbol_filter_patterns: Vec<String> = symbol_filters
        .iter()
        .map(|re| re.as_str().to_string())
        .collect();

    // Collect all filtered commits from all chunks first
    let mut all_filtered_commits = Vec::new();
    for chunk_start in (0..range_commits.len()).step_by(CHUNK_SIZE) {
        let chunk_end = (chunk_start + CHUNK_SIZE).min(range_commits.len());
        let chunk = &range_commits[chunk_start..chunk_end];

        // Query this chunk with database-level filtering
        let chunk_results = db
            .query_commits_chunk_filtered(chunk, &regex_filter_patterns, &symbol_filter_patterns)
            .await?;

        // Apply author, subject, and path filtering to chunk results
        for commit in chunk_results {
            // Apply author filters (ANY must match - OR logic)
            if !author_filters.is_empty() {
                let matches_any = author_filters.iter().any(|re| re.is_match(&commit.author));
                if !matches_any {
                    continue;
                }
            }

            // Apply subject filters (ANY must match - OR logic)
            if !subject_filters.is_empty() {
                let matches_any = subject_filters
                    .iter()
                    .any(|re| re.is_match(&commit.subject));
                if !matches_any {
                    continue;
                }
            }

            // Apply path filters (ANY must match - OR logic)
            if !path_filters.is_empty() {
                let matches_any_pattern = path_filters
                    .iter()
                    .any(|re| commit.files.iter().any(|file| re.is_match(file)));
                if !matches_any_pattern {
                    continue;
                }
            }
            all_filtered_commits.push(commit);
        }
    }

    // Step 4: Build reachable commits set if needed (for > 10 filtered commits)
    let reachable_set = if let Some(reachable_from) = params.reachable_sha {
        if all_filtered_commits.len() > 10 {
            match git::get_reachable_commits(params.git_repo_path, reachable_from) {
                Ok(set) => Some(set),
                Err(e) => {
                    println!(
                        "{} Failed to build reachable commits set: {}. Using individual checks",
                        "Warning:".yellow(),
                        e
                    );
                    None
                }
            }
        } else {
            None
        }
    } else {
        None
    };

    // Step 5: Apply reachability filter and display commits
    let mut displayed_count = 0;
    let mut matched_count = 0;

    for commit in &all_filtered_commits {
        // Apply reachability filter if provided
        if let Some(reachable_from) = params.reachable_sha {
            // Use hashset if available, otherwise do individual check
            let is_reachable = if let Some(ref set) = reachable_set {
                set.contains(&commit.git_sha)
            } else {
                match git::is_commit_reachable(
                    params.git_repo_path,
                    reachable_from,
                    &commit.git_sha,
                ) {
                    Ok(true) => true,
                    Ok(false) => false,
                    Err(e) => {
                        println!(
                            "{} Failed to check reachability for commit {}: {}",
                            "Warning:".yellow(),
                            commit.git_sha,
                            e
                        );
                        false
                    }
                }
            };

            if !is_reachable {
                continue;
            }
        }

        matched_count += 1;

        // Apply params.limit
        if params.limit > 0 && displayed_count >= params.limit {
            continue;
        }

        displayed_count += 1;
        display_commit(commit, displayed_count, params.verbose);
    }

    // Step 6: Show summary
    let summary_params = CommitSummaryParams {
        total_commits: range_commits.len(),
        matched_count,
        displayed_count,
        limit: params.limit,
        author_patterns: params.author_patterns,
        subject_patterns: params.subject_patterns,
        regex_patterns: params.regex_patterns,
        symbol_patterns: params.symbol_patterns,
        path_patterns: params.path_patterns,
    };
    show_commit_summary(&summary_params);

    Ok(())
}
