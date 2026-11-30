// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::database::macro_via::TruncCause;
use crate::types::Handover;
use crate::{DatabaseManager, FunctionInfo};
use anstream::stdout;
use anyhow::Result;
use owo_colors::OwoColorize as _;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Write;

#[derive(Debug)]
pub struct CallNode {
    pub name: String,
    pub file: String,
    pub line: u32,
    /// The preprocessor arm this definition sits under, if any.
    pub guard: Option<String>,
    /// A Kconfig term asserted higher up this path that this definition's
    /// guard negates: no configuration runs both, so the walk stops here.
    pub contradicts: Option<String>,
    /// The macro this node is reached through, where the hop into it passes
    /// through a macro body: `via pr_info`. `None` on ordinary hops.
    pub via: Option<String>,
    pub children: Vec<CallNode>,
}

impl CallNode {
    fn named(name: &str) -> Self {
        CallNode {
            name: name.to_string(),
            file: String::new(),
            line: 0,
            guard: None,
            contradicts: None,
            via: None,
            children: Vec::new(),
        }
    }
}

/// Helper structure to hold call relationships for functions and macros
#[derive(Debug)]
struct CallRelationships {
    function_calls: HashMap<String, Vec<String>>,
    function_callers: HashMap<String, Vec<String>>,
    /// Where a name is defined more than once in the file the walk reaches,
    /// each of those definitions with what it calls.
    function_arms: HashMap<String, Vec<crate::types::CalleeDefinition>>,
}

impl CallRelationships {
    async fn new_with_git(
        db: &DatabaseManager,
        function_names: &[String],
        git_sha: Option<&str>,
        forward: bool,
    ) -> Result<Self> {
        let mut function_calls = HashMap::new();
        let mut function_callers = HashMap::new();
        let mut function_arms = HashMap::new();

        // Load call relationships for all functions in the chain, in the
        // direction being walked only: the forward walk never reads
        // callers, and the reverse walk never reads calls or arms.
        for func_name in function_names {
            if forward {
                let callees = if let Some(sha) = git_sha {
                    // Use git-aware versions when git SHA is provided
                    db.get_function_callees_git_aware(func_name, sha)
                        .await
                        .unwrap_or_default()
                } else {
                    // Use regular versions when no git SHA
                    db.get_function_callees(func_name).await.unwrap_or_default()
                };
                if !callees.is_empty() {
                    function_calls.insert(func_name.clone(), callees);
                }
                if let Some(sha) = git_sha {
                    let arms = db
                        .get_callee_arms_in(func_name, sha, crate::domain::Context::Any)
                        .await
                        .unwrap_or_default();
                    if arms.len() > 1 {
                        function_arms.insert(func_name.clone(), arms);
                    }
                }
            } else {
                let callers = if let Some(sha) = git_sha {
                    // Use git-aware versions when git SHA is provided
                    db.get_function_callers_git_aware(func_name, sha)
                        .await
                        .unwrap_or_default()
                } else {
                    // Use regular versions when no git SHA
                    db.get_function_callers(func_name).await.unwrap_or_default()
                };
                if !callers.is_empty() {
                    function_callers.insert(func_name.clone(), callers);
                }
            }
        }

        Ok(CallRelationships {
            function_calls,
            function_callers,
            function_arms,
        })
    }
}

pub async fn show_callchain(db: &DatabaseManager, name: &str, git_sha: &str) -> Result<()> {
    show_callchain_to_writer(db, name, &mut stdout(), git_sha).await
}

pub async fn find_all_paths(db: &DatabaseManager, target_name: &str, git_sha: &str) -> Result<()> {
    find_all_paths_to_writer(db, target_name, &mut stdout(), git_sha).await
}

async fn build_forward_callchain_with_git(
    db: &DatabaseManager,
    func_name: &str,
    max_depth: usize,
    git_sha: Option<&str>,
) -> Result<CallNode> {
    // Efficiently collect only the functions we need for this call chain
    let chain_functions = db
        .collect_callchain_functions(func_name, max_depth, true, false, git_sha)
        .await?;
    let function_names: Vec<String> = chain_functions.iter().cloned().collect();
    let function_map = db.get_functions_by_names(&function_names).await?;
    let call_relationships =
        CallRelationships::new_with_git(db, &function_names, git_sha, true).await?;

    let walk = Walk {
        function_map: &function_map,
        call_relationships: &call_relationships,
        forward: true,
    };
    Ok(build_callchain_recursive_sync(
        &walk,
        func_name,
        max_depth,
        &mut HashSet::new(),
        crate::domain::Context::Any,
        &[],
    ))
}

async fn build_reverse_callchain_with_git(
    db: &DatabaseManager,
    func_name: &str,
    max_depth: usize,
    git_sha: Option<&str>,
) -> Result<CallNode> {
    // Efficiently collect only the functions we need for this call chain
    let chain_functions = db
        .collect_callchain_functions(func_name, max_depth, false, true, git_sha)
        .await?;
    let function_names: Vec<String> = chain_functions.iter().cloned().collect();
    let function_map = db.get_functions_by_names(&function_names).await?;
    let call_relationships =
        CallRelationships::new_with_git(db, &function_names, git_sha, false).await?;

    let walk = Walk {
        function_map: &function_map,
        call_relationships: &call_relationships,
        forward: false,
    };
    Ok(build_callchain_recursive_sync(
        &walk,
        func_name,
        max_depth,
        &mut HashSet::new(),
        crate::domain::Context::Any,
        &[],
    ))
}

/// What one chain walk reads from, and in which direction.
#[derive(Clone, Copy)]
struct Walk<'a> {
    function_map: &'a HashMap<String, Vec<FunctionInfo>>,
    call_relationships: &'a CallRelationships,
    forward: bool,
}

/// Walk the chain, carrying the build it entered from.
///
/// The context is sticky. A hop into generic code does not clear it, because
/// generic code calls whichever definition the build selects: that is what
/// keeps `do_page_fault` -> `handle_mm_fault` -> `pte_present` on x86
/// through a file in mm/. A hop into an architecture's own code narrows it,
/// and a hop into another architecture is not walked at all.
///
/// A name defined once per configuration in the file the walk reaches is
/// walked through every arm, each its own node under its guard, because an
/// audit has to see every branch. `facts` are the Kconfig terms the guards
/// above this hop asserted; an arm whose guard negates one of them cannot
/// run on this path, and is shown as such rather than walked.
fn build_callchain_recursive_sync(
    walk: &Walk,
    func_name: &str,
    remaining_depth: usize,
    visited: &mut HashSet<String>,
    context: crate::domain::Context,
    facts: &[String],
) -> CallNode {
    let Walk {
        function_map,
        call_relationships,
        forward,
    } = *walk;
    // Prevent infinite recursion
    if remaining_depth == 0 || visited.contains(func_name) {
        return CallNode::named(func_name);
    }

    visited.insert(func_name.to_string());

    let mut node = CallNode::named(func_name);

    // The definition this walk can reach, not whichever one sorts first.
    // Choosing per hop, with nothing carried between them, is what lets a
    // chain rooted in x86 list an alpha caller and a sparc callee.
    let reachable = function_map.get(func_name).and_then(|definitions| {
        definitions
            .iter()
            .find(|func| context.admits(crate::domain::domain_of(&func.file_path)))
    });

    if let Some(func) = reachable {
        node.file = func.file_path.clone();
        node.line = func.line_start;

        // Narrow on entering an architecture's own code, keep what we had on
        // generic code.
        let here = crate::domain::domain_of(&func.file_path);
        let child_context = match context {
            crate::domain::Context::In(current) if current.arch.is_some() => context,
            _ => crate::domain::Context::In(here),
        };

        let arms = if forward {
            call_relationships.function_arms.get(func_name)
        } else {
            None
        };

        if let Some(arms) = arms {
            // One node per arm, each walked under its own guard.
            for arm in arms {
                let mut arm_node = CallNode::named(func_name);
                arm_node.file = arm.file_path.clone();
                arm_node.line = arm.line_start;
                arm_node.guard = arm.guard.clone();
                if let Some(arm_facts) = facts_below(facts, arm.guard.as_deref(), &mut arm_node) {
                    for next_func in &arm.callees {
                        let child = build_callchain_recursive_sync(
                            walk,
                            next_func,
                            remaining_depth - 1,
                            visited,
                            child_context,
                            &arm_facts,
                        );
                        arm_node.children.push(child);
                    }
                }
                node.children.push(arm_node);
            }
        } else {
            node.guard = func.guard.clone();
            let next_funcs = if forward {
                call_relationships.function_calls.get(func_name)
            } else {
                call_relationships.function_callers.get(func_name)
            };
            let child_facts = match forward {
                true => facts_below(facts, func.guard.as_deref(), &mut node),
                // A caller's guard says nothing about the callee's path.
                false => Some(facts.to_vec()),
            };

            if let (Some(funcs), Some(child_facts)) = (next_funcs, child_facts) {
                for next_func in funcs {
                    let child = build_callchain_recursive_sync(
                        walk,
                        next_func,
                        remaining_depth - 1,
                        visited,
                        child_context,
                        &child_facts,
                    );
                    node.children.push(child);
                }
            }
        }
    }

    visited.remove(func_name);
    node
}

/// The facts a definition under `guard` hands down to what it calls, or
/// `None` -- with the node marked -- where the guard contradicts a fact the
/// path already holds.
fn facts_below(facts: &[String], guard: Option<&str>, node: &mut CallNode) -> Option<Vec<String>> {
    let Some(guard) = guard else {
        return Some(facts.to_vec());
    };
    let held: Vec<&str> = facts.iter().map(String::as_str).collect();
    if let Some(fact) = crate::guard::contradiction(&held, guard) {
        node.contradicts = Some(fact.to_string());
        return None;
    }
    let mut below = facts.to_vec();
    for term in crate::guard::config_facts(guard) {
        if !below.contains(&term) {
            below.push(term);
        }
    }
    Some(below)
}

/// The arms of a callee its file defines more than once, as a chain lists
/// them under the callee: each arm's location and guard, and what it calls.
///
/// An arm whose guard negates a Kconfig term every arm of the chain's root
/// asserts (see [`crate::guard::shared_facts`]) cannot run on this chain: it
/// is listed with the term, and what it calls is not. The root's callees
/// are the union over its arms, so a fact only one root arm asserts would
/// hide a callee another root arm reaches. `colored` is false for a reader
/// that is not a terminal.
pub fn write_callee_arms(
    writer: &mut dyn Write,
    arms: &[crate::types::CalleeDefinition],
    root_facts: &[String],
    down_levels: usize,
    colored: bool,
) -> Result<()> {
    let held: Vec<&str> = root_facts.iter().map(String::as_str).collect();
    for arm in arms {
        let place = format!("{}:{}", arm.file_path, arm.line_start);
        let mut note = crate::types::under(arm.guard.as_deref());
        let contradicted = arm
            .guard
            .as_deref()
            .and_then(|guard| crate::guard::contradiction(&held, guard));
        if let Some(fact) = contradicted {
            note.push_str(&format!(" [cannot run here: {fact} holds above]"));
        }
        if colored {
            writeln!(writer, "   └─ ({}){}", place.bright_black(), note.yellow())?;
        } else {
            writeln!(writer, "   └─ ({place}){note}")?;
        }
        if contradicted.is_some() || down_levels < 2 {
            continue;
        }
        for next in arm.callees.iter().take(3) {
            if colored {
                writeln!(writer, "      └─ {}", next.bright_black())?;
            } else {
                writeln!(writer, "      └─ {next}")?;
            }
        }
        if arm.callees.len() > 3 {
            writeln!(writer, "      └─ ... and {} more", arm.callees.len() - 3)?;
        }
    }
    Ok(())
}

/// What a node prints after its location: the arm it sits under, and why
/// the walk stopped there if it did.
fn node_annotation(node: &CallNode) -> String {
    let mut text = crate::types::under(node.guard.as_deref());
    if let Some(fact) = &node.contradicts {
        text.push_str(&format!(" [cannot run here: {fact} holds above]"));
    }
    if let Some(via) = &node.via {
        text.push_str(&format!(" [via {via}]"));
    }
    text
}

pub fn print_callchain_tree(node: &CallNode, indent: usize) {
    let indent_str = "  ".repeat(indent);
    let marker = if indent == 0 { "" } else { "└─ " };

    if node.file.is_empty() {
        println!("{}{}{}", indent_str, marker, node.name.yellow());
    } else {
        println!(
            "{}{}{} ({}:{}){}",
            indent_str,
            marker,
            node.name.yellow(),
            node.file.bright_black(),
            node.line,
            node_annotation(node).yellow()
        );
    }

    for child in &node.children {
        print_callchain_tree(child, indent + 1);
    }

    if indent > 0 && node.children.is_empty() && node.file.is_empty() {
        println!("{}  {}", indent_str, "(...)".bright_black());
    }
}

fn find_paths_bfs(
    function_map: &HashMap<String, Vec<FunctionInfo>>,
    call_relationships: &CallRelationships,
    start: &str,
    target: &str,
    max_depth: usize,
) -> Option<Vec<Vec<String>>> {
    if start == target {
        return Some(vec![vec![start.to_string()]]);
    }

    let mut queue = VecDeque::new();
    let mut visited = HashSet::new();
    let mut paths = Vec::new();

    queue.push_back((start.to_string(), vec![start.to_string()]));
    visited.insert(start.to_string());

    while let Some((current, path)) = queue.pop_front() {
        if path.len() > max_depth {
            continue;
        }

        if let Some(_func) = function_map.get(&current) {
            // Get callees from call relationships instead of func.calls
            if let Some(callees) = call_relationships.function_calls.get(&current) {
                for callee in callees {
                    if callee == target {
                        let mut complete_path = path.clone();
                        complete_path.push(callee.clone());
                        paths.push(complete_path);
                    } else if !visited.contains(callee) && path.len() < max_depth {
                        visited.insert(callee.clone());
                        let mut new_path = path.clone();
                        new_path.push(callee.clone());
                        queue.push_back((callee.clone(), new_path));
                    }
                }
            }
        }
    }

    if paths.is_empty() {
        None
    } else {
        Some(paths)
    }
}

// Writer-based versions of callchain functions for both CLI and MCP usage

/// When the section a function is filed in gets walked.
///
/// A module's exit function runs when the module is removed, and its init
/// function runs when the module is inserted, which is boot only for a
/// built-in. Saying "at boot" for either is wrong for a loadable module.
fn when_it_runs(level: &str) -> &'static str {
    crate::TreeSitterAnalyzer::entry_point_macro(level)
        .map(|(_, when)| when)
        .unwrap_or("runs at boot")
}

/// What to add to a name's file and line where the tree defines the name more
/// than once.
///
/// One row of a list is the wrong place for the full note: a caller list runs
/// to thousands of rows and `callers pr_warn` names 4,065 of them. Measured on
/// this tree, 2 of 20 rows of one such list have an ambiguous name, so the
/// count is worth carrying and the paths are not. The reader who wants them
/// asks about that name.
/// What to say about a name whose definitions all belong to another build.
///
/// "Not found" would be a lie: the name is defined, just not anywhere this
/// caller can reach. Naming where the other side lives is the whole
/// difference between a dead end and a breadcrumb.
pub fn elsewhere_note(
    candidates: &[crate::types::DefinitionSite],
    context: crate::domain::Context,
) -> String {
    // The whole build, not only its architecture. A candidate can be
    // rejected for belonging to another program while sitting in a path that
    // names the architecture that was asked for, and an answer that says
    // "no definition in x86" beside an `arch/x86` path reads as wrong rather
    // than as a different program.
    let here = match context {
        crate::domain::Context::In(domain) => domain.describe(),
        crate::domain::Context::Any => "this build".to_string(),
    };
    let mut sites: Vec<String> = candidates
        .iter()
        .map(|site| {
            format!(
                "{}:{}{}",
                site.file_path,
                site.line_start,
                site.qualifier
                    .as_deref()
                    .map_or_else(String::new, |owner| format!(" ({owner})")),
            )
        })
        .collect();
    sites.sort();
    const SHOWN: usize = 3;
    let listed = if sites.len() > SHOWN {
        format!(
            "{}, and {} more",
            sites[..SHOWN].join(", "),
            sites.len() - SHOWN
        )
    } else {
        sites.join(", ")
    };
    format!("no definition in {here}; defined at {listed}")
}

fn definition_marker(chosen: &crate::types::ChosenDefinition) -> String {
    match chosen.others.len() {
        0 => String::new(),
        others => format!(
            " [1 of {} definitions{}{}]",
            others + 1,
            crate::types::under(chosen.function.guard.as_deref()),
            chosen
                .function
                .qualifier
                .as_deref()
                .map_or_else(String::new, |owner| format!(": {owner}")),
        ),
    }
}

pub async fn show_callers_to_writer(
    db: &DatabaseManager,
    name: &str,
    writer: &mut dyn Write,
    verbose: bool,
    git_sha: &str,
) -> Result<()> {
    show_callers_to_writer_in(
        db,
        name,
        writer,
        verbose,
        git_sha,
        crate::domain::Context::Any,
    )
    .await
}

pub async fn show_callers_to_writer_in(
    db: &DatabaseManager,
    name: &str,
    writer: &mut dyn Write,
    verbose: bool,
    git_sha: &str,
    pin: crate::domain::Context,
) -> Result<()> {
    let search_msg = format!("Finding all functions that call: {}", name.cyan());
    writeln!(writer, "{search_msg}")?;

    // Search for function - macros are now stored as functions
    let chosen_opt = db
        .find_function_git_aware_reporting(name, git_sha, pin)
        .await?
        .chosen();

    match chosen_opt {
        Some(chosen) => {
            // Callers are found by name, and a name can belong to several
            // functions. Listing them under one definition's heading says the
            // callers of the others belong to it.
            if let Some(note) = chosen.ambiguity_note(crate::types::Surface::Repl) {
                writeln!(writer, "{} {}", "Ambiguous:".bold().yellow(), note)?;
            }
            let func = chosen.function;
            let subject_context =
                crate::domain::Context::In(crate::domain::domain_of(&func.file_path));
            // Callers of THIS definition, not of the name: a caller in
            // another architecture calls the definition in its own.
            let callers = db
                .get_function_callers_in(name, git_sha, subject_context)
                .await?;
            let indirect = db.find_indirect_callers(name, git_sha).await?;
            // Nothing in the source calls an initcall: the pointer sits in a
            // section that do_initcalls() walks at boot. Saying only that
            // nothing calls it reads as dead code, which is the opposite of
            // the truth for an entry point.
            let boot_levels: Vec<String> = db
                .find_registrations_of_git_aware(name, git_sha)
                .await?
                .into_iter()
                .filter(|registration| {
                    crate::TreeSitterAnalyzer::is_initcall_macro(&registration.container_type)
                })
                .map(|registration| registration.container_type)
                .collect();

            if !boot_levels.is_empty() {
                let mut levels = boot_levels.clone();
                levels.sort();
                levels.dedup();
                for level in &levels {
                    writeln!(
                        writer,
                        "{} {}, filed as {}",
                        "Entry point:".bold().green(),
                        when_it_runs(level),
                        level.cyan()
                    )?;
                }
            }

            // A name handed to another call is reached through that call, not
            // by anyone naming it. `printk(fmt, ...)` hands `_printk` to
            // `printk_index_wrap`, so nothing in the tree calls `_printk` by
            // name and 5,729 functions reach it. Saying "no functions call it"
            // and stopping there ends a search that should continue at the
            // macro named here.
            //
            // Reachability is gated on invocation: a handover the callee
            // never invokes proves nothing, so only sites whose macro
            // invokes the parameter keep the "reaches it" claim. The rest
            // are listed without it.
            let handed = db
                .find_argument_functions_of_git_aware(name, git_sha)
                .await?;
            let via_snapshot = crate::database::macro_via::snapshot_for(db, git_sha).await?;
            // Stale handovers out — with one exception. A dirty file's
            // committed argument rows describe the text before the edit, so
            // they never prove (the legs below never see them); but while
            // the file's current text still shows the call on the site's
            // line, they list as unreached rather than vanishing. A
            // comment-only edit must not erase the very evidence it leaves
            // unproved; a call the edit removed yields nothing. Deleted
            // files drop out entirely.
            let handed: Vec<_> = handed
                .into_iter()
                .filter(|argument| {
                    crate::database::macro_via::row_belongs(
                        &via_snapshot,
                        &argument.file_path,
                        &argument.git_file_hash,
                    ) || (via_snapshot.dirty.contains(&argument.file_path)
                        && crate::database::macro_via::dirty_line_contains(
                            db,
                            &via_snapshot,
                            &argument.file_path,
                            argument.line,
                            &argument.callee,
                        ))
                })
                .collect();
            // Reached is keyed per site (macro and slot): one proved slot
            // must not cover an unproved slot of the same
            // macro at the same site.
            let (handover_legs, handover_truncated, handover_depth) =
                crate::database::macro_via::reverse_handover_legs(db, &via_snapshot, name, pin)
                    .await?;
            let proved: std::collections::HashSet<(String, u32, String, u32)> =
                handover_legs.iter().map(|leg| leg.site_key()).collect();
            let site_text = |argument: &crate::types::ArgumentFunction| {
                let inside = if argument.enclosing_function.is_empty() {
                    String::new()
                } else {
                    format!(" in {}", argument.enclosing_function)
                };
                format!(
                    "{}() argument {} at {}:{}{}",
                    argument.callee,
                    argument.argument_index,
                    argument.file_path,
                    argument.line,
                    inside
                )
            };
            let mut reached: Vec<String> = handed
                .iter()
                .filter(|argument| {
                    proved.contains(&(
                        argument.file_path.clone(),
                        argument.line,
                        argument.callee.clone(),
                        argument.argument_index,
                    ))
                })
                .map(site_text)
                .collect();
            // Overlay-proved sites have no committed rows: list them from
            // the legs, or a workdir handover shows its evidence below but
            // never up here.
            for leg in &handover_legs {
                let (macro_name, position) = match leg.outer.first() {
                    Some(first) => (first.macro_name.clone(), first.position),
                    None => (leg.macro_name.clone(), leg.position),
                };
                let inside = if leg.enclosing.is_empty() {
                    String::new()
                } else {
                    format!(" in {}", leg.enclosing)
                };
                reached.push(format!(
                    "{}() argument {} at {}:{}{}",
                    macro_name, position, leg.site_file, leg.site_line, inside
                ));
            }
            reached.sort();
            reached.dedup();
            let mut listed: Vec<String> = handed
                .iter()
                .filter(|argument| {
                    !proved.contains(&(
                        argument.file_path.clone(),
                        argument.line,
                        argument.callee.clone(),
                        argument.argument_index,
                    ))
                })
                .map(site_text)
                .collect();
            listed.sort();
            listed.dedup();
            if !reached.is_empty() {
                writeln!(
                    writer,
                    "{} it is handed to {} as an argument, so a caller of that reaches it:",
                    "Handed over:".bold().green(),
                    if reached.len() == 1 {
                        "another call".to_string()
                    } else {
                        format!("{} calls", reached.len())
                    }
                )?;
                for site in reached.iter().take(10) {
                    writeln!(writer, "  {}", site.bright_black())?;
                }
                if reached.len() > 10 {
                    writeln!(writer, "  ... and {} more", reached.len() - 10)?;
                }
            }
            // A tripped budget still reports: every site lists as
            // unreached below with no marker otherwise.
            if handover_truncated {
                writeln!(
                    writer,
                    "  {}",
                    crate::database::macro_via::TRUNCATED_WORK_MARKER
                )?;
            }
            if handover_depth {
                writeln!(
                    writer,
                    "  {}",
                    crate::database::macro_via::TRUNCATED_DEPTH_MARKER
                )?;
            }
            if !listed.is_empty() {
                writeln!(
                    writer,
                    "{} handed as an argument here, but never invoked there:",
                    "Handed, not reached:".yellow()
                )?;
                for site in listed.iter().take(10) {
                    writeln!(writer, "  {}", site.bright_black())?;
                }
                if listed.len() > 10 {
                    writeln!(writer, "  ... and {} more", listed.len() - 10)?;
                }
            }

            if callers.is_empty() && indirect.is_empty() {
                if !boot_levels.is_empty() {
                } else if !handed.is_empty() {
                    writeln!(
                        writer,
                        "{} nothing calls '{}' by name; follow the handover above",
                        "Info:".yellow(),
                        name
                    )?;
                } else {
                    let info_msg = format!("{} No functions call '{}'", "Info:".yellow(), name);
                    writeln!(writer, "{info_msg}")?;
                }
                if !boot_levels.is_empty() {
                    writeln!(
                        writer,
                        "{} nothing in the source calls it",
                        "Info:".yellow()
                    )?;
                }
            } else if !callers.is_empty() {
                let header = format!("\n{}", "=== Direct Callers ===".bold().green());
                writeln!(writer, "{header}")?;

                // Show git commit SHA and target function file SHA in verbose mode
                if verbose {
                    let commit_info = format!("Using git commit: {}", git_sha.yellow());
                    writeln!(writer, "{commit_info}")?;

                    let target_info = format!(
                        "Target function '{}' defined in: {} [file SHA: {}]",
                        name.cyan(),
                        func.file_path.bright_black(),
                        func.git_file_hash.bright_black()
                    );
                    writeln!(writer, "{target_info}")?;
                }

                writeln!(
                    writer,
                    "{} functions directly call '{}'{}:",
                    callers.len(),
                    name,
                    match subject_context {
                        crate::domain::Context::In(domain) => domain
                            .arch
                            .map(|arch| format!(" from {arch}"))
                            .unwrap_or_default(),
                        crate::domain::Context::Any => String::new(),
                    }
                )?;

                for (i, caller) in callers.iter().enumerate() {
                    let line = format!("  {}. {}", (i + 1).to_string().yellow(), caller.cyan());
                    writeln!(writer, "{line}")?;

                    // Only perform extra lookups in verbose mode
                    if verbose {
                        // Resolved within the subject's own build: a caller of
                        // an x86 function is x86 or generic code, and a sparc
                        // definition of that name is a different function that
                        // happens to share a spelling.
                        match db
                            .find_function_git_aware_reporting(caller, git_sha, subject_context)
                            .await
                        {
                            Ok(crate::types::Resolution::NoneAdmitted { candidates }) => {
                                writeln!(
                                    writer,
                                    "     {}",
                                    elsewhere_note(&candidates, subject_context).bright_black()
                                )?;
                            }
                            Ok(crate::types::Resolution::Chosen(chosen)) => {
                                // The file and line of a name with several
                                // definitions is one of them, and a row of a list
                                // has no other way to say so.
                                let marker = definition_marker(&chosen);
                                let caller_func = chosen.function;
                                let info = format!(
                                    "     {} ({}:{}) [file SHA: {}]{}",
                                    caller_func.return_type.bright_black(),
                                    caller_func.file_path.bright_black(),
                                    caller_func.line_start,
                                    caller_func.git_file_hash.bright_black(),
                                    marker.yellow()
                                );
                                writeln!(writer, "{info}")?;
                            }
                            _ => {}
                        }
                    }
                }
            }

            show_indirect_callers(&indirect, writer)?;

            // What passes through a macro body or a macro parameter on its
            // way here: one shared section, same edges on every surface.
            write_via_callers(db, name, git_sha, pin, writer).await?;
        }
        None => {
            let error_msg = format!(
                "{} No function '{}' found in database",
                "Error:".red(),
                name
            );
            writeln!(writer, "{error_msg}")?;
        }
    }

    Ok(())
}

/// The stacking-semantics phrase for an LSM slot leg: an int hook stops
/// at the first non-default return, so later implementations may never
/// run; a void hook runs every installed implementation. Both forward
/// surfaces render it; it mirrors the reverse legs' wording.
pub fn lsm_dispatch_phrase(kind: crate::types::DispatchKind) -> &'static str {
    match kind {
        crate::types::DispatchKind::LsmHookInt => {
            "hook slot match; first non-default return wins, later implementations possibly shadowed"
        }
        crate::types::DispatchKind::LsmHookVoid => {
            "hook slot match; every installed implementation runs"
        }
        _ => "hook slot match",
    }
}

/// Callers that reach the function without naming it, with the evidence for
/// each: a reader has to be able to check the claim, since a member call can
/// reach anything installed in that member.
fn show_indirect_callers(
    indirect: &[crate::database::resolution::IndirectCaller],
    writer: &mut dyn Write,
) -> Result<()> {
    use crate::database::resolution::Evidence;
    use crate::database::resolution::IndirectCaller;

    if indirect.is_empty() {
        return Ok(());
    }

    // A member-name match with no receiver type reaches every call through a
    // member of that name anywhere in the tree, which for a name like
    // `handler` is most of the kernel. Those are reported as a count, not as
    // an answer.
    let (confident, by_name_only): (Vec<_>, Vec<_>) =
        indirect.iter().partition(|caller| caller.is_confident());

    if confident.is_empty() && by_name_only.is_empty() {
        return Ok(());
    }

    // A typed-member row is a direct call to a definition, not a call
    // through a function pointer: it stands under its own header, never
    // under the pointer one.
    let (typed, via_pointer): (Vec<&&IndirectCaller>, Vec<&&IndirectCaller>) = confident
        .iter()
        .partition(|caller| matches!(caller.evidence, Evidence::TypedMethod { .. }));

    // The header goes up whenever anything indirect was found, including the
    // case where all of it is member-name evidence: a bare `Note:` hanging
    // off the direct callers reads as a footnote to them, and "further" says
    // there was a list above when there was not. A section with pointer
    // rows is headed Indirect Callers; a section with only direct calls
    // keeps the neutral Callers heading.
    let section = if !typed.is_empty() && via_pointer.is_empty() {
        "=== Callers ==="
    } else {
        "=== Indirect Callers ==="
    };
    let header = format!("\n{}", section.bold().green());
    writeln!(writer, "{header}")?;

    if !via_pointer.is_empty() {
        writeln!(
            writer,
            "{} call sites can reach it through a function pointer:",
            via_pointer.len()
        )?;
    }

    for (i, caller) in via_pointer.iter().enumerate() {
        let where_from = if caller.caller_name.is_empty() {
            "(file scope)".to_string()
        } else {
            caller.caller_name.clone()
        };

        writeln!(
            writer,
            "  {}. {} at {}:{} [{}]",
            (i + 1).to_string().yellow(),
            where_from.cyan(),
            caller.site_file.bright_black(),
            caller.site_line,
            caller.site_kind.bright_black()
        )?;

        match &caller.evidence {
            Evidence::StatedAtSite => {
                writeln!(writer, "     names it at the call site")?;
            }
            Evidence::Registered {
                container_type,
                registration_file,
                registration_line,
                registration_count,
                type_matched,
                via_bound,
            } => {
                // An LSM slot has no receiver to match: the wording states
                // what the dispatch does instead. An int hook stops at the
                // first non-default return, so later implementations may
                // never run; a void hook runs every installed
                // implementation. Both are possible implementations under
                // stacking, never guaranteed execution.
                //
                // A bound leg matched the trait, not a receiver type: it
                // records that, or the reader assumes a typed match
                // happened.
                let confidence = if *via_bound {
                    "bound match"
                } else if *type_matched {
                    "receiver type matches"
                } else if caller.site_kind == crate::types::DispatchKind::LsmHookInt.as_str() {
                    "hook slot match; first non-default return wins, later \
                     implementations possibly shadowed"
                } else if caller.site_kind == crate::types::DispatchKind::LsmHookVoid.as_str() {
                    "hook slot match; every installed implementation runs"
                } else {
                    "member name matches, receiver type unknown"
                };
                let elsewhere = match registration_count {
                    1 => String::new(),
                    n => format!(" and {} other places", n - 1),
                };
                writeln!(
                    writer,
                    "     installed in {}::{} at {}:{}{} ({})",
                    container_type.cyan(),
                    caller.member.cyan(),
                    registration_file.bright_black(),
                    registration_line,
                    elsewhere.bright_black(),
                    confidence.bright_black()
                )?;
            }
            Evidence::TypedMethod { .. } => {
                unreachable!("typed row partitioned out of the pointer section");
            }
        }
    }

    if !typed.is_empty() {
        writeln!(writer, "{} call sites call it directly:", typed.len())?;
    }

    for (i, caller) in typed.iter().enumerate() {
        let where_from = if caller.caller_name.is_empty() {
            "(file scope)".to_string()
        } else {
            caller.caller_name.clone()
        };

        writeln!(
            writer,
            "  {}. {} at {}:{} [{}]",
            (i + 1).to_string().yellow(),
            where_from.cyan(),
            caller.site_file.bright_black(),
            caller.site_line,
            caller.site_kind.bright_black()
        )?;

        match &caller.evidence {
            Evidence::TypedMethod {
                owner,
                definition_file,
                definition_line,
                definition_count,
            } => {
                let definitions = match definition_count {
                    1 => "1 definition".to_string(),
                    n => format!("{n} definitions"),
                };
                writeln!(
                    writer,
                    "     defined in {}::{} at {}:{}, {} ({})",
                    owner.cyan(),
                    caller.member.cyan(),
                    definition_file.bright_black(),
                    definition_line,
                    definitions.bright_black(),
                    "receiver type matches".bright_black()
                )?;
            }
            Evidence::StatedAtSite | Evidence::Registered { .. } => {
                unreachable!("pointer row partitioned out of the typed section");
            }
        }
    }

    if !by_name_only.is_empty() {
        let note = format!(
            "\n{} {}",
            "Note:".yellow(),
            weak_dispatch_note(by_name_only.len(), !confident.is_empty())
        );
        writeln!(writer, "{note}")?;
    }

    Ok(())
}

/// Functions installed in one member of one type: the other side of the
/// question `callers` answers.
pub async fn show_implementors_to_writer(
    db: &DatabaseManager,
    container_type: &str,
    member: &str,
    writer: &mut dyn Write,
    git_sha: &str,
) -> Result<()> {
    writeln!(
        writer,
        "Finding functions installed in {}::{}",
        container_type.cyan(),
        member.cyan()
    )?;

    let found = db
        .find_registrations_for_slot_git_aware(container_type, member, git_sha)
        .await?;

    if found.is_empty() {
        writeln!(
            writer,
            "{} Nothing is installed in {}::{}",
            "Info:".yellow(),
            container_type,
            member
        )?;
        return Ok(());
    }

    let header = format!("\n{}", "=== Implementors ===".bold().green());
    writeln!(writer, "{header}")?;
    writeln!(writer, "{} installed:", found.len())?;

    for (i, registration) in found.iter().enumerate() {
        let where_from = if registration.enclosing_function.is_empty() {
            String::new()
        } else {
            format!(" in {}", registration.enclosing_function)
        };
        writeln!(
            writer,
            "  {}. {} at {}:{}{} [{}]",
            (i + 1).to_string().yellow(),
            registration.target.cyan(),
            registration.file_path.bright_black(),
            registration.line,
            where_from.bright_black(),
            registration.kind.as_str().bright_black()
        )?;
    }

    Ok(())
}

/// Where a function is installed, which is how it can be reached without
/// being named.
pub async fn show_registrations_to_writer(
    db: &DatabaseManager,
    name: &str,
    writer: &mut dyn Write,
    git_sha: &str,
) -> Result<()> {
    writeln!(writer, "Finding where {} is installed", name.cyan())?;

    let found = db.find_registrations_of_git_aware(name, git_sha).await?;
    let handed = db
        .find_argument_functions_of_git_aware(name, git_sha)
        .await?;

    if found.is_empty() && handed.is_empty() {
        writeln!(
            writer,
            "{} {} is not installed in any struct member, and no call is \
             handed it",
            "Info:".yellow(),
            name
        )?;
        return Ok(());
    }

    if !found.is_empty() {
        let header = format!("\n{}", "=== Registrations ===".bold().green());
        writeln!(writer, "{header}")?;
        writeln!(writer, "{} places install it:", found.len())?;
    }

    for (i, registration) in found.iter().enumerate() {
        let where_from = if registration.enclosing_function.is_empty() {
            String::new()
        } else {
            format!(" in {}", registration.enclosing_function)
        };
        writeln!(
            writer,
            "  {}. {}::{} at {}:{}{} [{}]",
            (i + 1).to_string().yellow(),
            registration.container_type.cyan(),
            registration.member.cyan(),
            registration.file_path.bright_black(),
            registration.line,
            where_from.bright_black(),
            registration.kind.as_str().bright_black()
        )?;
    }

    if !handed.is_empty() {
        let header = format!("\n{}", "=== Handed to ===".bold().green());
        writeln!(writer, "{header}")?;
        writeln!(
            writer,
            "{} calls are handed it as an argument:",
            handed.len()
        )?;
        for (i, argument) in handed.iter().enumerate() {
            let where_from = if argument.enclosing_function.is_empty() {
                String::new()
            } else {
                format!(" in {}", argument.enclosing_function)
            };
            writeln!(
                writer,
                "  {}. {}() argument {} at {}:{}{}",
                (i + 1).to_string().yellow(),
                argument.callee.cyan(),
                argument.argument_index,
                argument.file_path.bright_black(),
                argument.line,
                where_from.bright_black(),
            )?;

            // Where that call puts it, and by what route: the slot is a
            // claim about the registrar, not about this call site.
            let handovers = db
                .follow_handed_parameter(&argument.callee, argument.argument_index, git_sha)
                .await?;

            // The object is only the one this function was attached to if it
            // holds the thing the callee stored into. `call_rcu(&inode->i_rcu,
            // cb)` passes an rcu_head and the callback lands in
            // rcu_head::func, so the inode is the subject. `request_irq(...,
            // handler, ..., netdev->name, ...)` also passes a member, and the
            // handler has nothing to do with it.
            if let (Some(subject_type), Some(subject_member)) =
                (&argument.subject_type, &argument.subject_member)
            {
                for (handover, _) in &handovers {
                    let Handover::StoredIn { container_type, .. } = handover else {
                        continue;
                    };
                    let holds = db
                        .member_aggregate_git_aware(subject_type, subject_member, git_sha)
                        .await?;
                    if holds.as_deref() == Some(container_type.as_str()) {
                        writeln!(
                            writer,
                            "     attached to {}::{}",
                            subject_type.cyan(),
                            subject_member.cyan(),
                        )?;
                        break;
                    }
                }
            }

            // Definitions that disagree about where the parameter goes are two
            // claims about two configurations, and reporting one of them reads
            // as the tree having one answer.
            if handovers.len() > 1 {
                writeln!(
                    writer,
                    "     {} the definitions of {} disagree about where it goes:",
                    "Ambiguous:".bold().yellow(),
                    argument.callee.cyan(),
                )?;
            }
            for (handover, agreeing) in &handovers {
                let agreement = match agreeing {
                    0 | 1 => String::new(),
                    count => format!(" ({count} definitions agree)"),
                };
                match handover {
                    Handover::StoredIn {
                        path,
                        container_type,
                        member,
                    } => writeln!(
                        writer,
                        "     installs it in {}::{}, {} through {}{}",
                        container_type.cyan(),
                        member.cyan(),
                        "called later".yellow(),
                        path.join(" -> ").bright_black(),
                        agreement.bright_black(),
                    )?,
                    Handover::Invoked { path } => writeln!(
                        writer,
                        "     calls it {} through {}{}",
                        "before returning".yellow(),
                        path.join(" -> ").bright_black(),
                        agreement.bright_black(),
                    )?,
                }
            }
        }
    }

    Ok(())
}

pub async fn show_implementors(
    db: &DatabaseManager,
    container_type: &str,
    member: &str,
    git_sha: &str,
) -> Result<()> {
    show_implementors_to_writer(db, container_type, member, &mut stdout(), git_sha).await
}

pub async fn show_registrations(db: &DatabaseManager, name: &str, git_sha: &str) -> Result<()> {
    show_registrations_to_writer(db, name, &mut stdout(), git_sha).await
}

/// Every recorded access of one data name, at a revision.
pub async fn show_data_accesses_to_writer(
    db: &DatabaseManager,
    name: &str,
    container: Option<&str>,
    writer: &mut dyn Write,
    git_sha: &str,
) -> Result<()> {
    let mut found = db
        .find_data_accesses_by_name_git_aware(name, git_sha)
        .await?;
    if let Some(container) = container {
        found.retain(|access| access.container_type.as_deref() == Some(container));
    }
    let label = match container {
        Some(container) => format!("{container}::{name}"),
        None => name.to_string(),
    };
    writer.write_all(render_data_accesses(&found, &label, true).as_bytes())?;
    Ok(())
}

/// The same answer as text, uncolored for clients that are not terminals.
pub fn render_data_accesses(found: &[crate::types::DataAccess], name: &str, color: bool) -> String {
    let paint = |text: &str, style: &str| -> String {
        if !color {
            return text.to_owned();
        }
        match style {
            "info" => text.yellow().to_string(),
            "head" => text.bold().green().to_string(),
            "dim" => text.bright_black().to_string(),
            _ => text.cyan().to_string(),
        }
    };

    let mut out = format!("Finding accesses of data {}\n", paint(name, "name"));
    if found.is_empty() {
        out.push_str(&format!(
            "{} no recorded access touches {}\n",
            paint("Info:", "info"),
            name
        ));
        return out;
    }

    out.push_str(&format!("\n{}\n", paint("=== Data accesses ===", "head")));
    out.push_str(&format!("{} places touch it:\n", found.len()));

    for (i, access) in found.iter().enumerate() {
        let owner = access
            .container_type
            .as_deref()
            .map(|t| format!("{}::", paint(t, "name")))
            .unwrap_or_default();
        let where_in = if access.caller_name.is_empty() {
            String::new()
        } else {
            paint(&format!(" in {}", access.caller_name), "dim")
        };
        out.push_str(&format!(
            "  {}. {}{} {} at {}:{}{} [{}]\n",
            paint(&(i + 1).to_string(), "info"),
            owner,
            paint(&access.name, "name"),
            access.access.as_str(),
            paint(&access.file_path, "dim"),
            access.line,
            where_in,
            paint(access.receiver_expr.as_deref().unwrap_or_default(), "dim")
        ));
    }

    out
}

pub async fn show_data_accesses(
    db: &DatabaseManager,
    name: &str,
    container: Option<&str>,
    git_sha: &str,
) -> Result<()> {
    show_data_accesses_to_writer(db, name, container, &mut stdout(), git_sha).await
}

/// Where to look, as one line: role and place, in the order stored.
fn describe_locations(locations: &[crate::types::EdgeLocation]) -> String {
    locations
        .iter()
        .map(|location| format!("{} {}:{}", location.role, location.file_path, location.line))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The callees of each definition of a name, kept apart.
///
/// The workdir overlay is not consulted here: it answers for one file, and this
/// reports every file that defines the name.
fn write_callees_per_definition(
    name: &str,
    total: usize,
    answering: &[crate::types::CalleeDefinition],
    writer: &mut dyn Write,
) -> Result<()> {
    // Owners share nothing: which one a call reaches depends on the path
    // it writes, not on the file or the configuration, so the general
    // sentence below would mislead where owners differ.
    let owners: std::collections::HashSet<Option<&str>> = answering
        .iter()
        .map(|definition| definition.qualifier.as_deref())
        .collect();
    if owners.len() > 1 {
        writeln!(
            writer,
            "\n{} defines '{}' {} times under {} owners, {} of them definitions. Which one a call\n\
             reaches depends on the path it writes, so each is reported separately:",
            "This revision".bold(),
            name.cyan(),
            total,
            owners.len(),
            answering.len()
        )?;
    } else {
        writeln!(
            writer,
            "\n{} defines '{}' {} times, {} of them definitions. Which one a call\n\
             reaches depends on the file it is written in and on the configuration\n\
             it is built with, so each is reported separately:",
            "This revision".bold(),
            name.cyan(),
            total,
            answering.len()
        )?;
    }
    for definition in answering {
        // The owner first where there is one; an unqualified row reads as
        // it always has.
        if let Some(owner) = definition.qualifier.as_deref() {
            writeln!(
                writer,
                "\n  {owner}::{} at {}:{}{}",
                name.cyan(),
                definition.file_path.bright_black(),
                definition.line_start,
                crate::types::under(definition.guard.as_deref()).yellow()
            )?;
        } else {
            writeln!(
                writer,
                "\n  {}:{}{}",
                definition.file_path.bright_black(),
                definition.line_start,
                crate::types::under(definition.guard.as_deref()).yellow()
            )?;
        }
        if definition.callees.is_empty() {
            writeln!(writer, "    calls nothing")?;
            continue;
        }
        for (i, callee) in definition.callees.iter().enumerate() {
            writeln!(
                writer,
                "    {}. {}",
                (i + 1).to_string().yellow(),
                callee.cyan()
            )?;
        }
    }
    Ok(())
}

/// Handover legs for a queried macro: the functions its live sites hand
/// it, with the site evidence the chain shows one level down. One
/// snapshot serves the run; the page cuts at 10 legs with the total
/// beside it. Returns whether anything rendered, so the
/// empty-answer gate counts legs alongside direct calls. Shared by the
/// REPL and MCP `calls` surfaces; `color` picks terminal styling.
pub async fn write_macro_handover(
    db: &DatabaseManager,
    git_sha: &str,
    name: &str,
    pin: crate::domain::Context,
    writer: &mut dyn Write,
    color: bool,
) -> Result<bool> {
    use crate::database::macro_via;
    let snapshot = macro_via::snapshot_for(db, git_sha).await?;
    let result = forward_handover_core(db, &snapshot, pin, name).await?;
    let rendered = render_macro_handover(&result, color);
    snapshot.dump_stats(
        &format!("calls_handover:{name}"),
        snapshot.rescans.borrow().len(),
    );
    match rendered {
        None => Ok(false),
        Some(text) => {
            writer.write_all(text.as_bytes())?;
            Ok(true)
        }
    }
}

/// Render one handover result as the `calls` section text: `None` where
/// nothing rendered (no legs, no cuts, no unresolvable sites), so the
/// empty-answer gate still fires. A cut with no legs renders its markers
/// alone: the walk tripped, so claiming no calls would lie. Live sites
/// with no resolvable actual render the "Note:" line alone, for the
/// same reason. Pure, so the page, the markers, and the cause-only and
/// note-only shapes pin in unit tests.
fn render_macro_handover(result: &HandoverResult, color: bool) -> Option<String> {
    if result.legs.is_empty() && result.causes.is_empty() && !result.unresolved_sites {
        return None;
    }
    // Normalize this function's own input, so every caller — core or
    // test — renders the same page whatever order the legs arrived in.
    let mut legs = result.legs.clone();
    legs.sort_by(crate::database::macro_via::ForwardLeg::cmp_display);
    crate::database::macro_via::dedup_legs(&mut legs);
    let (shown, display_cut) = cap_handover_legs(&legs);
    // One styling decision for both surfaces: the REPL colors parts the
    // way the chain's first level does, MCP prints plain into JSON.
    let ink = |text: &str, styled: fn(&str) -> String| -> String {
        if color {
            styled(text)
        } else {
            text.to_string()
        }
    };
    let mut text = String::new();
    text.push_str(&format!(
        "\n{}\n",
        ink("=== Via Macros ===", |s| s.bold().green().to_string())
    ));
    for (actual, site_file, site_line, via, guard) in &shown {
        let guard_text = if guard.is_empty() {
            String::new()
        } else {
            format!(" [{guard}]")
        };
        text.push_str(&format!(
            "  └─ {} ({}:{}) {}{}\n",
            ink(actual, |s| s.bright_black().to_string()),
            ink(site_file, |s| s.bright_black().to_string()),
            ink(&site_line.to_string(), |s| s.bright_black().to_string()),
            ink(via, |s| s.yellow().to_string()),
            ink(&guard_text, |s| s.yellow().to_string()),
        ));
    }
    for marker in handover_cause_markers(&result.causes) {
        text.push_str(&format!("  └─ {marker}\n"));
    }
    if display_cut {
        text.push_str(&format!(
            "  └─ showing {} of {}\n",
            shown.len(),
            result.total
        ));
    }
    if !result.legs.is_empty() || result.unresolved_sites {
        text.push_str(&format!(
            "{} only sites passing an argument the index can reduce to a function name are listed.\n",
            ink("Note:", |s| s.yellow().to_string()),
        ));
    }
    Some(text)
}

pub async fn show_callees_to_writer(
    db: &DatabaseManager,
    name: &str,
    writer: &mut dyn Write,
    verbose: bool,
    git_sha: &str,
) -> Result<()> {
    let search_msg = format!("Finding all functions called by: {}", name.cyan());
    writeln!(writer, "{search_msg}")?;

    // Search for function - macros are now stored as functions
    // The silent resolver is what this wants: where the name has more than one
    // definition the answer below is every definition and this returns before
    // reaching anything that names a single file, so nothing here picks one on
    // a reader's behalf. Moving that early return above this line would change
    // that.
    let func_opt = db.find_function_git_aware(name, git_sha).await?;

    match func_opt {
        Some(func) => {
            // An edge the index cannot record is still an edge. Printing the
            // callees it does have and stopping there says the rest is not
            // there; naming the mechanism and where to look says it is
            // somewhere else.
            let unresolved = db.find_unresolved_edges_git_aware(name, git_sha).await?;
            for edge in unresolved.iter().filter(|e| e.direction == "out") {
                writeln!(
                    writer,
                    "{} a call here goes to {}, which this file does not name: {}",
                    "Unresolved:".bold().green(),
                    edge.evidence.cyan(),
                    describe_locations(&edge.locations).bright_black()
                )?;
            }

            // A macro's answer includes the functions its sites hand it;
            // the CLI answers every definition, so a function sharing
            // the spelling answers alongside.
            let handover_shown =
                write_macro_handover(db, git_sha, name, crate::domain::Context::Any, writer, true)
                    .await?;
            // Every definition, not the one a heuristic prefers: a name with
            // more than one definition has more than one answer, and picking
            // silently reports a caller nobody asked about.
            let definitions = db
                .get_function_callees_by_definition_git_aware(name, git_sha)
                .await?;
            // A prototype answers nothing about what a name calls, and nearly
            // every exported function has one. A definition that calls nothing
            // is a different matter: it is a second answer, and reporting only
            // the other one hides that the tree disagrees with itself.
            let answering: Vec<crate::types::CalleeDefinition> = definitions
                .iter()
                .filter(|definition| definition.is_definition)
                .cloned()
                .collect();
            if answering.len() > 1 {
                write_callees_per_definition(name, definitions.len(), &answering, writer)?;
                return Ok(());
            }
            if definitions.len() > answering.len() {
                writeln!(
                    writer,
                    "{} {} of the {} rows for '{}' declare it without defining it.",
                    "Note:".yellow(),
                    definitions.len() - answering.len(),
                    definitions.len(),
                    name
                )?;
            }
            let callees = answering
                .into_iter()
                .next()
                .map(|definition| definition.callees)
                .unwrap_or_default();
            // A call through a typed receiver reaches a definition no
            // direct edge names. Fetch those rows before deciding the
            // direct section is the whole answer: the info line below is
            // only true when both come back empty.
            let dispatched = db
                .resolve_dispatches_in(&[name.to_string()], git_sha)
                .await?;
            let typed: Vec<_> = dispatched
                .get(name)
                .map(|sites| sites.iter().filter(|site| site.typed_method).collect())
                .unwrap_or_default();
            if callees.is_empty() && typed.is_empty() && !handover_shown {
                let info_msg = format!(
                    "{} Function '{}' doesn't call any other functions",
                    "Info:".yellow(),
                    name
                );
                writeln!(writer, "{info_msg}")?;
            } else if !callees.is_empty() {
                let header = format!("\n{}", "=== Direct Callees ===".bold().green());
                writeln!(writer, "{header}")?;

                // Show git commit SHA and target function file SHA in verbose mode
                if verbose {
                    let commit_info = format!("Using git commit: {}", git_sha.yellow());
                    writeln!(writer, "{commit_info}")?;

                    let target_info = format!(
                        "Target function '{}' defined in: {} [file SHA: {}]",
                        name.cyan(),
                        func.file_path.bright_black(),
                        func.git_file_hash.bright_black()
                    );
                    writeln!(writer, "{target_info}")?;
                }

                writeln!(
                    writer,
                    "'{}' directly calls {} functions:",
                    name,
                    callees.len()
                )?;

                for (i, callee) in callees.iter().enumerate() {
                    let line = format!("  {}. {}", (i + 1).to_string().yellow(), callee.cyan());
                    writeln!(writer, "{line}")?;

                    // Only perform extra lookups in verbose mode
                    if verbose {
                        // Get more info about the callee
                        if let Ok(Some(chosen)) = db
                            .find_function_git_aware_reporting(
                                callee,
                                git_sha,
                                crate::domain::Context::Any,
                            )
                            .await
                            .map(|resolution| resolution.chosen())
                        {
                            let marker = definition_marker(&chosen);
                            let callee_func = chosen.function;
                            let info = format!(
                                "     {} ({}:{}) [file SHA: {}]{}",
                                callee_func.return_type.bright_black(),
                                callee_func.file_path.bright_black(),
                                callee_func.line_start,
                                callee_func.git_file_hash.bright_black(),
                                marker.yellow()
                            );
                            writeln!(writer, "{info}")?;
                        }
                    }
                }
            }

            // Those rows list under their own section. Installed targets
            // stay with the chain's section.
            if !typed.is_empty() {
                let header = format!("\n{}", "=== Dispatches ===".bold().blue());
                writeln!(writer, "{header}")?;
                for site in typed {
                    let where_ = format!("{}:{}", site.file_path, site.line);
                    writeln!(
                        writer,
                        "{} {}->{} ({})",
                        name.cyan(),
                        site.receiver_expr.bright_black(),
                        site.member.cyan(),
                        where_.bright_black()
                    )?;
                    for target in site.targets.iter().take(3) {
                        writeln!(writer, "   └─ {}", target.yellow())?;
                    }
                    if site.targets.len() > 3 {
                        writeln!(
                            writer,
                            "   └─ {} more of {} defined as {}::{}, see `func {}::{}`",
                            (site.targets.len() - 3).to_string().yellow(),
                            site.targets.len(),
                            site.container_type,
                            site.member,
                            site.container_type,
                            site.member
                        )?;
                    }
                }
            }
        }
        None => {
            let error_msg = format!(
                "{} No function '{}' found in database",
                "Error:".red(),
                name
            );
            writeln!(writer, "{error_msg}")?;
        }
    }

    Ok(())
}

/// The sites that reach a function through a pointer, and the chain above each.
///
/// A function only ever called through a pointer has no direct callers, so a
/// reverse chain built from calls alone renders it as a root: `callers
/// super_cache_scan` named three sites while `callchain super_cache_scan`
/// reported none, from the same index. The dispatching function is where the
/// chain continues upward, and is walked like any other caller.
///
/// A site outside any function — a store into a table at file scope — has
/// nothing above it and is named without a chain.
///
/// Returns the number of dispatching sites shown.
/// One caller above a dispatching site, and the callers above it.
///
/// Kept separate from the tree printer used for a direct chain, which marks an
/// unexpanded node with `(...)`. Here every entry is one already, and a column
/// of them says nothing.
fn write_caller_above(
    node: &CallNode,
    indent: usize,
    remaining: usize,
    writer: &mut dyn Write,
) -> Result<()> {
    let pad = "  ".repeat(indent);
    let via = node
        .via
        .as_deref()
        .map(|via| format!(" [via {via}]"))
        .unwrap_or_default();
    if node.file.is_empty() {
        writeln!(writer, "{}└─ {}{}", pad, node.name.yellow(), via.yellow())?;
    } else {
        writeln!(
            writer,
            "{}└─ {} ({}:{}){}",
            pad,
            node.name.yellow(),
            node.file.bright_black(),
            node.line,
            via.yellow()
        )?;
    }

    if remaining > 1 {
        for child in &node.children {
            write_caller_above(child, indent + 1, remaining - 1, writer)?;
        }
    }

    Ok(())
}

/// What `write_indirect_reverse_chain` rendered and what it counted: the
/// confident dispatchers shown as answers, and the member-name-only sites
/// folded into a count line. Both matter to the callers of this section: a
/// zero `shown` with a nonzero `by_name_only` is not an isolated function.
/// `shown` covers both sections below; `direct_shown` is the typed-member
/// share, so summaries can name dispatchers and direct callers separately.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct IndirectChainSummary {
    pub shown: usize,
    pub direct_shown: usize,
    pub by_name_only: usize,
}

/// Shared wording for the member-name-only count line: sites that reach
/// through a member of the target's name, where nothing says their receiver
/// has the type the function was installed in.
pub fn weak_dispatch_note(count: usize, further: bool) -> String {
    format!(
        "{} {}call site{} go through a member of the same name, \
         but nothing says their receiver has the type the function was \
         installed in.",
        count,
        if further { "further " } else { "" },
        if count == 1 { "" } else { "s" }
    )
}

/// One entry per calling function: a function calling through the same
/// member twice is one way in, not two.
fn group_reverse_chain_sites<'a>(
    callers: &[&'a crate::database::resolution::IndirectCaller],
) -> (
    Vec<String>,
    HashMap<String, Vec<&'a crate::database::resolution::IndirectCaller>>,
) {
    let mut order: Vec<String> = Vec::new();
    let mut sites: HashMap<String, Vec<&'a crate::database::resolution::IndirectCaller>> =
        HashMap::new();
    for caller in callers.iter().copied() {
        let key = if caller.caller_name.is_empty() {
            format!("{}:{}", caller.site_file, caller.site_line)
        } else {
            caller.caller_name.clone()
        };
        if !sites.contains_key(&key) {
            order.push(key.clone());
        }
        sites.entry(key).or_default().push(caller);
    }
    (order, sites)
}

/// One reverse-chain entry: the site line plus the chain above the site,
/// when the site names the code it sits in. `verb` is the action after the
/// location: pointer rows dispatch a member, typed rows call a definition.
async fn write_reverse_chain_group(
    db: &DatabaseManager,
    git_sha: &str,
    depth: usize,
    writer: &mut dyn Write,
    group: &[&crate::database::resolution::IndirectCaller],
    verb: &str,
) -> Result<()> {
    let first = group[0];
    let more = if group.len() > 1 {
        format!(" ({} sites)", group.len())
    } else {
        String::new()
    };

    if first.caller_name.is_empty() {
        writeln!(
            writer,
            "{} at {}:{} {}{}",
            "STORE".yellow(),
            first.site_file.bright_black(),
            first.site_line,
            verb,
            more
        )?;
        return Ok(());
    }

    writeln!(
        writer,
        "{} ({}:{}) {}{}",
        first.caller_name.yellow(),
        first.site_file.bright_black(),
        first.site_line,
        verb,
        more
    )?;

    // A chain above the site can only be walked by name, so the name must
    // belong to the code the site is in. bcache writes its sysfs stores
    // with a STORE() macro and lib/raid has another, so walking `STORE`
    // answers with the callers of every macro sharing the name — the
    // altivec xor routines, under a shrinker callback.
    //
    // One definition, in the file the site is in, or no chain.
    let definitions = db
        .find_all_functions_git_aware(&first.caller_name, git_sha)
        .await?;
    let names_the_site = definitions.len() == 1
        && definitions
            .first()
            .is_some_and(|f| f.file_path == first.site_file);

    if depth > 0 && names_the_site {
        // One level deeper than is printed, so the printed nodes carry the
        // file and line the deeper walk resolves for them.
        let above =
            build_reverse_callchain_with_git(db, &first.caller_name, depth + 1, Some(git_sha))
                .await?;
        for child in &above.children {
            write_caller_above(child, 1, depth, writer)?;
        }
    }
    Ok(())
}

pub async fn write_indirect_reverse_chain(
    db: &DatabaseManager,
    name: &str,
    git_sha: &str,
    depth: usize,
    limit: usize,
    writer: &mut dyn Write,
) -> Result<IndirectChainSummary> {
    use crate::database::resolution::Evidence;

    let indirect = db.find_indirect_callers(name, git_sha).await?;
    if indirect.is_empty() {
        return Ok(IndirectChainSummary::default());
    }

    // A member-name match with no receiver type reaches every call through a
    // member of that name anywhere in the tree: the callers command reports
    // those as a count, not as an answer, and this section does the same. A
    // site that names the target outright counts as confident.
    let (confident, by_name_only): (Vec<_>, Vec<_>) =
        indirect.iter().partition(|caller| caller.is_confident());

    // A typed-member row is a direct call to a definition, not a call
    // through a function pointer: each side gets its own section below,
    // mirroring show_indirect_callers.
    let (typed, via_pointer): (Vec<_>, Vec<_>) = confident
        .into_iter()
        .partition(|caller| matches!(caller.evidence, Evidence::TypedMethod { .. }));
    let (order, sites) = group_reverse_chain_sites(&via_pointer);
    let (typed_order, typed_sites) = group_reverse_chain_sites(&typed);

    // The weak-only note hangs off the pointer header, so the header
    // goes up when nothing confident was found.
    if !order.is_empty() || typed_order.is_empty() {
        writeln!(
            writer,
            "\n{}",
            "=== Reverse Chain (Through a Function Pointer) ==="
                .bold()
                .magenta()
        )?;
    }

    // Each section shows at most `limit` entries; typed-only output
    // never borrows the pointer header or its verb.
    let cap = limit.max(1);
    let shown = order.len().min(cap);
    for key in order.iter().take(shown) {
        let group = &sites[key];
        let verb = format!("dispatches {}", group[0].member);
        write_reverse_chain_group(db, git_sha, depth, writer, group, &verb).await?;
    }

    if order.len() > shown {
        writeln!(
            writer,
            "{}",
            format!("... and {} more dispatching sites", order.len() - shown).bright_black()
        )?;
    }

    // Typed rows name a definition, not a dispatch: they stand under
    // their own header with a verb to match, and the chain above each
    // site is walked the same way.
    if !typed_order.is_empty() {
        writeln!(
            writer,
            "\n{}",
            "=== Reverse Chain (Direct Method Calls) ==="
                .bold()
                .magenta()
        )?;
    }

    let typed_shown = typed_order.len().min(cap);
    for key in typed_order.iter().take(typed_shown) {
        let group = &typed_sites[key];
        let first = group[0];
        let owner = match &first.evidence {
            Evidence::TypedMethod { owner, .. } => owner,
            _ => unreachable!("typed section holds only typed rows"),
        };
        let verb = format!("calls {}::{}", owner.cyan(), first.member.cyan());
        write_reverse_chain_group(db, git_sha, depth, writer, group, &verb).await?;
    }

    if typed_order.len() > typed_shown {
        writeln!(
            writer,
            "{}",
            format!(
                "... and {} more method call sites",
                typed_order.len() - typed_shown
            )
            .bright_black()
        )?;
    }

    if !by_name_only.is_empty() {
        let note = format!(
            "\n{} {}",
            "Note:".yellow(),
            weak_dispatch_note(
                by_name_only.len(),
                !order.is_empty() || !typed_order.is_empty()
            )
        );
        writeln!(writer, "{note}")?;
    }

    Ok(IndirectChainSummary {
        shown: shown + typed_shown,
        direct_shown: typed_shown,
        by_name_only: by_name_only.len(),
    })
}

pub async fn show_callchain_to_writer(
    db: &DatabaseManager,
    name: &str,
    writer: &mut dyn Write,
    git_sha: &str,
) -> Result<()> {
    let search_msg = format!("Building call chain for: {}", name.cyan());
    writeln!(writer, "{search_msg}")?;

    // Use provided git SHA
    let chosen_opt = db
        .find_function_git_aware_reporting(name, git_sha, crate::domain::Context::Any)
        .await?
        .chosen();

    match chosen_opt {
        Some(chosen) => {
            // A chain is read as one path, so it starts at one definition. It
            // said which file that was and not that there had been a choice,
            // which reads as the tree having one.
            if let Some(note) = chosen.ambiguity_note(crate::types::Surface::Repl) {
                writeln!(writer, "{} {}", "Ambiguous:".bold().yellow(), note)?;
            }
            let func = chosen.function;
            let header = format!("{}", "=== Function Call Chain ===".bold().green());
            writeln!(writer, "{header}")?;

            // Display basic function info
            writeln!(
                writer,
                "Function: {} ({}:{})",
                func.name, func.file_path, func.line_start
            )?;
            writeln!(writer, "Return Type: {}", func.return_type)?;

            if !func.parameters.is_empty() {
                writeln!(writer, "Parameters:")?;
                for param in &func.parameters {
                    writeln!(writer, "  - {} {}", param.type_name, param.name)?;
                }
            }

            // Always use git-aware queries for callers and callees
            let callers = db.get_function_callers_git_aware(name, git_sha).await?;
            let callees = db.get_function_callees_git_aware(name, git_sha).await?;

            // Show reverse callchain (callers)
            if !callers.is_empty() {
                let callers_header =
                    format!("\n{}", "=== Reverse Chain (Callers) ===".bold().magenta());
                writeln!(writer, "{callers_header}")?;

                let mut reverse_chain =
                    build_reverse_callchain_with_git(db, name, 3, Some(git_sha)).await?;
                annotate_tree_with_via(db, git_sha, &mut reverse_chain, false).await?;
                print_callchain_tree_to_writer(&reverse_chain, 0, writer)?;
            }

            let dispatched = write_indirect_reverse_chain(db, name, git_sha, 2, 10, writer).await?;

            // Show forward callchain (callees)
            if !callees.is_empty() {
                let callees_header =
                    format!("\n{}", "=== Forward Chain (Callees) ===".bold().blue());
                writeln!(writer, "{callees_header}")?;

                let mut forward_chain =
                    build_forward_callchain_with_git(db, name, 3, Some(git_sha)).await?;
                annotate_tree_with_via(db, git_sha, &mut forward_chain, true).await?;
                print_callchain_tree_to_writer(&forward_chain, 0, writer)?;
            }

            if callers.is_empty()
                && callees.is_empty()
                && dispatched.shown == 0
                && dispatched.by_name_only == 0
            {
                let info_msg = format!(
                    "\n{} This function is isolated (no callers or callees)",
                    "Info:".yellow()
                );
                writeln!(writer, "{info_msg}")?;
            }
        }
        None => {
            let error_msg = format!(
                "{} Function '{}' not found in database",
                "Error:".red(),
                name
            );
            writeln!(writer, "{error_msg}")?;
        }
    }

    Ok(())
}

pub async fn find_all_paths_to_writer(
    db: &DatabaseManager,
    target_name: &str,
    writer: &mut dyn Write,
    git_sha: &str,
) -> Result<()> {
    let search_msg = format!(
        "Finding all paths that lead to function: {}",
        target_name.cyan()
    );
    writeln!(writer, "{search_msg}")?;

    // Check if target function exists - always use git-aware query
    let target_exists = db
        .find_function_git_aware(target_name, git_sha)
        .await?
        .is_some();

    if !target_exists {
        let error_msg = format!(
            "{} Target function '{}' not found in database",
            "Error:".red(),
            target_name
        );
        writeln!(writer, "{error_msg}")?;
        return Ok(());
    }

    // Get entry points efficiently
    let entry_points = db.get_entry_point_functions().await?;

    // Load only the functions we need for path analysis
    let all_path_functions = {
        let mut functions_needed = std::collections::HashSet::new();
        // Add entry points
        for entry in &entry_points {
            functions_needed.insert(entry.clone());
        }
        // For each entry point that might reach the target, collect the chain
        for entry_point in entry_points.iter().take(10) {
            if let Ok(path_functions) = db
                .collect_callchain_functions(entry_point, 10, true, false, Some(git_sha))
                .await
            {
                functions_needed.extend(path_functions);
            }
        }
        functions_needed
    };

    let function_names: Vec<String> = all_path_functions.iter().cloned().collect();
    let function_map = db.get_functions_by_names(&function_names).await?;
    let call_relationships =
        CallRelationships::new_with_git(db, &function_names, Some(git_sha), true).await?;

    let header = format!("{}", "=== Path Analysis ===".bold().green());
    writeln!(writer, "{header}")?;

    writeln!(writer, "Target function: {target_name}")?;
    writeln!(
        writer,
        "Found {} potential entry points",
        entry_points.len()
    )?;

    let mut total_paths = 0;
    let max_depth = 10;

    for entry_point in entry_points.iter() {
        if let Some(paths) = find_paths_bfs(
            &function_map,
            &call_relationships,
            entry_point,
            target_name,
            max_depth,
        ) {
            let entry_header = format!(
                "\n{} From '{}' ({} paths found):",
                "Entry:".bold().cyan(),
                entry_point,
                paths.len()
            );
            writeln!(writer, "{entry_header}")?;

            for (i, path) in paths.iter().enumerate() {
                let path_str = path.join(" → ");
                let path_line = format!("  {}. {}", (i + 1).to_string().yellow(), path_str.cyan());
                writeln!(writer, "{path_line}")?;
            }

            total_paths += paths.len();
        }
    }

    if total_paths == 0 {
        let info_msg = format!(
            "\n{} No execution paths found to '{}'",
            "Info:".yellow(),
            target_name
        );
        writeln!(writer, "{info_msg}")?;
        writeln!(
            writer,
            "This function may be an entry point itself or unreachable"
        )?;
    } else {
        let summary = format!(
            "\n{} Total paths found: {}",
            "Summary:".bold().green(),
            total_paths
        );
        writeln!(writer, "{summary}")?;
    }

    Ok(())
}

pub fn print_callchain_tree_to_writer(
    node: &CallNode,
    indent: usize,
    writer: &mut dyn Write,
) -> Result<()> {
    let indent_str = "  ".repeat(indent);
    let marker = if indent == 0 { "" } else { "└─ " };

    if node.file.is_empty() {
        writeln!(writer, "{}{}{}", indent_str, marker, node.name.yellow())?;
    } else {
        writeln!(
            writer,
            "{}{}{} ({}:{}){}",
            indent_str,
            marker,
            node.name.yellow(),
            node.file.bright_black(),
            node.line,
            node_annotation(node).yellow()
        )?;
    }

    for child in &node.children {
        print_callchain_tree_to_writer(child, indent + 1, writer)?;
    }

    if indent > 0 && node.children.is_empty() && node.file.is_empty() {
        writeln!(writer, "{}  {}", indent_str, "(...)".bright_black())?;
    }

    Ok(())
}

/// Wrapper function for show_callers with verbose option
pub async fn show_callers(
    db: &DatabaseManager,
    name: &str,
    verbose: bool,
    git_sha: &str,
) -> Result<()> {
    show_callers_in(db, name, verbose, git_sha, crate::domain::Context::Any).await
}

/// `callers`, asked from a named build.
///
/// A pin decides which definition the question is about before the chooser
/// gets a say, which is the difference between "callers of the x86
/// definition" and "callers of whichever definition sorted first".
pub async fn show_callers_in(
    db: &DatabaseManager,
    name: &str,
    verbose: bool,
    git_sha: &str,
    pin: crate::domain::Context,
) -> Result<()> {
    show_callers_to_writer_in(db, name, &mut stdout(), verbose, git_sha, pin).await
}

/// Wrapper function for show_callees with verbose option
pub async fn show_callees(
    db: &DatabaseManager,
    name: &str,
    verbose: bool,
    git_sha: &str,
) -> Result<()> {
    show_callees_to_writer(db, name, &mut stdout(), verbose, git_sha).await
}

/// The macro-via section for `callers`, shared by the REPL and MCP paths so
/// both surfaces annotate the same edges: macro layers grouped by via macro
/// with counts (top 25, then a marker), nested macro layers indented, and
/// proved handover legs with their enclosing callers. Ordinary callers
/// remain in the existing sections; this shows only what passes
/// through a macro body or a macro parameter.
pub async fn write_via_callers(
    db: &DatabaseManager,
    name: &str,
    git_sha: &str,
    pin: crate::domain::Context,
    writer: &mut dyn Write,
) -> Result<()> {
    use crate::database::macro_via;
    let snapshot = macro_via::snapshot_for(db, git_sha).await?;
    let mut visited = std::collections::HashSet::new();
    let mut closure = macro_via::reverse_closure(db, &snapshot, name, pin, &mut visited).await?;
    // Trips inside any phase record here: the snapshot holds the
    // budget, so a spent budget means some phase stopped early.
    if snapshot.exhausted() {
        closure.truncated = true;
    }
    snapshot.dump_stats(
        &format!("reverse_closure:{name}"),
        snapshot.rescans.borrow().len(),
    );
    if closure.via_nodes.is_empty()
        && closure.handovers.is_empty()
        && !closure.truncated
        && !closure.depth_cut
    {
        return Ok(());
    }
    writeln!(writer, "\n=== Via Macros ===")?;
    let total_groups = closure.via_nodes.len();
    for node in closure.via_nodes.iter().take(macro_via::TOP_VIA_GROUPS) {
        write_via_node(node, 0, writer)?;
    }
    if total_groups > macro_via::TOP_VIA_GROUPS {
        writeln!(
            writer,
            "{} {} via groups)",
            macro_via::TRUNCATED_GROUPS_MARKER,
            total_groups
        )?;
    }
    if closure.truncated {
        writeln!(writer, "{}", macro_via::TRUNCATED_WORK_MARKER)?;
    }
    if closure.depth_cut {
        writeln!(writer, "{}", macro_via::TRUNCATED_DEPTH_MARKER)?;
    }
    write_handover_chains(db, &snapshot, pin, name, &closure.handovers, writer).await?;
    Ok(())
}

fn write_via_node(
    node: &crate::database::macro_via::ViaNode,
    indent: usize,
    writer: &mut dyn Write,
) -> Result<()> {
    use crate::database::macro_via;
    let pad = "  ".repeat(indent);
    writeln!(
        writer,
        "{}{}: {} caller{}",
        pad,
        node.hop.render(),
        node.callers.len(),
        if node.callers.len() == 1 { "" } else { "s" }
    )?;
    for (caller, file) in node.callers.iter().take(10) {
        writeln!(writer, "{pad}  {caller} ({file})")?;
    }
    if node.callers.len() > 10 {
        writeln!(writer, "{pad}  ... and {} more", node.callers.len() - 10)?;
    }
    for deeper in &node.deeper {
        write_via_node(deeper, indent + 1, writer)?;
    }
    if node.truncated {
        writeln!(writer, "{pad}{}", macro_via::TRUNCATED_WORK_MARKER)?;
    }
    if node.depth_cut {
        writeln!(writer, "{pad}{}", macro_via::TRUNCATED_DEPTH_MARKER)?;
    }
    Ok(())
}

/// Proved handover legs with the callers that reach through them: for each
/// leg, the enclosing name's own reverse closure, shown nested. Cycles
/// through the visited set; budgets bound the whole query.
/// One handover display group: (enclosing function, site key, invoking
/// macro) plus the legs shown under it.
type HandoverGroup<'l> = (
    (String, (String, u32, String, u32), String),
    Vec<&'l crate::database::macro_via::HandoverLeg>,
);

/// The handover chain header: what the site handed, where it was
/// invoked, and whose callers reach through it. Every pass-through
/// shows its site-facing definition.
fn handover_header(
    target: &str,
    leg: &crate::database::macro_via::HandoverLeg,
    enclosing: &str,
) -> String {
    if leg.outer.is_empty() {
        return format!(
            "{target} handed to {} as argument {} ({}), invoked there; callers of {enclosing} reach it:",
            leg.macro_name, leg.position, leg.param,
        );
    }
    let first = &leg.outer[0];
    let mut chain: Vec<String> = leg.outer[1..]
        .iter()
        .map(|hop| format!("{} ({}:{})", hop.macro_name, hop.macro_file, hop.macro_line))
        .collect();
    let mut tail = format!("{} ({}:{})", leg.macro_name, leg.macro_file, leg.macro_line);
    if let Some(guard) = leg.macro_guard.as_deref() {
        if !guard.is_empty() {
            tail.push_str(&format!(" [{guard}]"));
        }
    }
    chain.push(tail);
    format!(
        "{target} handed to {} ({}:{}) as argument {} ({}), invoked via {}; callers of {enclosing} reach it:",
        first.macro_name,
        first.macro_file,
        first.macro_line,
        first.position,
        first.param,
        chain.join(" → "),
    )
}

/// One handover chain per enclosing name: the ordinary callers that
/// reach the target through it, with the macro filter's cut marker.
/// Public for the budget-sweep regression test, which drives it with a
/// precharged snapshot the display entry points build internally.
pub async fn write_handover_chains(
    db: &DatabaseManager,
    snapshot: &crate::database::macro_via::ViaSnapshot,
    pin: crate::domain::Context,
    target: &str,
    handovers: &[crate::database::macro_via::HandoverLeg],
    writer: &mut dyn Write,
) -> Result<()> {
    use crate::database::macro_via;
    // One chain per enclosing name, site, and invoking macro: several
    // sites in one macro share it, but different handovers through the
    // same function render under their own evidence.
    let mut by_enclosing: Vec<HandoverGroup<'_>> = Vec::new();
    for leg in handovers {
        if leg.enclosing.is_empty() {
            continue;
        }
        let key = (
            leg.enclosing.clone(),
            leg.site_key(),
            leg.macro_name.clone(),
        );
        match by_enclosing.iter_mut().find(|(name, _)| *name == key) {
            Some((_, legs)) => legs.push(leg),
            None => by_enclosing.push((key, vec![leg])),
        }
    }
    for ((enclosing, _, _), legs) in &by_enclosing {
        let first = legs[0];
        writeln!(writer, "{}", handover_header(target, first, enclosing))?;
        for leg in legs.iter().take(5) {
            writeln!(
                writer,
                "  {} at {}:{}",
                crate::database::macro_via::ViaHop {
                    macro_name: leg.macro_name.clone(),
                    file_path: leg.macro_file.clone(),
                    line: leg.macro_line,
                    guard: leg.macro_guard.clone(),
                }
                .render(),
                leg.site_file,
                leg.site_line
            )?;
        }
        if legs.len() > 5 {
            writeln!(writer, "  ... and {} more", legs.len() - 5)?;
        }
        let mut visited = std::collections::HashSet::new();
        visited.insert((enclosing.clone(), String::new()));
        let inner = macro_via::reverse_closure(db, snapshot, enclosing, pin, &mut visited).await?;
        // The enclosing name's own ordinary callers are new answers: they
        // reach the target through this handover. Where the enclosing
        // name is itself a macro, each caller must expand it where the
        // caller stands: a rebound wrapper between the definition and
        // the call site ends the reachability even though the call stands.
        // The filter below spends budget: a trip inside it drops callers
        // the pre-filter flag never saw, so the marker follows the filter.
        let filter_was = snapshot.classified();
        for (caller, file) in inner.ordinary.iter().take(10) {
            if !macro_via::macro_rows_for(db, snapshot, enclosing)
                .await?
                .is_empty()
                && !macro_via::named_edge_expands(db, snapshot, pin, file, caller, enclosing)
                    .await?
            {
                continue;
            }
            writeln!(writer, "  {caller} ({file})")?;
        }
        if inner.ordinary.len() > 10 {
            writeln!(writer, "  ... and {} more", inner.ordinary.len() - 10)?;
        }
        for node in inner.via_nodes.iter().take(macro_via::TOP_VIA_GROUPS) {
            write_via_node(node, 1, writer)?;
        }
        if inner.truncated {
            writeln!(writer, "  {}", macro_via::TRUNCATED_WORK_MARKER)?;
        }
        // A trip inside the filter above drops callers with no other
        // marker: the pre-filter flag cannot see it. Guarded against a
        // duplicate where the flag already fired.
        if !inner.truncated && snapshot.tripped_since(filter_was) {
            writeln!(writer, "  {}", macro_via::TRUNCATED_WORK_MARKER)?;
        }
        if inner.depth_cut {
            writeln!(writer, "  {}", macro_via::TRUNCATED_DEPTH_MARKER)?;
        }
    }
    Ok(())
}

/// Annotate a built callchain tree with macro hops, shared by the REPL and
/// MCP callchain displays. Only the forward tree annotates: there a child
/// reached through a parent's macro body gains `via M`, and forward
/// handover legs — nested chains included — append as children with their
/// call-site evidence. The reverse tree's edges are direct caller links,
/// so tagging or appending there would point the wrong way; legs and
/// tags are left out of it. Trees expand per macro, not per invocation
/// instance: legs from every live site include their exact site
/// evidence.
pub async fn annotate_tree_with_via(
    db: &DatabaseManager,
    git_sha: &str,
    node: &mut CallNode,
    forward: bool,
) -> Result<()> {
    use crate::database::macro_via;
    let snapshot = macro_via::snapshot_for(db, git_sha).await?;
    annotate_node_with_via(db, &snapshot, node, forward).await
}

async fn annotate_node_with_via(
    db: &DatabaseManager,
    snapshot: &crate::database::macro_via::ViaSnapshot,
    node: &mut CallNode,
    forward: bool,
) -> Result<()> {
    use crate::database::macro_via;
    // Is this node itself a macro? Its children are body callees.
    let macros = macro_via::macro_rows_for(db, snapshot, &node.name).await?;
    let is_macro = forward && !macros.is_empty();
    // A rebound callee ends the stored subtree: where the parent is a
    // macro, a macro child renders only where it still expands at some
    // live use site of the parent (a use-site re-resolution the bare
    // structural edge skips). No live sites keeps every child; ordinary
    // (non-macro) children always expand. Handover legs append below with
    // their own per-site proofs, so only these structural children gate.
    if is_macro {
        let mut kept: Vec<bool> = Vec::with_capacity(node.children.len());
        let was = snapshot.classified();
        for child in node.children.iter() {
            let mut keep = true;
            if !child.name.is_empty()
                && macro_via::macro_rows_for(db, snapshot, &child.name)
                    .await?
                    .iter()
                    .any(macro_via::is_macro_row)
            {
                keep = false;
                for parent in &macros {
                    if macro_via::stored_child_expands(
                        db,
                        snapshot,
                        crate::domain::Context::Any,
                        parent,
                        &child.name,
                    )
                    .await?
                    {
                        keep = true;
                        break;
                    }
                }
            }
            kept.push(keep);
        }
        let mut dropping = kept.iter();
        node.children
            .retain(|_| dropping.next().is_some_and(|keep| *keep));
        // A trip drops children the proof never examined: mark it, so
        // readers read the silence as partial, never complete.
        if snapshot.tripped_since(was) {
            node.children.push(CallNode::named(
                "... (forward legs truncated by work limit)",
            ));
        }
    }
    for child in node.children.iter_mut() {
        if is_macro && child.via.is_none() && !node.name.is_empty() {
            child.via = Some(node.name.clone());
        }
        Box::pin(annotate_node_with_via(db, snapshot, child, forward)).await?;
    }
    if is_macro {
        // Forward handover closure at this macro's live sites, nested
        // chains included; every leg admitted for its own site's build.
        for m in &macros {
            let mut visited = std::collections::HashSet::new();
            let subst = std::collections::HashMap::new();
            let closure = macro_via::forward_closure(
                db,
                snapshot,
                m,
                crate::domain::Context::Any,
                &mut visited,
                &subst,
            )
            .await?;
            for (rendered, leg) in closure.legs.iter().enumerate() {
                if node.children.len() >= 40 {
                    node.children.push(CallNode::named(&format!(
                        "... and {} more",
                        closure.legs.len().saturating_sub(rendered)
                    )));
                    break;
                }
                let mut handover = CallNode::named(&leg.actual);
                handover.file = leg.site_file.clone();
                handover.line = leg.site_line;
                handover.via = Some(leg.chain_text());
                if !leg.site_guard.is_empty() {
                    handover.guard = Some(leg.site_guard.clone());
                }
                node.children.push(handover);
            }
            if closure.truncated() {
                node.children.push(CallNode::named(
                    "... (forward legs truncated by work limit)",
                ));
            }
        }
    }
    Ok(())
}

/// Macro second levels for a whole caller list in one batched pass:
/// snapshot once, one classification for every name, admitted second-level
/// edges per macro caller. The two-level displays call this instead of
/// resolving per caller — a `callers printk` level holds thousands of
/// names. Returns caller name → edges (absent where the caller is no
/// macro), plus whether any frontier hit the work limit.
pub async fn macro_second_levels(
    db: &DatabaseManager,
    git_sha: &str,
    callers: &[String],
    context: crate::domain::Context,
) -> Result<(
    std::collections::HashMap<String, Vec<crate::database::macro_via::CallerEdge>>,
    bool,
)> {
    use crate::database::macro_via;
    let snapshot = macro_via::snapshot_for(db, git_sha).await?;
    let (macros, truncated) = macro_via::classify_frontier(db, &snapshot, callers).await?;
    let mut out: std::collections::HashMap<String, Vec<crate::database::macro_via::CallerEdge>> =
        std::collections::HashMap::new();
    for (name, rows) in &macros {
        let mut edges: Vec<crate::database::macro_via::CallerEdge> = Vec::new();
        for row in rows {
            edges.extend(
                macro_via::second_level_edges(db, &snapshot, name, &row.file_path, &[], context)
                    .await?,
            );
        }
        edges.sort_by(|a, b| a.name.cmp(&b.name).then(a.file.cmp(&b.file)));
        edges.dedup_by(|a, b| a.name == b.name && a.file == b.file);
        out.insert(name.clone(), edges);
    }
    let truncated = truncated || snapshot.exhausted();
    snapshot.dump_stats("macro_second_levels", snapshot.rescans.borrow().len());
    Ok((out, truncated))
}

/// Level edges for the two-level callchain displays, shared by the REPL and
/// MCP paths: whether the named caller is a macro, and — where it is — its
/// admitted, scope-checked second-level callers carrying the via chain.
/// Admission and depth apply before anything renders. Every macro
/// definition's file admits separately: an x86 caller never renders under
/// an asm-generic hop.
pub async fn caller_level_edges(
    db: &DatabaseManager,
    snapshot: &crate::database::macro_via::ViaSnapshot,
    caller_name: &str,
    chain: &[String],
    context: crate::domain::Context,
) -> Result<(bool, Vec<crate::database::macro_via::CallerEdge>)> {
    use crate::database::macro_via;
    let (macros, _) =
        macro_via::classify_frontier(db, snapshot, &[caller_name.to_string()]).await?;
    let Some(rows) = macros.get(caller_name) else {
        return Ok((false, Vec::new()));
    };
    let mut edges: Vec<crate::database::macro_via::CallerEdge> = Vec::new();
    for row in rows {
        edges.extend(
            macro_via::second_level_edges(
                db,
                snapshot,
                caller_name,
                &row.file_path,
                chain,
                context,
            )
            .await?,
        );
    }
    edges.sort_by(|a, b| a.name.cmp(&b.name).then(a.file.cmp(&b.file)));
    edges.dedup_by(|a, b| a.name == b.name && a.file == b.file);
    snapshot.dump_stats(
        &format!("caller_level_edges:{caller_name}"),
        snapshot.rescans.borrow().len(),
    );
    Ok((true, edges))
}

/// One display-ready handover leg: the actual handed, its site file and
/// line, the via text, and the site guard.
pub type ForwardLegDisplay = (String, String, u32, String, String);

/// What one handover run proved: the section's legs, their exact total,
/// why the walk cut short, and whether some live site has no resolvable
/// actual. The total counts each unique leg once; under an early cut
/// legs are missing, so those markers say lower bounds. Display caps
/// apply on top, per surface.
struct HandoverResult {
    legs: Vec<crate::database::macro_via::ForwardLeg>,
    total: usize,
    causes: Vec<TruncCause>,
    /// Whether some live site has no resolvable actual: that site
    /// passes nothing the index can reduce, so the page warns instead
    /// of claiming no calls.
    unresolved_sites: bool,
}

/// Handover legs for one callee name at every live site, before the
/// display page cuts them: the core behind the `calls` section. One
/// snapshot per caller; callers share it rather than re-arming one per
/// macro.
async fn forward_handover_core(
    db: &DatabaseManager,
    snapshot: &crate::database::macro_via::ViaSnapshot,
    pin: crate::domain::Context,
    callee_name: &str,
) -> Result<HandoverResult> {
    use crate::database::macro_via;
    // The section's legs come from one normalized projection: every
    // row's walk contributes its fully ordered and deduped legs, merged
    // and normalized again. The total counts each leg once; only the
    // display page cuts, at ten legs. The callchain display reads the
    // walk's own per-row lists instead.
    let mut legs = Vec::new();
    let mut causes = Vec::new();
    for m in handover_root_rows(db, snapshot, callee_name, pin).await? {
        let mut visited = std::collections::HashSet::new();
        let subst = std::collections::HashMap::new();
        let closure =
            macro_via::forward_closure(db, snapshot, &m, pin, &mut visited, &subst).await?;
        legs.extend(closure.unique_legs);
        for cause in &closure.causes {
            // The walk's leg-cap cut applies to its own per-row list
            // only; the section counts the normalized projection
            // instead, so the cause stays out here.
            if *cause != TruncCause::LegCap {
                macro_via::push_cause(&mut causes, *cause);
            }
        }
    }
    // A pinned build answers from its own sites. The walk already
    // skips those sites; this assert catches a future site scan that
    // forgets the guard instead of silently hiding its legs.
    if let crate::domain::Context::In(eff) = pin {
        debug_assert!(legs
            .iter()
            .all(|leg| macro_via::site_admitted_for_build(&leg.site_file, eff)));
    }
    legs.sort_by(macro_via::ForwardLeg::cmp_display);
    macro_via::dedup_legs(&mut legs);
    // The total counts the full projection; only the display page cuts,
    // at ten legs. The walk still backstops its own list at the shared
    // leg cap for the callchain surfaces.
    let total = legs.len();
    let unresolved_sites = if legs.is_empty() && causes.is_empty() {
        macro_handover_has_unresolved_sites(db, snapshot, pin, callee_name).await?
    } else {
        false
    };
    // A spent snapshot cut work somewhere above — including inside the
    // unresolved probe, which charges per candidate site: a spent budget
    // always names itself, even beside another cause.
    if snapshot.exhausted() {
        macro_via::push_cause(&mut causes, TruncCause::Budget);
    }
    Ok(HandoverResult {
        legs,
        total,
        causes,
        unresolved_sites,
    })
}

/// Whether some live call site has no resolvable actual: the page
/// warns instead of claiming no calls. A site is covered where some
/// definition has a row the walk could attempt — non-bundle actual,
/// invoked position, current revision, and a site the walk engages
/// (the execution proof, so a dropped slot never covers). Rows the
/// later proofs rejected still cover: the walk tried them seriously
/// and proved no handover, so silence holds. Coverage is per file and
/// line: a covered invocation hides a rowless one on the same line
/// only where the recorded row engages. Dirty sites with resolvable
/// actuals count only committed rows; the overlay's verdicts stay the
/// walk's business. Macros invoking no parameter anywhere stay silent.
/// Row scans are free but every executes proof and use-site candidate
/// charges, so a spent budget still surfaces through the fallback
/// below. Runs only where no legs and no cuts rendered, so the common
/// path pays nothing for it.
async fn macro_handover_has_unresolved_sites(
    db: &DatabaseManager,
    snapshot: &crate::database::macro_via::ViaSnapshot,
    pin: crate::domain::Context,
    callee_name: &str,
) -> Result<bool> {
    use crate::database::macro_via;
    use std::collections::HashSet;
    let rows = handover_root_rows(db, snapshot, callee_name, pin).await?;
    let mut any_invoked = false;
    let mut covered: HashSet<(String, u32)> = HashSet::new();
    let mut sites: HashSet<(String, u32)> = HashSet::new();
    // Argument rows are name-wide: query once, filter positions per
    // definition in the helper below.
    let arg_rows = db.argument_rows_for_callee(callee_name).await?;
    for m in &rows {
        let invoked = macro_via::invoked_params(db, snapshot, m, pin).await?;
        if invoked.is_empty() {
            continue;
        }
        any_invoked = true;
        for site in covered_sites_for_row(db, snapshot, m, &invoked, &arg_rows, pin).await? {
            covered.insert(site);
        }
        for (site_file, site_line) in macro_via::macro_use_sites(db, snapshot, m, pin).await? {
            sites.insert((site_file, site_line));
        }
    }
    Ok(any_invoked && sites.iter().any(|site| !covered.contains(site)))
}

/// Sites with a row the walk could attempt for one definition, by
/// file and line. Shared with no other caller. It repeats the walk's
/// checks — bundle, build, position, revision, execution — and must
/// stay in step with `forward_legs_for_row`.
async fn covered_sites_for_row(
    db: &DatabaseManager,
    snapshot: &crate::database::macro_via::ViaSnapshot,
    m: &crate::types::FunctionInfo,
    invoked: &[(String, u32)],
    arg_rows: &[crate::types::ArgumentFunction],
    pin: crate::domain::Context,
) -> Result<std::collections::HashSet<(String, u32)>> {
    use crate::database::macro_via;
    let mut covered = std::collections::HashSet::new();
    for row in arg_rows {
        if row.target == macro_via::BUNDLE_MARKER {
            continue;
        }
        // A pinned build never reaches other builds' sites: skip
        // before proving anything there.
        if macro_via::site_out_of_build(pin, &row.file_path) {
            continue;
        }
        if macro_via::proved_position(invoked, m, row.argument_index).is_none() {
            continue;
        }
        if !macro_via::row_belongs(snapshot, &row.file_path, &row.git_file_hash) {
            continue;
        }
        // The walk engages the site before proving anything there; a
        // dropped slot never covers, even with a recorded row.
        if !macro_via::site_executes(
            db,
            snapshot,
            pin,
            &row.file_path,
            row.line,
            row.argument_index,
            &m.name,
            &row.enclosing_function,
            &row.target,
        )
        .await?
        {
            continue;
        }
        covered.insert((row.file_path.clone(), row.line));
    }
    Ok(covered)
}

/// Root definitions a handover query walks: every definition unpinned,
/// only the pinned build's under a scope. Shared by the section core
/// and the unresolved probe so the two never walk different roots.
async fn handover_root_rows(
    db: &DatabaseManager,
    snapshot: &crate::database::macro_via::ViaSnapshot,
    name: &str,
    pin: crate::domain::Context,
) -> Result<Vec<crate::types::FunctionInfo>> {
    use crate::database::macro_via;
    let rows = macro_via::macro_rows_for(db, snapshot, name).await?;
    Ok(match pin {
        crate::domain::Context::Any => rows,
        crate::domain::Context::In(eff) => macro_via::defs_for_build(&rows, eff)
            .into_iter()
            .cloned()
            .collect(),
    })
}

/// Marker lines for handover cuts, one per cause. Each cut the section
/// renders hides legs, so their markers say lower bounds — and only a
/// spent budget may claim a work limit. The leg-limit arm never renders
/// under `calls` (the section drops that cause); it exists because the
/// match must cover every cause.
fn handover_cause_markers(causes: &[TruncCause]) -> Vec<String> {
    causes
        .iter()
        .map(|cause| match cause {
            TruncCause::Depth => {
                "forward legs truncated by nesting limit; counts are lower bounds".to_string()
            }
            TruncCause::LegCap => "forward legs truncated by leg limit".to_string(),
            TruncCause::Budget => {
                "forward legs truncated by work limit; counts are lower bounds".to_string()
            }
            TruncCause::Cycle => {
                "forward legs truncated at a macro cycle; counts are lower bounds".to_string()
            }
            TruncCause::FanOut => {
                "forward legs truncated by fan-out limit; counts are lower bounds".to_string()
            }
        })
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Cap proved legs for display: at most 10 render, with whether the page
/// itself cut. The walk's own cuts ride in `causes`, separately.
fn cap_handover_legs(
    legs: &[crate::database::macro_via::ForwardLeg],
) -> (Vec<ForwardLegDisplay>, bool) {
    let mut out = Vec::new();
    let mut display_cut = false;
    for leg in legs {
        if out.len() >= 10 {
            display_cut = true;
            break;
        }
        out.push((
            leg.actual.clone(),
            leg.site_file.clone(),
            leg.site_line,
            format!("via {}", leg.chain_text()),
            leg.site_guard.clone(),
        ));
    }
    (out, display_cut)
}

/// Whether a handover run cut short: any walk cause or a display-page
/// cut each read as truncated to the callchain surfaces. Pure, so the
/// mapping pins in a unit test instead of an index.
fn handover_truncated(causes: &[TruncCause], display_cut: bool) -> bool {
    !causes.is_empty() || display_cut
}

/// Forward handover display legs for one callee name: `(actual, site file,
/// site line, via text, site guard)`, capped. Shared by the REPL and MCP
/// callchain displays; empty where the callee is no macro or invokes no
/// parameter. Every cause maps to the one truncated boolean these
/// surfaces read. Reads the walk's own per-row lists, not the `calls`
/// page's normalized projection: this output is exactly the walk's.
pub async fn forward_handover_display(
    db: &DatabaseManager,
    git_sha: &str,
    callee_name: &str,
) -> Result<(Vec<ForwardLegDisplay>, usize, bool)> {
    use crate::database::macro_via;
    let snapshot = macro_via::snapshot_for(db, git_sha).await?;
    let mut legs = Vec::new();
    let mut total = 0usize;
    let mut causes = Vec::new();
    for m in macro_via::macro_rows_for(db, &snapshot, callee_name).await? {
        let mut visited = std::collections::HashSet::new();
        let subst = std::collections::HashMap::new();
        let closure = macro_via::forward_closure(
            db,
            &snapshot,
            &m,
            crate::domain::Context::Any,
            &mut visited,
            &subst,
        )
        .await?;
        total += closure.total_legs;
        for cause in &closure.causes {
            macro_via::push_cause(&mut causes, *cause);
        }
        legs.extend(closure.legs);
    }
    // A spent snapshot cut work somewhere above: a spent budget always
    // names itself, even beside another cause.
    if snapshot.exhausted() {
        macro_via::push_cause(&mut causes, TruncCause::Budget);
    }
    let (out, display_cut) = cap_handover_legs(&legs);
    let truncated = handover_truncated(&causes, display_cut);
    snapshot.dump_stats(
        &format!("forward_handover:{callee_name}"),
        snapshot.rescans.borrow().len(),
    );
    Ok((out, total, truncated))
}

#[cfg(test)]
mod tests {
    use super::show_indirect_callers;
    use crate::database::resolution::{Evidence, IndirectCaller};

    fn caller(name: &str, type_matched: bool) -> IndirectCaller {
        IndirectCaller {
            caller_name: name.to_string(),
            site_file: "fs/read_write.c".to_string(),
            site_line: 572,
            site_byte_start: 100,
            member: "read".to_string(),
            site_kind: "member_arrow".to_string(),
            evidence: Evidence::Registered {
                container_type: "file_operations".to_string(),
                registration_file: "fs/proc/inode.c".to_string(),
                registration_line: 556,
                registration_count: 1,
                type_matched,
                via_bound: false,
            },
        }
    }

    fn rendered(callers: &[IndirectCaller]) -> String {
        let mut out = Vec::new();
        show_indirect_callers(callers, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn the_count_alone_still_gets_a_heading() {
        // Without one the note hangs off the direct callers above it and
        // reads as a footnote to them.
        let text = rendered(&[caller("vfs_read", false)]);

        assert!(text.contains("Indirect Callers"), "{text}");
        assert!(text.contains("1 call site go"), "{text}");
        assert!(
            !text.contains("further"),
            "nothing was listed above the note: {text}"
        );
    }

    #[test]
    fn a_note_after_answers_says_further() {
        let text = rendered(&[caller("vfs_read", true), caller("loop_rw_iter", false)]);

        assert!(text.contains("1 call sites can reach it"), "{text}");
        assert!(text.contains("1 further call site go"), "{text}");
    }

    #[test]
    fn a_callee_arm_the_root_contradicts_is_listed_but_not_followed() {
        // The REPL and MCP callchain list a callee's arms under it; one whose
        // guard negates a Kconfig term the root sits under cannot run there.
        let arm = |line: u32, guard: &str, calls: &[&str]| crate::types::CalleeDefinition {
            file_path: "preempt.h".to_string(),
            line_start: line,
            line_end: line,
            callees: calls.iter().map(|c| c.to_string()).collect(),
            is_definition: true,
            guard: Some(guard.to_string()),
            qualifier: None,
        };
        let arms = vec![
            arm(7, "defined(CONFIG_PREEMPTION)", &["preemptible_side"]),
            arm(12, "!defined(CONFIG_PREEMPTION)", &["voluntary_side"]),
        ];
        let mut out = Vec::new();
        super::write_callee_arms(
            &mut out,
            &arms,
            &["defined(CONFIG_PREEMPTION)".to_string()],
            2,
            false,
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains("(preempt.h:7) under defined(CONFIG_PREEMPTION)\n"),
            "{text}"
        );
        assert!(text.contains("preemptible_side"), "{text}");
        assert!(
            text.contains(
                "(preempt.h:12) under !defined(CONFIG_PREEMPTION) \
                 [cannot run here: defined(CONFIG_PREEMPTION) holds above]"
            ),
            "{text}"
        );
        assert!(!text.contains("voluntary_side"), "{text}");
    }

    /// Cause markers say what cut the walk, each pinned as a complete
    /// string: only a spent budget may claim a work limit, and cuts
    /// that hide legs say lower bounds. Depth and fan-out pin here:
    /// Depth never trips under `calls` (nothing re-enters the closure),
    /// and no small tree trips fan-out: the fan-out cut needs a pack
    /// forwarded as the bundle marker where a 65th recorded actual
    /// follows 64 named ones. A mutation of any text goes red.
    #[test]
    fn handover_cause_markers_are_truthful() {
        use super::handover_cause_markers;
        use crate::database::macro_via::TruncCause;
        assert_eq!(
            handover_cause_markers(&[TruncCause::Budget]),
            ["forward legs truncated by work limit; counts are lower bounds"]
        );
        assert_eq!(
            handover_cause_markers(&[TruncCause::Depth]),
            ["forward legs truncated by nesting limit; counts are lower bounds"]
        );
        assert_eq!(
            handover_cause_markers(&[TruncCause::LegCap]),
            ["forward legs truncated by leg limit"]
        );
        assert_eq!(
            handover_cause_markers(&[TruncCause::Cycle]),
            ["forward legs truncated at a macro cycle; counts are lower bounds"]
        );
        assert_eq!(
            handover_cause_markers(&[TruncCause::FanOut]),
            ["forward legs truncated by fan-out limit; counts are lower bounds"]
        );
        assert!(handover_cause_markers(&[]).is_empty());
    }

    /// Every walk cut and a display-page cut each read as truncated,
    /// and only those do. A mutation of the mapping changes the
    /// callchain surfaces' truncation bit.
    #[test]
    fn handover_truncated_maps_every_cut() {
        use super::handover_truncated;
        use crate::database::macro_via::TruncCause;
        for cause in [
            TruncCause::Depth,
            TruncCause::LegCap,
            TruncCause::Budget,
            TruncCause::Cycle,
            TruncCause::FanOut,
        ] {
            assert!(handover_truncated(&[cause], false), "{cause:?}");
        }
        assert!(handover_truncated(&[], true));
        assert!(!handover_truncated(&[], false));
    }

    fn handover_leg(
        actual: &str,
        site_file: &str,
        site_line: u32,
    ) -> crate::database::macro_via::ForwardLeg {
        handover_leg_at(actual, site_file, site_line, "f", 0)
    }

    fn handover_leg_at(
        actual: &str,
        site_file: &str,
        site_line: u32,
        param: &str,
        position: u32,
    ) -> crate::database::macro_via::ForwardLeg {
        crate::database::macro_via::ForwardLeg {
            macro_name: "M".to_string(),
            macro_file: "m.h".to_string(),
            macro_line: 1,
            macro_guard: None,
            param: param.to_string(),
            position,
            actual: actual.to_string(),
            site_file: site_file.to_string(),
            site_line,
            site_guard: String::new(),
            outer: None,
        }
    }

    fn handover_result(
        legs: Vec<crate::database::macro_via::ForwardLeg>,
        causes: Vec<crate::database::macro_via::TruncCause>,
    ) -> super::HandoverResult {
        let total = legs.len();
        super::HandoverResult {
            legs,
            total,
            causes,
            unresolved_sites: false,
        }
    }

    /// A cut with no legs renders its markers alone: the walk tripped, so
    /// claiming no calls would lie. The note stays out without
    /// legs or unresolved sites.
    #[test]
    fn render_macro_handover_renders_cause_alone() {
        use super::render_macro_handover;
        use crate::database::macro_via::TruncCause;
        let result = handover_result(Vec::new(), vec![TruncCause::Cycle]);
        let text = render_macro_handover(&result, false).expect("a cut renders");
        assert!(text.contains("=== Via Macros ==="), "{text}");
        assert!(text.contains("macro cycle"), "{text}");
        assert!(!text.contains("Note:"), "{text}");
        assert!(!text.contains("showing"), "{text}");
    }

    /// No legs and no cuts render nothing, so the empty-answer gate below
    /// still fires.
    #[test]
    fn render_macro_handover_renders_nothing_without_legs_or_causes() {
        use super::render_macro_handover;
        let result = handover_result(Vec::new(), Vec::new());
        assert!(render_macro_handover(&result, false).is_none());
    }

    /// Live sites with no resolvable actual render the "Note:" line
    /// alone: the walk ran and found sites, so silence would lie, but no
    /// leg line and no marker has anything to say.
    #[test]
    fn render_macro_handover_renders_note_alone_for_unresolved_sites() {
        use super::render_macro_handover;
        let mut result = handover_result(Vec::new(), Vec::new());
        result.unresolved_sites = true;
        let text = render_macro_handover(&result, false).expect("note renders");
        assert!(text.contains("=== Via Macros ==="), "{text}");
        assert!(text.contains("Note:"), "{text}");
        assert!(!text.contains("└─"), "{text}");
        assert!(!text.contains("showing"), "{text}");
    }

    /// The page shows ten legs beside their exact total, with no marker
    /// beside the note. Legs sort by the display key,
    /// so t10 (a string sort) shows while t9 is cut.
    #[test]
    fn render_macro_handover_pages_legs_and_counts() {
        use super::render_macro_handover;
        let legs: Vec<_> = (0..11)
            .map(|i| handover_leg(&format!("t{i}"), "u.c", i))
            .collect();
        let mut result = handover_result(legs, Vec::new());
        result.unresolved_sites = true;
        let text = render_macro_handover(&result, false).expect("legs render");
        assert!(text.contains("showing 10 of 11"), "{text}");
        assert!(!text.contains("... and"), "{text}");
        assert!(!text.contains("truncated"), "{text}");
        assert!(text.contains("Note:"), "{text}");
        assert!(text.contains("t10 (u.c:10)"), "{text}");
        assert!(!text.contains("t9 (u.c:9)"), "{text}");
    }

    /// Tied legs sort the same from any input order: two legs for one
    /// actual at one site, through different parameters, render
    /// different lines, so the page must not depend on which the
    /// database returned first. The parameter orders the tie even
    /// where it opposes nothing else.
    #[test]
    fn render_macro_handover_sorts_tied_legs_deterministically() {
        use super::render_macro_handover;
        let first_param = handover_leg_at("t", "u.c", 1, "a", 0);
        let second_param = handover_leg_at("t", "u.c", 1, "z", 1);
        let forward = handover_result(vec![first_param.clone(), second_param.clone()], Vec::new());
        let backward = handover_result(vec![second_param, first_param], Vec::new());
        let first = render_macro_handover(&forward, false).expect("legs render");
        let second = render_macro_handover(&backward, false).expect("legs render");
        assert_eq!(first, second);
        let a_pos = first.find("handed argument 0 (a)").expect("a leg");
        let z_pos = first.find("handed argument 1 (z)").expect("z leg");
        assert!(a_pos < z_pos, "{first}");
        // The actual still outranks the tiebreakers: a z-parameter leg
        // for an earlier actual sorts first.
        let early = handover_leg_at("a", "u.c", 1, "z", 1);
        let late = handover_leg_at("t", "u.c", 1, "a", 0);
        let result = handover_result(vec![late, early], Vec::new());
        let text = render_macro_handover(&result, false).expect("legs render");
        let early_pos = text.find("handed argument 1 (z)").expect("early leg");
        let late_pos = text.find("handed argument 0 (a)").expect("late leg");
        assert!(early_pos < late_pos, "{text}");
    }

    /// The display page cuts at ten legs and says so.
    #[test]
    fn handover_display_cap_reports_counts() {
        use super::cap_handover_legs;
        let legs: Vec<_> = (0..11)
            .map(|i| handover_leg(&format!("t{i}"), "u.c", i))
            .collect();
        let (shown, cut) = cap_handover_legs(&legs);
        assert_eq!(shown.len(), 10);
        assert!(cut);
        let (shown, cut) = cap_handover_legs(&[]);
        assert!(shown.is_empty());
        assert!(!cut);
    }
}
