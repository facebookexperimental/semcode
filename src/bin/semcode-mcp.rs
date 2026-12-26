// SPDX-License-Identifier: MIT OR Apache-2.0
use anyhow::{Context as _, Result};
use clap::Parser;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ErrorCode,
    Implementation, ListToolsResult, PaginatedRequestParams, ResultType, ServerCapabilities,
    ServerConfig, Tool,
};
use rmcp::service::{RequestContext, ServerInitializeError};
use rmcp::transport::streamable_http_server::{
    session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
};
use rmcp::{ErrorData, RoleServer, ServerHandler, ServiceExt};
use semcode::domain::{domain_of, kernel_arch, Context};
use semcode::{
    git, lore_writers::decode_email_body, pages::PageCache, process_database_path, qualified_name,
    row_defines_the_function, search::LoreSearchOptions, DatabaseManager, LoreEmailFilters,
    Resolution, Surface,
};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::future::Future;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Semaphore};
use tokio_util::sync::CancellationToken;

/// "Under: <guard>" as its own line for a definition inside a conditional,
/// nothing at file scope.
fn under_line(guard: Option<&str>) -> String {
    guard.map_or_else(String::new, |guard| format!("Under: {guard}\n"))
}

/// Truncate output at 3,000 lines with a warning message
fn truncate_output(output: String) -> String {
    const MAX_LINES: usize = 3000;

    let lines: Vec<&str> = output.lines().collect();
    if lines.len() <= MAX_LINES {
        return output;
    }

    let mut truncated_lines = lines[..MAX_LINES].to_vec();
    let warning_msg = format!(
        "   Original output had {} lines (truncated {} lines)",
        lines.len(),
        lines.len() - MAX_LINES
    );

    truncated_lines.push("");
    truncated_lines.push("⚠️  WARNING: Output truncated at 3,000 lines ⚠️");
    truncated_lines.push(&warning_msg);
    truncated_lines.push("   Use more specific queries to reduce result size");

    truncated_lines.join("\n")
}

// MCP-specific query functions that return strings instead of printing
/// The coverage line for an answer that found nothing, on a line of its own,
/// or nothing where the coverage cannot be read. See `semcode::coverage`.
async fn absence_suffix(db: &DatabaseManager, git_sha: &str) -> String {
    let note = semcode::coverage::absence_note(db, git_sha).await;
    if note.is_empty() {
        note
    } else {
        format!("\n{note}")
    }
}

async fn mcp_query_function_or_macro(
    db: &DatabaseManager,
    name: &str,
    git_sha: &str,
) -> Result<String> {
    // Find all functions/macros at the specific git SHA, then filter to definitions only
    let spelled = db.csharp_spelling(name, git_sha).await?;
    let name = spelled.as_deref().unwrap_or(name);
    // This matches the query tool behavior which avoids returning call sites
    let all_matches = db.find_all_functions_git_aware(name, git_sha).await?;

    // Filter to only keep actual definitions (not declarations or call sites)
    let definitions: Vec<_> = all_matches
        .into_iter()
        .filter(|func| row_defines_the_function(&func.return_type, &func.body))
        .collect();

    let result = if definitions.is_empty() {
        // No exact match found, try regex search
        let regex_functions = db
            .search_functions_regex_git_aware(name, git_sha)
            .await
            .unwrap_or_default();

        if !regex_functions.is_empty() {
            let mut result = format!("No exact match found for '{name}' at git SHA {git_sha}, but found matches using it as a regex pattern:\n\n");

            result.push_str("=== Functions (includes macros stored as functions) ===\n");
            for func in regex_functions.iter().take(10) {
                let params_str = func
                    .parameters
                    .iter()
                    .map(|p| format!("{}: {}", p.name, p.type_name))
                    .collect::<Vec<_>>()
                    .join(", ");

                result.push_str(&format!(
                    "Function: {} (git SHA: {})\nFile: {}:{}-{}\nReturn Type: {}\nParameters: ({})\n\n",
                    qualified_name(&func.name, func.qualifier.as_deref()),
                    git_sha,
                    func.file_path,
                    func.line_start,
                    func.line_end,
                    func.return_type,
                    params_str
                ));
            }

            result
        } else {
            format!(
                "Function '{name}' not found at git SHA {git_sha}{}",
                absence_suffix(db, git_sha).await
            )
        }
    } else if definitions.len() == 1 {
        // Single definition found
        let entity = &definitions[0];

        if semcode::is_macro_row(entity) {
            // Found macro (stored as function with empty return_type)
            let params_str = entity
                .parameters
                .iter()
                .map(|p| p.name.clone())
                .collect::<Vec<_>>()
                .join(", ");

            // Get macro call relationships to show counts
            let macro_calls = entity.calls.clone().unwrap_or_default();
            let macro_callers = db
                .get_function_callers_git_aware(&entity.name, git_sha)
                .await
                .unwrap_or_default();

            format!(
                "Macro: {} (git SHA: {})\nFile: {}:{}\n{}Parameters: ({})\nCalls: {} functions\nCalled by: {} functions\nDefinition:\n{}",
                qualified_name(&entity.name, entity.qualifier.as_deref()), git_sha, entity.file_path, entity.line_start, under_line(entity.guard.as_deref()), params_str, macro_calls.len(), macro_callers.len(), entity.body
            )
        } else {
            // Found function
            let func = entity;
            let params_str = func
                .parameters
                .iter()
                .map(|p| format!("{}: {}", p.name, p.type_name))
                .collect::<Vec<_>>()
                .join(", ");

            // Get call relationships for this specific function to show counts
            let calls = db
                .get_function_callees_git_aware(&func.name, git_sha)
                .await
                .unwrap_or_default();

            let callers = db
                .get_function_callers_git_aware(name, git_sha)
                .await
                .unwrap_or_default();

            format!(
                "Function: {} (git SHA: {})\nFile: {}:{}-{}\n{}Return Type: {}\nParameters: ({})\nCalls: {} functions\nCalled by: {} functions\nBody:\n{}\n\n",
                qualified_name(&func.name, func.qualifier.as_deref()),
                git_sha,
                func.file_path,
                func.line_start,
                func.line_end,
                under_line(func.guard.as_deref()),
                func.return_type,
                params_str,
                calls.len(),
                callers.len(),
                func.body
            )
        }
    } else {
        // Multiple definitions found - display all of them
        let mut result = format!(
            "Found {} definitions with name '{}' at git SHA {}:\n\n",
            definitions.len(),
            name,
            git_sha
        );

        for (i, entity) in definitions.iter().enumerate() {
            result.push_str(&format!(
                "=== Definition {} of {} ===\n",
                i + 1,
                definitions.len()
            ));

            if semcode::is_macro_row(entity) {
                // Macro
                let params_str = entity
                    .parameters
                    .iter()
                    .map(|p| p.name.clone())
                    .collect::<Vec<_>>()
                    .join(", ");

                result.push_str(&format!(
                    "Macro: {}\nFile: {}:{}\n{}Parameters: ({})\nDefinition:\n{}\n\n",
                    qualified_name(&entity.name, entity.qualifier.as_deref()),
                    entity.file_path,
                    entity.line_start,
                    under_line(entity.guard.as_deref()),
                    params_str,
                    entity.body
                ));
            } else {
                // Function
                let params_str = entity
                    .parameters
                    .iter()
                    .map(|p| format!("{}: {}", p.name, p.type_name))
                    .collect::<Vec<_>>()
                    .join(", ");

                result.push_str(&format!(
                    "Function: {}\nFile: {}:{}-{}\n{}Return Type: {}\nParameters: ({})\nBody:\n{}\n\n",
                    qualified_name(&entity.name, entity.qualifier.as_deref()),
                    entity.file_path,
                    entity.line_start,
                    entity.line_end,
                    under_line(entity.guard.as_deref()),
                    entity.return_type,
                    params_str,
                    entity.body
                ));
            }
        }

        // Show callers once for all definitions
        let callers = db
            .get_function_callers_git_aware(name, git_sha)
            .await
            .unwrap_or_default();

        if !callers.is_empty() {
            result.push_str(&format!("=== Called by {} functions ===\n", callers.len()));
            for caller in callers.iter().take(20) {
                result.push_str(&format!("  - {}\n", caller));
            }
            if callers.len() > 20 {
                result.push_str(&format!("  ... and {} more\n", callers.len() - 20));
            }
        }

        result
    };

    Ok(result)
}

async fn mcp_query_type_or_typedef(
    db: &DatabaseManager,
    name: &str,
    git_sha: &str,
) -> Result<String> {
    let spelled = db.csharp_spelling(name, git_sha).await?;
    let name = spelled.as_deref().unwrap_or(name);
    // Always use git-aware methods
    // Use exact git-aware lookup methods (which load full definitions)
    let type_results = db.find_types_git_aware(name, git_sha).await?;
    let typedef_result = db.find_typedef_git_aware(name, git_sha).await?;

    if type_results.is_empty() && typedef_result.is_none() {
        return Ok(format!(
            "Type or typedef '{name}' not found at git SHA {git_sha}{}",
            absence_suffix(db, git_sha).await
        ));
    }

    let mut result = String::new();
    if type_results.len() > 1 {
        result.push_str(&format!(
            "Found {} type definitions with name '{}' (git SHA: {})\n\n",
            type_results.len(),
            name,
            git_sha
        ));
    }
    for type_info in type_results {
        result.push_str(&format!(
            "Type: {} (git SHA: {})\nFile: {}:{}\nKind: {}\n\nDefinition:\n{}\n\n",
            semcode::qualified_name(&type_info.name, type_info.qualifier.as_deref()),
            git_sha,
            type_info.file_path,
            type_info.line_start,
            type_info.kind,
            type_info.definition
        ));
    }
    if let Some(typedef) = typedef_result {
        result.push_str(&format!(
            "Typedef: {} (git SHA: {})\nFile: {}:{}\nUnderlying Type: {}\n\nDefinition:\n{}",
            typedef.name,
            git_sha,
            typedef.file_path,
            typedef.line_start,
            typedef.underlying_type,
            typedef.definition
        ));
    }
    Ok(result.trim_end().to_string())
}

/// The axes a question can be asked from, named rather than implied.
///
/// One object with a key per axis, rather than one parameter per axis: a
/// name is answered about a definition, and what distinguishes definitions
/// of one name differs by language. Architecture is C's, and the axis an
/// object language needs -- the class, module or namespace that owns a
/// method -- is not the same question and will not be spelled `arch`. A
/// caller that learned `scope` learns the next axis without a rename.
const SCOPE_AXES: &[&str] = &["arch"];

/// The tools that answer about one definition, and so can be scoped.
///
/// Every other tool either reports all definitions of a name or does not
/// resolve one at all. Kept beside the schemas it must agree with, and a
/// test asserts it does.
/// A tool result reporting that the call failed.
///
/// MCP carries a tool's error message the same way as its output: as text
/// in `content`, with `isError` set so the client knows the call failed.
/// A bare `error` field is not part of the result shape, so a client may
/// reject the response or show the failure without its explanation.
fn tool_error(message: impl Into<String>) -> Value {
    json!({
        "content": [{"type": "text", "text": message.into()}],
        "isError": true
    })
}

const SCOPED_TOOLS: &[&str] = &[
    "find_callers",
    "find_calls",
    "find_callchain",
    "find_data_accesses",
];

/// Refuse a scope handed to a tool that would ignore it.
///
/// A handler reads the arguments it knows and drops the rest, so a scope
/// sent to `find_function` produced a whole-tree answer that looked
/// constrained -- the failure this parameter exists to prevent, on every
/// tool that does not take it. The ambiguity note names `find_function`
/// and the scope object in the same paragraph, so a reader is pushed
/// exactly there. A misspelled `scopes` or a flat `arch` is the same
/// mistake and is refused the same way.
fn refuse_unscopable_tool(tool: &str, arguments: &Value) -> Option<Value> {
    if SCOPED_TOOLS.contains(&tool) {
        return None;
    }
    // An unknown tool has its own answer; this is not the place to give it.
    get_tool_schema(tool)?;
    let named = ["scope", "scopes", "arch"]
        .into_iter()
        .find(|key| arguments.get(key).is_some_and(|value| !value.is_null()))?;
    Some(tool_error(format!(
        "'{tool}' does not take '{named}'; it does not answer about one \
             definition. Scope is taken by {}.",
        SCOPED_TOOLS.join(", ")
    )))
}

/// What an index can be asked to constrain by, read from the index.
///
/// A tree with no architectures supports no axes, and saying so is the
/// difference between a refusal and an answer that quietly filtered
/// nothing.
fn axes_available(architectures: &[&'static str]) -> String {
    if architectures.is_empty() {
        return "this index has no axes to ask from: no indexed file is under an 'arch' directory"
            .to_string();
    }
    format!(
        "this index has one axis, 'arch': {}",
        architectures.join(", ")
    )
}

/// The constraint a tool call named, or no constraint at all.
///
/// Every refusal here is a case that would otherwise answer about the whole
/// tree while looking constrained: an axis this index cannot honour, a
/// misspelled architecture, an architecture no indexed file belongs to. The
/// vocabulary comes from the index rather than from a list of Linux's
/// architectures, so a pin against a tree that has none is refused instead
/// of accepted and ignored.
async fn context_for_scope(
    db: &DatabaseManager,
    scope: Option<&Value>,
) -> std::result::Result<Context, String> {
    let Some(scope) = scope else {
        return Ok(Context::Any);
    };
    // A client that sends the parameter set to null has named no constraint,
    // which is the same as not sending it.
    if scope.is_null() {
        return Ok(Context::Any);
    }
    let Some(fields) = scope.as_object() else {
        return Err(
            "'scope' takes an object naming an axis, for example {\"arch\": \"x86\"}".to_string(),
        );
    };
    if fields.is_empty() {
        return Ok(Context::Any);
    }

    let architectures = db
        .indexed_architectures()
        .await
        .map_err(|e| format!("could not read this index's architectures: {e}"))?;

    if let Some(unknown) = fields
        .keys()
        .find(|key| !SCOPE_AXES.contains(&key.as_str()))
    {
        return Err(format!(
            "'{unknown}' is not an axis semcode answers about; {}",
            axes_available(&architectures)
        ));
    }

    let Some(arch) = fields.get("arch") else {
        return Ok(Context::Any);
    };
    let Some(arch) = arch.as_str() else {
        return Err(
            "'scope.arch' takes the name of an architecture, for example \"x86\"".to_string(),
        );
    };
    if !architectures.contains(&arch) {
        return Err(format!(
            "'{arch}' is not an architecture in this index; {}",
            axes_available(&architectures)
        ));
    }
    match kernel_arch(arch) {
        Some(domain) => Ok(Context::In(domain)),
        // Unreachable while the index's architectures are read with the same
        // table this consults; refused rather than assumed.
        None => Err(format!("'{arch}' is not an architecture semcode knows")),
    }
}

/// The build an answer is about, for a line that reports it.
///
/// Empty where naming the build distinguishes nothing: an unconstrained
/// search, and a generic definition of the kernel, which is what most
/// answers are about and what every answer on a tree that is not
/// Linux-shaped reads as. Suffixing those would put "in the kernel build"
/// on every line of a Rust crate's call graph.
fn scope_suffix(context: Context) -> String {
    let Context::In(domain) = context else {
        return String::new();
    };
    if domain.arch.is_none() && domain.program == semcode::domain::Program::Kernel {
        return String::new();
    }
    format!(" in {}", domain.describe())
}

async fn mcp_show_callers(
    db: &DatabaseManager,
    function_name: &str,
    git_sha: &str,
    pin: Context,
) -> Result<String> {
    let mut buffer = Vec::new();

    // Write the header message
    let asked = db.ask_function(function_name, git_sha, pin).await?;
    let function_name = asked.name.as_str();
    writeln!(buffer, "Finding all functions that call: {function_name}")?;

    // Read first: a method called only through receivers has callers, and the
    // direct section must not say otherwise above the section listing them.
    let about = db
        .find_indirect_callers_about(function_name, asked.picked(), git_sha)
        .await?;
    let indirect = &about.callers;
    let called_through_receivers = indirect.iter().any(|caller| caller.is_confident());

    // Find function or macro - both are stored in the functions table
    // Macros are distinguished by having an empty return_type
    match &asked.resolution {
        Resolution::Chosen(chosen) => {
            // Callers are found by name, and a name can belong to several
            // functions. An agent reading this has no other way to learn that.
            semcode::callchain::write_subject(&asked, chosen, Surface::Mcp, &mut buffer)?;
            semcode::callchain::write_left_out(&about, "callers", Surface::Mcp, &mut buffer)?;
            let entity = &chosen.function;
            let is_macro = semcode::is_macro_row(entity);
            let entity_type = if is_macro { "macro" } else { "function" };

            // Callers of THIS definition, not of the name: a caller in
            // another architecture calls the definition in its own.
            let subject_context = Context::In(domain_of(&entity.file_path));

            // Get callers
            let callers = db
                .get_function_callers_in(function_name, git_sha, subject_context)
                .await?;
            if callers.is_empty() && called_through_receivers {
                // Listed below, each with its call site.
            } else if callers.is_empty() {
                // A zero that a filter produced is not the same answer as a
                // zero the tree holds, and the reader cannot tell them apart
                // unless the line says which build it counted.
                writeln!(
                    buffer,
                    "Info: No functions call {entity_type} '{}'{}{}",
                    about.subject(function_name, entity),
                    scope_suffix(subject_context),
                    absence_suffix(db, git_sha).await
                )?;
            } else if callers.len() > 1000 {
                // Just show count when there are too many
                writeln!(
                    buffer,
                    "{} functions call {entity_type} '{}'{} (too many to display)",
                    callers.len(),
                    function_name,
                    scope_suffix(subject_context)
                )?;
            } else {
                writeln!(buffer, "\n=== Direct Callers ===")?;
                writeln!(
                    buffer,
                    "{} functions directly call {entity_type} '{}'{}:",
                    callers.len(),
                    function_name,
                    scope_suffix(subject_context)
                )?;

                for (i, caller) in callers.iter().enumerate() {
                    writeln!(buffer, "  {}. {}", i + 1, caller)?;

                    // Resolved within the subject's own build: a caller of an
                    // x86 function is x86 or generic code, and a sparc
                    // definition of that name is a different function that
                    // happens to share a spelling.
                    match db
                        .find_function_git_aware_reporting(caller, git_sha, subject_context)
                        .await
                    {
                        Ok(Resolution::Chosen(caller_chosen)) => {
                            let caller_entity = caller_chosen.function;
                            if semcode::is_macro_row(&caller_entity) {
                                writeln!(
                                    buffer,
                                    "     macro ({}:{})",
                                    caller_entity.file_path, caller_entity.line_start
                                )?;
                            } else {
                                writeln!(
                                    buffer,
                                    "     {} ({}:{})",
                                    caller_entity.return_type,
                                    caller_entity.file_path,
                                    caller_entity.line_start
                                )?;
                            }
                        }
                        Ok(Resolution::NoneAdmitted { candidates }) => {
                            writeln!(
                                buffer,
                                "     {}",
                                semcode::callchain::elsewhere_note(&candidates, subject_context)
                            )?;
                        }
                        _ => {}
                    }
                }
                semcode::callchain::write_by_name_caveat(chosen, &mut buffer)?;
            }
        }
        Resolution::NoneAdmitted { candidates } => {
            // Not the same answer as "not found": the name is defined, just
            // not in the build the question was asked from.
            writeln!(
                buffer,
                "Error: '{function_name}' has {}",
                semcode::callchain::asked_elsewhere_note(&asked, candidates, pin)
            )?;
            // The callers of another definition are no answer to this.
            if asked.place.is_some() {
                return Ok(String::from_utf8_lossy(&buffer).to_string());
            }
        }
        Resolution::NotFound => {
            writeln!(
                buffer,
                "Error: Function or macro '{function_name}' not found in database{}",
                absence_suffix(db, git_sha).await
            )?;
        }
    }

    write_indirect_callers(indirect, &mut buffer)?;

    // Same macro-via edges as the REPL callers path.
    semcode::callchain::write_via_callers(db, function_name, git_sha, pin, &mut buffer).await?;
    semcode::callchain::write_untyped_csharp_callers(db, function_name, git_sha, &mut buffer)
        .await?;

    Ok(String::from_utf8_lossy(&buffer).to_string())
}

/// Callers that reach the function through a function pointer, with the
/// evidence for each. A consumer that only reads the text still sees them;
/// one that parses it can tell them from direct callers by the section.
fn write_indirect_callers(
    indirect: &[semcode::IndirectCaller],
    buffer: &mut Vec<u8>,
) -> Result<()> {
    use semcode::{Evidence, IndirectCaller};

    if indirect.is_empty() {
        return Ok(());
    }

    let (confident, by_name_only): (Vec<_>, Vec<_>) =
        indirect.iter().partition(|caller| caller.is_confident());

    // A typed-member row is a direct call to a definition, not a call
    // through a function pointer: it stands under its own header, never
    // under the pointer one.
    let (typed, via_pointer): (Vec<&&IndirectCaller>, Vec<&&IndirectCaller>) =
        confident.iter().partition(|caller| {
            matches!(
                caller.evidence,
                Evidence::TypedMethod { .. } | Evidence::Override { .. }
            )
        });

    // A section with pointer rows is headed Indirect Callers; a section
    // with only direct calls keeps the neutral Callers heading.
    if !confident.is_empty() {
        if !typed.is_empty() && via_pointer.is_empty() {
            writeln!(buffer, "\n=== Callers ===")?;
        } else {
            writeln!(buffer, "\n=== Indirect Callers ===")?;
        }
    }

    if !via_pointer.is_empty() {
        writeln!(
            buffer,
            "{} call sites can reach it through a function pointer:",
            via_pointer.len()
        )?;

        for (i, caller) in via_pointer.iter().enumerate() {
            let where_from = if caller.caller_name.is_empty() {
                "(file scope)"
            } else {
                caller.caller_name.as_str()
            };
            writeln!(
                buffer,
                "  {}. {} at {}:{} [{}]",
                i + 1,
                where_from,
                caller.site_file,
                caller.site_line,
                caller.site_kind
            )?;

            match &caller.evidence {
                Evidence::StatedAtSite => {
                    writeln!(buffer, "     names it at the call site")?;
                }
                Evidence::Registered {
                    container_type,
                    registration_file,
                    registration_line,
                    registration_count,
                    ..
                } => {
                    writeln!(
                        buffer,
                        "     installed in {}::{} at {}:{} ({} place{})",
                        container_type,
                        caller.member,
                        registration_file,
                        registration_line,
                        registration_count,
                        if *registration_count == 1 { "" } else { "s" }
                    )?;
                }
                Evidence::TypedMethod { .. } | Evidence::Override { .. } => {
                    unreachable!("typed row partitioned out of the pointer section");
                }
            }
        }
    }

    let (handed_over, typed): (Vec<_>, Vec<_>) = typed
        .into_iter()
        .partition(|caller| semcode::callchain::is_handover(caller));
    semcode::callchain::write_csharp_handovers(&handed_over, buffer)?;

    if !typed.is_empty() {
        writeln!(buffer, "{} call sites call it directly:", typed.len())?;

        for (i, caller) in typed.iter().enumerate() {
            let where_from = if caller.caller_name.is_empty() {
                "(file scope)"
            } else {
                caller.caller_name.as_str()
            };
            writeln!(
                buffer,
                "  {}. {} at {}:{} [{}]",
                i + 1,
                where_from,
                caller.site_file,
                caller.site_line,
                caller.site_kind
            )?;

            match &caller.evidence {
                Evidence::TypedMethod {
                    owner,
                    definition_file,
                    definition_line,
                    definition_count,
                } => {
                    writeln!(
                        buffer,
                        "     defined in {}::{} at {}:{}, {} (receiver type matches)",
                        owner,
                        caller.member,
                        definition_file,
                        definition_line,
                        if *definition_count == 1 {
                            "1 definition".to_string()
                        } else {
                            format!("{definition_count} definitions")
                        }
                    )?;
                }
                Evidence::Override {
                    owner,
                    definition_file,
                    definition_line,
                    definition_count,
                    static_owner,
                } => {
                    writeln!(
                        buffer,
                        "     defined in {}::{} at {}:{}, {} (overrides {}::{})",
                        owner,
                        caller.member,
                        definition_file,
                        definition_line,
                        if *definition_count == 1 {
                            "1 definition".to_string()
                        } else {
                            format!("{definition_count} definitions")
                        },
                        static_owner,
                        caller.member,
                    )?;
                }
                Evidence::StatedAtSite | Evidence::Registered { .. } => {
                    unreachable!("pointer row partitioned out of the typed section");
                }
            }
        }
    }

    if !by_name_only.is_empty() {
        writeln!(
            buffer,
            "\nNote: {}",
            semcode::callchain::weak_dispatch_note(by_name_only.len(), true)
        )?;
    }

    Ok(())
}

async fn mcp_show_calls(
    db: &DatabaseManager,
    function_name: &str,
    git_sha: &str,
    pin: Context,
) -> Result<String> {
    let mut buffer = Vec::new();

    // Write the header message
    let asked = db.ask_function(function_name, git_sha, pin).await?;
    let function_name = asked.name.as_str();
    writeln!(buffer, "Finding all functions called by: {function_name}")?;

    // Find function or macro - both are stored in the functions table
    // Macros are distinguished by having an empty return_type
    match &asked.resolution {
        Resolution::Chosen(chosen) => {
            semcode::callchain::write_subject(&asked, chosen, Surface::Mcp, &mut buffer)?;
            let entity = &chosen.function;
            let is_macro = semcode::is_macro_row(entity);
            let entity_type = if is_macro { "Macro" } else { "Function" };

            // What this definition calls is answered within its own build and
            // translation unit.
            let subject_context = Context::In(domain_of(&entity.file_path));
            let root_arms = db.get_definition_arms(entity, git_sha).await?;
            let call_edges = semcode::callchain::callees_from_arms(&root_arms);

            // A call through a typed receiver reaches a definition no
            // direct edge names. Fetch those rows before deciding the
            // direct section is the whole answer.
            let dispatched = db
                .resolve_dispatches_in(&[function_name.to_string()], git_sha)
                .await
                .unwrap_or_default();
            let typed: Vec<_> = dispatched
                .get(function_name)
                .map(|sites| {
                    sites
                        .iter()
                        .filter(|site| site.typed_method && asked.holds(&site.file_path, site.line))
                        .collect()
                })
                .unwrap_or_default();
            // Handed functions count as callees: resolve them before the
            // info line below, which is only true when every list,
            // including this one, comes back empty. Only the macro
            // meaning of the name resolves here: a function sharing the
            // spelling keeps its own answer. The handover walks the
            // requested scope where pinned, so its roots, sites, and
            // proofs all answer about one build; unscoped it walks the
            // picked definition's build, like the direct list above.
            let handover_pin = match pin {
                Context::Any => subject_context,
                pinned => pinned,
            };
            let handover_shown = if is_macro {
                semcode::callchain::write_macro_handover(
                    db,
                    git_sha,
                    function_name,
                    handover_pin,
                    &mut buffer,
                    false,
                )
                .await?
            } else {
                false
            };
            if call_edges.is_empty() && typed.is_empty() && !handover_shown {
                writeln!(
                    buffer,
                    "Info: {entity_type} '{function_name}' doesn't call any other functions{}",
                    scope_suffix(subject_context)
                )?;
            } else if call_edges.len() > 1000 {
                // Just show count when there are too many
                writeln!(
                    buffer,
                    "{entity_type} '{}' calls {} functions{} (too many to display)",
                    function_name,
                    call_edges.len(),
                    scope_suffix(subject_context)
                )?;
            } else if !call_edges.is_empty() {
                writeln!(buffer, "\n=== Direct Calls ===")?;
                writeln!(
                    buffer,
                    "{entity_type} '{}' directly calls {} functions{}:",
                    function_name,
                    call_edges.len(),
                    scope_suffix(subject_context)
                )?;

                let mut cache = semcode::ForwardResolutionCache::new();
                for (i, edge) in call_edges.iter().enumerate() {
                    let callee = edge.callee();
                    writeln!(buffer, "  {}. {}", i + 1, callee)?;

                    semcode::callchain::write_callee_details_for_arms(
                        db,
                        edge,
                        entity,
                        &root_arms,
                        pin,
                        git_sha,
                        &mut cache,
                        false,
                        false,
                        &mut buffer,
                    )
                    .await?;
                }
            }

            // Those rows list under their own section. Installed targets
            // stay with the chain's section.
            if !typed.is_empty() {
                writeln!(buffer, "\n=== Dispatches ===")?;
                for site in typed {
                    writeln!(
                        buffer,
                        "{} {}{}->{} ({}:{})",
                        function_name,
                        if site.handed_over { "hands over " } else { "" },
                        site.receiver_expr,
                        site.member,
                        site.file_path,
                        site.line
                    )?;
                    for target in site.targets.iter().take(3) {
                        writeln!(buffer, "   └─ {target}")?;
                    }
                    if site.targets.len() > 3 {
                        writeln!(
                            buffer,
                            "   └─ {} more of {} defined as {}::{}, see find_function",
                            site.targets.len() - 3,
                            site.targets.len(),
                            site.container_type,
                            site.member
                        )?;
                    }
                }
            }
            semcode::callchain::write_unplaced_csharp_calls(db, &asked, git_sha, &mut buffer)
                .await?;
        }
        Resolution::NoneAdmitted { candidates } => {
            writeln!(
                buffer,
                "Error: '{function_name}' has {}",
                semcode::callchain::asked_elsewhere_note(&asked, candidates, pin)
            )?;
        }
        Resolution::NotFound => {
            writeln!(
                buffer,
                "Error: Function or macro '{function_name}' not found in database{}",
                absence_suffix(db, git_sha).await
            )?;
        }
    }

    Ok(String::from_utf8_lossy(&buffer).to_string())
}

async fn mcp_show_commit_metadata(
    db: &DatabaseManager,
    git_ref: &str,
    params: &CommitFilterParams<'_>,
) -> Result<String> {
    use std::io::Write;

    let mut buffer = Vec::new();

    // Step 1: Resolve git reference to full SHA using gitoxide
    let resolved_sha = match gix::discover(params.git_repo_path) {
        Ok(repo) => match git::resolve_to_commit(&repo, git_ref) {
            Ok(commit) => commit.id().to_string(),
            Err(e) => {
                writeln!(
                    buffer,
                    "Error: Failed to resolve git reference '{}': {}",
                    git_ref, e
                )?;
                writeln!(
                    buffer,
                    "Hint: Make sure the reference exists in the repository"
                )?;
                return Ok(String::from_utf8_lossy(&buffer).to_string());
            }
        },
        Err(e) => {
            writeln!(buffer, "Error: Not in a git repository: {}", e)?;
            return Ok(String::from_utf8_lossy(&buffer).to_string());
        }
    };

    writeln!(buffer, "Resolved '{}' to commit: {}", git_ref, resolved_sha)?;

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
            writeln!(
                buffer,
                "⚠️ Warning: Commit {} not found in index - reading from git",
                resolved_sha
            )?;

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
                    writeln!(buffer, "Error: Failed to read commit from git: {}", e)?;
                    return Ok(String::from_utf8_lossy(&buffer).to_string());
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
                writeln!(
                    buffer,
                    "Info: Commit {} is not reachable from {}",
                    resolved_sha, reachable_from
                )?;
                return Ok(String::from_utf8_lossy(&buffer).to_string());
            }
            Err(e) => {
                writeln!(buffer, "Error: Failed to check reachability: {}", e)?;
                return Ok(String::from_utf8_lossy(&buffer).to_string());
            }
        }
    }

    // Step 2c: Apply author filters if provided (ANY must match - OR logic)
    if !params.author_patterns.is_empty() {
        let mut author_regexes = Vec::new();
        for pattern in params.author_patterns {
            match regex::RegexBuilder::new(pattern)
                .case_insensitive(true)
                .build()
            {
                Ok(re) => author_regexes.push(re),
                Err(e) => {
                    writeln!(
                        buffer,
                        "Error: Invalid author regex pattern '{}': {}",
                        pattern, e
                    )?;
                    return Ok(String::from_utf8_lossy(&buffer).to_string());
                }
            }
        }

        // Check if ANY author pattern matches
        let matches_any = author_regexes.iter().any(|re| re.is_match(&commit_author));
        if !matches_any {
            writeln!(
                buffer,
                "Info: Commit {} does not match any of {} author pattern(s): {}",
                resolved_sha,
                params.author_patterns.len(),
                params.author_patterns.join(", ")
            )?;
            return Ok(String::from_utf8_lossy(&buffer).to_string());
        }
    }

    // Step 2d: Apply subject filters if provided (ANY must match - OR logic)
    if !params.subject_patterns.is_empty() {
        let mut subject_regexes = Vec::new();
        for pattern in params.subject_patterns {
            match regex::RegexBuilder::new(pattern)
                .case_insensitive(true)
                .build()
            {
                Ok(re) => subject_regexes.push(re),
                Err(e) => {
                    writeln!(
                        buffer,
                        "Error: Invalid subject regex pattern '{}': {}",
                        pattern, e
                    )?;
                    return Ok(String::from_utf8_lossy(&buffer).to_string());
                }
            }
        }

        // Check if ANY subject pattern matches
        let matches_any = subject_regexes
            .iter()
            .any(|re| re.is_match(&commit_subject));
        if !matches_any {
            writeln!(
                buffer,
                "Info: Commit {} does not match any of {} subject pattern(s): {}",
                resolved_sha,
                params.subject_patterns.len(),
                params.subject_patterns.join(", ")
            )?;
            return Ok(String::from_utf8_lossy(&buffer).to_string());
        }
    }

    // Step 3: Apply regex filters if provided (ALL must match)
    if !params.regex_patterns.is_empty() {
        // Compile all regex patterns (case-insensitive)
        let mut regexes = Vec::new();
        for pattern in params.regex_patterns {
            match regex::RegexBuilder::new(pattern)
                .case_insensitive(true)
                .build()
            {
                Ok(re) => regexes.push(re),
                Err(e) => {
                    writeln!(buffer, "Error: Invalid regex pattern '{}': {}", pattern, e)?;
                    return Ok(String::from_utf8_lossy(&buffer).to_string());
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
            writeln!(
                buffer,
                "Info: Commit {} does not match {} regex pattern(s): {}",
                resolved_sha,
                failed_patterns.len(),
                failed_patterns.join(", ")
            )?;
            return Ok(String::from_utf8_lossy(&buffer).to_string());
        }
    }

    // Step 3b: Apply symbol filters if provided (ALL must match)
    if !params.symbol_patterns.is_empty() {
        // Compile all symbol regex patterns (case-insensitive)
        let mut symbol_regexes = Vec::new();
        for pattern in params.symbol_patterns {
            match regex::RegexBuilder::new(pattern)
                .case_insensitive(true)
                .build()
            {
                Ok(re) => symbol_regexes.push(re),
                Err(e) => {
                    writeln!(
                        buffer,
                        "Error: Invalid symbol regex pattern '{}': {}",
                        pattern, e
                    )?;
                    return Ok(String::from_utf8_lossy(&buffer).to_string());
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
            writeln!(
                buffer,
                "Info: Commit {} does not match {} symbol pattern(s): {}",
                resolved_sha,
                failed_symbol_patterns.len(),
                failed_symbol_patterns.join(", ")
            )?;
            return Ok(String::from_utf8_lossy(&buffer).to_string());
        }
    }

    // Step 3c: Apply path filters if provided (ANY must match - OR logic)
    if !params.path_patterns.is_empty() {
        // Compile all path regex patterns (case-insensitive)
        let mut path_regexes = Vec::new();
        for pattern in params.path_patterns {
            match regex::RegexBuilder::new(pattern)
                .case_insensitive(true)
                .build()
            {
                Ok(re) => path_regexes.push(re),
                Err(e) => {
                    writeln!(
                        buffer,
                        "Error: Invalid path regex pattern '{}': {}",
                        pattern, e
                    )?;
                    return Ok(String::from_utf8_lossy(&buffer).to_string());
                }
            }
        }

        // Check if commit files match ANY path pattern
        let matches_any_pattern = path_regexes
            .iter()
            .any(|re| commit_files.iter().any(|file| re.is_match(file)));

        if !matches_any_pattern {
            writeln!(
                buffer,
                "Info: Commit {} does not match any of {} path pattern(s): {}",
                resolved_sha,
                params.path_patterns.len(),
                params.path_patterns.join(", ")
            )?;
            return Ok(String::from_utf8_lossy(&buffer).to_string());
        }
    }

    // Step 4: Display commit metadata
    if !is_indexed {
        writeln!(buffer, "\n⚠️  COMMIT NOT INDEXED - SHOWING GIT DATA")?;
    }
    writeln!(buffer, "\n=== Git Commit Metadata ===")?;
    writeln!(buffer, "Commit: {}", commit_sha)?;
    writeln!(buffer, "Author: {}", commit_author)?;
    writeln!(buffer, "Subject: {}", commit_subject)?;

    // Show parent commits if any
    if !commit_parent_sha.is_empty() {
        writeln!(buffer, "\nParents:")?;
        for parent in &commit_parent_sha {
            writeln!(buffer, "  {}", parent)?;
        }
    }

    // Show tags if any
    if !commit_tags.is_empty() {
        writeln!(buffer, "\nTags:")?;
        for (tag_name, tag_values) in &commit_tags {
            for value in tag_values {
                writeln!(buffer, "  {}: {}", tag_name, value)?;
            }
        }
    }

    // Show symbols if any
    if !commit_symbols.is_empty() {
        writeln!(
            buffer,
            "\nModified Symbols: ({} symbols)",
            commit_symbols.len()
        )?;
        let mut sorted_symbols = commit_symbols.clone();
        sorted_symbols.sort();
        for symbol in &sorted_symbols {
            writeln!(buffer, "  {}", symbol)?;
        }
    }

    // Show full message
    if !commit_message.is_empty() && commit_message != commit_subject {
        writeln!(buffer, "\nMessage:")?;
        writeln!(buffer, "{}", "─".repeat(60))?;
        writeln!(buffer, "{}", commit_message)?;
        writeln!(buffer, "{}", "─".repeat(60))?;
    }

    // Show diff if verbose flag is set
    if params.verbose {
        if !commit_diff.is_empty() {
            writeln!(buffer, "\nDiff:")?;
            writeln!(buffer, "{}", "─".repeat(80))?;
            writeln!(buffer, "{}", commit_diff)?;
            writeln!(buffer, "{}", "─".repeat(80))?;
        } else {
            writeln!(buffer, "\nInfo: No diff available for this commit")?;
        }
    }

    Ok(String::from_utf8_lossy(&buffer).to_string())
}

async fn mcp_show_commit_range(
    db: &DatabaseManager,
    range: &str,
    params: &CommitFilterParams<'_>,
) -> Result<String> {
    use std::io::Write;

    let mut buffer = Vec::new();

    // Step 1: Resolve git range using gitoxide
    let range_commits = match gix::discover(params.git_repo_path) {
        Ok(repo) => {
            // Parse the range (FROM..TO)
            let range_parts: Vec<&str> = range.split("..").collect();
            if range_parts.len() != 2 {
                writeln!(
                    buffer,
                    "Error: Invalid git range format: '{}'. Expected format: FROM..TO (e.g., HEAD~10..HEAD)",
                    range
                )?;
                return Ok(String::from_utf8_lossy(&buffer).to_string());
            }

            let from_ref = range_parts[0];
            let to_ref = range_parts[1];

            // Resolve both references
            let from_commit = match git::resolve_to_commit(&repo, from_ref) {
                Ok(c) => c,
                Err(e) => {
                    writeln!(
                        buffer,
                        "Error: Failed to resolve git reference '{}': {}",
                        from_ref, e
                    )?;
                    return Ok(String::from_utf8_lossy(&buffer).to_string());
                }
            };

            let to_commit = match git::resolve_to_commit(&repo, to_ref) {
                Ok(c) => c,
                Err(e) => {
                    writeln!(
                        buffer,
                        "Error: Failed to resolve git reference '{}': {}",
                        to_ref, e
                    )?;
                    return Ok(String::from_utf8_lossy(&buffer).to_string());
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
                    // Higher limit when regex filtering is active, since results will be filtered down
                    let max_commits = if !params.regex_patterns.is_empty() {
                        100_000 // Allow larger ranges when filtering
                    } else {
                        10_000 // Standard safety limit
                    };

                    for commit_result in walk {
                        match commit_result {
                            Ok(commit_info) => {
                                if commits.len() >= max_commits {
                                    writeln!(
                                        buffer,
                                        "Error: Git range {} is too large (>{} commits)",
                                        range, max_commits
                                    )?;
                                    if params.regex_patterns.is_empty() {
                                        writeln!(
                                            buffer,
                                            "Hint: Try using params.regex_patterns to filter results, or use a smaller range"
                                        )?;
                                    } else {
                                        writeln!(
                                            buffer,
                                            "Hint: Try using a smaller range or more specific regex patterns"
                                        )?;
                                    }
                                    return Ok(String::from_utf8_lossy(&buffer).to_string());
                                }

                                let commit_id = commit_info.id().to_string();
                                commits.push(commit_id);
                            }
                            Err(e) => {
                                writeln!(buffer, "Warning: Error walking commits: {}", e)?;
                                break;
                            }
                        }
                    }

                    commits
                }
                Err(e) => {
                    writeln!(buffer, "Error: Failed to walk git history: {}", e)?;
                    return Ok(String::from_utf8_lossy(&buffer).to_string());
                }
            }
        }
        Err(e) => {
            writeln!(buffer, "Error: Not in a git repository: {}", e)?;
            return Ok(String::from_utf8_lossy(&buffer).to_string());
        }
    };

    if range_commits.is_empty() {
        writeln!(buffer, "Info: No commits found in range {}", range)?;
        return Ok(String::from_utf8_lossy(&buffer).to_string());
    }

    // Step 2a: Compile author filters if provided (ANY must match - OR logic)
    let mut author_filters = Vec::new();
    if !params.author_patterns.is_empty() {
        for pattern in params.author_patterns {
            match regex::RegexBuilder::new(pattern)
                .case_insensitive(true)
                .build()
            {
                Ok(re) => author_filters.push(re),
                Err(e) => {
                    writeln!(
                        buffer,
                        "Error: Invalid author regex pattern '{}': {}",
                        pattern, e
                    )?;
                    return Ok(String::from_utf8_lossy(&buffer).to_string());
                }
            }
        }
    }

    // Step 2b: Compile subject filters if provided (ANY must match - OR logic)
    let mut subject_filters = Vec::new();
    if !params.subject_patterns.is_empty() {
        for pattern in params.subject_patterns {
            match regex::RegexBuilder::new(pattern)
                .case_insensitive(true)
                .build()
            {
                Ok(re) => subject_filters.push(re),
                Err(e) => {
                    writeln!(
                        buffer,
                        "Error: Invalid subject regex pattern '{}': {}",
                        pattern, e
                    )?;
                    return Ok(String::from_utf8_lossy(&buffer).to_string());
                }
            }
        }
    }

    // Step 2: Compile regex filters if provided (ALL must match)
    let mut regex_filters = Vec::new();
    if !params.regex_patterns.is_empty() {
        for pattern in params.regex_patterns {
            match regex::RegexBuilder::new(pattern)
                .case_insensitive(true)
                .build()
            {
                Ok(re) => regex_filters.push(re),
                Err(e) => {
                    writeln!(buffer, "Error: Invalid regex pattern '{}': {}", pattern, e)?;
                    return Ok(String::from_utf8_lossy(&buffer).to_string());
                }
            }
        }
    }

    // Step 2b: Compile symbol filters if provided (ALL must match)
    let mut symbol_filters = Vec::new();
    if !params.symbol_patterns.is_empty() {
        for pattern in params.symbol_patterns {
            match regex::RegexBuilder::new(pattern)
                .case_insensitive(true)
                .build()
            {
                Ok(re) => symbol_filters.push(re),
                Err(e) => {
                    writeln!(
                        buffer,
                        "Error: Invalid symbol regex pattern '{}': {}",
                        pattern, e
                    )?;
                    return Ok(String::from_utf8_lossy(&buffer).to_string());
                }
            }
        }
    }

    // Step 2c: Compile path filters if provided (ANY must match - OR logic)
    let mut path_filters = Vec::new();
    if !params.path_patterns.is_empty() {
        for pattern in params.path_patterns {
            match regex::RegexBuilder::new(pattern)
                .case_insensitive(true)
                .build()
            {
                Ok(re) => path_filters.push(re),
                Err(e) => {
                    writeln!(
                        buffer,
                        "Error: Invalid path regex pattern '{}': {}",
                        pattern, e
                    )?;
                    return Ok(String::from_utf8_lossy(&buffer).to_string());
                }
            }
        }
    }

    writeln!(
        buffer,
        "\nGit Range: Found {} commit(s) in range {}:",
        range_commits.len(),
        range
    )?;
    writeln!(buffer, "{}", "=".repeat(80))?;

    // Step 3: Process commits in chunks of 256 with database-level filtering
    const CHUNK_SIZE: usize = 256;
    // Upper bound on commits read from git when they are not indexed
    const MAX_GIT_FALLBACK_COMMITS: usize = 1_000;

    // Collect all filtered commits from all chunks first
    let mut all_filtered_commits = Vec::new();
    let mut git_fallback_count = 0usize;
    let mut git_fallback_skipped = 0usize;
    for chunk_start in (0..range_commits.len()).step_by(CHUNK_SIZE) {
        let chunk_end = (chunk_start + CHUNK_SIZE).min(range_commits.len());
        let chunk = &range_commits[chunk_start..chunk_end];

        // Fetch this chunk unfiltered so commits missing from the index can
        // be told apart from commits the filters reject; the regex and symbol
        // filters are applied below.
        let mut chunk_results = db.query_commits_chunk_filtered(chunk, &[], &[]).await?;

        // Read commits missing from the index from git, up to a bound, as
        // the single-commit path does.
        let indexed: std::collections::HashSet<&str> =
            chunk_results.iter().map(|c| c.git_sha.as_str()).collect();
        let missing: Vec<String> = chunk
            .iter()
            .filter(|sha| !indexed.contains(sha.as_str()))
            .cloned()
            .collect();
        for sha in missing {
            if git_fallback_count >= MAX_GIT_FALLBACK_COMMITS {
                git_fallback_skipped += 1;
                continue;
            }
            match git::get_commit_info_from_git(params.git_repo_path, &sha) {
                Ok(c) => {
                    git_fallback_count += 1;
                    chunk_results.push(semcode::GitCommitInfo {
                        git_sha: c.git_sha,
                        parent_sha: c.parent_sha,
                        author: c.author,
                        subject: c.subject,
                        message: c.message,
                        tags: std::collections::HashMap::new(),
                        diff: c.diff,
                        symbols: c.symbols,
                        files: c.files,
                    });
                }
                Err(e) => {
                    writeln!(
                        buffer,
                        "Warning: Failed to read commit {} from git: {}",
                        sha, e
                    )?;
                }
            }
        }

        for commit in chunk_results {
            // Apply regex filters (ALL must match, in message OR diff)
            if !regex_filters
                .iter()
                .all(|re| re.is_match(&commit.message) || re.is_match(&commit.diff))
            {
                continue;
            }

            // Apply symbol filters (ALL must match)
            if !symbol_filters
                .iter()
                .all(|re| commit.symbols.iter().any(|symbol| re.is_match(symbol)))
            {
                continue;
            }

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

    if git_fallback_count > 0 {
        writeln!(
            buffer,
            "⚠️ Warning: {} commit(s) not found in index - read from git",
            git_fallback_count
        )?;
    }
    if git_fallback_skipped > 0 {
        writeln!(
            buffer,
            "⚠️ Warning: {} more commit(s) not found in index were skipped (git fallback is limited to {} commits)",
            git_fallback_skipped, MAX_GIT_FALLBACK_COMMITS
        )?;
        writeln!(
            buffer,
            "Hint: Run 'semcode-index --git {}' to index this range",
            range
        )?;
    }

    // Step 4: Build reachable commits set if needed (for > 10 filtered commits)
    let reachable_set = if let Some(reachable_from) = params.reachable_sha {
        if all_filtered_commits.len() > 10 {
            match git::get_reachable_commits(params.git_repo_path, reachable_from) {
                Ok(set) => Some(set),
                Err(e) => {
                    writeln!(
                        buffer,
                        "Warning: Failed to build reachable commits set: {}. Using individual checks",
                        e
                    )?;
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
                        writeln!(
                            buffer,
                            "Warning: Failed to check reachability for commit {}: {}",
                            commit.git_sha, e
                        )?;
                        false
                    }
                }
            };

            if !is_reachable {
                continue;
            }
        }

        matched_count += 1;
        displayed_count += 1;

        if params.verbose {
            // Verbose mode: show full details for each commit
            writeln!(buffer, "\n{}", "─".repeat(80))?;
            writeln!(buffer, "{}. Commit: {}", displayed_count, commit.git_sha)?;
            writeln!(buffer, "   Author: {}", commit.author)?;
            writeln!(buffer, "   Subject: {}", commit.subject)?;

            // Show modified symbols if any (limited to first 5)
            if !commit.symbols.is_empty() {
                let symbol_count = commit.symbols.len();
                let display_symbols: Vec<_> = commit.symbols.iter().take(5).collect();
                writeln!(buffer, "   Modified Symbols: ({})", symbol_count)?;
                for symbol in display_symbols {
                    writeln!(buffer, "     {}", symbol)?;
                }
                if symbol_count > 5 {
                    writeln!(buffer, "     ... and {} more", symbol_count - 5)?;
                }
            }

            // Show full message
            if !commit.message.is_empty() && commit.message != commit.subject {
                writeln!(buffer, "\n   Message:")?;
                for line in commit.message.lines() {
                    writeln!(buffer, "   {}", line)?;
                }
            }

            // Show diff if params.verbose
            if !commit.diff.is_empty() {
                writeln!(buffer, "\n   Diff:")?;
                writeln!(buffer, "   {}", "─".repeat(76))?;
                for line in commit.diff.lines() {
                    writeln!(buffer, "   {}", line)?;
                }
                writeln!(buffer, "   {}", "─".repeat(76))?;
            }
        } else {
            // Default mode: show compact summary
            writeln!(
                buffer,
                "{}. {} {} - {}",
                displayed_count,
                &commit.git_sha[..12],
                commit.author,
                commit.subject
            )?;
        }
    }

    writeln!(buffer, "\n{}", "=".repeat(80))?;

    // Show summary with filtering info
    if !params.regex_patterns.is_empty()
        || !params.symbol_patterns.is_empty()
        || !params.path_patterns.is_empty()
    {
        writeln!(buffer, "Summary:")?;
        writeln!(buffer, "  Total commits in range: {}", range_commits.len())?;
        writeln!(buffer, "  Matched by filters: {}", matched_count)?;
        writeln!(buffer, "  Displayed: {}", displayed_count)?;

        if displayed_count == 0 {
            if !params.regex_patterns.is_empty() && !params.symbol_patterns.is_empty() {
                writeln!(
                    buffer,
                    "\nInfo: No commits matched ALL {} regex pattern(s) and {} symbol pattern(s)",
                    params.regex_patterns.len(),
                    params.symbol_patterns.len()
                )?;
            } else if !params.regex_patterns.is_empty() {
                writeln!(
                    buffer,
                    "\nInfo: No commits matched ALL {} regex pattern(s): {}",
                    params.regex_patterns.len(),
                    params.regex_patterns.join(", ")
                )?;
            } else if !params.symbol_patterns.is_empty() {
                writeln!(
                    buffer,
                    "\nInfo: No commits matched ALL {} symbol pattern(s): {}",
                    params.symbol_patterns.len(),
                    params.symbol_patterns.join(", ")
                )?;
            } else if !params.path_patterns.is_empty() {
                writeln!(
                    buffer,
                    "\nInfo: No commits matched ANY of {} path pattern(s): {}",
                    params.path_patterns.len(),
                    params.path_patterns.join(", ")
                )?;
            }
        }
    } else {
        writeln!(buffer, "Summary: Total: {} commits", displayed_count)?;
    }

    Ok(String::from_utf8_lossy(&buffer).to_string())
}

async fn mcp_show_all_commits(
    db: &DatabaseManager,
    params: &CommitFilterParams<'_>,
) -> Result<String> {
    use std::io::Write;

    let mut buffer = Vec::new();

    // Step 1: Get all commits from database
    let all_commits = db.get_all_git_commits().await?;

    if all_commits.is_empty() {
        writeln!(buffer, "Info: No commits found in database")?;
        return Ok(String::from_utf8_lossy(&buffer).to_string());
    }

    // Step 2a: Compile author filters if provided (ANY must match - OR logic)
    let mut author_filters = Vec::new();
    if !params.author_patterns.is_empty() {
        for pattern in params.author_patterns {
            match regex::RegexBuilder::new(pattern)
                .case_insensitive(true)
                .build()
            {
                Ok(re) => author_filters.push(re),
                Err(e) => {
                    writeln!(
                        buffer,
                        "Error: Invalid author regex pattern '{}': {}",
                        pattern, e
                    )?;
                    return Ok(String::from_utf8_lossy(&buffer).to_string());
                }
            }
        }
    }

    // Step 2b: Compile subject filters if provided (ANY must match - OR logic)
    let mut subject_filters = Vec::new();
    if !params.subject_patterns.is_empty() {
        for pattern in params.subject_patterns {
            match regex::RegexBuilder::new(pattern)
                .case_insensitive(true)
                .build()
            {
                Ok(re) => subject_filters.push(re),
                Err(e) => {
                    writeln!(
                        buffer,
                        "Error: Invalid subject regex pattern '{}': {}",
                        pattern, e
                    )?;
                    return Ok(String::from_utf8_lossy(&buffer).to_string());
                }
            }
        }
    }

    // Step 2: Compile regex filters if provided (ALL must match)
    let mut regex_filters = Vec::new();
    if !params.regex_patterns.is_empty() {
        for pattern in params.regex_patterns {
            match regex::RegexBuilder::new(pattern)
                .case_insensitive(true)
                .build()
            {
                Ok(re) => regex_filters.push(re),
                Err(e) => {
                    writeln!(buffer, "Error: Invalid regex pattern '{}': {}", pattern, e)?;
                    return Ok(String::from_utf8_lossy(&buffer).to_string());
                }
            }
        }
    }

    // Step 2b: Compile symbol filters if provided (ALL must match)
    let mut symbol_filters = Vec::new();
    if !params.symbol_patterns.is_empty() {
        for pattern in params.symbol_patterns {
            match regex::RegexBuilder::new(pattern)
                .case_insensitive(true)
                .build()
            {
                Ok(re) => symbol_filters.push(re),
                Err(e) => {
                    writeln!(
                        buffer,
                        "Error: Invalid symbol regex pattern '{}': {}",
                        pattern, e
                    )?;
                    return Ok(String::from_utf8_lossy(&buffer).to_string());
                }
            }
        }
    }

    // Step 2c: Compile path filters if provided (ANY must match - OR logic)
    let mut path_filters = Vec::new();
    if !params.path_patterns.is_empty() {
        for pattern in params.path_patterns {
            match regex::RegexBuilder::new(pattern)
                .case_insensitive(true)
                .build()
            {
                Ok(re) => path_filters.push(re),
                Err(e) => {
                    writeln!(
                        buffer,
                        "Error: Invalid path regex pattern '{}': {}",
                        pattern, e
                    )?;
                    return Ok(String::from_utf8_lossy(&buffer).to_string());
                }
            }
        }
    }

    writeln!(
        buffer,
        "\nAll Commits: Found {} commit(s) in database:",
        all_commits.len()
    )?;
    writeln!(buffer, "{}", "=".repeat(80))?;

    // Step 3: Apply author/subject/regex/symbol/path filters first
    let filtered_commits: Vec<_> = all_commits
        .iter()
        .filter(|commit| {
            // Apply author filters if provided (ANY must match - OR logic)
            if !author_filters.is_empty() {
                let matches_any = author_filters.iter().any(|re| re.is_match(&commit.author));
                if !matches_any {
                    return false;
                }
            }

            // Apply subject filters if provided (ANY must match - OR logic)
            if !subject_filters.is_empty() {
                let matches_any = subject_filters
                    .iter()
                    .any(|re| re.is_match(&commit.subject));
                if !matches_any {
                    return false;
                }
            }

            // Apply regex filters if provided (ALL must match)
            if !regex_filters.is_empty() {
                let combined = format!("{}\n\n{}", commit.message, commit.diff);
                let mut match_all = true;
                for re in &regex_filters {
                    if !re.is_match(&combined) {
                        match_all = false;
                        break;
                    }
                }
                if !match_all {
                    return false;
                }
            }

            // Apply symbol filters if provided (ALL must match)
            if !symbol_filters.is_empty() {
                let mut match_all = true;
                for re in &symbol_filters {
                    // Check if ANY symbol matches this pattern
                    let matches_any = commit.symbols.iter().any(|symbol| re.is_match(symbol));
                    if !matches_any {
                        match_all = false;
                        break;
                    }
                }
                if !match_all {
                    return false;
                }
            }

            // Apply path filters if provided (ANY must match - OR logic)
            if !path_filters.is_empty() {
                let matches_any_pattern = path_filters
                    .iter()
                    .any(|re| commit.files.iter().any(|file| re.is_match(file)));
                if !matches_any_pattern {
                    return false;
                }
            }

            true
        })
        .collect();

    // Step 4: Build reachable commits set if needed (for > 10 filtered commits)
    let reachable_set = if let Some(reachable_from) = params.reachable_sha {
        if filtered_commits.len() > 10 {
            match git::get_reachable_commits(params.git_repo_path, reachable_from) {
                Ok(set) => Some(set),
                Err(e) => {
                    writeln!(
                        buffer,
                        "Warning: Failed to build reachable commits set: {}. Using individual checks",
                        e
                    )?;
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
                        writeln!(
                            buffer,
                            "Warning: Failed to check reachability for commit {}: {}",
                            commit.git_sha, e
                        )?;
                        false
                    }
                }
            };

            if !is_reachable {
                continue;
            }
        }

        matched_count += 1;
        displayed_count += 1;

        if params.verbose {
            // Verbose mode: show full details for each commit
            writeln!(buffer, "\n{}", "─".repeat(80))?;
            writeln!(buffer, "{}. Commit: {}", displayed_count, commit.git_sha)?;
            writeln!(buffer, "   Author: {}", commit.author)?;
            writeln!(buffer, "   Subject: {}", commit.subject)?;

            // Show modified symbols if any (limited to first 5)
            if !commit.symbols.is_empty() {
                let symbol_count = commit.symbols.len();
                let display_symbols: Vec<_> = commit.symbols.iter().take(5).collect();
                writeln!(buffer, "   Modified Symbols: ({})", symbol_count)?;
                for symbol in display_symbols {
                    writeln!(buffer, "     {}", symbol)?;
                }
                if symbol_count > 5 {
                    writeln!(buffer, "     ... and {} more", symbol_count - 5)?;
                }
            }

            // Show full message
            if !commit.message.is_empty() && commit.message != commit.subject {
                writeln!(buffer, "\n   Message:")?;
                for line in commit.message.lines() {
                    writeln!(buffer, "   {}", line)?;
                }
            }

            // Show diff if params.verbose
            if !commit.diff.is_empty() {
                writeln!(buffer, "\n   Diff:")?;
                writeln!(buffer, "   {}", "─".repeat(76))?;
                for line in commit.diff.lines() {
                    writeln!(buffer, "   {}", line)?;
                }
                writeln!(buffer, "   {}", "─".repeat(76))?;
            }
        } else {
            // Default mode: show compact summary
            writeln!(
                buffer,
                "{}. {} {} - {}",
                displayed_count,
                &commit.git_sha[..12],
                commit.author,
                commit.subject
            )?;
        }
    }

    writeln!(buffer, "\n{}", "=".repeat(80))?;

    // Step 4: Show summary with filtering info
    if !params.regex_patterns.is_empty()
        || !params.symbol_patterns.is_empty()
        || !params.path_patterns.is_empty()
    {
        writeln!(buffer, "Summary:")?;
        writeln!(buffer, "  Total commits in database: {}", all_commits.len())?;
        writeln!(buffer, "  Matched by filters: {}", matched_count)?;
        writeln!(buffer, "  Displayed: {}", displayed_count)?;

        if displayed_count == 0 {
            if !params.regex_patterns.is_empty() && !params.symbol_patterns.is_empty() {
                writeln!(
                    buffer,
                    "\nInfo: No commits matched ALL {} regex pattern(s) and {} symbol pattern(s)",
                    params.regex_patterns.len(),
                    params.symbol_patterns.len()
                )?;
            } else if !params.regex_patterns.is_empty() {
                writeln!(
                    buffer,
                    "\nInfo: No commits matched ALL {} regex pattern(s): {}",
                    params.regex_patterns.len(),
                    params.regex_patterns.join(", ")
                )?;
            } else if !params.symbol_patterns.is_empty() {
                writeln!(
                    buffer,
                    "\nInfo: No commits matched ALL {} symbol pattern(s): {}",
                    params.symbol_patterns.len(),
                    params.symbol_patterns.join(", ")
                )?;
            } else if !params.path_patterns.is_empty() {
                writeln!(
                    buffer,
                    "\nInfo: No commits matched ANY of {} path pattern(s): {}",
                    params.path_patterns.len(),
                    params.path_patterns.join(", ")
                )?;
            }
        }
    } else {
        writeln!(buffer, "Summary: Total: {} commits", displayed_count)?;
    }

    Ok(String::from_utf8_lossy(&buffer).to_string())
}

/// Hop three of the MCP reverse display: macro edges recurse with the
/// extended via chain, function edges show ordinary callers carrying the
/// chain they arrived on. Present at `--up=3`, absent at `--up=2`.
#[allow(clippy::too_many_arguments)]
async fn mcp_third_level(
    db: &DatabaseManager,
    git_sha: &str,
    second_name: &str,
    via_chain: &[String],
    chain_context: Context,
    calls_limit: usize,
    buffer: &mut Vec<u8>,
    snapshot: &semcode::ViaSnapshot,
) {
    use std::io::Write;
    if let Ok((is_macro, edges)) =
        semcode::callchain::caller_level_edges(db, snapshot, second_name, via_chain, chain_context)
            .await
    {
        if is_macro {
            for edge in edges.iter().take(3) {
                let _ = writeln!(buffer, "        └─ {}{}", edge.name, edge.via_suffix());
            }
            if edges.len() > 3 {
                let _ = writeln!(buffer, "        └─ ... and {} more", edges.len() - 3);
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
            let _ = writeln!(buffer, "        └─ {name}{via}");
        }
        if shown.len() > 3 {
            let _ = writeln!(buffer, "        └─ ... and {} more", shown.len() - 3);
        }
    }
}

async fn mcp_show_callchain_with_limits(
    db: &DatabaseManager,
    function_name: &str,
    git_sha: &str,
    up_levels: usize,
    down_levels: usize,
    calls_limit: usize,
    pin: Context,
) -> Result<String> {
    use std::io::Write;

    // Use a buffer to capture the output - this will match the query tool's efficient implementation
    let mut buffer = Vec::new();

    let asked = db.ask_function(function_name, git_sha, pin).await?;
    let function_name = asked.name.as_str();

    // Write header to match query tool output format
    writeln!(buffer, "Building call chain for: {function_name}")?;
    writeln!(buffer, "Git SHA: {git_sha}")?;
    writeln!(
        buffer,
        "Configuration: up_levels={up_levels}, down_levels={down_levels}, calls_limit={calls_limit}\n"
    )?;

    // Try to call the efficient method and capture its output
    // Since the efficient method writes directly to stdout, we'll use a workaround
    // by temporarily redirecting stdout to capture the output

    // First, check if function exists
    let chosen_opt = match &asked.resolution {
        Resolution::Chosen(chosen) => Some(chosen),
        Resolution::NoneAdmitted { candidates } => {
            // The name is defined, just not in the build this chain was
            // asked from. Saying "not found" would end a search that should
            // continue in the architecture named here.
            writeln!(
                buffer,
                "Error: '{function_name}' has {}",
                semcode::callchain::asked_elsewhere_note(&asked, candidates, pin)
            )?;
            None
        }
        Resolution::NotFound => {
            writeln!(
                buffer,
                "Error: Function '{function_name}' not found in database at git SHA {git_sha}{}",
                absence_suffix(db, git_sha).await
            )?;
            None
        }
    };

    if chosen_opt.is_none() {
        return Ok(String::from_utf8_lossy(&buffer).to_string());
    }

    // Use a more sophisticated approach to capture the efficient method's output
    // Since we can't easily redirect stdout in a library context, let's implement
    // the core efficient logic manually using the database methods

    writeln!(
        buffer,
        "Starting efficient callchain search for function: {function_name} (up: {up_levels}, down: {down_levels})"
    )?;

    // Use a simplified but functional approach that mimics the efficient implementation
    // This calls the underlying database method directly but captures output

    // Get the function info first. One chain starts at one definition, so the
    // chain says which one rather than reading as the tree having one.
    if let Some(chosen) = chosen_opt {
        semcode::callchain::write_subject(&asked, chosen, Surface::Mcp, &mut buffer)?;
        let func = &chosen.function;
        // What every arm of the root asserts: the root's callees are the union
        // over those arms, so only these facts hold on all of their paths.
        let root_arms = db.get_definition_arms(func, git_sha).await?;
        let root_facts =
            semcode::guard::shared_facts(root_arms.iter().map(|arm| arm.function.guard.as_deref()));
        // Every hop of this chain is about the definition the root resolved
        // to, so it is answered within that definition's build. Sticky: a hop
        // into generic code keeps the architecture, because generic code
        // calls whichever definition the build selects.
        let chain_context = Context::In(domain_of(&func.file_path));
        writeln!(buffer, "\n=== Function Information ===")?;
        writeln!(
            buffer,
            "Function: {} ({}:{})",
            qualified_name(&func.name, func.qualifier.as_deref()),
            func.file_path,
            func.line_start
        )?;
        writeln!(buffer, "Return Type: {}", func.return_type)?;

        if !func.parameters.is_empty() {
            writeln!(buffer, "Parameters:")?;
            for param in &func.parameters {
                writeln!(buffer, "  - {} {}", param.type_name, param.name)?;
            }
        }

        // Get callers and callees
        let callers = db
            .get_function_callers_in(function_name, git_sha, chain_context)
            .await?;
        let callees = semcode::callchain::callees_from_arms(&root_arms);

        // A function reached only through a pointer has no direct callers, so
        // without this the reverse side of the chain is silent about it while
        // find_callers answers from the same index.
        let dispatched = if up_levels > 0 {
            let about = db
                .find_indirect_callers_about(function_name, asked.picked(), git_sha)
                .await?;
            semcode::callchain::write_indirect_reverse_chain_about(
                db,
                &about,
                git_sha,
                up_levels.saturating_sub(1),
                if calls_limit == 0 {
                    usize::MAX
                } else {
                    calls_limit
                },
                Surface::Mcp,
                &mut buffer,
            )
            .await?
        } else {
            semcode::callchain::IndirectChainSummary::default()
        };

        // Show callers with depth and limit control
        if !callers.is_empty() && up_levels > 0 {
            writeln!(
                buffer,
                "\n=== Reverse Chain (Callers, {up_levels} levels) ==="
            )?;

            let limited_callers: Vec<_> = if calls_limit == 0 {
                callers.clone()
            } else {
                callers.iter().take(calls_limit).cloned().collect()
            };

            // One batched pass for the whole level: macro callers expand
            // through their admitted second level below.
            let caller_names: Vec<String> = limited_callers.clone();
            let (macro_levels, second_truncated) =
                semcode::callchain::macro_second_levels(db, git_sha, &caller_names, chain_context)
                    .await
                    .unwrap_or_default();

            // One snapshot for the whole third level below: its budget
            // is shared across every edge, so per-edge budgets cannot
            // re-arm the limit and hot callers trip it.
            let third_snapshot = semcode::snapshot_for(db, git_sha).await?;
            for (i, caller) in limited_callers.iter().enumerate() {
                writeln!(buffer, "{}. {}", i + 1, caller)?;

                // Show caller details if available
                // Within the chain's own build: a sparc definition of a
                // name an x86 chain passes through is a different function.
                if let Ok(Resolution::Chosen(caller_chosen)) = db
                    .find_function_git_aware_reporting(caller, git_sha, chain_context)
                    .await
                {
                    let caller_func = caller_chosen.function;
                    writeln!(
                        buffer,
                        "   └─ {} ({}:{})",
                        caller_func.return_type, caller_func.file_path, caller_func.line_start
                    )?;
                }

                // For multi-level depth, show second-level callers. A macro
                // caller expands through its admitted second level with the
                // via chain on every line; admission and depth apply before
                // anything renders.
                if up_levels > 1 {
                    if let Some(edges) = macro_levels.get(caller) {
                        let shown: Vec<_> = if calls_limit == 0 {
                            edges.clone()
                        } else {
                            edges.iter().take(calls_limit).cloned().collect()
                        };
                        for edge in shown.iter().take(3) {
                            writeln!(buffer, "      └─ {}{}", edge.name, edge.via_suffix())?;
                            if up_levels > 2 {
                                mcp_third_level(
                                    db,
                                    git_sha,
                                    &edge.name,
                                    &edge.via,
                                    chain_context,
                                    calls_limit,
                                    &mut buffer,
                                    &third_snapshot,
                                )
                                .await;
                            }
                        }
                        if shown.len() > 3 {
                            writeln!(buffer, "      └─ ... and {} more", shown.len() - 3)?;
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
                            // Show up to 3 second-level callers
                            writeln!(buffer, "      └─ {second_caller}")?;
                            if up_levels > 2 {
                                mcp_third_level(
                                    db,
                                    git_sha,
                                    second_caller,
                                    &[],
                                    chain_context,
                                    calls_limit,
                                    &mut buffer,
                                    &third_snapshot,
                                )
                                .await;
                            }
                        }
                        if limited_second.len() > 3 {
                            writeln!(buffer, "      └─ ... and {} more", limited_second.len() - 3)?;
                        }
                    }
                }
            }
            // One marker for the whole second level: where the budget
            // trips, edges drop and every name stays unproven, which the
            // raw fallback above then skips.
            if second_truncated {
                let _ = writeln!(buffer, "      └─ {}", semcode::TRUNCATED_WORK_MARKER);
            }
            // One marker for the whole third level, however the cut
            // landed (see the CLI twin): a trip inside the macro branch
            // returns before any per-call marker could render.
            if third_snapshot.exhausted() {
                let _ = writeln!(buffer, "        └─ {}", semcode::TRUNCATED_WORK_MARKER);
            }

            if calls_limit > 0 && callers.len() > calls_limit {
                writeln!(
                    buffer,
                    "... and {} more callers (limited by calls_limit={})",
                    callers.len() - calls_limit,
                    calls_limit
                )?;
            }
            semcode::callchain::write_by_name_caveat(chosen, &mut buffer)?;
        }

        if !callees.is_empty() && down_levels > 0 {
            semcode::callchain::write_forward_callchain_with_limits(
                db,
                func,
                &root_arms,
                &root_facts,
                git_sha,
                semcode::callchain::ForwardChainOptions {
                    down_levels,
                    calls_limit,
                    pin,
                    colored: false,
                },
                &mut buffer,
            )
            .await?;
        }

        // Where the chain leaves by a member rather than by name, the same as
        // the callchain command prints. A chain that stops at a dispatch and
        // says nothing reads as a chain that ended.
        let mut reachable: Vec<String> = vec![function_name.to_string()];
        reachable.extend(callees.iter().map(|edge| edge.callee().to_string()));
        let mut outgoing_dispatches = db.resolve_dispatches_in(&reachable, git_sha).await;
        if let Ok(dispatched) = &mut outgoing_dispatches {
            asked.keep_own(dispatched);
        }
        let has_outgoing_dispatches = outgoing_dispatches
            .as_ref()
            .is_ok_and(|sites| !sites.is_empty());
        if let Ok(dispatched) = outgoing_dispatches {
            if !dispatched.is_empty() {
                writeln!(buffer, "\n=== Dispatches ===")?;
                for from in &reachable {
                    let Some(sites) = dispatched.get(from) else {
                        continue;
                    };
                    for site in sites {
                        writeln!(
                            buffer,
                            "{} {}->{} ({}:{})",
                            from, site.receiver_expr, site.member, site.file_path, site.line
                        )?;
                        if let Some(kind) = site.lsm_kind {
                            writeln!(
                                buffer,
                                "     {}",
                                semcode::callchain::lsm_dispatch_phrase(kind)
                            )?;
                        }
                        for target in site.targets.iter().take(3) {
                            writeln!(buffer, "   └─ {target}")?;
                        }
                        if site.targets.len() > 3 {
                            // A typed row names definitions, never installations.
                            if site.typed_method {
                                writeln!(
                                    buffer,
                                    "   └─ {} more of {} defined as {}::{}, see find_function",
                                    site.targets.len() - 3,
                                    site.targets.len(),
                                    site.container_type,
                                    site.member
                                )?;
                            } else {
                                writeln!(
                                buffer,
                                "   └─ {} more of {} installed in {}::{}, see find_implementors",
                                site.targets.len() - 3,
                                site.targets.len(),
                                site.container_type,
                                site.member
                            )?;
                            }
                        }
                    }
                }
            }
        }

        // Summary
        writeln!(buffer, "\n=== Summary ===")?;
        writeln!(buffer, "Total direct callers: {}", callers.len())?;
        writeln!(buffer, "Total direct callees: {}", callees.len())?;

        // Typed rows are direct calls, not dispatches: dispatching sites
        // and method call sites get their own summary lines.
        let dispatching = dispatched.shown.saturating_sub(dispatched.direct_shown);
        if dispatching > 0 {
            writeln!(buffer, "Dispatching sites that reach it: {dispatching}")?;
        }
        if dispatched.direct_shown > 0 {
            writeln!(
                buffer,
                "Method call sites that reach it: {}",
                dispatched.direct_shown
            )?;
        }

        if callers.is_empty()
            && callees.is_empty()
            && !has_outgoing_dispatches
            && dispatched.shown == 0
            && dispatched.by_name_only == 0
        {
            writeln!(
                buffer,
                "This function is isolated (no callers or callees{})",
                scope_suffix(chain_context)
            )?;
        }
    }

    Ok(String::from_utf8_lossy(&buffer).to_string())
}

#[derive(Parser, Debug)]
#[command(name = "semcode-mcp")]
#[command(about = "Semcode MCP Server - Provides semantic code search via Model Context Protocol", long_about = None)]
struct Args {
    /// Path to database directory or parent directory containing .semcode.db (default: search current directory)
    #[arg(short, long)]
    database: Option<String>,

    /// Path to the git repository for git-aware queries
    #[arg(long, env = "SEMCODE_GIT_REPO", default_value = ".")]
    git_repo: String,

    /// Path to custom model directory (defaults to ~/.cache/semcode/models/)
    #[arg(long)]
    model_path: Option<String>,

    /// Enable lazy tool loading (reduces initial context by ~96%)
    #[arg(long, default_value = "false")]
    lazy: bool,

    /// Maximum number of tool calls that can run concurrently
    #[arg(long, default_value_t = 2, value_parser = parse_request_limit)]
    max_concurrent_requests: usize,

    /// Additional repo-relative `#include` search root(s) for callgraph
    /// disambiguation (repeatable, e.g. `--include-path include --include-path include/uapi`)
    #[arg(long = "include-path", value_name = "DIR")]
    include_paths: Vec<String>,

    /// Explicit `#include` search profile (`default` = quoted relative only;
    /// `linux` = Linux Kbuild `arch/<arch>/include`, `include`, `include/uapi`)
    #[arg(
        long = "include-profile",
        value_name = "PROFILE",
        default_value = "default"
    )]
    include_profile: semcode::IncludeProfile,

    /// Serve Streamable HTTP at /mcp on this IP:port (default: stdio)
    #[arg(long, value_name = "IP:PORT")]
    listen: Option<SocketAddr>,

    /// Also accept this HTTP Host (HOST or HOST:PORT, repeatable)
    #[arg(long, requires = "listen", value_name = "HOST")]
    http_allowed_host: Vec<String>,

    /// Accept this HTTP Origin when supplied by a client (repeatable)
    #[arg(long, requires = "listen", value_name = "ORIGIN")]
    http_allowed_origin: Vec<String>,

    /// Return a tool error and request cancellation after this many seconds
    /// (default: no limit)
    #[arg(long, value_name = "SECONDS", value_parser = parse_request_timeout)]
    request_timeout: Option<Duration>,
}

// Tool workers wait on I/O that also uses Tokio's blocking pool. Leave
// headroom in the default 512-thread pool for database and stdout operations.
const MAX_CONCURRENT_REQUESTS: usize = 64;

fn parse_request_timeout(value: &str) -> Result<Duration> {
    let seconds: u64 = value.parse()?;
    anyhow::ensure!(seconds > 0, "expected a timeout of at least 1 second");
    Ok(Duration::from_secs(seconds))
}

fn parse_request_limit(value: &str) -> Result<usize> {
    let limit = value.parse()?;
    anyhow::ensure!(
        (1..=MAX_CONCURRENT_REQUESTS).contains(&limit),
        "expected a request limit between 1 and {MAX_CONCURRENT_REQUESTS}"
    );
    Ok(limit)
}

#[derive(Debug, Clone)]
enum IndexingStatus {
    NotStarted,
    InProgress {
        phase: String,
        current: usize,
        total: Option<usize>,
    },
    Completed {
        files_processed: usize,
    },
    Failed {
        error: String,
    },
}

#[derive(Debug, Clone)]
struct IndexingState {
    status: IndexingStatus,
    git_sha: Option<String>,
    started_at: Option<std::time::SystemTime>,
    completed_at: Option<std::time::SystemTime>,
}

impl IndexingState {
    fn new() -> Self {
        Self {
            status: IndexingStatus::NotStarted,
            git_sha: None,
            started_at: None,
            completed_at: None,
        }
    }

    fn database_query_error(&self, is_empty: bool) -> Option<String> {
        match &self.status {
            IndexingStatus::InProgress { phase, .. } => Some(format!(
                "Database is currently being indexed ({}). Please wait for indexing to complete and try again. Use the indexing_status tool to check progress.",
                phase
            )),
            IndexingStatus::Failed { error } => Some(format!(
                "Database indexing failed: {}. The database may be incomplete or empty.",
                error
            )),
            IndexingStatus::NotStarted if is_empty => Some(
                "Database is empty. Background indexing hasn't started yet. Please wait a moment and try again.".to_string()
            ),
            IndexingStatus::Completed { .. } if is_empty => Some(
                "Database is empty. This repository may not contain any C/C++ source files, or indexing didn't find any functions.".to_string()
            ),
            _ => None,
        }
    }

    async fn check_database_status(
        state: &Mutex<Self>,
        count_functions: impl Future<Output = Result<usize>>,
    ) -> Option<String> {
        if let Some(message) = state.lock().await.database_query_error(false) {
            return Some(message);
        }

        // Indexing can start or fail while the database count is pending.
        let is_empty = matches!(count_functions.await, Ok(0));
        state.lock().await.database_query_error(is_empty)
    }
}

fn tool_page_cache_key(tool_name: &str, args: &Value) -> String {
    // Removing "page" can change the key order, so sort the keys afterward.
    let mut cache_args = args.clone();
    if let Some(arguments) = cache_args.as_object_mut() {
        arguments.remove("page");
    }
    cache_args.sort_all_objects();
    format!("{tool_name}:{cache_args}")
}

/// Common parameters for commit filtering operations
struct CommitFilterParams<'a> {
    verbose: bool,
    author_patterns: &'a [String],
    subject_patterns: &'a [String],
    regex_patterns: &'a [String],
    symbol_patterns: &'a [String],
    path_patterns: &'a [String],
    reachable_sha: Option<&'a str>,
    git_repo_path: &'a str,
}

/// Parameters for lore email search operations
struct LoreSearchParams<'a> {
    from_patterns: &'a [String],
    subject_patterns: &'a [String],
    body_patterns: &'a [String],
    symbols_patterns: &'a [String],
    recipients_patterns: &'a [String],
    limit: usize,
    verbose: usize,
    show_thread: bool,
    show_replies: bool,
    since_date: Option<&'a str>,
    until_date: Option<&'a str>,
    mbox_output: bool,
}

/// Parameters for dig lore by commit operations
struct DigLoreParams<'a> {
    commit_ish: &'a str,
    git_repo_path: &'a str,
    verbose: usize,
    show_all: bool,
    show_thread: bool,
    show_replies: bool,
    since_date: Option<&'a str>,
    until_date: Option<&'a str>,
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

/// Tool category for lazy loading
struct ToolCategory {
    name: &'static str,
    description: &'static str,
}

/// Tool categories for lazy loading - groups tools into logical categories
const TOOL_CATEGORIES: &[ToolCategory] = &[
    ToolCategory {
        name: "code_lookup",
        description: "Functions and type definition lookup - find specific functions, types, and their call relationships",
    },
    ToolCategory {
        name: "code_search",
        description: "Code search and analysis - file surveys, regex search, and diff analysis",
    },
    ToolCategory {
        name: "git_history",
        description: "Git commit analysis - search commits, compare branches, history analysis",
    },
    ToolCategory {
        name: "lore_email",
        description: "Kernel mailing list search - find patch discussions and email threads from lore.kernel.org",
    },
    ToolCategory {
        name: "status",
        description: "System status - check background indexing progress",
    },
];

/// Optional data a tool needs in the index. Lore archives and embeddings
/// are indexed separately, so many indexes lack them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum IndexData {
    Lore,
    FunctionVectors,
    CommitVectors,
    LoreVectors,
}

impl IndexData {
    const ALL: [IndexData; 4] = [
        IndexData::Lore,
        IndexData::FunctionVectors,
        IndexData::CommitVectors,
        IndexData::LoreVectors,
    ];

    /// The table that holds this data.
    fn table(self) -> &'static str {
        match self {
            IndexData::Lore => "lore",
            IndexData::FunctionVectors => "vectors",
            IndexData::CommitVectors => "commit_vectors",
            IndexData::LoreVectors => "lore_vectors",
        }
    }

    /// What the tools needing this data do.
    fn capability(self) -> &'static str {
        match self {
            IndexData::Lore => "mailing-list search",
            IndexData::FunctionVectors => "semantic function search",
            IndexData::CommitVectors => "semantic commit search",
            IndexData::LoreVectors => "semantic email search",
        }
    }

    /// Cross-tool guidance for the tools needing this data, added to the
    /// instructions when the index has it.
    fn guidance(self) -> &'static str {
        match self {
            IndexData::Lore => {
                "Mailing lists: `lore_search` searches lore.kernel.org archives and `dig` \
finds email threads for a commit. Lore regexes are case-insensitive too, and lore results \
take the same 1-based `page` of 50 rendered lines."
            }
            IndexData::FunctionVectors => {
                "Semantic search: `vgrep_functions` finds functions similar to a text description."
            }
            IndexData::CommitVectors => {
                "Semantic commit search: `vcommit_similar_commits` takes `git_range`, \
`reachable_sha` and `page` like `find_commit`."
            }
            IndexData::LoreVectors => {
                "Semantic email search: `vlore_similar_emails` finds lore emails similar to a \
text description and takes the same `page`."
            }
        }
    }
}

/// The optional data present in `db`. Data that cannot be checked counts as
/// present, so its tools stay offered and report the failure when called.
async fn detect_index_data(db: &DatabaseManager) -> Vec<IndexData> {
    let mut present = Vec::new();
    for data in IndexData::ALL {
        match db.table_has_rows(data.table()).await {
            Ok(false) => {}
            Ok(true) => present.push(data),
            Err(e) => {
                eprintln!(
                    "Warning: could not check the {} table, offering its tools: {e}",
                    data.table()
                );
                present.push(data);
            }
        }
    }
    present
}

struct ToolRegistration {
    name: &'static str,
    category: &'static str,
    requires: Option<IndexData>,
}

impl ToolRegistration {
    const fn new(name: &'static str, category: &'static str) -> Self {
        Self {
            name,
            category,
            requires: None,
        }
    }

    const fn requiring(mut self, data: IndexData) -> Self {
        self.requires = Some(data);
        self
    }
}

// The registration order is the default tools/list order.
const TOOLS: &[ToolRegistration] = &[
    ToolRegistration::new("file_survey", "code_search"),
    ToolRegistration::new("find_function", "code_lookup"),
    ToolRegistration::new("find_type", "code_lookup"),
    ToolRegistration::new("find_callers", "code_lookup"),
    ToolRegistration::new("find_calls", "code_lookup"),
    ToolRegistration::new("find_callchain", "code_lookup"),
    ToolRegistration::new("find_implementors", "code_lookup"),
    ToolRegistration::new("find_registrations", "code_lookup"),
    ToolRegistration::new("find_data_accesses", "code_lookup"),
    ToolRegistration::new("diff_functions", "code_search"),
    ToolRegistration::new("grep_functions", "code_search"),
    ToolRegistration::new("vgrep_functions", "code_search").requiring(IndexData::FunctionVectors),
    ToolRegistration::new("find_commit", "git_history"),
    ToolRegistration::new("vcommit_similar_commits", "git_history")
        .requiring(IndexData::CommitVectors),
    ToolRegistration::new("lore_search", "lore_email").requiring(IndexData::Lore),
    ToolRegistration::new("dig", "lore_email").requiring(IndexData::Lore),
    ToolRegistration::new("vlore_similar_emails", "lore_email").requiring(IndexData::LoreVectors),
    ToolRegistration::new("indexing_status", "status"),
    ToolRegistration::new("list_branches", "git_history"),
    ToolRegistration::new("compare_branches", "git_history"),
];

/// Get the JSON schema for a specific tool by name
fn get_tool_schema(name: &str) -> Option<Value> {
    match name {
        "file_survey" => Some(json!({
            "name": "file_survey",
            "description": "Survey one workspace source file without returning its full contents. Uses Tree-sitter to report all function and type definitions in the file, all aggregated call-expression spellings, non-scalar type mentions, and parse errors; result categories are not size-limited. Basic scalar types such as int, char, u8, and u64 are omitted from type mentions. Function-definition tuples are [name, distinct_caller_count], and type-definition tuples are [name, distinct_referencer_count]. The count is Git-aware and measures distinct indexed definitions whose deduplicated relationships contain the same spelling; it is not a source-occurrence count or symbol resolution. Call and type-mention tuples are [syntax_text, occurrence_count] within the surveyed file. Output is compact JSON without insignificant whitespace.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Source file path relative to the workspace root"
                    }
                },
                "required": ["path"],
                "additionalProperties": false
            }
        })),
        "find_function" => Some(json!({
            "name": "find_function",
            "description": "Find a function or macro by exact name, optionally at a specific git commit or branch",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "The exact name of the function or macro to find"
                    },
                    "git_sha": {
                        "type": "string",
                        "description": "Optional git commit SHA to search at (defaults to current HEAD)"
                    },
                    "branch": {
                        "type": "string",
                        "description": "Optional branch name to search at (e.g., 'main', 'develop'). Takes precedence over git_sha if both are provided."
                    }
                },
                "required": ["name"]
            }
        })),
        "find_type" => Some(json!({
            "name": "find_type",
            "description": "Find a type, struct, union, or typedef by exact name, optionally at a specific git commit or branch",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "The name of the type to find, without the 'struct/enum/typedef' keyboard (e.g., 'task_struct', 'size_t')"
                    },
                    "git_sha": {
                        "type": "string",
                        "description": "Optional git commit SHA to search at (defaults to current HEAD)"
                    },
                    "branch": {
                        "type": "string",
                        "description": "Optional branch name to search at (e.g., 'main', 'develop'). Takes precedence over git_sha if both are provided."
                    }
                },
                "required": ["name"]
            }
        })),
        "find_callers" => Some(json!({
            "name": "find_callers",
            "description": "Find all functions that call a specific function, optionally at a specific git commit or branch, and optionally scoped to one architecture",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "The name of the function to find callers for, or name@file:line for one of its definitions (an overload)"
                    },
                    "scope": {
                        "type": "object",
                        "description": "Optional constraint naming which of several same-named definitions to answer about. One key per axis; the only axis today is 'arch'. Without it, a name defined once per architecture is answered from whichever definition the resolver chooses. An axis this index cannot honour, or an architecture no indexed file belongs to, is refused rather than ignored, and the refusal says what the index does have.",
                        "properties": {
                            "arch": {
                                "type": "string",
                                "description": "Kernel architecture to ask from, e.g. 'x86' or 'arm64'. Only on an index whose tree has architectures."
                            }
                        },
                        "additionalProperties": false
                    },
                    "git_sha": {
                        "type": "string",
                        "description": "Optional git commit SHA to search at (defaults to current HEAD)"
                    },
                    "branch": {
                        "type": "string",
                        "description": "Optional branch name to search at (e.g., 'main', 'develop'). Takes precedence over git_sha if both are provided."
                    }
                },
                "required": ["name"]
            }
        })),
        "find_implementors" => Some(json!({
            "name": "find_implementors",
            "description": "Find the functions installed in a struct member, which is what a call through that member can reach",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "container_type": {
                        "type": "string",
                        "description": "The struct or typedef name, for example 'file_operations'"
                    },
                    "member": {
                        "type": "string",
                        "description": "The member name, for example 'read'"
                    },
                    "git_sha": {
                        "type": "string",
                        "description": "Optional git commit SHA to search at (defaults to current HEAD)"
                    },
                    "branch": {
                        "type": "string",
                        "description": "Optional branch name to search at. Takes precedence over git_sha if both are provided."
                    }
                },
                "required": ["container_type", "member"]
            }
        })),
        "find_registrations" => Some(json!({
            "name": "find_registrations",
            "description": "Find where a function is installed in a struct member, which is how it can be called without being named",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "The name of the function to look for"
                    },
                    "git_sha": {
                        "type": "string",
                        "description": "Optional git commit SHA to search at (defaults to current HEAD)"
                    },
                    "branch": {
                        "type": "string",
                        "description": "Optional branch name to search at. Takes precedence over git_sha if both are provided."
                    }
                },
                "required": ["name"]
            }
        })),
        "find_data_accesses" => Some(json!({
            "name": "find_data_accesses",
            "description": "Find every recorded access of a data name at a revision, optionally scoped to one architecture. The scope is validated and names the build the answer is read in; data rows are syntactic facts that read the same in every build.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "The data name to find accesses of"
                    },
                    "scope": {
                        "type": "object",
                        "description": "Optional constraint validated like the call-graph tools'. One key per axis; the only axis today is 'arch'. An axis this index cannot honour, or an architecture no indexed file belongs to, is refused rather than ignored, and the refusal says what the index does have.",
                        "properties": {
                            "arch": {
                                "type": "string",
                                "description": "Kernel architecture to ask from, e.g. 'x86' or 'arm64'. Only on an index whose tree has architectures."
                            }
                        },
                        "additionalProperties": false
                    },
                    "git_sha": {
                        "type": "string",
                        "description": "Optional git commit SHA to search at (defaults to current HEAD)"
                    },
                    "branch": {
                        "type": "string",
                        "description": "Optional branch name to search at (e.g., 'main', 'develop'). Takes precedence over git_sha if both are provided."
                    }
                },
                "required": ["name"]
            }
        })),
        "find_calls" => Some(json!({
            "name": "find_calls",
            "description": "Find all functions called by a specific function, optionally at a specific git commit or branch, and optionally scoped to one architecture",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "The name of the function to find calls for, or name@file:line for one of its definitions (an overload)"
                    },
                    "scope": {
                        "type": "object",
                        "description": "Optional constraint naming which of several same-named definitions to answer about. One key per axis; the only axis today is 'arch'. Without it, a name defined once per architecture is answered from whichever definition the resolver chooses. An axis this index cannot honour, or an architecture no indexed file belongs to, is refused rather than ignored, and the refusal says what the index does have.",
                        "properties": {
                            "arch": {
                                "type": "string",
                                "description": "Kernel architecture to ask from, e.g. 'x86' or 'arm64'. Only on an index whose tree has architectures."
                            }
                        },
                        "additionalProperties": false
                    },
                    "git_sha": {
                        "type": "string",
                        "description": "Optional git commit SHA to search at (defaults to current HEAD)"
                    },
                    "branch": {
                        "type": "string",
                        "description": "Optional branch name to search at (e.g., 'main', 'develop'). Takes precedence over git_sha if both are provided."
                    }
                },
                "required": ["name"]
            }
        })),
        "find_callchain" => Some(json!({
            "name": "find_callchain",
            "description": "Show the complete call chain (both forward and reverse) for a function, optionally at a specific git commit or branch, and optionally scoped to one architecture",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "The name of the function to analyze the call chain for, or name@file:line for one of its definitions (an overload)"
                    },
                    "scope": {
                        "type": "object",
                        "description": "Optional constraint naming which of several same-named definitions to answer about. One key per axis; the only axis today is 'arch'. Without it, a name defined once per architecture is answered from whichever definition the resolver chooses. An axis this index cannot honour, or an architecture no indexed file belongs to, is refused rather than ignored, and the refusal says what the index does have.",
                        "properties": {
                            "arch": {
                                "type": "string",
                                "description": "Kernel architecture to ask from, e.g. 'x86' or 'arm64'. Only on an index whose tree has architectures."
                            }
                        },
                        "additionalProperties": false
                    },
                    "git_sha": {
                        "type": "string",
                        "description": "Optional git commit SHA to search at (defaults to current HEAD)"
                    },
                    "branch": {
                        "type": "string",
                        "description": "Optional branch name to search at (e.g., 'main', 'develop'). Takes precedence over git_sha if both are provided."
                    },
                    "up_levels": {
                        "type": "integer",
                        "description": "Number of caller levels to show (default: 2, 0 = no limit)",
                        "default": 2,
                        "minimum": 0
                    },
                    "down_levels": {
                        "type": "integer",
                        "description": "Number of callee levels to show (default: 3, 0 = no limit)",
                        "default": 3,
                        "minimum": 0
                    },
                    "calls_limit": {
                        "type": "integer",
                        "description": "Maximum calls to show per level (default: 15, 0 = no limit)",
                        "default": 15,
                        "minimum": 0
                    }
                },
                "required": ["name"]
            }
        })),
        "diff_functions" => Some(json!({
            "name": "diff_functions",
            "description": "Extract and list functions from a unified diff",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "diff_content": {
                        "type": "string",
                        "description": "The unified diff content to analyze"
                    }
                },
                "required": ["diff_content"]
            }
        })),
        "grep_functions" => Some(json!({
            "name": "grep_functions",
            "description": "Search function bodies using regex patterns. Shows matching lines by default, full function bodies with verbose flag",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "pattern": {
                        "type": "string",
                        "description": "Regex pattern to search for in function bodies"
                    },
                    "verbose": {
                        "type": "boolean",
                        "description": "Show full function bodies instead of just matching lines (default: false)",
                        "default": false
                    },
                    "git_sha": {
                        "type": "string",
                        "description": "Optional git commit SHA to search at (defaults to current HEAD)"
                    },
                    "branch": {
                        "type": "string",
                        "description": "Optional branch name to search at (e.g., 'main', 'develop'). Takes precedence over git_sha if both are provided."
                    },
                    "path_pattern": {
                        "type": "string",
                        "description": "Optional regex pattern to filter results by file path"
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum number of results to return (default: 100, 0 = unlimited)",
                        "default": 100,
                        "minimum": 0
                    }
                },
                "required": ["pattern"]
            }
        })),
        "vgrep_functions" => Some(json!({
            "name": "vgrep_functions",
            "description": "Search for functions similar to the provided text using semantic vector embeddings.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query_text": {
                        "type": "string",
                        "description": "Text describing the kind of functions to find (e.g., 'memory allocation function', 'string comparison')"
                    },
                    "git_sha": {
                        "type": "string",
                        "description": "Optional git commit SHA to search at (defaults to current HEAD)"
                    },
                    "branch": {
                        "type": "string",
                        "description": "Optional branch name to search at (e.g., 'main', 'develop'). Takes precedence over git_sha if both are provided."
                    },
                    "path_pattern": {
                        "type": "string",
                        "description": "Optional regex pattern to filter results by file path"
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum number of results to return (default: 10, max: 100)",
                        "default": 10,
                        "minimum": 1,
                        "maximum": 100
                    }
                },
                "required": ["query_text"]
            }
        })),
        "find_commit" => Some(json!({
            "name": "find_commit",
            "description": "Find and display metadata for a git commit or range of commits. Accepts flexible git references like SHA, short SHA, branch names, HEAD, or git ranges. Supports filtering by author name/email (OR logic), subject (OR logic), commit message and diff (AND logic), symbol list (AND logic), and file paths (OR logic). Results can be paginated with 50 lines per page.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "git_ref": {
                        "type": "string",
                        "description": "Git reference to look up (SHA, short SHA, branch name, HEAD, etc.). Not required if git_range is specified."
                    },
                    "git_range": {
                        "type": "string",
                        "description": "Optional git range to show multiple commits (e.g., 'HEAD~10..HEAD', 'abc123..def456'). Mutually exclusive with git_ref."
                    },
                    "author_patterns": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional array of regex patterns to filter commits by author name/email - ANY pattern must match (OR logic). Equivalent to passing -f multiple times."
                    },
                    "subject_patterns": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional array of regex patterns to filter commits by subject line - ANY pattern must match (OR logic). Equivalent to passing -s multiple times."
                    },
                    "regex_patterns": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional array of regex patterns to filter commits - ALL patterns must match against the combined commit message and unified diff (AND logic). Equivalent to passing -r multiple times."
                    },
                    "symbol_patterns": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional array of regex patterns to filter commits by symbols - ALL patterns must match at least one symbol in the commit (AND logic). Equivalent to passing -g multiple times."
                    },
                    "path_patterns": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional array of regex patterns to filter commits by file paths - ANY pattern must match at least one file path in the commit (OR logic). Equivalent to passing -p multiple times."
                    },
                    "reachable_sha": {
                        "type": "string",
                        "description": "Optional git SHA to filter results to only commits reachable from (i.e., ancestors of) the specified commit. Equivalent to --reachable in the query tool."
                    },
                    "verbose": {
                        "type": "boolean",
                        "description": "Show full diff in addition to metadata (default: false)",
                        "default": false
                    },
                    "page": {
                        "type": "integer",
                        "description": "Optional page number for pagination (1-based). If not provided, returns entire result. Each page contains 50 lines. Results indicate current page and total pages.",
                        "minimum": 1
                    }
                }
            }
        })),
        "vcommit_similar_commits" => Some(json!({
            "name": "vcommit_similar_commits",
            "description": "Search for commits similar to the provided text using semantic vector embeddings. Supports filtering by author name/email (OR logic), subject (OR logic), message/diff (AND logic), symbols (AND logic), and paths (OR logic). Results can be paginated with 50 lines per page.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query_text": {
                        "type": "string",
                        "description": "Text describing the kind of commits to find (e.g., 'fix memory leak', 'refactor parser', 'performance optimization')"
                    },
                    "git_range": {
                        "type": "string",
                        "description": "Optional git range to filter results (e.g., 'HEAD~100..HEAD', 'main~50..HEAD')"
                    },
                    "author_patterns": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional array of regex patterns to filter results by author name/email - ANY pattern must match (OR logic). Equivalent to passing -f multiple times."
                    },
                    "subject_patterns": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional array of regex patterns to filter results by subject line - ANY pattern must match (OR logic). Equivalent to passing -s multiple times."
                    },
                    "regex_patterns": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional array of regex patterns to filter results by commit message and diff - ALL patterns must match (AND logic). Equivalent to passing -r multiple times."
                    },
                    "symbol_patterns": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional array of regex patterns to filter results by symbols - ALL patterns must match at least one symbol in the commit (AND logic). Equivalent to passing -g multiple times."
                    },
                    "path_patterns": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional array of regex patterns to filter results by file paths - ANY pattern must match at least one file path in the commit (OR logic). Equivalent to passing -p multiple times."
                    },
                    "reachable_sha": {
                        "type": "string",
                        "description": "Optional git SHA to filter results to only commits reachable from (i.e., ancestors of) the specified commit. Equivalent to --reachable in the query tool."
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum number of results to return (default: 10, max: 50)",
                        "default": 10,
                        "minimum": 1,
                        "maximum": 50
                    },
                    "page": {
                        "type": "integer",
                        "description": "Optional page number for pagination (1-based). If not provided, returns entire result. Each page contains 50 lines. Results indicate current page and total pages.",
                        "minimum": 1
                    }
                },
                "required": ["query_text"]
            }
        })),
        "lore_search" => Some(json!({
            "name": "lore_search",
            "description": "Search lore.kernel.org email archives with regex filters. Supports multiple field filters (from, subject, body, symbols, recipients) with OR logic within each field and AND logic across fields. Can show full threads. Results can be paginated with 50 lines per page. Same functionality as query tool's 'lore' command.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "from_patterns": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional array of regex patterns to filter by from field (OR logic). Equivalent to passing -f multiple times in query tool."
                    },
                    "subject_patterns": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional array of regex patterns to filter by subject (OR logic). Equivalent to passing -s multiple times in query tool."
                    },
                    "body_patterns": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional array of regex patterns to filter by message body (OR logic). Equivalent to passing -b multiple times in query tool."
                    },
                    "symbols_patterns": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional array of regex patterns to filter by symbols mentioned in patches (OR logic). Equivalent to passing -g multiple times in query tool."
                    },
                    "recipients_patterns": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional array of regex patterns to filter by recipients field (OR logic). Equivalent to passing -t multiple times in query tool."
                    },
                    "message_id": {
                        "type": "string",
                        "description": "Optional exact message ID for direct lookup (equivalent to -m flag in query tool)"
                    },
                    "verbose": {
                        "type": "boolean",
                        "description": "Show full message body (default: false, shows only headers)",
                        "default": false
                    },
                    "show_thread": {
                        "type": "boolean",
                        "description": "Show full email thread for each match (default: false)",
                        "default": false
                    },
                    "show_replies": {
                        "type": "boolean",
                        "description": "Show all replies/subthreads under each match (default: false, mutually exclusive with show_thread)",
                        "default": false
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum number of results (default: 100, 0 = unlimited)",
                        "default": 100,
                        "minimum": 0
                    },
                    "since_date": {
                        "type": "string",
                        "description": "Optional date to filter emails from this date onwards. Supports: 'yesterday', 'N days ago', 'N weeks ago', 'N months ago', 'YYYY-MM-DD', ISO 8601 format."
                    },
                    "until_date": {
                        "type": "string",
                        "description": "Optional date to filter emails up to this date. Supports: 'yesterday', 'N days ago', 'N weeks ago', 'N months ago', 'YYYY-MM-DD', ISO 8601 format."
                    },
                    "mbox": {
                        "type": "boolean",
                        "description": "Output in MBOX format with full headers and body (default: false). Useful for exporting emails.",
                        "default": false
                    },
                    "page": {
                        "type": "integer",
                        "description": "Optional page number for pagination (1-based). If not provided, returns entire result. Each page contains 50 lines. Results indicate current page and total pages.",
                        "minimum": 1
                    }
                }
            }
        })),
        "dig" => Some(json!({
            "name": "dig",
            "description": "Search for lore.kernel.org emails related to a git commit. Orders results by date (newest first). Same functionality as query tool's 'dig' command.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "commit": {
                        "type": "string",
                        "description": "Git commit reference (SHA, short SHA, HEAD, branch name, etc.)"
                    },
                    "verbose": {
                        "type": "boolean",
                        "description": "Show full message body (default: false)",
                        "default": false
                    },
                    "show_all": {
                        "type": "boolean",
                        "description": "Show all duplicate results, not just most recent (equivalent to -a flag in query tool)",
                        "default": false
                    },
                    "show_thread": {
                        "type": "boolean",
                        "description": "Show full thread for each result (use with show_all, equivalent to --thread flag in query tool)",
                        "default": false
                    },
                    "show_replies": {
                        "type": "boolean",
                        "description": "Show all replies/subthreads under each result (use with show_all, mutually exclusive with show_thread)",
                        "default": false
                    },
                    "page": {
                        "type": "integer",
                        "description": "Optional page number for pagination (1-based). If not provided, returns entire result. Each page contains 50 lines. Results indicate current page and total pages.",
                        "minimum": 1
                    },
                    "since_date": {
                        "type": "string",
                        "description": "Optional date to filter emails from this date onwards. Supports: 'yesterday', 'N days ago', 'N weeks ago', 'N months ago', 'YYYY-MM-DD', ISO 8601 format."
                    },
                    "until_date": {
                        "type": "string",
                        "description": "Optional date to filter emails up to this date. Supports: 'yesterday', 'N days ago', 'N weeks ago', 'N months ago', 'YYYY-MM-DD', ISO 8601 format."
                    }
                },
                "required": ["commit"]
            }
        })),
        "vlore_similar_emails" => Some(json!({
            "name": "vlore_similar_emails",
            "description": "Search lore.kernel.org emails similar to the provided text using semantic vector embeddings. Supports filtering by from address, subject, body, symbols, and recipients patterns. Results can be paginated with 50 lines per page.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query_text": {
                        "type": "string",
                        "description": "Text describing the kind of emails to find (e.g., 'memory leak fix', 'patch review', 'performance optimization')"
                    },
                    "from_patterns": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional array of regex patterns to filter by from field - ANY pattern must match (OR logic). Equivalent to passing -f multiple times."
                    },
                    "subject_patterns": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional array of regex patterns to filter by subject - ANY pattern must match (OR logic). Equivalent to passing -s multiple times."
                    },
                    "body_patterns": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional array of regex patterns to filter by message body - ANY pattern must match (OR logic). Equivalent to passing -b multiple times."
                    },
                    "symbols_patterns": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional array of regex patterns to filter by symbols mentioned in patches - ANY pattern must match (OR logic). Equivalent to passing -g multiple times."
                    },
                    "recipients_patterns": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional array of regex patterns to filter by recipients (To/Cc) - ANY pattern must match (OR logic). Equivalent to passing -t multiple times."
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum number of results to return (default: 20, max: 100)",
                        "default": 20,
                        "minimum": 1,
                        "maximum": 100
                    },
                    "since_date": {
                        "type": "string",
                        "description": "Optional date to filter emails from this date onwards. Supports: 'yesterday', 'N days ago', 'N weeks ago', 'N months ago', 'YYYY-MM-DD', ISO 8601 format."
                    },
                    "until_date": {
                        "type": "string",
                        "description": "Optional date to filter emails up to this date. Supports: 'yesterday', 'N days ago', 'N weeks ago', 'N months ago', 'YYYY-MM-DD', ISO 8601 format."
                    },
                    "page": {
                        "type": "integer",
                        "description": "Optional page number for pagination (1-based). If not provided, returns entire result. Each page contains 50 lines. Results indicate current page and total pages.",
                        "minimum": 1
                    }
                },
                "required": ["query_text"]
            }
        })),
        "indexing_status" => Some(json!({
            "name": "indexing_status",
            "description": "Check the status of the background indexing operation. Returns current state, progress, and any errors.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        })),
        "list_branches" => Some(json!({
            "name": "list_branches",
            "description": "List all indexed branches with their status (up-to-date or outdated)",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "outputSchema": {
                "type": "object",
                "properties": {
                    "version": { "type": "integer", "const": 1 },
                    "branches": {
                        "type": "array",
                        "uniqueItems": true,
                        "items": {
                            "type": "object",
                            "properties": {
                                "name": { "type": "string", "minLength": 1 },
                                "commit": { "type": "string", "pattern": "^[0-9a-f]{40}$" },
                                "indexed_at": {
                                    "type": "integer",
                                    "description": "Unix time, in seconds, when the branch was last indexed"
                                }
                            },
                            "required": ["name", "commit", "indexed_at"],
                            "additionalProperties": false
                        }
                    }
                },
                "required": ["version", "branches"],
                "additionalProperties": false
            }
        })),
        "compare_branches" => Some(json!({
            "name": "compare_branches",
            "description": "Compare two branches showing their relationship (merge base, which is ahead/behind)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "branch1": {
                        "type": "string",
                        "description": "First branch name (e.g., 'main', 'develop')"
                    },
                    "branch2": {
                        "type": "string",
                        "description": "Second branch name (e.g., 'feature-branch', 'origin/main')"
                    }
                },
                "required": ["branch1", "branch2"]
            }
        })),
        _ => None,
    }
}

fn available_tools(index_data: &[IndexData]) -> impl Iterator<Item = &ToolRegistration> {
    TOOLS
        .iter()
        .filter(|tool| tool.requires.is_none_or(|data| index_data.contains(&data)))
}

struct McpServer {
    db: Arc<DatabaseManager>,
    default_git_sha: Option<String>,
    model_path: Option<String>,
    git_repo_path: String,
    database_path: String,
    page_cache: PageCache,
    indexing_state: Arc<tokio::sync::Mutex<IndexingState>>,
    lazy_mode: bool,
    /// The optional data the index held at startup, which decides the tools
    /// offered. Instructions are sent once, so this is not refreshed.
    index_data: Vec<IndexData>,
}

impl McpServer {
    async fn new(
        database_path: &str,
        git_repo_path: &str,
        model_path: Option<String>,
        lazy_mode: bool,
    ) -> Result<Self> {
        let db = Arc::new(DatabaseManager::new(database_path, git_repo_path.to_string()).await?);
        let index_data = detect_index_data(&db).await;
        for data in IndexData::ALL
            .iter()
            .filter(|data| !index_data.contains(data))
        {
            // A --lore run ignores --vectors; lore vectors come from --vectors.
            let command = match data {
                IndexData::Lore => "`semcode-index --lore <list>`",
                IndexData::LoreVectors if !index_data.contains(&IndexData::Lore) => {
                    "`semcode-index --lore <list>` followed by `semcode-index --vectors`"
                }
                _ => "`semcode-index --vectors`",
            };
            eprintln!(
                "No data for {}: add it with {command} and restart semcode-mcp",
                data.capability()
            );
        }

        // Get the default git SHA (current HEAD)
        let default_git_sha = match git::get_git_sha(git_repo_path) {
            Ok(sha) => {
                if let Some(ref sha_val) = sha {
                    eprintln!("Default git SHA: {sha_val}");
                } else {
                    eprintln!(
                        "Not in a git repository - git-aware commands will require explicit SHA"
                    );
                }
                sha
            }
            Err(e) => {
                eprintln!("Warning: Failed to get current git SHA: {e} - git-aware commands will require explicit SHA");
                None
            }
        };

        Ok(Self {
            db,
            default_git_sha,
            model_path,
            git_repo_path: git_repo_path.to_string(),
            database_path: database_path.to_string(),
            page_cache: PageCache::new(),
            indexing_state: Arc::new(tokio::sync::Mutex::new(IndexingState::new())),
            lazy_mode,
            index_data,
        })
    }

    /// Resolve git SHA from argument or use default
    /// Always returns a git SHA - either from argument, default, or placeholder
    fn resolve_git_sha(&self, git_sha_arg: Option<&str>) -> String {
        git_sha_arg
            .map(|s| s.to_string())
            .or_else(|| self.default_git_sha.clone())
            .unwrap_or_else(|| "0000000000000000000000000000000000000000".to_string())
    }

    /// Resolve git SHA from either git_sha or branch argument.
    /// If branch is provided, resolve it to a SHA. Otherwise use git_sha or default.
    ///
    /// No overlay bookkeeping needed here any more: `DatabaseManager` checks
    /// the working copy against the *requested* revision itself now, per
    /// candidate file, and only trusts it when that revision is the one
    /// actually checked out — an explicit SHA or branch other than HEAD
    /// naturally answers from the index alone, correctly, with no scan.
    fn resolve_git_sha_or_branch(
        &self,
        git_sha_arg: Option<&str>,
        branch_arg: Option<&str>,
    ) -> String {
        // Branch takes precedence if provided
        if let Some(branch) = branch_arg {
            match git::resolve_branch(&self.git_repo_path, branch) {
                Ok(sha) => return sha,
                Err(e) => {
                    eprintln!("Warning: Failed to resolve branch '{}': {}", branch, e);
                    // Fall through to git_sha or default
                }
            }
        }

        self.resolve_git_sha(git_sha_arg)
    }

    /// Check if the database appears to be empty and return a helpful message if so
    /// A refusal to answer, when answering would mislead.
    ///
    /// An index written by an older semcode holds what that version
    /// extracted, so a query against it returns fewer callers and no
    /// registrations while looking exactly like a complete answer. A caller
    /// that is a language model cannot tell, and will act on it, so the
    /// refusal carries the facts as `_meta` fields rather than only as prose:
    /// what wrote the index, what this build expects, and the command that
    /// fixes it.
    async fn refuse_stale_index(&self) -> Option<Value> {
        if !self.db.index_predates_reader().await.ok()? {
            return None;
        }

        let written_by = self.db.stored_schema_version().await.ok()?.unwrap_or(0);
        let tree = std::fs::canonicalize(&self.git_repo_path)
            .unwrap_or_else(|_| std::path::PathBuf::from(&self.git_repo_path))
            .display()
            .to_string();
        let database = std::path::Path::new(&self.database_path)
            .parent()
            .and_then(|parent| std::fs::canonicalize(parent).ok())
            .map(|parent| parent.display().to_string())
            .unwrap_or_else(|| tree.clone());
        let command = format!("semcode-index -s {tree} -d {database}");

        Some(json!({
            "content": [{
                "type": "text",
                "text": format!(
                    "This index was written by an older semcode (version {written_by}; this \
                     build writes {expected}), so it does not hold everything this build \
                     extracts: dispatch sites, registrations and receiver types are missing \
                     or incomplete. Answers would look complete and be wrong. Rebuild the \
                     index by running: {command}",
                    expected = semcode::SCHEMA_VERSION,
                )
            }],
            "isError": true,
            "_meta": {
                "index_stale": true,
                "written_by": written_by,
                "expected": semcode::SCHEMA_VERSION,
                "command": command,
            },
        }))
    }

    async fn check_database_status(&self) -> Option<String> {
        IndexingState::check_database_status(&self.indexing_state, self.db.count_functions()).await
    }

    /// Concise `initialize.instructions` returned to MCP clients: lead with a
    /// short summary of capabilities, keep cross-tool guidance brief, and
    /// leave per-tool details in tool schemas and `docs/semcode-mcp.md`.
    fn instructions(&self) -> String {
        let mut instructions = if self.lazy_mode {
            let history = if self.index_data.contains(&IndexData::Lore) {
                "git history, and lore.kernel.org mailing-list search"
            } else {
                "and git history"
            };
            format!(
                "Use Semcode for git-aware exploration of an indexed codebase: code lookup and \
search, call graphs, {history}.\n\n\
Server is running in lazy mode. Use `list_categories` to discover tool categories, \
`get_tools` to inspect schemas for a category, and `call_tool` to execute them."
            )
        } else {
            let mut instructions = include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/docs/semcode-mcp-instructions.md"
            ))
            .trim_end()
            .to_owned();
            // Cross-tool guidance for the optional tools that are offered.
            for data in &self.index_data {
                instructions.push_str("\n- ");
                instructions.push_str(data.guidance());
            }
            instructions
        };

        // Tool schemas describe the optional tools that are offered; say
        // which are not, so the model does not look for them.
        let missing: Vec<&str> = IndexData::ALL
            .into_iter()
            .filter(|data| !self.index_data.contains(data))
            .map(IndexData::capability)
            .collect();
        if !missing.is_empty() {
            instructions.push_str(&format!(
                "\n\nThis index has no data for {}, so those tools are not offered.",
                missing.join(", ")
            ));
        }
        instructions
    }

    fn tools(&self) -> Vec<Value> {
        if self.lazy_mode {
            // Return only meta-tools for lazy loading (~96% context reduction)
            vec![
                json!({
                    "name": "list_categories",
                    "description": "List available tool categories. Call this first to discover what semcode can do.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {},
                        "additionalProperties": false
                    }
                }),
                json!({
                    "name": "get_tools",
                    "description": "Get the full schema for tools in a category. Use this to get tool details before calling them.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "category": {
                                "type": "string",
                                "description": "Category name returned by list_categories"
                            }
                        },
                        "required": ["category"]
                    }
                }),
                json!({
                    "name": "call_tool",
                    "description": "Execute a semcode tool by name with given arguments. Use get_tools first to see the required arguments.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "tool_name": {
                                "type": "string",
                                "description": "Name of the tool to call (e.g., 'find_function', 'grep_functions')"
                            },
                            "arguments": {
                                "type": "object",
                                "description": "Arguments to pass to the tool (see get_tools for schema)"
                            }
                        },
                        "required": ["tool_name"]
                    }
                }),
            ]
        } else {
            available_tools(&self.index_data)
                .filter_map(|tool| get_tool_schema(tool.name))
                .collect()
        }
    }

    fn category_tools<'a>(
        &'a self,
        category: &'a str,
    ) -> impl Iterator<Item = &'a ToolRegistration> {
        available_tools(&self.index_data).filter(move |tool| tool.category == category)
    }

    fn available_categories(&self) -> impl Iterator<Item = &ToolCategory> {
        TOOL_CATEGORIES
            .iter()
            .filter(|category| self.category_tools(category.name).next().is_some())
    }

    /// Answer a `tools/call` for `name`, including the lazy-mode meta-tools.
    async fn handle_tool_call(&self, name: &str, arguments: &Value) -> Value {
        // Each tool call is a new command: the working copy or HEAD may have
        // changed since the last one.
        self.db.note_repl_command();

        match name {
            "list_categories" => self.handle_list_categories().await,
            "get_tools" => self.handle_get_tools(arguments).await,
            "call_tool" => self.handle_call_tool(arguments).await,
            _ => self
                .run_tool(name, arguments)
                .await
                .unwrap_or_else(|| tool_error(format!("Unknown tool: {}", name))),
        }
    }

    /// Run one of semcode's tools, or return `None` when `name` is not one.
    async fn run_tool(&self, name: &str, args: &Value) -> Option<Value> {
        let tool = TOOLS.iter().find(|tool| tool.name == name)?;
        if let Some(data) = tool.requires.filter(|data| !self.index_data.contains(data)) {
            return Some(tool_error(format!(
                "Tool '{name}' is not available: this index had no data for {} when \
semcode-mcp started. Restart semcode-mcp after the data is added.",
                data.capability()
            )));
        }
        if let Some(refusal) = refuse_unscopable_tool(name, args) {
            return Some(refusal);
        }

        Some(match name {
            "file_survey" => self.handle_file_survey(args).await,
            "find_function" => self.handle_find_function(args).await,
            "find_type" => self.handle_find_type(args).await,
            "find_callers" => self.handle_find_callers(args).await,
            "find_calls" => self.handle_find_calls(args).await,
            "find_implementors" => self.handle_find_implementors(args).await,
            "find_registrations" => self.handle_find_registrations(args).await,
            "find_data_accesses" => self.handle_find_data_accesses(args).await,
            "find_callchain" => self.handle_find_callchain(args).await,
            "diff_functions" => self.handle_diff_functions(args).await,
            "grep_functions" => self.handle_grep_functions(args).await,
            "vgrep_functions" => self.handle_vgrep_functions(args).await,
            "find_commit" => self.handle_find_commit(args).await,
            "vcommit_similar_commits" => self.handle_vcommit_similar_commits(args).await,
            "lore_search" => self.handle_lore_search(args).await,
            "dig" => self.handle_dig(args).await,
            "vlore_similar_emails" => self.handle_vlore_similar_emails(args).await,
            "indexing_status" => self.handle_indexing_status().await,
            "list_branches" => self.handle_list_branches().await,
            "compare_branches" => self.handle_compare_branches(args).await,
            _ => return None,
        })
    }

    // Lazy loading meta-tool handlers
    async fn handle_list_categories(&self) -> Value {
        let mut output = String::from("Available semcode tool categories:\n\n");

        for (i, cat) in self.available_categories().enumerate() {
            let tools: Vec<_> = self
                .category_tools(cat.name)
                .map(|tool| tool.name)
                .collect();
            output.push_str(&format!(
                "{}. {} - {}\n   Tools: {}\n\n",
                i + 1,
                cat.name,
                cat.description,
                tools.join(", ")
            ));
        }

        output.push_str("Use get_tools with a category name to see full tool schemas.");

        json!({
            "content": [{"type": "text", "text": output}]
        })
    }

    async fn handle_get_tools(&self, args: &Value) -> Value {
        let category = args["category"].as_str().unwrap_or("");

        // Find the category
        let cat = self.available_categories().find(|c| c.name == category);

        match cat {
            Some(category) => {
                // Collect full schemas for all tools in this category
                let tools: Vec<Value> = self
                    .category_tools(category.name)
                    .filter_map(|tool| get_tool_schema(tool.name))
                    .collect();

                // Return as JSON formatted text
                let output = serde_json::to_string_pretty(&json!({"tools": tools}))
                    .unwrap_or_else(|_| "Error formatting tools".to_string());

                json!({
                    "content": [{"type": "text", "text": output}]
                })
            }
            None => {
                let available: Vec<&str> = self.available_categories().map(|c| c.name).collect();
                json!({
                    "content": [{
                        "type": "text",
                        "text": format!(
                            "Unknown category: '{}'\nAvailable categories: {}",
                            category,
                            available.join(", ")
                        )
                    }]
                })
            }
        }
    }

    async fn handle_call_tool(&self, args: &Value) -> Value {
        let tool_name = args["tool_name"].as_str().unwrap_or("");
        let empty_obj = json!({});
        let tool_args = args.get("arguments").unwrap_or(&empty_obj);

        let text = match tool_name {
            "list_categories" | "get_tools" | "call_tool" => format!(
                "Cannot call meta-tool '{}' via call_tool. Use it directly.",
                tool_name
            ),
            _ => match self.run_tool(tool_name, tool_args).await {
                Some(result) => return result,
                None => format!(
                    "Unknown tool: '{}'\nUse list_categories and get_tools to discover available tools.",
                    tool_name
                ),
            },
        };
        json!({"content": [{"type": "text", "text": text}]})
    }

    // Tool implementation methods
    async fn handle_file_survey(&self, args: &Value) -> Value {
        let Some(path) = args["path"].as_str() else {
            return tool_error("path is required");
        };

        let workspace = std::path::Path::new(&self.git_repo_path);
        let result = match semcode::git::get_git_sha(workspace) {
            Ok(Some(git_sha)) => {
                // Current HEAD: the working copy represents it, so
                // candidate-level checks answer with no eager scan.
                semcode::file_survey::survey_file_json_with_references(
                    workspace,
                    std::path::Path::new(path),
                    &self.db,
                    &git_sha,
                )
                .await
            }
            Ok(None) => {
                semcode::file_survey::survey_file_json(workspace, std::path::Path::new(path))
            }
            Err(e) => Err(e),
        };

        match result {
            Ok(output) => json!({
                "content": [{"type": "text", "text": output}]
            }),
            Err(e) => tool_error(format!("Failed to survey file: {e}")),
        }
    }

    async fn handle_find_function(&self, args: &Value) -> Value {
        // Check if database is empty and return helpful message
        if let Some(refusal) = self.refuse_stale_index().await {
            return refusal;
        }
        if let Some(status_msg) = self.check_database_status().await {
            return json!({
                "content": [{"type": "text", "text": status_msg}]
            });
        }

        let name = args["name"].as_str().unwrap_or("");
        let git_sha_arg = args["git_sha"].as_str();
        let branch_arg = args["branch"].as_str();
        let git_sha = self.resolve_git_sha_or_branch(git_sha_arg, branch_arg);

        match mcp_query_function_or_macro(&self.db, name, &git_sha).await {
            Ok(output) => json!({
                "content": [{"type": "text", "text": truncate_output(output)}]
            }),
            Err(e) => tool_error(format!("Failed to find function: {}", e)),
        }
    }

    async fn handle_find_type(&self, args: &Value) -> Value {
        // Check if database is empty and return helpful message
        if let Some(refusal) = self.refuse_stale_index().await {
            return refusal;
        }
        if let Some(status_msg) = self.check_database_status().await {
            return json!({
                "content": [{"type": "text", "text": status_msg}]
            });
        }

        let name = args["name"].as_str().unwrap_or("");
        let git_sha_arg = args["git_sha"].as_str();
        let branch_arg = args["branch"].as_str();
        let git_sha = self.resolve_git_sha_or_branch(git_sha_arg, branch_arg);

        match mcp_query_type_or_typedef(&self.db, name, &git_sha).await {
            Ok(output) => json!({
                "content": [{"type": "text", "text": truncate_output(output)}]
            }),
            Err(e) => tool_error(format!("Failed to find type: {}", e)),
        }
    }

    async fn handle_find_callers(&self, args: &Value) -> Value {
        // Check if database is empty and return helpful message
        if let Some(refusal) = self.refuse_stale_index().await {
            return refusal;
        }
        if let Some(status_msg) = self.check_database_status().await {
            return json!({
                "content": [{"type": "text", "text": status_msg}]
            });
        }

        let name = args["name"].as_str().unwrap_or("");
        let git_sha_arg = args["git_sha"].as_str();
        let branch_arg = args["branch"].as_str();
        let git_sha = self.resolve_git_sha_or_branch(git_sha_arg, branch_arg);
        let pin = match context_for_scope(&self.db, args.get("scope")).await {
            Ok(pin) => pin,
            Err(refusal) => return tool_error(refusal),
        };

        match mcp_show_callers(&self.db, name, &git_sha, pin).await {
            Ok(output) => json!({
                "content": [{"type": "text", "text": truncate_output(output)}]
            }),
            Err(e) => tool_error(format!("Failed to find callers: {}", e)),
        }
    }

    async fn handle_find_implementors(&self, args: &Value) -> Value {
        if let Some(refusal) = self.refuse_stale_index().await {
            return refusal;
        }
        if let Some(status_msg) = self.check_database_status().await {
            return json!({
                "content": [{"type": "text", "text": status_msg}]
            });
        }

        let container_type = args["container_type"].as_str().unwrap_or("");
        let container_type = container_type
            .strip_prefix("struct ")
            .unwrap_or(container_type);
        let member = args["member"].as_str().unwrap_or("");
        let git_sha =
            self.resolve_git_sha_or_branch(args["git_sha"].as_str(), args["branch"].as_str());

        match self
            .db
            .find_registrations_for_slot_git_aware(container_type, member, &git_sha)
            .await
        {
            Ok(found) => {
                let mut text = format!("Functions installed in {container_type}::{member}\n");
                if found.is_empty() {
                    text.push_str("Info: nothing is installed in that member\n");
                    text.push_str(&semcode::coverage::csharp_data_note(&self.db, &git_sha).await);
                }
                for (i, registration) in found.iter().enumerate() {
                    text.push_str(&format!(
                        "  {}. {} at {}:{} [{}]\n",
                        i + 1,
                        registration.target,
                        registration.file_path,
                        registration.line,
                        registration.kind.as_str()
                    ));
                }
                json!({"content": [{"type": "text", "text": truncate_output(text)}]})
            }
            Err(e) => tool_error(format!("Failed to find implementors: {}", e)),
        }
    }

    async fn handle_find_registrations(&self, args: &Value) -> Value {
        if let Some(refusal) = self.refuse_stale_index().await {
            return refusal;
        }
        if let Some(status_msg) = self.check_database_status().await {
            return json!({
                "content": [{"type": "text", "text": status_msg}]
            });
        }

        let name = args["name"].as_str().unwrap_or("");
        let git_sha =
            self.resolve_git_sha_or_branch(args["git_sha"].as_str(), args["branch"].as_str());

        match self
            .db
            .find_registrations_of_git_aware(name, &git_sha)
            .await
        {
            Ok(found) => {
                let mut text = format!("Where {name} is installed\n");
                if found.is_empty() {
                    text.push_str("Info: it is not installed in any struct member");
                    text.push_str(&absence_suffix(&self.db, &git_sha).await);
                    text.push('\n');
                    text.push_str(&semcode::coverage::csharp_data_note(&self.db, &git_sha).await);
                }
                for (i, registration) in found.iter().enumerate() {
                    text.push_str(&format!(
                        "  {}. {}::{} at {}:{} [{}]\n",
                        i + 1,
                        registration.container_type,
                        registration.member,
                        registration.file_path,
                        registration.line,
                        registration.kind.as_str()
                    ));
                }
                json!({"content": [{"type": "text", "text": truncate_output(text)}]})
            }
            Err(e) => tool_error(format!("Failed to find registrations: {}", e)),
        }
    }

    async fn handle_find_data_accesses(&self, args: &Value) -> Value {
        if let Some(refusal) = self.refuse_stale_index().await {
            return refusal;
        }
        if let Some(status_msg) = self.check_database_status().await {
            return json!({
                "content": [{"type": "text", "text": status_msg}]
            });
        }

        let name = args["name"].as_str().unwrap_or("");
        let git_sha =
            self.resolve_git_sha_or_branch(args["git_sha"].as_str(), args["branch"].as_str());
        // Data rows are syntactic facts: the scope is validated, and names
        // the build the answer is read in, but selects no rows out of it.
        if let Err(refusal) = context_for_scope(&self.db, args.get("scope")).await {
            return tool_error(refusal);
        }

        match self
            .db
            .find_data_accesses_by_name_git_aware(name, &git_sha)
            .await
        {
            Ok(found) => {
                let mut output = semcode::callchain::render_data_accesses(&found, name, false);
                output.push_str(&semcode::coverage::csharp_data_note(&self.db, &git_sha).await);
                json!({"content": [{"type": "text", "text": truncate_output(output)}]})
            }
            Err(e) => tool_error(format!("Failed to find data accesses: {e}")),
        }
    }

    async fn handle_find_calls(&self, args: &Value) -> Value {
        // Check if database is empty and return helpful message
        if let Some(refusal) = self.refuse_stale_index().await {
            return refusal;
        }
        if let Some(status_msg) = self.check_database_status().await {
            return json!({
                "content": [{"type": "text", "text": status_msg}]
            });
        }

        let name = args["name"].as_str().unwrap_or("");
        let git_sha_arg = args["git_sha"].as_str();
        let branch_arg = args["branch"].as_str();
        let git_sha = self.resolve_git_sha_or_branch(git_sha_arg, branch_arg);
        let pin = match context_for_scope(&self.db, args.get("scope")).await {
            Ok(pin) => pin,
            Err(refusal) => return tool_error(refusal),
        };

        match mcp_show_calls(&self.db, name, &git_sha, pin).await {
            Ok(output) => json!({
                "content": [{"type": "text", "text": truncate_output(output)}]
            }),
            Err(e) => tool_error(format!("Failed to find calls: {}", e)),
        }
    }

    async fn handle_find_callchain(&self, args: &Value) -> Value {
        // Check if database is empty and return helpful message
        if let Some(refusal) = self.refuse_stale_index().await {
            return refusal;
        }
        if let Some(status_msg) = self.check_database_status().await {
            return json!({
                "content": [{"type": "text", "text": status_msg}]
            });
        }

        let name = args["name"].as_str().unwrap_or("");
        let git_sha_arg = args["git_sha"].as_str();
        let branch_arg = args["branch"].as_str();
        let git_sha = self.resolve_git_sha_or_branch(git_sha_arg, branch_arg);
        let pin = match context_for_scope(&self.db, args.get("scope")).await {
            Ok(pin) => pin,
            Err(refusal) => return tool_error(refusal),
        };

        // Parse the new parameters with same defaults as query tool
        let up_levels = args["up_levels"].as_u64().unwrap_or(2) as usize;
        let down_levels = args["down_levels"].as_u64().unwrap_or(3) as usize;
        let calls_limit = args["calls_limit"].as_u64().unwrap_or(15) as usize;

        // Apply same logic as query tool: convert 0 to 15 for practical limits (except calls_limit)
        let up_levels = if up_levels == 0 { 15 } else { up_levels };
        let down_levels = if down_levels == 0 { 15 } else { down_levels };

        match mcp_show_callchain_with_limits(
            &self.db,
            name,
            &git_sha,
            up_levels,
            down_levels,
            calls_limit,
            pin,
        )
        .await
        {
            Ok(output) => json!({
                "content": [{"type": "text", "text": truncate_output(output)}]
            }),
            Err(e) => tool_error(format!("Failed to find callchain: {}", e)),
        }
    }

    async fn handle_diff_functions(&self, args: &Value) -> Value {
        let diff_content = args["diff_content"].as_str().unwrap_or("");

        match mcp_diff_functions(diff_content).await {
            Ok(output) => json!({
                "content": [{"type": "text", "text": truncate_output(output)}]
            }),
            Err(e) => tool_error(format!("Failed to extract functions from diff: {}", e)),
        }
    }

    async fn handle_grep_functions(&self, args: &Value) -> Value {
        // Check if database is empty and return helpful message
        if let Some(refusal) = self.refuse_stale_index().await {
            return refusal;
        }
        if let Some(status_msg) = self.check_database_status().await {
            return json!({
                "content": [{"type": "text", "text": status_msg}]
            });
        }

        let pattern = args["pattern"].as_str().unwrap_or("");
        let verbose = args["verbose"].as_bool().unwrap_or(false);
        let git_sha_arg = args["git_sha"].as_str();
        let branch_arg = args["branch"].as_str();
        let path_pattern = args["path_pattern"].as_str();
        let limit = args["limit"].as_u64().unwrap_or(100) as usize;

        let git_sha = self.resolve_git_sha_or_branch(git_sha_arg, branch_arg);

        match mcp_grep_function_bodies(&self.db, pattern, verbose, path_pattern, limit, &git_sha)
            .await
        {
            Ok(output) => json!({
                "content": [{"type": "text", "text": truncate_output(output)}]
            }),
            Err(e) => tool_error(format!("Failed to search function bodies: {}", e)),
        }
    }

    async fn handle_vgrep_functions(&self, args: &Value) -> Value {
        // Check if database is empty and return helpful message
        if let Some(refusal) = self.refuse_stale_index().await {
            return refusal;
        }
        if let Some(status_msg) = self.check_database_status().await {
            return json!({
                "content": [{"type": "text", "text": status_msg}]
            });
        }

        let query_text = args["query_text"].as_str().unwrap_or("");
        let git_sha_arg = args["git_sha"].as_str();
        let branch_arg = args["branch"].as_str();
        let path_pattern = args["path_pattern"].as_str();
        let limit = args["limit"].as_u64().unwrap_or(10) as usize;

        let _git_sha = self.resolve_git_sha_or_branch(git_sha_arg, branch_arg);

        match mcp_vgrep_similar_functions(
            &self.db,
            query_text,
            limit,
            path_pattern,
            &self.model_path,
        )
        .await
        {
            Ok(output) => json!({
                "content": [{"type": "text", "text": truncate_output(output)}]
            }),
            Err(e) => tool_error(format!("Failed to search similar functions: {}", e)),
        }
    }

    async fn handle_find_commit(&self, args: &Value) -> Value {
        let git_ref = args["git_ref"].as_str();
        let git_range = args["git_range"].as_str();

        // Extract author_patterns array
        let author_patterns: Vec<String> = args["author_patterns"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        // Extract subject_patterns array
        let subject_patterns: Vec<String> = args["subject_patterns"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        // Extract regex_patterns array
        let regex_patterns: Vec<String> = args["regex_patterns"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        // Extract symbol_patterns array
        let symbol_patterns: Vec<String> = args["symbol_patterns"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        // Extract path_patterns array
        let path_patterns: Vec<String> = args["path_patterns"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        let reachable_sha = args["reachable_sha"].as_str();
        let verbose = args["verbose"].as_bool().unwrap_or(false);
        let page = args["page"].as_u64().map(|p| p as usize);

        // Generate a query key for caching
        let query_key = format!(
            "commit:{}:{}:{}:{}:{}:{}:{}:{}:{}",
            git_ref.unwrap_or(""),
            git_range.unwrap_or(""),
            author_patterns.join("|"),
            subject_patterns.join("|"),
            regex_patterns.join("|"),
            symbol_patterns.join("|"),
            path_patterns.join("|"),
            reachable_sha.unwrap_or(""),
            verbose
        );

        let git_repo_path = self.git_repo_path.as_str();

        // Check if git_range is provided
        if let Some(range) = git_range {
            // Show commit range
            let params = CommitFilterParams {
                verbose,
                author_patterns: &author_patterns,
                subject_patterns: &subject_patterns,
                regex_patterns: &regex_patterns,
                symbol_patterns: &symbol_patterns,
                path_patterns: &path_patterns,
                reachable_sha,
                git_repo_path,
            };
            match mcp_show_commit_range(&self.db, range, &params).await {
                Ok(output) => {
                    let (result, _paginated) = self.page_cache.get_page(&query_key, &output, page);
                    json!({
                        "content": [{"type": "text", "text": truncate_output(result)}]
                    })
                }
                Err(e) => tool_error(format!("Failed to find commits in range: {}", e)),
            }
        } else if let Some(git_ref_str) = git_ref {
            // Show single commit
            let params = CommitFilterParams {
                verbose,
                author_patterns: &author_patterns,
                subject_patterns: &subject_patterns,
                regex_patterns: &regex_patterns,
                symbol_patterns: &symbol_patterns,
                path_patterns: &path_patterns,
                reachable_sha,
                git_repo_path,
            };
            match mcp_show_commit_metadata(&self.db, git_ref_str, &params).await {
                Ok(output) => {
                    let (result, _paginated) = self.page_cache.get_page(&query_key, &output, page);
                    json!({
                        "content": [{"type": "text", "text": truncate_output(result)}]
                    })
                }
                Err(e) => tool_error(format!("Failed to find commit: {}", e)),
            }
        } else {
            // Neither git_ref nor git_range provided - show all commits from database
            let params = CommitFilterParams {
                verbose,
                author_patterns: &author_patterns,
                subject_patterns: &subject_patterns,
                regex_patterns: &regex_patterns,
                symbol_patterns: &symbol_patterns,
                path_patterns: &path_patterns,
                reachable_sha,
                git_repo_path,
            };
            match mcp_show_all_commits(&self.db, &params).await {
                Ok(output) => {
                    let (result, _paginated) = self.page_cache.get_page(&query_key, &output, page);
                    json!({
                        "content": [{"type": "text", "text": truncate_output(result)}]
                    })
                }
                Err(e) => tool_error(format!("Failed to find commits: {}", e)),
            }
        }
    }

    async fn handle_vcommit_similar_commits(&self, args: &Value) -> Value {
        let query_text = args["query_text"].as_str().unwrap_or("");
        let git_range = args["git_range"].as_str();

        // Extract author_patterns array
        let author_patterns: Vec<String> = args["author_patterns"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        // Extract subject_patterns array
        let subject_patterns: Vec<String> = args["subject_patterns"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        // Extract regex_patterns array
        let regex_patterns: Vec<String> = args["regex_patterns"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        // Extract symbol_patterns array
        let symbol_patterns: Vec<String> = args["symbol_patterns"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        // Extract path_patterns array
        let path_patterns: Vec<String> = args["path_patterns"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        let reachable_sha = args["reachable_sha"].as_str();
        let limit = args["limit"].as_u64().unwrap_or(10) as usize;
        let page = args["page"].as_u64().map(|p| p as usize);

        // Generate a query key for caching
        let query_key = format!(
            "vcommit:{}:{}:{}:{}:{}:{}:{}:{}:{}",
            query_text,
            git_range.unwrap_or(""),
            author_patterns.join("|"),
            subject_patterns.join("|"),
            regex_patterns.join("|"),
            symbol_patterns.join("|"),
            path_patterns.join("|"),
            reachable_sha.unwrap_or(""),
            limit
        );

        let git_repo_path = self.git_repo_path.as_str();

        let params = VCommitParams {
            query_text,
            limit,
            author_patterns: &author_patterns,
            subject_patterns: &subject_patterns,
            regex_patterns: &regex_patterns,
            symbol_patterns: &symbol_patterns,
            path_patterns: &path_patterns,
            git_range,
            reachable_sha,
            git_repo_path,
            model_path: &self.model_path,
        };
        match mcp_vcommit_similar_commits(&self.db, &params).await {
            Ok(output) => {
                let (result, _paginated) = self.page_cache.get_page(&query_key, &output, page);
                json!({
                    "content": [{"type": "text", "text": truncate_output(result)}]
                })
            }
            Err(e) => tool_error(format!("Failed to search similar commits: {}", e)),
        }
    }

    async fn handle_lore_search(&self, args: &Value) -> Value {
        let verbose = args["verbose"].as_bool().unwrap_or(false) as usize; // Convert to usize for function signature
        let show_thread = args["show_thread"].as_bool().unwrap_or(false);
        let show_replies = args["show_replies"].as_bool().unwrap_or(false);
        let mbox_output = args["mbox"].as_bool().unwrap_or(false);
        let limit = args["limit"].as_u64().unwrap_or(100) as usize;
        let page = args["page"].as_u64().map(|p| p as usize);

        // Parse date filters if provided
        let since_date_str = args["since_date"].as_str();
        let until_date_str = args["until_date"].as_str();

        let since_date = if let Some(date_str) = since_date_str {
            match semcode::date_utils::parse_date(date_str) {
                Ok(parsed) => Some(parsed),
                Err(e) => {
                    return tool_error(format!("Invalid --since date '{}': {}", date_str, e));
                }
            }
        } else {
            None
        };

        let until_date = if let Some(date_str) = until_date_str {
            match semcode::date_utils::parse_date(date_str) {
                Ok(parsed) => Some(parsed),
                Err(e) => {
                    return tool_error(format!("Invalid --until date '{}': {}", date_str, e));
                }
            }
        } else {
            None
        };

        // Extract pattern arrays (same logic as query tool)
        let from_patterns: Vec<String> = args["from_patterns"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        let subject_patterns: Vec<String> = args["subject_patterns"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        let body_patterns: Vec<String> = args["body_patterns"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        let symbols_patterns: Vec<String> = args["symbols_patterns"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        let recipients_patterns: Vec<String> = args["recipients_patterns"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        let message_id = args["message_id"].as_str();

        let query_key = tool_page_cache_key("lore", args);

        // Handle message_id lookup (same as query tool's -m flag)
        if let Some(msg_id) = message_id {
            match mcp_lore_get_by_message_id(
                &self.db,
                msg_id,
                verbose,
                show_thread,
                show_replies,
                mbox_output,
            )
            .await
            {
                Ok(output) => {
                    let (result, _paginated) = self.page_cache.get_page(&query_key, &output, page);
                    json!({
                        "content": [{"type": "text", "text": truncate_output(result)}]
                    })
                }
                Err(e) => tool_error(format!("Failed to lookup lore email: {}", e)),
            }
        } else {
            // Multi-field search (same as query tool's lore command with multiple -f/-s/-b/-g/-t flags)
            let search_params = LoreSearchParams {
                from_patterns: &from_patterns,
                subject_patterns: &subject_patterns,
                body_patterns: &body_patterns,
                symbols_patterns: &symbols_patterns,
                recipients_patterns: &recipients_patterns,
                limit,
                verbose,
                show_thread,
                show_replies,
                since_date: since_date.as_deref(),
                until_date: until_date.as_deref(),
                mbox_output,
            };
            match mcp_lore_search_multi_field(&self.db, &search_params).await {
                Ok(output) => {
                    let (result, _paginated) = self.page_cache.get_page(&query_key, &output, page);
                    json!({
                        "content": [{"type": "text", "text": truncate_output(result)}]
                    })
                }
                Err(e) => tool_error(format!("Failed to search lore emails: {}", e)),
            }
        }
    }

    async fn handle_dig(&self, args: &Value) -> Value {
        let commit = args["commit"].as_str().unwrap_or("");
        let verbose = args["verbose"].as_bool().unwrap_or(false) as usize;
        let show_all = args["show_all"].as_bool().unwrap_or(false);
        let show_thread = args["show_thread"].as_bool().unwrap_or(false);
        let show_replies = args["show_replies"].as_bool().unwrap_or(false);
        let page = args["page"].as_u64().map(|p| p as usize);

        // Parse date filters if provided
        let since_date_str = args["since_date"].as_str();
        let until_date_str = args["until_date"].as_str();

        let since_date = if let Some(date_str) = since_date_str {
            match semcode::date_utils::parse_date(date_str) {
                Ok(parsed) => Some(parsed),
                Err(e) => {
                    return tool_error(format!("Invalid --since date '{}': {}", date_str, e));
                }
            }
        } else {
            None
        };

        let until_date = if let Some(date_str) = until_date_str {
            match semcode::date_utils::parse_date(date_str) {
                Ok(parsed) => Some(parsed),
                Err(e) => {
                    return tool_error(format!("Invalid --until date '{}': {}", date_str, e));
                }
            }
        } else {
            None
        };

        // Generate a query key for caching
        let query_key = format!(
            "dig:{}:{}:{}:{}:{}:{}:{}",
            commit,
            verbose,
            show_all,
            show_thread,
            show_replies,
            since_date.as_deref().unwrap_or(""),
            until_date.as_deref().unwrap_or("")
        );

        let git_repo_path = self.git_repo_path.as_str();

        let params = DigLoreParams {
            commit_ish: commit,
            git_repo_path,
            verbose,
            show_all,
            show_thread,
            show_replies,
            since_date: since_date.as_deref(),
            until_date: until_date.as_deref(),
        };
        match mcp_dig_lore_by_commit(&self.db, &params).await {
            Ok(output) => {
                let (result, _paginated) = self.page_cache.get_page(&query_key, &output, page);
                json!({
                    "content": [{"type": "text", "text": truncate_output(result)}]
                })
            }
            Err(e) => tool_error(format!("Failed to search lore emails for commit: {}", e)),
        }
    }

    async fn handle_vlore_similar_emails(&self, args: &Value) -> Value {
        let query_text = args["query_text"].as_str().unwrap_or("");

        // Extract from_patterns array
        let from_patterns: Vec<String> = args["from_patterns"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        // Extract subject_patterns array
        let subject_patterns: Vec<String> = args["subject_patterns"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        // Extract body_patterns array
        let body_patterns: Vec<String> = args["body_patterns"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        // Extract symbols_patterns array
        let symbols_patterns: Vec<String> = args["symbols_patterns"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        // Extract recipients_patterns array
        let recipients_patterns: Vec<String> = args["recipients_patterns"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        let limit = args["limit"].as_u64().unwrap_or(20) as usize;
        let page = args["page"].as_u64().map(|p| p as usize);

        // Parse date filters if provided
        let since_date_str = args["since_date"].as_str();
        let until_date_str = args["until_date"].as_str();

        let since_date = if let Some(date_str) = since_date_str {
            match semcode::date_utils::parse_date(date_str) {
                Ok(parsed) => Some(parsed),
                Err(e) => {
                    return tool_error(format!("Invalid --since date '{}': {}", date_str, e));
                }
            }
        } else {
            None
        };

        let until_date = if let Some(date_str) = until_date_str {
            match semcode::date_utils::parse_date(date_str) {
                Ok(parsed) => Some(parsed),
                Err(e) => {
                    return tool_error(format!("Invalid --until date '{}': {}", date_str, e));
                }
            }
        } else {
            None
        };

        let query_key = tool_page_cache_key("vlore", args);

        let params = VLoreParams {
            query_text,
            limit,
            from_patterns: &from_patterns,
            subject_patterns: &subject_patterns,
            body_patterns: &body_patterns,
            symbols_patterns: &symbols_patterns,
            recipients_patterns: &recipients_patterns,
            since_date: since_date.as_deref(),
            until_date: until_date.as_deref(),
            model_path: &self.model_path,
        };
        match mcp_vlore_similar_emails(&self.db, &params).await {
            Ok(output) => {
                let (result, _paginated) = self.page_cache.get_page(&query_key, &output, page);
                json!({
                    "content": [{"type": "text", "text": truncate_output(result)}]
                })
            }
            Err(e) => tool_error(format!("Failed to search similar lore emails: {}", e)),
        }
    }

    async fn handle_indexing_status(&self) -> Value {
        let state = self.indexing_state.lock().await;

        let status_text = match &state.status {
            IndexingStatus::NotStarted => "Not started".to_string(),
            IndexingStatus::InProgress {
                phase,
                current,
                total,
            } => {
                if let Some(total_count) = total {
                    format!("{} ({}/{})", phase, current, total_count)
                } else {
                    format!("{} ({})", phase, current)
                }
            }
            IndexingStatus::Completed { files_processed } => {
                format!("Completed ({} files processed)", files_processed)
            }
            IndexingStatus::Failed { error } => {
                format!("Failed: {}", error)
            }
        };

        let elapsed = if let Some(started) = state.started_at {
            if let Some(completed) = state.completed_at {
                completed
                    .duration_since(started)
                    .map(|d| format!("{:.2}s", d.as_secs_f64()))
                    .unwrap_or_else(|_| "N/A".to_string())
            } else {
                std::time::SystemTime::now()
                    .duration_since(started)
                    .map(|d| format!("{:.2}s (ongoing)", d.as_secs_f64()))
                    .unwrap_or_else(|_| "N/A".to_string())
            }
        } else {
            "N/A".to_string()
        };

        let mut result = "=== Indexing Status ===\n\n".to_string();
        result.push_str(&format!("Status: {}\n", status_text));
        if let Some(sha) = &state.git_sha {
            result.push_str(&format!("Git SHA: {}\n", &sha[..8.min(sha.len())]));
        }
        result.push_str(&format!("Elapsed time: {}\n", elapsed));

        json!({
            "content": [{"type": "text", "text": result}]
        })
    }

    async fn handle_list_branches(&self) -> Value {
        match self.db.list_indexed_branches().await {
            Ok(branches) => {
                let mut output = "=== Indexed Branches ===\n\n".to_string();
                let mut names = HashSet::with_capacity(branches.len());
                let mut structured_branches = Vec::with_capacity(branches.len());

                if branches.is_empty() {
                    output.push_str("No branches have been indexed yet.\n");
                    output.push_str("Use 'semcode-index --branch <name>' to index a branch.\n");
                } else {
                    for branch in &branches {
                        if !names.insert(branch.branch_name.as_str()) {
                            return tool_error("Indexed branch data contains duplicate names");
                        }
                        structured_branches.push(json!({
                            "name": branch.branch_name,
                            "commit": branch.tip_commit,
                            "indexed_at": branch.indexed_at
                        }));

                        // Check if branch is up-to-date
                        let status =
                            match git::resolve_branch(&self.git_repo_path, &branch.branch_name) {
                                Ok(current_tip) => {
                                    if current_tip == branch.tip_commit {
                                        "up-to-date"
                                    } else {
                                        "outdated"
                                    }
                                }
                                Err(_) => "unknown",
                            };

                        let remote_info = branch
                            .remote
                            .as_ref()
                            .map(|r| format!(" [{}]", r))
                            .unwrap_or_default();

                        output.push_str(&format!(
                            "  {} ({}){}\n",
                            branch.branch_name,
                            &branch.tip_commit[..8.min(branch.tip_commit.len())],
                            remote_info
                        ));
                        output.push_str(&format!("    Status: {}\n", status));
                        let indexed_at = chrono::DateTime::from_timestamp(branch.indexed_at, 0)
                            .map(|t| t.format("%Y-%m-%d %H:%M:%S UTC").to_string())
                            .unwrap_or_else(|| branch.indexed_at.to_string());
                        output.push_str(&format!("    Indexed: {}\n\n", indexed_at));
                    }

                    output.push_str(&format!("Total: {} branch(es) indexed\n", branches.len()));
                }

                json!({
                    "content": [{"type": "text", "text": output}],
                    "structuredContent": {
                        "version": 1,
                        "branches": structured_branches
                    }
                })
            }
            Err(e) => tool_error(format!("Failed to list branches: {}", e)),
        }
    }

    async fn handle_compare_branches(&self, args: &Value) -> Value {
        let branch1 = args["branch1"].as_str().unwrap_or("");
        let branch2 = args["branch2"].as_str().unwrap_or("");

        if branch1.is_empty() || branch2.is_empty() {
            return tool_error("Both branch1 and branch2 are required");
        }

        // Resolve both branches to SHAs
        let sha1 = match git::resolve_branch(&self.git_repo_path, branch1) {
            Ok(sha) => sha,
            Err(e) => {
                return tool_error(format!("Cannot resolve branch '{}': {}", branch1, e));
            }
        };
        let sha2 = match git::resolve_branch(&self.git_repo_path, branch2) {
            Ok(sha) => sha,
            Err(e) => {
                return tool_error(format!("Cannot resolve branch '{}': {}", branch2, e));
            }
        };

        let mut output = format!("=== Branch Comparison: {} vs {} ===\n\n", branch1, branch2);

        // Show branch tips
        output.push_str("Branch Tips:\n");
        output.push_str(&format!("  {}: {}\n", branch1, &sha1[..12.min(sha1.len())]));
        output.push_str(&format!(
            "  {}: {}\n\n",
            branch2,
            &sha2[..12.min(sha2.len())]
        ));

        // Try to find merge base
        match git::find_merge_base(&self.git_repo_path, &sha1, &sha2) {
            Ok(merge_base) => {
                output.push_str(&format!(
                    "Merge Base: {}\n",
                    &merge_base[..12.min(merge_base.len())]
                ));

                // Show which branch is ahead
                if merge_base == sha1 {
                    output.push_str(&format!("\n{} is behind {}\n", branch1, branch2));
                } else if merge_base == sha2 {
                    output.push_str(&format!("\n{} is behind {}\n", branch2, branch1));
                } else {
                    output.push_str("\nBranches have diverged from merge base\n");
                }
            }
            Err(e) => {
                output.push_str(&format!("Could not find merge base: {}\n", e));
            }
        }

        // Check indexing status for both branches
        output.push_str("\nIndexing Status:\n");
        match self.db.get_indexed_branch_info(branch1).await {
            Ok(Some(info)) => {
                let status = if info.tip_commit == sha1 {
                    "up-to-date"
                } else {
                    "outdated"
                };
                output.push_str(&format!(
                    "  {}: {} (indexed at {})\n",
                    branch1,
                    status,
                    &info.tip_commit[..8.min(info.tip_commit.len())]
                ));
            }
            Ok(None) => {
                output.push_str(&format!("  {}: not indexed\n", branch1));
            }
            Err(_) => {
                output.push_str(&format!("  {}: unknown\n", branch1));
            }
        }
        match self.db.get_indexed_branch_info(branch2).await {
            Ok(Some(info)) => {
                let status = if info.tip_commit == sha2 {
                    "up-to-date"
                } else {
                    "outdated"
                };
                output.push_str(&format!(
                    "  {}: {} (indexed at {})\n",
                    branch2,
                    status,
                    &info.tip_commit[..8.min(info.tip_commit.len())]
                ));
            }
            Ok(None) => {
                output.push_str(&format!("  {}: not indexed\n", branch2));
            }
            Err(_) => {
                output.push_str(&format!("  {}: unknown\n", branch2));
            }
        }

        json!({
            "content": [{"type": "text", "text": output}]
        })
    }
}

async fn mcp_diff_functions(diff_content: &str) -> Result<String> {
    use semcode::diffdump::parse_unified_diff;
    use std::io::Write;

    let mut buffer = Vec::new();

    // Parse the unified diff to extract both modified and called functions
    let parse_result = parse_unified_diff(diff_content)?;

    writeln!(
        buffer,
        "============================================================"
    )?;
    writeln!(buffer, "                  DIFF FUNCTION ANALYSIS")?;
    writeln!(
        buffer,
        "============================================================"
    )?;

    if parse_result.modified_functions.is_empty() && parse_result.called_functions.is_empty() {
        writeln!(buffer, "Result: No function modifications found in diff")?;
        return Ok(String::from_utf8_lossy(&buffer).to_string());
    }

    // Display modified functions
    if !parse_result.modified_functions.is_empty() {
        writeln!(
            buffer,
            "\nMODIFIED: {} functions:",
            parse_result.modified_functions.len()
        )?;
        let mut sorted_modified: Vec<_> = parse_result.modified_functions.iter().collect();
        sorted_modified.sort();
        for func_name in sorted_modified {
            writeln!(buffer, "  ● {func_name}")?;
        }
    }

    // Display called functions
    if !parse_result.called_functions.is_empty() {
        writeln!(
            buffer,
            "\nCALLED: {} functions:",
            parse_result.called_functions.len()
        )?;
        let mut sorted_called: Vec<_> = parse_result.called_functions.iter().collect();
        sorted_called.sort();
        for func_name in sorted_called {
            // Skip if it's already in modified functions to avoid duplication
            if !parse_result.modified_functions.contains(func_name) {
                writeln!(buffer, "  ○ {func_name}")?;
            }
        }
    }

    // Summary
    let total_unique = parse_result.modified_functions.len()
        + parse_result
            .called_functions
            .iter()
            .filter(|f| !parse_result.modified_functions.contains(*f))
            .count();

    writeln!(
        buffer,
        "\n============================================================"
    )?;
    writeln!(
        buffer,
        "SUMMARY: {} modified, {} called, {} total unique functions",
        parse_result.modified_functions.len(),
        parse_result.called_functions.len(),
        total_unique
    )?;
    writeln!(
        buffer,
        "============================================================"
    )?;

    Ok(String::from_utf8_lossy(&buffer).to_string())
}

async fn mcp_grep_function_bodies(
    db: &DatabaseManager,
    pattern: &str,
    verbose: bool,
    path_pattern: Option<&str>,
    limit: usize,
    git_sha: &str,
) -> Result<String> {
    use std::io::Write;

    let mut buffer = Vec::new();

    // Show search parameters like the query tool does
    match (path_pattern, limit) {
        (Some(path_regex), 0) => writeln!(
            buffer,
            "Searching function bodies for pattern: {pattern} (filtering paths matching: {path_regex}, unlimited) at git commit {git_sha}"
        )?,
        (Some(path_regex), n) => writeln!(
            buffer,
            "Searching function bodies for pattern: {pattern} (filtering paths matching: {path_regex}, limit: {n}) at git commit {git_sha}"
        )?,
        (None, 0) => writeln!(
            buffer,
            "Searching function bodies for pattern: {pattern} (unlimited) at git commit {git_sha}"
        )?,
        (None, n) => writeln!(
            buffer,
            "Searching function bodies for pattern: {pattern} (limit: {n}) at git commit {git_sha}"
        )?,
    }

    // Perform regex search on function bodies using LanceDB (git-aware)
    let (matching_functions, limit_hit) = db
        .grep_function_bodies_git_aware(pattern, path_pattern, limit, git_sha)
        .await?;

    if matching_functions.is_empty() {
        writeln!(
            buffer,
            "Info: No functions found matching pattern '{pattern}'\n{}{}",
            semcode::coverage::BODY_GREP_SCOPE,
            absence_suffix(db, git_sha).await
        )?;
        return Ok(String::from_utf8_lossy(&buffer).to_string());
    }

    // Show warning if limit was hit
    if limit_hit {
        writeln!(
            buffer,
            "Warning: grep warning: limit hit ({} results)",
            matching_functions.len()
        )?;
    }

    if verbose {
        // Verbose mode: show full function bodies (original behavior)
        writeln!(
            buffer,
            "\nFound {} function(s) matching pattern:",
            matching_functions.len()
        )?;
        writeln!(
            buffer,
            "============================================================"
        )?;

        for func in &matching_functions {
            writeln!(buffer, "\nFunction: {}:{}", func.name, func.line_start)?;
            writeln!(buffer, "File: {}", func.file_path)?;
            writeln!(buffer, "File SHA: {}", func.git_file_hash)?;

            // Show the function body with the matching pattern highlighted
            writeln!(buffer, "\nFunction Body:")?;
            writeln!(
                buffer,
                "────────────────────────────────────────────────────────────"
            )?;

            // Split function body into lines and show with line numbers relative to function start
            let lines: Vec<&str> = func.body.lines().collect();
            for (i, line) in lines.iter().enumerate() {
                let line_num = func.line_start + i as u32;
                writeln!(buffer, "{line_num:4}: {line}")?;
            }

            writeln!(
                buffer,
                "────────────────────────────────────────────────────────────"
            )?;
        }
    } else {
        // Default mode: show only matching lines with file:function: prefix
        writeln!(
            buffer,
            "\nFound {} matching line(s):",
            matching_functions.len()
        )?;

        // Compile regex for line matching
        let regex = match regex::Regex::new(pattern) {
            Ok(re) => re,
            Err(e) => {
                writeln!(buffer, "Error: Invalid regex pattern '{pattern}': {e}")?;
                return Ok(String::from_utf8_lossy(&buffer).to_string());
            }
        };

        let mut total_matches = 0;

        for func in &matching_functions {
            let lines: Vec<&str> = func.body.lines().collect();

            for (i, line) in lines.iter().enumerate() {
                if regex.is_match(line) {
                    let line_num = func.line_start + i as u32;
                    writeln!(
                        buffer,
                        "{}:{}:{}: {}",
                        func.file_path,
                        func.name,
                        line_num,
                        line.trim()
                    )?;
                    total_matches += 1;
                }
            }
        }

        if total_matches == 0 {
            writeln!(
                buffer,
                "Info: Functions matched pattern but no individual lines matched"
            )?;
        }
    }

    writeln!(
        buffer,
        "\nSummary: Total function matches: {}",
        matching_functions.len()
    )?;
    Ok(String::from_utf8_lossy(&buffer).to_string())
}

async fn mcp_vgrep_similar_functions(
    db: &DatabaseManager,
    query_text: &str,
    limit: usize,
    path_pattern: Option<&str>,
    model_path: &Option<String>,
) -> Result<String> {
    use semcode::CodeVectorizer;
    use std::io::Write;

    let mut buffer = Vec::new();

    // Show search parameters like the query tool does
    match path_pattern {
        Some(pattern) => writeln!(
            buffer,
            "Searching for functions similar to: {query_text} (filtering files matching: {pattern}, limit: {limit})"
        )?,
        None => writeln!(
            buffer,
            "Searching for functions similar to: {query_text} (limit: {limit})"
        )?,
    }

    // Initialize vectorizer
    writeln!(buffer, "Initializing vectorizer...")?;
    let vectorizer = match CodeVectorizer::new_with_config(false, model_path.clone()).await {
        Ok(v) => v,
        Err(e) => {
            writeln!(buffer, "Error: Failed to initialize vectorizer: {e}")?;
            writeln!(
                buffer,
                "Make sure you have a model available. Use --model-path to specify a custom model."
            )?;
            return Ok(String::from_utf8_lossy(&buffer).to_string());
        }
    };

    // Generate vector for query text
    writeln!(buffer, "Generating query vector...")?;
    let query_vector = match vectorizer.vectorize_code(query_text) {
        Ok(v) => v,
        Err(e) => {
            writeln!(buffer, "Error: Failed to generate vector for query: {e}")?;
            return Ok(String::from_utf8_lossy(&buffer).to_string());
        }
    };

    // Search for similar functions with scores (no database-level filtering)
    // We'll apply path filtering as post-processing, same as grep command
    let search_limit = if path_pattern.is_some() {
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
            writeln!(buffer, "Info: No similar functions found")?;
            writeln!(
                buffer,
                "Make sure vectors have been generated with 'semcode-index --vectors'"
            )?;
        }
        Ok(matches) => {
            // Apply path filtering if provided (same approach as grep command)
            let final_matches = if let Some(path_regex) = path_pattern {
                match regex::Regex::new(path_regex) {
                    Ok(path_re) => {
                        let original_count = matches.len();
                        let filtered: Vec<_> = matches
                            .into_iter()
                            .filter(|m| path_re.is_match(&m.function.file_path))
                            .take(limit) // Apply the original limit to filtered results
                            .collect();

                        writeln!(
                            buffer,
                            "Path filter '{}' reduced results from {} to {} functions",
                            path_regex,
                            original_count,
                            filtered.len()
                        )?;

                        filtered
                    }
                    Err(e) => {
                        writeln!(buffer, "Error: Invalid regex pattern '{path_regex}': {e}")?;
                        return Ok(String::from_utf8_lossy(&buffer).to_string());
                    }
                }
            } else {
                matches
            };

            if final_matches.is_empty() {
                writeln!(buffer, "Info: No similar functions found")?;
                if path_pattern.is_some() {
                    writeln!(
                        buffer,
                        "Try adjusting the file pattern or removing the -p filter"
                    )?;
                } else {
                    writeln!(
                        buffer,
                        "Make sure vectors have been generated with 'semcode-index --vectors'"
                    )?;
                }
                return Ok(String::from_utf8_lossy(&buffer).to_string());
            }

            writeln!(
                buffer,
                "\nResults: Found {} similar function(s):",
                final_matches.len()
            )?;
            writeln!(buffer, "{}", "=".repeat(80))?;

            for (i, match_result) in final_matches.iter().enumerate() {
                let func = &match_result.function;
                writeln!(
                    buffer,
                    "\n{}. Function: {} Similarity: {:.1}%",
                    i + 1,
                    func.name,
                    match_result.similarity_score * 100.0
                )?;
                writeln!(
                    buffer,
                    "   Location: {}:{}",
                    func.file_path, func.line_start
                )?;
                writeln!(buffer, "   Return: {}", func.return_type)?;

                // Show parameters if any
                if !func.parameters.is_empty() {
                    let param_strings: Vec<String> = func
                        .parameters
                        .iter()
                        .map(|p| format!("{} {}", p.type_name, p.name))
                        .collect();
                    writeln!(buffer, "   Parameters: ({})", param_strings.join(", "))?;
                }

                // Show a preview of the function body (first 3 lines)
                if !func.body.is_empty() {
                    let lines: Vec<&str> = func.body.lines().take(3).collect();
                    if !lines.is_empty() {
                        writeln!(buffer, "   Preview:")?;
                        for line in lines {
                            let trimmed = line.trim();
                            if !trimmed.is_empty() {
                                writeln!(buffer, "     {trimmed}")?;
                            }
                        }
                        if func.body.lines().count() > 3 {
                            writeln!(buffer, "     ...")?;
                        }
                    }
                }
            }

            writeln!(buffer, "\n{}", "=".repeat(80))?;
            writeln!(
                buffer,
                "Tip: Use 'find_function' tool to see full details of a specific function"
            )?;
        }
        Err(e) => {
            writeln!(buffer, "Error: Vector search failed: {e}")?;
            writeln!(
                buffer,
                "Make sure vectors have been generated with 'semcode-index --vectors'"
            )?;
        }
    }

    Ok(String::from_utf8_lossy(&buffer).to_string())
}

/// Look up a single lore email by message_id
async fn mcp_lore_get_by_message_id(
    db: &DatabaseManager,
    message_id: &str,
    verbose: usize,
    show_thread: bool,
    show_replies: bool,
    mbox_output: bool,
) -> Result<String> {
    let mut buffer = Vec::new();

    // Use shared writer function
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
    semcode::lore_writers::lore_get_by_message_id_to_writer(db, message_id, &options, &mut buffer)
        .await?;

    Ok(String::from_utf8_lossy(&buffer).to_string())
}

/// Multi-field lore search supporting combinations of field filters
async fn mcp_lore_search_multi_field(
    db: &DatabaseManager,
    params: &LoreSearchParams<'_>,
) -> Result<String> {
    let mut buffer = Vec::new();

    // Build field_patterns from the collected patterns (same logic as query tool)
    let mut field_patterns = Vec::new();
    for pattern in params.from_patterns {
        field_patterns.push(("from", pattern.as_str()));
    }
    for pattern in params.subject_patterns {
        field_patterns.push(("subject", pattern.as_str()));
    }
    for pattern in params.body_patterns {
        field_patterns.push(("body", pattern.as_str()));
    }
    for pattern in params.symbols_patterns {
        field_patterns.push(("symbols", pattern.as_str()));
    }
    for pattern in params.recipients_patterns {
        field_patterns.push(("recipients", pattern.as_str()));
    }

    if field_patterns.is_empty() {
        use std::io::Write;
        writeln!(buffer, "Error: No search filters specified")?;
        writeln!(
            buffer,
            "Use at least one of: from, subject, body, symbols, or recipients patterns"
        )?;
        return Ok(String::from_utf8_lossy(&buffer).to_string());
    }

    // Use shared writer function
    let options = LoreSearchOptions {
        verbose: params.verbose,
        show_thread: params.show_thread,
        show_replies: params.show_replies,
        replies_only: false,
        since_date: params.since_date,
        until_date: params.until_date,
        mbox_output: params.mbox_output,
        snip_output: false,
    };
    semcode::lore_writers::lore_search_multi_field_to_writer(
        db,
        field_patterns,
        params.limit,
        &options,
        &mut buffer,
    )
    .await?;

    Ok(String::from_utf8_lossy(&buffer).to_string())
}
/// Search for lore emails related to a git commit (dig command)
async fn mcp_dig_lore_by_commit(
    db: &DatabaseManager,
    params: &DigLoreParams<'_>,
) -> Result<String> {
    let mut buffer = Vec::new();

    // Use shared writer function for consistent behavior with CLI
    let options = LoreSearchOptions {
        verbose: params.verbose,
        show_thread: params.show_thread,
        show_replies: params.show_replies,
        replies_only: false,
        since_date: params.since_date,
        until_date: params.until_date,
        mbox_output: false,
        snip_output: false,
    };
    semcode::lore_writers::dig_lore_by_commit_to_writer(
        db,
        params.commit_ish,
        params.git_repo_path,
        params.show_all,
        &options,
        &mut buffer,
    )
    .await?;

    Ok(String::from_utf8_lossy(&buffer).to_string())
}

async fn mcp_vlore_similar_emails(
    db: &DatabaseManager,
    params: &VLoreParams<'_>,
) -> Result<String> {
    use semcode::CodeVectorizer;
    use std::io::Write;

    let mut buffer = Vec::new();

    let has_filters = !params.from_patterns.is_empty()
        || !params.subject_patterns.is_empty()
        || !params.body_patterns.is_empty()
        || !params.symbols_patterns.is_empty()
        || !params.recipients_patterns.is_empty();
    match has_filters {
        true => {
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
                buffer,
                "Searching for lore emails similar to: {} ({}, params.limit: {})",
                params.query_text, filter_desc, params.limit
            )?;
        }
        false => writeln!(
            buffer,
            "Searching for lore emails similar to: {} (params.limit: {})",
            params.query_text, params.limit
        )?,
    }

    // Initialize vectorizer
    writeln!(buffer, "Initializing vectorizer...")?;
    let vectorizer = match CodeVectorizer::new_with_config(false, params.model_path.clone()).await {
        Ok(v) => v,
        Err(e) => {
            writeln!(buffer, "Error: Failed to initialize vectorizer: {}", e)?;
            writeln!(
                buffer,
                "Make sure you have a model available. Use --model-path to specify a custom model."
            )?;
            return Ok(String::from_utf8_lossy(&buffer).to_string());
        }
    };

    // Generate vector for query text
    writeln!(buffer, "Generating query vector...")?;
    let query_vector = match vectorizer.vectorize_code(params.query_text) {
        Ok(v) => v,
        Err(e) => {
            writeln!(buffer, "Error: Failed to generate vector for query: {}", e)?;
            return Ok(String::from_utf8_lossy(&buffer).to_string());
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
            writeln!(buffer, "Info: No similar lore emails found")?;
            if has_filters {
                writeln!(
                    buffer,
                    "Try adjusting the filters or removing the -f/-s/-b/-g options"
                )?;
            } else {
                writeln!(buffer, "Make sure lore vectors have been generated with 'semcode-index --lore <url> --vectors'")?;
            }
        }
        Ok(final_results) => {
            if final_results.is_empty() {
                writeln!(buffer, "Info: No similar lore emails found")?;
                if has_filters {
                    writeln!(
                        buffer,
                        "Try adjusting the filters or removing the -f/-s/-b/-g options"
                    )?;
                } else {
                    writeln!(
                        buffer,
                        "Make sure lore vectors have been generated with 'semcode-index --lore <url> --vectors'"
                    )?;
                }
                return Ok(String::from_utf8_lossy(&buffer).to_string());
            }

            writeln!(
                buffer,
                "\nResults: Found {} similar email(s):",
                final_results.len()
            )?;
            writeln!(buffer, "{}", "=".repeat(80))?;

            for (i, (email, similarity)) in final_results.iter().enumerate() {
                writeln!(
                    buffer,
                    "\n{}. Similarity: {:.1}%",
                    i + 1,
                    similarity * 100.0
                )?;
                writeln!(buffer, "   Message-ID: {}", email.message_id)?;
                writeln!(buffer, "   From: {}", email.from)?;
                writeln!(buffer, "   Date: {}", email.date)?;
                writeln!(buffer, "   Subject: {}", email.subject)?;

                // Show first 10 lines of message body
                let body = decode_email_body(email);
                writeln!(buffer, "   Message:")?;
                for line in body.lines().take(10) {
                    writeln!(buffer, "     {}", line)?;
                }
                if body.lines().count() > 10 {
                    writeln!(buffer, "     ...")?;
                }
            }

            writeln!(buffer, "\n{}", "=".repeat(80))?;
            writeln!(
                buffer,
                "Tip: Use 'lore <message_id>' to see full details of a specific email"
            )?;
        }
        Err(e) => {
            writeln!(buffer, "Error: Lore email vector search failed: {}", e)?;
            writeln!(buffer, "Make sure lore vectors have been generated with 'semcode-index --lore <url> --vectors'")?;
        }
    }

    Ok(String::from_utf8_lossy(&buffer).to_string())
}

async fn mcp_vcommit_similar_commits(
    db: &DatabaseManager,
    params: &VCommitParams<'_>,
) -> Result<String> {
    use semcode::CodeVectorizer;
    use std::io::Write;

    let mut buffer = Vec::new();

    // Show search parameters
    let has_filters = !params.author_patterns.is_empty()
        || !params.subject_patterns.is_empty()
        || !params.regex_patterns.is_empty()
        || !params.symbol_patterns.is_empty()
        || !params.path_patterns.is_empty();
    match (params.git_range, has_filters) {
        (Some(range), true) => {
            let mut filter_parts = Vec::new();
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
            writeln!(
                buffer,
                "Searching for commits similar to: {} (git range: {}, {}, limit: {})",
                params.query_text, range, filter_desc, params.limit
            )?;
        }
        (Some(range), false) => writeln!(
            buffer,
            "Searching for commits similar to: {} (git range: {}, limit: {})",
            params.query_text, range, params.limit
        )?,
        (None, true) => {
            let mut filter_parts = Vec::new();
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
            writeln!(
                buffer,
                "Searching for commits similar to: {} ({}, limit: {})",
                params.query_text, filter_desc, params.limit
            )?;
        }
        (None, false) => writeln!(
            buffer,
            "Searching for commits similar to: {} (limit: {})",
            params.query_text, params.limit
        )?,
    }

    // Initialize vectorizer
    writeln!(buffer, "Initializing vectorizer...")?;
    let vectorizer = match CodeVectorizer::new_with_config(false, params.model_path.clone()).await {
        Ok(v) => v,
        Err(e) => {
            writeln!(buffer, "Error: Failed to initialize vectorizer: {e}")?;
            writeln!(
                buffer,
                "Make sure you have a model available. Use --model-path to specify a custom model."
            )?;
            return Ok(String::from_utf8_lossy(&buffer).to_string());
        }
    };

    // Generate vector for query text
    writeln!(buffer, "Generating query vector...")?;
    let query_vector = match vectorizer.vectorize_code(params.query_text) {
        Ok(v) => v,
        Err(e) => {
            writeln!(buffer, "Error: Failed to generate vector for query: {e}")?;
            return Ok(String::from_utf8_lossy(&buffer).to_string());
        }
    };

    // Resolve git range to a set of commit SHAs if provided
    let git_range_shas = if let Some(range) = params.git_range {
        match gix::discover(params.git_repo_path) {
            Ok(repo) => {
                // Resolve the git range using gitoxide
                let range_parts: Vec<&str> = range.split("..").collect();
                if range_parts.len() != 2 {
                    writeln!(
                        buffer,
                        "Error: Invalid git range format: '{}'. Expected format: FROM..TO (e.g., HEAD~100..HEAD)",
                        range
                    )?;
                    return Ok(String::from_utf8_lossy(&buffer).to_string());
                }

                let from_ref = range_parts[0];
                let to_ref = range_parts[1];

                let from_commit = match git::resolve_to_commit(&repo, from_ref) {
                    Ok(c) => c,
                    Err(e) => {
                        writeln!(
                            buffer,
                            "Error: Failed to resolve git reference '{}': {}",
                            from_ref, e
                        )?;
                        return Ok(String::from_utf8_lossy(&buffer).to_string());
                    }
                };

                let to_commit = match git::resolve_to_commit(&repo, to_ref) {
                    Ok(c) => c,
                    Err(e) => {
                        writeln!(
                            buffer,
                            "Error: Failed to resolve git reference '{}': {}",
                            to_ref, e
                        )?;
                        return Ok(String::from_utf8_lossy(&buffer).to_string());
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
                        const MAX_COMMITS: usize = 100000; // Safety params.limit

                        for commit_result in walk {
                            match commit_result {
                                Ok(commit_info) => {
                                    commit_count += 1;
                                    if commit_count > MAX_COMMITS {
                                        writeln!(
                                            buffer,
                                            "Error: Git range {} is too large (>{} commits)",
                                            range, MAX_COMMITS
                                        )?;
                                        return Ok(String::from_utf8_lossy(&buffer).to_string());
                                    }

                                    let commit_id = commit_info.id();
                                    range_commits.insert(commit_id.to_string());
                                }
                                Err(e) => {
                                    writeln!(buffer, "Warning: Error walking commits: {}", e)?;
                                    break;
                                }
                            }
                        }
                        writeln!(
                            buffer,
                            "Git range {} resolved to {} commits",
                            range,
                            range_commits.len()
                        )?;
                        Some(range_commits)
                    }
                    Err(e) => {
                        writeln!(buffer, "Error: Failed to walk git history: {}", e)?;
                        return Ok(String::from_utf8_lossy(&buffer).to_string());
                    }
                }
            }
            Err(e) => {
                writeln!(buffer, "Error: Not in a git repository: {}", e)?;
                return Ok(String::from_utf8_lossy(&buffer).to_string());
            }
        }
    } else {
        None
    };

    // Search for similar commits with higher params.limit if filtering
    let search_limit = if !params.regex_patterns.is_empty()
        || !params.symbol_patterns.is_empty()
        || !params.path_patterns.is_empty()
        || params.git_range.is_some()
    {
        // When filtering (regex, symbols, paths, or git range), always fetch many results since we'll filter them down
        // Use a large params.limit to ensure we find enough matches after filtering
        500_000
    } else {
        params.limit
    };

    // Search for similar commits
    match db.search_similar_commits(&query_vector, search_limit).await {
        Ok(results) if results.is_empty() => {
            writeln!(buffer, "Info: No similar commits found")?;
            writeln!(
                buffer,
                "Make sure commit vectors have been generated with 'semcode-index --vectors'"
            )?;
        }
        Ok(results) => {
            // Apply git range filtering if provided
            let filtered_by_range = if let Some(ref range_shas) = git_range_shas {
                let original_count = results.len();
                let filtered: Vec<_> = results
                    .into_iter()
                    .filter(|(commit, _)| range_shas.contains(&commit.git_sha))
                    .collect();

                writeln!(
                    buffer,
                    "Git range filter reduced results from {} to {} commits",
                    original_count,
                    filtered.len()
                )?;

                filtered
            } else {
                results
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
                            writeln!(buffer, "Error: Invalid regex pattern '{}': {}", pattern, e)?;
                            return Ok(String::from_utf8_lossy(&buffer).to_string());
                        }
                    }
                }

                let original_count = filtered_by_range.len();
                let filtered: Vec<_> = filtered_by_range
                    .into_iter()
                    .filter(|(commit, _)| {
                        // Combine message and diff for regex matching
                        let combined = format!("{}\n\n{}", commit.message, commit.diff);
                        // Check if ALL patterns match
                        regexes.iter().all(|re| re.is_match(&combined))
                    })
                    .collect();

                writeln!(
                    buffer,
                    "Regex filters ({} pattern(s)) reduced results from {} to {} commits",
                    params.regex_patterns.len(),
                    original_count,
                    filtered.len()
                )?;

                filtered
            } else {
                filtered_by_range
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
                            writeln!(
                                buffer,
                                "Error: Invalid symbol regex pattern '{}': {}",
                                pattern, e
                            )?;
                            return Ok(String::from_utf8_lossy(&buffer).to_string());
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

                writeln!(
                    buffer,
                    "Symbol filters ({} pattern(s)) reduced results from {} to {} commits",
                    params.symbol_patterns.len(),
                    original_count,
                    filtered.len()
                )?;

                filtered
            } else {
                filtered_by_regex
            };

            // Apply path filtering if provided (ANY must match - OR logic)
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
                            writeln!(
                                buffer,
                                "Error: Invalid path regex pattern '{}': {}",
                                pattern, e
                            )?;
                            return Ok(String::from_utf8_lossy(&buffer).to_string());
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

                writeln!(
                    buffer,
                    "Path filters ({} pattern(s)) reduced results from {} to {} commits",
                    params.path_patterns.len(),
                    original_count,
                    filtered.len()
                )?;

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
                            writeln!(
                                buffer,
                                "Warning: Failed to build reachable commits set: {}. Falling back to individual checks",
                                e
                            )?;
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
                                            writeln!(
                                                buffer,
                                                "Warning: Failed to check reachability for commit {}: {}",
                                                commit.git_sha, e
                                            )
                                            .ok();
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
                                    writeln!(
                                        buffer,
                                        "Warning: Failed to check reachability for commit {}: {}",
                                        commit.git_sha, e
                                    )
                                    .ok();
                                    false
                                }
                            }
                        })
                        .take(params.limit)
                        .collect()
                };

                writeln!(
                    buffer,
                    "Reachability filter reduced results from {} to {} commits",
                    original_count,
                    filtered.len()
                )?;

                filtered
            } else {
                filtered_by_path.into_iter().take(params.limit).collect()
            };

            if final_results.is_empty() {
                writeln!(buffer, "Info: No similar commits found")?;
                if !params.regex_patterns.is_empty()
                    || !params.symbol_patterns.is_empty()
                    || !params.path_patterns.is_empty()
                    || params.git_range.is_some()
                {
                    writeln!(
                        buffer,
                        "Try adjusting the filters or removing the -r/-s/-p/--git options"
                    )?;
                } else {
                    writeln!(
                        buffer,
                        "Make sure commit vectors have been generated with 'semcode-index --vectors'"
                    )?;
                }
                return Ok(String::from_utf8_lossy(&buffer).to_string());
            }

            writeln!(
                buffer,
                "\nResults: Found {} similar commit(s):",
                final_results.len()
            )?;
            writeln!(buffer, "{}", "=".repeat(80))?;

            for (i, (commit, similarity)) in final_results.iter().enumerate() {
                writeln!(
                    buffer,
                    "\n{}. Similarity: {:.1}%",
                    i + 1,
                    similarity * 100.0
                )?;
                writeln!(buffer, "   Commit: {}", &commit.git_sha[..12])?;
                writeln!(buffer, "   Author: {}", commit.author)?;
                writeln!(buffer, "   Subject: {}", commit.subject)?;

                // Show modified symbols if any (limited to first 5)
                if !commit.symbols.is_empty() {
                    let symbol_count = commit.symbols.len();
                    let display_symbols: Vec<_> = commit.symbols.iter().take(5).collect();
                    writeln!(buffer, "   Modified Symbols: ({})", symbol_count)?;
                    for symbol in display_symbols {
                        writeln!(buffer, "     {}", symbol)?;
                    }
                    if symbol_count > 5 {
                        writeln!(buffer, "     ... and {} more", symbol_count - 5)?;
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
                        writeln!(buffer, "   Message Preview:")?;
                        for line in message_lines.iter().skip(1) {
                            // Skip subject line
                            writeln!(buffer, "     {}", line.trim())?;
                        }
                        if commit.message.lines().count() > 11 {
                            writeln!(buffer, "     ...")?;
                        }
                    }
                }
            }

            writeln!(buffer, "\n{}", "=".repeat(80))?;
            writeln!(
                buffer,
                "Tip: Use 'find_commit' tool to see full details of a specific commit"
            )?;
        }
        Err(e) => {
            writeln!(buffer, "Error: Commit vector search failed: {}", e)?;
            writeln!(
                buffer,
                "Make sure commit vectors have been generated with 'semcode-index --vectors'"
            )?;
        }
    }

    Ok(String::from_utf8_lossy(&buffer).to_string())
}

/// Background task to index the current commit if needed (non-blocking)
async fn index_current_commit_background(
    db_manager: Arc<DatabaseManager>,
    git_repo: String,
    indexing_state: Arc<tokio::sync::Mutex<IndexingState>>,
) {
    eprintln!("[Background] Indexing task started");

    eprintln!("[Background] Background indexing task started");

    // Get current git SHA
    let _git_sha = match semcode::git::get_git_sha(&git_repo) {
        Ok(Some(sha)) => {
            eprintln!("[Background] Current commit: {}", sha);
            // Update state with git SHA
            {
                let mut state = indexing_state.lock().await;
                state.git_sha = Some(sha.clone());
                state.started_at = Some(std::time::SystemTime::now());
                state.status = IndexingStatus::InProgress {
                    phase: "Checking index".to_string(),
                    current: 0,
                    total: None,
                };
            }
            sha
        }
        Ok(None) => {
            eprintln!("[Background] Not in a git repository, skipping auto-indexing");
            let mut state = indexing_state.lock().await;
            state.status = IndexingStatus::Failed {
                error: "Not in a git repository".to_string(),
            };
            return;
        }
        Err(e) => {
            let error_msg = format!("Failed to get git SHA: {}", e);
            eprintln!("[Background] Warning: {}", error_msg);
            let mut state = indexing_state.lock().await;
            state.status = IndexingStatus::Failed {
                error: error_msg.clone(),
            };
            return;
        }
    };

    let repo_path = PathBuf::from(&git_repo);

    // Quick check: look at files changed in the current commit.
    // One shared decision: run with the recorded options (or every
    // supported extension when the index records none); skip only when
    // an indexable change exists and all of it is indexed. An empty
    // change list still runs: the range walks HEAD's whole manifest, so
    // a tip with nothing new still picks up files a missed run left
    // behind. A metadata read error fails visibly instead of
    // defaulting to every extension with macros on, which would
    // silently ignore recorded opt-outs.
    let fail_background = |error: String| {
        let indexing_state = indexing_state.clone();
        async move {
            let mut state = indexing_state.lock().await;
            state.status = IndexingStatus::Failed { error };
            state.completed_at = Some(std::time::SystemTime::now());
        }
    };
    let (extensions_vec, no_macros) = match semcode::git::get_changed_files(
        &repo_path, "HEAD~1", "HEAD",
    ) {
        Ok(changed_files) => {
            match semcode::git_range::startup_decision(&db_manager, &changed_files).await {
                Ok(semcode::git_range::StartupDecision::Skip) => {
                    eprintln!(
                        "[Background] Index already covers the current commit, skipping auto-indexing"
                    );
                    let mut state = indexing_state.lock().await;
                    state.status = IndexingStatus::Completed { files_processed: 0 };
                    state.completed_at = Some(std::time::SystemTime::now());
                    return;
                }
                Ok(semcode::git_range::StartupDecision::Run {
                    extensions,
                    no_macros,
                }) => {
                    eprintln!("[Background] Indexing current commit...");
                    (extensions, no_macros)
                }
                Err(e) => {
                    let error = format!("Startup state check failed: {e}");
                    eprintln!("[Background] {error}; skipping auto-indexing");
                    fail_background(error).await;
                    return;
                }
            }
        }
        Err(e) => {
            // Failed to get changed files (might be initial commit, root commit, etc.)
            eprintln!(
                "[Background] Could not get changed files ({}), will check all files",
                e
            );
            match semcode::git_range::incremental_options(&db_manager).await {
                Ok(options) => options,
                Err(e) => {
                    let error = format!("Startup state check failed: {e}");
                    eprintln!("[Background] {error}; skipping auto-indexing");
                    fail_background(error).await;
                    return;
                }
            }
        }
    };

    // Run git range indexing using the shared library function
    // This uses the same code path as semcode-index -s .
    eprintln!("[Background] Checking for files to index...");

    // Update state to in-progress
    {
        let mut state = indexing_state.lock().await;
        state.status = IndexingStatus::InProgress {
            phase: "Analyzing files".to_string(),
            current: 0,
            total: None,
        };
    }

    // Create synthetic range for current commit: HEAD^..HEAD
    let git_range = format!("{}^..{}", _git_sha, _git_sha);

    match semcode::git_range::process_git_range(
        &repo_path,
        &git_range,
        &extensions_vec,
        db_manager.clone(),
        no_macros,
        4, // db_threads
        &[],
    )
    .await
    {
        Ok(_) => {
            eprintln!("[Background] Indexing complete");

            // Update state to completed
            {
                let mut state = indexing_state.lock().await;
                state.status = IndexingStatus::Completed {
                    files_processed: 0, // We don't have exact count from process_git_range
                };
                state.completed_at = Some(std::time::SystemTime::now());
            }

            // Check if database needs optimization
            match db_manager.check_fragmentation_health().await {
                Ok((needs_optimization, _diagnostic_msg)) => {
                    if needs_optimization {
                        eprintln!("[Background] Database needs optimization");
                        match db_manager.optimize_database().await {
                            Ok(()) => {
                                eprintln!("[Background] Database optimization complete");
                            }
                            Err(e) => {
                                eprintln!(
                                    "[Background] Warning: Database optimization failed: {}",
                                    e
                                );
                            }
                        }
                    } else {
                        eprintln!(
                            "[Background] Database fragmentation is below optimization thresholds"
                        );
                    }
                }
                Err(e) => {
                    eprintln!(
                        "[Background] Warning: Failed to check optimization health: {}",
                        e
                    );
                }
            }
        }
        Err(e) => {
            eprintln!("[Background] Warning: Auto-indexing failed: {}", e);
            let mut state = indexing_state.lock().await;
            state.status = IndexingStatus::Failed {
                error: format!("Indexing failed: {}", e),
            };
            state.completed_at = Some(std::time::SystemTime::now());
        }
    }
}

/// JSON-RPC error code for a tool call refused because every slot is busy.
const SERVER_BUSY: ErrorCode = ErrorCode(-32001);

/// One tool call. It may be !Send: the protocol layer polls it on the
/// blocking worker it runs on.
type ToolFuture = Pin<Box<dyn Future<Output = Value>>>;

/// Starts a tool call from its name and arguments.
type ToolRunner = Arc<dyn Fn(String, Value) -> ToolFuture + Send + Sync>;

/// The MCP protocol layer: rmcp handles the session, this maps its requests
/// onto semcode's tools.
///
/// Tool calls run on blocking workers, at most as many at once as there are
/// slots. A call beyond that is refused at once with a retryable error rather
/// than queued, so a client can back off instead of waiting blind.
///
/// A call still running at the optional timeout is answered with a tool
/// error and stopped like a cancelled one.
struct McpHandler {
    info: ServerConfig,
    tools: Vec<Tool>,
    run_tool: ToolRunner,
    slots: Arc<Semaphore>,
    timeout: Option<Duration>,
}

impl McpHandler {
    fn new(server: Arc<McpServer>, limit: usize) -> Result<Self> {
        let info = ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(
                "semcode-mcp",
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(server.instructions());
        let tools = server
            .tools()
            .into_iter()
            .map(serde_json::from_value)
            .collect::<Result<_, _>>()?;
        let run_tool: ToolRunner = Arc::new(move |name, arguments| {
            let server = server.clone();
            Box::pin(async move { server.handle_tool_call(&name, &arguments).await })
        });
        Ok(Self::with_runner(info, tools, limit, run_tool))
    }

    fn with_runner(
        info: ServerConfig,
        tools: Vec<Tool>,
        limit: usize,
        run_tool: ToolRunner,
    ) -> Self {
        Self {
            info,
            tools,
            run_tool,
            slots: Arc::new(Semaphore::new(limit)),
            timeout: None,
        }
    }

    fn with_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.timeout = timeout;
        self
    }
}

impl ServerHandler for McpHandler {
    fn get_info(&self) -> ServerConfig {
        self.info.clone()
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult::with_all_items(self.tools.clone()))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let slot = self.slots.clone().try_acquire_owned().map_err(|_| {
            ErrorData::new(
                SERVER_BUSY,
                "Server is at its concurrent request limit",
                Some(json!({"retryable": true})),
            )
        })?;
        let run_tool = self.run_tool.clone();
        let name = request.name.into_owned();
        let arguments = request.arguments.map_or(Value::Null, Value::Object);
        let runtime = tokio::runtime::Handle::current();
        // Stops the call when the client cancels it or it times out.
        let stop = context.ct.child_token();
        let worker_stop = stop.clone();
        let worker = tokio::task::spawn_blocking(move || {
            // The worker owns the slot, so it is free again only once the work
            // has stopped, never merely because the client cancelled. It is
            // released when the worker returns, before rmcp writes the
            // response: responses queued for a client that is slow to read
            // are not counted, and rmcp does not bound that queue.
            let _slot = slot;
            // Tools can contain synchronous work and futures that are !Send,
            // so poll them here, with async I/O and any tasks they spawn on
            // the server runtime. A stopped call is dropped at its next
            // await; work between awaits runs to the end.
            runtime.block_on(async {
                // Check for a stop first, so a stopped call is not polled into
                // another stretch of synchronous work.
                tokio::select! {
                    biased;
                    () = worker_stop.cancelled() => None,
                    result = run_tool(name, arguments) => Some(result),
                }
            })
        });
        let joined = match self.timeout {
            None => worker.await,
            Some(timeout) => match tokio::time::timeout(timeout, worker).await {
                Ok(joined) => joined,
                Err(_) => {
                    // Answer now, even if the call is in synchronous work. Its
                    // worker keeps the slot until the call is dropped.
                    stop.cancel();
                    let message = format!(
                        "Tool call timed out after {} seconds; narrow the query and retry.",
                        timeout.as_secs_f64()
                    );
                    return Ok(CallToolResult::error(vec![ContentBlock::text(message)]).into());
                }
            },
        };
        let result = joined
            .map_err(|error| {
                ErrorData::internal_error(format!("Tool worker failed: {error}"), None)
            })?
            // rmcp discards the response to a cancelled request.
            .ok_or_else(|| ErrorData::internal_error("Tool call cancelled", None))?;
        let mut result: CallToolResult = serde_json::from_value(result).map_err(|error| {
            ErrorData::internal_error(format!("Invalid tool result: {error}"), None)
        })?;
        // Deserializing leaves the result type unset; rmcp strips it again for
        // peers older than 2026-07-28.
        result.result_type = Some(ResultType::COMPLETE);
        Ok(result.into())
    }
}

/// Stops the service when a write fails.
///
/// rmcp logs a failed response write and keeps reading, so a client that
/// closed our stdout but not our stdin would leave the server running with
/// nowhere to answer.
struct CancelOnWriteError<W> {
    inner: W,
    cancel: CancellationToken,
}

impl<W> CancelOnWriteError<W> {
    fn check<T>(&self, poll: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if let Poll::Ready(Err(_)) = &poll {
            self.cancel.cancel();
        }
        poll
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for CancelOnWriteError<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.check(poll)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let poll = Pin::new(&mut self.inner).poll_flush(cx);
        self.check(poll)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let poll = Pin::new(&mut self.inner).poll_shutdown(cx);
        self.check(poll)
    }
}

/// Serve `handler` over a reader and writer until the input ends, the
/// output fails, or the handshake does.
async fn serve<R, W>(handler: McpHandler, input: R, output: W) -> Result<()>
where
    R: AsyncRead + Send + Unpin + 'static,
    W: AsyncWrite + Send + Unpin + 'static,
{
    let cancel = CancellationToken::new();
    let output = CancelOnWriteError {
        inner: output,
        cancel: cancel.clone(),
    };
    match handler.serve_with_ct((input, output), cancel).await {
        Ok(service) => {
            service.waiting().await?;
            Ok(())
        }
        // A client that closes its input before initializing has ended the
        // session, not failed it.
        Err(ServerInitializeError::ConnectionClosed(_)) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

async fn serve_http(
    handler: McpHandler,
    listener: TcpListener,
    allowed_hosts: Vec<String>,
    allowed_origins: Vec<String>,
) -> Result<()> {
    let addr = listener.local_addr()?;
    let mut config = StreamableHttpServerConfig::default()
        .with_max_request_body_bytes(rmcp::transport::async_rw::DEFAULT_MAX_LINE_LENGTH)
        .with_allowed_origins(allowed_origins)
        .enforce_origin_validation();
    if !addr.ip().is_unspecified() {
        config.allowed_hosts.push(addr.to_string());
    }
    config.allowed_hosts.extend(allowed_hosts);

    // The same handler enforces the tool limit across all HTTP sessions.
    let handler = Arc::new(handler);
    let service = StreamableHttpService::new(
        move || Ok(handler.clone()),
        Arc::new(LocalSessionManager::default()),
        config,
    );
    let router = axum::Router::new().route_service("/mcp", service);
    eprintln!("MCP server ready at http://{addr}/mcp");
    axum::serve(listener, router).await?;
    Ok(())
}

fn main() -> Result<()> {
    let runtime = tokio::runtime::Runtime::new()?;
    let result = runtime.block_on(run());
    // Once the session ends, nothing left can reach the client: a tool
    // still running has lost its response, and a blocking stdin read may
    // never return. Exit without waiting for either.
    runtime.shutdown_background();
    result
}

async fn run() -> Result<()> {
    // Suppress ORT verbose logging
    std::env::set_var("ORT_LOG_LEVEL", "ERROR");

    // Initialize tracing with SEMCODE_DEBUG environment variable support
    semcode::logging::init_tracing();

    let args = Args::parse();

    eprintln!("Starting Semcode MCP Server...");
    eprintln!(
        "Database: {}",
        args.database.as_deref().unwrap_or("(auto-detect)")
    );
    eprintln!("Git repository: {}", args.git_repo);
    eprintln!(
        "Lazy loading: {}",
        if args.lazy { "enabled" } else { "disabled" }
    );
    eprintln!(
        "Transport: {}",
        if args.listen.is_some() {
            "Streamable HTTP"
        } else {
            "stdio"
        }
    );
    eprintln!(
        "Maximum concurrent tool calls: {}",
        args.max_concurrent_requests
    );

    // Process database path with search order: 1) -d flag, 2) current directory
    let database_path = process_database_path(args.database.as_deref(), None);

    // Create MCP server
    let server =
        Arc::new(McpServer::new(&database_path, &args.git_repo, args.model_path, args.lazy).await?);
    server
        .db
        .set_include_search_paths(semcode::IncludeSearchConfig {
            extra_roots: args.include_paths.clone(),
            profile: args.include_profile,
        });
    server.db.create_tables().await?;

    let listener = match args.listen {
        Some(addr) => Some(
            TcpListener::bind(addr)
                .await
                .with_context(|| format!("Could not listen for MCP HTTP on {addr}"))?,
        ),
        None => None,
    };

    // Spawn background task to index current commit if needed
    eprintln!("[Background] Spawning background indexing task");
    let db_for_indexing = server.db.clone();
    let git_repo_for_indexing = args.git_repo.clone();
    let indexing_state_for_bg = server.indexing_state.clone();
    tokio::spawn(async move {
        index_current_commit_background(
            db_for_indexing,
            git_repo_for_indexing,
            indexing_state_for_bg,
        )
        .await;
    });

    let handler =
        McpHandler::new(server, args.max_concurrent_requests)?.with_timeout(args.request_timeout);
    if let Some(listener) = listener {
        return serve_http(
            handler,
            listener,
            args.http_allowed_host,
            args.http_allowed_origin,
        )
        .await;
    }
    let (stdin, stdout) = rmcp::transport::stdio_pipes();
    eprintln!("MCP server ready on stdin/stdout");
    serve(handler, stdin, stdout).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use semcode::FunctionInfo;
    use std::env;

    /// Every tool semcode offers when the index holds all optional data.
    const ALL_TOOLS: [&str; 20] = [
        "file_survey",
        "find_function",
        "find_type",
        "find_callers",
        "find_calls",
        "find_callchain",
        "find_implementors",
        "find_registrations",
        "find_data_accesses",
        "diff_functions",
        "grep_functions",
        "vgrep_functions",
        "find_commit",
        "vcommit_similar_commits",
        "lore_search",
        "dig",
        "vlore_similar_emails",
        "indexing_status",
        "list_branches",
        "compare_branches",
    ];

    /// A server over `db` with no git checkout, for handler tests.
    fn test_server(db: Arc<DatabaseManager>) -> McpServer {
        McpServer {
            db,
            database_path: String::new(),
            default_git_sha: None,
            model_path: None,
            git_repo_path: ".".to_string(),
            page_cache: PageCache::new(),
            indexing_state: Arc::new(tokio::sync::Mutex::new(IndexingState::new())),
            lazy_mode: false,
            index_data: IndexData::ALL.to_vec(),
        }
    }

    #[test]
    fn request_timeout_is_optional_and_requires_positive_seconds() {
        assert_eq!(
            Args::try_parse_from(["semcode-mcp"])
                .unwrap()
                .request_timeout,
            None
        );
        assert_eq!(
            Args::try_parse_from(["semcode-mcp", "--request-timeout", "3"])
                .unwrap()
                .request_timeout,
            Some(Duration::from_secs(3))
        );
        assert!(Args::try_parse_from(["semcode-mcp", "--request-timeout", "0"]).is_err());
    }

    #[test]
    fn request_limit_preserves_blocking_pool_headroom() {
        assert_eq!(
            Args::try_parse_from(["semcode-mcp"])
                .unwrap()
                .max_concurrent_requests,
            2
        );
        assert!(Args::try_parse_from(["semcode-mcp", "--max-concurrent-requests", "0"]).is_err());
        let max = MAX_CONCURRENT_REQUESTS.to_string();
        assert_eq!(
            Args::try_parse_from(["semcode-mcp", "--max-concurrent-requests", &max])
                .unwrap()
                .max_concurrent_requests,
            MAX_CONCURRENT_REQUESTS
        );
        let too_large = (MAX_CONCURRENT_REQUESTS + 1).to_string();
        assert!(
            Args::try_parse_from(["semcode-mcp", "--max-concurrent-requests", &too_large]).is_err()
        );
    }

    #[tokio::test]
    async fn queries_recheck_indexing_after_counting_functions() {
        for (status, expected) in [
            (
                IndexingStatus::InProgress {
                    phase: "Indexing files".into(),
                    current: 0,
                    total: None,
                },
                "currently being indexed (Indexing files)",
            ),
            (
                IndexingStatus::Failed {
                    error: "could not index files".into(),
                },
                "indexing failed: could not index files",
            ),
        ] {
            let state = Mutex::new(IndexingState::new());
            let message = IndexingState::check_database_status(&state, async {
                state.lock().await.status = status;
                Ok(1)
            })
            .await
            .unwrap();
            assert!(message.contains(expected), "{message}");

            let message = IndexingState::check_database_status(&state, async {
                panic!("a blocked query should skip the database count");
            })
            .await
            .unwrap();
            assert!(message.contains(expected), "{message}");
        }
    }

    /// A client for [`McpHandler`] over an in-memory pipe, speaking raw
    /// JSON-RPC lines so tests see exactly what goes on the wire.
    struct TestClient {
        input: tokio::io::DuplexStream,
        output: tokio::io::Lines<tokio::io::BufReader<tokio::io::DuplexStream>>,
        server: tokio::task::JoinHandle<Result<()>>,
    }

    impl TestClient {
        async fn start(handler: McpHandler) -> Self {
            use tokio::io::AsyncBufReadExt;

            let (input, server_input) = tokio::io::duplex(4096);
            let (server_output, output) = tokio::io::duplex(4096);
            let server = tokio::spawn(serve(handler, server_input, server_output));
            let mut client = Self {
                input,
                output: tokio::io::BufReader::new(output).lines(),
                server,
            };
            client
                .send(json!({
                    "jsonrpc": "2.0", "id": 0, "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": {"name": "test", "version": "0"}
                    }
                }))
                .await;
            assert_eq!(client.receive().await["id"], 0);
            client
                .send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
                .await;
            client
        }

        async fn send(&mut self, message: Value) {
            use tokio::io::AsyncWriteExt;
            self.input
                .write_all(format!("{message}\n").as_bytes())
                .await
                .unwrap();
        }

        async fn call(&mut self, id: u32, name: &str) {
            self.send(json!({
                "jsonrpc": "2.0", "id": id, "method": "tools/call",
                "params": {"name": name}
            }))
            .await;
        }

        async fn cancel(&mut self, id: u32) {
            self.send(json!({
                "jsonrpc": "2.0", "method": "notifications/cancelled",
                "params": {"requestId": id}
            }))
            .await;
        }

        /// Call `quick` from `first_id` on until a slot admits it.
        async fn call_until_admitted(&mut self, first_id: u32) {
            for id in first_id..first_id + 100 {
                self.call(id, "quick").await;
                let reply = self.receive().await;
                assert_eq!(reply["id"], id);
                if reply.get("result").is_some() {
                    return;
                }
                assert_eq!(reply["error"]["code"], -32001, "{reply}");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            panic!("no slot came back");
        }

        async fn receive(&mut self) -> Value {
            let line = tokio::time::timeout(Duration::from_secs(5), self.output.next_line())
                .await
                .expect("server should respond")
                .unwrap()
                .expect("server closed its output");
            serde_json::from_str(&line).unwrap()
        }

        /// Close the input and wait for the server to finish.
        async fn finish(self) {
            drop(self.input);
            tokio::time::timeout(Duration::from_secs(10), self.server)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        }
    }

    use std::time::Duration;

    /// Controls for the tools of [`held_handler`].
    struct Held {
        /// Notified when `slow` or `busy` starts.
        started: Arc<tokio::sync::Notify>,
        /// Lets `slow` finish.
        release: Arc<tokio::sync::Notify>,
        /// Lets `busy` finish.
        unblock: std::sync::mpsc::Sender<()>,
    }

    /// A handler whose `slow` tool waits at an await until released, whose
    /// `busy` tool blocks its thread until unblocked, and whose other tools
    /// answer with what `respond` makes of their name.
    fn held_handler(limit: usize, respond: fn(&str) -> Value) -> (McpHandler, Held) {
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let (unblock, blocked) = std::sync::mpsc::channel();
        let blocked = Arc::new(std::sync::Mutex::new(blocked));
        let (started_by_tool, released) = (started.clone(), release.clone());
        let run_tool: ToolRunner = Arc::new(move |name, _| {
            let (started, released) = (started_by_tool.clone(), released.clone());
            let blocked = blocked.clone();
            Box::pin(async move {
                match name.as_str() {
                    "slow" => {
                        started.notify_one();
                        released.notified().await;
                    }
                    "busy" => {
                        started.notify_one();
                        let blocked = blocked.lock().unwrap();
                        blocked.recv_timeout(Duration::from_secs(10)).unwrap();
                    }
                    _ => {}
                }
                respond(&name)
            })
        });
        let info = ServerConfig::new(ServerCapabilities::builder().enable_tools().build());
        let handler = McpHandler::with_runner(info, Vec::new(), limit, run_tool);
        (
            handler,
            Held {
                started,
                release,
                unblock,
            },
        )
    }

    fn text_result(name: &str) -> Value {
        json!({"content": [{"type": "text", "text": name}]})
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tool_calls_beyond_the_limit_are_refused_as_retryable() {
        for limit in [1, 2] {
            let (handler, held) = held_handler(limit, text_result);
            let mut client = TestClient::start(handler).await;

            client.call(1, "slow").await;
            tokio::time::timeout(Duration::from_secs(5), held.started.notified())
                .await
                .unwrap();
            client.call(2, "quick").await;
            let reply = client.receive().await;
            assert_eq!(reply["id"], 2);
            if limit == 1 {
                assert_eq!(reply["error"]["code"], -32001, "{reply}");
                assert_eq!(reply["error"]["data"]["retryable"], true, "{reply}");
            } else {
                assert_eq!(reply["result"]["content"][0]["text"], "quick", "{reply}");
            }

            held.release.notify_one();
            assert_eq!(client.receive().await["id"], 1);
            client.finish().await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cancelled_call_stops_and_frees_its_slot() {
        let (handler, held) = held_handler(1, text_result);
        let mut client = TestClient::start(handler).await;

        client.call(1, "slow").await;
        tokio::time::timeout(Duration::from_secs(5), held.started.notified())
            .await
            .unwrap();
        client.cancel(1).await;

        // `slow` is never released: the slot comes back only because the
        // cancelled call was dropped and its worker exited.
        client.call_until_admitted(2).await;
        client.finish().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cancelled_call_keeps_its_slot_until_its_work_stops() {
        let (handler, held) = held_handler(1, text_result);
        let mut client = TestClient::start(handler).await;

        client.call(1, "busy").await;
        tokio::time::timeout(Duration::from_secs(5), held.started.notified())
            .await
            .unwrap();
        client.cancel(1).await;

        // `busy` is in synchronous work, where it cannot be dropped, so the
        // cancel must not free its slot.
        client.call(2, "quick").await;
        let reply = client.receive().await;
        assert_eq!(reply["error"]["code"], -32001, "{reply}");

        held.unblock.send(()).unwrap();
        client.call_until_admitted(3).await;
        client.finish().await;
    }

    fn assert_timed_out(reply: &Value, id: u32) {
        assert_eq!(reply["id"], id, "{reply}");
        assert_eq!(reply["result"]["isError"], true, "{reply}");
        let text = reply["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.starts_with("Tool call timed out"), "{reply}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_timed_out_call_is_answered_and_frees_its_slot() {
        let (handler, _held) = held_handler(1, text_result);
        let handler = handler.with_timeout(Some(Duration::from_millis(200)));
        let mut client = TestClient::start(handler).await;

        // `slow` is never released: the timeout answers it and drops it.
        client.call(1, "slow").await;
        assert_timed_out(&client.receive().await, 1);
        client.call_until_admitted(2).await;
        client.finish().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_timed_out_call_keeps_its_slot_until_its_work_stops() {
        let (handler, held) = held_handler(1, text_result);
        let handler = handler.with_timeout(Some(Duration::from_secs(2)));
        let mut client = TestClient::start(handler).await;

        // `busy` is in synchronous work: it is answered on time, but its
        // slot stays taken until the work ends.
        client.call(1, "busy").await;
        tokio::time::timeout(Duration::from_secs(5), held.started.notified())
            .await
            .unwrap();
        assert_timed_out(&client.receive().await, 1);
        client.call(2, "quick").await;
        let reply = client.receive().await;
        assert_eq!(reply["error"]["code"], -32001, "{reply}");

        held.unblock.send(()).unwrap();
        client.call_until_admitted(3).await;
        client.finish().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn calls_within_the_timeout_complete() {
        let (handler, _held) = held_handler(1, text_result);
        let handler = handler.with_timeout(Some(Duration::from_secs(5)));
        let mut client = TestClient::start(handler).await;

        client.call(1, "quick").await;
        let reply = client.receive().await;
        assert_eq!(reply["result"]["content"][0]["text"], "quick", "{reply}");
        client.finish().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tool_failures_and_meta_reach_the_client_as_results() {
        // A failure while running a tool is a tool execution error: the
        // JSON-RPC response carries it as a result, not as a protocol error,
        // with any `_meta` the tool attached.
        let (handler, _held) = held_handler(1, |_| {
            json!({
                "content": [{"type": "text", "text": "Cannot resolve branch"}],
                "isError": true,
                "_meta": {"index_stale": true, "command": "semcode-index -s ."}
            })
        });
        let mut client = TestClient::start(handler).await;

        client.call(1, "compare_branches").await;
        let reply = client.receive().await;
        assert!(reply.get("error").is_none(), "{reply}");
        assert_tool_error(&reply["result"], "Cannot resolve branch");
        assert_eq!(reply["result"]["_meta"]["index_stale"], true, "{reply}");
        assert_eq!(
            reply["result"]["_meta"]["command"], "semcode-index -s .",
            "{reply}"
        );
        client.finish().await;
    }

    // Combined into a single test so the three cases don't race on the
    // process-wide SEMCODE_GIT_REPO env var when cargo runs tests in parallel.
    #[test]
    fn test_git_repo_arg_env_default() {
        let key = "SEMCODE_GIT_REPO";

        env::set_var(key, "/tmp/test_repo_mcp");
        let args = Args::try_parse_from(["semcode-mcp"]).unwrap();
        assert_eq!(args.git_repo, "/tmp/test_repo_mcp");

        env::set_var(key, "/tmp/env_repo_mcp");
        let args =
            Args::try_parse_from(["semcode-mcp", "--git-repo", "/tmp/arg_repo_mcp"]).unwrap();
        assert_eq!(args.git_repo, "/tmp/arg_repo_mcp");

        env::remove_var(key);
        let args = Args::try_parse_from(["semcode-mcp"]).unwrap();
        assert_eq!(args.git_repo, ".");
    }

    #[test]
    fn assembly_rows_are_functions_not_macros() {
        // Macros read as functions with no return type, but so do
        // assembly definitions: the file path distinguishes them. And
        // `SYSCALL_DEFINE` functions have no return type either: only the
        // `#define NAME(` text settles whether a row is a macro.
        let row = |path: &str, return_type: &str, body: &str| FunctionInfo {
            name: "f".to_string(),
            file_path: path.to_string(),
            git_file_hash: "hash".to_string(),
            line_start: 1,
            line_end: 2,
            return_type: return_type.to_string(),
            parameters: Vec::new(),
            body: body.to_string(),
            calls: None,
            types: None,
            guard: None,
            qualifier: None,
            is_static: false,
            is_virtual: false,
            method_qualifiers: None,
        };
        assert!(semcode::is_macro_row(&row(
            "kernel/fork.c",
            "",
            "#define f(x) (x)"
        )));
        assert!(!semcode::is_macro_row(&row(
            "arch/x86/entry.S",
            "",
            "SYM_FUNC_START(f)"
        )));
        assert!(!semcode::is_macro_row(&row(
            "kernel/fork.c",
            "int",
            "int f(void)"
        )));
        assert!(!semcode::is_macro_row(&row(
            "kernel/fork.c",
            "",
            "asmlinkage long sys_f(void)"
        )));
        assert!(!semcode::is_macro_row(&row(
            "kernel/fork.c",
            "",
            "#define f 0"
        )));
    }

    #[test]
    fn a_line_names_the_build_only_where_that_says_something() {
        use semcode::domain::domain_of;

        // A count produced under a filter has to say so, or a scoped zero
        // reads as a fact about the tree.
        assert_eq!(
            scope_suffix(Context::In(domain_of("arch/x86/mm/tlb.c"))),
            " in the kernel build for x86"
        );
        assert_eq!(
            scope_suffix(Context::In(domain_of("tools/perf/arch/x86/util/evsel.c"))),
            " in the tools build for x86"
        );
        // Naming these distinguishes nothing, and every answer about a tree
        // that is not Linux-shaped reads as the second one.
        assert_eq!(scope_suffix(Context::Any), "");
        assert_eq!(scope_suffix(Context::In(domain_of("mm/memory.c"))), "");
    }

    #[test]
    fn what_an_index_has_no_architectures_for_offers_no_axis() {
        // The refusal is the only place a caller learns that this tree has
        // nothing to pin, so it says which axes exist rather than only that
        // the one asked for does not.
        let none: Vec<&'static str> = Vec::new();
        let said = axes_available(&none);
        assert!(said.contains("no axes"), "{said}");
        assert!(said.contains("arch"), "{said}");

        let said = axes_available(&["arm64", "x86"]);
        assert!(said.contains("'arch': arm64, x86"), "{said}");
    }

    #[test]
    fn a_scope_a_tool_would_ignore_is_refused() {
        // Silently dropping it is an answer about the whole tree that looks
        // constrained, which is what the parameter exists to prevent.
        let scoped = json!({"name": "vfs_read", "scope": {"arch": "x86"}});
        let refusal = refuse_unscopable_tool("find_function", &scoped).unwrap();
        let text = refusal["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("find_callers"), "{text}");
        assert!(refusal["isError"].as_bool().unwrap());

        // The same mistake spelled differently.
        assert!(
            refuse_unscopable_tool("grep_functions", &json!({"pattern": "x", "arch": "x86"}))
                .is_some()
        );

        // A tool that takes one answers for itself, an unknown tool gets
        // its own error, and a call that named no scope is untouched.
        assert!(refuse_unscopable_tool("find_callers", &scoped).is_none());
        assert!(refuse_unscopable_tool("no_such_tool", &scoped).is_none());
        assert!(refuse_unscopable_tool("find_function", &json!({"name": "vfs_read"})).is_none());
        assert!(
            refuse_unscopable_tool("find_function", &json!({"name": "x", "scope": null})).is_none()
        );
    }

    #[test]
    fn the_tools_that_take_a_scope_are_the_ones_whose_schema_offers_one() {
        // Two lists that disagree is how a tool starts refusing a parameter
        // its schema advertises, or accepting one it drops.
        for tool in ALL_TOOLS.iter().filter_map(|tool| get_tool_schema(tool)) {
            let name = tool["name"].as_str().unwrap();
            let offers = tool["inputSchema"]["properties"]["scope"].is_object();
            assert_eq!(
                offers,
                SCOPED_TOOLS.contains(&name),
                "{name}: schema offers scope = {offers}"
            );
        }
    }

    #[test]
    fn every_call_graph_tool_takes_a_scope_with_an_arch_axis() {
        // A tool that resolves a definition but does not accept the
        // constraint answers from whichever definition was chosen, with
        // nothing in its schema to say so.
        for tool in [
            "find_callers",
            "find_calls",
            "find_callchain",
            "find_data_accesses",
        ] {
            let schema = get_tool_schema(tool).unwrap();
            let scope = &schema["inputSchema"]["properties"]["scope"];
            assert!(scope.is_object(), "{tool} has no scope parameter");
            assert!(
                scope["properties"]["arch"].is_object(),
                "{tool} scope has no arch axis"
            );
            // Named axes only: a key nobody implemented must not read as a
            // constraint that was applied.
            assert_eq!(scope["additionalProperties"], serde_json::json!(false));
        }
    }

    #[test]
    fn lore_page_cache_key_covers_all_arguments_but_page() {
        let first = json!({
            "subject_patterns": ["openat2"],
            "limit": 10,
            "since_date": "2025-01-01",
            "until_date": "2025-12-31",
            "mbox": false,
            "page": 1,
        });
        let mut next_page = first.clone();
        next_page["page"] = json!(2);
        assert_eq!(
            tool_page_cache_key("lore", &first),
            tool_page_cache_key("lore", &next_page)
        );

        for (name, value) in [
            ("limit", json!(20)),
            ("since_date", json!("2026-01-01")),
            ("until_date", json!("2026-06-30")),
            ("mbox", json!(true)),
        ] {
            let mut changed = first.clone();
            changed[name] = value;
            assert_ne!(
                tool_page_cache_key("lore", &first),
                tool_page_cache_key("lore", &changed),
                "cache key omitted {name}"
            );
        }
    }

    #[test]
    fn page_cache_key_ignores_argument_order() {
        // JSON parsing keeps the key order, so these requests would produce
        // different cache keys without sorting.
        let first: Value = serde_json::from_str(
            r#"{"page": 1, "subject_patterns": ["openat2"], "since_date": "2025-01-01", "until_date": "2025-12-31", "limit": 10, "mbox": false}"#,
        )
        .unwrap();
        let reordered: Value = serde_json::from_str(
            r#"{"mbox": false, "limit": 10, "until_date": "2025-12-31", "since_date": "2025-01-01", "subject_patterns": ["openat2"], "page": 1}"#,
        )
        .unwrap();

        assert_eq!(
            tool_page_cache_key("lore", &first),
            tool_page_cache_key("lore", &reordered)
        );
    }

    #[test]
    fn page_cache_key_depends_on_pattern_order() {
        let ab: Value = json!({"subject_patterns": ["a", "b"], "page": 1});
        let ba: Value = json!({"subject_patterns": ["b", "a"], "page": 1});
        assert_ne!(
            tool_page_cache_key("lore", &ab),
            tool_page_cache_key("lore", &ba)
        );
    }

    fn lore_test_email(era: &str, timestamp: i64, n: usize) -> semcode::LoreEmailInfo {
        semcode::LoreEmailInfo {
            git_commit_sha: format!("{era}-sha-{n}"),
            from: "Tester <tester@example.com>".to_string(),
            date: "Mon, 05 Jan 2026 12:00:00 +0000".to_string(),
            date_timestamp: timestamp,
            message_id: format!("{era}-{n}@example.com"),
            in_reply_to: None,
            subject: format!("[PATCH] openat2 {era} message {n}"),
            references: None,
            recipients: "list@example.com".to_string(),
            body: format!("openat2 body for {era} message {n}"),
            symbols: Vec::new(),
        }
    }

    #[tokio::test]
    async fn lore_search_pages_do_not_leak_across_date_filters() {
        let temp_dir = tempfile::tempdir().unwrap();
        let db = Arc::new(
            DatabaseManager::new(temp_dir.path().to_str().unwrap(), ".".to_string())
                .await
                .unwrap(),
        );
        db.create_tables().await.unwrap();

        // Add enough emails in each date range to fill several pages.
        let mut emails = Vec::new();
        for n in 0..40 {
            emails.push(lore_test_email("OLDERA", 1_580_000_000 + n as i64, n));
            emails.push(lore_test_email("NEWERA", 1_770_000_000 + n as i64, n));
        }
        let known_ids = std::sync::Mutex::new(std::collections::HashMap::new());
        db.insert_lore_emails(&emails, &known_ids).await.unwrap();
        db.create_lore_fts_indices().await.unwrap();

        let server = test_server(db);

        let text = |response: &Value| response["content"][0]["text"].as_str().unwrap().to_string();

        let old_range = text(
            &server
                .handle_lore_search(&json!({
                    "subject_patterns": ["openat2"],
                    "verbose": true,
                    "limit": 100,
                    "since_date": "2020-01-01",
                    "until_date": "2021-01-01",
                    "page": 1,
                }))
                .await,
        );
        assert!(old_range.contains("OLDERA"), "{old_range}");
        assert!(!old_range.contains("NEWERA"), "{old_range}");
        assert!(!old_range.starts_with("Page 1 of 1"), "{old_range}");

        // A different date range should not use the first request's cached pages.
        let new_range = text(
            &server
                .handle_lore_search(&json!({
                    "subject_patterns": ["openat2"],
                    "verbose": true,
                    "limit": 100,
                    "since_date": "2026-01-01",
                    "page": 1,
                }))
                .await,
        );
        assert!(new_range.contains("NEWERA"), "{new_range}");
        assert!(!new_range.contains("OLDERA"), "{new_range}");
    }

    #[tokio::test]
    async fn test_indexing_status_handler_not_started() {
        let temp_dir = tempfile::tempdir().unwrap();
        let db = Arc::new(
            DatabaseManager::new(temp_dir.path().to_str().unwrap(), ".".to_string())
                .await
                .unwrap(),
        );
        let server = test_server(db);

        let result = server.handle_indexing_status().await;
        let content = result["content"][0]["text"].as_str().unwrap();
        assert!(content.contains("Not started"));
    }

    #[tokio::test]
    async fn test_indexing_status_handler_in_progress() {
        let temp_dir = tempfile::tempdir().unwrap();
        let db = Arc::new(
            DatabaseManager::new(temp_dir.path().to_str().unwrap(), ".".to_string())
                .await
                .unwrap(),
        );
        let state = IndexingState {
            status: IndexingStatus::InProgress {
                phase: "Testing".to_string(),
                current: 5,
                total: Some(10),
            },
            git_sha: Some("abc123def456".to_string()),
            started_at: Some(std::time::SystemTime::now()),
            completed_at: None,
        };

        let server = McpServer {
            indexing_state: Arc::new(tokio::sync::Mutex::new(state)),
            ..test_server(db)
        };

        let result = server.handle_indexing_status().await;
        let content = result["content"][0]["text"].as_str().unwrap();
        assert!(content.contains("Testing (5/10)"));
        assert!(content.contains("abc123de"));
    }

    #[tokio::test]
    async fn test_indexing_status_handler_completed() {
        let temp_dir = tempfile::tempdir().unwrap();
        let db = Arc::new(
            DatabaseManager::new(temp_dir.path().to_str().unwrap(), ".".to_string())
                .await
                .unwrap(),
        );
        let started = std::time::SystemTime::now();
        let completed = started + std::time::Duration::from_secs(5);

        let state = IndexingState {
            status: IndexingStatus::Completed {
                files_processed: 100,
            },
            git_sha: Some("def789".to_string()),
            started_at: Some(started),
            completed_at: Some(completed),
        };

        let server = McpServer {
            indexing_state: Arc::new(tokio::sync::Mutex::new(state)),
            ..test_server(db)
        };

        let result = server.handle_indexing_status().await;
        let content = result["content"][0]["text"].as_str().unwrap();
        assert!(content.contains("Completed (100 files processed)"));
        assert!(content.contains("5.00s"));
    }

    #[tokio::test]
    async fn a_stale_index_is_refused_with_the_command_that_fixes_it() {
        // A model cannot see that an answer is short. Hand it the facts as
        // fields, not as a sentence to interpret.
        let temp_dir = tempfile::tempdir().unwrap();
        let db = Arc::new(
            DatabaseManager::new(
                temp_dir.path().join("db").to_str().unwrap(),
                ".".to_string(),
            )
            .await
            .unwrap(),
        );
        db.create_tables().await.unwrap();

        let server = McpServer {
            database_path: temp_dir.path().join("db").to_string_lossy().into_owned(),
            ..test_server(db.clone())
        };

        // A fresh index is current, so nothing is refused.
        assert!(server.refuse_stale_index().await.is_none());

        // What an older semcode leaves: rows read by an older extractor. The
        // mark on its own proves nothing, so backdate it too: staleness is
        // carried by the processed records, which still name the older
        // extractor.
        db.mark_files_processed(vec![semcode::ProcessedFileRecord {
            file: "fs/old.c".to_string(),
            git_sha: None,
            git_file_sha: "cafe1234".to_string(),
            extractor_version: Some("0+tree-sitter-c-0.0.0".to_string()),
        }])
        .await
        .unwrap();
        let table = db
            .connection()
            .open_table("schema_meta")
            .execute()
            .await
            .unwrap();
        table.delete("key = 'schema_version'").await.unwrap();
        let schema = std::sync::Arc::new(arrow_schema::Schema::new(vec![
            arrow_schema::Field::new("key", arrow_schema::DataType::Utf8, false),
            arrow_schema::Field::new("value", arrow_schema::DataType::Utf8, false),
        ]));
        let batch = arrow::record_batch::RecordBatch::try_new(
            schema,
            vec![
                std::sync::Arc::new(arrow::array::StringArray::from(vec!["schema_version"]))
                    as arrow::array::ArrayRef,
                std::sync::Arc::new(arrow::array::StringArray::from(vec!["0"]))
                    as arrow::array::ArrayRef,
            ],
        )
        .unwrap();
        table.add(vec![batch]).execute().await.unwrap();

        let refusal = server
            .refuse_stale_index()
            .await
            .expect("a stale index must be refused");
        assert_eq!(refusal["isError"], json!(true));
        let meta = &refusal["_meta"];
        assert_eq!(meta["index_stale"], json!(true));
        assert_eq!(meta["written_by"], json!(0));
        assert_eq!(meta["expected"], json!(semcode::SCHEMA_VERSION));
        assert!(meta["command"]
            .as_str()
            .unwrap()
            .starts_with("semcode-index -s "));
    }

    #[tokio::test]
    async fn test_indexing_status_handler_failed() {
        let temp_dir = tempfile::tempdir().unwrap();
        let db = Arc::new(
            DatabaseManager::new(temp_dir.path().to_str().unwrap(), ".".to_string())
                .await
                .unwrap(),
        );
        let state = IndexingState {
            status: IndexingStatus::Failed {
                error: "Connection timeout".to_string(),
            },
            git_sha: Some("xyz123".to_string()),
            started_at: Some(std::time::SystemTime::now()),
            completed_at: Some(std::time::SystemTime::now()),
        };

        let server = McpServer {
            indexing_state: Arc::new(tokio::sync::Mutex::new(state)),
            ..test_server(db)
        };

        let result = server.handle_indexing_status().await;
        let content = result["content"][0]["text"].as_str().unwrap();
        assert!(content.contains("Failed: Connection timeout"));
    }

    // Lazy loading tests
    #[test]
    fn test_get_tool_schema_returns_valid_schemas() {
        // Test that all known tools return valid schemas
        for tool_name in ALL_TOOLS {
            let schema = get_tool_schema(tool_name);
            assert!(schema.is_some(), "Schema for {} should exist", tool_name);
            let schema = schema.unwrap();
            assert_eq!(
                schema["name"].as_str().unwrap(),
                tool_name,
                "Schema name should match"
            );
            assert!(
                schema.get("inputSchema").is_some(),
                "Schema for {} should have inputSchema",
                tool_name
            );
        }
    }

    #[test]
    fn test_get_tool_schema_returns_none_for_unknown() {
        assert!(get_tool_schema("nonexistent_tool").is_none());
        assert!(get_tool_schema("").is_none());
    }

    #[test]
    fn test_file_survey_schema_explains_reference_counts() {
        let schema = get_tool_schema("file_survey").unwrap();
        let description = schema["description"].as_str().unwrap();
        assert!(description.contains("distinct_caller_count"));
        assert!(description.contains("distinct_referencer_count"));
        assert!(description.contains("not a source-occurrence count or symbol resolution"));
    }

    /// A failed tool call must carry its message where MCP clients read it.
    fn assert_tool_error(result: &Value, expected: &str) {
        assert_eq!(result["isError"], json!(true), "{result}");
        assert!(result.get("error").is_none(), "{result}");
        let content = result["content"].as_array().expect("content array");
        assert_eq!(content.len(), 1, "{result}");
        assert_eq!(content[0]["type"], json!("text"), "{result}");
        let text = content[0]["text"].as_str().unwrap();
        assert!(text.contains(expected), "{text}");
    }

    #[test]
    fn tool_error_puts_the_message_in_content() {
        let result = tool_error("something went wrong");
        assert_eq!(
            result,
            json!({
                "content": [{"type": "text", "text": "something went wrong"}],
                "isError": true
            })
        );
        assert_tool_error(&tool_error(String::from("owned")), "owned");
    }

    #[tokio::test]
    async fn tool_call_failures_use_the_mcp_error_shape() {
        let temp_dir = tempfile::tempdir().unwrap();
        let db = Arc::new(
            DatabaseManager::new(temp_dir.path().to_str().unwrap(), ".".to_string())
                .await
                .unwrap(),
        );
        let server = test_server(db);

        let cases = [
            (
                json!({"name": "no_such_tool"}),
                "Unknown tool: no_such_tool",
            ),
            (
                json!({"name": "find_function", "arguments": {"name": "x", "scope": {"arch": "x86"}}}),
                "does not take 'scope'",
            ),
            (
                json!({"name": "file_survey", "arguments": {}}),
                "path is required",
            ),
            (
                json!({"name": "compare_branches", "arguments": {"branch1": "main"}}),
                "Both branch1 and branch2 are required",
            ),
            (
                json!({"name": "compare_branches", "arguments": {
                    "branch1": "semcode-no-such-branch-a",
                    "branch2": "semcode-no-such-branch-b"
                }}),
                "Cannot resolve branch 'semcode-no-such-branch-a'",
            ),
            (
                json!({"name": "lore_search", "arguments": {"since_date": "not a date"}}),
                "Invalid --since date 'not a date'",
            ),
            (
                json!({"name": "dig", "arguments": {"commit": "HEAD", "until_date": "not a date"}}),
                "Invalid --until date 'not a date'",
            ),
            (
                json!({"name": "vlore_similar_emails", "arguments": {
                    "message_id": "x", "since_date": "not a date"
                }}),
                "Invalid --since date 'not a date'",
            ),
        ];
        for (params, expected) in cases {
            let name = params["name"].as_str().unwrap();
            let result = server.handle_tool_call(name, &params["arguments"]).await;
            assert_tool_error(&result, expected);
        }
    }

    #[tokio::test]
    async fn test_handle_list_categories_returns_all_categories() {
        let temp_dir = tempfile::tempdir().unwrap();
        let db = Arc::new(
            DatabaseManager::new(temp_dir.path().to_str().unwrap(), ".".to_string())
                .await
                .unwrap(),
        );
        let server = McpServer {
            lazy_mode: true,
            ..test_server(db)
        };

        let result = server.handle_list_categories().await;
        let content = result["content"][0]["text"].as_str().unwrap();

        // Check all 5 categories are listed
        assert!(content.contains("code_lookup"));
        assert!(content.contains("code_search"));
        assert!(content.contains("git_history"));
        assert!(content.contains("lore_email"));
        assert!(content.contains("status"));
    }

    #[tokio::test]
    async fn test_handle_get_tools_returns_schemas_for_category() {
        let temp_dir = tempfile::tempdir().unwrap();
        let db = Arc::new(
            DatabaseManager::new(temp_dir.path().to_str().unwrap(), ".".to_string())
                .await
                .unwrap(),
        );
        let server = McpServer {
            lazy_mode: true,
            ..test_server(db)
        };

        let result = server
            .handle_get_tools(&json!({"category": "code_lookup"}))
            .await;
        let content = result["content"][0]["text"].as_str().unwrap();

        // Should contain the 5 code_lookup tools
        assert!(content.contains("find_function"));
        assert!(content.contains("find_type"));
        assert!(content.contains("find_callers"));
        assert!(content.contains("find_calls"));
        assert!(content.contains("find_callchain"));
    }

    #[tokio::test]
    async fn test_handle_get_tools_invalid_category() {
        let temp_dir = tempfile::tempdir().unwrap();
        let db = Arc::new(
            DatabaseManager::new(temp_dir.path().to_str().unwrap(), ".".to_string())
                .await
                .unwrap(),
        );
        let server = McpServer {
            lazy_mode: true,
            ..test_server(db)
        };

        let result = server
            .handle_get_tools(&json!({"category": "invalid_category"}))
            .await;
        let content = result["content"][0]["text"].as_str().unwrap();

        assert!(content.contains("Unknown category"));
        assert!(content.contains("invalid_category"));
    }

    #[tokio::test]
    async fn test_handle_call_tool_unknown_tool() {
        let temp_dir = tempfile::tempdir().unwrap();
        let db = Arc::new(
            DatabaseManager::new(temp_dir.path().to_str().unwrap(), ".".to_string())
                .await
                .unwrap(),
        );
        let server = McpServer {
            lazy_mode: true,
            ..test_server(db)
        };

        let result = server
            .handle_call_tool(&json!({"tool_name": "nonexistent_tool"}))
            .await;
        let content = result["content"][0]["text"].as_str().unwrap();

        assert!(content.contains("Unknown tool"));
        assert!(content.contains("nonexistent_tool"));
    }

    #[tokio::test]
    async fn test_handle_call_tool_prevents_meta_tool_recursion() {
        let temp_dir = tempfile::tempdir().unwrap();
        let db = Arc::new(
            DatabaseManager::new(temp_dir.path().to_str().unwrap(), ".".to_string())
                .await
                .unwrap(),
        );
        let server = McpServer {
            lazy_mode: true,
            ..test_server(db)
        };

        // Try to call meta-tools via call_tool
        for meta_tool in &["list_categories", "get_tools", "call_tool"] {
            let result = server
                .handle_call_tool(&json!({"tool_name": meta_tool}))
                .await;
            let content = result["content"][0]["text"].as_str().unwrap();
            assert!(
                content.contains("Cannot call meta-tool"),
                "Should prevent calling {} via call_tool",
                meta_tool
            );
        }
    }

    #[tokio::test]
    async fn test_handle_file_survey() {
        let temp_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            temp_dir.path().join("sample.c"),
            "int answer(void) { return helper(); }\n",
        )
        .unwrap();
        let db_dir = temp_dir.path().join("db");
        let db = Arc::new(
            DatabaseManager::new(
                db_dir.to_str().unwrap(),
                temp_dir.path().to_string_lossy().into_owned(),
            )
            .await
            .unwrap(),
        );
        let server = McpServer {
            git_repo_path: temp_dir.path().to_string_lossy().into_owned(),
            ..test_server(db)
        };

        let result = server
            .handle_file_survey(&json!({"path": "sample.c"}))
            .await;
        let content = result["content"][0]["text"].as_str().unwrap();
        let survey: Value = serde_json::from_str(content).unwrap();
        assert_eq!(survey["file"], "sample.c");
        assert_eq!(survey["functions_defined"][0][0], "answer");
        assert_eq!(survey["calls"][0], json!(["helper", 1]));
    }

    #[tokio::test]
    async fn test_lazy_mode_returns_meta_tools_only() {
        let temp_dir = tempfile::tempdir().unwrap();
        let db = Arc::new(
            DatabaseManager::new(temp_dir.path().to_str().unwrap(), ".".to_string())
                .await
                .unwrap(),
        );
        let server = McpServer {
            lazy_mode: true,
            ..test_server(db)
        };

        // Through the handler, so the schemas also convert to rmcp tools.
        let handler = McpHandler::new(Arc::new(server), 1).unwrap();

        // Should return exactly 3 meta-tools
        assert_eq!(
            handler.tools.len(),
            3,
            "Lazy mode should return 3 meta-tools"
        );

        let tool_names: Vec<&str> = handler.tools.iter().map(|t| t.name.as_ref()).collect();
        assert!(tool_names.contains(&"list_categories"));
        assert!(tool_names.contains(&"get_tools"));
        assert!(tool_names.contains(&"call_tool"));
    }

    #[tokio::test]
    async fn test_non_lazy_mode_returns_all_tools() {
        let temp_dir = tempfile::tempdir().unwrap();
        let db = Arc::new(
            DatabaseManager::new(temp_dir.path().to_str().unwrap(), ".".to_string())
                .await
                .unwrap(),
        );
        let handler = McpHandler::new(Arc::new(test_server(db)), 1).unwrap();

        // Should return all 20 tools
        assert_eq!(
            handler.tools.len(),
            20,
            "Non-lazy mode should return all 20 tools"
        );
    }

    #[tokio::test]
    async fn index_data_is_detected_from_table_rows() {
        let temp_dir = tempfile::tempdir().unwrap();
        let db = DatabaseManager::new(temp_dir.path().to_str().unwrap(), ".".to_string())
            .await
            .unwrap();
        assert_eq!(detect_index_data(&db).await, [], "before the tables exist");
        db.create_tables().await.unwrap();
        assert_eq!(detect_index_data(&db).await, [], "with empty tables");

        let known_ids = std::sync::Mutex::new(std::collections::HashMap::new());
        db.insert_lore_emails(&[lore_test_email("ERA", 1_700_000_000, 0)], &known_ids)
            .await
            .unwrap();
        assert_eq!(detect_index_data(&db).await, [IndexData::Lore]);
    }

    #[tokio::test]
    async fn missing_index_data_hides_its_tools_everywhere() {
        // Which data each tool needs, as documented in docs/semcode-mcp.md.
        fn requires(tool: &str) -> Option<IndexData> {
            match tool {
                "lore_search" | "dig" => Some(IndexData::Lore),
                "vgrep_functions" => Some(IndexData::FunctionVectors),
                "vcommit_similar_commits" => Some(IndexData::CommitVectors),
                "vlore_similar_emails" => Some(IndexData::LoreVectors),
                _ => None,
            }
        }
        fn names(tools: &[Value]) -> Vec<String> {
            tools
                .iter()
                .map(|tool| tool["name"].as_str().unwrap().to_owned())
                .collect()
        }
        fn text(result: &Value) -> &str {
            result["content"][0]["text"].as_str().unwrap()
        }
        fn words(text: &str) -> Vec<&str> {
            text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .collect()
        }

        let temp_dir = tempfile::tempdir().unwrap();
        let db = Arc::new(
            DatabaseManager::new(temp_dir.path().to_str().unwrap(), ".".to_string())
                .await
                .unwrap(),
        );
        let mut server = test_server(db);

        // No data, all data, and each kind alone.
        let cases = [vec![], IndexData::ALL.to_vec()]
            .into_iter()
            .chain(IndexData::ALL.map(|data| vec![data]));
        for present in cases {
            server.index_data = present.clone();
            let (mut offered, hidden): (Vec<&str>, Vec<&str>) = ALL_TOOLS
                .iter()
                .partition(|tool| requires(tool).is_none_or(|data| present.contains(&data)));
            offered.sort_unstable();

            // Eager discovery offers exactly the enabled tools.
            server.lazy_mode = false;
            let mut eager = names(&server.tools());
            eager.sort_unstable();
            assert_eq!(eager, offered, "eager discovery with {present:?}");

            // Lazy discovery offers the same tools, each in exactly one
            // category, and lists exactly the categories that have tools.
            server.lazy_mode = true;
            let listing = server.handle_list_categories().await;
            let listed = words(text(&listing));
            let mut lazy = Vec::new();
            for category in TOOL_CATEGORIES {
                let reply = server
                    .handle_get_tools(&json!({"category": category.name}))
                    .await;
                // An unavailable category gets a plain-text refusal.
                let tools = serde_json::from_str::<Value>(text(&reply))
                    .map(|schemas| names(schemas["tools"].as_array().unwrap()))
                    .unwrap_or_default();
                assert_eq!(
                    listed.contains(&category.name),
                    !tools.is_empty(),
                    "{} listing with {present:?}",
                    category.name
                );
                lazy.extend(tools);
            }
            lazy.sort_unstable();
            assert_eq!(lazy, offered, "lazy discovery with {present:?}");
            for tool in &hidden {
                assert!(!listed.contains(tool), "categories list hidden {tool}");
            }

            // The instructions never point a client at a hidden tool, name
            // each missing capability, and leave indexing to the operator.
            for lazy_mode in [false, true] {
                server.lazy_mode = lazy_mode;
                let instructions = server.instructions();
                for tool in &hidden {
                    assert!(
                        !words(&instructions).contains(tool),
                        "instructions name hidden {tool} (lazy: {lazy_mode})"
                    );
                }
                for data in IndexData::ALL.iter().filter(|d| !present.contains(d)) {
                    assert!(
                        instructions.contains(data.capability()),
                        "instructions omit missing {data:?} (lazy: {lazy_mode})"
                    );
                }
                assert!(
                    !instructions.contains("semcode-index"),
                    "instructions give indexing advice (lazy: {lazy_mode})"
                );
                // Eager instructions keep guidance for the optional tools
                // that are offered.
                if !lazy_mode {
                    for tool in offered.iter().filter(|tool| requires(tool).is_some()) {
                        assert!(
                            words(&instructions).contains(tool),
                            "instructions omit offered {tool}"
                        );
                    }
                }
            }

            // Hidden tools cannot be called, directly or through call_tool,
            // and the error says what data is missing.
            for tool in &hidden {
                let direct = server.handle_tool_call(tool, &json!({})).await;
                assert_tool_error(&direct, tool);
                assert_tool_error(&direct, requires(tool).unwrap().capability());
                assert_tool_error(
                    &server
                        .handle_tool_call("call_tool", &json!({"tool_name": tool}))
                        .await,
                    tool,
                );
            }
        }
    }

    fn git_run(repo: &std::path::Path, args: &[&str]) {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(repo)
            // Do not inherit developer's git configuration.
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_AUTHOR_NAME", "Semcode Test")
            .env("GIT_AUTHOR_EMAIL", "semcode@example.com")
            .env("GIT_COMMITTER_NAME", "Semcode Test")
            .env("GIT_COMMITTER_EMAIL", "semcode@example.com")
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?} failed");
    }

    /// A repository whose HEAD modifies `a.c`, so background indexing has a
    /// changed C file to check against the index, and an empty database.
    struct BackgroundFixture {
        _repo_dir: tempfile::TempDir,
        db_dir: tempfile::TempDir,
        repo: String,
        db: Arc<DatabaseManager>,
    }

    impl BackgroundFixture {
        async fn new() -> Self {
            let repo_dir = tempfile::tempdir().unwrap();
            let repo = repo_dir.path();
            git_run(repo, &["init", "-q"]);
            std::fs::write(repo.join("a.c"), "int a(void)\n{\n\treturn 1;\n}\n").unwrap();
            git_run(repo, &["add", "a.c"]);
            git_run(repo, &["commit", "-q", "-m", "first"]);
            std::fs::write(repo.join("a.c"), "int a(void)\n{\n\treturn 2;\n}\n").unwrap();
            git_run(repo, &["commit", "-q", "-am", "second"]);

            let repo = repo.to_str().unwrap().to_string();
            let db_dir = tempfile::tempdir().unwrap();
            let db = Arc::new(
                DatabaseManager::new(db_dir.path().to_str().unwrap(), repo.clone())
                    .await
                    .unwrap(),
            );
            db.create_tables().await.unwrap();
            Self {
                _repo_dir: repo_dir,
                db_dir,
                repo,
                db,
            }
        }

        /// Run background indexing to the end with a fresh state.
        async fn run(&self) -> Arc<tokio::sync::Mutex<IndexingState>> {
            let state = Arc::new(tokio::sync::Mutex::new(IndexingState::new()));
            index_current_commit_background(self.db.clone(), self.repo.clone(), state.clone())
                .await;
            state
        }
    }

    #[tokio::test]
    async fn an_outgoing_dispatch_keeps_the_callchain_from_reporting_isolation() {
        let fixture = BackgroundFixture::new().await;
        let repo = std::path::Path::new(&fixture.repo);
        std::fs::write(
            repo.join("a.c"),
            "struct ops { int (*read)(void); };\n\
             int read_value(void) { return 1; }\n\
             struct ops reader = { .read = read_value };\n\
             int dispatch(struct ops *p) { return p->read(); }\n",
        )
        .unwrap();
        git_run(repo, &["commit", "-q", "-am", "dispatch"]);
        let state = fixture.run().await;
        assert!(matches!(
            state.lock().await.status,
            IndexingStatus::Completed { .. }
        ));
        let sha = semcode::git::get_git_sha(repo).unwrap().unwrap();

        let text =
            mcp_show_callchain_with_limits(&fixture.db, "dispatch", &sha, 2, 3, 15, Context::Any)
                .await
                .unwrap();
        assert!(text.contains("=== Dispatches ==="), "{text}");
        assert!(text.contains("read_value"), "{text}");
        assert!(!text.contains("This function is isolated"), "{text}");
    }

    // When HEAD is already indexed, background indexing takes the fast path
    // and returns early. The status must still reach a terminal state rather
    // than staying at "Not started" forever.
    #[tokio::test]
    async fn test_background_indexing_already_indexed_reports_completed() {
        let fixture = BackgroundFixture::new().await;

        // First run indexes HEAD through the full path.
        let first = fixture.run().await;
        assert!(
            matches!(first.lock().await.status, IndexingStatus::Completed { .. }),
            "first run should complete indexing"
        );

        // Second run finds the changed file already indexed and returns early.
        let second = fixture.run().await;
        let state = second.lock().await;
        assert!(
            matches!(state.status, IndexingStatus::Completed { .. }),
            "already-indexed fast path left status at {:?}",
            state.status
        );
        assert!(state.completed_at.is_some());
    }

    // When the processed-files lookup fails, background indexing must still
    // end in a terminal state (Completed or Failed), not "Not started".
    #[tokio::test]
    async fn test_background_indexing_lookup_failure_reaches_terminal_state() {
        let fixture = BackgroundFixture::new().await;

        // Drop the table the already-indexed check reads, so the lookup errors.
        let conn = lancedb::connect(fixture.db_dir.path().to_str().unwrap())
            .execute()
            .await
            .unwrap();
        conn.drop_table("processed_files", &[]).await.unwrap();
        assert!(fixture.db.get_processed_file_pairs().await.is_err());

        let state = fixture.run().await;
        let state = state.lock().await;
        assert!(
            matches!(
                state.status,
                IndexingStatus::Completed { .. } | IndexingStatus::Failed { .. }
            ),
            "lookup failure left status at {:?}",
            state.status
        );
        assert!(state.completed_at.is_some());
    }

    /// A HEAD that only adds an opted-out file never indexes it through
    /// the background path: the shared trigger drops it, so the run is
    /// skipped and the file stays out of the index.
    #[tokio::test]
    async fn background_indexer_skips_opted_out_extensions() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        git_run(repo, &["init", "-q"]);
        std::fs::write(repo.join("a.c"), "int keep_fn(void)\n{\n\treturn 1;\n}\n").unwrap();
        git_run(repo, &["add", "."]);
        git_run(repo, &["commit", "-q", "-m", "v1"]);
        let sha1 = semcode::git::get_git_sha(repo).unwrap().unwrap();

        let db_manager = std::sync::Arc::new(
            semcode::DatabaseManager::new(
                repo.join("t.db").to_str().unwrap(),
                repo.to_string_lossy().into_owned(),
            )
            .await
            .unwrap(),
        );
        db_manager.create_tables().await.unwrap();
        // Built for C only: the record pins what later runs may read.
        semcode::git_range::process_git_tree(
            repo,
            &sha1,
            &["c".to_string()],
            db_manager.clone(),
            true,
            1,
            &[],
        )
        .await
        .unwrap();

        std::fs::write(repo.join("b.py"), "def py_fn():\n    return 1\n").unwrap();
        git_run(repo, &["add", "."]);
        git_run(repo, &["commit", "-q", "-m", "v2 adds python"]);
        let sha2 = semcode::git::get_git_sha(repo).unwrap().unwrap();

        let state = Arc::new(Mutex::new(IndexingState::new()));
        index_current_commit_background(
            db_manager.clone(),
            repo.to_string_lossy().into_owned(),
            state,
        )
        .await;

        assert!(
            db_manager
                .find_function_git_aware("py_fn", &sha2)
                .await
                .unwrap()
                .is_none(),
            "opted-out .py must stay out of the index"
        );
        assert!(
            db_manager
                .find_function_git_aware("keep_fn", &sha2)
                .await
                .unwrap()
                .is_some(),
            "the C row stays visible at the new SHA"
        );
    }

    /// A rename-only HEAD through the background path: the destination
    /// indexes even though its blob did not change.
    #[tokio::test]
    async fn background_indexer_indexes_a_rename_destination() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        git_run(repo, &["init", "-q"]);
        std::fs::write(
            repo.join("old.c"),
            "int moved_fn(void)\n{\n\treturn 1;\n}\n",
        )
        .unwrap();
        git_run(repo, &["add", "."]);
        git_run(repo, &["commit", "-q", "-m", "v1"]);
        let sha1 = semcode::git::get_git_sha(repo).unwrap().unwrap();

        let db_manager = std::sync::Arc::new(
            semcode::DatabaseManager::new(
                repo.join("t.db").to_str().unwrap(),
                repo.to_string_lossy().into_owned(),
            )
            .await
            .unwrap(),
        );
        db_manager.create_tables().await.unwrap();
        semcode::git_range::process_git_tree(
            repo,
            &sha1,
            &semcode::file_extensions::default_extensions(),
            db_manager.clone(),
            false,
            1,
            &[],
        )
        .await
        .unwrap();

        git_run(repo, &["mv", "old.c", "new.c"]);
        git_run(repo, &["commit", "-q", "-m", "v2 rename"]);
        let sha2 = semcode::git::get_git_sha(repo).unwrap().unwrap();

        let state = Arc::new(Mutex::new(IndexingState::new()));
        index_current_commit_background(
            db_manager.clone(),
            repo.to_string_lossy().into_owned(),
            state,
        )
        .await;

        let blob = String::from_utf8(
            std::process::Command::new("git")
                .args(["rev-parse", &format!("{sha2}:new.c")])
                .current_dir(repo)
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_string();
        assert!(
            db_manager
                .is_file_processed_at_path(&blob, "new.c")
                .await
                .unwrap(),
            "renamed destination must record as processed"
        );
        let found = db_manager
            .find_function_git_aware("moved_fn", &sha2)
            .await
            .unwrap()
            .expect("moved_fn must resolve at the new SHA");
        assert_eq!(found.file_path, "new.c");
    }

    /// An empty HEAD over a fresh index still indexes through the
    /// background path: skipping on "no changes" would leave a fresh
    /// database empty.
    #[tokio::test]
    async fn background_indexer_empty_head_over_fresh_index() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        git_run(repo, &["init", "-q"]);
        std::fs::write(repo.join("a.c"), "int keep_fn(void)\n{\n\treturn 1;\n}\n").unwrap();
        git_run(repo, &["add", "."]);
        git_run(repo, &["commit", "-q", "-m", "v1"]);
        git_run(repo, &["commit", "-q", "--allow-empty", "-m", "v2 empty"]);
        let sha = semcode::git::get_git_sha(repo).unwrap().unwrap();

        let db_manager = std::sync::Arc::new(
            semcode::DatabaseManager::new(
                repo.join("t.db").to_str().unwrap(),
                repo.to_string_lossy().into_owned(),
            )
            .await
            .unwrap(),
        );
        db_manager.create_tables().await.unwrap();

        let state = Arc::new(Mutex::new(IndexingState::new()));
        index_current_commit_background(
            db_manager.clone(),
            repo.to_string_lossy().into_owned(),
            state,
        )
        .await;

        assert!(
            db_manager
                .find_function_git_aware("keep_fn", &sha)
                .await
                .unwrap()
                .is_some(),
            "empty HEAD must not leave a fresh index empty"
        );
    }

    /// A tip with nothing new still picks up missed files: v1 indexed,
    /// a C change missed in v2, a Makefile-only v3 as HEAD. The run
    /// walks HEAD's whole manifest and finds the missed file; skipping
    /// on "no indexable
    /// change" would leave it missing at HEAD.
    #[tokio::test]
    async fn background_indexer_barren_tip_catches_up() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        git_run(repo, &["init", "-q"]);
        std::fs::write(repo.join("a.c"), "int keep_fn(void)\n{\n\treturn 1;\n}\n").unwrap();
        git_run(repo, &["add", "."]);
        git_run(repo, &["commit", "-q", "-m", "v1"]);
        let sha1 = semcode::git::get_git_sha(repo).unwrap().unwrap();

        let db_manager = std::sync::Arc::new(
            semcode::DatabaseManager::new(
                repo.join("t.db").to_str().unwrap(),
                repo.to_string_lossy().into_owned(),
            )
            .await
            .unwrap(),
        );
        db_manager.create_tables().await.unwrap();
        semcode::git_range::process_git_tree(
            repo,
            &sha1,
            &semcode::file_extensions::default_extensions(),
            db_manager.clone(),
            false,
            1,
            &[],
        )
        .await
        .unwrap();

        // v2 goes unindexed: no run happens between the commits.
        std::fs::write(repo.join("b.c"), "int new_fn(void)\n{\n\treturn 2;\n}\n").unwrap();
        git_run(repo, &["add", "."]);
        git_run(repo, &["commit", "-q", "-m", "v2 adds c, missed"]);
        std::fs::write(repo.join("Makefile"), "all:\n\ttrue\n").unwrap();
        git_run(repo, &["add", "."]);
        git_run(repo, &["commit", "-q", "-m", "v3 makefile only"]);
        let sha3 = semcode::git::get_git_sha(repo).unwrap().unwrap();

        let state = Arc::new(Mutex::new(IndexingState::new()));
        index_current_commit_background(
            db_manager.clone(),
            repo.to_string_lossy().into_owned(),
            state,
        )
        .await;

        assert!(
            db_manager
                .find_function_git_aware("new_fn", &sha3)
                .await
                .unwrap()
                .is_some(),
            "a tip with nothing new must still pick up the missed C change"
        );
    }

    /// A metadata read error marks Failed instead of widening: without
    /// readable options the run must not index under guessed ones.
    #[tokio::test]
    async fn background_indexer_metadata_error_marks_failed() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        git_run(repo, &["init", "-q"]);
        std::fs::write(repo.join("a.c"), "int keep_fn(void)\n{\n\treturn 1;\n}\n").unwrap();
        git_run(repo, &["add", "."]);
        git_run(repo, &["commit", "-q", "-m", "v1"]);
        let sha1 = semcode::git::get_git_sha(repo).unwrap().unwrap();

        let db_manager = std::sync::Arc::new(
            semcode::DatabaseManager::new(
                repo.join("t.db").to_str().unwrap(),
                repo.to_string_lossy().into_owned(),
            )
            .await
            .unwrap(),
        );
        db_manager.create_tables().await.unwrap();
        semcode::git_range::process_git_tree(
            repo,
            &sha1,
            &semcode::file_extensions::default_extensions(),
            db_manager.clone(),
            false,
            1,
            &[],
        )
        .await
        .unwrap();

        std::fs::write(repo.join("a.c"), "int keep_fn(void)\n{\n\treturn 2;\n}\n").unwrap();
        git_run(repo, &["add", "."]);
        git_run(repo, &["commit", "-q", "-m", "v2 touch"]);
        // Corrupt the options table past reading: a missing table reads
        // as no record, but garbage must error.
        std::fs::remove_dir_all(repo.join("t.db").join("schema_meta.lance")).unwrap();
        std::fs::write(repo.join("t.db").join("schema_meta.lance"), b"garbage").unwrap();

        let state = Arc::new(Mutex::new(IndexingState::new()));
        index_current_commit_background(
            db_manager.clone(),
            repo.to_string_lossy().into_owned(),
            state.clone(),
        )
        .await;

        let state = state.lock().await;
        match &state.status {
            IndexingStatus::Failed { error } => assert!(
                error.contains("Startup state check"),
                "must fail at startup, not later: {error}"
            ),
            other => panic!("metadata error must mark Failed, got {other:?}"),
        }
    }

    /// The MCP callers surface carries the same macro-via edges as the
    /// REPL: a handover chain with per-hop evidence on a macro fixture.
    #[tokio::test]
    async fn mcp_callers_shows_macro_via_edges() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        let git = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .args(args)
                .current_dir(repo)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_AUTHOR_NAME", "Semcode Test")
                .env("GIT_AUTHOR_EMAIL", "semcode@example.com")
                .env("GIT_COMMITTER_NAME", "Semcode Test")
                .env("GIT_COMMITTER_EMAIL", "semcode@example.com")
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?} failed");
        };
        git(&["init", "-q"]);
        std::fs::write(
            repo.join("m.h"),
            "#define WRAP(_fn, x) _fn(x)\n#define LOGM(s) WRAP(efn, s)\nvoid efn(const char *s);\n",
        )
        .unwrap();
        std::fs::write(
            repo.join("u.c"),
            "#include \"m.h\"\nint c1(void) { LOGM(\"hi\"); return 0; }\nvoid efn(const char *s) { (void)s; }\n",
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "fixture"]);
        let sha = semcode::git::get_git_sha(repo).unwrap().unwrap();
        let db = std::sync::Arc::new(
            DatabaseManager::new(
                repo.join(".semcode.db").to_str().unwrap(),
                repo.to_string_lossy().into_owned(),
            )
            .await
            .unwrap(),
        );
        db.create_tables().await.unwrap();
        semcode::git_range::process_git_tree(
            repo,
            &sha,
            &["c".to_string(), "h".to_string()],
            db.clone(),
            false,
            1,
            &[],
        )
        .await
        .unwrap();
        let text = mcp_show_callers(&db, "efn", &sha, Context::Any)
            .await
            .unwrap();
        assert!(text.contains("Via Macros"), "{text}");
        assert!(text.contains("via WRAP"), "{text}");
        assert!(text.contains("c1"), "{text}");
    }

    /// A method called only through a receiver has callers: the answer must
    /// not open by saying that nothing calls it.
    #[tokio::test]
    async fn mcp_callers_of_a_method_do_not_open_with_a_denial() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        let git = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .args(args)
                .current_dir(repo)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_AUTHOR_NAME", "Semcode Test")
                .env("GIT_AUTHOR_EMAIL", "semcode@example.com")
                .env("GIT_COMMITTER_NAME", "Semcode Test")
                .env("GIT_COMMITTER_EMAIL", "semcode@example.com")
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?} failed");
        };
        git(&["init", "-q"]);
        std::fs::write(
            repo.join("door.cpp"),
            "struct Door {\n\tvoid open() {}\n\tvoid shut() {}\n};\n\
             void enter()\n{\n\tDoor d;\n\td.open();\n}\n\
             struct Lock {\n\tvoid turn(int) {}\n\tvoid turn(int, int) {}\n};\n\
             void twice()\n{\n\tLock l;\n\tl.turn(1, 2);\n}\n",
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "fixture"]);
        let sha = semcode::git::get_git_sha(repo).unwrap().unwrap();
        let db = std::sync::Arc::new(
            DatabaseManager::new(
                repo.join(".semcode.db").to_str().unwrap(),
                repo.to_string_lossy().into_owned(),
            )
            .await
            .unwrap(),
        );
        db.create_tables().await.unwrap();
        semcode::git_range::process_git_tree(
            repo,
            &sha,
            &["cpp".to_string()],
            db.clone(),
            false,
            1,
            &[],
        )
        .await
        .unwrap();
        let text = mcp_show_callers(&db, "open", &sha, Context::Any)
            .await
            .unwrap();
        assert!(text.contains("enter at door.cpp:8"), "{text}");
        assert!(!text.contains("No functions call"), "{text}");

        let text = mcp_show_callers(&db, "shut", &sha, Context::Any)
            .await
            .unwrap();
        assert!(text.contains("No functions call"), "{text}");

        // An overload without a caller points at the one that has it.
        let text = mcp_show_callers(&db, "Lock::turn", &sha, Context::Any)
            .await
            .unwrap();
        assert!(!text.contains("twice"), "{text}");
        assert!(
            text.contains("No functions call function 'Lock::turn@door.cpp:11'"),
            "{text}"
        );
        assert!(
            text.contains("find_callers 'Lock::turn@door.cpp:12' for (int, int): 1 call site"),
            "{text}"
        );
        let text = mcp_show_callers(&db, "Lock::turn@door.cpp:99", &sha, Context::Any)
            .await
            .unwrap();
        assert!(
            text.contains("no single definition at door.cpp:99"),
            "{text}"
        );
        assert!(!text.contains("Callers ==="), "{text}");
        let picked = "Lock::turn@door.cpp:12";
        let text = mcp_show_callers(&db, picked, &sha, Context::Any)
            .await
            .unwrap();
        assert!(text.contains("twice at door.cpp:17"), "{text}");
        assert!(!text.contains("No functions call"), "{text}");
        let text = mcp_show_callchain_with_limits(&db, picked, &sha, 2, 3, 15, Context::Any)
            .await
            .unwrap();
        assert!(text.contains(":17) calls"), "{text}");
    }
}
