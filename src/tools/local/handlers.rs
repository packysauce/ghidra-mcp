// Copyright 2026 ByteLand Technology Limited
// SPDX-License-Identifier: MIT

//! Execution handlers for multi-step local operations in [`super::LOCAL_OPERATIONS`].

use super::{
    millis_or, parse, AnalysisArgs, AttachArgs, Daemon, JobArgs, OpenArgs, Output, Request,
    ShutdownArgs,
};
use crate::error::DomainError;
use crate::import::{is_gpr_path, OpenOptions};
use crate::model::{job_kind, JobStatus, SessionRecord};
use crate::upload::PrepareParams;
use crate::{analysis, analysis_family, debug, session};
use anyhow::Result;
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

/// Returns the MD5 of each live session and the ID of each job that runs.
fn live_work(daemon: &Daemon) -> (Vec<String>, Vec<String>) {
    let mut sessions: Vec<String> = daemon
        .state
        .sessions()
        .into_iter()
        .filter(|session| session.status.is_live())
        .map(|session| session.session_id)
        .collect();
    let mut jobs: Vec<String> = daemon
        .state
        .jobs()
        .into_iter()
        .filter(|job| job.status == JobStatus::Running)
        .map(|job| job.id)
        .collect();
    sessions.sort();
    jobs.sort();
    (sessions, jobs)
}

/// Runs `ghidra_daemon status`.
pub(super) fn daemon_status(daemon: &Daemon) -> Output {
    let control = &daemon.control;
    let started = control
        .started_at
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    let uptime = control.started_at.elapsed().unwrap_or_default();
    let sessions: Vec<Value> = daemon
        .state
        .sessions()
        .iter()
        .map(SessionRecord::summary)
        .collect();
    let jobs: Vec<_> = daemon
        .state
        .jobs()
        .into_iter()
        .filter(|job| job.status == JobStatus::Running)
        .collect();
    let pid = std::process::id();
    (
        format!("Daemon {pid} runs with {} session(s)", sessions.len()),
        json!({
            "daemon": {
                "pid": pid,
                "version": env!("CARGO_PKG_VERSION"),
                "startedAt": started.as_secs(),
                "uptimeSeconds": uptime.as_secs(),
                "mcpUrl": control.mcp_url,
            },
            "sessions": sessions,
            "jobs": jobs,
        }),
    )
}

/// The time between the reply of `ghidra_daemon shutdown` and the start of the shutdown.
/// Then the reply gets to the client before the daemon closes the connections.
const SHUTDOWN_DELAY: Duration = Duration::from_millis(200);

/// Runs `ghidra_daemon shutdown`.
pub(super) fn shutdown_daemon(daemon: &Daemon, request: Request) -> Result<Output> {
    let ShutdownArgs { force } = parse(&request.label, request.params)?;
    let (sessions, jobs) = live_work(daemon);
    if !force && (!sessions.is_empty() || !jobs.is_empty()) {
        return Err(DomainError::invalid_argument(
            "force",
            format!(
                "the daemon has {} live session(s) {sessions:?} and {} running job(s) {jobs:?}; \
                 set force=true to stop it",
                sessions.len(),
                jobs.len()
            ),
        )
        .into());
    }
    let shutdown = daemon.control.shutdown.clone();
    tokio::spawn(async move {
        tokio::time::sleep(SHUTDOWN_DELAY).await;
        shutdown.cancel();
    });
    Ok((
        "The daemon is shutting down".to_string(),
        json!({ "shuttingDown": true, "sessions": sessions, "jobs": jobs }),
    ))
}

/// Runs `ghidra_session open`: imports a binary, attaches a `.gpr` project, or reopens an MD5.
pub(super) async fn open_session(daemon: &Daemon, request: Request) -> Result<Output> {
    let args: OpenArgs = parse(&request.label, request.params)?;
    let options = OpenOptions::from_raw(
        args.processor.as_deref(),
        args.compiler_spec.as_deref(),
        args.loader.as_deref(),
        args.base_address.as_deref(),
        args.reimport,
        args.program_name.as_deref(),
        args.server_user.as_deref(),
        args.server_password.as_deref(),
    )?;
    let state = &daemon.state;
    let wait = args
        .wait
        .then(|| millis_or(args.timeout_ms, state.config.launch_timeout()));
    match (args.path, request.md5) {
        (Some(path), None) => {
            let raw = PathBuf::from(path);
            options.validate_for_target(is_gpr_path(&raw))?;
            session::open_with_options(state, None, Some(&raw), options, wait).await
        }
        (None, Some(md5)) => {
            session::open_with_options(state, Some(md5), None, options, wait).await
        }
        (None, None) => Err(DomainError::invalid_argument(
            "path/md5",
            "`ghidra_session open` requires either params.path or md5",
        )
        .into()),
        (Some(_), Some(_)) => Err(DomainError::invalid_argument(
            "path/md5",
            "`ghidra_session open` accepts either params.path or md5, not both",
        )
        .into()),
    }
}

/// Runs `ghidra_session attach`: connects to a loopback `Bridge.java` endpoint or issues arguments.
pub(super) async fn attach_session(daemon: &Daemon, request: Request) -> Result<Output> {
    let args: AttachArgs = parse(&request.label, request.params)?;
    let state = &daemon.state;
    let endpoint_url = match (args.ws_url, args.port) {
        (Some(_), Some(_)) => {
            return Err(DomainError::invalid_argument(
                "wsUrl/port",
                "`ghidra_session attach` accepts either params.wsUrl or params.port, not both",
            )
            .into());
        }
        (Some(url), None) => Some(url),
        (None, Some(port)) => Some(crate::bridge::gui_ws_url_for_port(port)?),
        (None, None) => None,
    };
    if endpoint_url.is_none() && args.token.is_some() {
        return Err(DomainError::invalid_argument(
            "token",
            "`params.token` requires `params.wsUrl` or `params.port`",
        )
        .into());
    }
    let (md5, file_name) = resolve_attach_identity(args.path, request.md5, args.file_name).await?;
    if let Some(ws_url) = endpoint_url {
        let timeout = millis_or(args.timeout_ms, state.config.launch_timeout());
        return session::attach_endpoint(
            state,
            md5,
            file_name,
            &ws_url,
            args.token.as_deref(),
            timeout,
        )
        .await;
    }
    let wait = args
        .wait
        .then(|| millis_or(args.timeout_ms, state.config.launch_timeout()));
    session::attach(state, md5, file_name, wait).await
}

/// Resolves the `(md5, file_name)` pair for `ghidra_session attach`.
async fn resolve_attach_identity(
    path: Option<String>,
    md5: Option<String>,
    file_name: Option<String>,
) -> Result<(String, Option<String>)> {
    match (path, md5) {
        (Some(_), Some(_)) => Err(DomainError::invalid_argument(
            "path/md5",
            "`ghidra_session attach` accepts either params.path or md5, not both",
        )
        .into()),
        (Some(raw), None) => {
            let path = PathBuf::from(raw).canonicalize().map_err(|err| {
                DomainError::missing_target(
                    "path",
                    format!("target path cannot be resolved: {err}"),
                )
            })?;
            if !path.is_file() {
                return Err(
                    DomainError::missing_target("path", "target path is not a file").into(),
                );
            }
            let inferred_name = path
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(|| {
                    DomainError::invalid_argument("path", "binary filename must be valid UTF-8")
                })?
                .to_string();
            let md5 = tokio::task::spawn_blocking(move || crate::ghidra::file_md5(&path))
                .await
                .map_err(|err| DomainError::Internal {
                    message: format!("file_md5 task panicked: {err}"),
                })??;
            Ok((md5, Some(file_name.unwrap_or(inferred_name))))
        }
        (None, Some(md5)) => Ok((md5, file_name)),
        (None, None) => Ok((uuid::Uuid::new_v4().simple().to_string(), file_name)),
    }
}

/// Runs `ghidra_analysis start`.
pub(super) async fn start_analysis(daemon: &Daemon, request: Request) -> Result<Output> {
    let md5 = request.session();
    let args: AnalysisArgs = parse(&request.label, request.params)?;
    let state = &daemon.state;
    let wait = args
        .wait
        .then(|| millis_or(args.timeout_ms, state.config.timeouts.analysis_import));
    let job = analysis::start(state, md5.clone(), args.params, wait).await?;
    let text = if wait.is_some() && job.status == JobStatus::Completed {
        format!("Analysis completed for session {md5}")
    } else {
        format!("Analysis started for session {md5}")
    };
    Ok((text, json!({ "job": job })))
}
/// Runs `ghidra_job cancel`: requests analysis cancellation and marks the job cancelled.
pub(super) async fn cancel_job(daemon: &Daemon, request: Request) -> Result<Output> {
    let args: JobArgs = parse(&request.label, request.params)?;
    let state = &daemon.state;
    let job = state.job(&args.job_id)?;
    if job.status != JobStatus::Running {
        return Err(DomainError::invalid_argument(
            "jobId",
            format!("job is not running: {}", args.job_id),
        )
        .into());
    }
    if job.kind != job_kind::START_ANALYSIS {
        return Err(DomainError::invalid_argument(
            "jobId",
            format!("job kind is not cancellable: {}", job.kind),
        )
        .into());
    }
    let Some(md5) = job.session_id.clone() else {
        return Err(DomainError::invalid_argument(
            "jobId",
            format!("analysis job has no session: {}", args.job_id),
        )
        .into());
    };
    let response = session::call(state, &md5, "analysis.cancel", json!({})).await?;
    if let Some(error) = response.error {
        return Err(DomainError::from_bridge(response.status, &error).into());
    }
    let cancelled = state.cancel_job(&args.job_id)?;
    Ok((
        format!("Requested cancellation of job {}", args.job_id),
        json!({ "job": cancelled }),
    ))
}
#[derive(Deserialize)]
struct DebugSessionArgs {
    #[serde(rename = "sessionId")]
    session_id: String,
}

#[derive(Deserialize)]
struct DebugLaunchArgs {
    #[serde(default)]
    target: Option<String>,
}

#[derive(Deserialize)]
struct DebugBreakpointSetArgs {
    #[serde(rename = "sessionId")]
    session_id: String,
    address: String,
    #[serde(default = "default_debug_enabled")]
    enabled: bool,
}

#[derive(Deserialize)]
struct DebugBreakpointDeleteArgs {
    #[serde(rename = "sessionId")]
    session_id: String,
    #[serde(rename = "breakpointId")]
    breakpoint_id: String,
}

#[derive(Deserialize)]
struct DebugMemoryReadArgs {
    #[serde(rename = "sessionId")]
    session_id: String,
    address: String,
    #[serde(default = "default_debug_length")]
    length: u32,
}

fn default_debug_enabled() -> bool {
    true
}

fn default_debug_length() -> u32 {
    16
}

#[derive(Deserialize)]
struct DebugTraceArgs {
    #[serde(rename = "sessionId")]
    session_id: String,
    #[serde(default)]
    since: u64,
    #[serde(default = "default_debug_limit")]
    limit: usize,
}

fn default_debug_limit() -> usize {
    200
}

pub(super) async fn debug_capabilities(_daemon: &Daemon, _request: Request) -> Result<Output> {
    Ok((
        "Debugger/trace proof available".to_string(),
        json!({
            "available": true,
            "mode": "static-program-proof",
            "features": [
                "launch", "attach", "step", "continue", "breakpoints",
                "registers", "stack", "modules", "memory", "trace-events"
            ],
        }),
    ))
}

pub(super) async fn debug_session_launch(daemon: &Daemon, request: Request) -> Result<Output> {
    let md5 = request.session();
    let args: DebugLaunchArgs = parse(&request.label, request.params)?;
    let session = debug::launch(&daemon.state, &md5, args.target, false).await?;
    Ok((
        format!("Launched debug session {}", session.id),
        json!({ "session": session }),
    ))
}

pub(super) async fn debug_session_attach(daemon: &Daemon, request: Request) -> Result<Output> {
    let md5 = request.session();
    let args: DebugLaunchArgs = parse(&request.label, request.params)?;
    let session = debug::launch(&daemon.state, &md5, args.target, true).await?;
    Ok((
        format!("Attached debug session {}", session.id),
        json!({ "session": session }),
    ))
}

pub(super) async fn debug_session_list(daemon: &Daemon, request: Request) -> Result<Output> {
    let md5 = request.session();
    let sessions = daemon.state.debug_sessions(&md5);
    Ok((
        format!("Found {} debug session(s)", sessions.len()),
        json!({ "sessions": sessions }),
    ))
}

pub(super) async fn debug_session_get(daemon: &Daemon, request: Request) -> Result<Output> {
    let args: DebugSessionArgs = parse(&request.label, request.params)?;
    let session = daemon.state.debug_session(&args.session_id)?;
    Ok((
        format!("Fetched debug session {}", session.id),
        json!({ "session": session }),
    ))
}

pub(super) async fn debug_session_close(daemon: &Daemon, request: Request) -> Result<Output> {
    let md5 = request.session();
    let args: DebugSessionArgs = parse(&request.label, request.params)?;
    let session = daemon.state.remove_debug_session(&args.session_id)?;
    daemon.state.push_event(
        "debugger.event",
        Some(&md5),
        json!({
            "session_id": session.id,
            "kind": "session",
            "pc": session.pc,
            "message": "debug session closed",
        }),
    );
    Ok((
        format!("Closed debug session {}", session.id),
        json!({ "session": session, "closed": true }),
    ))
}

pub(super) async fn debug_breakpoint_set(daemon: &Daemon, request: Request) -> Result<Output> {
    let md5 = request.session();
    let args: DebugBreakpointSetArgs = parse(&request.label, request.params)?;
    let breakpoint = debug::set_breakpoint(
        &daemon.state,
        &md5,
        &args.session_id,
        &args.address,
        args.enabled,
    )?;
    Ok((
        format!("Set breakpoint {}", breakpoint.id),
        json!({ "breakpoint": breakpoint }),
    ))
}

pub(super) async fn debug_breakpoint_delete(daemon: &Daemon, request: Request) -> Result<Output> {
    let md5 = request.session();
    let args: DebugBreakpointDeleteArgs = parse(&request.label, request.params)?;
    let deleted = debug::delete_breakpoint(
        &daemon.state,
        &md5,
        &args.session_id,
        &args.breakpoint_id,
    )?;
    Ok((
        format!("Breakpoint {} deleted: {deleted}", args.breakpoint_id),
        json!({ "deleted": deleted }),
    ))
}

pub(super) async fn debug_breakpoint_list(daemon: &Daemon, request: Request) -> Result<Output> {
    let args: DebugSessionArgs = parse(&request.label, request.params)?;
    let session = daemon.state.debug_session(&args.session_id)?;
    Ok((
        format!("Found {} breakpoint(s)", session.breakpoints.len()),
        json!({ "items": session.breakpoints }),
    ))
}

pub(super) async fn debug_execution_step(daemon: &Daemon, request: Request) -> Result<Output> {
    let md5 = request.session();
    let args: DebugSessionArgs = parse(&request.label, request.params)?;
    let session = debug::step_one(&daemon.state, &md5, &args.session_id).await?;
    Ok((
        format!("Stepped to {} ({})", session.pc, session.state),
        json!({ "session": session }),
    ))
}

pub(super) async fn debug_execution_continue(daemon: &Daemon, request: Request) -> Result<Output> {
    let md5 = request.session();
    let args: DebugSessionArgs = parse(&request.label, request.params)?;
    let session = debug::continue_run(&daemon.state, &md5, &args.session_id).await?;
    Ok((
        format!("Stopped at {} ({})", session.pc, session.stop_reason),
        json!({ "session": session }),
    ))
}

pub(super) async fn debug_registers_list(daemon: &Daemon, request: Request) -> Result<Output> {
    let args: DebugSessionArgs = parse(&request.label, request.params)?;
    let session = daemon.state.debug_session(&args.session_id)?;
    let items = debug::registers(&session);
    Ok((
        format!("Found {} register(s)", items.len()),
        json!({ "items": items }),
    ))
}

pub(super) async fn debug_stack_get(daemon: &Daemon, request: Request) -> Result<Output> {
    let args: DebugSessionArgs = parse(&request.label, request.params)?;
    let session = daemon.state.debug_session(&args.session_id)?;
    let items = debug::stack(&session);
    Ok((
        format!("Found {} stack frame(s)", items.len()),
        json!({ "items": items }),
    ))
}

pub(super) async fn debug_modules_list(daemon: &Daemon, request: Request) -> Result<Output> {
    let args: DebugSessionArgs = parse(&request.label, request.params)?;
    let session = daemon.state.debug_session(&args.session_id)?;
    let items = debug::modules(&session);
    Ok((
        format!("Found {} module(s)", items.len()),
        json!({ "items": items }),
    ))
}

pub(super) async fn debug_memory_read(daemon: &Daemon, request: Request) -> Result<Output> {
    let md5 = request.session();
    let args: DebugMemoryReadArgs = parse(&request.label, request.params)?;
    // Ensure the session exists and belongs to this program.
    let session = daemon.state.debug_session(&args.session_id)?;
    if session.md5 != md5 {
        return Err(DomainError::missing_target(
            "sessionId",
            format!("debug session belongs to another program: {}", args.session_id),
        )
        .into());
    }
    let memory = debug::read_memory(&daemon.state, &md5, &args.address, args.length).await?;
    Ok((
        format!("Read {} bytes at {}", args.length, args.address),
        json!({ "memory": memory }),
    ))
}

pub(super) async fn debug_trace_events(daemon: &Daemon, request: Request) -> Result<Output> {
    let md5 = request.session();
    let args: DebugTraceArgs = parse(&request.label, request.params)?;
    // Ensure the session exists and belongs to this program.
    let session = daemon.state.debug_session(&args.session_id)?;
    if session.md5 != md5 {
        return Err(DomainError::missing_target(
            "sessionId",
            format!("debug session belongs to another program: {}", args.session_id),
        )
        .into());
    }
    let (events, next) = debug::trace_events(
        &daemon.state,
        &md5,
        &args.session_id,
        args.since,
        args.limit,
    );
    Ok((
        format!("Found {} debugger event(s)", events.len()),
        json!({ "events": events, "next": next }),
    ))
}
#[derive(Deserialize)]
struct DiffRunArgs {
    #[serde(rename = "sourceMd5")]
    source_md5: String,
    #[serde(rename = "targetMd5")]
    target_md5: String,
}

#[derive(Deserialize)]
struct VtCreateArgs {
    #[serde(rename = "sourceMd5")]
    source_md5: String,
    #[serde(rename = "targetMd5")]
    target_md5: String,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
struct VtSessionArgs {
    #[serde(rename = "sessionId")]
    session_id: String,
}

#[derive(Deserialize)]
struct VtMatchListArgs {
    #[serde(rename = "sessionId")]
    session_id: String,
    #[serde(default)]
    status: Option<String>,
}

#[derive(Deserialize)]
struct VtReviewArgs {
    #[serde(rename = "sessionId")]
    session_id: String,
    #[serde(rename = "matchId")]
    match_id: String,
    status: String,
}

#[derive(Deserialize)]
struct VtApplyArgs {
    #[serde(rename = "sessionId")]
    session_id: String,
    #[serde(rename = "matchId")]
    match_id: String,
}

#[derive(Deserialize)]
struct BsimSearchArgs {
    #[serde(rename = "sourceMd5")]
    source_md5: String,
    #[serde(rename = "sourceEntry")]
    source_entry: String,
    #[serde(rename = "targetMd5")]
    target_md5: Option<String>,
    #[serde(default = "default_bsim_limit")]
    limit: usize,
}

fn default_bsim_limit() -> usize {
    50
}

#[derive(Deserialize)]
struct BsimCompareArgs {
    #[serde(rename = "sourceMd5")]
    source_md5: String,
    #[serde(rename = "sourceEntry")]
    source_entry: String,
    #[serde(rename = "targetMd5")]
    target_md5: String,
    #[serde(rename = "targetEntry")]
    target_entry: String,
}

pub(super) async fn diff_capabilities(_daemon: &Daemon, _request: Request) -> Result<Output> {
    Ok((
        "Cross-program analysis family available (B15 proof)".to_string(),
        json!({
            "available": true,
            "mode": "program-diff-and-vt-proof",
            "features": ["diff", "version-tracking", "bsim-signature-proof"],
        }),
    ))
}

pub(super) async fn diff_programs(daemon: &Daemon, request: Request) -> Result<Output> {
    let args: DiffRunArgs = parse(&request.label, request.params)?;
    let diff = analysis_family::diff_programs(&daemon.state, &args.source_md5, &args.target_md5).await?;
    Ok((
        format!(
            "Diffed {}: {} function(s), {} symbol(s), {} data type(s)",
            args.target_md5,
            diff.functions.len(),
            diff.symbols.len(),
            diff.data_types.len()
        ),
        serde_json::to_value(&diff)?,
    ))
}

pub(super) async fn vt_capabilities(_daemon: &Daemon, _request: Request) -> Result<Output> {
    Ok((
        "Version tracking available (B15 proof)".to_string(),
        json!({
            "available": true,
            "mode": "version-tracking-proof",
            "features": ["session.create", "match.list", "match.review", "match.apply"],
        }),
    ))
}

pub(super) async fn vt_create_session(daemon: &Daemon, request: Request) -> Result<Output> {
    let args: VtCreateArgs = parse(&request.label, request.params)?;
    let session = analysis_family::create_vt_session(
        &daemon.state,
        &args.source_md5,
        &args.target_md5,
        args.name,
    )
    .await?;
    Ok((
        format!("Created version-tracking session {} with {} match(es)", session.id, session.matches.len()),
        json!({ "session": session }),
    ))
}

pub(super) async fn vt_list_sessions(daemon: &Daemon, _request: Request) -> Result<Output> {
    let sessions = daemon.state.vt_sessions();
    Ok((
        format!("Found {} version-tracking session(s)", sessions.len()),
        json!({ "sessions": sessions }),
    ))
}

pub(super) async fn vt_get_session(daemon: &Daemon, request: Request) -> Result<Output> {
    let args: VtSessionArgs = parse(&request.label, request.params)?;
    let session = daemon.state.vt_session(&args.session_id)?;
    Ok((
        format!("Fetched version-tracking session {}", session.id),
        json!({ "session": session }),
    ))
}

pub(super) async fn vt_delete_session(daemon: &Daemon, request: Request) -> Result<Output> {
    let args: VtSessionArgs = parse(&request.label, request.params)?;
    let session = daemon.state.remove_vt_session(&args.session_id)?;
    Ok((
        format!("Deleted version-tracking session {}", session.id),
        json!({ "deleted": true, "session": session }),
    ))
}

pub(super) async fn vt_list_matches(daemon: &Daemon, request: Request) -> Result<Output> {
    let args: VtMatchListArgs = parse(&request.label, request.params)?;
    let session = daemon.state.vt_session(&args.session_id)?;
    let items: Vec<_> = session
        .matches
        .into_iter()
        .filter(|item| args.status.as_deref().is_none_or(|status| item.status == status))
        .collect();
    Ok((
        format!("Found {} version-tracking match(es)", items.len()),
        json!({ "items": items }),
    ))
}

pub(super) async fn vt_review_match(daemon: &Daemon, request: Request) -> Result<Output> {
    let args: VtReviewArgs = parse(&request.label, request.params)?;
    let item = analysis_family::review_vt_match(
        &daemon.state,
        &args.session_id,
        &args.match_id,
        &args.status,
    )?;
    Ok((
        format!("Match {} is {}", item.id, item.status),
        json!({ "match": item }),
    ))
}

pub(super) async fn vt_apply_match(daemon: &Daemon, request: Request) -> Result<Output> {
    let args: VtApplyArgs = parse(&request.label, request.params)?;
    let value = analysis_family::apply_vt_match(&daemon.state, &args.session_id, &args.match_id).await?;
    Ok((
        format!("Applied version-tracking match {}", args.match_id),
        value,
    ))
}

pub(super) async fn bsim_capabilities(_daemon: &Daemon, _request: Request) -> Result<Output> {
    Ok((
        "BSim signature proof available (B15 proof)".to_string(),
        json!({
            "available": true,
            "mode": "bsim-signature-proof",
            "features": ["search", "compare"],
        }),
    ))
}

pub(super) async fn bsim_search(daemon: &Daemon, request: Request) -> Result<Output> {
    let args: BsimSearchArgs = parse(&request.label, request.params)?;
    let value = analysis_family::bsim_search(
        &daemon.state,
        &args.source_md5,
        &args.source_entry,
        args.target_md5.as_deref(),
        args.limit,
    )
    .await?;
    let count = value
        .get("matches")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    Ok((format!("Found {count} signature match(es)"), value))
}

pub(super) async fn bsim_compare(daemon: &Daemon, request: Request) -> Result<Output> {
    let args: BsimCompareArgs = parse(&request.label, request.params)?;
    let value = analysis_family::bsim_compare(
        &daemon.state,
        &args.source_md5,
        &args.source_entry,
        &args.target_md5,
        &args.target_entry,
    )
    .await?;
    let score = value.get("score").and_then(Value::as_f64).unwrap_or(0.0);
    Ok((format!("Signature score {score:.2}"), value))
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UploadBeginArgs {
    #[serde(flatten)]
    prepare: PrepareParams,
    #[serde(default)]
    chunk_size: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UploadChunkArgs {
    upload_id: String,
    offset: u64,
    data: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UploadUploadIdArgs {
    upload_id: String,
}

pub(super) async fn upload_begin(daemon: &Daemon, request: Request) -> Result<Output> {
    let md5 = request.session();
    let args: UploadBeginArgs = parse(&request.label, request.params)?;
    daemon.uploads.begin(md5, args.prepare, args.chunk_size)
}

pub(super) async fn upload_chunk(daemon: &Daemon, request: Request) -> Result<Output> {
    let args: UploadChunkArgs = parse(&request.label, request.params)?;
    daemon.uploads.chunk(&args.upload_id, args.offset, &args.data)
}

pub(super) async fn upload_commit(daemon: &Daemon, request: Request) -> Result<Output> {
    let args: UploadUploadIdArgs = parse(&request.label, request.params)?;
    daemon.uploads.commit(&args.upload_id).await
}

pub(super) async fn upload_cancel(daemon: &Daemon, request: Request) -> Result<Output> {
    let args: UploadUploadIdArgs = parse(&request.label, request.params)?;
    daemon.uploads.cancel(&args.upload_id)
}
