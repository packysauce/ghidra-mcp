// Copyright 2026 ByteLand Technology Limited
// SPDX-License-Identifier: MIT

//! The local operations: the operations that the daemon runs, not the bridge.
//!
//! To add a local operation, add one entry to [`LOCAL_OPERATIONS`].

use super::catalog::{Effects, Md5Rule};
use super::{parse, Daemon, Handler, Output, Request};
use crate::model::SessionRecord;
use crate::session;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::time::Duration;

mod handlers;
use handlers::{
    attach_session, bsim_compare, bsim_search, cancel_job, daemon_status, debug_breakpoint_delete, debug_breakpoint_list,
    debug_breakpoint_set, debug_capabilities, debug_execution_continue, debug_execution_step,
    debug_memory_read, debug_modules_list, debug_registers_list, debug_session_attach,
    debug_session_close, debug_session_get, debug_session_launch, debug_session_list,
    debug_stack_get, debug_trace_events, diff_capabilities, diff_programs, bsim_capabilities,
    vt_capabilities, open_session, shutdown_daemon, upload_begin, upload_cancel, upload_chunk,
    upload_commit,
    start_analysis, vt_apply_match, vt_create_session, vt_delete_session, vt_get_session,
    vt_list_matches, vt_list_sessions, vt_review_match,
};

/// An operation that the daemon runs.
pub(super) struct LocalOperation {
    /// The domain of the operation.
    pub domain: &'static str,
    /// The operation name in the domain.
    pub name: &'static str,
    /// The description that `ghidra_help` shows.
    pub description: &'static str,
    /// The JSON Schema of `params`. For [`Basis::Extends`], the schema adds
    /// its properties to the schema of the bridge method.
    pub schema: fn() -> Value,
    /// The rule for the `md5` argument.
    pub md5: Md5Rule,
    /// The source of the effects of the operation.
    pub basis: Basis,
    /// Runs the operation.
    pub run: Handler,
}

/// The source of the effects of a local operation.
pub(super) enum Basis {
    /// The daemon runs the operation alone. It has these effects.
    Own(Effects),
    /// The operation runs this bridge method with lifecycle behavior around
    /// it. It gets the parameters and the effects of the method.
    Extends(&'static str),
}

impl LocalOperation {
    /// Returns the bridge method that the operation extends, if any.
    pub fn extended_method(&self) -> Option<&'static str> {
        match self.basis {
            Basis::Own(_) => None,
            Basis::Extends(method) => Some(method),
        }
    }
}

/// The effects of an operation that reads the daemon state.
const READ: Effects = Effects {
    read_only: true,
    mutates_program: false,
    destructive: false,
    idempotent: true,
    allowed_during_analysis: true,
    requires_transaction: false,
};

/// Returns the schema of `params` without parameters.
fn no_params() -> Value {
    json!({ "type": "object", "properties": {}, "additionalProperties": false })
}

fn diff_run_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "sourceMd5": { "type": "string", "minLength": 1 },
            "targetMd5": { "type": "string", "minLength": 1 }
        },
        "required": ["sourceMd5", "targetMd5"],
        "additionalProperties": false
    })
}

fn vt_create_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "sourceMd5": { "type": "string", "minLength": 1 },
            "targetMd5": { "type": "string", "minLength": 1 },
            "name": { "type": "string", "maxLength": 200 }
        },
        "required": ["sourceMd5", "targetMd5"],
        "additionalProperties": false
    })
}

fn vt_session_schema() -> Value {
    json!({
        "type": "object",
        "properties": { "sessionId": { "type": "string", "minLength": 1 } },
        "required": ["sessionId"],
        "additionalProperties": false
    })
}

fn vt_match_list_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "sessionId": { "type": "string", "minLength": 1 },
            "status": { "type": "string", "enum": ["pending", "accepted", "rejected"] }
        },
        "required": ["sessionId"],
        "additionalProperties": false
    })
}

fn vt_review_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "sessionId": { "type": "string", "minLength": 1 },
            "matchId": { "type": "string", "minLength": 1 },
            "status": { "type": "string", "enum": ["pending", "accepted", "rejected"] }
        },
        "required": ["sessionId", "matchId", "status"],
        "additionalProperties": false
    })
}

fn vt_apply_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "sessionId": { "type": "string", "minLength": 1 },
            "matchId": { "type": "string", "minLength": 1 }
        },
        "required": ["sessionId", "matchId"],
        "additionalProperties": false
    })
}

fn bsim_search_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "sourceMd5": { "type": "string", "minLength": 1 },
            "sourceEntry": { "type": "string", "minLength": 1 },
            "targetMd5": { "type": "string", "minLength": 1 },
            "limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 50 }
        },
        "required": ["sourceMd5", "sourceEntry"],
        "additionalProperties": false
    })
}

fn bsim_compare_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "sourceMd5": { "type": "string", "minLength": 1 },
            "sourceEntry": { "type": "string", "minLength": 1 },
            "targetMd5": { "type": "string", "minLength": 1 },
            "targetEntry": { "type": "string", "minLength": 1 }
        },
        "required": ["sourceMd5", "sourceEntry", "targetMd5", "targetEntry"],
        "additionalProperties": false
    })
}

fn upload_chunk_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "uploadId": { "type": "string", "minLength": 1 },
            "offset": { "type": "integer", "minimum": 0 },
            "data": { "type": "string", "minLength": 1 }
        },
        "required": ["uploadId", "offset", "data"],
        "additionalProperties": false
    })
}

fn upload_id_schema() -> Value {
    json!({
        "type": "object",
        "properties": { "uploadId": { "type": "string", "minLength": 1 } },
        "required": ["uploadId"],
        "additionalProperties": false
    })
}

fn upload_begin_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "fileName": { "type": "string", "minLength": 1 },
            "size": { "type": "integer", "minimum": 1 },
            "processor": { "type": "string" },
            "compilerSpec": { "type": "string" },
            "loader": { "type": "string" },
            "baseAddress": { "type": "string" },
            "reimport": { "type": "boolean", "default": false },
            "chunkSize": { "type": "integer", "minimum": 1, "maximum": 16777216 }
        },
        "required": ["fileName", "size"],
        "additionalProperties": false
    })
}

fn debug_launch_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "target": { "type": "string", "maxLength": 512 }
        },
        "additionalProperties": false
    })
}

fn debug_session_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "sessionId": { "type": "string", "minLength": 1 }
        },
        "required": ["sessionId"],
        "additionalProperties": false
    })
}

fn debug_breakpoint_set_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "sessionId": { "type": "string", "minLength": 1 },
            "address": { "type": "string", "minLength": 1 },
            "enabled": { "type": "boolean", "default": true }
        },
        "required": ["sessionId", "address"],
        "additionalProperties": false
    })
}

fn debug_breakpoint_delete_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "sessionId": { "type": "string", "minLength": 1 },
            "breakpointId": { "type": "string", "minLength": 1 }
        },
        "required": ["sessionId", "breakpointId"],
        "additionalProperties": false
    })
}

fn debug_memory_read_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "sessionId": { "type": "string", "minLength": 1 },
            "address": { "type": "string", "minLength": 1 },
            "length": { "type": "integer", "minimum": 1, "maximum": 4096, "default": 16 }
        },
        "required": ["sessionId", "address"],
        "additionalProperties": false
    })
}

fn debug_trace_events_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "sessionId": { "type": "string", "minLength": 1 },
            "since": { "type": "integer", "minimum": 0, "default": 0 },
            "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 200 }
        },
        "required": ["sessionId"],
        "additionalProperties": false
    })
}

/// All local operations, in the sequence of `ghidra_help`.
pub(super) const LOCAL_OPERATIONS: &[LocalOperation] = &[
    LocalOperation {
        domain: "session",
        name: "open",
        description: concat!(
            "Open or reuse a session without auto-analysis. Set md5 to load a saved session, or ",
            "params.path to import a daemon-local binary or attach a local .gpr project. Returns ",
            "at once by default. Set wait=true to wait until ready. Upload remote files with ",
            "ghidra_upload prepare."
        ),
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "programName": {
                        "type": "string",
                        "description": "Program name or folder path in an attached .gpr project"
                    },
                    "processor": {
                        "type": "string",
                        "description": "Ghidra language ID for -processor during binary import"
                    },
                    "compilerSpec": {
                        "type": "string",
                        "description": "Ghidra compiler specification ID for -cspec"
                    },
                    "loader": {
                        "type": "string",
                        "description": "Ghidra loader class name for -loader"
                    },
                    "baseAddress": {
                        "type": "string",
                        "description": "Hexadecimal load address for -loader-baseAddr"
                    },
                    "reimport": {
                        "type": "boolean",
                        "default": false,
                        "description": "Replace the saved binary project and run -import again"
                    },
                    "serverUser": {
                        "type": "string",
                        "description": "Ghidra Server user ID for -connect on a shared .gpr project"
                    },
                    "serverPassword": {
                        "type": "string",
                        "description": "Ghidra Server password for a shared .gpr project (never persisted)"
                    },
                    "wait": { "type": "boolean", "default": false },
                    "timeoutMs": { "type": "integer", "minimum": 1 }
                },
                "additionalProperties": false
            })
        },
        md5: Md5Rule::Optional,
        // An open with `path` imports the binary into a new Ghidra program.
        basis: Basis::Own(Effects {
            read_only: false,
            mutates_program: true,
            destructive: false,
            idempotent: true,
            allowed_during_analysis: true,
            requires_transaction: false,
        }),
        run: |daemon, request| Box::pin(open_session(daemon, request)),
    },
    LocalOperation {
        domain: "session",
        name: "attach",
        description: concat!(
            "Attach an open GUI program without file copies. Set params.wsUrl or params.port ",
            "to connect directly to a loopback Bridge.java server (default port 8765), or omit ",
            "both to issue outbound Bridge.java arguments. Pass md5, params.path to hash a ",
            "local file in place, or omit both to allocate a session ID."
        ),
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "fileName": { "type": "string", "minLength": 1 },
                    "wsUrl": { "type": "string", "minLength": 1 },
                    "port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                    "token": { "type": "string", "minLength": 1 },
                    "wait": { "type": "boolean", "default": false },
                    "timeoutMs": { "type": "integer", "minimum": 1 }
                },
                "additionalProperties": false
            })
        },
        md5: Md5Rule::Optional,
        basis: Basis::Own(Effects {
            read_only: false,
            mutates_program: false,
            destructive: false,
            idempotent: false,
            allowed_during_analysis: true,
            requires_transaction: false,
        }),
        run: |daemon, request| Box::pin(attach_session(daemon, request)),
    },
    LocalOperation {
        domain: "session",
        name: "list",
        description: concat!(
            "List session summaries by MD5 without exposing binary paths. You do not need to ",
            "list sessions before you open one."
        ),
        schema: no_params,
        md5: Md5Rule::Absent,
        basis: Basis::Own(READ),
        run: |daemon, _| {
            Box::pin(async move {
                let sessions: Vec<Value> = daemon
                    .state
                    .sessions()
                    .iter()
                    .map(SessionRecord::summary)
                    .collect();
                Ok((
                    format!("Found {} session(s)", sessions.len()),
                    json!({ "sessions": sessions }),
                ))
            })
        },
    },
    LocalOperation {
        domain: "session",
        name: "get",
        description: "Get one session summary by MD5.",
        schema: no_params,
        md5: Md5Rule::Required,
        basis: Basis::Own(READ),
        run: |daemon, request| {
            Box::pin(async move {
                let md5 = request.session();
                let session = daemon.state.session(&md5)?;
                Ok((
                    format!("Fetched session {md5}"),
                    json!({ "session": session.summary() }),
                ))
            })
        },
    },
    LocalOperation {
        domain: "session",
        name: "close",
        description: "Close an active session.",
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "force": { "type": "boolean", "default": false }
                },
                "additionalProperties": false
            })
        },
        md5: Md5Rule::Required,
        basis: Basis::Own(Effects {
            read_only: false,
            mutates_program: true,
            destructive: true,
            idempotent: false,
            allowed_during_analysis: true,
            requires_transaction: false,
        }),
        run: |daemon, request| {
            Box::pin(async move {
                let md5 = request.session();
                let CloseArgs { force } = parse(&request.label, request.params)?;
                session::close(&daemon.state, &md5, force).await?;
                let session = daemon.state.session(&md5)?;
                Ok((
                    format!("Closed session {md5}"),
                    json!({ "session": session.summary() }),
                ))
            })
        },
    },
    LocalOperation {
        domain: "session",
        name: "checkpoint.create",
        description: concat!(
            "Save the active program and copy project.gpr and project.rep into ",
            "projects/<md5>/checkpoints/. Set params.name to attach a checkpoint label."
        ),
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "maxLength": 256,
                        "description": "Optional label for the checkpoint"
                    }
                },
                "additionalProperties": false
            })
        },
        md5: Md5Rule::Required,
        basis: Basis::Own(Effects {
            read_only: false,
            mutates_program: false,
            destructive: false,
            idempotent: false,
            allowed_during_analysis: false,
            requires_transaction: false,
        }),
        run: |daemon, request| {
            Box::pin(async move {
                let md5 = request.session();
                let CheckpointCreateArgs { name } = parse(&request.label, request.params)?;
                session::checkpoint_create(&daemon.state, &md5, name).await
            })
        },
    },
    LocalOperation {
        domain: "session",
        name: "checkpoint.list",
        description: "List saved checkpoints for one binary session, from newest to oldest.",
        schema: no_params,
        md5: Md5Rule::Required,
        basis: Basis::Own(READ),
        run: |daemon, request| {
            Box::pin(async move {
                let md5 = request.session();
                session::checkpoint_list(&daemon.state, &md5).await
            })
        },
    },
    LocalOperation {
        domain: "session",
        name: "checkpoint.restore",
        description: concat!(
            "Stop the active Ghidra process without save, replace projects/<md5>/ghidra/ from a ",
            "checkpoint, and relaunch the session. Omit id and name to restore the newest ",
            "checkpoint. Set wait=false to return before Ghidra is ready."
        ),
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "id": {
                        "type": "string",
                        "description": "Checkpoint identifier from checkpoint.list"
                    },
                    "name": {
                        "type": "string",
                        "description": "Checkpoint label when id is omitted"
                    },
                    "wait": { "type": "boolean", "default": true },
                    "timeoutMs": { "type": "integer", "minimum": 1 }
                },
                "additionalProperties": false
            })
        },
        md5: Md5Rule::Required,
        basis: Basis::Own(Effects {
            read_only: false,
            mutates_program: true,
            destructive: true,
            idempotent: false,
            allowed_during_analysis: true,
            requires_transaction: false,
        }),
        run: |daemon, request| {
            Box::pin(async move {
                let md5 = request.session();
                let args: CheckpointRestoreArgs = parse(&request.label, request.params)?;
                let state = &daemon.state;
                let wait = args
                    .wait
                    .then(|| millis_or(args.timeout_ms, state.config.launch_timeout()));
                session::checkpoint_restore(state, &md5, args.id, args.name, wait).await
            })
        },
    },
    LocalOperation {
        domain: "session",
        name: "reset",
        description: concat!(
            "Stop the active Ghidra process without save, delete projects/<md5>/ghidra/ and ",
            "checkpoints, and keep binary and binary.json. Set open=true to import the binary ",
            "into a fresh project."
        ),
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "open": { "type": "boolean", "default": false },
                    "wait": { "type": "boolean", "default": true },
                    "timeoutMs": { "type": "integer", "minimum": 1 }
                },
                "additionalProperties": false
            })
        },
        md5: Md5Rule::Required,
        basis: Basis::Own(Effects {
            read_only: false,
            mutates_program: true,
            destructive: true,
            idempotent: true,
            allowed_during_analysis: true,
            requires_transaction: false,
        }),
        run: |daemon, request| {
            Box::pin(async move {
                let md5 = request.session();
                let args: ResetArgs = parse(&request.label, request.params)?;
                let state = &daemon.state;
                let wait = (args.open && args.wait)
                    .then(|| millis_or(args.timeout_ms, state.config.launch_timeout()));
                session::reset(state, &md5, args.open, wait).await
            })
        },
    },
    LocalOperation {
        domain: "session",
        name: "delete",
        description: concat!(
            "Stop the active Ghidra process without save and remove projects/<md5>/, ",
            "sessions/<md5>/, and logs/<md5>/."
        ),
        schema: no_params,
        md5: Md5Rule::Required,
        basis: Basis::Own(Effects {
            read_only: false,
            mutates_program: true,
            destructive: true,
            idempotent: false,
            allowed_during_analysis: true,
            requires_transaction: false,
        }),
        run: |daemon, request| {
            Box::pin(async move {
                let md5 = request.session();
                let _: Map<String, Value> = parse(&request.label, request.params)?;
                session::delete(&daemon.state, &md5).await
            })
        },
    },
    LocalOperation {
        domain: "upload",
        name: "begin",
        description: "Begin a chunked MCP upload for clients that cannot POST raw bytes. Returns uploadId, chunkSize and expiration; send chunks with upload.chunk, then commit.",
        schema: upload_begin_schema,
        md5: Md5Rule::Required,
        basis: Basis::Own(Effects { read_only: false, mutates_program: false, destructive: false, idempotent: false, allowed_during_analysis: true, requires_transaction: false }),
        run: |daemon, request| Box::pin(upload_begin(daemon, request)),
    },
    LocalOperation {
        domain: "upload",
        name: "chunk",
        description: "Append one base64-encoded chunk at an exact offset to a chunked upload.",
        schema: upload_chunk_schema,
        md5: Md5Rule::Absent,
        basis: Basis::Own(Effects { read_only: false, mutates_program: false, destructive: false, idempotent: false, allowed_during_analysis: true, requires_transaction: false }),
        run: |daemon, request| Box::pin(upload_chunk(daemon, request)),
    },
    LocalOperation {
        domain: "upload",
        name: "commit",
        description: "Verify MD5/size of a completed chunked upload, persist the binary and open its session.",
        schema: upload_id_schema,
        md5: Md5Rule::Absent,
        basis: Basis::Own(Effects { read_only: false, mutates_program: false, destructive: false, idempotent: false, allowed_during_analysis: true, requires_transaction: false }),
        run: |daemon, request| Box::pin(upload_commit(daemon, request)),
    },
    LocalOperation {
        domain: "upload",
        name: "cancel",
        description: "Cancel a chunked upload and delete its temporary bytes.",
        schema: upload_id_schema,
        md5: Md5Rule::Absent,
        basis: Basis::Own(Effects { read_only: false, mutates_program: false, destructive: false, idempotent: false, allowed_during_analysis: true, requires_transaction: false }),
        run: |daemon, request| Box::pin(upload_cancel(daemon, request)),
    },
    LocalOperation {
        domain: "upload",
        name: "prepare",
        description: concat!(
            "Prepare a single-use HTTP upload for a remote binary. Returns a POST URL, headers, ",
            "and an expiration time. HTTP calls return an absolute URL from request headers. ",
            "Other transports return a URL relative to the MCP URL. Stream raw bytes there. A ",
            "valid upload opens or reuses the MD5 session. Set md5 to the digest of the file. ",
            "Set fileName to a name without a directory. Set size to the exact file size in bytes."
        ),
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "fileName": {
                        "type": "string",
                        "minLength": 1,
                        "description": concat!(
                            "The file name, without a directory or control characters. ",
                            "The name must not be . or .."
                        )
                    },
                    "size": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "The exact file size in bytes"
                    },
                    "processor": {
                        "type": "string",
                        "description": "Ghidra language ID for -processor during binary import"
                    },
                    "compilerSpec": {
                        "type": "string",
                        "description": "Ghidra compiler specification ID for -cspec"
                    },
                    "loader": {
                        "type": "string",
                        "description": "Ghidra loader class name for -loader"
                    },
                    "baseAddress": {
                        "type": "string",
                        "description": "Hexadecimal load address for -loader-baseAddr"
                    },
                    "reimport": {
                        "type": "boolean",
                        "default": false,
                        "description": "Replace the saved binary project and run -import again"
                    }
                },
                "required": ["fileName", "size"],
                "additionalProperties": false
            })
        },
        md5: Md5Rule::Required,
        basis: Basis::Own(Effects {
            read_only: false,
            mutates_program: false,
            destructive: false,
            idempotent: false,
            allowed_during_analysis: true,
            requires_transaction: false,
        }),
        run: |daemon, request| {
            Box::pin(async move {
                let md5 = request.session();
                let args = parse(&request.label, request.params)?;
                daemon.uploads.prepare(md5, args)
            })
        },
    },
    LocalOperation {
        domain: "job",
        name: "get",
        description: "Get one background job by ID.",
        schema: || {
            json!({
                "type": "object",
                "properties": { "jobId": { "type": "string" } },
                "required": ["jobId"],
                "additionalProperties": false
            })
        },
        md5: Md5Rule::Absent,
        basis: Basis::Own(READ),
        run: |daemon, request| {
            Box::pin(async move {
                let JobArgs { job_id, .. } = parse(&request.label, request.params)?;
                let job = daemon.state.job(&job_id)?;
                Ok((format!("Fetched job {job_id}"), json!({ "job": job })))
            })
        },
    },
    LocalOperation {
        domain: "job",
        name: "wait",
        description: "Wait for a background job to finish.",
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "jobId": { "type": "string" },
                    "timeoutMs": { "type": "integer", "minimum": 1 }
                },
                "required": ["jobId"],
                "additionalProperties": false
            })
        },
        md5: Md5Rule::Absent,
        basis: Basis::Own(READ),
        run: |daemon, request| {
            Box::pin(async move {
                let JobArgs { job_id, timeout_ms } = parse(&request.label, request.params)?;
                let timeout = millis_or(timeout_ms, daemon.state.config.launch_timeout());
                let job = daemon.state.await_job(&job_id, Some(timeout)).await?;
                Ok((format!("Job {job_id} finished"), json!({ "job": job })))
            })
        },
    },
    LocalOperation {
        domain: "job",
        name: "cancel",
        description: concat!(
            "Request cancellation of a running analysis job. Poll ghidra_job get until the ",
            "job reaches cancelled."
        ),
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "jobId": {
                        "type": "string",
                        "description": "The ID of the running job"
                    }
                },
                "required": ["jobId"],
                "additionalProperties": false
            })
        },
        md5: Md5Rule::Absent,
        basis: Basis::Own(Effects {
            read_only: false,
            mutates_program: false,
            destructive: false,
            idempotent: true,
            allowed_during_analysis: true,
            requires_transaction: false,
        }),
        run: |daemon, request| Box::pin(cancel_job(daemon, request)),
    },
    LocalOperation {
        domain: "debugger",
        name: "capabilities",
        description: "Report debugger/trace proof capability (daemon-local B14 proof).",
        schema: no_params,
        md5: Md5Rule::Absent,
        basis: Basis::Own(Effects { read_only: true, mutates_program: false, destructive: false, idempotent: true, allowed_during_analysis: true, requires_transaction: false }),
        run: |daemon, request| Box::pin(debug_capabilities(daemon, request)),
    },
    LocalOperation {
        domain: "debugger",
        name: "session.launch",
        description: "Create a debug/trace proof session over the loaded program at its entry function.",
        schema: debug_launch_schema,
        md5: Md5Rule::Required,
        basis: Basis::Own(Effects { read_only: false, mutates_program: false, destructive: false, idempotent: true, allowed_during_analysis: true, requires_transaction: false }),
        run: |daemon, request| Box::pin(debug_session_launch(daemon, request)),
    },
    LocalOperation {
        domain: "debugger",
        name: "session.attach",
        description: "Attach a debug/trace proof session to the loaded program.",
        schema: debug_launch_schema,
        md5: Md5Rule::Required,
        basis: Basis::Own(Effects { read_only: false, mutates_program: false, destructive: false, idempotent: true, allowed_during_analysis: true, requires_transaction: false }),
        run: |daemon, request| Box::pin(debug_session_attach(daemon, request)),
    },
    LocalOperation {
        domain: "debugger",
        name: "session.list",
        description: "List debug/trace proof sessions for the program.",
        schema: no_params,
        md5: Md5Rule::Required,
        basis: Basis::Own(Effects { read_only: true, mutates_program: false, destructive: false, idempotent: true, allowed_during_analysis: true, requires_transaction: false }),
        run: |daemon, request| Box::pin(debug_session_list(daemon, request)),
    },
    LocalOperation {
        domain: "debugger",
        name: "session.get",
        description: "Get one debug/trace proof session.",
        schema: debug_session_schema,
        md5: Md5Rule::Required,
        basis: Basis::Own(Effects { read_only: true, mutates_program: false, destructive: false, idempotent: true, allowed_during_analysis: true, requires_transaction: false }),
        run: |daemon, request| Box::pin(debug_session_get(daemon, request)),
    },
    LocalOperation {
        domain: "debugger",
        name: "session.close",
        description: "Close a debug/trace proof session.",
        schema: debug_session_schema,
        md5: Md5Rule::Required,
        basis: Basis::Own(Effects { read_only: false, mutates_program: false, destructive: false, idempotent: true, allowed_during_analysis: true, requires_transaction: false }),
        run: |daemon, request| Box::pin(debug_session_close(daemon, request)),
    },
    LocalOperation {
        domain: "debugger",
        name: "breakpoint.set",
        description: "Set a breakpoint in a debug session.",
        schema: debug_breakpoint_set_schema,
        md5: Md5Rule::Required,
        basis: Basis::Own(Effects { read_only: false, mutates_program: false, destructive: false, idempotent: true, allowed_during_analysis: true, requires_transaction: false }),
        run: |daemon, request| Box::pin(debug_breakpoint_set(daemon, request)),
    },
    LocalOperation {
        domain: "debugger",
        name: "breakpoint.delete",
        description: "Delete a breakpoint by id.",
        schema: debug_breakpoint_delete_schema,
        md5: Md5Rule::Required,
        basis: Basis::Own(Effects { read_only: false, mutates_program: false, destructive: false, idempotent: true, allowed_during_analysis: true, requires_transaction: false }),
        run: |daemon, request| Box::pin(debug_breakpoint_delete(daemon, request)),
    },
    LocalOperation {
        domain: "debugger",
        name: "breakpoint.list",
        description: "List breakpoints in a debug session.",
        schema: debug_session_schema,
        md5: Md5Rule::Required,
        basis: Basis::Own(Effects { read_only: true, mutates_program: false, destructive: false, idempotent: true, allowed_during_analysis: true, requires_transaction: false }),
        run: |daemon, request| Box::pin(debug_breakpoint_list(daemon, request)),
    },
    LocalOperation {
        domain: "debugger",
        name: "execution.step",
        description: "Step one instruction in a debug session.",
        schema: debug_session_schema,
        md5: Md5Rule::Required,
        basis: Basis::Own(Effects { read_only: false, mutates_program: false, destructive: false, idempotent: true, allowed_during_analysis: true, requires_transaction: false }),
        run: |daemon, request| Box::pin(debug_execution_step(daemon, request)),
    },
    LocalOperation {
        domain: "debugger",
        name: "execution.continue",
        description: "Continue until the next enabled breakpoint, exit, or the proof step limit.",
        schema: debug_session_schema,
        md5: Md5Rule::Required,
        basis: Basis::Own(Effects { read_only: false, mutates_program: false, destructive: false, idempotent: true, allowed_during_analysis: true, requires_transaction: false }),
        run: |daemon, request| Box::pin(debug_execution_continue(daemon, request)),
    },
    LocalOperation {
        domain: "debugger",
        name: "registers.list",
        description: "List registers for a debug session (PC/SP/thread in the static proof).",
        schema: debug_session_schema,
        md5: Md5Rule::Required,
        basis: Basis::Own(Effects { read_only: true, mutates_program: false, destructive: false, idempotent: true, allowed_during_analysis: true, requires_transaction: false }),
        run: |daemon, request| Box::pin(debug_registers_list(daemon, request)),
    },
    LocalOperation {
        domain: "debugger",
        name: "stack.get",
        description: "Get stack frames for a debug session.",
        schema: debug_session_schema,
        md5: Md5Rule::Required,
        basis: Basis::Own(Effects { read_only: true, mutates_program: false, destructive: false, idempotent: true, allowed_during_analysis: true, requires_transaction: false }),
        run: |daemon, request| Box::pin(debug_stack_get(daemon, request)),
    },
    LocalOperation {
        domain: "debugger",
        name: "modules.list",
        description: "List modules for a debug session.",
        schema: debug_session_schema,
        md5: Md5Rule::Required,
        basis: Basis::Own(Effects { read_only: true, mutates_program: false, destructive: false, idempotent: true, allowed_during_analysis: true, requires_transaction: false }),
        run: |daemon, request| Box::pin(debug_modules_list(daemon, request)),
    },
    LocalOperation {
        domain: "debugger",
        name: "memory.read",
        description: "Read memory for a debug session through the bridge.",
        schema: debug_memory_read_schema,
        md5: Md5Rule::Required,
        basis: Basis::Own(Effects { read_only: true, mutates_program: false, destructive: false, idempotent: true, allowed_during_analysis: true, requires_transaction: false }),
        run: |daemon, request| Box::pin(debug_memory_read(daemon, request)),
    },
    LocalOperation {
        domain: "debugger",
        name: "trace.events",
        description: "Poll debugger trace events for a debug session (B6 event ring, debugger.event).",
        schema: debug_trace_events_schema,
        md5: Md5Rule::Required,
        basis: Basis::Own(Effects { read_only: true, mutates_program: false, destructive: false, idempotent: true, allowed_during_analysis: true, requires_transaction: false }),
        run: |daemon, request| Box::pin(debug_trace_events(daemon, request)),
    },
    LocalOperation {
        domain: "diff",
        name: "capabilities",
        description: "Report cross-program analysis family capability (B15 proof).",
        schema: no_params,
        md5: Md5Rule::Absent,
        basis: Basis::Own(Effects { read_only: true, mutates_program: false, destructive: false, idempotent: true, allowed_during_analysis: true, requires_transaction: false }),
        run: |daemon, request| Box::pin(diff_capabilities(daemon, request)),
    },
    LocalOperation {
        domain: "diff",
        name: "run",
        description: "Compute a program-to-program diff of functions, symbols and data types.",
        schema: diff_run_schema,
        md5: Md5Rule::Absent,
        basis: Basis::Own(Effects { read_only: true, mutates_program: false, destructive: false, idempotent: true, allowed_during_analysis: true, requires_transaction: false }),
        run: |daemon, request| Box::pin(diff_programs(daemon, request)),
    },
    LocalOperation {
        domain: "version_tracking",
        name: "capabilities",
        description: "Report version-tracking capability (B15 proof).",
        schema: no_params,
        md5: Md5Rule::Absent,
        basis: Basis::Own(Effects { read_only: true, mutates_program: false, destructive: false, idempotent: true, allowed_during_analysis: true, requires_transaction: false }),
        run: |daemon, request| Box::pin(vt_capabilities(daemon, request)),
    },
    LocalOperation {
        domain: "version_tracking",
        name: "session.create",
        description: "Create a version-tracking proof session from a diff of two loaded programs.",
        schema: vt_create_schema,
        md5: Md5Rule::Absent,
        basis: Basis::Own(Effects { read_only: false, mutates_program: false, destructive: false, idempotent: true, allowed_during_analysis: true, requires_transaction: false }),
        run: |daemon, request| Box::pin(vt_create_session(daemon, request)),
    },
    LocalOperation {
        domain: "version_tracking",
        name: "session.list",
        description: "List version-tracking sessions.",
        schema: no_params,
        md5: Md5Rule::Absent,
        basis: Basis::Own(Effects { read_only: true, mutates_program: false, destructive: false, idempotent: true, allowed_during_analysis: true, requires_transaction: false }),
        run: |daemon, request| Box::pin(vt_list_sessions(daemon, request)),
    },
    LocalOperation {
        domain: "version_tracking",
        name: "session.get",
        description: "Get one version-tracking session.",
        schema: vt_session_schema,
        md5: Md5Rule::Absent,
        basis: Basis::Own(Effects { read_only: true, mutates_program: false, destructive: false, idempotent: true, allowed_during_analysis: true, requires_transaction: false }),
        run: |daemon, request| Box::pin(vt_get_session(daemon, request)),
    },
    LocalOperation {
        domain: "version_tracking",
        name: "session.delete",
        description: "Delete a version-tracking session.",
        schema: vt_session_schema,
        md5: Md5Rule::Absent,
        basis: Basis::Own(Effects { read_only: false, mutates_program: false, destructive: false, idempotent: true, allowed_during_analysis: true, requires_transaction: false }),
        run: |daemon, request| Box::pin(vt_delete_session(daemon, request)),
    },
    LocalOperation {
        domain: "version_tracking",
        name: "match.list",
        description: "List version-tracking matches.",
        schema: vt_match_list_schema,
        md5: Md5Rule::Absent,
        basis: Basis::Own(Effects { read_only: true, mutates_program: false, destructive: false, idempotent: true, allowed_during_analysis: true, requires_transaction: false }),
        run: |daemon, request| Box::pin(vt_list_matches(daemon, request)),
    },
    LocalOperation {
        domain: "version_tracking",
        name: "match.review",
        description: "Set a match status to pending, accepted or rejected.",
        schema: vt_review_schema,
        md5: Md5Rule::Absent,
        basis: Basis::Own(Effects { read_only: false, mutates_program: false, destructive: false, idempotent: true, allowed_during_analysis: true, requires_transaction: false }),
        run: |daemon, request| Box::pin(vt_review_match(daemon, request)),
    },
    LocalOperation {
        domain: "version_tracking",
        name: "match.apply",
        description: "Apply a function match by renaming the target function.",
        schema: vt_apply_schema,
        md5: Md5Rule::Absent,
        basis: Basis::Own(Effects { read_only: false, mutates_program: false, destructive: false, idempotent: true, allowed_during_analysis: true, requires_transaction: false }),
        run: |daemon, request| Box::pin(vt_apply_match(daemon, request)),
    },
    LocalOperation {
        domain: "bsim",
        name: "capabilities",
        description: "Report BSim signature proof capability (B15 proof).",
        schema: no_params,
        md5: Md5Rule::Absent,
        basis: Basis::Own(Effects { read_only: true, mutates_program: false, destructive: false, idempotent: true, allowed_during_analysis: true, requires_transaction: false }),
        run: |daemon, request| Box::pin(bsim_capabilities(daemon, request)),
    },
    LocalOperation {
        domain: "bsim",
        name: "search",
        description: "Search ready sessions for functions with a similar signature.",
        schema: bsim_search_schema,
        md5: Md5Rule::Absent,
        basis: Basis::Own(Effects { read_only: true, mutates_program: false, destructive: false, idempotent: true, allowed_during_analysis: true, requires_transaction: false }),
        run: |daemon, request| Box::pin(bsim_search(daemon, request)),
    },
    LocalOperation {
        domain: "bsim",
        name: "compare",
        description: "Compare two function signatures.",
        schema: bsim_compare_schema,
        md5: Md5Rule::Absent,
        basis: Basis::Own(Effects { read_only: true, mutates_program: false, destructive: false, idempotent: true, allowed_during_analysis: true, requires_transaction: false }),
        run: |daemon, request| Box::pin(bsim_compare(daemon, request)),
    },
    LocalOperation {
        domain: "job",
        name: "list",
        description: "List the background jobs that the daemon keeps.",
        schema: no_params,
        md5: Md5Rule::Absent,
        basis: Basis::Own(READ),
        run: |daemon, _| {
            Box::pin(async move {
                let jobs = daemon.state.jobs();
                Ok((
                    format!("Found {} job(s)", jobs.len()),
                    json!({ "jobs": jobs }),
                ))
            })
        },
    },
    LocalOperation {
        domain: "daemon",
        name: "status",
        description: concat!(
            "Get the process ID, version, start time and MCP URL of the daemon, with the ",
            "session summaries and the running jobs."
        ),
        schema: no_params,
        md5: Md5Rule::Absent,
        basis: Basis::Own(READ),
        run: |daemon, _| Box::pin(async move { Ok(daemon_status(daemon)) }),
    },
    LocalOperation {
        domain: "daemon",
        name: "shutdown",
        description: concat!(
            "Stop the shared daemon for all clients. The daemon closes all sessions first. ",
            "If a session is live or a job runs, the operation fails unless force=true. ",
            "Get approval from the user before you use this operation."
        ),
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "force": { "type": "boolean", "default": false }
                },
                "additionalProperties": false
            })
        },
        md5: Md5Rule::Absent,
        basis: Basis::Own(Effects {
            read_only: false,
            mutates_program: false,
            destructive: true,
            idempotent: false,
            allowed_during_analysis: true,
            requires_transaction: false,
        }),
        run: |daemon, request| Box::pin(async move { shutdown_daemon(daemon, request) }),
    },
    LocalOperation {
        domain: "analysis",
        name: "start",
        description: concat!(
            "Start auto-analysis for a current ready session. Returns at once by default. ",
            "Set wait=true to block until analysis completes."
        ),
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "wait": { "type": "boolean", "default": false },
                    "timeoutMs": { "type": "integer", "minimum": 1 }
                }
            })
        },
        md5: Md5Rule::Required,
        basis: Basis::Extends("analysis.start"),
        run: |daemon, request| Box::pin(start_analysis(daemon, request)),
    },
    LocalOperation {
        domain: "event",
        name: "poll",
        description: concat!(
            "Long-poll daemon and bridge events after a cursor. Set timeoutMs to wait ",
            "up to 60000 ms for the next event; 0 returns immediately. Pass next from the ",
            "previous reply as since. Filter by event types and/or md5."
        ),
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "since": { "type": "integer", "minimum": 0, "default": 0 },
                    "timeoutMs": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 60000,
                        "default": 0
                    },
                    "types": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "maxItems": 32
                    }
                },
                "additionalProperties": false
            })
        },
        md5: Md5Rule::Optional,
        basis: Basis::Own(READ),
        run: |daemon, request| {
            Box::pin(async move {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct EventPollArgs {
                    #[serde(default)]
                    since: u64,
                    #[serde(default, rename = "timeoutMs")]
                    timeout_ms: u64,
                    #[serde(default)]
                    types: Option<Vec<String>>,
                }
                let EventPollArgs {
                    since,
                    timeout_ms,
                    types,
                } = parse(&request.label, request.params)?;
                let timeout = Duration::from_millis(timeout_ms.min(60_000));
                let events = daemon
                    .state
                    .poll_events(
                        since,
                        types.as_deref(),
                        request.md5.as_deref(),
                        timeout,
                    )
                    .await;
                let next = events.last().map(|event| event.seq).unwrap_or(since);
                Ok((
                    format!("Polled {} event(s)", events.len()),
                    json!({ "events": events, "next": next }),
                ))
            })
        },
    },

];

/// Returns the `timeoutMs` parameter, or `default` if it has no value.
fn millis_or(millis: Option<u64>, default: Duration) -> Duration {
    millis.map_or(default, Duration::from_millis)
}

/// The parameters of `ghidra_session open`. The call has `path` or `md5`, not both.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OpenArgs {
    /// A binary or `.gpr` file on the daemon host.
    path: Option<String>,
    /// Target program name or project path inside an attached `.gpr` project.
    program_name: Option<String>,
    /// Ghidra language ID for `-processor`.
    processor: Option<String>,
    /// Ghidra compiler specification ID for `-cspec`.
    compiler_spec: Option<String>,
    /// Ghidra loader class name for `-loader`.
    loader: Option<String>,
    /// Hexadecimal base address for `-loader-baseAddr`.
    base_address: Option<String>,
    /// Re-import the binary and discard its saved internal project.
    #[serde(default)]
    reimport: bool,
    /// Optional Ghidra Server user ID for a shared `.gpr` project.
    server_user: Option<String>,
    /// Optional Ghidra Server password for a shared `.gpr` project.
    server_password: Option<String>,
    /// Wait until the session is ready.
    #[serde(default)]
    wait: bool,
    /// The maximum wait, instead of the launch timeout.
    timeout_ms: Option<u64>,
}

/// The parameters of `ghidra_session attach`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AttachArgs {
    /// Optional local file to hash in place without a copy.
    path: Option<String>,
    /// Optional display file name for the session.
    file_name: Option<String>,
    /// Optional loopback `Bridge.java` WebSocket URL (`ws://127.0.0.1:8765/ws/agent`).
    ws_url: Option<String>,
    /// Optional loopback `Bridge.java` WebSocket port (`8765` or fallback port).
    port: Option<u16>,
    /// Optional bearer token for an embedded `Bridge.java` server.
    token: Option<String>,
    /// Wait until an outbound GUI script connects.
    #[serde(default)]
    wait: bool,
    /// Maximum wait in milliseconds, instead of the launch timeout.
    timeout_ms: Option<u64>,
}

/// The parameters of `ghidra_analysis start`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AnalysisArgs {
    /// Wait until the analysis ends.
    #[serde(default)]
    wait: bool,
    /// The maximum wait, instead of the import timeout.
    timeout_ms: Option<u64>,
    /// The other parameters. The daemon sends them to `analysis.start` of the bridge.
    #[serde(flatten)]
    params: Map<String, Value>,
}

/// The parameters of `ghidra_session close`.
#[derive(Deserialize)]
struct CloseArgs {
    /// Kill the process. Do not tell the bridge to save and stop.
    #[serde(default)]
    force: bool,
}

/// The parameters of `ghidra_session checkpoint.create`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CheckpointCreateArgs {
    /// Optional human-readable label for the checkpoint.
    name: Option<String>,
}

/// Returns `true` as the default `wait` value for restore and reopen calls.
const fn default_true() -> bool {
    true
}

/// The parameters of `ghidra_session checkpoint.restore`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CheckpointRestoreArgs {
    /// Target checkpoint identifier.
    id: Option<String>,
    /// Target checkpoint label when `id` is omitted.
    name: Option<String>,
    /// Wait until the relaunched session is ready.
    #[serde(default = "default_true")]
    wait: bool,
    /// Maximum wait in milliseconds, instead of the launch timeout.
    timeout_ms: Option<u64>,
}

/// The parameters of `ghidra_session reset`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResetArgs {
    /// Launch a fresh import after deletion of the saved Ghidra project.
    #[serde(default)]
    open: bool,
    /// Wait until the fresh import session is ready when `open` is `true`.
    #[serde(default = "default_true")]
    wait: bool,
    /// Maximum wait in milliseconds, instead of the launch timeout.
    timeout_ms: Option<u64>,
}

/// The parameters of `ghidra_job get` and `ghidra_job wait`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct JobArgs {
    /// The job.
    job_id: String,
    /// The maximum wait of `ghidra_job wait`, instead of the launch timeout.
    timeout_ms: Option<u64>,
}

/// The parameters of `ghidra_daemon shutdown`.
#[derive(Deserialize)]
struct ShutdownArgs {
    /// Stop the daemon also if a session is live or a job runs.
    #[serde(default)]
    force: bool,
}
