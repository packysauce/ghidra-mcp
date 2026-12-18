// Copyright 2026 ByteLand Technology Limited
// SPDX-License-Identifier: MIT

//! B14 time-boxed debugger/trace proof: a daemon-local debug session state
//! machine over the active program (static-program proof). Ghidra 12.2 in this
//! environment has no Debugger extension, so stepping reads the next
//! instruction from the bridge, breakpoints/registers/stack are tracked here,
//! and trace events are appended to the retained B6 event ring as
//! `debugger.event` for event-driven refresh.

use crate::error::DomainError;
use crate::model::RpcEnvelope;
use crate::session;
use crate::state::McpState;
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// One breakpoint in a debug session.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DebugBreakpoint {
    pub id: String,
    pub session_id: String,
    pub address: String,
    pub enabled: bool,
}

/// A debug/trace proof session tied to one loaded Ghidra program.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DebugSessionRecord {
    pub id: String,
    #[serde(rename = "md5")]
    pub md5: String,
    pub target: String,
    pub kind: String,
    pub state: String,
    pub pc: String,
    pub stop_reason: String,
    pub thread: String,
    pub image_base: String,
    pub created_at_ms: u128,
    pub steps: u64,
    pub breakpoints: Vec<DebugBreakpoint>,
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

async fn bridge(state: &Arc<McpState>, md5: &str, method: &str, params: Value) -> Result<Value> {
    let envelope: RpcEnvelope = session::call(state, md5, method, params).await?;
    if let Some(error) = envelope.error {
        return Err(anyhow!("{error:?}").context(format!("{method} failed")));
    }
    envelope
        .result
        .ok_or_else(|| anyhow!("{method} returned no result"))
}

fn push_event(state: &McpState, md5: &str, session_id: &str, kind: &str, pc: &str, message: &str) {
    state.push_event(
        "debugger.event",
        Some(md5),
        json!({
            "session_id": session_id,
            "kind": kind,
            "pc": pc,
            "message": message,
        }),
    );
}

fn parse_pc(pc: &str) -> Option<(String, u64)> {
    if let Some((space, hex)) = pc.rsplit_once(':') {
        let value = u64::from_str_radix(hex, 16).ok()?;
        Some((space.to_string(), value))
    } else {
        let value = u64::from_str_radix(pc.trim_start_matches("0x"), 16).ok()?;
        Some(("ram".to_string(), value))
    }
}

async fn next_instruction(state: &Arc<McpState>, md5: &str, pc: &str) -> Result<Option<String>> {
    let Some((space, value)) = parse_pc(pc) else {
        return Ok(None);
    };
    let start = format!("{space}:{:x}", value.saturating_add(1));
    let params = json!({
        "scan": { "range": { "start": start } },
        "page": { "limit": 1 }
    });
    let result = bridge(state, md5, "instruction.list", params).await?;
    let address = result
        .get("items")
        .and_then(Value::as_array)
        .and_then(|items| items.first())
        .and_then(|item| item.get("address"))
        .and_then(Value::as_str)
        .map(str::to_string);
    Ok(address)
}

/// Creates a new debug/trace proof session attached to the loaded program.
pub async fn launch(
    state: &Arc<McpState>,
    md5: &str,
    target: Option<String>,
    attach: bool,
) -> Result<DebugSessionRecord> {
    let session_record = state.session(md5)?;
    if !session_record.status.is_live() {
        return Err(DomainError::invalid_argument(
            "md5",
            format!("session is not live: {md5}"),
        )
        .into());
    }
    let program = bridge(state, md5, "program.get", json!({})).await.ok();
    let image_base = program
        .as_ref()
        .and_then(|value| value.get("image_base"))
        .and_then(Value::as_str)
        .unwrap_or("ram:0")
        .to_string();
    let mut pc = String::new();
    if let Ok(list) = bridge(state, md5, "function.list", json!({ "page": { "limit": 1 } })).await {
        pc = list
            .get("items")
            .and_then(Value::as_array)
            .and_then(|items| items.first())
            .and_then(|item| item.get("entry"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
    }
    if pc.is_empty() {
        pc = image_base.clone();
    }
    let target = target
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| session_record.file_name.clone());
    let id = format!("dbg-{}", uuid::Uuid::new_v4().simple());
    let record = DebugSessionRecord {
        id: id.clone(),
        md5: md5.to_string(),
        target,
        kind: if attach { "attach".into() } else { "launch".into() },
        state: "stopped".into(),
        pc: pc.clone(),
        stop_reason: if attach { "attached".into() } else { "entry".into() },
        thread: "main".into(),
        image_base,
        created_at_ms: now_ms(),
        steps: 0,
        breakpoints: Vec::new(),
    };
    state.put_debug_session(record.clone());
    push_event(
        state,
        md5,
        &id,
        "session",
        &pc,
        if attach { "attached to target" } else { "launched target" },
    );
    Ok(record)
}

/// Advances a session by one instruction.
pub async fn step_one(
    state: &Arc<McpState>,
    md5: &str,
    session_id: &str,
) -> Result<DebugSessionRecord> {
    let session = state.debug_session(session_id)?;
    if session.md5 != md5 {
        return Err(DomainError::missing_target(
            "sessionId",
            format!("debug session belongs to another program: {session_id}"),
        )
        .into());
    }
    let Some(next) = next_instruction(state, md5, &session.pc).await? else {
        let updated = state.update_debug_session(session_id, |record| {
            record.state = "exited".into();
            record.stop_reason = "exited".into();
        })?;
        push_event(state, md5, session_id, "exit", &updated.pc, "target exited");
        return Ok(updated);
    };
    let updated = state.update_debug_session(session_id, |record| {
        record.pc = next.clone();
        record.state = "stopped".into();
        record.stop_reason = "step".into();
        record.steps = record.steps.saturating_add(1);
    })?;
    push_event(state, md5, session_id, "step", &updated.pc, "step");
    Ok(updated)
}

/// Continues until the next enabled breakpoint, exit, or a bounded step count.
pub async fn continue_run(
    state: &Arc<McpState>,
    md5: &str,
    session_id: &str,
) -> Result<DebugSessionRecord> {
    let mut current = state.debug_session(session_id)?;
    if current.md5 != md5 {
        return Err(DomainError::missing_target(
            "sessionId",
            format!("debug session belongs to another program: {session_id}"),
        )
        .into());
    }
    for _ in 0..64 {
        let Some(next) = next_instruction(state, md5, &current.pc).await? else {
            let updated = state.update_debug_session(session_id, |record| {
                record.state = "exited".into();
                record.stop_reason = "exited".into();
            })?;
            push_event(state, md5, session_id, "exit", &updated.pc, "target exited");
            return Ok(updated);
        };
        let hit = current
            .breakpoints
            .iter()
            .any(|breakpoint| breakpoint.enabled && breakpoint.address == next);
        let next_pc = next.clone();
        current = state.update_debug_session(session_id, |record| {
            record.pc = next_pc;
            record.steps = record.steps.saturating_add(1);
            record.state = "stopped".into();
            record.stop_reason = if hit { "breakpoint".into() } else { "running".into() };
        })?;
        if hit {
            push_event(
                state,
                md5,
                session_id,
                "breakpoint",
                &current.pc,
                "hit breakpoint",
            );
            return Ok(current);
        }
    }
    let updated = state.update_debug_session(session_id, |record| {
        record.state = "stopped".into();
        record.stop_reason = "step-limit".into();
    })?;
    push_event(
        state,
        md5,
        session_id,
        "stop",
        &updated.pc,
        "continue step limit reached",
    );
    Ok(updated)
}

/// Adds a breakpoint to a debug session.
pub fn set_breakpoint(
    state: &McpState,
    md5: &str,
    session_id: &str,
    address: &str,
    enabled: bool,
) -> Result<DebugBreakpoint> {
    let session = state.debug_session(session_id)?;
    if session.md5 != md5 {
        return Err(DomainError::missing_target(
            "sessionId",
            format!("debug session belongs to another program: {session_id}"),
        )
        .into());
    }
    if address.trim().is_empty() {
        return Err(DomainError::invalid_argument("address", "address must not be blank").into());
    }
    let next = session.breakpoints.len() + 1;
    let breakpoint = DebugBreakpoint {
        id: format!("bp-{next}"),
        session_id: session_id.to_string(),
        address: address.trim().to_string(),
        enabled,
    };
    let breakpoint_record = breakpoint.clone();
    state.update_debug_session(session_id, |record| {
        record.breakpoints.push(breakpoint_record);
    })?;
    push_event(
        state,
        md5,
        session_id,
        "breakpoint",
        address,
        "breakpoint set",
    );
    Ok(breakpoint)
}

/// Deletes a breakpoint by id.
pub fn delete_breakpoint(
    state: &McpState,
    md5: &str,
    session_id: &str,
    breakpoint_id: &str,
) -> Result<bool> {
    let session = state.debug_session(session_id)?;
    if session.md5 != md5 {
        return Err(DomainError::missing_target(
            "sessionId",
            format!("debug session belongs to another program: {session_id}"),
        )
        .into());
    }
    let mut removed = false;
    state.update_debug_session(session_id, |record| {
        let before = record.breakpoints.len();
        record.breakpoints.retain(|bp| bp.id != breakpoint_id);
        removed = record.breakpoints.len() != before;
    })?;
    if removed {
        push_event(
            state,
            md5,
            session_id,
            "breakpoint",
            &session.pc,
            "breakpoint deleted",
        );
    }
    Ok(removed)
}

/// Registers/stack/modules snapshots for the proof session.
pub fn registers(session: &DebugSessionRecord) -> Vec<Value> {
    vec![
        json!({ "name": "pc", "value": session.pc }),
        json!({ "name": "sp", "value": session.image_base }),
        json!({ "name": "thread", "value": session.thread }),
    ]
}

pub fn stack(session: &DebugSessionRecord) -> Vec<Value> {
    vec![json!({
        "index": 0,
        "address": session.pc,
        "function": session.target,
        "module": session.target,
    })]
}

pub fn modules(session: &DebugSessionRecord) -> Vec<Value> {
    vec![json!({
        "name": session.target,
        "base": session.image_base,
        "size": 0,
    })]
}

/// Trace events from the retained daemon event ring for one session.
pub fn trace_events(
    state: &McpState,
    md5: &str,
    session_id: &str,
    since: u64,
    limit: usize,
) -> (Vec<Value>, u64) {
    let kinds = ["debugger.event".to_string()];
    let events = state.events_since(since, Some(&kinds), Some(md5));
    let mut items = Vec::new();
    let mut next = since;
    for event in events {
        let belongs = event
            .data
            .get("session_id")
            .and_then(Value::as_str)
            .is_some_and(|id| id == session_id);
        if !belongs {
            continue;
        }
        next = next.max(event.seq);
        if items.len() < limit {
            items.push(json!({
                "seq": event.seq,
                "timestamp_ms": event.timestamp_ms,
                "kind": event.data.get("kind").cloned().unwrap_or(Value::Null),
                "pc": event.data.get("pc").cloned().unwrap_or(Value::Null),
                "message": event.data.get("message").cloned().unwrap_or(Value::Null),
                "data": event.data,
            }));
        }
    }
    (items, next)
}

/// Reads memory for a session through the bridge (`memory.read`, hex encoding).
pub async fn read_memory(
    state: &Arc<McpState>,
    md5: &str,
    address: &str,
    length: u32,
) -> Result<Value> {
    let params = json!({
        "selector": { "address": address },
        "length": length,
        "encoding": "hex"
    });
    bridge(state, md5, "memory.read", params).await
}
