// Copyright 2026 ByteLand Technology Limited
// SPDX-License-Identifier: MIT

//! B15 time-boxed cross-program analysis family (daemon-local):
//! - program-to-program diff over bridge reads (functions, symbols, data types)
//! - version-tracking proof sessions with match review/apply
//! - BSim signature search/compare proof over function signatures
//!
//! Ghidra 12.2 ships VersionTracking/BSim/ProgramDiff modules, but cross-program
//! projects/BSim databases are outside one bridge session; these operations
//! compose existing bridge reads in the daemon and stay replaceable behind the
//! `DiffBackend` seam in the UI.

use crate::error::DomainError;
use crate::model::{RpcEnvelope, SessionStatus};
use crate::session;
use crate::state::McpState;
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiffRow {
    pub name: String,
    /// `added`, `removed`, `changed`, or `unchanged`.
    pub change: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_detail: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DiffSummary {
    pub added: usize,
    pub removed: usize,
    pub changed: usize,
    pub unchanged: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiffResult {
    pub source_md5: String,
    pub target_md5: String,
    pub summary: HashMap<String, DiffSummary>,
    pub functions: Vec<DiffRow>,
    pub symbols: Vec<DiffRow>,
    pub data_types: Vec<DiffRow>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VtMatch {
    pub id: String,
    pub kind: String,
    pub source_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_address: Option<String>,
    pub target_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_address: Option<String>,
    pub score: f64,
    pub status: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VtSession {
    pub id: String,
    pub name: String,
    pub source_md5: String,
    pub target_md5: String,
    /// `open`, `closed`, or `applied`.
    pub status: String,
    pub created_at_ms: u128,
    pub matches: Vec<VtMatch>,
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

fn text(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(|item| match item {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        Value::Null => None,
        other => Some(other.to_string()),
    })
}

async fn list_items(state: &Arc<McpState>, md5: &str, method: &str, limit: u64) -> Result<Vec<Value>> {
    let value = bridge(state, md5, method, json!({ "page": { "limit": limit } })).await?;
    Ok(value
        .get("items")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default())
}

fn function_key(item: &Value) -> String {
    text(item, "name")
        .or_else(|| text(item, "entry"))
        .unwrap_or_else(|| "?".into())
}

fn function_detail(item: &Value) -> String {
    let cc = text(item, "calling_convention").unwrap_or_default();
    let params = text(item, "parameter_count").unwrap_or_default();
    let ret = item
        .get("return_type")
        .map(|value| value.to_string())
        .unwrap_or_default();
    let body = item
        .get("body")
        .and_then(|body| body.get("num_addresses"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    format!("cc={cc};params={params};return={ret};instructions={body}")
}

fn symbol_key(item: &Value) -> String {
    text(item, "name").unwrap_or_else(|| "?".into())
}

fn symbol_detail(item: &Value) -> String {
    let namespace = text(item, "namespace").unwrap_or_default();
    let kind = text(item, "type")
        .or_else(|| text(item, "kind"))
        .or_else(|| text(item, "symbol_type"))
        .unwrap_or_default();
    let external = text(item, "external").unwrap_or_default();
    format!("namespace={namespace};kind={kind};external={external}")
}

fn data_type_key(item: &Value) -> String {
    text(item, "path")
        .or_else(|| text(item, "name"))
        .unwrap_or_else(|| "?".into())
}

fn data_type_detail(item: &Value) -> String {
    let kind = text(item, "kind")
        .or_else(|| text(item, "type"))
        .or_else(|| text(item, "category"))
        .unwrap_or_default();
    let size = text(item, "length")
        .or_else(|| text(item, "size"))
        .unwrap_or_default();
    format!("kind={kind};size={size}")
}

fn diff_rows(
    source: &[Value],
    target: &[Value],
    key_fn: impl Fn(&Value) -> String,
    detail_fn: impl Fn(&Value) -> String,
    address_fn: impl Fn(&Value) -> Option<String>,
) -> Vec<DiffRow> {
    let mut source_map: HashMap<String, (&Value, String)> = HashMap::new();
    for item in source {
        source_map.insert(key_fn(item), (item, detail_fn(item)));
    }
    let mut target_map: HashMap<String, (&Value, String)> = HashMap::new();
    for item in target {
        target_map.insert(key_fn(item), (item, detail_fn(item)));
    }
    let mut keys: Vec<String> = source_map
        .keys()
        .chain(target_map.keys())
        .cloned()
        .collect();
    keys.sort();
    keys.dedup();
    keys.into_iter()
        .map(|name| {
            let src = source_map.get(&name);
            let dst = target_map.get(&name);
            match (src, dst) {
                (Some((src_item, src_detail)), Some((dst_item, dst_detail))) => DiffRow {
                    name,
                    change: if src_detail == dst_detail {
                        "unchanged".into()
                    } else {
                        "changed".into()
                    },
                    source_address: address_fn(src_item),
                    target_address: address_fn(dst_item),
                    source_detail: Some(src_detail.clone()),
                    target_detail: Some(dst_detail.clone()),
                },
                (Some((src_item, src_detail)), None) => DiffRow {
                    name,
                    change: "removed".into(),
                    source_address: address_fn(src_item),
                    target_address: None,
                    source_detail: Some(src_detail.clone()),
                    target_detail: None,
                },
                (None, Some((dst_item, dst_detail))) => DiffRow {
                    name,
                    change: "added".into(),
                    source_address: None,
                    target_address: address_fn(dst_item),
                    source_detail: None,
                    target_detail: Some(dst_detail.clone()),
                },
                (None, None) => unreachable!(),
            }
        })
        .collect()
}

fn summarize(rows: &[DiffRow]) -> DiffSummary {
    let mut summary = DiffSummary::default();
    for row in rows {
        match row.change.as_str() {
            "added" => summary.added += 1,
            "removed" => summary.removed += 1,
            "changed" => summary.changed += 1,
            _ => summary.unchanged += 1,
        }
    }
    summary
}

/// Computes a program-to-program diff over the bridge's list reads.
pub async fn diff_programs(
    state: &Arc<McpState>,
    source_md5: &str,
    target_md5: &str,
) -> Result<DiffResult> {
    let limit = 1000;
    let source_functions = list_items(state, source_md5, "function.list", limit).await?;
    let target_functions = list_items(state, target_md5, "function.list", limit).await?;
    let source_symbols = list_items(state, source_md5, "symbol.list", limit).await?;
    let target_symbols = list_items(state, target_md5, "symbol.list", limit).await?;
    let source_types = list_items(state, source_md5, "data_type.list", limit).await?;
    let target_types = list_items(state, target_md5, "data_type.list", limit).await?;
    let functions = diff_rows(
        &source_functions,
        &target_functions,
        function_key,
        function_detail,
        |item| text(item, "entry"),
    );
    let symbols = diff_rows(
        &source_symbols,
        &target_symbols,
        symbol_key,
        symbol_detail,
        |item| text(item, "address"),
    );
    let data_types = diff_rows(&source_types, &target_types, data_type_key, data_type_detail, |_| {
        None
    });
    let mut summary = HashMap::new();
    summary.insert("functions".to_string(), summarize(&functions));
    summary.insert("symbols".to_string(), summarize(&symbols));
    summary.insert("data_types".to_string(), summarize(&data_types));
    Ok(DiffResult {
        source_md5: source_md5.to_string(),
        target_md5: target_md5.to_string(),
        summary,
        functions,
        symbols,
        data_types,
    })
}

/// Creates a version-tracking proof session for two loaded programs.
pub async fn create_vt_session(
    state: &Arc<McpState>,
    source_md5: &str,
    target_md5: &str,
    name: Option<String>,
) -> Result<VtSession> {
    if source_md5 == target_md5 {
        return Err(DomainError::invalid_argument(
            "sourceMd5",
            "source and target programs must differ",
        )
        .into());
    }
    state.session(source_md5)?;
    state.session(target_md5)?;
    let diff = diff_programs(state, source_md5, target_md5).await?;
    let source_functions = list_items(state, source_md5, "function.list", 1000).await?;
    let target_functions = list_items(state, target_md5, "function.list", 1000).await?;
    let mut matches = Vec::new();
    let mut next_id = 1u64;
    let mut push = |kind: &str,
                    source_name: String,
                    source_address: Option<String>,
                    target_name: String,
                    target_address: Option<String>,
                    score: f64| {
        matches.push(VtMatch {
            id: format!("match-{next_id}"),
            kind: kind.into(),
            source_name,
            source_address,
            target_name,
            target_address,
            score,
            status: "pending".into(),
        });
        next_id += 1;
    };
    // Same-name matches, confidence based on whether the detail changed.
    let source_names: HashMap<String, &Value> =
        source_functions.iter().map(|item| (function_key(item), item)).collect();
    let target_names: HashMap<String, &Value> =
        target_functions.iter().map(|item| (function_key(item), item)).collect();
    for row in &diff.functions {
        if let (Some(src), Some(dst)) = (source_names.get(&row.name), target_names.get(&row.name)) {
            push(
                "function",
                row.name.clone(),
                text(src, "entry"),
                row.name.clone(),
                text(dst, "entry"),
                if row.change == "unchanged" { 1.0 } else { 0.8 },
            );
        }
    }
    // Rename candidates: removed/added functions with the same signature detail.
    let removed: Vec<&DiffRow> = diff.functions.iter().filter(|r| r.change == "removed").collect();
    let added: Vec<&DiffRow> = diff.functions.iter().filter(|r| r.change == "added").collect();
    let mut used_added = HashMap::new();
    for source in removed.iter().take(40) {
        let Some(detail) = &source.source_detail else { continue };
        if let Some(target) = added.iter().find(|target| {
            target.target_detail.as_deref() == Some(detail.as_str())
                && !used_added.contains_key(&target.name)
        }) {
            used_added.insert(target.name.clone(), true);
            push(
                "function",
                source.name.clone(),
                source.source_address.clone(),
                target.name.clone(),
                target.target_address.clone(),
                0.5,
            );
        }
    }
    let session = VtSession {
        id: format!("vt-{}", now_ms()),
        name: name.unwrap_or_else(|| format!("{source_md5} → {target_md5}")),
        source_md5: source_md5.to_string(),
        target_md5: target_md5.to_string(),
        status: "open".into(),
        created_at_ms: now_ms(),
        matches,
    };
    state.put_vt_session(session.clone());
    Ok(session)
}

pub fn review_vt_match(
    state: &McpState,
    session_id: &str,
    match_id: &str,
    status: &str,
) -> Result<VtMatch> {
    if !matches!(status, "pending" | "accepted" | "rejected") {
        return Err(DomainError::invalid_argument(
            "status",
            "status must be pending, accepted or rejected",
        )
        .into());
    }
    let session = state.update_vt_session(session_id, |session| {
        if let Some(item) = session.matches.iter_mut().find(|item| item.id == match_id) {
            item.status = status.to_string();
        }
    })?;
    session
        .matches
        .into_iter()
        .find(|item| item.id == match_id)
        .ok_or_else(|| DomainError::missing_target(match_id, format!("unknown match: {match_id}")).into())
}

/// Applies an accepted function match by renaming the target function.
pub async fn apply_vt_match(
    state: &Arc<McpState>,
    session_id: &str,
    match_id: &str,
) -> Result<Value> {
    let session = state.vt_session(session_id)?;
    let found = session
        .matches
        .iter()
        .find(|item| item.id == match_id)
        .cloned()
        .ok_or_else(|| DomainError::missing_target(match_id, format!("unknown match: {match_id}")))?;
    if found.kind != "function" {
        return Err(DomainError::invalid_argument(
            "matchId",
            "only function matches can be applied in the B15 proof",
        )
        .into());
    }
    if found.status == "rejected" {
        return Err(DomainError::invalid_argument(
            "matchId",
            "rejected matches cannot be applied",
        )
        .into());
    }
    let Some(entry) = found.target_address.clone() else {
        return Err(DomainError::invalid_argument(
            "targetAddress",
            "match has no target entry",
        )
        .into());
    };
    let value = bridge(
        state,
        &session.target_md5,
        "function.patch",
        json!({
            "selector": { "entry": entry },
            "patch": { "name": found.source_name },
        }),
    )
    .await?;
    state.update_vt_session(session_id, |session| {
        if let Some(item) = session.matches.iter_mut().find(|item| item.id == match_id) {
            item.status = "accepted".into();
        }
    })?;
    Ok(json!({
        "applied": true,
        "match": {
            "id": found.id,
            "sourceName": found.source_name,
            "targetName": found.target_name,
            "targetAddress": found.target_address,
        },
        "result": value,
    }))
}

fn signature_from_function(item: &Value) -> Value {
    json!({
        "name": text(item, "name").unwrap_or_default(),
        "entry": text(item, "entry").unwrap_or_default(),
        "callingConvention": text(item, "calling_convention").unwrap_or_default(),
        "parameterCount": item.get("parameter_count").and_then(Value::as_i64).unwrap_or(-1),
        "returnType": item.get("return_type").map(|value| value.to_string()).unwrap_or_default(),
        "bodySize": item.get("body").and_then(|body| body.get("num_addresses")).and_then(Value::as_u64).unwrap_or(0),
    })
}

fn signature_score(source: &Value, target: &Value) -> (f64, String) {
    let mut score = 0.0;
    let mut reasons = Vec::new();
    let same_cc = source.get("callingConvention") == target.get("callingConvention");
    let same_params = source.get("parameterCount") == target.get("parameterCount");
    let same_ret = source.get("returnType") == target.get("returnType");
    let same_body = source.get("bodySize") == target.get("bodySize");
    if same_cc {
        score += 0.2;
        reasons.push("calling-convention");
    }
    if same_params {
        score += 0.3;
        reasons.push("parameter-count");
    }
    if same_ret {
        score += 0.25;
        reasons.push("return-type");
    }
    if same_body {
        score += 0.25;
        reasons.push("body-size");
    }
    (score, reasons.join("+"))
}

async fn fetch_function(state: &Arc<McpState>, md5: &str, entry: &str) -> Result<Value> {
    bridge(
        state,
        md5,
        "function.get",
        json!({ "selector": { "entry": entry } }),
    )
    .await
}

/// BSim proof: signature comparison of two functions.
pub async fn bsim_compare(
    state: &Arc<McpState>,
    source_md5: &str,
    source_entry: &str,
    target_md5: &str,
    target_entry: &str,
) -> Result<Value> {
    let source = signature_from_function(&fetch_function(state, source_md5, source_entry).await?);
    let target = signature_from_function(&fetch_function(state, target_md5, target_entry).await?);
    let (score, reasons) = signature_score(&source, &target);
    Ok(json!({ "score": score, "reasons": reasons, "source": source, "target": target }))
}

/// BSim proof: search other ready sessions for functions with a similar signature.
pub async fn bsim_search(
    state: &Arc<McpState>,
    source_md5: &str,
    source_entry: &str,
    target_md5: Option<&str>,
    limit: usize,
) -> Result<Value> {
    let source_item = fetch_function(state, source_md5, source_entry).await?;
    let source = signature_from_function(&source_item);
    let mut targets: Vec<String> = Vec::new();
    if let Some(target) = target_md5 {
        if target == source_md5 {
            return Err(DomainError::invalid_argument(
                "targetMd5",
                "target must differ from source",
            )
            .into());
        }
        targets.push(target.to_string());
    } else {
        for record in state.sessions() {
            if record.session_id != source_md5 && record.status == SessionStatus::Ready {
                targets.push(record.session_id);
            }
        }
    }
    let mut matches = Vec::new();
    for md5 in targets.into_iter().take(4) {
        let items = match list_items(state, &md5, "function.list", 500).await {
            Ok(items) => items,
            Err(_) => continue,
        };
        for item in items {
            let signature = signature_from_function(&item);
            let (score, reasons) = signature_score(&source, &signature);
            if score < 0.55 {
                continue;
            }
            matches.push(json!({
                "md5": md5,
                "name": signature.get("name").cloned().unwrap_or(Value::Null),
                "entry": signature.get("entry").cloned().unwrap_or(Value::Null),
                "score": score,
                "reasons": reasons,
                "signature": signature,
            }));
        }
    }
    matches.sort_by(|a, b| {
        b.get("score")
            .and_then(Value::as_f64)
            .partial_cmp(&a.get("score").and_then(Value::as_f64))
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.to_string().cmp(&b.to_string()))
    });
    matches.truncate(limit);
    Ok(json!({ "source": source, "matches": matches }))
}
