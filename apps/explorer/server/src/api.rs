//! `/api`: everything the page reads. Every reply is untrusted input to the
//! page, which verifies it; these handlers only fetch, bound, and relay.

use std::path::Path;

use arbor_core::AppendProof;
use arbor_log::LogBackend;
use arbor_proof_file::{hex, FILE_BYTES_MAX};
use arbor_server::proto::arbor_client::ArborClient;
use arbor_server::proto::{
    GetJobStatusRequest, GetReceiptRequest, GetStoredProofRequest, GetTreeStateRequest,
    ListStoredProofsRequest,
};
use arbor_tiles::Fetcher;
use axum::extract::{Path as UrlPath, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{now_s, AppState};

/// Most proof files or stored proofs listed.
const PROOFS_MAX: usize = 4096;
/// Largest /metrics page read from the service or a witness.
const METRICS_BYTES_MAX: usize = 1 << 20;
/// Largest verifier key served.
const VERIFIER_KEY_BYTES_MAX: usize = 64 << 20;
/// Metric samples relayed per source.
const METRIC_SAMPLES_MAX: usize = 512;
/// Longest file name accepted in a URL.
const FILE_NAME_BYTES_MAX: usize = 128;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/config", get(config))
        .route("/history", get(history))
        .route("/status", get(status))
        .route("/proofs", get(proofs))
        .route("/proof-file/:name", get(proof_file))
        .route("/service-proof", get(service_proof))
        .route("/verifier-key", get(verifier_key))
        .route("/job", get(job))
        .route("/receipt", get(receipt))
        .route("/consistency", get(consistency))
        .route("/samples", get(samples))
        .route("/samples/:name", get(sample))
}

type ApiResult = Result<Json<Value>, (StatusCode, String)>;

fn bad_request(message: impl Into<String>) -> (StatusCode, String) {
    (StatusCode::BAD_REQUEST, message.into())
}

fn upstream(error: impl std::fmt::Display) -> (StatusCode, String) {
    (StatusCode::BAD_GATEWAY, error.to_string())
}

type Service = ArborClient<
    tonic::codegen::InterceptedService<tonic::transport::Channel, arbor_auth::client::Bearer>,
>;

fn client(app: &AppState) -> Result<Service, (StatusCode, String)> {
    let (channel, bearer) = app.service.clone().ok_or((
        StatusCode::NOT_FOUND,
        "no --service-grpc configured".to_string(),
    ))?;
    Ok(ArborClient::with_interceptor(channel, bearer).max_decoding_message_size(FILE_BYTES_MAX))
}

async fn config(State(app): State<AppState>) -> Json<Value> {
    let args = &app.args;
    let quorum = args
        .witness_quorum
        .unwrap_or(usize::from(!args.witness_vkeys.is_empty()));
    Json(json!({
        "origin": app.origin,
        "log_url": args.log_url,
        "log_vkey": args.log_vkey,
        "witnesses": app.witnesses.iter().map(|w| &w.name).collect::<Vec<_>>(),
        "witness_vkeys": args.witness_vkeys,
        "witness_quorum": quorum,
        "attestation_vkeys": args.attestation_vkeys,
        "service": args.service_grpc.is_some(),
        "proofs_dir": args.proofs_dir.is_some(),
        "verifier_key_id": app.verifier_key_id,
        "samples": args.sample_receipts_dir.is_some(),
        "receipt_lookup": args.allow_receipt_lookup && args.service_grpc.is_some(),
        "now_s": now_s(),
    }))
}

async fn history(State(app): State<AppState>) -> Json<Value> {
    Json(json!({ "notes": app.history.snapshot() }))
}

/// Tree state, health, and `arbor_*` metrics of the service and witnesses.
async fn status(State(app): State<AppState>) -> Json<Value> {
    let mut reply = json!({});
    if let Ok(mut service) = client(&app) {
        reply["tree"] = match service.get_tree_state(GetTreeStateRequest {}).await {
            Ok(state) => {
                let state = state.into_inner();
                json!({ "size": state.tree_size, "root_hex": hex(&state.root) })
            }
            Err(error) => json!({ "error": error.message() }),
        };
    }
    if let Some(http) = &app.service_http {
        reply["service_metrics"] = metrics(http).await;
        reply["service_health"] = match http.fetch("healthz", 1024).await {
            Ok(body) => json!(String::from_utf8_lossy(&body).trim()),
            Err(error) => json!(error.to_string()),
        };
    }
    let mut witnesses = serde_json::Map::new();
    for witness in &app.witnesses {
        witnesses.insert(witness.name.clone(), metrics(&witness.fetcher).await);
    }
    reply["witness_metrics"] = Value::Object(witnesses);
    reply
        .as_object_mut()
        .expect("object")
        .insert("now_s".into(), json!(now_s()));
    Json(reply)
}

/// `arbor_*` samples of a Prometheus text page: `[[name, labels, value]]`.
async fn metrics<F: Fetcher>(fetcher: &F) -> Value {
    let text = match fetcher.fetch("metrics", METRICS_BYTES_MAX).await {
        Ok(body) => String::from_utf8_lossy(&body).into_owned(),
        Err(error) => return json!({ "error": error.to_string() }),
    };
    let mut samples = Vec::new();
    for line in text.lines() {
        if samples.len() == METRIC_SAMPLES_MAX {
            break;
        }
        if !line.starts_with("arbor_") {
            continue;
        }
        let Some((series, value)) = line.rsplit_once(' ') else {
            continue;
        };
        let (name, labels) = match series.split_once('{') {
            Some((name, labels)) => (name, labels.trim_end_matches('}')),
            None => (series, ""),
        };
        samples.push(json!([name, labels, value.parse::<f64>().ok()]));
    }
    json!({ "samples": samples })
}

/// The operator's proof files (without the Jolt proof bytes, which the page
/// fetches one at a time) and the service's stored proof statements.
async fn proofs(State(app): State<AppState>) -> ApiResult {
    let mut reply = json!({ "operator": [], "service": [] });
    if let Some(dir) = &app.args.proofs_dir {
        reply["operator"] = Value::Array(operator_proofs(dir).await?);
    }
    if let Ok(mut service) = client(&app) {
        let list = service
            .list_stored_proofs(ListStoredProofsRequest {})
            .await
            .map_err(|e| upstream(e.message()))?
            .into_inner()
            .proofs;
        let mut stored = Vec::with_capacity(list.len().min(PROOFS_MAX));
        for summary in list.iter().take(PROOFS_MAX) {
            let (statement, proof_bytes) =
                stored_proof(&mut service, summary.old_size, summary.new_size).await?;
            stored.push(json!({
                "label": format!("job {}→{}", summary.old_size, summary.new_size),
                "statement": statement,
                "proof_bytes_len": proof_bytes.len(),
            }));
        }
        reply["service"] = Value::Array(stored);
    }
    Ok(Json(reply))
}

async fn operator_proofs(dir: &Path) -> Result<Vec<Value>, (StatusCode, String)> {
    let mut names = proof_file_names(dir).await?;
    names.sort();
    let mut files = Vec::with_capacity(names.len());
    for name in names {
        let text = read_bounded(&dir.join(&name), FILE_BYTES_MAX).await?;
        let mut file: Value = serde_json::from_slice(&text).map_err(upstream)?;
        // Keep the list small: the page fetches a proof only to verify it.
        let proof_len = file["proof"].as_str().map_or(0, |p| p.len() / 4 * 3);
        file["proof"] = json!("");
        files.push(
            json!({ "label": name, "proof_file": file.to_string(), "proof_bytes_len": proof_len }),
        );
    }
    Ok(files)
}

async fn proof_file_names(dir: &Path) -> Result<Vec<String>, (StatusCode, String)> {
    let mut entries = tokio::fs::read_dir(dir).await.map_err(upstream)?;
    let mut names = Vec::new();
    while let Some(entry) = entries.next_entry().await.map_err(upstream)? {
        if names.len() == PROOFS_MAX {
            break;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".arbor-proof.json") {
            names.push(name);
        }
    }
    Ok(names)
}

async fn read_bounded(path: &Path, bytes_max: usize) -> Result<Vec<u8>, (StatusCode, String)> {
    let length = tokio::fs::metadata(path).await.map_err(upstream)?.len();
    if length > bytes_max as u64 {
        return Err(upstream(format!(
            "{} is over {bytes_max} bytes",
            path.display()
        )));
    }
    tokio::fs::read(path).await.map_err(upstream)
}

/// A file name from a URL: no separators, no dot-files, a known suffix.
fn checked_name(name: &str, suffix: &str) -> Result<(), (StatusCode, String)> {
    let valid = name.len() <= FILE_NAME_BYTES_MAX
        && name.ends_with(suffix)
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_');
    if !valid {
        return Err(bad_request("bad file name"));
    }
    Ok(())
}

async fn proof_file(State(app): State<AppState>, UrlPath(name): UrlPath<String>) -> Response {
    let Some(dir) = &app.args.proofs_dir else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if let Err(error) = checked_name(&name, ".arbor-proof.json") {
        return error.into_response();
    }
    match read_bounded(&dir.join(&name), FILE_BYTES_MAX).await {
        Ok(bytes) => ([(header::CONTENT_TYPE, "application/json")], bytes).into_response(),
        Err(error) => error.into_response(),
    }
}

async fn stored_proof(
    service: &mut Service,
    size_old: u64,
    size_new: u64,
) -> Result<(arbor_core::AppendStatement, Vec<u8>), (StatusCode, String)> {
    let reply = service
        .get_stored_proof(GetStoredProofRequest {
            old_size: size_old,
            new_size: size_new,
        })
        .await
        .map_err(|e| upstream(e.message()))?
        .into_inner();
    let proof: AppendProof = serde_json::from_slice(&reply.append_proof).map_err(upstream)?;
    Ok((proof.statement, proof.proof_bytes))
}

#[derive(Deserialize)]
struct Transition {
    old: u64,
    new: u64,
}

async fn service_proof(State(app): State<AppState>, Query(q): Query<Transition>) -> ApiResult {
    let mut service = client(&app)?;
    let (statement, proof_bytes) = stored_proof(&mut service, q.old, q.new).await?;
    Ok(Json(
        json!({ "statement": statement, "proof_b64": BASE64.encode(proof_bytes) }),
    ))
}

async fn verifier_key(State(app): State<AppState>) -> Response {
    let Some(path) = &app.args.verifier_key else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match read_bounded(path, VERIFIER_KEY_BYTES_MAX).await {
        Ok(bytes) => ([(header::CONTENT_TYPE, "application/octet-stream")], bytes).into_response(),
        Err(error) => error.into_response(),
    }
}

#[derive(Deserialize)]
struct JobQuery {
    id: String,
}

async fn job(State(app): State<AppState>, Query(q): Query<JobQuery>) -> ApiResult {
    let reply = client(&app)?
        .get_job_status(GetJobStatusRequest { job_id: q.id })
        .await
        .map_err(|e| upstream(e.message()))?
        .into_inner();
    Ok(Json(json!({
        "job_id": reply.job_id,
        "status": reply.status,
        "old_size": reply.old_size,
        "new_size": reply.new_size,
        "error": reply.error,
        "proof_bytes_len": reply.append_proof.len(),
    })))
}

#[derive(Deserialize)]
struct ReceiptQuery {
    job_id: String,
    index: u32,
}

async fn receipt(State(app): State<AppState>, Query(q): Query<ReceiptQuery>) -> ApiResult {
    if !app.args.allow_receipt_lookup {
        return Err((StatusCode::FORBIDDEN, "receipt lookup is off".into()));
    }
    let reply = client(&app)?
        .get_receipt(GetReceiptRequest {
            job_id: q.job_id,
            index: q.index,
        })
        .await
        .map_err(|e| upstream(e.message()))?
        .into_inner();
    let receipt: Value = serde_json::from_slice(&reply.receipt).map_err(upstream)?;
    Ok(Json(
        json!({ "receipt": receipt, "leaf_index": reply.leaf_index }),
    ))
}

/// A consistency proof built from the log's tiles.
async fn consistency(State(app): State<AppState>, Query(q): Query<Transition>) -> ApiResult {
    if q.old > q.new {
        return Err(bad_request("old is past new"));
    }
    let seen = app.tiles.latest_checkpoint().map_or(0, |c| c.size());
    if seen < q.new {
        app.tiles.set_now(now_s());
        app.tiles.checkpoint().await.map_err(upstream)?;
    }
    let proof = app
        .tiles
        .consistency_proof(q.old, q.new)
        .await
        .map_err(upstream)?;
    let hashes: Vec<String> = proof.hashes.iter().map(|h| hex(h)).collect();
    Ok(Json(
        json!({ "old": q.old, "new": q.new, "hashes": hashes }),
    ))
}

async fn samples(State(app): State<AppState>) -> ApiResult {
    let Some(dir) = &app.args.sample_receipts_dir else {
        return Ok(Json(json!({ "samples": [] })));
    };
    let mut entries = tokio::fs::read_dir(dir).await.map_err(upstream)?;
    let mut names = Vec::new();
    while let Some(entry) = entries.next_entry().await.map_err(upstream)? {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".arbor-receipt.json") && names.len() < PROOFS_MAX {
            names.push(name);
        }
    }
    names.sort();
    Ok(Json(json!({ "samples": names })))
}

async fn sample(State(app): State<AppState>, UrlPath(name): UrlPath<String>) -> Response {
    let Some(dir) = &app.args.sample_receipts_dir else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if let Err(error) = checked_name(&name, ".arbor-receipt.json") {
        return error.into_response();
    }
    match read_bounded(&dir.join(&name), FILE_BYTES_MAX).await {
        Ok(bytes) => ([(header::CONTENT_TYPE, "application/json")], bytes).into_response(),
        Err(error) => error.into_response(),
    }
}
