use std::{collections::HashMap, path::PathBuf, sync::Arc, time::Duration};

use anyhow::{Context, Result};
use axum::{
    Json, Router,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::Response,
    routing::{get, post, put},
};
use futures::{StreamExt, future::join_all, stream};
use rand::Rng;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::{RwLock, watch};
use uuid::Uuid;

use hagun_core::{
    config::RunnerConfigResponse,
    model::{
        FlagIngest, FlagStatus, ListResponse, RunFinish, RunStart, RunnerRoundFinish,
        RunnerRoundStart, ScoreboardDiff,
    },
    scoreboard::diff_snapshots,
};

use crate::{
    checksystem::{Checksystem, MockChecksystem, SubmissionOutcome, verdict_metadata},
    config::{Config, DriverKind},
    error::ApiError,
    forcad::ForcAD,
    health::HealthTracker,
    stats::StatsQuery,
    store::{FlagFilter, RetryFlagOutcome, RunFilter, RunnerHeartbeat, Store, SubmissionRecord},
    tulip::{ReplayKind, TulipClient},
};

fn interval(period: Duration) -> tokio::time::Interval {
    let mut interval = tokio::time::interval(period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    interval
}

struct ConfigState {
    revision: u64,
    config: Arc<Config>,
    driver: Arc<dyn Checksystem>,
    error: Option<String>,
}

pub struct AppState {
    store: Store,
    config: RwLock<ConfigState>,
    health: HealthTracker,
}

pub async fn serve(config_path: PathBuf, data_dir: PathBuf) -> Result<()> {
    let config = Arc::new(Config::load(&config_path).await?);
    config.api_token()?;
    let store = Store::connect(&data_dir).await?;
    store.recover_submissions().await?;
    let driver = build_driver(&config).await?;
    let listen = config.server.listen.clone();
    let state = Arc::new(AppState {
        store,
        config: RwLock::new(ConfigState {
            revision: 1,
            config,
            driver,
            error: None,
        }),
        health: HealthTracker::default(),
    });
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let tasks = vec![
        spawn_config_watcher(state.clone(), config_path, shutdown_rx.clone()),
        spawn_submitter(state.clone(), shutdown_rx.clone()),
        spawn_scoreboard(state.clone(), shutdown_rx.clone()),
        spawn_forcad_live(state.clone(), shutdown_rx.clone()),
        spawn_skipper_live(state.clone(), shutdown_rx.clone()),
        spawn_hackerdom_live(state.clone(), shutdown_rx.clone()),
        spawn_mctf_live(state.clone(), shutdown_rx.clone()),
        spawn_themis_live(state.clone(), shutdown_rx.clone()),
        spawn_tulip_collection(state.clone(), shutdown_rx.clone()),
        spawn_storage_maintenance(state.clone(), shutdown_rx),
    ];
    let protected = Router::new()
        .route("/openapi.json", get(openapi_document))
        .route("/config", get(config_status))
        .route("/runner/config", get(runner_config))
        .route("/runner/flags", post(ingest_flags))
        .route("/runner/heartbeat", post(runner_heartbeat))
        .route("/runners", get(list_runners))
        .route("/runner/rounds", post(start_runner_round))
        .route("/runner/rounds/{id}", put(finish_runner_round))
        .route("/runs", post(start_run).get(list_runs))
        .route("/runs/{id}", put(finish_run).get(get_run))
        .route("/flags", get(list_flags))
        .route("/flags/{id}", get(get_flag))
        .route("/flags/{id}/retry", post(retry_flag))
        .route("/scoreboard/snapshots", get(scoreboard_snapshots))
        .route("/scoreboard/latest", get(scoreboard_latest))
        .route("/scoreboard/diffs", get(scoreboard_diff))
        .route("/stats/overview", get(stats_overview))
        .route("/stats/exploits", get(stats_exploits))
        .route("/stats/services", get(stats_services))
        .route("/stats/targets", get(stats_targets))
        .route("/stats/attacks", get(stats_attacks))
        .route("/export.ndjson", get(export_ndjson))
        .route("/traffic/search", post(traffic_search))
        .route("/traffic/flows/{id}", get(traffic_flow))
        .route("/traffic/flows/{id}/replay", get(traffic_replay))
        .route(
            "/traffic/flows/{id}/star",
            post(star_flow).delete(unstar_flow),
        )
        .route(
            "/traffic/flows/{id}/transactions/{index}/replay",
            get(transaction_replay),
        )
        .route("/health/checksystem", get(checksystem_health))
        .route_layer(middleware::from_fn_with_state(state.clone(), authorize));
    let public = Router::new().route("/health", get(health));
    let app = Router::new()
        .nest("/api/v1", public.merge(protected))
        .fallback(route_not_found)
        .method_not_allowed_fallback(method_not_allowed)
        .with_state(state);
    let listener = tokio::net::TcpListener::bind(&listen).await?;
    tracing::info!(%listen, "server listening");
    let mut http_shutdown = shutdown_tx.subscribe();
    let server = async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                while !*http_shutdown.borrow() {
                    if http_shutdown.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await
    };
    tokio::pin!(server);
    let (result, shutdown_deadline) = tokio::select! {
        result = &mut server => {
            let _ = shutdown_tx.send(true);
            (result, tokio::time::Instant::now() + Duration::from_secs(35))
        },
        _ = shutdown_signal() => {
            let _ = shutdown_tx.send(true);
            let deadline = tokio::time::Instant::now() + Duration::from_secs(35);
            let result = match tokio::time::timeout_at(deadline, &mut server).await {
                Ok(result) => result,
                Err(_) => {
                    tracing::warn!("timed out waiting for HTTP connections to drain");
                    Ok(())
                }
            };
            (result, deadline)
        }
    };
    let _ = shutdown_tx.send(true);
    if tokio::time::timeout_at(shutdown_deadline, join_all(tasks))
        .await
        .is_err()
    {
        tracing::warn!("timed out waiting for background tasks to stop");
    }
    result?;
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("failed to install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn parse_query<T>(query: Result<Query<T>, QueryRejection>) -> Result<T, ApiError> {
    query
        .map(|Query(query)| query)
        .map_err(|error| ApiError::BadRequest(error.to_string()))
}

fn parse_path<T>(path: Result<Path<T>, PathRejection>) -> Result<T, ApiError> {
    path.map(|Path(path)| path)
        .map_err(|error| ApiError::BadRequest(error.to_string()))
}

fn parse_json<T>(payload: Result<Json<T>, JsonRejection>) -> Result<T, ApiError> {
    payload
        .map(|Json(payload)| payload)
        .map_err(|error| ApiError::BadRequest(error.to_string()))
}

fn pagination(limit: Option<i64>, offset: Option<i64>) -> Result<(i64, i64), ApiError> {
    let limit = limit.unwrap_or(100);
    let offset = offset.unwrap_or(0);
    if !(1..=1000).contains(&limit) {
        return Err(ApiError::BadRequest(
            "limit must be between 1 and 1000".to_owned(),
        ));
    }
    if offset < 0 {
        return Err(ApiError::BadRequest(
            "offset must be nonnegative".to_owned(),
        ));
    }
    Ok((limit, offset))
}

async fn route_not_found() -> ApiError {
    ApiError::NotFound("route not found".to_owned())
}

async fn method_not_allowed() -> ApiError {
    ApiError::MethodNotAllowed
}

async fn build_driver(config: &Config) -> Result<Arc<dyn Checksystem>> {
    let check = &config.checksystem;
    match check.driver {
        DriverKind::Forcad | DriverKind::Skipper => Ok(Arc::new(ForcAD::new(check)?)),
        DriverKind::Hackerdom => Ok(Arc::new(crate::hackerdom::HackerDom::new(check)?)),
        DriverKind::Faust => Ok(Arc::new(crate::faust::Faust::new(check)?)),
        DriverKind::Themis => Ok(Arc::new(crate::themis::Themis::new(check)?)),
        DriverKind::Cookiefarm => {
            let base_url = check
                .submit_url
                .as_deref()
                .context("CookieFarm submit_url is required")?;
            if let Some(token) = std::env::var(&check.team_token_env)
                .ok()
                .filter(|token| !token.is_empty())
            {
                Ok(Arc::new(crate::cookiefarm::CookieFarm::new(
                    base_url, &token,
                )?))
            } else {
                let username = check.username_env.as_ref().map(std::env::var).transpose()?;
                let username = username.as_deref();
                let password = check
                    .password_env
                    .as_ref()
                    .context("CookieFarm password_env is required when team_token_env is absent")?;
                let password = std::env::var(password)?;
                Ok(Arc::new(
                    crate::cookiefarm::CookieFarm::authenticate(base_url, username, &password)
                        .await?,
                ))
            }
        }
        DriverKind::Mctf => Ok(Arc::new(crate::mctf::Mctf::new(check)?)),
        DriverKind::Sandcastle => {
            let team_id = config.game.friendly_team.parse::<i64>().unwrap_or(1);
            Ok(Arc::new(crate::sandcastle::Sandcastle::new(
                check, team_id,
            )?))
        }
        DriverKind::Mock => Ok(MockChecksystem::new()),
    }
}

async fn authorize(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    request: axum::extract::Request,
    next: Next,
) -> Result<Response, ApiError> {
    let token_env = state
        .config
        .read()
        .await
        .config
        .server
        .api_token_env
        .clone();
    let expected = std::env::var(token_env).ok();
    let valid = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .zip(expected.as_deref())
        .is_some_and(|(token, expected)| token == expected);
    if !valid {
        return Err(ApiError::Unauthorized);
    }
    Ok(next.run(request).await)
}

async fn checksystem_health(State(state): State<Arc<AppState>>) -> Json<Value> {
    let config = state.config.read().await.config.clone();
    let Some(submit_url) = config.checksystem.submit_url.clone() else {
        return Json(json!({"status": "not_configured"}));
    };
    let url = format!("{}/health/", submit_url.trim_end_matches('/'));
    match tokio::time::timeout(
        Duration::from_secs(5),
        reqwest::Client::new().get(url).send(),
    )
    .await
    {
        Ok(Ok(response)) if response.status().is_success() => Json(json!({"status": "ok"})),
        _ => Json(json!({"status": "unreachable"})),
    }
}

async fn health(State(state): State<Arc<AppState>>) -> (StatusCode, Json<Value>) {
    let database = tokio::time::timeout(
        Duration::from_secs(2),
        sqlx::query_scalar::<_, i64>("SELECT 1").fetch_one(&state.store.pool),
    )
    .await;
    let (status, database) = match database {
        Ok(Ok(_)) => ("ok", json!({"status": "ok"})),
        Ok(Err(error)) => (
            "degraded",
            json!({"status": "error", "error": error.to_string()}),
        ),
        Err(_) => (
            "degraded",
            json!({"status": "error", "error": "SQLite health check timed out"}),
        ),
    };
    let http_status = if status == "ok" {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        http_status,
        Json(json!({
            "status": status,
            "database": database,
            "components": state.health.snapshot(),
        })),
    )
}

async fn openapi_document() -> Json<Value> {
    Json(serde_json::from_str(include_str!("../openapi.json")).expect("valid OpenAPI document"))
}

async fn config_status(State(state): State<Arc<AppState>>) -> Json<Value> {
    let config = state.config.read().await;
    Json(json!({
        "revision": config.revision,
        "error": config.error,
        "config": config.config,
    }))
}

async fn runner_config(
    State(state): State<Arc<AppState>>,
) -> Result<Json<RunnerConfigResponse>, ApiError> {
    let game_round = state
        .store
        .latest_scoreboard()
        .await?
        .and_then(|snapshot| snapshot.game_round);
    let current = state.config.read().await;
    Ok(Json(RunnerConfigResponse {
        revision: current.revision,
        game_round,
        game: current.config.game.clone(),
        runner: current.config.runner.clone(),
        teams: current.config.teams.clone(),
        services: current.config.services.clone(),
    }))
}

async fn ingest_flags(
    State(state): State<Arc<AppState>>,
    payload: Result<Json<Vec<FlagIngest>>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let flags = parse_json(payload)?;
    if flags.is_empty() || flags.len() > 1000 {
        return Err(ApiError::BadRequest(
            "flag batch must contain 1..1000 items".to_owned(),
        ));
    }
    if flags.iter().any(|flag| flag.flag.trim().is_empty()) {
        return Err(ApiError::BadRequest(
            "flag values cannot be empty".to_owned(),
        ));
    }
    let (lifetime, batch_size) = {
        let config = state.config.read().await;
        (
            config.config.game.flag_lifetime_secs as i64,
            config.config.storage.ingest_batch_size,
        )
    };
    let records = state
        .store
        .ingest_flags_batched(&flags, lifetime, batch_size)
        .await?;
    Ok(Json(json!(records)))
}

async fn runner_heartbeat(
    State(state): State<Arc<AppState>>,
    payload: Result<Json<RunnerHeartbeat>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    let heartbeat = parse_json(payload)?;
    if heartbeat.runner_id.trim().is_empty() || heartbeat.exploit.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "runner_id and exploit cannot be empty".to_owned(),
        ));
    }
    if heartbeat.spool_pending < 0 {
        return Err(ApiError::BadRequest(
            "spool_pending must be nonnegative".to_owned(),
        ));
    }
    if !matches!(heartbeat.state.as_str(), "running" | "pausing" | "paused") {
        return Err(ApiError::BadRequest(
            "state must be running, pausing, or paused".to_owned(),
        ));
    }
    state.store.upsert_runner_heartbeat(&heartbeat).await?;
    Ok(StatusCode::OK)
}

#[derive(Debug, Deserialize)]
struct RunnersQuery {
    rounds: Option<i64>,
    limit: Option<i64>,
    offset: Option<i64>,
}

async fn list_runners(
    State(state): State<Arc<AppState>>,
    query: Result<Query<RunnersQuery>, QueryRejection>,
) -> Result<Json<Value>, ApiError> {
    let query = parse_query(query)?;
    let rounds = runner_rounds(query.rounds)?;
    let (limit, offset) = pagination(query.limit, query.offset)?;
    let response =
        crate::runners::list(&state.store, rounds, limit, offset, chrono::Utc::now()).await?;
    Ok(Json(json!(response)))
}

fn runner_rounds(rounds: Option<i64>) -> Result<i64, ApiError> {
    let rounds = rounds.unwrap_or(10);
    if !(1..=100).contains(&rounds) {
        return Err(ApiError::BadRequest(
            "rounds must be between 1 and 100".to_owned(),
        ));
    }
    Ok(rounds)
}

async fn start_run(
    State(state): State<Arc<AppState>>,
    payload: Result<Json<RunStart>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    let start = parse_json(payload)?;
    if start.command.is_empty() {
        return Err(ApiError::BadRequest(
            "run command cannot be empty".to_owned(),
        ));
    }
    state.store.upsert_run_start(&start).await?;
    Ok(StatusCode::OK)
}

async fn start_runner_round(
    State(state): State<Arc<AppState>>,
    payload: Result<Json<RunnerRoundStart>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    let start = parse_json(payload)?;
    state.store.upsert_runner_round_start(&start).await?;
    Ok(StatusCode::OK)
}

async fn finish_runner_round(
    State(state): State<Arc<AppState>>,
    path: Result<Path<Uuid>, PathRejection>,
    payload: Result<Json<RunnerRoundFinish>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    let id = parse_path(path)?;
    let finish = parse_json(payload)?;
    if !state.store.finish_runner_round(id, &finish).await? {
        return Err(ApiError::NotFound(format!("runner round {id} not found")));
    }
    Ok(StatusCode::OK)
}

async fn finish_run(
    State(state): State<Arc<AppState>>,
    path: Result<Path<Uuid>, PathRejection>,
    payload: Result<Json<RunFinish>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    let id = parse_path(path)?;
    let finish = parse_json(payload)?;
    if !state.store.finish_run(id, &finish).await? {
        return Err(ApiError::NotFound(format!("run {id} not found")));
    }
    Ok(StatusCode::OK)
}

#[derive(Debug, Deserialize)]
struct RunsQuery {
    exploit: Option<String>,
    status: Option<hagun_core::model::RunStatus>,
    team: Option<String>,
    service: Option<String>,
    runner_id: Option<String>,
    target_host: Option<String>,
    since: Option<chrono::DateTime<chrono::Utc>>,
    until: Option<chrono::DateTime<chrono::Utc>>,
    limit: Option<i64>,
    offset: Option<i64>,
}

async fn list_runs(
    State(state): State<Arc<AppState>>,
    query: Result<Query<RunsQuery>, QueryRejection>,
) -> Result<Json<Value>, ApiError> {
    let query = parse_query(query)?;
    let (limit, offset) = pagination(query.limit, query.offset)?;
    let filter = RunFilter {
        exploit: query.exploit.as_deref(),
        status: query.status,
        team: query.team.as_deref(),
        service: query.service.as_deref(),
        runner_id: query.runner_id.as_deref(),
        target_host: query.target_host.as_deref(),
        since: query.since,
        until: query.until,
    };
    let runs = state.store.list_runs(filter.clone(), limit, offset).await?;
    let total = state.store.count_runs(filter).await?;
    Ok(Json(json!(ListResponse {
        items: runs,
        total,
        limit,
        offset
    })))
}

async fn get_run(
    State(state): State<Arc<AppState>>,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<Json<Value>, ApiError> {
    let id = parse_path(path)?;
    let run = state
        .store
        .get_run(id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("run {id} not found")))?;
    Ok(Json(json!(run)))
}

#[derive(Debug, Deserialize)]
struct FlagsQuery {
    run_id: Option<Uuid>,
    status: Option<FlagStatus>,
    pending: Option<bool>,
    exploit: Option<String>,
    team: Option<String>,
    service: Option<String>,
    runner_id: Option<String>,
    since: Option<chrono::DateTime<chrono::Utc>>,
    until: Option<chrono::DateTime<chrono::Utc>>,
    limit: Option<i64>,
    offset: Option<i64>,
}

async fn list_flags(
    State(state): State<Arc<AppState>>,
    query: Result<Query<FlagsQuery>, QueryRejection>,
) -> Result<Json<Value>, ApiError> {
    let query = parse_query(query)?;
    let (limit, offset) = pagination(query.limit, query.offset)?;
    if query.status.is_some() && query.pending.is_some() {
        return Err(ApiError::BadRequest(
            "status and pending cannot be used together".to_owned(),
        ));
    }
    let filter = FlagFilter {
        run_id: query.run_id,
        status: query.status,
        pending: query.pending.unwrap_or(false),
        exploit: query.exploit.as_deref(),
        team: query.team.as_deref(),
        service: query.service.as_deref(),
        runner_id: query.runner_id.as_deref(),
        since: query.since,
        until: query.until,
    };
    let flags = state
        .store
        .list_flags(filter.clone(), limit, offset)
        .await?;
    let total = state.store.count_flags(filter).await?;
    Ok(Json(json!(ListResponse {
        items: flags,
        total,
        limit,
        offset
    })))
}

async fn get_flag(
    State(state): State<Arc<AppState>>,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<Json<Value>, ApiError> {
    let id = parse_path(path)?;
    let flag = state
        .store
        .get_flag(id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("flag {id} not found")))?;
    Ok(Json(json!(flag)))
}

async fn retry_flag(
    State(state): State<Arc<AppState>>,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<Json<Value>, ApiError> {
    let id = parse_path(path)?;
    let lifetime = state.config.read().await.config.game.flag_lifetime_secs as i64;
    match state.store.retry_flag(id, lifetime).await? {
        RetryFlagOutcome::NotFound => Err(ApiError::NotFound(format!("flag {id} not found"))),
        RetryFlagOutcome::NotRetryable(flag) => Err(ApiError::Conflict(format!(
            "flag {id} cannot be retried from status {}",
            flag.status.as_str()
        ))),
        RetryFlagOutcome::Retried(flag) => Ok(Json(json!(flag))),
    }
}

async fn scoreboard_snapshots(
    State(state): State<Arc<AppState>>,
    query: Result<Query<RunsQuery>, QueryRejection>,
) -> Result<Json<Value>, ApiError> {
    let query = parse_query(query)?;
    let (limit, offset) = pagination(query.limit, query.offset)?;
    let snapshots = state.store.list_scoreboard(limit, offset).await?;
    let total = state.store.count_scoreboard().await?;
    Ok(Json(json!(ListResponse {
        items: snapshots,
        total,
        limit,
        offset
    })))
}

async fn scoreboard_latest(State(state): State<Arc<AppState>>) -> Result<Json<Value>, ApiError> {
    let snapshot = state
        .store
        .latest_scoreboard()
        .await?
        .ok_or_else(|| ApiError::NotFound("no scoreboard snapshots available".to_owned()))?;
    Ok(Json(json!(snapshot)))
}

#[derive(Debug, Deserialize)]
struct DiffQuery {
    team: Option<String>,
    service: Option<String>,
    from_snapshot_id: Option<i64>,
    to_snapshot_id: Option<i64>,
    from_round: Option<i64>,
    to_round: Option<i64>,
}

async fn scoreboard_diff(
    State(state): State<Arc<AppState>>,
    query: Result<Query<DiffQuery>, QueryRejection>,
) -> Result<Json<ScoreboardDiff>, ApiError> {
    let query = parse_query(query)?;
    let ids = (query.from_snapshot_id, query.to_snapshot_id);
    let rounds = (query.from_round, query.to_round);
    let snapshots = match (ids, rounds) {
        ((None, None), (None, None)) => state.store.latest_scoreboard_pair().await?,
        ((Some(previous), Some(current)), (None, None)) => {
            let previous = state.store.scoreboard_by_id(previous).await?;
            let current = state.store.scoreboard_by_id(current).await?;
            match (previous, current) {
                (Some(previous), Some(current)) => vec![current, previous],
                _ => Vec::new(),
            }
        }
        ((None, None), (Some(previous), Some(current))) => {
            let previous = state.store.scoreboard_by_round(previous).await?;
            let current = state.store.scoreboard_by_round(current).await?;
            match (previous, current) {
                (Some(previous), Some(current)) => vec![current, previous],
                _ => Vec::new(),
            }
        }
        _ => {
            return Err(ApiError::BadRequest(
                "select exactly one complete pair: snapshot IDs or game rounds".to_owned(),
            ));
        }
    };
    if snapshots.len() != 2 {
        return Err(ApiError::NotFound(
            "at least two scoreboard snapshots are required".to_owned(),
        ));
    }
    let mut diff = diff_snapshots(&snapshots[1], &snapshots[0]);
    if let Some(team) = query.team {
        diff.teams.retain(|name, _| name == &team);
    }
    if let Some(service) = query.service {
        for team in diff.teams.values_mut() {
            team.services.retain(|name, _| name == &service);
        }
        diff.teams.retain(|_, team| !team.services.is_empty());
    }
    Ok(Json(diff))
}

async fn stats_overview(
    State(state): State<Arc<AppState>>,
    query: Result<Query<StatsQuery>, QueryRejection>,
) -> Result<Json<Value>, ApiError> {
    let mut query = parse_query(query)?;
    let current = state.config.read().await;
    query.revision = current.revision;
    Ok(Json(json!(
        crate::stats::overview(&state.store, &current.config, query).await?
    )))
}

async fn stats_exploits(
    State(state): State<Arc<AppState>>,
    query: Result<Query<StatsQuery>, QueryRejection>,
) -> Result<Json<Value>, ApiError> {
    let mut query = parse_query(query)?;
    let current = state.config.read().await;
    query.revision = current.revision;
    Ok(Json(json!(
        crate::stats::exploits(&state.store, &current.config, query).await?
    )))
}

async fn stats_services(
    State(state): State<Arc<AppState>>,
    query: Result<Query<StatsQuery>, QueryRejection>,
) -> Result<Json<Value>, ApiError> {
    let mut query = parse_query(query)?;
    let current = state.config.read().await;
    query.revision = current.revision;
    Ok(Json(json!(
        crate::stats::services(&state.store, &current.config, query).await?
    )))
}

async fn stats_targets(
    State(state): State<Arc<AppState>>,
    query: Result<Query<StatsQuery>, QueryRejection>,
) -> Result<Json<Value>, ApiError> {
    let mut query = parse_query(query)?;
    let current = state.config.read().await;
    query.revision = current.revision;
    Ok(Json(json!(
        crate::stats::targets(&state.store, &current.config, query).await?
    )))
}

async fn stats_attacks(
    State(state): State<Arc<AppState>>,
    query: Result<Query<StatsQuery>, QueryRejection>,
) -> Result<Json<Value>, ApiError> {
    let mut query = parse_query(query)?;
    let current = state.config.read().await;
    query.revision = current.revision;
    Ok(Json(json!(
        crate::stats::attacks(&state.store, &current.config, query).await?
    )))
}

async fn export_ndjson(State(state): State<Arc<AppState>>) -> Result<Response, ApiError> {
    Ok(crate::export::export(state.store.clone()).await?)
}

async fn traffic_search(
    State(state): State<Arc<AppState>>,
    payload: Result<Json<Value>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let query = parse_json(payload)?;
    let client = tulip_client(&state).await?;
    Ok(Json(client.search(query).await?))
}

async fn traffic_flow(
    State(state): State<Arc<AppState>>,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<Json<Value>, ApiError> {
    let id = parse_path(path)?;
    let client = tulip_client(&state).await?;
    let flow = client.flow(id).await?;
    if flow.is_null() {
        return Err(ApiError::NotFound(format!("Tulip flow {id} not found")));
    }
    Ok(Json(flow))
}

#[derive(Debug, Deserialize)]
struct ReplayQuery {
    kind: Option<String>,
}

async fn traffic_replay(
    State(state): State<Arc<AppState>>,
    path: Result<Path<Uuid>, PathRejection>,
    query: Result<Query<ReplayQuery>, QueryRejection>,
) -> Result<String, ApiError> {
    let id = parse_path(path)?;
    let query = parse_query(query)?;
    let kind = match query.kind.as_deref().unwrap_or("python") {
        "python" => ReplayKind::Python,
        "pwn" => ReplayKind::Pwn,
        _ => {
            return Err(ApiError::BadRequest(
                "replay kind must be python or pwn".to_owned(),
            ));
        }
    };
    let client = tulip_client(&state).await?;
    client.replay(id, kind).await
}

async fn star_flow(
    State(state): State<Arc<AppState>>,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<StatusCode, ApiError> {
    let id = parse_path(path)?;
    tulip_client(&state).await?.star(id, true).await?;
    Ok(StatusCode::OK)
}

async fn unstar_flow(
    State(state): State<Arc<AppState>>,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<StatusCode, ApiError> {
    let id = parse_path(path)?;
    tulip_client(&state).await?.star(id, false).await?;
    Ok(StatusCode::OK)
}

async fn transaction_replay(
    State(state): State<Arc<AppState>>,
    path: Result<Path<(Uuid, usize)>, PathRejection>,
) -> Result<String, ApiError> {
    let (id, index) = parse_path(path)?;
    tulip_client(&state)
        .await?
        .transaction_replay(id, index)
        .await
}

async fn tulip_client(state: &Arc<AppState>) -> Result<TulipClient, ApiError> {
    let config = state.config.read().await.config.tulip.clone();
    if config.api_url.is_none() {
        return Err(ApiError::BadRequest(
            "tulip.api_url is not configured".to_owned(),
        ));
    }
    TulipClient::from_config(&config).map_err(ApiError::from)
}

fn spawn_config_watcher(
    state: Arc<AppState>,
    path: PathBuf,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut previous = tokio::fs::metadata(&path)
            .await
            .ok()
            .and_then(|value| Some((value.modified().ok()?, value.len())));
        let mut interval = interval(Duration::from_secs(2));
        loop {
            tokio::select! {
                _ = interval.tick() => {}
                _ = shutdown.changed() => break,
            }
            let metadata = tokio::fs::metadata(&path)
                .await
                .ok()
                .and_then(|value| Some((value.modified().ok()?, value.len())));
            if metadata == previous {
                continue;
            }
            previous = metadata;
            match Config::load(&path).await {
                Ok(config) => reload_config(&state, config).await,
                Err(error) => state.config.write().await.error = Some(error.to_string()),
            }
        }
    })
}

async fn reload_config(state: &Arc<AppState>, config: Config) {
    let previous_listen = state.config.read().await.config.server.listen.clone();
    if config.server.listen != previous_listen {
        let error = format!(
            "server.listen cannot be hot reloaded from {previous_listen} to {}; restart required; previous revision retained",
            config.server.listen
        );
        state.config.write().await.error = Some(error);
        return;
    }
    if let Err(error) = config.api_token() {
        let error = format!("configuration reload rejected: {error}");
        state.config.write().await.error = Some(error);
        return;
    }
    match build_driver(&config).await {
        Ok(driver) => {
            let mut current = state.config.write().await;
            current.revision += 1;
            current.config = Arc::new(config);
            current.driver = driver;
            current.error = None;
        }
        Err(error) => state.config.write().await.error = Some(error.to_string()),
    }
}

fn spawn_submitter(
    state: Arc<AppState>,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = interval(Duration::from_millis(500));
        let mut last_recovery = None;
        loop {
            tokio::select! {
                _ = interval.tick() => {}
                _ = shutdown.changed() => break,
            }
            if *shutdown.borrow() {
                break;
            }
            let recover = last_recovery
                .is_none_or(|last: tokio::time::Instant| last.elapsed() >= Duration::from_secs(30));
            if recover {
                if let Err(error) = state.store.recover_expired_submissions().await {
                    state.health.error("submitter", &error.to_string());
                    tracing::error!(%error, "failed to recover expired submissions");
                }
                last_recovery = Some(tokio::time::Instant::now());
            }
            let (batch_size, driver) = {
                let config = state.config.read().await;
                (
                    config.config.runner.submit_batch_size.clamp(1, 100),
                    config.driver.clone(),
                )
            };
            let flags = match state.store.claim_due_flags((batch_size * 2) as i64).await {
                Ok(flags) => flags,
                Err(error) => {
                    state.health.error("submitter", &error.to_string());
                    tracing::error!(%error, "failed to claim flags");
                    continue;
                }
            };
            state.health.success("submitter");
            if flags.is_empty() {
                continue;
            }
            submit_claimed_flags(&state, driver, &flags, batch_size).await;
        }
    })
}

async fn submit_claimed_flags(
    state: &Arc<AppState>,
    driver: Arc<dyn Checksystem>,
    flags: &[hagun_core::model::FlagRecord],
    batch_size: usize,
) {
    let batch_size = batch_size.clamp(1, 100);
    let batches = (0..flags.len()).step_by(batch_size).map(|start| {
        let batch = flags[start..(start + batch_size).min(flags.len())].to_vec();
        let driver = driver.clone();
        async move { submit_batch(state, driver, &batch).await }
    });
    let mut submissions = stream::iter(batches).buffer_unordered(2);
    while submissions.next().await.is_some() {}
}

async fn submit_batch(
    state: &Arc<AppState>,
    driver: Arc<dyn Checksystem>,
    flags: &[hagun_core::model::FlagRecord],
) {
    let game_round = match state.store.latest_scoreboard().await.ok().flatten() {
        Some(snapshot) => snapshot.game_round,
        None => driver.scoreboard().await.ok().and_then(|(round, _)| round),
    };
    submit_batch_with_round(state, driver, flags, game_round).await;
}

async fn submit_batch_with_round(
    state: &Arc<AppState>,
    driver: Arc<dyn Checksystem>,
    flags: &[hagun_core::model::FlagRecord],
    game_round: Option<i64>,
) {
    let attempt_started_at = chrono::Utc::now();
    let failure = match driver.submit(flags).await {
        Ok(outcomes) if outcomes.len() == flags.len() => {
            for (flag, outcome) in flags.iter().zip(outcomes) {
                if let Err(error) =
                    record_outcome(state, flag, outcome, None, attempt_started_at, game_round).await
                {
                    state.health.error("submitter", &error.to_string());
                    tracing::error!(%error, "failed to record submission");
                }
            }
            return;
        }
        Ok(outcomes) => format!(
            "checksystem returned {} outcomes for {} flags; entire batch will retry",
            outcomes.len(),
            flags.len()
        ),
        Err(error) => error.to_string(),
    };
    state.health.error("submitter", &failure);
    if flags.len() == 1 || !should_split_failure(&failure) {
        record_batch_retry(state, flags, &failure, attempt_started_at, game_round).await;
        return;
    }
    let midpoint = flags.len() / 2;
    Box::pin(submit_batch_with_round(
        state,
        driver.clone(),
        &flags[..midpoint],
        game_round,
    ))
    .await;
    Box::pin(submit_batch_with_round(
        state,
        driver,
        &flags[midpoint..],
        game_round,
    ))
    .await;
}

fn should_split_failure(message: &str) -> bool {
    let normalized = message.to_ascii_lowercase();
    normalized.contains("400 bad request") || normalized.contains("422 unprocessable entity")
}

async fn record_batch_retry(
    state: &Arc<AppState>,
    flags: &[hagun_core::model::FlagRecord],
    error: &str,
    attempt_started_at: chrono::DateTime<chrono::Utc>,
    game_round: Option<i64>,
) {
    for flag in flags {
        if let Err(store_error) = record_outcome(
            state,
            flag,
            SubmissionOutcome::Retry(error.to_owned()),
            Some(error),
            attempt_started_at,
            game_round,
        )
        .await
        {
            state.health.error("submitter", &store_error.to_string());
            tracing::error!(%store_error, "failed to record submission error");
        }
    }
}

async fn record_outcome(
    state: &Arc<AppState>,
    flag: &hagun_core::model::FlagRecord,
    outcome: SubmissionOutcome,
    error: Option<&str>,
    attempt_started_at: chrono::DateTime<chrono::Utc>,
    game_round: Option<i64>,
) -> Result<()> {
    let now = chrono::Utc::now();
    let backoff = (2_i64.pow(flag.attempt_count.min(6) as u32)).min(60);
    let jitter = rand::rng().random_range(0..=1);
    let retry_at = now + chrono::Duration::seconds(backoff + jitter);
    let (status, response, submitted_at) = match outcome {
        SubmissionOutcome::Accepted(response) => (FlagStatus::Accepted, Some(response), Some(now)),
        SubmissionOutcome::Rejected(response) => (FlagStatus::Rejected, Some(response), None),
        SubmissionOutcome::Retry(response) => (FlagStatus::RetryWait, Some(response), None),
    };
    let next_attempt_at = if status == FlagStatus::RetryWait {
        retry_at
    } else {
        now
    };
    let outcome_name = match status {
        FlagStatus::Accepted => "accepted",
        FlagStatus::Rejected => "rejected",
        FlagStatus::RetryWait => "retry_wait",
        _ => "error",
    };
    let (verdict_kind, points_awarded) =
        verdict_metadata(outcome_name, response.as_deref().or(error));
    state
        .store
        .record_submission(
            flag.id,
            SubmissionRecord {
                status,
                next_attempt_at,
                response: response.as_deref(),
                error,
                submitted_at,
                started_at: attempt_started_at,
                verdict_kind: &verdict_kind,
                points_awarded,
                game_round,
            },
        )
        .await?;
    Ok(())
}

type TulipTarget = (Option<String>, Option<u16>);

#[derive(Clone)]
struct TulipCursor {
    position: chrono::DateTime<chrono::Utc>,
    failures: u32,
    retry_at: Option<chrono::DateTime<chrono::Utc>>,
    seen: HashMap<String, String>,
}

impl TulipCursor {
    fn new(now: chrono::DateTime<chrono::Utc>, overlap_secs: u64) -> Self {
        Self {
            position: now - chrono::Duration::seconds(overlap_secs as i64),
            failures: 0,
            retry_at: None,
            seen: HashMap::new(),
        }
    }
}

fn spawn_hackerdom_live(
    state: Arc<AppState>,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if *shutdown.borrow() {
                break;
            }
            let (driver_kind, scoreboard_url) = {
                let config = state.config.read().await;
                (
                    config.config.checksystem.driver,
                    config.config.checksystem.scoreboard_url.clone(),
                )
            };
            if driver_kind == DriverKind::Hackerdom
                && let Some(url) = scoreboard_url
            {
                tokio::select! {
                    result = async {
                        let collector = crate::hackerdom_live::HackerDomLive::new(&url)?;
                        collector
                            .collect_connection(&state.store, &state.health)
                            .await
                    } => {
                        if let Err(error) = result {
                            state.health.error("hackerdom_live", &error.to_string());
                            tracing::warn!(%error, "HackerDom live event collection disconnected");
                        }
                    }
                    _ = shutdown.changed() => break,
                }
            }
            if tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(5)) => false,
                _ = shutdown.changed() => true,
            } {
                break;
            }
        }
    })
}

fn spawn_mctf_live(
    state: Arc<AppState>,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if *shutdown.borrow() {
                break;
            }
            let (driver_kind, scoreboard_url) = {
                let config = state.config.read().await;
                (
                    config.config.checksystem.driver,
                    config.config.checksystem.scoreboard_url.clone(),
                )
            };
            if driver_kind == DriverKind::Mctf
                && let Some(url) = scoreboard_url
            {
                tokio::select! {
                    result = async {
                        let collector = crate::mctf::MctfLive::new(&url)?;
                        collector
                            .collect_connection(&state.store, &state.health)
                            .await
                    } => {
                        if let Err(error) = result {
                            state.health.error("mctf_live", &error.to_string());
                            tracing::warn!(%error, "MCTF live event collection disconnected");
                        }
                    }
                    _ = shutdown.changed() => break,
                }
            }
            if tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(5)) => false,
                _ = shutdown.changed() => true,
            } {
                break;
            }
        }
    })
}

fn spawn_themis_live(
    state: Arc<AppState>,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if *shutdown.borrow() {
                break;
            }
            let (driver_kind, scoreboard_url) = {
                let config = state.config.read().await;
                (
                    config.config.checksystem.driver,
                    config.config.checksystem.scoreboard_url.clone(),
                )
            };
            if driver_kind == DriverKind::Themis
                && let Some(url) = scoreboard_url
            {
                tokio::select! {
                    result = async {
                        let collector = crate::themis_live::ThemisLive::new(&url)?;
                        collector
                            .collect_connection(&state.store, &state.health)
                            .await
                    } => {
                        if let Err(error) = result {
                            state.health.error("themis_internal", &error.to_string());
                            tracing::warn!(%error, "Themis internal event collection disconnected");
                        }
                    }
                    _ = shutdown.changed() => break,
                }
            }
            if tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(5)) => false,
                _ = shutdown.changed() => true,
            } {
                break;
            }
        }
    })
}

fn spawn_tulip_collection(
    state: Arc<AppState>,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut cursors = HashMap::new();
        loop {
            if *shutdown.borrow() {
                break;
            }
            let (tulip, poll_secs, overlap_secs, services) = {
                let config = state.config.read().await;
                (
                    config.config.tulip.clone(),
                    config.config.tulip.poll_secs,
                    config.config.tulip.overlap_secs,
                    config
                        .config
                        .services
                        .iter()
                        .map(|(name, service)| (name.clone(), service.port))
                        .collect::<Vec<_>>(),
                )
            };
            if tulip.api_url.is_some() {
                match TulipClient::from_config(&tulip) {
                    Ok(client) => {
                        let targets = if services.is_empty() {
                            vec![(None, None)]
                        } else {
                            services
                                .into_iter()
                                .map(|(name, port)| (Some(name), Some(port)))
                                .collect::<Vec<_>>()
                        };
                        run_tulip_pass(
                            &state,
                            &client,
                            &mut cursors,
                            &targets,
                            chrono::Utc::now(),
                            poll_secs,
                            overlap_secs,
                        )
                        .await;
                    }
                    Err(error) => {
                        state.health.error("tulip", &error.to_string());
                        tracing::warn!(?error, "invalid Tulip collector configuration");
                    }
                }
            } else {
                cursors.clear();
            }
            if tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(poll_secs)) => false,
                _ = shutdown.changed() => true,
            } {
                break;
            }
        }
    })
}

async fn run_tulip_pass(
    state: &Arc<AppState>,
    client: &TulipClient,
    cursors: &mut HashMap<TulipTarget, TulipCursor>,
    targets: &[TulipTarget],
    now: chrono::DateTime<chrono::Utc>,
    poll_secs: u64,
    overlap_secs: u64,
) {
    cursors.retain(|target, _| targets.contains(target));
    for target in targets {
        cursors
            .entry(target.clone())
            .or_insert_with(|| TulipCursor::new(now, overlap_secs));
    }
    let chunk_secs = overlap_secs.max(60) + 240;
    let pending = targets
        .iter()
        .filter_map(|target| {
            let cursor = cursors.get(target)?.clone();
            if cursor.retry_at.is_some_and(|retry_at| retry_at > now) {
                return None;
            }
            let window_end =
                (cursor.position + chrono::Duration::seconds(chunk_secs as i64)).min(now);
            (window_end > cursor.position).then_some((target.clone(), cursor, window_end))
        })
        .collect::<Vec<_>>();
    let mut completions = stream::iter(pending.into_iter().map(
        |(target, cursor, window_end)| async move {
            let result = crate::flow_collector::collect_window(
                &state.store,
                client,
                target.0.as_deref(),
                target.1,
                cursor.position,
                window_end,
                &cursor.seen,
            )
            .await;
            (target, cursor, window_end, result)
        },
    ))
    .buffer_unordered(4);
    while let Some((target, mut cursor, window_end, result)) = completions.next().await {
        match result {
            Ok(seen) => {
                cursor.seen = seen;
                cursor.position = window_end - chrono::Duration::seconds(overlap_secs as i64);
                cursor.failures = 0;
                cursor.retry_at = None;
                state.health.success("tulip");
            }
            Err(error) => {
                cursor.failures = cursor.failures.saturating_add(1);
                let retry_delay = tulip_retry_delay(poll_secs, cursor.failures);
                cursor.retry_at = Some(now + retry_delay);
                state.health.error("tulip", &error.to_string());
                tracing::warn!(%error, service = ?target.0, "Tulip flow collection failed");
            }
        }
        cursors.insert(target, cursor);
    }
}

fn tulip_retry_delay(poll_secs: u64, failures: u32) -> chrono::Duration {
    let multiplier = 1_u64 << failures.saturating_sub(1).min(3);
    chrono::Duration::seconds(poll_secs.saturating_mul(multiplier).clamp(1, 30) as i64)
}

fn spawn_forcad_live(
    state: Arc<AppState>,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if *shutdown.borrow() {
                break;
            }
            let (driver_kind, scoreboard_url) = {
                let config = state.config.read().await;
                (
                    config.config.checksystem.driver,
                    config.config.checksystem.scoreboard_url.clone(),
                )
            };
            if driver_kind == DriverKind::Forcad
                && let Some(url) = scoreboard_url
            {
                tokio::select! {
                    result = crate::live::collect_connection(state.store.clone(), &url, &state.health) => {
                        if let Err(error) = result {
                            state.health.error("live", &error.to_string());
                            tracing::warn!(%error, "ForcAD live event collection disconnected");
                        }
                    }
                    _ = shutdown.changed() => break,
                }
            }
            if tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(5)) => false,
                _ = shutdown.changed() => true,
            } {
                break;
            }
        }
    })
}

fn spawn_skipper_live(
    state: Arc<AppState>,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut failures = 0_u32;
        loop {
            if *shutdown.borrow() {
                break;
            }
            let (driver_kind, scoreboard_url) = {
                let config = state.config.read().await;
                (
                    config.config.checksystem.driver,
                    config.config.checksystem.scoreboard_url.clone(),
                )
            };
            if driver_kind == DriverKind::Skipper
                && let Some(url) = scoreboard_url
            {
                let result = async {
                    let latest_round = state
                        .store
                        .latest_scoreboard()
                        .await?
                        .and_then(|snapshot| snapshot.game_round);
                    let since_round = latest_round
                        .map(|round| round.saturating_sub(1).max(0))
                        .unwrap_or(0);
                    let collector = crate::skipper_live::SkipperLive::new(&url)?;
                    collector.collect_once(&state.store, since_round).await
                }
                .await;
                match result {
                    Ok(_) => {
                        failures = 0;
                        state.health.success("skipper_live");
                    }
                    Err(error) => {
                        failures = failures.saturating_add(1);
                        state.health.error("skipper_live", &error.to_string());
                        tracing::warn!(%error, "Skipper public attack collection failed");
                    }
                }
            }
            if tokio::select! {
                _ = tokio::time::sleep(collector_retry_delay(5, failures)) => false,
                _ = shutdown.changed() => true,
            } {
                break;
            }
        }
    })
}

fn collector_retry_delay(poll_secs: u64, failures: u32) -> Duration {
    Duration::from_secs(
        poll_secs
            .saturating_mul(failures.clamp(1, 10) as u64)
            .min(60),
    )
}

fn spawn_scoreboard(
    state: Arc<AppState>,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut failures = 0_u32;
        loop {
            if *shutdown.borrow() {
                break;
            }
            let (poll_secs, driver, driver_kind) = {
                let current = state.config.read().await;
                (
                    current.config.scoreboard.poll_secs,
                    current.driver.clone(),
                    current.config.checksystem.driver,
                )
            };
            if driver_kind == DriverKind::Cookiefarm {
                let result = async {
                    let samples = driver.collect_metrics().await?;
                    state
                        .store
                        .record_metric_samples(chrono::Utc::now(), &samples)
                        .await
                }
                .await;
                match result {
                    Ok(()) => {
                        failures = 0;
                        state.health.success("cookiefarm_metrics");
                    }
                    Err(error) => {
                        failures = failures.saturating_add(1);
                        state.health.error("cookiefarm_metrics", &error.to_string());
                        tracing::warn!(%error, "CookieFarm metrics polling failed");
                    }
                }
                if tokio::select! {
                    _ = tokio::time::sleep(collector_retry_delay(poll_secs, failures)) => false,
                    _ = shutdown.changed() => true,
                } {
                    break;
                }
                continue;
            }
            match driver.collect().await {
                Ok(collection) => {
                    failures = 0;
                    match state
                        .store
                        .record_collection(chrono::Utc::now(), &collection)
                        .await
                    {
                        Ok(_) => {
                            driver.collection_stored(&collection).await;
                            state.health.success("scoreboard");
                        }
                        Err(error) => {
                            state.health.error("scoreboard", &error.to_string());
                            tracing::error!(%error, "failed to store checksystem collection");
                        }
                    }
                }
                Err(error) => {
                    failures = failures.saturating_add(1);
                    state.health.error("scoreboard", &error.to_string());
                    tracing::warn!(%error, "scoreboard polling failed");
                }
            }
            if tokio::select! {
                _ = tokio::time::sleep(collector_retry_delay(poll_secs, failures)) => false,
                _ = shutdown.changed() => true,
            } {
                break;
            }
        }
    })
}

fn spawn_storage_maintenance(
    state: Arc<AppState>,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut last_cleanup = None;
        loop {
            if tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(30)) => false,
                _ = shutdown.changed() => true,
            } {
                break;
            }
            let (retention, cleanup_interval, runner_timeout, grace) = {
                let config = state.config.read().await;
                (
                    config.config.storage.analytics_retention_secs,
                    config.config.storage.cleanup_interval_secs,
                    config.config.runner.timeout_secs,
                    config.config.storage.run_reaper_grace_secs,
                )
            };
            if let Err(error) = state.store.reap_stale_runs(runner_timeout, grace).await {
                tracing::error!(%error, "failed to reap stale runs");
            }
            let cleanup_due = last_cleanup.is_none_or(|last: tokio::time::Instant| {
                last.elapsed() >= Duration::from_secs(cleanup_interval)
            });
            if cleanup_due {
                match state.store.cleanup_analytics(retention).await {
                    Ok(deleted) => {
                        if deleted > 0 {
                            tracing::info!(deleted, "deleted expired analytics records");
                        }
                        last_cleanup = Some(tokio::time::Instant::now());
                    }
                    Err(error) => tracing::error!(%error, "failed to clean analytics records"),
                }
            }
        }
    })
}
