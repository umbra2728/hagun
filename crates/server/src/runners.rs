use std::collections::HashMap;

use anyhow::Result;
use chrono::{DateTime, Utc};
use hagun_core::model::ListResponse;
use serde::Serialize;
use sqlx::Row;
use uuid::Uuid;

use crate::store::Store;

#[derive(Debug, Serialize)]
pub struct RunnerSample {
    pub game_round: i64,
    pub accepted: i64,
    pub flags: i64,
    pub errors: i64,
    pub points: f64,
}

#[derive(Debug, Serialize)]
pub struct RunnerStatus {
    pub runner_id: String,
    pub host: String,
    pub exploit: String,
    pub exploit_hash: Option<String>,
    pub seen_at: DateTime<Utc>,
    pub received_at: DateTime<Utc>,
    pub age_secs: i64,
    pub state: &'static str,
    pub current_runner_round_id: Option<Uuid>,
    pub spool_pending: i64,
    pub runs: i64,
    pub targets: i64,
    pub flags: i64,
    pub accepted: i64,
    pub errors: i64,
    pub points: f64,
    pub last_run: Option<DateTime<Utc>>,
    pub samples: Vec<RunnerSample>,
}

#[derive(sqlx::FromRow)]
struct HeartbeatRow {
    runner_id: String,
    host: String,
    #[sqlx(rename = "state")]
    heartbeat_state: String,
    exploit: String,
    exploit_hash: Option<String>,
    seen_at: DateTime<Utc>,
    received_at: DateTime<Utc>,
    current_runner_round_id: Option<Uuid>,
    spool_pending: i64,
}

#[derive(Default)]
struct Aggregate {
    runs: i64,
    targets: i64,
    flags: i64,
    accepted: i64,
    errors: i64,
    points: f64,
    last_run: Option<DateTime<Utc>>,
}

#[derive(sqlx::FromRow)]
struct AggregateRow {
    runner_id: String,
    exploit: String,
    runs: i64,
    targets: i64,
    flags: i64,
    accepted: i64,
    errors: i64,
    points: f64,
    last_run: Option<DateTime<Utc>>,
}

#[derive(sqlx::FromRow)]
struct SampleRow {
    runner_id: String,
    exploit: String,
    game_round: i64,
    accepted: i64,
    flags: i64,
    errors: i64,
    points: f64,
}

pub async fn list(
    store: &Store,
    rounds: i64,
    limit: i64,
    offset: i64,
    now: DateTime<Utc>,
) -> Result<ListResponse<RunnerStatus>> {
    let summary = sqlx::query(
        "SELECT COUNT(*) AS total,
         COALESCE(
             (SELECT MAX(game_round) FROM scoreboard_snapshots),
             (SELECT MAX(game_round) FROM runs),
             (SELECT MAX(game_round) FROM submission_attempts)
         ) AS latest_round
         FROM runner_heartbeats",
    )
    .fetch_one(&store.pool)
    .await?;
    let total = summary.try_get::<i64, _>("total")?;
    let latest_round = summary.try_get::<Option<i64>, _>("latest_round")?;
    let heartbeats = sqlx::query_as::<_, HeartbeatRow>(
        "SELECT runner_id, host, state, exploit, exploit_hash, seen_at, received_at,
         current_runner_round_id, spool_pending
         FROM runner_heartbeats
         ORDER BY received_at DESC, runner_id, exploit LIMIT ? OFFSET ?",
    )
    .bind(limit)
    .bind(offset)
    .fetch_all(&store.pool)
    .await?;
    if heartbeats.is_empty() {
        return Ok(ListResponse {
            items: Vec::new(),
            total,
            limit,
            offset,
        });
    }
    let mut aggregates = HashMap::new();
    let mut samples: HashMap<(String, String), Vec<RunnerSample>> = HashMap::new();
    if let Some(latest_round) = latest_round {
        let from_round = latest_round.saturating_sub(rounds.saturating_sub(1));
        let aggregate_rows = sqlx::query_as::<_, AggregateRow>(
            "SELECT runner_id, exploit,
             COALESCE(SUM(runs), 0) AS runs,
             COALESCE(SUM(targets), 0) AS targets,
             COALESCE(SUM(flags), 0) AS flags,
             COALESCE(SUM(accepted), 0) AS accepted,
             COALESCE(SUM(errors), 0) AS errors,
             COALESCE(SUM(points), 0.0) AS points,
             MAX(last_run) AS last_run
             FROM (
                 SELECT runner_id, exploit, COUNT(*) AS runs,
                 COUNT(DISTINCT target_host) AS targets,
                 COALESCE(SUM(flag_count), 0) AS flags,
                 0 AS accepted,
                 COALESCE(SUM(status IN ('error', 'timeout')), 0) AS errors,
                 0.0 AS points, MAX(started_at) AS last_run
                 FROM runs WHERE game_round BETWEEN ? AND ?
                 GROUP BY runner_id, exploit
                 UNION ALL
                 SELECT f.runner_id, f.exploit, 0 AS runs, 0 AS targets, 0 AS flags,
                 COALESCE(SUM(a.verdict_kind = 'accepted_new'), 0) AS accepted,
                 0 AS errors, COALESCE(SUM(a.points_awarded), 0.0) AS points,
                 NULL AS last_run
                 FROM submission_attempts a
                 JOIN flags f ON a.flag_id = f.id
                 WHERE a.game_round BETWEEN ? AND ?
                 GROUP BY f.runner_id, f.exploit
             )
             GROUP BY runner_id, exploit",
        )
        .bind(from_round)
        .bind(latest_round)
        .bind(from_round)
        .bind(latest_round)
        .fetch_all(&store.pool)
        .await?;
        for row in aggregate_rows {
            aggregates.insert(
                (row.runner_id, row.exploit),
                Aggregate {
                    runs: row.runs,
                    targets: row.targets,
                    flags: row.flags,
                    accepted: row.accepted,
                    errors: row.errors,
                    points: row.points,
                    last_run: row.last_run,
                },
            );
        }
        let sample_rows = sqlx::query_as::<_, SampleRow>(
            "SELECT runner_id, exploit, game_round,
             COALESCE(SUM(accepted), 0) AS accepted,
             COALESCE(SUM(flags), 0) AS flags,
             COALESCE(SUM(errors), 0) AS errors,
             COALESCE(SUM(points), 0.0) AS points
             FROM (
                 SELECT f.runner_id, f.exploit, a.game_round,
                 COALESCE(SUM(a.verdict_kind = 'accepted_new'), 0) AS accepted,
                 0 AS flags, 0 AS errors,
                 COALESCE(SUM(a.points_awarded), 0.0) AS points
                 FROM submission_attempts a
                 JOIN flags f ON a.flag_id = f.id
                 WHERE a.game_round BETWEEN ? AND ?
                 GROUP BY f.runner_id, f.exploit, a.game_round
                 UNION ALL
                 SELECT runner_id, exploit, game_round, 0 AS accepted,
                 COALESCE(SUM(flag_count), 0) AS flags,
                 COALESCE(SUM(status IN ('error', 'timeout')), 0) AS errors,
                 0.0 AS points
                 FROM runs WHERE game_round BETWEEN ? AND ?
                 GROUP BY runner_id, exploit, game_round
             )
             GROUP BY runner_id, exploit, game_round
             ORDER BY game_round",
        )
        .bind(from_round)
        .bind(latest_round)
        .bind(from_round)
        .bind(latest_round)
        .fetch_all(&store.pool)
        .await?;
        for row in sample_rows {
            samples
                .entry((row.runner_id, row.exploit))
                .or_default()
                .push(RunnerSample {
                    game_round: row.game_round,
                    accepted: row.accepted,
                    flags: row.flags,
                    errors: row.errors,
                    points: row.points,
                });
        }
    }
    let items = heartbeats
        .into_iter()
        .map(|row| {
            let key = (row.runner_id.clone(), row.exploit.clone());
            let aggregate = aggregates.remove(&key).unwrap_or_default();
            let (age_secs, state) = liveness(now, row.received_at, &row.heartbeat_state);
            RunnerStatus {
                runner_id: row.runner_id,
                host: row.host,
                exploit: row.exploit,
                exploit_hash: row.exploit_hash,
                seen_at: row.seen_at,
                received_at: row.received_at,
                age_secs,
                state,
                current_runner_round_id: row.current_runner_round_id,
                spool_pending: row.spool_pending,
                runs: aggregate.runs,
                targets: aggregate.targets,
                flags: aggregate.flags,
                accepted: aggregate.accepted,
                errors: aggregate.errors,
                points: aggregate.points,
                last_run: aggregate.last_run,
                samples: samples.remove(&key).unwrap_or_default(),
            }
        })
        .collect();
    Ok(ListResponse {
        items,
        total,
        limit,
        offset,
    })
}

fn liveness(
    now: DateTime<Utc>,
    received_at: DateTime<Utc>,
    heartbeat_state: &str,
) -> (i64, &'static str) {
    let age_secs = (now - received_at).num_seconds().max(0);
    let state = if age_secs <= 15 {
        match heartbeat_state {
            "pausing" => "pausing",
            "paused" => "paused",
            _ => "live",
        }
    } else if age_secs <= 45 {
        "stale"
    } else {
        "offline"
    };
    (age_secs, state)
}
