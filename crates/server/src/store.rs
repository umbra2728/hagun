use std::{path::Path, str::FromStr, time::Duration};

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use sqlx::{
    QueryBuilder, Row, Sqlite, SqlitePool,
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
    types::Json,
};
use uuid::Uuid;

use crate::checksystem::verdict_metadata;
use hagun_core::model::{
    ChecksystemCollection, FlagIngest, FlagRecord, FlagStatus, NormalizedScoreboard, RunFinish,
    RunRecord, RunStart, RunStatus, RunnerRoundFinish, RunnerRoundStart, ScoreboardSnapshot,
};

#[derive(Clone, Default)]
pub struct RunFilter<'a> {
    pub exploit: Option<&'a str>,
    pub status: Option<RunStatus>,
    pub team: Option<&'a str>,
    pub service: Option<&'a str>,
    pub runner_id: Option<&'a str>,
    pub target_host: Option<&'a str>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
}

#[derive(Clone, Default)]
pub struct FlagFilter<'a> {
    pub run_id: Option<Uuid>,
    pub status: Option<FlagStatus>,
    pub pending: bool,
    pub exploit: Option<&'a str>,
    pub team: Option<&'a str>,
    pub service: Option<&'a str>,
    pub runner_id: Option<&'a str>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
}

pub struct SubmissionRecord<'a> {
    pub status: FlagStatus,
    pub next_attempt_at: DateTime<Utc>,
    pub response: Option<&'a str>,
    pub error: Option<&'a str>,
    pub submitted_at: Option<DateTime<Utc>>,
    pub started_at: DateTime<Utc>,
    pub verdict_kind: &'a str,
    pub points_awarded: Option<f64>,
    pub game_round: Option<i64>,
}

fn default_runner_host() -> String {
    "unknown".to_owned()
}

fn default_runner_state() -> String {
    "running".to_owned()
}

#[derive(Clone, Debug, Deserialize)]
pub struct RunnerHeartbeat {
    pub runner_id: String,
    #[serde(default = "default_runner_host")]
    pub host: String,
    #[serde(default = "default_runner_state")]
    pub state: String,
    pub exploit: String,
    pub exploit_hash: Option<String>,
    pub seen_at: DateTime<Utc>,
    pub current_runner_round_id: Option<Uuid>,
    pub spool_pending: i64,
}

pub enum RetryFlagOutcome {
    NotFound,
    NotRetryable(FlagRecord),
    Retried(FlagRecord),
}

pub struct StolenFlagEvent<'a> {
    pub source: &'a str,
    pub game_round: Option<i64>,
    pub attacker_id: &'a str,
    pub victim_id: &'a str,
    pub task_id: &'a str,
    pub attacker_delta: Option<f64>,
    pub payload: &'a serde_json::Value,
}

#[derive(Clone)]
pub struct Store {
    pub(crate) pool: SqlitePool,
}

async fn backfill_submission_attempts(pool: &SqlitePool) -> Result<()> {
    let rows = sqlx::query(
        "SELECT id, outcome, response FROM submission_attempts WHERE verdict_kind IS NULL",
    )
    .fetch_all(pool)
    .await?;
    for row in rows {
        let outcome = row.try_get::<String, _>("outcome")?;
        let response = row.try_get::<Option<String>, _>("response")?;
        let (verdict_kind, points) = verdict_metadata(&outcome, response.as_deref());
        sqlx::query(
            "UPDATE submission_attempts SET verdict_kind = ?, points_awarded = ? WHERE id = ?",
        )
        .bind(verdict_kind)
        .bind(points)
        .bind(row.try_get::<i64, _>("id")?)
        .execute(pool)
        .await?;
    }
    Ok(())
}

impl Store {
    pub async fn connect(data_dir: &Path) -> Result<Self> {
        tokio::fs::create_dir_all(data_dir).await?;
        let path = data_dir.join("hagun.sqlite3");
        let options = SqliteConnectOptions::from_str(&format!("sqlite://{}", path.display()))?
            .create_if_missing(true)
            .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
            .busy_timeout(Duration::from_secs(5))
            .foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(8)
            .connect_with(options)
            .await?;
        sqlx::migrate!().run(&pool).await?;
        backfill_submission_attempts(&pool).await?;
        Ok(Self { pool })
    }

    pub async fn upsert_run_start(&self, start: &RunStart) -> Result<()> {
        let received_at = Utc::now();
        sqlx::query(
            "INSERT INTO runs (id, runner_id, runner_round_id, game_round, config_revision, exploit, exploit_hash, service, target_host, target_team, command, started_at, received_at, status)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'running')
             ON CONFLICT(id) DO UPDATE SET runner_id = excluded.runner_id,
             runner_round_id = excluded.runner_round_id, game_round = excluded.game_round,
             config_revision = excluded.config_revision,
             exploit = excluded.exploit, exploit_hash = excluded.exploit_hash, service = excluded.service,
             target_host = excluded.target_host, target_team = excluded.target_team,
             command = excluded.command, started_at = excluded.started_at",
        )
        .bind(start.id)
        .bind(&start.runner_id)
        .bind(start.runner_round_id)
        .bind(start.game_round)
        .bind(start.config_revision.map(|value| value as i64))
        .bind(&start.exploit)
        .bind(&start.exploit_hash)
        .bind(&start.service)
        .bind(&start.target_host)
        .bind(&start.target_team)
        .bind(Json(&start.command))
        .bind(start.started_at)
        .bind(received_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn finish_run(&self, id: Uuid, finish: &RunFinish) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE runs SET finished_at = ?, status = ?, exit_code = ?, flag_count = ?,
             stdout_tail = ?, stderr_tail = ? WHERE id = ?",
        )
        .bind(finish.finished_at)
        .bind(finish.status.as_str())
        .bind(finish.exit_code)
        .bind(finish.flag_count)
        .bind(&finish.stdout_tail)
        .bind(&finish.stderr_tail)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn upsert_runner_round_start(&self, start: &RunnerRoundStart) -> Result<()> {
        sqlx::query(
            "INSERT INTO runner_rounds (id, runner_id, exploit, exploit_hash, game_round, config_revision, interval_secs, timeout_secs, concurrency, target_count, started_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(id) DO UPDATE SET runner_id = excluded.runner_id,
             exploit = excluded.exploit, exploit_hash = excluded.exploit_hash,
             game_round = excluded.game_round, config_revision = excluded.config_revision,
             interval_secs = excluded.interval_secs, timeout_secs = excluded.timeout_secs,
             concurrency = excluded.concurrency, target_count = excluded.target_count,
             started_at = excluded.started_at",
        )
        .bind(start.id)
        .bind(&start.runner_id)
        .bind(&start.exploit)
        .bind(&start.exploit_hash)
        .bind(start.game_round)
        .bind(start.config_revision as i64)
        .bind(start.interval_secs as i64)
        .bind(start.timeout_secs as i64)
        .bind(start.concurrency as i64)
        .bind(start.target_count as i64)
        .bind(start.started_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn finish_runner_round(&self, id: Uuid, finish: &RunnerRoundFinish) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE runner_rounds SET finished_at = ?, completed = ?, error = ?, timeout = ?,
             cancelled = ?, flags = ?, accepted = ?, rejected = ?, duplicates = ?, pending = ?,
             duration_ms = ? WHERE id = ?",
        )
        .bind(finish.finished_at)
        .bind(finish.completed as i64)
        .bind(finish.error as i64)
        .bind(finish.timeout as i64)
        .bind(finish.cancelled as i64)
        .bind(finish.flags)
        .bind(finish.accepted)
        .bind(finish.rejected)
        .bind(finish.duplicates)
        .bind(finish.pending)
        .bind(finish.duration_ms)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn get_run(&self, id: Uuid) -> Result<Option<RunRecord>> {
        let row = sqlx::query_as::<_, RunRow>("SELECT * FROM runs WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        row.map(RunRecord::try_from)
            .transpose()
            .map_err(anyhow::Error::msg)
    }

    pub async fn list_runs(
        &self,
        filter: RunFilter<'_>,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<RunRecord>> {
        let mut builder = QueryBuilder::<Sqlite>::new("SELECT * FROM runs WHERE 1 = 1");
        apply_run_filter(&mut builder, &filter);
        builder
            .push(" ORDER BY started_at DESC LIMIT ")
            .push_bind(limit.clamp(1, 1000))
            .push(" OFFSET ")
            .push_bind(offset.max(0));
        builder
            .build_query_as::<RunRow>()
            .fetch_all(&self.pool)
            .await?
            .into_iter()
            .map(RunRecord::try_from)
            .collect::<Result<Vec<_>, _>>()
            .map_err(anyhow::Error::msg)
    }

    pub async fn ingest_flags_batched(
        &self,
        flags: &[FlagIngest],
        lifetime_secs: i64,
        batch_size: usize,
    ) -> Result<Vec<FlagRecord>> {
        let now = Utc::now();
        let mut records = Vec::with_capacity(flags.len());
        for chunk in flags.chunks(batch_size.max(1)) {
            let mut transaction = self.pool.begin().await?;
            for flag in chunk {
                let expires_at = now + chrono::Duration::seconds(lifetime_secs);
                let inserted = sqlx::query(
                    "INSERT INTO flags (id, flag, exploit, team, service, runner_id, run_id,
                 found_at, expires_at, status, next_attempt_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', ?)
                 ON CONFLICT(flag) DO NOTHING",
                )
                .bind(Uuid::new_v4())
                .bind(&flag.flag)
                .bind(&flag.exploit)
                .bind(&flag.team)
                .bind(&flag.service)
                .bind(&flag.runner_id)
                .bind(flag.run_id)
                .bind(flag.found_at)
                .bind(expires_at)
                .bind(now)
                .execute(&mut *transaction)
                .await?
                .rows_affected()
                    == 1;
                let row = sqlx::query_as::<_, FlagRow>("SELECT * FROM flags WHERE flag = ?")
                    .bind(&flag.flag)
                    .fetch_one(&mut *transaction)
                    .await?;
                let mut record = FlagRecord::try_from(row).map_err(anyhow::Error::msg)?;
                record.is_new = inserted;
                if let Some(occurrence_id) = flag.occurrence_id {
                    sqlx::query(
                    "INSERT INTO flag_occurrences (occurrence_id, flag_id, run_id, found_at, received_at, found_game_round, is_new)
                     VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(occurrence_id) DO NOTHING",
                )
                .bind(occurrence_id)
                .bind(record.id)
                .bind(flag.run_id)
                .bind(flag.found_at)
                .bind(now)
                .bind(flag.found_game_round)
                .bind(inserted)
                .execute(&mut *transaction)
                .await?;
                }
                records.push(record);
            }
            transaction.commit().await?;
        }
        Ok(records)
    }

    pub async fn get_flag(&self, id: Uuid) -> Result<Option<FlagRecord>> {
        let row = sqlx::query_as::<_, FlagRow>("SELECT * FROM flags WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        row.map(FlagRecord::try_from)
            .transpose()
            .map_err(anyhow::Error::msg)
    }

    pub async fn retry_flag(&self, id: Uuid, lifetime_secs: i64) -> Result<RetryFlagOutcome> {
        let now = Utc::now();
        let new_expires_at = now + chrono::Duration::seconds(lifetime_secs);
        let mut transaction = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let Some(row) = sqlx::query_as::<_, FlagRow>("SELECT * FROM flags WHERE id = ?")
            .bind(id)
            .fetch_optional(&mut *transaction)
            .await?
        else {
            return Ok(RetryFlagOutcome::NotFound);
        };
        let previous = FlagRecord::try_from(row).map_err(anyhow::Error::msg)?;
        if !matches!(previous.status, FlagStatus::Rejected | FlagStatus::Expired) {
            return Ok(RetryFlagOutcome::NotRetryable(previous));
        }
        sqlx::query(
            "UPDATE flags SET status = 'queued', next_attempt_at = ?, expires_at = ? WHERE id = ? AND status IN ('rejected', 'expired')",
        )
        .bind(now)
        .bind(new_expires_at)
        .bind(id)
        .execute(&mut *transaction)
        .await?;
        sqlx::query(
            "INSERT INTO flag_retry_events (flag_id, requested_at, previous_status, previous_expires_at, new_expires_at) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(now)
        .bind(previous.status.as_str())
        .bind(previous.expires_at)
        .bind(new_expires_at)
        .execute(&mut *transaction)
        .await?;
        let row = sqlx::query_as::<_, FlagRow>("SELECT * FROM flags WHERE id = ?")
            .bind(id)
            .fetch_one(&mut *transaction)
            .await?;
        let record = FlagRecord::try_from(row).map_err(anyhow::Error::msg)?;
        transaction.commit().await?;
        Ok(RetryFlagOutcome::Retried(record))
    }

    pub async fn upsert_runner_heartbeat(&self, heartbeat: &RunnerHeartbeat) -> Result<()> {
        sqlx::query(
            "INSERT INTO runner_heartbeats (runner_id, host, state, exploit, exploit_hash, seen_at, current_runner_round_id, spool_pending, received_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(runner_id, exploit) DO UPDATE SET host = excluded.host, state = excluded.state, exploit_hash = excluded.exploit_hash,
             seen_at = excluded.seen_at, current_runner_round_id = excluded.current_runner_round_id,
             spool_pending = excluded.spool_pending, received_at = excluded.received_at
             WHERE excluded.received_at >= runner_heartbeats.received_at",
        )
        .bind(&heartbeat.runner_id)
        .bind(&heartbeat.host)
        .bind(&heartbeat.state)
        .bind(&heartbeat.exploit)
        .bind(&heartbeat.exploit_hash)
        .bind(heartbeat.seen_at)
        .bind(heartbeat.current_runner_round_id)
        .bind(heartbeat.spool_pending)
        .bind(Utc::now())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn list_flags(
        &self,
        filter: FlagFilter<'_>,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<FlagRecord>> {
        let mut builder = QueryBuilder::<Sqlite>::new("SELECT * FROM flags WHERE 1 = 1");
        apply_flag_filter(&mut builder, &filter);
        builder
            .push(" ORDER BY found_at DESC LIMIT ")
            .push_bind(limit.clamp(1, 1000))
            .push(" OFFSET ")
            .push_bind(offset.max(0));
        builder
            .build_query_as::<FlagRow>()
            .fetch_all(&self.pool)
            .await?
            .into_iter()
            .map(FlagRecord::try_from)
            .collect::<Result<Vec<_>, _>>()
            .map_err(anyhow::Error::msg)
    }

    pub async fn recover_submissions(&self) -> Result<()> {
        sqlx::query(
            "UPDATE flags SET status = 'queued', next_attempt_at = ? WHERE status = 'submitting'",
        )
        .bind(Utc::now())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn recover_expired_submissions(&self) -> Result<()> {
        sqlx::query("UPDATE flags SET status = 'retry_wait' WHERE status = 'submitting' AND next_attempt_at <= ?")
            .bind(Utc::now())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn claim_due_flags(&self, limit: i64) -> Result<Vec<FlagRecord>> {
        let now = Utc::now();
        let has_work = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM flags
             WHERE status IN ('queued', 'retry_wait', 'submitting')
             AND (next_attempt_at <= ? OR expires_at <= ?) LIMIT 1)",
        )
        .bind(now)
        .bind(now)
        .fetch_one(&self.pool)
        .await?;
        if !has_work {
            return Ok(Vec::new());
        }
        let mut transaction = self.pool.begin().await?;
        sqlx::query("UPDATE flags SET status = 'expired' WHERE expires_at <= ? AND status IN ('queued', 'retry_wait', 'submitting')")
            .bind(now)
            .execute(&mut *transaction)
            .await?;
        let mut flags = sqlx::query_as::<_, FlagRow>(
            "SELECT * FROM flags WHERE status IN ('queued', 'retry_wait')
             AND next_attempt_at <= ? AND expires_at > ? ORDER BY found_at LIMIT ?",
        )
        .bind(now)
        .bind(now)
        .bind(limit)
        .fetch_all(&mut *transaction)
        .await?
        .into_iter()
        .map(FlagRecord::try_from)
        .collect::<Result<Vec<_>, _>>()
        .map_err(anyhow::Error::msg)?;
        for flag in &mut flags {
            sqlx::query("UPDATE flags SET status = 'submitting', next_attempt_at = ? WHERE id = ?")
                .bind(now + chrono::Duration::seconds(30))
                .bind(flag.id)
                .execute(&mut *transaction)
                .await?;
            flag.status = FlagStatus::Submitting;
        }
        transaction.commit().await?;
        Ok(flags)
    }

    pub async fn record_submission(
        &self,
        flag_id: Uuid,
        record: SubmissionRecord<'_>,
    ) -> Result<()> {
        let now = Utc::now();
        let mut transaction = self.pool.begin().await?;
        let attempt_number = sqlx::query_scalar::<_, i64>(
            "UPDATE flags SET status = ?, attempt_count = attempt_count + 1,
             next_attempt_at = ?, last_response = ?, submitted_at = ? WHERE id = ?
             RETURNING attempt_count",
        )
        .bind(record.status.as_str())
        .bind(record.next_attempt_at)
        .bind(record.response.or(record.error))
        .bind(record.submitted_at)
        .bind(flag_id)
        .fetch_one(&mut *transaction)
        .await?;
        sqlx::query(
            "INSERT INTO submission_attempts (flag_id, attempt_number, started_at, finished_at, outcome, response, error, verdict_kind, points_awarded, game_round)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(flag_id)
        .bind(attempt_number)
        .bind(record.started_at)
        .bind(now)
        .bind(format!("{:?}", record.status).to_lowercase())
        .bind(record.response)
        .bind(record.error)
        .bind(record.verdict_kind)
        .bind(record.points_awarded)
        .bind(record.game_round)
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(())
    }

    pub async fn count_runs(&self, filter: RunFilter<'_>) -> Result<i64> {
        let mut builder = QueryBuilder::<Sqlite>::new("SELECT COUNT(*) FROM runs WHERE 1 = 1");
        apply_run_filter(&mut builder, &filter);
        Ok(builder
            .build_query_scalar::<i64>()
            .fetch_one(&self.pool)
            .await?)
    }

    pub async fn count_flags(&self, filter: FlagFilter<'_>) -> Result<i64> {
        let mut builder = QueryBuilder::<Sqlite>::new("SELECT COUNT(*) FROM flags WHERE 1 = 1");
        apply_flag_filter(&mut builder, &filter);
        Ok(builder
            .build_query_scalar::<i64>()
            .fetch_one(&self.pool)
            .await?)
    }

    pub async fn count_scoreboard(&self) -> Result<i64> {
        Ok(
            sqlx::query_scalar("SELECT COUNT(*) FROM scoreboard_snapshots")
                .fetch_one(&self.pool)
                .await?,
        )
    }

    pub async fn record_collection(
        &self,
        captured_at: DateTime<Utc>,
        collection: &ChecksystemCollection,
    ) -> Result<i64> {
        let mut transaction = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let latest = sqlx::query_as::<_, ScoreboardRow>(
            "SELECT id, captured_at, game_round, payload FROM scoreboard_snapshots ORDER BY id DESC LIMIT 1",
        )
        .fetch_optional(&mut *transaction)
        .await?;
        let snapshot_id = if let Some(latest) = latest
            && latest.game_round == collection.game_round
            && latest.payload.0 == collection.scoreboard
        {
            latest.id
        } else {
            sqlx::query(
                "INSERT INTO scoreboard_snapshots (captured_at, game_round, payload) VALUES (?, ?, ?)",
            )
            .bind(captured_at)
            .bind(collection.game_round)
            .bind(Json(&collection.scoreboard))
            .execute(&mut *transaction)
            .await?
            .last_insert_rowid()
        };
        transaction.commit().await?;
        for chunk in collection.service_rounds.chunks(200) {
            let mut transaction = self.pool.begin().await?;
            for observation in chunk {
                sqlx::query(
                "INSERT INTO service_round_observations (team_id, team_name, task_id, service_name, round, observation_id, status, stolen, lost, score, checks, checks_passed, observed_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                 ON CONFLICT(team_id, task_id, observation_id) DO NOTHING",
            )
            .bind(&observation.team_id)
            .bind(&observation.team_name)
            .bind(&observation.task_id)
            .bind(&observation.service_name)
            .bind(observation.round)
            .bind(&observation.observation_id)
            .bind(observation.status)
            .bind(observation.stolen)
            .bind(observation.lost)
            .bind(observation.score)
            .bind(observation.checks)
            .bind(observation.checks_passed)
                    .bind(captured_at)
                    .execute(&mut *transaction)
                    .await?;
            }
            transaction.commit().await?;
        }
        let mut transaction = self.pool.begin().await?;
        for sample in &collection.metrics {
            sqlx::query(
                "INSERT INTO forcad_metrics (captured_at, metric, labels, value) VALUES (?, ?, ?, ?)",
            )
            .bind(captured_at)
            .bind(&sample.metric)
            .bind(&sample.labels)
            .bind(sample.value)
            .execute(&mut *transaction)
            .await?;
        }
        transaction.commit().await?;
        Ok(snapshot_id)
    }

    pub async fn record_stolen_flag_event(
        &self,
        id: Uuid,
        event: StolenFlagEvent<'_>,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO stolen_flag_events (id, received_at, source, game_round, attacker_id, victim_id, task_id, attacker_delta, payload)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
        )
        .bind(id)
        .bind(Utc::now())
        .bind(event.source)
        .bind(event.game_round)
        .bind(event.attacker_id)
        .bind(event.victim_id)
        .bind(event.task_id)
        .bind(event.attacker_delta)
        .bind(Json(event.payload))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn latest_stolen_flag_event_id(&self, source: &str) -> Result<Option<u64>> {
        let payloads = sqlx::query_scalar::<_, String>(
            "SELECT payload FROM stolen_flag_events WHERE source = ? ORDER BY received_at DESC LIMIT 1000",
        )
        .bind(source)
        .fetch_all(&self.pool)
        .await?;
        Ok(payloads
            .iter()
            .filter_map(|payload| serde_json::from_str::<serde_json::Value>(payload).ok())
            .filter_map(|payload| {
                let value = payload.get("_hagun_event_id")?;
                value
                    .as_u64()
                    .or_else(|| value.as_str()?.parse::<u64>().ok())
            })
            .max())
    }

    pub async fn record_metric_samples(
        &self,
        captured_at: chrono::DateTime<Utc>,
        samples: &[hagun_core::model::MetricSample],
    ) -> Result<()> {
        let mut transaction = self.pool.begin().await?;
        for sample in samples {
            sqlx::query(
                "INSERT INTO forcad_metrics (captured_at, metric, labels, value) VALUES (?, ?, ?, ?)",
            )
            .bind(captured_at)
            .bind(&sample.metric)
            .bind(&sample.labels)
            .bind(sample.value)
            .execute(&mut *transaction)
            .await?;
        }
        transaction.commit().await?;
        Ok(())
    }

    pub async fn list_scoreboard(
        &self,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<ScoreboardSnapshot>> {
        let rows = sqlx::query_as::<_, ScoreboardRow>(
            "SELECT id, captured_at, game_round, payload FROM scoreboard_snapshots ORDER BY id DESC LIMIT ? OFFSET ?",
        )
        .bind(limit.clamp(1, 1000))
        .bind(offset.max(0))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(ScoreboardSnapshot::from).collect())
    }

    pub async fn latest_scoreboard(&self) -> Result<Option<ScoreboardSnapshot>> {
        Ok(self.list_scoreboard(1, 0).await?.into_iter().next())
    }

    pub async fn scoreboard_by_id(&self, id: i64) -> Result<Option<ScoreboardSnapshot>> {
        let row = sqlx::query_as::<_, ScoreboardRow>(
            "SELECT id, captured_at, game_round, payload FROM scoreboard_snapshots WHERE id = ?",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(ScoreboardSnapshot::from))
    }

    pub async fn scoreboard_by_round(&self, round: i64) -> Result<Option<ScoreboardSnapshot>> {
        let row = sqlx::query_as::<_, ScoreboardRow>(
            "SELECT id, captured_at, game_round, payload FROM scoreboard_snapshots WHERE game_round = ? ORDER BY id DESC LIMIT 1",
        )
        .bind(round)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(ScoreboardSnapshot::from))
    }

    pub async fn latest_scoreboard_pair(&self) -> Result<Vec<ScoreboardSnapshot>> {
        self.list_scoreboard(2, 0).await
    }

    pub async fn upsert_tulip_flows(
        &self,
        flows: &[serde_json::Value],
        service: Option<&str>,
    ) -> Result<()> {
        if flows.is_empty() {
            return Ok(());
        }
        let mut transaction = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        for flow in flows {
            let id = flow["id"].as_str().context("Tulip flow is missing id")?;
            let flow_time = flow["time"]
                .as_str()
                .context("Tulip flow is missing time")?;
            sqlx::query(
            "INSERT INTO tulip_flows (id, collected_at, flow_time, duration, ip_src, ip_dst, port_src, port_dst, service, pcap_id, pcap_name, packets_count, packets_size, flags_in, flags_out, tags, payload)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(id) DO UPDATE SET collected_at = excluded.collected_at,
             flow_time = excluded.flow_time, duration = excluded.duration,
             ip_src = excluded.ip_src, ip_dst = excluded.ip_dst, port_src = excluded.port_src,
             port_dst = excluded.port_dst, service = excluded.service, pcap_id = excluded.pcap_id,
             pcap_name = excluded.pcap_name, packets_count = excluded.packets_count,
             packets_size = excluded.packets_size, flags_in = excluded.flags_in,
             flags_out = excluded.flags_out, tags = excluded.tags, payload = excluded.payload
             WHERE tulip_flows.payload != excluded.payload OR tulip_flows.service IS NOT excluded.service",
        )
        .bind(id)
        .bind(Utc::now())
        .bind(flow_time)
        .bind(flow["duration"].as_f64())
        .bind(flow["ip_src"].as_str())
        .bind(flow["ip_dst"].as_str())
        .bind(flow["port_src"].as_i64())
        .bind(flow["port_dst"].as_i64())
        .bind(service)
        .bind(flow["pcap_id"].as_str())
        .bind(flow["pcap_name"].as_str())
        .bind(flow["packets_count"].as_i64())
        .bind(flow["packets_size"].as_i64())
        .bind(flow["flags_in"].as_i64())
        .bind(flow["flags_out"].as_i64())
        .bind(Json(&flow["tags"]))
        .bind(Json(flow))
        .execute(&mut *transaction)
        .await?;
        }
        transaction.commit().await?;
        Ok(())
    }

    pub async fn record_collection_gap(
        &self,
        source: &str,
        window_start: DateTime<Utc>,
        window_end: DateTime<Utc>,
        reason: &str,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO collection_gaps (source, window_start, window_end, reason, recorded_at)
             VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
        )
        .bind(source)
        .bind(window_start)
        .bind(window_end)
        .bind(reason)
        .bind(Utc::now())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn cleanup_analytics(&self, retention_secs: u64) -> Result<u64> {
        let cutoff =
            Utc::now() - chrono::Duration::seconds(retention_secs.min(i64::MAX as u64) as i64);
        let mut deleted = 0;
        for (table, column) in [
            ("forcad_metrics", "captured_at"),
            ("tulip_flows", "flow_time"),
            ("stolen_flag_events", "received_at"),
            ("collection_gaps", "recorded_at"),
            ("service_round_observations", "observed_at"),
        ] {
            let sql = format!(
                "DELETE FROM {table} WHERE rowid IN (SELECT rowid FROM {table} WHERE julianday({column}) < julianday(?) LIMIT 500)"
            );
            loop {
                let count = sqlx::query(&sql)
                    .bind(cutoff)
                    .execute(&self.pool)
                    .await?
                    .rows_affected();
                deleted += count;
                if count < 500 {
                    break;
                }
            }
        }
        loop {
            let count = sqlx::query(
                "DELETE FROM scoreboard_snapshots WHERE id IN (SELECT id FROM scoreboard_snapshots WHERE julianday(captured_at) < julianday(?) AND id != (SELECT MAX(id) FROM scoreboard_snapshots) LIMIT 500)",
            )
            .bind(cutoff)
            .execute(&self.pool)
            .await?
            .rows_affected();
            deleted += count;
            if count < 500 {
                break;
            }
        }
        if let Err(error) = self.checkpoint_wal_truncate().await {
            tracing::warn!(%error, "WAL checkpoint after analytics cleanup was not completed; cleanup commits are intact");
        }
        Ok(deleted)
    }

    pub async fn checkpoint_wal_truncate(&self) -> Result<()> {
        let row = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
            .fetch_one(&self.pool)
            .await
            .context("failed to run WAL checkpoint(TRUNCATE)")?;
        let busy = row.try_get::<i64, _>(0)?;
        if busy != 0 {
            bail!(
                "WAL checkpoint(TRUNCATE) is blocked by active readers or writers; database contents are unchanged"
            );
        }
        Ok(())
    }

    pub async fn reap_stale_runs(&self, default_timeout_secs: u64, grace_secs: u64) -> Result<u64> {
        let now = Utc::now();
        let result = sqlx::query(
            "UPDATE runs SET finished_at = ?, status = 'cancelled'
             WHERE status = 'running' AND julianday(COALESCE(received_at, started_at)) +
             (COALESCE((SELECT timeout_secs FROM runner_rounds WHERE runner_rounds.id = runs.runner_round_id), ?) + ?) / 86400.0 <= julianday(?)",
        )
        .bind(now)
        .bind(default_timeout_secs.min(i64::MAX as u64) as i64)
        .bind(grace_secs.min(i64::MAX as u64) as i64)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected())
    }
}

fn apply_run_filter<'a>(builder: &mut QueryBuilder<'a, Sqlite>, filter: &'a RunFilter<'a>) {
    if let Some(value) = filter.exploit {
        builder.push(" AND exploit = ").push_bind(value);
    }
    if let Some(value) = filter.status {
        builder.push(" AND status = ").push_bind(value.as_str());
    }
    if let Some(value) = filter.team {
        builder.push(" AND target_team = ").push_bind(value);
    }
    if let Some(value) = filter.service {
        builder.push(" AND service = ").push_bind(value);
    }
    if let Some(value) = filter.runner_id {
        builder.push(" AND runner_id = ").push_bind(value);
    }
    if let Some(value) = filter.target_host {
        builder.push(" AND target_host = ").push_bind(value);
    }
    if let Some(value) = filter.since {
        builder.push(" AND started_at >= ").push_bind(value);
    }
    if let Some(value) = filter.until {
        builder.push(" AND started_at <= ").push_bind(value);
    }
}

fn apply_flag_filter<'a>(builder: &mut QueryBuilder<'a, Sqlite>, filter: &'a FlagFilter<'a>) {
    if let Some(value) = filter.run_id {
        builder.push(" AND run_id = ").push_bind(value);
    }
    if let Some(value) = filter.status {
        builder.push(" AND status = ").push_bind(value.as_str());
    }
    if filter.pending {
        builder.push(" AND status IN ('queued', 'submitting', 'retry_wait')");
    }
    if let Some(value) = filter.exploit {
        builder.push(" AND exploit = ").push_bind(value);
    }
    if let Some(value) = filter.team {
        builder.push(" AND team = ").push_bind(value);
    }
    if let Some(value) = filter.service {
        builder.push(" AND service = ").push_bind(value);
    }
    if let Some(value) = filter.runner_id {
        builder.push(" AND runner_id = ").push_bind(value);
    }
    if let Some(value) = filter.since {
        builder.push(" AND found_at >= ").push_bind(value);
    }
    if let Some(value) = filter.until {
        builder.push(" AND found_at <= ").push_bind(value);
    }
}

#[derive(sqlx::FromRow)]
struct RunRow {
    id: Uuid,
    runner_id: String,
    runner_round_id: Option<Uuid>,
    game_round: Option<i64>,
    config_revision: Option<i64>,
    exploit: String,
    exploit_hash: Option<String>,
    service: Option<String>,
    target_host: String,
    target_team: Option<String>,
    command: Json<Vec<String>>,
    started_at: DateTime<Utc>,
    finished_at: Option<DateTime<Utc>>,
    status: String,
    exit_code: Option<i32>,
    flag_count: i64,
    stdout_tail: String,
    stderr_tail: String,
}

impl TryFrom<RunRow> for RunRecord {
    type Error = String;

    fn try_from(row: RunRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: row.id,
            runner_id: row.runner_id,
            runner_round_id: row.runner_round_id,
            game_round: row.game_round,
            config_revision: row.config_revision.map(|value| value as u64),
            exploit: row.exploit,
            exploit_hash: row.exploit_hash,
            service: row.service,
            target_host: row.target_host,
            target_team: row.target_team,
            command: row.command.0,
            started_at: row.started_at,
            finished_at: row.finished_at,
            status: RunStatus::try_from(row.status.as_str())?,
            exit_code: row.exit_code,
            flag_count: row.flag_count,
            stdout_tail: row.stdout_tail,
            stderr_tail: row.stderr_tail,
        })
    }
}

#[derive(sqlx::FromRow)]
struct FlagRow {
    id: Uuid,
    flag: String,
    exploit: String,
    team: Option<String>,
    service: Option<String>,
    runner_id: String,
    run_id: Uuid,
    found_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    status: String,
    attempt_count: i64,
    next_attempt_at: DateTime<Utc>,
    last_response: Option<String>,
    submitted_at: Option<DateTime<Utc>>,
}

impl TryFrom<FlagRow> for FlagRecord {
    type Error = String;

    fn try_from(row: FlagRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: row.id,
            flag: row.flag,
            exploit: row.exploit,
            team: row.team,
            service: row.service,
            runner_id: row.runner_id,
            run_id: row.run_id,
            found_at: row.found_at,
            expires_at: row.expires_at,
            is_new: false,
            status: FlagStatus::try_from(row.status.as_str())?,
            attempt_count: row.attempt_count,
            next_attempt_at: row.next_attempt_at,
            last_response: row.last_response,
            submitted_at: row.submitted_at,
        })
    }
}

#[derive(sqlx::FromRow)]
struct ScoreboardRow {
    id: i64,
    captured_at: DateTime<Utc>,
    game_round: Option<i64>,
    payload: Json<NormalizedScoreboard>,
}

impl From<ScoreboardRow> for ScoreboardSnapshot {
    fn from(row: ScoreboardRow) -> Self {
        Self {
            id: row.id,
            captured_at: row.captured_at,
            game_round: row.game_round,
            payload: row.payload.0,
        }
    }
}
