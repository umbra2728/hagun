use std::collections::{BTreeMap, HashMap};

use anyhow::Result;
use chrono::{DateTime, Utc};
use hagun_core::{
    model::{GameMetadata, ScoreboardSnapshot},
    stats::{
        AttackRecord, ExploitStats, OverviewStats, ServiceStats, StatsMeta, StatsResponse,
        TargetStats,
    },
};
use serde::Deserialize;
use sqlx::Row;

use crate::{
    config::{Config, DriverKind},
    store::Store,
};

#[derive(Debug, Default, Deserialize)]
pub struct StatsQuery {
    pub rounds: Option<i64>,
    pub team: Option<String>,
    pub service: Option<String>,
    pub exploit: Option<String>,
    pub version: Option<String>,
    pub limit: Option<i64>,
    pub source: Option<String>,
    pub mine: Option<bool>,
    pub against_me: Option<bool>,
    #[serde(skip)]
    pub revision: u64,
}

struct StatsContext {
    meta: StatsMeta,
    round_time_secs: Option<u64>,
    latest_scoreboard: Option<ScoreboardSnapshot>,
}

pub async fn overview(store: &Store, config: &Config, query: StatsQuery) -> Result<OverviewStats> {
    let context = context(store, config, query.rounds, query.revision).await?;
    let (from, to) = (context.meta.from_round, context.meta.to_round);
    let run = sqlx::query(
        "SELECT COUNT(*) AS runs, COALESCE(SUM(status = 'error'), 0) AS errors,
         COALESCE(SUM(flag_count), 0) AS extracted FROM runs WHERE game_round BETWEEN ? AND ?",
    )
    .bind(from)
    .bind(to)
    .fetch_one(&store.pool)
    .await?;
    let occurrence = sqlx::query(
        "SELECT COALESCE(SUM(is_new), 0) AS unique_count, COALESCE(SUM(1 - is_new), 0) AS duplicates
         FROM flag_occurrences WHERE found_game_round BETWEEN ? AND ?",
    )
    .bind(from)
    .bind(to)
    .fetch_one(&store.pool)
    .await?;
    let attempts = sqlx::query(
        "SELECT COALESCE(SUM(verdict_kind = 'accepted_new'), 0) AS accepted_new,
         COALESCE(SUM(verdict_kind = 'already_stolen'), 0) AS already_stolen,
         COALESCE(SUM(verdict_kind LIKE 'rejected%'), 0) AS rejected,
         COALESCE(SUM(points_awarded), 0.0) AS points,
         COALESCE(SUM(verdict_kind = 'accepted_new' AND points_awarded IS NOT NULL), 0) AS points_known
         FROM submission_attempts WHERE game_round BETWEEN ? AND ?",
    )
    .bind(from)
    .bind(to)
    .fetch_one(&store.pool)
    .await?;
    let pending = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM flags WHERE status IN ('queued', 'submitting', 'retry_wait')",
    )
    .fetch_one(&store.pool)
    .await?;
    let points = attempts.try_get::<f64, _>("points")?;
    let points_per_hour = context
        .round_time_secs
        .filter(|seconds| *seconds > 0)
        .map(|seconds| points * 3600.0 / (seconds as f64 * (to - from + 1) as f64));
    let friendly_scoreboard_name = friendly_scoreboard_name(store, config).await?;
    let score = context
        .latest_scoreboard
        .as_ref()
        .and_then(|snapshot| snapshot.payload.teams.get(&friendly_scoreboard_name))
        .and_then(|team| team.total);
    let previous_score = store.scoreboard_by_round(from).await?.and_then(|snapshot| {
        snapshot
            .payload
            .teams
            .get(&friendly_scoreboard_name)
            .and_then(|team| team.total)
    });
    let score_delta = score
        .zip(previous_score)
        .map(|(current, previous)| current - previous);
    let top_exploit = exploits(store, config, query.clone_empty())
        .await?
        .items
        .into_iter()
        .next();
    let services = services(store, config, query.clone_empty()).await?.items;
    let worst_service = services.into_iter().min_by(|left, right| {
        left.interval_sla_percent
            .or(left.sla_percent)
            .unwrap_or(101.0)
            .total_cmp(
                &right
                    .interval_sla_percent
                    .or(right.sla_percent)
                    .unwrap_or(101.0),
            )
    });
    let recent_attacks = attacks(
        store,
        config,
        StatsQuery {
            limit: Some(5),
            source: live_attack_source(config).map(str::to_owned),
            ..Default::default()
        },
    )
    .await?
    .items;
    Ok(OverviewStats {
        meta: context.meta,
        score,
        score_delta,
        runs: run.try_get("runs")?,
        errors: run.try_get("errors")?,
        extracted: run.try_get("extracted")?,
        unique: occurrence.try_get("unique_count")?,
        accepted_new: attempts.try_get("accepted_new")?,
        already_stolen: attempts.try_get("already_stolen")?,
        rejected: attempts.try_get("rejected")?,
        pending,
        points,
        points_known: attempts.try_get("points_known")?,
        points_per_hour,
        top_exploit,
        worst_service,
        recent_attacks,
    })
}

fn live_attack_source(config: &Config) -> Option<&'static str> {
    match config.checksystem.driver {
        DriverKind::Forcad => Some("forcad_live"),
        DriverKind::Skipper => Some("skipper_public"),
        DriverKind::Hackerdom => Some("hackerdom_live"),
        DriverKind::Mctf => Some("mctf_live"),
        DriverKind::Themis => Some("themis_internal"),
        _ => None,
    }
}

trait CloneEmpty {
    fn clone_empty(&self) -> StatsQuery;
}

impl CloneEmpty for StatsQuery {
    fn clone_empty(&self) -> StatsQuery {
        StatsQuery {
            rounds: self.rounds,
            revision: self.revision,
            ..Default::default()
        }
    }
}

pub async fn exploits(
    store: &Store,
    config: &Config,
    query: StatsQuery,
) -> Result<StatsResponse<ExploitStats>> {
    let context = context(store, config, query.rounds, query.revision).await?;
    let (from, to) = (context.meta.from_round, context.meta.to_round);
    let team_filter = match &query.team {
        Some(team) => resolve_team_filter(store, config, team).await?,
        None => None,
    };
    let mut sql = String::from(
        "SELECT exploit, exploit_hash, COUNT(*) AS runs,
         COALESCE(SUM(status = 'error'), 0) AS errors,
         COALESCE(SUM(status = 'timeout'), 0) AS timeouts,
         COALESCE(SUM(flag_count), 0) AS extracted, MAX(started_at) AS last_run
         FROM runs WHERE game_round BETWEEN ? AND ?",
    );
    if team_filter.is_some() {
        sql.push_str(" AND target_team = ?");
    }
    if query.service.is_some() {
        sql.push_str(" AND service = ?");
    }
    if query.exploit.is_some() {
        sql.push_str(" AND exploit = ?");
    }
    if query.version.is_some() {
        sql.push_str(" AND exploit_hash = ?");
    }
    sql.push_str(" GROUP BY exploit, exploit_hash ORDER BY exploit, exploit_hash");
    let mut statement = sqlx::query(&sql).bind(from).bind(to);
    if let Some(team) = &team_filter {
        statement = statement.bind(team);
    }
    if let Some(service) = &query.service {
        statement = statement.bind(service);
    }
    if let Some(exploit) = &query.exploit {
        statement = statement.bind(exploit);
    }
    if let Some(version) = &query.version {
        statement = statement.bind(version);
    }
    let rows = statement.fetch_all(&store.pool).await?;
    let mut items = Vec::new();
    for row in rows {
        let exploit = row.try_get::<String, _>("exploit")?;
        let exploit_hash = row.try_get::<Option<String>, _>("exploit_hash")?;
        let runs = row.try_get::<i64, _>("runs")?;
        let mut occurrence_sql = String::from(
            "SELECT COALESCE(SUM(o.is_new), 0) AS unique_count, COALESCE(SUM(1 - o.is_new), 0) AS duplicates
             FROM flag_occurrences o JOIN runs r ON o.run_id = r.id
             WHERE o.found_game_round BETWEEN ? AND ? AND r.exploit = ?
             AND COALESCE(r.exploit_hash, '') = COALESCE(?, '')",
        );
        let mut attempt_sql = String::from(
            "SELECT a.verdict_kind, a.points_awarded FROM submission_attempts a
             JOIN flags f ON a.flag_id = f.id JOIN runs r ON f.run_id = r.id
             WHERE a.game_round BETWEEN ? AND ? AND r.exploit = ?
             AND COALESCE(r.exploit_hash, '') = COALESCE(?, '')",
        );
        if team_filter.is_some() {
            occurrence_sql.push_str(" AND r.target_team = ?");
            attempt_sql.push_str(" AND r.target_team = ?");
        }
        if query.service.is_some() {
            occurrence_sql.push_str(" AND r.service = ?");
            attempt_sql.push_str(" AND r.service = ?");
        }
        let mut occurrence_statement = sqlx::query(&occurrence_sql)
            .bind(from)
            .bind(to)
            .bind(&exploit)
            .bind(&exploit_hash);
        let mut attempt_statement = sqlx::query(&attempt_sql)
            .bind(from)
            .bind(to)
            .bind(&exploit)
            .bind(&exploit_hash);
        if let Some(team) = &team_filter {
            occurrence_statement = occurrence_statement.bind(team);
            attempt_statement = attempt_statement.bind(team);
        }
        if let Some(service) = &query.service {
            occurrence_statement = occurrence_statement.bind(service);
            attempt_statement = attempt_statement.bind(service);
        }
        let occurrence = occurrence_statement.fetch_one(&store.pool).await?;
        let attempt_rows = attempt_statement.fetch_all(&store.pool).await?;
        let mut accepted_new = 0;
        let mut already_stolen = 0;
        let mut rejected = 0;
        let mut points = 0.0;
        let mut points_known = 0;
        for attempt in attempt_rows {
            match attempt.try_get::<String, _>("verdict_kind")?.as_str() {
                "accepted_new" => accepted_new += 1,
                "already_stolen" => already_stolen += 1,
                kind if kind.starts_with("rejected") => rejected += 1,
                _ => {}
            }
            if let Some(value) = attempt.try_get::<Option<f64>, _>("points_awarded")? {
                points += value;
                points_known += 1;
            }
        }
        let unique = occurrence.try_get::<i64, _>("unique_count")?;
        let duplicates = occurrence.try_get::<i64, _>("duplicates")?;
        let points_per_hour = context
            .round_time_secs
            .filter(|seconds| *seconds > 0)
            .map(|seconds| points * 3600.0 / (seconds as f64 * (to - from + 1) as f64));
        items.push(ExploitStats {
            exploit,
            exploit_hash,
            runs,
            errors: row.try_get("errors")?,
            timeouts: row.try_get("timeouts")?,
            extracted: row.try_get("extracted")?,
            unique,
            duplicates,
            accepted_new,
            already_stolen,
            rejected,
            acceptance_rate: (unique > 0).then_some(accepted_new as f64 / unique as f64),
            duplicate_rate: (unique + duplicates > 0)
                .then_some(duplicates as f64 / (unique + duplicates) as f64),
            points,
            points_known,
            points_per_run: (runs > 0).then_some(points / runs as f64),
            points_per_hour,
            last_run: row.try_get("last_run")?,
        });
    }
    items.sort_by(|left, right| {
        right
            .points
            .total_cmp(&left.points)
            .then_with(|| left.exploit.cmp(&right.exploit))
    });
    let limit = query.limit.unwrap_or(100).clamp(1, 1000) as usize;
    items.truncate(limit);
    Ok(StatsResponse {
        meta: context.meta,
        items,
    })
}

#[derive(sqlx::FromRow)]
struct Observation {
    team_id: String,
    team_name: String,
    task_id: String,
    service_name: String,
    observation_id: String,
    status: Option<i64>,
    stolen: Option<i64>,
    lost: Option<i64>,
    score: Option<f64>,
    checks: Option<i64>,
    checks_passed: Option<i64>,
}

pub async fn services(
    store: &Store,
    config: &Config,
    query: StatsQuery,
) -> Result<StatsResponse<ServiceStats>> {
    let context = context(store, config, query.rounds, query.revision).await?;
    let latest = latest_observations(store, None).await?;
    let baseline = latest_observations(store, Some(context.meta.from_round)).await?;
    let latest_map = observation_map(latest);
    let baseline_map = observation_map(baseline);
    let friendly_external_id = config
        .teams
        .get(&config.game.friendly_team)
        .and_then(|team| team.checksystem_id.clone());
    let mut points_by_service = HashMap::new();
    if !latest_map.is_empty() {
        let rows = sqlx::query(
            "SELECT r.target_team, r.service, SUM(a.points_awarded) AS points
             FROM submission_attempts a
             JOIN flags f ON a.flag_id = f.id JOIN runs r ON f.run_id = r.id
             WHERE a.verdict_kind = 'accepted_new' AND a.game_round BETWEEN ? AND ?
             AND r.target_team IS NOT NULL AND r.service IS NOT NULL
             GROUP BY r.target_team, r.service",
        )
        .bind(context.meta.from_round)
        .bind(context.meta.to_round)
        .fetch_all(&store.pool)
        .await?;
        for row in rows {
            points_by_service.insert(
                (
                    row.try_get::<String, _>("target_team")?,
                    row.try_get::<String, _>("service")?,
                ),
                row.try_get::<Option<f64>, _>("points")?,
            );
        }
    }
    let mut items = Vec::new();
    for ((team_id, task_id), current) in &latest_map {
        if !team_matches(config, &query.team, current)
            || !service_matches(config, &query.service, current)
        {
            continue;
        }
        let previous = baseline_map.get(&(team_id.clone(), task_id.clone()));
        let checks_delta = previous
            .and_then(|previous| previous.checks)
            .zip(current.checks)
            .map(|(previous, current)| current - previous);
        let checks_passed_delta = previous
            .and_then(|previous| previous.checks_passed)
            .zip(current.checks_passed)
            .map(|(previous, current)| current - previous);
        let interval_sla_percent = match (checks_delta, checks_passed_delta) {
            (Some(checks), Some(passed)) if checks > 0 => {
                Some(passed as f64 * 100.0 / checks as f64)
            }
            _ => None,
        };
        let hagun_team = team_key(config, team_id);
        let hagun_service = service_key(config, task_id);
        let is_friendly = hagun_team.as_deref() == Some(config.game.friendly_team.as_str());
        let estimated_next_flag_points = if is_friendly {
            None
        } else {
            friendly_external_id.as_ref().and_then(|friendly_id| {
                latest_map
                    .get(&(friendly_id.clone(), task_id.clone()))
                    .and_then(|attacker| {
                        estimate_flag_value(
                            attacker.score,
                            current.score,
                            context
                                .latest_scoreboard
                                .as_ref()
                                .and_then(|snapshot| snapshot.payload.game.as_ref()),
                        )
                    })
            })
        };
        let points = match (&hagun_team, &hagun_service) {
            (Some(team), Some(service)) => points_by_service
                .get(&(team.clone(), service.clone()))
                .copied()
                .flatten(),
            _ => None,
        };
        items.push(ServiceStats {
            team_id: team_id.clone(),
            team: current.team_name.clone(),
            task_id: task_id.clone(),
            service: current.service_name.clone(),
            hagun_team: hagun_team.clone(),
            hagun_service,
            is_friendly,
            status: current.status,
            status_text: status_text(current.status).to_owned(),
            sla_percent: match (current.checks, current.checks_passed) {
                (Some(checks), Some(passed)) if checks > 0 => {
                    Some(passed as f64 * 100.0 / checks as f64)
                }
                _ => None,
            },
            interval_sla_percent,
            score: current.score,
            score_delta: previous
                .and_then(|previous| previous.score)
                .zip(current.score)
                .map(|(previous, current)| current - previous),
            stolen_delta: previous
                .and_then(|previous| previous.stolen)
                .zip(current.stolen)
                .map(|(previous, current)| current - previous),
            lost_delta: previous
                .and_then(|previous| previous.lost)
                .zip(current.lost)
                .map(|(previous, current)| current - previous),
            checks_delta,
            checks_passed_delta,
            estimated_next_flag_points,
            points,
            last_observation: Some(current.observation_id.clone()),
        });
    }
    items.sort_by(|left, right| {
        right
            .is_friendly
            .cmp(&left.is_friendly)
            .then_with(|| left.team.cmp(&right.team))
            .then_with(|| left.service.cmp(&right.service))
    });
    Ok(StatsResponse {
        meta: context.meta,
        items,
    })
}

pub async fn targets(
    store: &Store,
    config: &Config,
    query: StatsQuery,
) -> Result<StatsResponse<TargetStats>> {
    let context = context(store, config, query.rounds, query.revision).await?;
    let service_items = services(
        store,
        config,
        StatsQuery {
            rounds: query.rounds,
            team: query.team.clone(),
            service: query.service.clone(),
            revision: query.revision,
            ..Default::default()
        },
    )
    .await?
    .items;
    let mut paid_by_team = HashMap::new();
    let mut points_by_team = HashMap::new();
    let mut last_runs = HashMap::new();
    if !service_items.is_empty() {
        let attack_rows = sqlx::query(
            "SELECT r.target_team, COUNT(*) AS my_paid, SUM(a.points_awarded) AS my_points
             FROM submission_attempts a JOIN flags f ON a.flag_id = f.id
             JOIN runs r ON f.run_id = r.id WHERE a.verdict_kind = 'accepted_new'
             AND a.game_round BETWEEN ? AND ? AND r.target_team IS NOT NULL
             GROUP BY r.target_team",
        )
        .bind(context.meta.from_round)
        .bind(context.meta.to_round)
        .fetch_all(&store.pool)
        .await?;
        for row in attack_rows {
            let team = row.try_get::<String, _>("target_team")?;
            paid_by_team.insert(team.clone(), row.try_get::<i64, _>("my_paid")?);
            points_by_team.insert(team, row.try_get::<Option<f64>, _>("my_points")?);
        }
        let run_rows = sqlx::query(
            "SELECT target_team, MAX(started_at) AS last_run FROM runs
             WHERE target_team IS NOT NULL GROUP BY target_team",
        )
        .fetch_all(&store.pool)
        .await?;
        for row in run_rows {
            last_runs.insert(
                row.try_get::<String, _>("target_team")?,
                row.try_get::<Option<DateTime<Utc>>, _>("last_run")?,
            );
        }
    }
    let mut items = Vec::new();
    for service in service_items {
        if service.is_friendly {
            continue;
        }
        let Some(team) = service.hagun_team.clone() else {
            continue;
        };
        let my_paid = Some(paid_by_team.get(&team).copied().unwrap_or(0));
        let my_points = points_by_team.get(&team).copied().flatten();
        let last_run = last_runs.get(&team).copied().flatten();
        items.push(TargetStats {
            team_id: service.team_id,
            team: service.team,
            task_id: service.task_id,
            service: service.service,
            status: service.status,
            status_text: service.status_text,
            estimated_next_flag_points: service.estimated_next_flag_points,
            lost_delta: service.lost_delta,
            my_paid,
            my_points,
            last_run,
        });
    }
    items.sort_by(|left, right| {
        right
            .estimated_next_flag_points
            .unwrap_or(-1.0)
            .total_cmp(&left.estimated_next_flag_points.unwrap_or(-1.0))
            .then_with(|| {
                right
                    .lost_delta
                    .unwrap_or(0)
                    .cmp(&left.lost_delta.unwrap_or(0))
            })
            .then_with(|| left.last_run.cmp(&right.last_run))
    });
    let limit = query.limit.unwrap_or(100).clamp(1, 1000) as usize;
    items.truncate(limit);
    Ok(StatsResponse {
        meta: context.meta,
        items,
    })
}

pub async fn attacks(
    store: &Store,
    config: &Config,
    query: StatsQuery,
) -> Result<StatsResponse<AttackRecord>> {
    let context = context(store, config, query.rounds, query.revision).await?;
    if let Some(source) = &query.source
        && ![
            "forcad_live",
            "skipper_public",
            "hackerdom_live",
            "mctf_live",
            "themis_internal",
            "hagun_submission",
        ]
        .contains(&source.as_str())
    {
        return Ok(StatsResponse {
            meta: context.meta,
            items: Vec::new(),
        });
    }
    let latest = observation_map(latest_observations(store, None).await?);
    let friendly_external_id = config
        .teams
        .get(&config.game.friendly_team)
        .and_then(|team| team.checksystem_id.clone());
    let mut items = Vec::new();
    if query.source.as_deref() != Some("hagun_submission") {
        let rows = sqlx::query(
            "SELECT received_at, source, game_round, attacker_id, victim_id, task_id, attacker_delta
             FROM stolen_flag_events WHERE (game_round BETWEEN ? AND ? OR game_round IS NULL)
             AND (? IS NULL OR source = ?) ORDER BY received_at DESC LIMIT ?",
        )
        .bind(context.meta.from_round)
        .bind(context.meta.to_round)
        .bind(query.source.as_deref())
        .bind(query.source.as_deref())
        .bind(query.limit.unwrap_or(100).clamp(1, 1000))
        .fetch_all(&store.pool)
        .await?;
        for row in rows {
            let attacker_id = row.try_get::<String, _>("attacker_id")?;
            let victim_id = row.try_get::<String, _>("victim_id")?;
            let task_id = row.try_get::<String, _>("task_id")?;
            let is_mine = friendly_external_id.as_deref() == Some(attacker_id.as_str());
            if query.mine == Some(true) && !is_mine {
                continue;
            }
            if query.against_me == Some(true)
                && friendly_external_id.as_deref() != Some(victim_id.as_str())
            {
                continue;
            }
            items.push(AttackRecord {
                source: row.try_get("source")?,
                received_at: row.try_get("received_at")?,
                game_round: row.try_get("game_round")?,
                attacker_name: latest
                    .get(&(attacker_id.clone(), task_id.clone()))
                    .map(|observation| observation.team_name.clone()),
                victim_name: latest
                    .get(&(victim_id.clone(), task_id.clone()))
                    .map(|observation| observation.team_name.clone()),
                task_name: latest
                    .get(&(attacker_id.clone(), task_id.clone()))
                    .map(|observation| observation.service_name.clone()),
                attacker_id,
                victim_id,
                task_id,
                points: row.try_get("attacker_delta")?,
                is_mine,
                exploit: None,
                run_id: None,
            });
        }
    }
    if query.source.is_none() || query.source.as_deref() == Some("hagun_submission") {
        let rows = sqlx::query(
            "SELECT a.finished_at, a.game_round, a.points_awarded, f.exploit, f.run_id,
             r.target_team, r.service FROM submission_attempts a
             JOIN flags f ON a.flag_id = f.id JOIN runs r ON f.run_id = r.id
             WHERE a.verdict_kind = 'accepted_new' AND a.game_round BETWEEN ? AND ? ORDER BY a.finished_at DESC LIMIT ?",
        )
        .bind(context.meta.from_round)
        .bind(context.meta.to_round)
        .bind(query.limit.unwrap_or(100).clamp(1, 1000))
        .fetch_all(&store.pool)
        .await?;
        for row in rows {
            let target_team = row.try_get::<Option<String>, _>("target_team")?;
            let service = row.try_get::<Option<String>, _>("service")?;
            let victim_id = target_team
                .as_ref()
                .and_then(|team| config.teams.get(team))
                .and_then(|team| team.checksystem_id.clone())
                .unwrap_or_else(|| "0".to_owned());
            let task_id = service
                .as_ref()
                .and_then(|name| config.services.get(name))
                .and_then(|service| service.checksystem_id.clone())
                .unwrap_or_else(|| "0".to_owned());
            if query.against_me == Some(true)
                && friendly_external_id.as_deref() != Some(victim_id.as_str())
            {
                continue;
            }
            items.push(AttackRecord {
                source: "hagun_submission".to_owned(),
                received_at: row.try_get("finished_at")?,
                game_round: row.try_get("game_round")?,
                attacker_id: friendly_external_id
                    .clone()
                    .unwrap_or_else(|| config.game.friendly_team.clone()),
                victim_name: target_team.clone().and_then(|team| {
                    latest
                        .get(&(victim_id.clone(), task_id.clone()))
                        .map(|observation| observation.team_name.clone())
                        .or(Some(team))
                }),
                task_name: service.clone().and_then(|name| {
                    latest
                        .get(&(victim_id.clone(), task_id.clone()))
                        .map(|observation| observation.service_name.clone())
                        .or(Some(name))
                }),
                attacker_name: Some(config.game.friendly_team.clone()),
                victim_id,
                task_id,
                points: row.try_get("points_awarded")?,
                is_mine: true,
                exploit: row.try_get("exploit")?,
                run_id: row.try_get("run_id")?,
            });
        }
    }
    items.sort_by_key(|item| std::cmp::Reverse(item.received_at));
    items.truncate(query.limit.unwrap_or(100).clamp(1, 1000) as usize);
    Ok(StatsResponse {
        meta: context.meta,
        items,
    })
}

async fn latest_observations(store: &Store, before_round: Option<i64>) -> Result<Vec<Observation>> {
    let mut sql = String::from(
        "SELECT team_id, team_name, task_id, service_name, round, observation_id,
         status, stolen, lost, score, checks, checks_passed FROM service_round_observations
         WHERE (team_id, task_id, observation_id) IN (
         SELECT team_id, task_id, MAX(observation_id) FROM service_round_observations",
    );
    if before_round.is_some() {
        sql.push_str(" WHERE round < ?");
    }
    sql.push_str(" GROUP BY team_id, task_id)");
    let statement = if let Some(round) = before_round {
        sqlx::query_as::<_, Observation>(&sql).bind(round)
    } else {
        sqlx::query_as::<_, Observation>(&sql)
    };
    Ok(statement.fetch_all(&store.pool).await?)
}

fn observation_map(rows: Vec<Observation>) -> HashMap<(String, String), Observation> {
    rows.into_iter()
        .map(|row| ((row.team_id.clone(), row.task_id.clone()), row))
        .collect()
}

async fn friendly_scoreboard_name(store: &Store, config: &Config) -> Result<String> {
    let external_id = config
        .teams
        .get(&config.game.friendly_team)
        .and_then(|team| team.checksystem_id.as_deref());
    if let Some(external_id) = external_id
        && let Some(name) = latest_observations(store, None)
            .await?
            .into_iter()
            .find(|observation| observation.team_id == external_id)
            .map(|observation| observation.team_name)
    {
        return Ok(name);
    }
    Ok(config.game.friendly_team.clone())
}

async fn resolve_team_filter(
    store: &Store,
    config: &Config,
    filter: &str,
) -> Result<Option<String>> {
    if config.teams.contains_key(filter) {
        return Ok(Some(filter.to_owned()));
    }
    if let Some(team) = team_key(config, filter) {
        return Ok(Some(team));
    }
    let observation = latest_observations(store, None)
        .await?
        .into_iter()
        .find(|observation| observation.team_name == filter || observation.team_id == filter);
    Ok(observation.and_then(|observation| team_key(config, &observation.team_id)))
}

fn team_key(config: &Config, external_id: &str) -> Option<String> {
    config.teams.iter().find_map(|(name, team)| {
        (team.checksystem_id.as_deref() == Some(external_id)).then_some(name.clone())
    })
}

fn service_key(config: &Config, external_id: &str) -> Option<String> {
    config.services.iter().find_map(|(name, service)| {
        (service.checksystem_id.as_deref() == Some(external_id)).then_some(name.clone())
    })
}

fn team_matches(config: &Config, filter: &Option<String>, observation: &Observation) -> bool {
    filter.as_ref().is_none_or(|filter| {
        filter == &observation.team_id
            || filter == &observation.team_name
            || team_key(config, &observation.team_id).as_deref() == Some(filter.as_str())
    })
}

fn service_matches(config: &Config, filter: &Option<String>, observation: &Observation) -> bool {
    filter.as_ref().is_none_or(|filter| {
        filter == &observation.task_id
            || filter == &observation.service_name
            || service_key(config, &observation.task_id).as_deref() == Some(filter.as_str())
    })
}

fn status_text(status: Option<i64>) -> &'static str {
    match status {
        Some(101) => "UP",
        Some(102) => "DOWN",
        Some(103) => "MUMBLE",
        Some(104) => "CORRUPT",
        _ => "UNKNOWN",
    }
}

fn estimate_flag_value(
    attacker_score: Option<f64>,
    victim_score: Option<f64>,
    game: Option<&GameMetadata>,
) -> Option<f64> {
    let attacker = attacker_score?.max(0.0);
    let victim = victim_score?.max(0.0);
    let hardness = game?.hardness?;
    if hardness <= 1.0 {
        return None;
    }
    let scale = 50.0 * hardness.sqrt();
    let norm = hardness.ln().ln() / 12.0;
    let mut delta = scale / (1.0 + ((attacker.sqrt() - victim.sqrt()) * norm).exp());
    if game?.inflation == Some(false) {
        delta = delta.min(victim);
    }
    delta.is_finite().then_some(delta)
}

async fn context(
    store: &Store,
    _config: &Config,
    rounds: Option<i64>,
    revision: u64,
) -> Result<StatsContext> {
    let latest_scoreboard = store.latest_scoreboard().await?;
    let latest_game_round = latest_scoreboard
        .as_ref()
        .and_then(|snapshot| snapshot.game_round)
        .or(sqlx::query_scalar::<_, Option<i64>>(
            "SELECT MAX(round) FROM service_round_observations",
        )
        .fetch_one(&store.pool)
        .await?);
    let rounds = rounds.unwrap_or(10).clamp(1, 1000);
    let to_round = latest_game_round.unwrap_or(0);
    let from_round = latest_game_round
        .map(|round| (round - rounds + 1).max(0))
        .unwrap_or(0);
    let round_time_secs = latest_scoreboard
        .as_ref()
        .and_then(|snapshot| snapshot.payload.game.as_ref())
        .and_then(|game| game.round_time_secs);
    Ok(StatsContext {
        meta: StatsMeta {
            generated_at: Utc::now(),
            from_round,
            to_round,
            latest_game_round,
            config_revision: revision,
            coverage: BTreeMap::from([
                (
                    "occurrences".to_owned(),
                    "complete_for_current_clients".to_owned(),
                ),
                ("points".to_owned(), "typed_with_legacy_backfill".to_owned()),
                (
                    "service_history".to_owned(),
                    "bounded_upstream_observations".to_owned(),
                ),
                ("tulip".to_owned(), "recent_windows".to_owned()),
                ("statuses".to_owned(), "latest_observations".to_owned()),
            ]),
        },
        round_time_secs,
        latest_scoreboard,
    })
}
