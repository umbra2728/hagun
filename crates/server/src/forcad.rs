use std::{
    collections::{BTreeMap, HashSet},
    env,
};

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use futures::{StreamExt, stream};
use serde::Deserialize;
use serde_json::Value;

use crate::{
    checksystem::{Checksystem, SubmissionOutcome},
    config::ChecksystemConfig,
};
use hagun_core::model::{
    ChecksystemCollection, FlagRecord, GameMetadata, MetricSample, NormalizedScoreboard,
    ServiceRound, ServiceScore, TeamScore,
};

pub struct ForcAD {
    http: reqwest::Client,
    submit_url: String,
    scoreboard_url: String,
    team_token: String,
    seen_observations: tokio::sync::Mutex<HashSet<(String, String, String)>>,
}

#[derive(Debug, Deserialize)]
struct Verdict {
    flag: String,
    msg: String,
}

impl ForcAD {
    pub fn new(config: &ChecksystemConfig) -> Result<Self> {
        let team_token = env::var(&config.team_token_env).with_context(|| {
            format!("ForcAD team token is missing in {}", config.team_token_env)
        })?;
        Ok(Self {
            http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(20))
                .build()?,
            submit_url: config
                .submit_url
                .clone()
                .context("ForcAD submit_url is missing")?,
            scoreboard_url: config
                .scoreboard_url
                .clone()
                .context("ForcAD scoreboard_url is missing")?
                .trim_end_matches('/')
                .to_owned(),
            team_token,
            seen_observations: tokio::sync::Mutex::new(HashSet::new()),
        })
    }

    fn endpoint(&self, path: &str) -> String {
        format!("{}{}", self.scoreboard_url, path)
    }

    async fn get_json(&self, path: &str) -> Result<Value> {
        let response = self.http.get(self.endpoint(path)).send().await?;
        let status = response.status();
        let body = response.text().await?;
        if !status.is_success() {
            bail!("ForcAD {path} returned {status}: {body}");
        }
        serde_json::from_str(&body).with_context(|| format!("invalid ForcAD JSON at {path}"))
    }

    async fn get_text(&self, path: &str) -> Result<String> {
        let response = self.http.get(self.endpoint(path)).send().await?;
        let status = response.status();
        let body = response.text().await?;
        if !status.is_success() {
            bail!("ForcAD {path} returned {status}: {body}");
        }
        Ok(body)
    }
}

#[async_trait]
impl Checksystem for ForcAD {
    async fn submit(&self, flags: &[FlagRecord]) -> Result<Vec<SubmissionOutcome>> {
        let values = flags
            .iter()
            .map(|flag| flag.flag.clone())
            .collect::<Vec<_>>();
        let response = self
            .http
            .put(&self.submit_url)
            .header("X-Team-Token", &self.team_token)
            .json(&values)
            .send()
            .await?;
        let status = response.status();
        let body = response.text().await?;
        if !status.is_success() {
            bail!("ForcAD submission returned {status}: {body}");
        }
        let verdicts: Vec<Verdict> = serde_json::from_str(&body)
            .with_context(|| format!("invalid ForcAD verdicts: {body}"))?;
        if verdicts.len() != flags.len() {
            bail!(
                "ForcAD returned {} verdicts for {} flags",
                verdicts.len(),
                flags.len()
            );
        }
        for (expected, verdict) in flags.iter().zip(&verdicts) {
            if expected.flag != verdict.flag {
                bail!("ForcAD verdict order does not match submitted flags");
            }
        }
        Ok(verdicts
            .into_iter()
            .map(|verdict| submission_outcome(verdict.msg))
            .collect())
    }

    async fn scoreboard(&self) -> Result<(Option<i64>, NormalizedScoreboard)> {
        let collection = self.collect().await?;
        Ok((collection.game_round, collection.scoreboard))
    }

    async fn collect(&self) -> Result<ChecksystemCollection> {
        let (config, standings, teams, tasks) = tokio::try_join!(
            self.get_json("/api/client/config/"),
            self.get_json("/api/client/ctftime/"),
            self.get_json("/api/client/teams/"),
            self.get_json("/api/client/tasks/"),
        )?;
        let config_round = config.get("real_round").and_then(value_as_i64);
        let game = GameMetadata {
            hardness: config.get("game_hardness").and_then(value_as_f64),
            inflation: config.get("inflation").and_then(Value::as_bool),
            round_time_secs: config
                .get("round_time")
                .and_then(value_as_i64)
                .map(|value| value as u64),
            flag_lifetime_rounds: config
                .get("flag_lifetime")
                .and_then(value_as_i64)
                .map(|value| value as u64),
            start_time: config
                .get("start_time")
                .and_then(Value::as_str)
                .map(str::to_owned),
            game_running: config.get("game_running").and_then(Value::as_bool),
        };
        let mut latest_round = None;
        let totals = standings
            .as_array()
            .context("ForcAD ctftime response must be an array")?
            .iter()
            .filter_map(|entry| {
                Some((
                    entry.get("team")?.as_str()?.to_owned(),
                    entry.get("score").and_then(value_as_f64)?,
                ))
            })
            .collect::<BTreeMap<_, _>>();
        let team_entries = teams
            .as_array()
            .context("ForcAD teams response must be an array")?;
        let task_names = tasks
            .as_array()
            .context("ForcAD tasks response must be an array")?
            .iter()
            .filter_map(|task| {
                Some((
                    json_id(task.get("id")?)?,
                    task.get("name")?.as_str()?.to_owned(),
                ))
            })
            .collect::<BTreeMap<_, _>>();
        let histories = stream::iter(team_entries.iter().cloned().enumerate().map(
            |(index, team)| async move {
                let id = team
                    .get("id")
                    .and_then(json_id)
                    .context("ForcAD team is missing id")?;
                let history = self.get_json(&format!("/api/client/teams/{id}/")).await?;
                Ok::<_, anyhow::Error>((index, (id, history)))
            },
        ))
        .buffer_unordered(8)
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .collect::<Result<BTreeMap<_, _>>>()?;
        let mut normalized = NormalizedScoreboard {
            game: Some(game),
            teams: BTreeMap::new(),
        };
        let mut service_rounds = Vec::new();
        for (index, team) in team_entries.iter().enumerate() {
            let name = team
                .get("name")
                .and_then(Value::as_str)
                .context("ForcAD team is missing name")?;
            let (id, history) = histories
                .get(&index)
                .context("ForcAD history result is missing")?;
            let records = history
                .as_array()
                .context("ForcAD team history must be an array")?;
            let mut latest = BTreeMap::<String, &Value>::new();
            for record in records {
                let round = record.get("round").and_then(value_as_i64);
                if let Some(round) = round {
                    latest_round =
                        Some(latest_round.map_or(round, |current: i64| current.max(round)));
                }
                let Some(task_id) = record.get("task_id").and_then(json_id) else {
                    continue;
                };
                if let Some(round) = round {
                    let service_name = task_names
                        .get(&task_id)
                        .cloned()
                        .unwrap_or_else(|| task_id.clone());
                    service_rounds.push(ServiceRound {
                        team_id: id.clone(),
                        team_name: name.to_owned(),
                        task_id: task_id.clone(),
                        service_name,
                        round,
                        observation_id: record
                            .get("timestamp")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                            .unwrap_or_else(|| round.to_string()),
                        status: record.get("status").and_then(value_as_i64),
                        stolen: record.get("stolen").and_then(value_as_i64),
                        lost: record.get("lost").and_then(value_as_i64),
                        score: record.get("score").and_then(value_as_f64),
                        checks: record.get("checks").and_then(value_as_i64),
                        checks_passed: record.get("checks_passed").and_then(value_as_i64),
                    });
                }
                let replace = latest.get(&task_id).is_none_or(|current| {
                    record
                        .get("round")
                        .and_then(value_as_i64)
                        .unwrap_or_default()
                        > current
                            .get("round")
                            .and_then(value_as_i64)
                            .unwrap_or_default()
                });
                if replace {
                    latest.insert(task_id, record);
                }
            }
            let mut services = BTreeMap::new();
            for (task_id, record) in latest {
                let service_name = task_names.get(&task_id).cloned().unwrap_or(task_id);
                let checks = record.get("checks").and_then(value_as_f64);
                let passed = record.get("checks_passed").and_then(value_as_f64);
                let sla = match (checks, passed) {
                    (Some(checks), Some(passed)) if checks > 0.0 => Some(passed * 100.0 / checks),
                    _ => None,
                };
                let mut metrics = BTreeMap::new();
                for field in ["status", "score", "checks", "checks_passed", "round"] {
                    if let Some(value) = record.get(field).and_then(value_as_f64) {
                        metrics.insert(field.to_owned(), value);
                    }
                }
                services.insert(
                    service_name,
                    ServiceScore {
                        attack: record.get("stolen").and_then(value_as_f64),
                        defense: record.get("lost").and_then(value_as_f64),
                        sla,
                        metrics,
                    },
                );
            }
            normalized.teams.insert(
                name.to_owned(),
                TeamScore {
                    total: totals.get(name).copied(),
                    services,
                    metrics: Default::default(),
                },
            );
        }
        let metrics = self
            .get_text("/api/http-receiver/metrics")
            .await
            .map(|body| parse_metrics(&body))
            .unwrap_or_default();
        let seen = self.seen_observations.lock().await;
        service_rounds.retain(|observation| !seen.contains(&observation_key(observation)));
        Ok(ChecksystemCollection {
            game_round: latest_round.or(config_round),
            scoreboard: normalized,
            service_rounds,
            metrics,
        })
    }

    async fn collection_stored(&self, collection: &ChecksystemCollection) {
        let mut seen = self.seen_observations.lock().await;
        seen.extend(collection.service_rounds.iter().map(observation_key));
    }
}

fn observation_key(observation: &ServiceRound) -> (String, String, String) {
    (
        observation.team_id.clone(),
        observation.task_id.clone(),
        observation.observation_id.clone(),
    )
}

fn submission_outcome(message: String) -> SubmissionOutcome {
    let normalized = message.to_ascii_lowercase();
    if normalized.contains("flag accepted")
        || normalized.contains("flag already stolen")
        || normalized.contains("already stolen")
    {
        return SubmissionOutcome::Accepted(message);
    }
    if normalized.contains("service is down") || normalized.contains("service down") {
        return SubmissionOutcome::Retry(message);
    }
    if [
        "your own",
        "own flag",
        "too old",
        "flag expired",
        "flag is expired",
        "expired flag",
        "flag has expired",
        "invalid flag",
        "flag is invalid",
        "flag invalid",
        "flag is not valid",
        "malformed flag",
    ]
    .iter()
    .any(|verdict| normalized.contains(verdict))
    {
        return SubmissionOutcome::Rejected(message);
    }
    SubmissionOutcome::Retry(message)
}

fn parse_metrics(body: &str) -> Vec<MetricSample> {
    body.lines()
        .filter(|line| line.starts_with("forcad_") && !line.contains("_created"))
        .filter_map(|line| {
            let (series, value) = line.rsplit_once(' ')?;
            let value = value.parse().ok()?;
            let (metric, labels) = match series.split_once('{') {
                Some((metric, labels)) => (
                    metric.to_owned(),
                    Some(labels.trim_end_matches('}').to_owned()),
                ),
                None => (series.to_owned(), None),
            };
            Some(MetricSample {
                metric,
                labels,
                value,
            })
        })
        .collect()
}

fn json_id(value: &Value) -> Option<String> {
    match value {
        Value::String(value) => Some(value.clone()),
        Value::Number(value) => Some(value.to_string()),
        _ => None,
    }
}

fn value_as_f64(value: &Value) -> Option<f64> {
    match value {
        Value::Number(value) => value.as_f64(),
        Value::String(value) => value.parse().ok(),
        _ => None,
    }
}

fn value_as_i64(value: &Value) -> Option<i64> {
    match value {
        Value::Number(value) => value.as_i64(),
        Value::String(value) => value.parse().ok(),
        _ => None,
    }
}
