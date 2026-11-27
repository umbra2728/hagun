use std::{collections::BTreeMap, env, time::Duration};

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use reqwest::StatusCode;
use serde::Deserialize;

use crate::{
    checksystem::{Checksystem, SubmissionOutcome},
    config::ChecksystemConfig,
};
use hagun_core::model::{
    ChecksystemCollection, FlagRecord, GameMetadata, NormalizedScoreboard, ServiceRound,
    ServiceScore, TeamScore,
};

pub struct Sandcastle {
    http: reqwest::Client,
    base_url: String,
    submit_url: String,
    team_id: i64,
    team_token: String,
}

#[derive(Debug, Deserialize)]
struct SubmissionResponse {
    code: String,
}

#[derive(Deserialize)]
struct Dashboard {
    #[serde(rename = "match")]
    match_info: MatchInfo,
    round: Option<RoundInfo>,
    standings: Vec<Standing>,
    #[serde(default)]
    services: Vec<DashboardService>,
}

#[derive(Deserialize)]
struct MatchInfo {
    status: String,
    created_at: Option<String>,
}

#[derive(Deserialize)]
struct RoundInfo {
    round_number: i64,
    duration_seconds: Option<i64>,
}

#[derive(Deserialize)]
struct Standing {
    team_id: Option<i64>,
    team_name: String,
    attack: Option<f64>,
    defense: Option<f64>,
    sla: Option<f64>,
    attack_events: Option<i64>,
    defense_events: Option<i64>,
    sla_events: Option<i64>,
    total: f64,
    rank: Option<i64>,
}

#[derive(Deserialize)]
struct DashboardService {
    team_id: i64,
    team_name: String,
    service_id: i64,
    service_name: String,
    round_number: Option<i64>,
    status: String,
    #[serde(default)]
    operations: BTreeMap<String, Operation>,
    last_checked_at: Option<String>,
}

#[derive(Deserialize)]
struct Operation {
    status: String,
}

impl Sandcastle {
    pub fn new(config: &ChecksystemConfig, team_id: i64) -> Result<Self> {
        let team_token = env::var(&config.team_token_env).with_context(|| {
            format!(
                "Sandcastle team token is missing in {}",
                config.team_token_env
            )
        })?;
        Self::from_parts(
            config
                .scoreboard_url
                .clone()
                .context("Sandcastle scoreboard_url is missing")?,
            config
                .submit_url
                .clone()
                .context("Sandcastle submit_url is missing")?,
            team_id,
            team_token,
        )
    }

    fn from_parts(
        base_url: String,
        submit_url: String,
        team_id: i64,
        team_token: String,
    ) -> Result<Self> {
        if team_id <= 0 {
            bail!("Sandcastle team_id must be positive");
        }
        if team_token.is_empty() {
            bail!("Sandcastle team token cannot be empty");
        }
        Ok(Self {
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(20))
                .build()?,
            base_url: base_url.trim_end_matches('/').to_owned(),
            submit_url,
            team_id,
            team_token,
        })
    }

    fn endpoint(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    async fn submit_one(&self, flag: &str) -> Result<SubmissionOutcome> {
        let response = self
            .http
            .post(&self.submit_url)
            .bearer_auth(&self.team_token)
            .json(&serde_json::json!({"team_id": self.team_id, "flag": flag}))
            .send()
            .await?;
        let status = response.status();
        let body = response.text().await?;
        let verdict: SubmissionResponse = serde_json::from_str(&body)
            .with_context(|| format!("invalid Sandcastle submission response: {body}"))?;
        if verdict.code == "UNAUTHORIZED" {
            bail!("Sandcastle submission authentication failed: {body}");
        }
        if let Some(expected) = expected_submission_status(&verdict.code)
            && status != expected
        {
            bail!(
                "Sandcastle {} verdict returned unexpected HTTP {status}: {body}",
                verdict.code
            );
        }
        Ok(submission_outcome(&verdict.code, body))
    }

    async fn fetch_collection(&self) -> Result<ChecksystemCollection> {
        let response = self
            .http
            .get(self.endpoint("/api/dashboard"))
            .send()
            .await?;
        let status = response.status();
        let body = response.text().await?;
        if !status.is_success() {
            bail!("Sandcastle dashboard returned {status}: {body}");
        }
        let dashboard: Dashboard = serde_json::from_str(&body)
            .with_context(|| format!("invalid Sandcastle dashboard JSON: {body}"))?;
        Ok(normalize_dashboard(dashboard))
    }
}

#[async_trait]
impl Checksystem for Sandcastle {
    async fn submit(&self, flags: &[FlagRecord]) -> Result<Vec<SubmissionOutcome>> {
        let mut outcomes = Vec::with_capacity(flags.len());
        for (index, flag) in flags.iter().enumerate() {
            let outcome = self.submit_one(&flag.flag).await?;
            let retry = matches!(outcome, SubmissionOutcome::Retry(_));
            outcomes.push(outcome);
            if retry {
                outcomes.extend(flags[index + 1..].iter().map(|_| {
                    SubmissionOutcome::Retry(
                        "Sandcastle submission skipped after a retryable verdict".to_owned(),
                    )
                }));
                break;
            }
        }
        Ok(outcomes)
    }

    async fn scoreboard(&self) -> Result<(Option<i64>, NormalizedScoreboard)> {
        let collection = self.fetch_collection().await?;
        Ok((collection.game_round, collection.scoreboard))
    }

    async fn collect(&self) -> Result<ChecksystemCollection> {
        self.fetch_collection().await
    }
}

fn expected_submission_status(code: &str) -> Option<StatusCode> {
    match code {
        "ACCEPTED" => Some(StatusCode::CREATED),
        "DUPLICATE" => Some(StatusCode::CONFLICT),
        "SELF_OWNED" => Some(StatusCode::FORBIDDEN),
        "EXPIRED" => Some(StatusCode::GONE),
        "MALFORMED" => Some(StatusCode::BAD_REQUEST),
        "UNKNOWN" => Some(StatusCode::NOT_FOUND),
        "UNAUTHORIZED" => Some(StatusCode::UNAUTHORIZED),
        "RATE_LIMITED" => Some(StatusCode::TOO_MANY_REQUESTS),
        "INTERNAL_ERROR" => Some(StatusCode::INTERNAL_SERVER_ERROR),
        _ => None,
    }
}

fn submission_outcome(code: &str, body: String) -> SubmissionOutcome {
    match code {
        "ACCEPTED" => {
            SubmissionOutcome::Accepted(format!("Flag accepted; Sandcastle response: {body}"))
        }
        "DUPLICATE" => SubmissionOutcome::Accepted(format!(
            "Flag already stolen; Sandcastle DUPLICATE response: {body}"
        )),
        "SELF_OWNED" => SubmissionOutcome::Rejected(format!(
            "Flag is your own; Sandcastle SELF_OWNED response: {body}"
        )),
        "EXPIRED" => SubmissionOutcome::Rejected(format!(
            "Flag is too old; Sandcastle EXPIRED response: {body}"
        )),
        "MALFORMED" | "UNKNOWN" => {
            SubmissionOutcome::Rejected(format!("invalid flag; Sandcastle {code} response: {body}"))
        }
        "RATE_LIMITED" | "INTERNAL_ERROR" => SubmissionOutcome::Retry(body),
        _ => SubmissionOutcome::Retry(format!("Unknown Sandcastle verdict {code}: {body}")),
    }
}

fn normalize_dashboard(dashboard: Dashboard) -> ChecksystemCollection {
    let game_round = dashboard.round.as_ref().map(|round| round.round_number);
    let game = GameMetadata {
        round_time_secs: dashboard
            .round
            .as_ref()
            .and_then(|round| round.duration_seconds)
            .and_then(|seconds| u64::try_from(seconds).ok()),
        start_time: dashboard.match_info.created_at,
        game_running: Some(dashboard.match_info.status == "RUNNING"),
        ..Default::default()
    };
    let mut teams = dashboard
        .standings
        .into_iter()
        .map(|standing| {
            let metrics = [
                ("team_id", standing.team_id.map(|value| value as f64)),
                ("attack", standing.attack),
                ("defense", standing.defense),
                ("sla", standing.sla),
                (
                    "attack_events",
                    standing.attack_events.map(|value| value as f64),
                ),
                (
                    "defense_events",
                    standing.defense_events.map(|value| value as f64),
                ),
                ("sla_events", standing.sla_events.map(|value| value as f64)),
                ("rank", standing.rank.map(|value| value as f64)),
            ]
            .into_iter()
            .filter_map(|(name, value)| value.map(|value| (name.to_owned(), value)))
            .collect();
            (
                standing.team_name,
                TeamScore {
                    total: Some(standing.total),
                    services: BTreeMap::new(),
                    metrics,
                },
            )
        })
        .collect::<BTreeMap<_, _>>();
    let mut service_rounds = Vec::new();
    for service in dashboard.services {
        let check = service.operations.get("CHECK");
        let sla = check.map(|operation| operation_score(&operation.status) * 100.0);
        let mut metrics = BTreeMap::from([("up".to_owned(), operation_score(&service.status))]);
        for (name, operation) in &service.operations {
            metrics.insert(
                format!("{}_up", name.to_ascii_lowercase()),
                operation_score(&operation.status),
            );
        }
        teams
            .entry(service.team_name.clone())
            .or_default()
            .services
            .insert(
                service.service_name.clone(),
                ServiceScore {
                    attack: None,
                    defense: None,
                    sla,
                    metrics,
                },
            );
        if let Some(round) = service.round_number.or(game_round) {
            service_rounds.push(ServiceRound {
                team_id: service.team_id.to_string(),
                team_name: service.team_name,
                task_id: service.service_id.to_string(),
                service_name: service.service_name,
                round,
                observation_id: service.last_checked_at.unwrap_or_else(|| round.to_string()),
                status: None,
                stolen: None,
                lost: None,
                score: None,
                checks: check.map(|_| 1),
                checks_passed: check.map(|operation| operation_score(&operation.status) as i64),
            });
        }
    }
    ChecksystemCollection {
        game_round,
        scoreboard: NormalizedScoreboard {
            game: Some(game),
            teams,
        },
        service_rounds,
        metrics: Vec::new(),
    }
}

fn operation_score(status: &str) -> f64 {
    if status == "UP" { 1.0 } else { 0.0 }
}
