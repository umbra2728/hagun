use std::{
    collections::{BTreeMap, HashSet},
    env,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::Value;

use crate::{
    checksystem::{Checksystem, SubmissionOutcome},
    config::ChecksystemConfig,
};
use hagun_core::model::{
    ChecksystemCollection, FlagRecord, GameMetadata, NormalizedScoreboard, ServiceRound,
    ServiceScore, TeamScore,
};

pub struct HackerDom {
    http: reqwest::Client,
    submit_url: String,
    scoreboard_url: String,
    team_token: String,
    seen_observations: tokio::sync::Mutex<HashSet<(String, String, String)>>,
}

#[derive(Debug, Deserialize)]
struct Verdict {
    flag: String,
    status: bool,
    msg: String,
}

#[derive(Debug, Deserialize)]
struct ScoreboardResponse {
    round: Option<i64>,
    scoreboard: Vec<TeamEntry>,
    services: BTreeMap<String, ServiceInfo>,
    game_status: i64,
}

#[derive(Debug, Deserialize)]
struct TeamEntry {
    team_id: Value,
    name: String,
    score: Option<f64>,
    services: Vec<ServiceEntry>,
}

#[derive(Debug, Deserialize)]
struct ServiceInfo {
    name: String,
}

#[derive(Debug, Deserialize)]
struct ServiceEntry {
    id: Value,
    flags: Option<f64>,
    sflags: Option<f64>,
    fp: Option<f64>,
    sla: Option<f64>,
    status: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct HistoryRound {
    round: i64,
    scoreboard: Vec<HistoryTeam>,
}

#[derive(Debug, Deserialize)]
struct HistoryTeam {
    id: Value,
    services: Vec<HistoryService>,
}

#[derive(Debug, Deserialize)]
struct HistoryService {
    flags: Option<i64>,
    sflags: Option<i64>,
    fp: Option<f64>,
    status: Option<i64>,
}

impl HackerDom {
    pub fn new(config: &ChecksystemConfig) -> Result<Self> {
        let team_token = env::var(&config.team_token_env).with_context(|| {
            format!(
                "HackerDom team token is missing in {}",
                config.team_token_env
            )
        })?;
        Ok(Self {
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(20))
                .build()?,
            submit_url: config
                .submit_url
                .clone()
                .context("HackerDom submit_url is missing")?,
            scoreboard_url: config
                .scoreboard_url
                .clone()
                .context("HackerDom scoreboard_url is missing")?
                .trim_end_matches('/')
                .to_owned(),
            team_token,
            seen_observations: tokio::sync::Mutex::new(HashSet::new()),
        })
    }

    fn endpoint(&self, path: &str) -> String {
        format!("{}{}", self.scoreboard_url, path)
    }

    async fn get_json<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        let response = self.http.get(self.endpoint(path)).send().await?;
        let status = response.status();
        let body = response.text().await?;
        if !status.is_success() {
            bail!("HackerDom {path} returned {status}: {body}");
        }
        serde_json::from_str(&body).with_context(|| format!("invalid HackerDom JSON at {path}"))
    }

    async fn current_scoreboard(&self) -> Result<ScoreboardResponse> {
        self.get_json("/scoreboard.json").await
    }
}

#[async_trait]
impl Checksystem for HackerDom {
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
            bail!("HackerDom submission returned {status}: {body}");
        }
        let verdicts: Vec<Verdict> = serde_json::from_str(&body)
            .with_context(|| format!("invalid HackerDom verdicts: {body}"))?;
        if verdicts.len() != flags.len() {
            bail!(
                "HackerDom returned {} verdicts for {} flags",
                verdicts.len(),
                flags.len()
            );
        }
        for (expected, verdict) in flags.iter().zip(&verdicts) {
            if expected.flag != verdict.flag {
                bail!("HackerDom verdict order does not match submitted flags");
            }
        }
        Ok(verdicts
            .into_iter()
            .map(|verdict| submission_outcome(verdict.status, verdict.msg))
            .collect())
    }

    async fn scoreboard(&self) -> Result<(Option<i64>, NormalizedScoreboard)> {
        let response = self.current_scoreboard().await?;
        let normalized = normalize_scoreboard(&response)?;
        Ok((response.round, normalized))
    }

    async fn collect(&self) -> Result<ChecksystemCollection> {
        let (scoreboard, history) = tokio::try_join!(
            self.current_scoreboard(),
            self.get_json::<Vec<HistoryRound>>("/history/scoreboard.json"),
        )?;
        let normalized = normalize_scoreboard(&scoreboard)?;
        let service_names = scoreboard
            .services
            .iter()
            .map(|(id, service)| (id.clone(), service.name.clone()))
            .collect::<BTreeMap<_, _>>();
        let mut service_ids = service_names.keys().cloned().collect::<Vec<_>>();
        service_ids.sort_by(
            |left, right| match (left.parse::<u64>(), right.parse::<u64>()) {
                (Ok(left), Ok(right)) => left.cmp(&right),
                (Ok(_), Err(_)) => std::cmp::Ordering::Less,
                (Err(_), Ok(_)) => std::cmp::Ordering::Greater,
                (Err(_), Err(_)) => left.cmp(right),
            },
        );
        let team_names = scoreboard
            .scoreboard
            .iter()
            .map(|team| Ok((json_id(&team.team_id)?, team.name.clone())))
            .collect::<Result<BTreeMap<_, _>>>()?;
        let mut service_rounds = Vec::new();
        for history_round in history {
            for team in history_round.scoreboard {
                let team_id = json_id(&team.id)?;
                let team_name = team_names
                    .get(&team_id)
                    .cloned()
                    .unwrap_or_else(|| team_id.clone());
                for (index, service) in team.services.into_iter().enumerate() {
                    let task_id = service_ids.get(index).cloned().with_context(|| {
                        format!(
                            "HackerDom history has no service id at index {index} for round {}",
                            history_round.round
                        )
                    })?;
                    let service_name = service_names
                        .get(&task_id)
                        .cloned()
                        .unwrap_or_else(|| task_id.clone());
                    service_rounds.push(ServiceRound {
                        team_id: team_id.clone(),
                        team_name: team_name.clone(),
                        task_id: task_id.clone(),
                        service_name,
                        round: history_round.round,
                        observation_id: history_round.round.to_string(),
                        status: service.status,
                        stolen: service.flags,
                        lost: service.sflags,
                        score: service.fp,
                        checks: None,
                        checks_passed: None,
                    });
                }
            }
        }
        let seen = self.seen_observations.lock().await;
        service_rounds.retain(|observation| !seen.contains(&observation_key(observation)));
        Ok(ChecksystemCollection {
            game_round: scoreboard.round,
            scoreboard: normalized,
            service_rounds,
            metrics: Vec::new(),
        })
    }

    async fn collection_stored(&self, collection: &ChecksystemCollection) {
        let mut seen = self.seen_observations.lock().await;
        seen.extend(collection.service_rounds.iter().map(observation_key));
    }
}

fn normalize_scoreboard(response: &ScoreboardResponse) -> Result<NormalizedScoreboard> {
    let mut teams = BTreeMap::new();
    for team in &response.scoreboard {
        let mut services = BTreeMap::new();
        for service in &team.services {
            let id = json_id(&service.id)?;
            let service_name = response
                .services
                .get(&id)
                .map(|info| info.name.clone())
                .unwrap_or(id);
            let mut metrics = BTreeMap::new();
            if let Some(fp) = service.fp {
                metrics.insert("fp".to_owned(), fp);
            }
            if let Some(status) = service.status {
                metrics.insert("status".to_owned(), status as f64);
            }
            services.insert(
                service_name,
                ServiceScore {
                    attack: service.flags,
                    defense: service.sflags,
                    sla: service.sla,
                    metrics,
                },
            );
        }
        teams.insert(
            team.name.clone(),
            TeamScore {
                total: team.score,
                services,
                metrics: Default::default(),
            },
        );
    }
    Ok(NormalizedScoreboard {
        game: Some(GameMetadata {
            game_running: Some(response.game_status == 1),
            ..Default::default()
        }),
        teams,
    })
}

fn submission_outcome(status: bool, message: String) -> SubmissionOutcome {
    if status {
        return SubmissionOutcome::Accepted(message);
    }
    let normalized = message.to_ascii_lowercase();
    if normalized.contains("you already submitted this flag") {
        return SubmissionOutcome::Accepted(message);
    }
    if ["invalid or own flag", "no such flag", "flag is too old"]
        .iter()
        .any(|verdict| normalized.contains(verdict))
    {
        return SubmissionOutcome::Rejected(message);
    }
    SubmissionOutcome::Retry(message)
}

fn observation_key(observation: &ServiceRound) -> (String, String, String) {
    (
        observation.team_id.clone(),
        observation.task_id.clone(),
        observation.observation_id.clone(),
    )
}

fn json_id(value: &Value) -> Result<String> {
    match value {
        Value::String(value) if !value.is_empty() => Ok(value.clone()),
        Value::Number(value) => Ok(value.to_string()),
        _ => bail!("HackerDom response contains an invalid id"),
    }
}
