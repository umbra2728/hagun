use std::{collections::BTreeMap, time::Duration};

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use serde::{Deserialize, de::DeserializeOwned};

use crate::{
    checksystem::{Checksystem, SubmissionOutcome},
    config::ChecksystemConfig,
};
use hagun_core::model::{FlagRecord, GameMetadata, NormalizedScoreboard, ServiceScore, TeamScore};

pub const PROTOCOL_SPEC_URL: &str =
    "https://github.com/themis-project/themis-finals-attack-protocol";
pub const SUPPORTED_API: &str =
    "Legacy Themis Finals numeric API; modern VolgaCTF /api/flag/v1/* is unsupported";
pub const AUTHENTICATION: &str =
    "Themis derives team identity from the request source IP; no team token is sent";
pub const SUBMIT_PATH: &str = "/api/submit";
pub const CONTEST_ROUND_PATH: &str = "/api/contest/round";
pub const CONTEST_STATE_PATH: &str = "/api/contest/state";
pub const TEAMS_PATH: &str = "/api/teams";
pub const SERVICES_PATH: &str = "/api/services";
pub const TEAM_SCORES_PATH: &str = "/api/team/scores";
pub const TEAM_SERVICES_PATH: &str = "/api/team/services";
pub const MAX_SUBMIT_BODY_BYTES: usize = 1024;
pub const MAX_FLAGS_PER_SUBMIT: usize = 25;

const CONTEST_RUNNING: i64 = 2;

pub struct Themis {
    http: reqwest::Client,
    submit_url: String,
    scoreboard_url: String,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum SubmitResponse {
    Verdicts(Vec<i64>),
    Global(i64),
}

#[derive(Debug, Deserialize)]
struct ContestRound {
    value: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct ContestState {
    value: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct Team {
    id: i64,
    name: String,
}

#[derive(Debug, Deserialize)]
struct Service {
    id: i64,
    name: String,
}

#[derive(Debug, Deserialize)]
struct ThemisTeamScore {
    team_id: i64,
    defence_points: f64,
    attack_points: f64,
}

#[derive(Debug, Deserialize)]
struct TeamServiceState {
    team_id: i64,
    service_id: i64,
    state: i64,
}

impl Themis {
    pub fn new(config: &ChecksystemConfig) -> Result<Self> {
        Ok(Self {
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(20))
                .build()?,
            submit_url: config.submit_url.clone().context(format!(
                "Themis submit_url is missing; expected endpoint {SUBMIT_PATH}; \
                     {SUPPORTED_API}; protocol: {PROTOCOL_SPEC_URL}"
            ))?,
            scoreboard_url: config
                .scoreboard_url
                .clone()
                .context("Themis scoreboard_url is missing; expected server base URL")?
                .trim_end_matches('/')
                .to_owned(),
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
            bail!("Themis {path} returned {status}: {body}");
        }
        serde_json::from_str(&body).with_context(|| format!("invalid Themis JSON at {path}"))
    }

    async fn submit_chunk(&self, flags: &[FlagRecord]) -> Result<Vec<SubmissionOutcome>> {
        let values = flags
            .iter()
            .map(|flag| flag.flag.as_str())
            .collect::<Vec<_>>();
        let body = serde_json::to_string(&values)?;
        if body.len() > MAX_SUBMIT_BODY_BYTES {
            bail!(
                "Themis submission payload is {} bytes; protocol limit is {MAX_SUBMIT_BODY_BYTES}",
                body.len()
            );
        }
        let response = self
            .http
            .post(&self.submit_url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await?;
        let status = response.status();
        let body = response.text().await?;
        let parsed = match serde_json::from_str::<SubmitResponse>(&body) {
            Ok(parsed) => parsed,
            Err(_) if !status.is_success() => {
                bail!("Themis submission returned {status}: {body}")
            }
            Err(error) => {
                return Err(error).with_context(|| format!("invalid Themis verdicts: {body}"));
            }
        };
        match parsed {
            SubmitResponse::Global(code) if (1..=7).contains(&code) => {
                Ok((0..flags.len()).map(|_| submission_outcome(code)).collect())
            }
            SubmitResponse::Global(code) => {
                bail!("Themis returned unexpected global attack result {code}")
            }
            SubmitResponse::Verdicts(verdicts) => {
                if !status.is_success() {
                    bail!("Themis submission returned {status}: {body}");
                }
                if verdicts.len() != flags.len() {
                    bail!(
                        "Themis returned {} verdicts for {} flags",
                        verdicts.len(),
                        flags.len()
                    );
                }
                Ok(verdicts.into_iter().map(submission_outcome).collect())
            }
        }
    }
}

#[async_trait]
impl Checksystem for Themis {
    async fn submit(&self, flags: &[FlagRecord]) -> Result<Vec<SubmissionOutcome>> {
        let mut outcomes = Vec::with_capacity(flags.len());
        for chunk in flags.chunks(MAX_FLAGS_PER_SUBMIT) {
            outcomes.extend(self.submit_chunk(chunk).await?);
        }
        Ok(outcomes)
    }

    async fn scoreboard(&self) -> Result<(Option<i64>, NormalizedScoreboard)> {
        let (round, contest, teams, services, scores, service_states) = tokio::try_join!(
            self.get_json::<ContestRound>(CONTEST_ROUND_PATH),
            self.get_json::<ContestState>(CONTEST_STATE_PATH),
            self.get_json::<Vec<Team>>(TEAMS_PATH),
            self.get_json::<Vec<Service>>(SERVICES_PATH),
            self.get_json::<Vec<ThemisTeamScore>>(TEAM_SCORES_PATH),
            self.get_json::<Vec<TeamServiceState>>(TEAM_SERVICES_PATH),
        )?;
        let mut scores = scores
            .into_iter()
            .map(|score| (score.team_id, score))
            .collect::<BTreeMap<_, _>>();
        let max_attack = scores
            .values()
            .fold(0.0_f64, |maximum, score| maximum.max(score.attack_points));
        let max_defence = scores
            .values()
            .fold(0.0_f64, |maximum, score| maximum.max(score.defence_points));
        let service_states = service_states
            .into_iter()
            .map(|state| ((state.team_id, state.service_id), state.state))
            .collect::<BTreeMap<_, _>>();
        let mut normalized_teams = BTreeMap::new();
        for team in teams {
            let score = scores.remove(&team.id);
            let attack = score.as_ref().map_or(0.0, |score| score.attack_points);
            let defence = score.as_ref().map_or(0.0, |score| score.defence_points);
            let total = 0.5
                * (normalized_points(attack, max_attack) + normalized_points(defence, max_defence));
            let normalized_services = services
                .iter()
                .map(|service| {
                    let state = service_states
                        .get(&(team.id, service.id))
                        .copied()
                        .unwrap_or_default();
                    (
                        service.name.clone(),
                        ServiceScore {
                            metrics: BTreeMap::from([("state".to_owned(), state as f64)]),
                            ..Default::default()
                        },
                    )
                })
                .collect();
            normalized_teams.insert(
                team.name,
                TeamScore {
                    total: Some(total),
                    services: normalized_services,
                    metrics: Default::default(),
                },
            );
        }
        Ok((
            round.value,
            NormalizedScoreboard {
                game: Some(GameMetadata {
                    game_running: contest.value.map(|state| state == CONTEST_RUNNING),
                    ..Default::default()
                }),
                teams: normalized_teams,
            },
        ))
    }
}

fn normalized_points(points: f64, maximum: f64) -> f64 {
    if maximum < 0.001 {
        0.0
    } else {
        points / maximum
    }
}

fn submission_outcome(code: i64) -> SubmissionOutcome {
    let description = match code {
        0 => "flag accepted",
        1 => "generic error",
        2 => AUTHENTICATION,
        3 => "contest has not started",
        4 => "contest is paused",
        5 => "contest is completed",
        6 => "invalid flag or request format",
        7 => "attack attempts limit exceeded",
        8 => "flag expired",
        9 => "flag belongs to the attacking team",
        10 => "flag already submitted",
        11 => "flag not found",
        12 => "attacking team service is not up",
        _ => "unknown attack result",
    };
    let message = format!("Themis attack result {code}: {description}");
    match code {
        0 | 10 => SubmissionOutcome::Accepted(message),
        6 | 8 | 9 | 11 => SubmissionOutcome::Rejected(message),
        _ => SubmissionOutcome::Retry(message),
    }
}
