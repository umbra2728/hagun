use std::{
    collections::{BTreeMap, HashSet},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use futures::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::Value;
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;

use crate::{
    checksystem::{Checksystem, SubmissionOutcome},
    config::ChecksystemConfig,
    hackerdom::HackerDom,
    health::HealthTracker,
    store::{StolenFlagEvent, Store},
};
use hagun_core::model::{
    ChecksystemCollection, FlagRecord, GameMetadata, NormalizedScoreboard, ServiceRound,
    ServiceScore, TeamScore,
};

pub const STATE_PATH: &str = "/state";
pub const WEBSOCKET_PATH: &str = "/ws";

pub struct Mctf {
    http: reqwest::Client,
    scoreboard_url: String,
    submission_protocol: HackerDom,
    seen_observations: tokio::sync::Mutex<HashSet<(String, String, String)>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BoardState {
    config: BoardConfig,
    state: GameState,
    scores: BTreeMap<String, BTreeMap<String, ScoreEntry>>,
    statuses: BTreeMap<String, BTreeMap<String, StatusEntry>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BoardConfig {
    game_start_time: Option<String>,
    round_length: Option<u64>,
    services: Vec<String>,
    teams: Vec<BoardTeam>,
}

#[derive(Debug, Deserialize)]
struct BoardTeam {
    name: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GameState {
    game_started: bool,
    game_ended: bool,
    current_round: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScoreEntry {
    score: Option<f64>,
    stolen_flags: Option<i64>,
    lost_flags: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct StatusEntry {
    status: Option<String>,
    sla: Option<f64>,
}

pub struct MctfLive {
    endpoint: reqwest::Url,
}

struct ParsedAttack {
    attacker_id: String,
    victim_id: String,
    service_id: String,
    payload: Value,
}

impl Mctf {
    pub fn new(config: &ChecksystemConfig) -> Result<Self> {
        Ok(Self {
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(20))
                .build()?,
            scoreboard_url: config
                .scoreboard_url
                .clone()
                .context("MCTF scoreboard_url is missing")?
                .trim_end_matches('/')
                .to_owned(),
            submission_protocol: HackerDom::new(config)?,
            seen_observations: tokio::sync::Mutex::new(HashSet::new()),
        })
    }

    fn endpoint(&self, path: &str) -> String {
        format!("{}{path}", self.scoreboard_url)
    }

    async fn fetch_state(&self) -> Result<BoardState> {
        let response = self.http.get(self.endpoint(STATE_PATH)).send().await?;
        let status = response.status();
        let body = response.text().await?;
        if !status.is_success() {
            bail!("MCTF state returned {status}: {body}");
        }
        serde_json::from_str(&body).with_context(|| format!("invalid MCTF state JSON: {body}"))
    }
}

#[async_trait]
impl Checksystem for Mctf {
    async fn submit(&self, flags: &[FlagRecord]) -> Result<Vec<SubmissionOutcome>> {
        self.submission_protocol.submit(flags).await
    }

    async fn scoreboard(&self) -> Result<(Option<i64>, NormalizedScoreboard)> {
        let state = self.fetch_state().await?;
        let round = state.state.current_round;
        Ok((round, normalize_scoreboard(&state)?))
    }

    async fn collect(&self) -> Result<ChecksystemCollection> {
        let state = self.fetch_state().await?;
        let round = state.state.current_round;
        let scoreboard = normalize_scoreboard(&state)?;
        let mut service_rounds = normalize_service_rounds(&state)?;
        let seen = self.seen_observations.lock().await;
        service_rounds.retain(|observation| !seen.contains(&observation_key(observation)));
        drop(seen);
        Ok(ChecksystemCollection {
            game_round: round,
            scoreboard,
            service_rounds,
            metrics: Vec::new(),
        })
    }

    async fn collection_stored(&self, collection: &ChecksystemCollection) {
        let mut seen = self.seen_observations.lock().await;
        seen.extend(collection.service_rounds.iter().map(observation_key));
    }
}

impl MctfLive {
    pub fn new(scoreboard_url: &str) -> Result<Self> {
        let mut endpoint = reqwest::Url::parse(&format!(
            "{}{WEBSOCKET_PATH}",
            scoreboard_url.trim_end_matches('/')
        ))?;
        match endpoint.scheme() {
            "http" => endpoint
                .set_scheme("ws")
                .map_err(|()| anyhow::anyhow!("cannot convert MCTF URL to WebSocket"))?,
            "https" => endpoint
                .set_scheme("wss")
                .map_err(|()| anyhow::anyhow!("cannot convert MCTF URL to WebSocket"))?,
            "ws" | "wss" => {}
            scheme => bail!("unsupported MCTF WebSocket scheme: {scheme}"),
        }
        Ok(Self { endpoint })
    }

    pub async fn collect_connection(&self, store: &Store, health: &HealthTracker) -> Result<()> {
        let (mut websocket, _) = tokio::time::timeout(
            Duration::from_secs(20),
            tokio_tungstenite::connect_async(self.endpoint.as_str()),
        )
        .await
        .context("MCTF events WebSocket connection timed out")??;
        health.success("mctf_live");
        while let Some(message) = websocket.next().await {
            match message? {
                Message::Text(body) => {
                    let event: Value = serde_json::from_slice(body.as_bytes())
                        .context("invalid MCTF WebSocket event JSON")?;
                    let attack = match parse_attack(&event) {
                        Ok(Some(attack)) => attack,
                        Ok(None) => continue,
                        Err(error) => {
                            tracing::warn!(%error, "skipping malformed MCTF attack event");
                            continue;
                        }
                    };
                    let game_round = store
                        .latest_scoreboard()
                        .await?
                        .and_then(|snapshot| snapshot.game_round);
                    store
                        .record_stolen_flag_event(
                            Uuid::new_v4(),
                            StolenFlagEvent {
                                source: "mctf_live",
                                game_round,
                                attacker_id: &attack.attacker_id,
                                victim_id: &attack.victim_id,
                                task_id: &attack.service_id,
                                attacker_delta: None,
                                payload: &attack.payload,
                            },
                        )
                        .await?;
                    health.success("mctf_live");
                }
                Message::Ping(payload) => {
                    websocket.send(Message::Pong(payload)).await?;
                }
                Message::Close(_) => return Ok(()),
                _ => {}
            }
        }
        bail!("MCTF events WebSocket closed")
    }
}

fn normalize_scoreboard(state: &BoardState) -> Result<NormalizedScoreboard> {
    let mut teams = BTreeMap::new();
    for (team_index, team) in state.config.teams.iter().enumerate() {
        let team_id = team_index.to_string();
        let team_scores = state
            .scores
            .get(&team_id)
            .with_context(|| format!("MCTF scores are missing team {team_id}"))?;
        let team_statuses = state
            .statuses
            .get(&team_id)
            .with_context(|| format!("MCTF statuses are missing team {team_id}"))?;
        let mut total = 0.0;
        let mut services = BTreeMap::new();
        for (service_index, service_name) in state.config.services.iter().enumerate() {
            let service_id = service_index.to_string();
            let score = team_scores.get(&service_id).with_context(|| {
                format!("MCTF scores are missing team {team_id} service {service_id}")
            })?;
            let status = team_statuses.get(&service_id).with_context(|| {
                format!("MCTF statuses are missing team {team_id} service {service_id}")
            })?;
            let flag_points = score.score.unwrap_or_default();
            let sla = status.sla.unwrap_or_default();
            total += flag_points * sla;
            let mut metrics = BTreeMap::from([("score".to_owned(), flag_points)]);
            if let Some(code) = status.status.as_deref().and_then(status_code) {
                metrics.insert("status".to_owned(), code as f64);
            }
            services.insert(
                service_name.clone(),
                ServiceScore {
                    attack: score.stolen_flags.map(|value| value as f64),
                    defense: score.lost_flags.map(|value| value as f64),
                    sla: Some(sla * 100.0),
                    metrics,
                },
            );
        }
        teams.insert(
            team.name.clone(),
            TeamScore {
                total: Some(total),
                services,
                metrics: BTreeMap::from([("team_id".to_owned(), team_index as f64)]),
            },
        );
    }
    Ok(NormalizedScoreboard {
        game: Some(GameMetadata {
            round_time_secs: state.config.round_length,
            start_time: state.config.game_start_time.clone(),
            game_running: Some(state.state.game_started && !state.state.game_ended),
            ..Default::default()
        }),
        teams,
    })
}

fn normalize_service_rounds(state: &BoardState) -> Result<Vec<ServiceRound>> {
    if !state.state.game_started {
        return Ok(Vec::new());
    }
    let Some(round) = state.state.current_round else {
        return Ok(Vec::new());
    };
    let mut observations = Vec::new();
    for (team_index, team) in state.config.teams.iter().enumerate() {
        let team_id = team_index.to_string();
        let team_scores = state
            .scores
            .get(&team_id)
            .with_context(|| format!("MCTF scores are missing team {team_id}"))?;
        let team_statuses = state
            .statuses
            .get(&team_id)
            .with_context(|| format!("MCTF statuses are missing team {team_id}"))?;
        for (service_index, service_name) in state.config.services.iter().enumerate() {
            let service_id = service_index.to_string();
            let score = team_scores.get(&service_id).with_context(|| {
                format!("MCTF scores are missing team {team_id} service {service_id}")
            })?;
            let status = team_statuses.get(&service_id).with_context(|| {
                format!("MCTF statuses are missing team {team_id} service {service_id}")
            })?;
            observations.push(ServiceRound {
                team_id: team_id.clone(),
                team_name: team.name.clone(),
                task_id: service_id.clone(),
                service_name: service_name.clone(),
                round,
                observation_id: round.to_string(),
                status: status.status.as_deref().and_then(status_code),
                stolen: score.stolen_flags,
                lost: score.lost_flags,
                score: score.score,
                checks: None,
                checks_passed: None,
            });
        }
    }
    Ok(observations)
}

fn parse_attack(event: &Value) -> Result<Option<ParsedAttack>> {
    if event.get("type").and_then(Value::as_str) != Some("STEAL_FLAG") {
        return Ok(None);
    }
    let value = event
        .get("value")
        .context("MCTF attack event is missing value")?;
    Ok(Some(ParsedAttack {
        attacker_id: json_id(value.get("thiefTeam"))?,
        victim_id: json_id(value.get("victimTeam"))?,
        service_id: json_id(value.get("service"))?,
        payload: event.clone(),
    }))
}

fn status_code(status: &str) -> Option<i64> {
    match status.to_ascii_uppercase().as_str() {
        "UP" => Some(101),
        "DOWN" => Some(102),
        "MUMBLE" => Some(103),
        "CORRUPT" => Some(104),
        _ => None,
    }
}

fn observation_key(observation: &ServiceRound) -> (String, String, String) {
    (
        observation.team_id.clone(),
        observation.task_id.clone(),
        observation.observation_id.clone(),
    )
}

fn json_id(value: Option<&Value>) -> Result<String> {
    match value {
        Some(Value::String(value)) => Ok(value.clone()),
        Some(Value::Number(value)) => Ok(value.to_string()),
        _ => bail!("MCTF attack is missing required ID"),
    }
}
