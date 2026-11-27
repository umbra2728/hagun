use std::{
    collections::{BTreeMap, HashSet},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::Value;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    time::timeout,
};

use crate::{
    checksystem::{Checksystem, SubmissionOutcome},
    config::ChecksystemConfig,
};
use hagun_core::model::{
    ChecksystemCollection, FlagRecord, NormalizedScoreboard, ServiceRound, ServiceScore, TeamScore,
};

const IO_TIMEOUT: Duration = Duration::from_secs(20);
const SCOREBOARD_PATH: &str = "/competition/scoreboard.json";
const STATUS_PATH: &str = "/competition/status.json";

pub struct Faust {
    http: reqwest::Client,
    submission_addr: String,
    scoreboard_url: String,
    seen_observations: tokio::sync::Mutex<HashSet<(String, String, String)>>,
}

#[derive(Debug, Deserialize)]
struct ScoreboardResponse {
    tick: i64,
    teams: Vec<ScoreboardTeam>,
}

#[derive(Debug, Deserialize)]
struct ScoreboardTeam {
    name: String,
    services: Vec<ScoreboardService>,
    total: f64,
}

#[derive(Debug, Deserialize)]
struct ScoreboardService {
    status: Value,
    offense: f64,
    defense: f64,
    sla: f64,
}

#[derive(Debug, Deserialize)]
struct StatusResponse {
    ticks: Vec<i64>,
    teams: Vec<StatusTeam>,
    services: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct StatusTeam {
    id: i64,
    name: String,
    ticks: Vec<Vec<Value>>,
}

impl Faust {
    pub fn new(config: &ChecksystemConfig) -> Result<Self> {
        let submission_addr = normalize_submission_addr(
            config
                .submit_url
                .as_deref()
                .context("FAUST submit_url is missing")?,
        )?;
        let scoreboard_url = config
            .scoreboard_url
            .as_deref()
            .context("FAUST scoreboard_url is missing")?
            .trim_end_matches('/')
            .to_owned();
        let url =
            reqwest::Url::parse(&scoreboard_url).context("FAUST scoreboard_url is invalid")?;
        if !matches!(url.scheme(), "http" | "https") {
            bail!("FAUST scoreboard_url must use HTTP or HTTPS");
        }
        Ok(Self {
            http: reqwest::Client::builder().timeout(IO_TIMEOUT).build()?,
            submission_addr,
            scoreboard_url,
            seen_observations: tokio::sync::Mutex::new(HashSet::new()),
        })
    }

    fn endpoint(&self, path: &str) -> String {
        format!("{}{}", self.scoreboard_url, path)
    }

    async fn get_json<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        let response = self
            .http
            .get(self.endpoint(path))
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await?;
        let status = response.status();
        let body = response.text().await?;
        if !status.is_success() {
            bail!("FAUST {path} returned {status}: {body}");
        }
        serde_json::from_str(&body).with_context(|| format!("invalid FAUST JSON at {path}"))
    }
}

#[async_trait]
impl Checksystem for Faust {
    async fn submit(&self, flags: &[FlagRecord]) -> Result<Vec<SubmissionOutcome>> {
        if flags.is_empty() {
            return Ok(Vec::new());
        }
        let stream = timeout(IO_TIMEOUT, TcpStream::connect(&self.submission_addr))
            .await
            .context("FAUST submission connection timed out")??;
        let mut stream = BufReader::new(stream);
        let mut outcomes = Vec::with_capacity(flags.len());
        let mut banner_pending = true;
        for flag in flags {
            if !valid_protocol_flag(&flag.flag) {
                outcomes.push(SubmissionOutcome::Rejected(
                    "flag is empty or contains whitespace/newline".to_owned(),
                ));
                continue;
            }
            timeout(IO_TIMEOUT, async {
                stream.get_mut().write_all(flag.flag.as_bytes()).await?;
                stream.get_mut().write_all(b"\n").await?;
                stream.get_mut().flush().await
            })
            .await
            .context("FAUST submission write timed out")??;
            loop {
                let mut line = Vec::new();
                let read = timeout(IO_TIMEOUT, stream.read_until(b'\n', &mut line))
                    .await
                    .context("FAUST submission read timed out")??;
                if read == 0 {
                    bail!("FAUST submission server closed the connection before a verdict");
                }
                if !line.ends_with(b"\n") {
                    bail!("FAUST submission returned an unterminated verdict");
                }
                if banner_pending && line == b"\n" {
                    banner_pending = false;
                    continue;
                }
                if banner_pending && !has_response_prefix(&line, &flag.flag) {
                    continue;
                }
                banner_pending = false;
                outcomes.push(parse_submission_response(&flag.flag, &line)?);
                break;
            }
        }
        Ok(outcomes)
    }

    async fn scoreboard(&self) -> Result<(Option<i64>, NormalizedScoreboard)> {
        let collection = self.collect().await?;
        Ok((collection.game_round, collection.scoreboard))
    }

    async fn collect(&self) -> Result<ChecksystemCollection> {
        let (scoreboard, status) = tokio::try_join!(
            self.get_json::<ScoreboardResponse>(SCOREBOARD_PATH),
            self.get_json::<StatusResponse>(STATUS_PATH),
        )?;
        let normalized = normalize_scoreboard(&scoreboard, &status.services)?;
        let mut service_rounds = normalize_service_rounds(&status)?;
        let seen = self.seen_observations.lock().await;
        service_rounds.retain(|observation| !seen.contains(&observation_key(observation)));
        drop(seen);
        Ok(ChecksystemCollection {
            game_round: Some(scoreboard.tick),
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

fn normalize_submission_addr(value: &str) -> Result<String> {
    let address = value.strip_prefix("tcp://").unwrap_or(value);
    if address.is_empty()
        || address.contains('/')
        || address.chars().any(char::is_whitespace)
        || address.matches(':').count() == 0
    {
        bail!("FAUST submit_url must be a TCP host:port address");
    }
    let (host, port) = address
        .rsplit_once(':')
        .context("FAUST submit_url must include a TCP port")?;
    if host.is_empty() || port.parse::<u16>().ok().filter(|port| *port != 0).is_none() {
        bail!("FAUST submit_url must be a valid TCP host:port address");
    }
    Ok(address.to_owned())
}

fn valid_protocol_flag(flag: &str) -> bool {
    !flag.is_empty()
        && !flag
            .bytes()
            .any(|byte| matches!(byte, b' ' | b'\t' | b'\n' | b'\r'))
}

fn has_response_prefix(line: &[u8], flag: &str) -> bool {
    line.strip_prefix(flag.as_bytes())
        .is_some_and(|rest| matches!(rest.first(), Some(b' ' | b'\t')))
}

fn parse_submission_response(flag: &str, line: &[u8]) -> Result<SubmissionOutcome> {
    let line = line
        .strip_suffix(b"\n")
        .context("FAUST verdict must end with a newline")?;
    let rest = line
        .strip_prefix(flag.as_bytes())
        .context("FAUST verdict does not repeat the submitted flag")?;
    if !matches!(rest.first(), Some(b' ' | b'\t')) {
        bail!("FAUST verdict is missing whitespace after the flag");
    }
    let rest = rest
        .iter()
        .skip_while(|byte| matches!(byte, b' ' | b'\t'))
        .copied()
        .collect::<Vec<_>>();
    let code_len = rest
        .iter()
        .take_while(|byte| byte.is_ascii_uppercase())
        .count();
    if code_len == 0
        || rest
            .get(code_len)
            .is_some_and(|byte| !matches!(byte, b' ' | b'\t'))
    {
        bail!("FAUST verdict contains an invalid response code");
    }
    let response = String::from_utf8_lossy(line).into_owned();
    let code = &rest[..code_len];
    Ok(match code {
        b"OK" | b"DUP" => SubmissionOutcome::Accepted(response),
        b"OWN" | b"OLD" | b"INV" => SubmissionOutcome::Rejected(response),
        b"ERR" => SubmissionOutcome::Retry(response),
        _ => SubmissionOutcome::Retry(response),
    })
}

fn normalize_scoreboard(
    scoreboard: &ScoreboardResponse,
    service_names: &[String],
) -> Result<NormalizedScoreboard> {
    let mut normalized = NormalizedScoreboard::default();
    for team in &scoreboard.teams {
        if team.services.len() != service_names.len() {
            bail!(
                "FAUST team {} has {} services, but status.json declares {}",
                team.name,
                team.services.len(),
                service_names.len()
            );
        }
        let services = team
            .services
            .iter()
            .zip(service_names)
            .map(|(service, name)| {
                let mut metrics = BTreeMap::new();
                if let Some(status) = service.status.as_i64() {
                    metrics.insert("status".to_owned(), status as f64);
                }
                (
                    name.clone(),
                    ServiceScore {
                        attack: Some(service.offense),
                        defense: Some(service.defense),
                        sla: Some(service.sla),
                        metrics,
                    },
                )
            })
            .collect();
        normalized.teams.insert(
            team.name.clone(),
            TeamScore {
                total: Some(team.total),
                services,
                metrics: Default::default(),
            },
        );
    }
    Ok(normalized)
}

fn normalize_service_rounds(status: &StatusResponse) -> Result<Vec<ServiceRound>> {
    let mut observations = Vec::new();
    for team in &status.teams {
        if team.ticks.len() != status.ticks.len() {
            bail!(
                "FAUST team {} has {} tick rows, but status.json declares {} ticks",
                team.name,
                team.ticks.len(),
                status.ticks.len()
            );
        }
        for (tick, services) in status.ticks.iter().zip(&team.ticks) {
            if services.len() != status.services.len() {
                bail!(
                    "FAUST team {} tick {} has {} services, expected {}",
                    team.name,
                    tick,
                    services.len(),
                    status.services.len()
                );
            }
            for (service_name, service_status) in status.services.iter().zip(services) {
                observations.push(ServiceRound {
                    team_id: team.id.to_string(),
                    team_name: team.name.clone(),
                    task_id: service_name.clone(),
                    service_name: service_name.clone(),
                    round: *tick,
                    observation_id: tick.to_string(),
                    status: service_status.as_i64(),
                    stolen: None,
                    lost: None,
                    score: None,
                    checks: None,
                    checks_passed: None,
                });
            }
        }
    }
    Ok(observations)
}

fn observation_key(observation: &ServiceRound) -> (String, String, String) {
    (
        observation.team_id.clone(),
        observation.task_id.clone(),
        observation.observation_id.clone(),
    )
}
