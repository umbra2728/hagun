use std::time::Duration;

use anyhow::{Context, Result, bail};
use futures::StreamExt;
use serde_json::Value;
use uuid::Uuid;

use crate::{
    health::HealthTracker,
    store::{StolenFlagEvent, Store},
};

pub struct ThemisLive {
    http: reqwest::Client,
    endpoint: String,
}

#[derive(Default)]
struct SseDecoder {
    buffered: Vec<u8>,
    event: SseEvent,
}

#[derive(Default)]
struct SseEvent {
    kind: String,
    data: String,
    id: Option<u64>,
}

impl ThemisLive {
    pub fn new(scoreboard_url: &str) -> Result<Self> {
        Ok(Self {
            http: reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(20))
                .build()?,
            endpoint: format!("{}/stream/", scoreboard_url.trim_end_matches('/')),
        })
    }

    pub async fn collect_connection(&self, store: &Store, health: &HealthTracker) -> Result<()> {
        let mut last_event_id = store.latest_stolen_flag_event_id("themis_internal").await?;
        let mut request = self
            .http
            .get(&self.endpoint)
            .header(reqwest::header::ACCEPT, "text/event-stream");
        if let Some(id) = last_event_id {
            request = request.header("Last-Event-ID", id);
        }
        let response = request.send().await?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await?;
            bail!("Themis event stream returned {status}: {body}");
        }
        health.success("themis_internal");
        let mut decoder = SseDecoder::default();
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            for event in decoder.push(&chunk?)? {
                if let Some(id) = event.id {
                    last_event_id = Some(last_event_id.map_or(id, |current| current.max(id)));
                }
                if event.kind != "log" {
                    continue;
                }
                let attack = match parse_attack(&event) {
                    Ok(Some(attack)) => attack,
                    Ok(None) => continue,
                    Err(error) => {
                        tracing::warn!(%error, "skipping malformed Themis attack event");
                        continue;
                    }
                };
                store
                    .record_stolen_flag_event(
                        Uuid::from_u128(attack.event_id as u128),
                        StolenFlagEvent {
                            source: "themis_internal",
                            game_round: None,
                            attacker_id: &attack.attacker_id,
                            victim_id: &attack.victim_id,
                            task_id: &attack.service_id,
                            attacker_delta: None,
                            payload: &attack.payload,
                        },
                    )
                    .await?;
                health.success("themis_internal");
            }
        }
        bail!("Themis event stream closed")
    }
}

struct ParsedAttack {
    event_id: u64,
    attacker_id: String,
    victim_id: String,
    service_id: String,
    payload: Value,
}

fn parse_attack(event: &SseEvent) -> Result<Option<ParsedAttack>> {
    let mut payload: Value = serde_json::from_str(&event.data)?;
    if payload.get("type").and_then(Value::as_i64) != Some(4) {
        return Ok(None);
    }
    let event_id = event.id.context("Themis attack event is missing SSE id")?;
    let params = payload
        .get("params")
        .context("Themis attack event is missing params")?;
    let attacker_id = json_id(params.get("attack_team_id"))?;
    let victim_id = json_id(params.get("victim_team_id"))?;
    let service_id = json_id(params.get("service_id"))?;
    payload["_hagun_event_id"] = Value::String(event_id.to_string());
    Ok(Some(ParsedAttack {
        event_id,
        attacker_id,
        victim_id,
        service_id,
        payload,
    }))
}

impl SseDecoder {
    fn push(&mut self, chunk: &[u8]) -> Result<Vec<SseEvent>> {
        self.buffered.extend_from_slice(chunk);
        let mut events = Vec::new();
        while let Some(newline) = self.buffered.iter().position(|byte| *byte == b'\n') {
            let line = self.buffered.drain(..=newline).collect::<Vec<_>>();
            let line = std::str::from_utf8(&line[..line.len() - 1])?
                .strip_suffix('\r')
                .unwrap_or(std::str::from_utf8(&line[..line.len() - 1])?);
            if line.is_empty() {
                if !self.event.data.is_empty() {
                    events.push(std::mem::take(&mut self.event));
                }
                continue;
            }
            if line.starts_with(':') {
                continue;
            }
            let (field, value) = line.split_once(':').unwrap_or((line, ""));
            let value = value.strip_prefix(' ').unwrap_or(value);
            match field {
                "event" => self.event.kind = value.to_owned(),
                "data" => {
                    if !self.event.data.is_empty() {
                        self.event.data.push('\n');
                    }
                    self.event.data.push_str(value);
                }
                "id" => self.event.id = Some(value.parse()?),
                _ => {}
            }
        }
        Ok(events)
    }
}

fn json_id(value: Option<&Value>) -> Result<String> {
    match value {
        Some(Value::String(value)) => Ok(value.clone()),
        Some(Value::Number(value)) => Ok(value.to_string()),
        _ => bail!("Themis attack is missing required ID"),
    }
}
