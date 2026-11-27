use std::time::Duration;

use anyhow::{Context, Result, bail};
use futures::{SinkExt, StreamExt};
use serde_json::Value;
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;

use crate::{
    health::HealthTracker,
    store::{StolenFlagEvent, Store},
};

pub struct HackerDomLive {
    endpoint: reqwest::Url,
}

struct ParsedAttack {
    round: i64,
    attacker_id: String,
    victim_id: String,
    service_id: String,
    payload: Value,
}

impl HackerDomLive {
    pub fn new(scoreboard_url: &str) -> Result<Self> {
        let mut endpoint = reqwest::Url::parse(&format!(
            "{}/api/events",
            scoreboard_url.trim_end_matches('/')
        ))?;
        match endpoint.scheme() {
            "http" => endpoint
                .set_scheme("ws")
                .map_err(|()| anyhow::anyhow!("cannot convert HackerDom URL to WebSocket"))?,
            "https" => endpoint
                .set_scheme("wss")
                .map_err(|()| anyhow::anyhow!("cannot convert HackerDom URL to WebSocket"))?,
            "ws" | "wss" => {}
            scheme => bail!("unsupported HackerDom WebSocket scheme: {scheme}"),
        }
        Ok(Self { endpoint })
    }

    pub async fn collect_connection(&self, store: &Store, health: &HealthTracker) -> Result<()> {
        let (mut websocket, _) = tokio::time::timeout(
            Duration::from_secs(20),
            tokio_tungstenite::connect_async(self.endpoint.as_str()),
        )
        .await
        .context("HackerDom events WebSocket connection timed out")??;
        health.success("hackerdom_live");
        while let Some(message) = websocket.next().await {
            match message? {
                Message::Text(body) => {
                    let event: Value = serde_json::from_slice(body.as_bytes())
                        .context("invalid HackerDom WebSocket event JSON")?;
                    let attack = match parse_attack(&event) {
                        Ok(Some(attack)) => attack,
                        Ok(None) => continue,
                        Err(error) => {
                            tracing::warn!(%error, "skipping malformed HackerDom attack event");
                            continue;
                        }
                    };
                    store
                        .record_stolen_flag_event(
                            Uuid::new_v4(),
                            StolenFlagEvent {
                                source: "hackerdom_live",
                                game_round: Some(attack.round),
                                attacker_id: &attack.attacker_id,
                                victim_id: &attack.victim_id,
                                task_id: &attack.service_id,
                                attacker_delta: None,
                                payload: &attack.payload,
                            },
                        )
                        .await?;
                    health.success("hackerdom_live");
                }
                Message::Ping(payload) => {
                    websocket.send(Message::Pong(payload)).await?;
                }
                Message::Close(_) => return Ok(()),
                _ => {}
            }
        }
        bail!("HackerDom events WebSocket closed")
    }
}

fn parse_attack(event: &Value) -> Result<Option<ParsedAttack>> {
    if event.get("type").and_then(Value::as_str) != Some("attack") {
        return Ok(None);
    }
    let value = event
        .get("value")
        .context("HackerDom attack event is missing value")?;
    Ok(Some(ParsedAttack {
        round: value
            .get("round")
            .and_then(value_as_i64)
            .context("HackerDom attack is missing round")?,
        attacker_id: json_id(value.get("attacker_id"))?,
        victim_id: json_id(value.get("victim_id"))?,
        service_id: json_id(value.get("service_id"))?,
        payload: event.clone(),
    }))
}

fn json_id(value: Option<&Value>) -> Result<String> {
    match value {
        Some(Value::String(value)) => Ok(value.clone()),
        Some(Value::Number(value)) => Ok(value.to_string()),
        _ => bail!("HackerDom attack is missing required ID"),
    }
}

fn value_as_i64(value: &Value) -> Option<i64> {
    match value {
        Value::Number(value) => value.as_i64(),
        Value::String(value) => value.parse().ok(),
        _ => None,
    }
}
