use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde_json::Value;
use uuid::Uuid;

use crate::{
    health::HealthTracker,
    store::{StolenFlagEvent, Store},
};

struct ParsedStolenEvent {
    attacker_id: String,
    victim_id: String,
    task_id: String,
    attacker_delta: Option<f64>,
    payload: Value,
}

pub async fn collect_connection(
    store: Store,
    base_url: &str,
    health: &HealthTracker,
) -> Result<()> {
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(35))
        .build()?;
    let endpoint = format!("{}/socket.io/", base_url.trim_end_matches('/'));
    let open = request(
        http.get(&endpoint)
            .query(&[("EIO", "4"), ("transport", "polling")]),
    )
    .await?
    .text()
    .await?;
    let handshake = open
        .strip_prefix('0')
        .context("Socket.IO polling handshake did not start with open packet")?;
    let handshake: Value = serde_json::from_str(handshake)?;
    let sid = handshake
        .get("sid")
        .and_then(Value::as_str)
        .context("Socket.IO handshake is missing sid")?;
    health.success("live");
    let http = http;
    request(
        http.post(&endpoint)
            .query(&[("EIO", "4"), ("transport", "polling"), ("sid", sid)])
            .body("40/live_events,"),
    )
    .await?;
    loop {
        let body = request(http.get(&endpoint).query(&[
            ("EIO", "4"),
            ("transport", "polling"),
            ("sid", sid),
        ]))
        .await?
        .text()
        .await?;
        for packet in body.split('\x1e') {
            match packet {
                "2" => {
                    request(
                        http.post(&endpoint)
                            .query(&[("EIO", "4"), ("transport", "polling"), ("sid", sid)])
                            .body("3"),
                    )
                    .await?;
                }
                "41" => return Ok(()),
                _ if packet.starts_with("42/live_events,") => {
                    let event = match parse_stolen_event(packet) {
                        Ok(Some(event)) => event,
                        Ok(None) => continue,
                        Err(error) => {
                            tracing::warn!(%error, "skipping malformed ForcAD live event");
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
                                source: "forcad_live",
                                game_round,
                                attacker_id: &event.attacker_id,
                                victim_id: &event.victim_id,
                                task_id: &event.task_id,
                                attacker_delta: event.attacker_delta,
                                payload: &event.payload,
                            },
                        )
                        .await?;
                    health.success("live");
                }
                _ => {}
            }
        }
    }
}

fn parse_stolen_event(packet: &str) -> Result<Option<ParsedStolenEvent>> {
    let event: Value = serde_json::from_str(packet.trim_start_matches("42/live_events,"))?;
    if event.get(0).and_then(Value::as_str) != Some("flag_stolen") {
        return Ok(None);
    }
    let payload = event
        .get(1)
        .cloned()
        .context("flag_stolen event is missing payload")?;
    let data = payload.get("data").unwrap_or(&payload);
    Ok(Some(ParsedStolenEvent {
        attacker_id: json_id(data.get("attacker_id"))?,
        victim_id: json_id(data.get("victim_id"))?,
        task_id: json_id(data.get("task_id"))?,
        attacker_delta: data.get("attacker_delta").and_then(as_f64),
        payload,
    }))
}

async fn request(builder: reqwest::RequestBuilder) -> Result<reqwest::Response> {
    let response = builder.send().await?;
    if !response.status().is_success() {
        bail!("Socket.IO returned HTTP {}", response.status());
    }
    Ok(response)
}

fn json_id(value: Option<&Value>) -> Result<String> {
    match value {
        Some(Value::String(value)) => Ok(value.clone()),
        Some(Value::Number(value)) => Ok(value.to_string()),
        _ => bail!("live event is missing required ID"),
    }
}

fn as_f64(value: &Value) -> Option<f64> {
    match value {
        Value::Number(value) => value.as_f64(),
        Value::String(value) => value.parse().ok(),
        _ => None,
    }
}
