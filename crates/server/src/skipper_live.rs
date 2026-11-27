use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde_json::Value;
use uuid::Uuid;

use crate::store::{StolenFlagEvent, Store};

pub struct SkipperLive {
    http: reqwest::Client,
    endpoint: String,
}

struct ParsedAttack {
    round: i64,
    attacker_id: String,
    victim_id: String,
    task_id: String,
    attacker_delta: Option<f64>,
    payload: Value,
}

impl SkipperLive {
    pub fn new(scoreboard_url: &str) -> Result<Self> {
        Ok(Self {
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(20))
                .build()?,
            endpoint: format!("{}/public/attacks", scoreboard_url.trim_end_matches('/')),
        })
    }

    pub async fn collect_once(&self, store: &Store, since_round: i64) -> Result<usize> {
        let response = self
            .http
            .get(&self.endpoint)
            .query(&[("since_round", since_round), ("limit", 1000)])
            .send()
            .await?;
        let status = response.status();
        let body = response.text().await?;
        if !status.is_success() {
            bail!("Skipper public attacks returned {status}: {body}");
        }
        let body: Value =
            serde_json::from_str(&body).context("invalid Skipper public attacks JSON")?;
        let attacks = body
            .get("attacks")
            .and_then(Value::as_array)
            .context("Skipper public attacks response is missing attacks array")?;
        let mut collected = 0;
        for attack in attacks {
            let attack = match parse_attack(attack) {
                Ok(attack) => attack,
                Err(error) => {
                    tracing::warn!(%error, "skipping malformed Skipper public attack");
                    continue;
                }
            };
            store
                .record_stolen_flag_event(
                    Uuid::new_v4(),
                    StolenFlagEvent {
                        source: "skipper_public",
                        game_round: Some(attack.round),
                        attacker_id: &attack.attacker_id,
                        victim_id: &attack.victim_id,
                        task_id: &attack.task_id,
                        attacker_delta: attack.attacker_delta,
                        payload: &attack.payload,
                    },
                )
                .await?;
            collected += 1;
        }
        Ok(collected)
    }
}

fn parse_attack(value: &Value) -> Result<ParsedAttack> {
    Ok(ParsedAttack {
        round: value
            .get("round")
            .and_then(value_as_i64)
            .context("Skipper attack is missing round")?,
        attacker_id: json_id(value.get("attacker_id"))?,
        victim_id: json_id(value.get("victim_id"))?,
        task_id: json_id(value.get("task_id"))?,
        attacker_delta: value.get("attacker_delta").and_then(value_as_f64),
        payload: value.clone(),
    })
}

fn json_id(value: Option<&Value>) -> Result<String> {
    match value {
        Some(Value::String(value)) => Ok(value.clone()),
        Some(Value::Number(value)) => Ok(value.to_string()),
        _ => bail!("Skipper attack is missing required ID"),
    }
}

fn value_as_i64(value: &Value) -> Option<i64> {
    match value {
        Value::Number(value) => value.as_i64(),
        Value::String(value) => value.parse().ok(),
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
