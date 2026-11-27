use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct GameConfig {
    pub flag_regex: String,
    pub flag_lifetime_secs: u64,
    pub friendly_team: String,
}

impl Default for GameConfig {
    fn default() -> Self {
        Self {
            flag_regex: "[A-Z0-9]{31}=".to_owned(),
            flag_lifetime_secs: 300,
            friendly_team: "home".to_owned(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RunnerDefaults {
    pub interval_secs: u64,
    pub timeout_secs: u64,
    pub config_poll_secs: u64,
    pub log_tail_bytes: usize,
    pub submit_batch_size: usize,
}

impl Default for RunnerDefaults {
    fn default() -> Self {
        Self {
            interval_secs: 60,
            timeout_secs: 30,
            config_poll_secs: 5,
            log_tail_bytes: 64 * 1024,
            submit_batch_size: 100,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct TeamConfig {
    pub host: String,
    #[serde(default)]
    pub checksystem_id: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServiceConfig {
    pub port: u16,
    #[serde(default)]
    pub checksystem_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RunnerConfigResponse {
    pub revision: u64,
    #[serde(default)]
    pub game_round: Option<i64>,
    pub game: GameConfig,
    pub runner: RunnerDefaults,
    pub teams: BTreeMap<String, TeamConfig>,
    pub services: BTreeMap<String, ServiceConfig>,
}
