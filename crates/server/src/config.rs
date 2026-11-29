use std::{collections::BTreeMap, env, net::SocketAddr, path::Path};

use anyhow::{Context, Result, bail};
pub use hagun_core::config::{GameConfig, RunnerDefaults, ServiceConfig, TeamConfig};
use serde::{Deserialize, Serialize};
use tokio::fs;

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    pub game: GameConfig,
    pub runner: RunnerDefaults,
    pub teams: BTreeMap<String, TeamConfig>,
    pub services: BTreeMap<String, ServiceConfig>,
    pub checksystem: ChecksystemConfig,
    pub scoreboard: ScoreboardConfig,
    pub tulip: TulipConfig,
    pub storage: StorageConfig,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
    pub listen: String,
    pub api_token_env: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:8080".to_owned(),
            api_token_env: "HAGUN_API_TOKEN".to_owned(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ChecksystemConfig {
    pub driver: DriverKind,
    pub submit_url: Option<String>,
    pub public_submit_url: Option<String>,
    pub scoreboard_url: Option<String>,
    pub team_token_env: String,
    pub username_env: Option<String>,
    pub password_env: Option<String>,
    pub operator_token_env: Option<String>,
}

impl Default for ChecksystemConfig {
    fn default() -> Self {
        Self {
            driver: DriverKind::Mock,
            submit_url: None,
            public_submit_url: None,
            scoreboard_url: None,
            team_token_env: "FORCAD_TEAM_TOKEN".to_owned(),
            username_env: None,
            password_env: None,
            operator_token_env: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DriverKind {
    Forcad,
    Skipper,
    Hackerdom,
    Faust,
    Themis,
    Cookiefarm,
    Sandcastle,
    Mctf,
    Mock,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct StorageConfig {
    pub analytics_retention_secs: u64,
    pub cleanup_interval_secs: u64,
    pub ingest_batch_size: usize,
    pub run_reaper_grace_secs: u64,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            analytics_retention_secs: 30 * 24 * 60 * 60,
            cleanup_interval_secs: 60 * 60,
            ingest_batch_size: 100,
            run_reaper_grace_secs: 300,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScoreboardConfig {
    pub poll_secs: u64,
}

impl Default for ScoreboardConfig {
    fn default() -> Self {
        Self { poll_secs: 10 }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct TulipConfig {
    pub api_url: Option<String>,
    pub web_url: Option<String>,
    pub username_env: Option<String>,
    pub password_env: Option<String>,
    pub poll_secs: u64,
    pub overlap_secs: u64,
}

impl Default for TulipConfig {
    fn default() -> Self {
        Self {
            api_url: None,
            web_url: None,
            username_env: None,
            password_env: None,
            poll_secs: 5,
            overlap_secs: 60,
        }
    }
}

impl Config {
    pub async fn load(path: &Path) -> Result<Self> {
        let source = fs::read_to_string(path)
            .await
            .with_context(|| format!("failed to read config {}", path.display()))?;
        let config: Self = toml::from_str(&source)
            .with_context(|| format!("failed to parse config {}", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        self.server
            .listen
            .parse::<SocketAddr>()
            .context("server.listen must be a socket address")?;
        if self.server.api_token_env.is_empty() {
            bail!("server.api_token_env cannot be empty");
        }
        regex::bytes::Regex::new(&self.game.flag_regex).context("game.flag_regex is invalid")?;
        if self.game.flag_lifetime_secs == 0 {
            bail!("game.flag_lifetime_secs must be positive");
        }
        if !self.teams.contains_key(&self.game.friendly_team) {
            bail!("game.friendly_team must reference a configured team");
        }
        if self.teams.is_empty() {
            bail!("at least one team must be configured");
        }
        if self.teams.values().any(|team| team.host.trim().is_empty()) {
            bail!("team hosts cannot be empty");
        }
        if self.runner.interval_secs == 0
            || self.runner.timeout_secs == 0
            || self.runner.config_poll_secs == 0
            || self.runner.log_tail_bytes == 0
            || self.runner.submit_batch_size == 0
        {
            bail!("runner intervals, log tail and batch size must be positive");
        }
        if self.scoreboard.poll_secs == 0 {
            bail!("scoreboard.poll_secs must be positive");
        }
        if self.storage.analytics_retention_secs == 0
            || self.storage.cleanup_interval_secs == 0
            || self.storage.ingest_batch_size == 0
            || self.storage.run_reaper_grace_secs == 0
        {
            bail!("storage retention, cleanup, ingest batch and reaper grace must be positive");
        }
        match self.checksystem.driver {
            DriverKind::Forcad
            | DriverKind::Skipper
            | DriverKind::Hackerdom
            | DriverKind::Sandcastle
            | DriverKind::Mctf => {
                validate_url(
                    self.checksystem.submit_url.as_deref(),
                    "checksystem.submit_url",
                )?;
                validate_url(
                    self.checksystem.scoreboard_url.as_deref(),
                    "checksystem.scoreboard_url",
                )?;
                if self.checksystem.team_token_env.is_empty() {
                    bail!("checksystem.team_token_env cannot be empty");
                }
            }
            DriverKind::Faust => {
                validate_submission_address(self.checksystem.submit_url.as_deref())?;
                validate_url(
                    self.checksystem.scoreboard_url.as_deref(),
                    "checksystem.scoreboard_url",
                )?;
            }
            DriverKind::Themis => {
                validate_url(
                    self.checksystem.submit_url.as_deref(),
                    "checksystem.submit_url",
                )?;
                validate_url(
                    self.checksystem.scoreboard_url.as_deref(),
                    "checksystem.scoreboard_url",
                )?;
            }
            DriverKind::Cookiefarm => {
                validate_url(
                    self.checksystem.submit_url.as_deref(),
                    "checksystem.submit_url",
                )?;
                if self.checksystem.password_env.is_none()
                    && self.checksystem.team_token_env.is_empty()
                {
                    bail!("CookieFarm requires team_token_env or password_env for login");
                }
            }
            DriverKind::Mock => {}
        }
        if let Some(url) = self.checksystem.public_submit_url.as_deref() {
            validate_url(Some(url), "checksystem.public_submit_url")?;
        }
        if let Some(url) = self.tulip.api_url.as_deref() {
            validate_url(Some(url), "tulip.api_url")?;
        }
        if let Some(url) = self.tulip.web_url.as_deref() {
            validate_url(Some(url), "tulip.web_url")?;
        }
        if self.tulip.username_env.is_some() != self.tulip.password_env.is_some() {
            bail!("tulip.username_env and tulip.password_env must be configured together");
        }
        if self
            .tulip
            .username_env
            .as_deref()
            .is_some_and(str::is_empty)
            || self
                .tulip
                .password_env
                .as_deref()
                .is_some_and(str::is_empty)
        {
            bail!("tulip authentication environment names cannot be empty");
        }
        if self.tulip.poll_secs == 0 || self.tulip.overlap_secs == 0 {
            bail!("tulip poll and overlap intervals must be positive");
        }
        Ok(())
    }

    pub fn api_token(&self) -> Result<String> {
        env::var(&self.server.api_token_env).with_context(|| {
            format!(
                "required API token is missing in {}",
                self.server.api_token_env
            )
        })
    }
}

fn validate_submission_address(value: Option<&str>) -> Result<()> {
    let value = value.with_context(|| "checksystem.submit_url is required")?;
    if let Some(rest) = value.strip_prefix("tcp://") {
        validate_host_port(rest)
    } else {
        validate_host_port(value)
    }
}

fn validate_host_port(value: &str) -> Result<()> {
    let (host, port) = value
        .rsplit_once(':')
        .with_context(|| "FAUST submit_url must be host:port or tcp://host:port")?;
    if host.is_empty() || port.parse::<u16>().is_err() {
        bail!("FAUST submit_url must be host:port or tcp://host:port");
    }
    Ok(())
}

fn validate_url(value: Option<&str>, name: &str) -> Result<()> {
    let value = value.with_context(|| format!("{name} is required"))?;
    let url = reqwest::Url::parse(value).with_context(|| format!("{name} is invalid"))?;
    if !matches!(url.scheme(), "http" | "https") {
        bail!("{name} must use HTTP or HTTPS");
    }
    Ok(())
}
