use std::{env, fs, path::PathBuf};

use anyhow::Result;
use clap::Args;
use serde::Deserialize;

use crate::{client::ApiClient, error::CliError};

#[derive(Clone, Debug, Default, Args)]
pub struct Connection {
    #[arg(
        long,
        env = "HAGUN_CONFIG",
        help = "Client TOML path [default: ~/.config/hagun/client.toml]"
    )]
    pub config: Option<PathBuf>,
    #[arg(
        long,
        env = "HAGUN_SERVER",
        help = "Hagun server URL; overrides client.toml"
    )]
    pub server: Option<String>,
    #[arg(
        long,
        env = "HAGUN_API_TOKEN",
        help = "Full-access API token; overrides client.toml"
    )]
    pub token: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    pub server: Option<String>,
    pub api_token: Option<String>,
    pub data_dir: Option<PathBuf>,
}

impl ClientConfig {
    pub fn load(path: Option<&PathBuf>) -> Result<Self> {
        let explicit = path.is_some();
        let path = match path {
            Some(path) => path.clone().expand_tilde()?,
            None => default_config_path()?,
        };
        if !path.exists() {
            if explicit {
                return Err(CliError::config(format!(
                    "client config does not exist: {}",
                    path.display()
                ))
                .into());
            }
            return Ok(Self::default());
        }
        let source = fs::read_to_string(&path).map_err(|error| {
            CliError::config(format!(
                "failed to read client config {}: {error}",
                path.display()
            ))
        })?;
        toml::from_str(&source).map_err(|error| {
            CliError::config(format!("invalid client config {}: {error}", path.display())).into()
        })
    }

    pub fn data_dir(&self) -> Result<PathBuf> {
        self.data_dir
            .clone()
            .map_or_else(default_data_dir, Ok)?
            .expand_tilde()
    }
}

pub trait ExpandTilde {
    fn expand_tilde(self) -> Result<PathBuf>;
}

impl ExpandTilde for PathBuf {
    fn expand_tilde(self) -> Result<PathBuf> {
        let text = self.to_string_lossy().to_string();
        if text == "~" {
            return home_dir();
        }
        if let Some(suffix) = text.strip_prefix("~/") {
            return Ok(home_dir()?.join(suffix));
        }
        Ok(self)
    }
}

impl Connection {
    pub fn from_environment() -> Self {
        Self {
            config: env::var_os("HAGUN_CONFIG").map(PathBuf::from),
            server: env::var("HAGUN_SERVER").ok(),
            token: env::var("HAGUN_API_TOKEN").ok(),
        }
    }

    pub fn optional_client(&self) -> Result<Option<ApiClient>> {
        let config = ClientConfig::load(self.config.as_ref())?;
        let server = self
            .server
            .as_deref()
            .or(config.server.as_deref())
            .unwrap_or("http://127.0.0.1:8080");
        let Some(token) = self.token.as_deref().or(config.api_token.as_deref()) else {
            return Ok(None);
        };
        Ok(Some(ApiClient::new(server, token)?))
    }

    pub fn client(&self) -> Result<ApiClient> {
        let config = ClientConfig::load(self.config.as_ref())?;
        let server = self
            .server
            .as_deref()
            .or(config.server.as_deref())
            .unwrap_or("http://127.0.0.1:8080");
        let token = self
            .token
            .as_deref()
            .or(config.api_token.as_deref())
            .ok_or_else(|| {
                CliError::config(
                    "API token is not configured; set api_token in client.toml or use --token",
                )
            })?;
        ApiClient::new(server, token)
    }

    pub fn data_dir(&self, explicit: Option<&PathBuf>) -> Result<PathBuf> {
        if let Some(path) = explicit {
            return path.clone().expand_tilde();
        }
        ClientConfig::load(self.config.as_ref())?.data_dir()
    }
}

fn home_dir() -> Result<PathBuf> {
    env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .ok_or_else(|| {
            CliError::config("HOME is not set; pass explicit config and data paths").into()
        })
}

fn default_config_path() -> Result<PathBuf> {
    let base = match env::var_os("XDG_CONFIG_HOME") {
        Some(path) => PathBuf::from(path),
        None => home_dir()?.join(".config"),
    };
    Ok(base.join("hagun").join("client.toml"))
}

fn default_data_dir() -> Result<PathBuf> {
    let base = match env::var_os("XDG_DATA_HOME") {
        Some(path) => PathBuf::from(path),
        None => home_dir()?.join(".local").join("share"),
    };
    Ok(base.join("hagun"))
}
