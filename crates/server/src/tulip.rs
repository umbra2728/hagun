use anyhow::{Context, Result};
use serde_json::Value;
use uuid::Uuid;

use crate::{config::TulipConfig, error::ApiError};

#[derive(Clone)]
pub struct TulipClient {
    http: reqwest::Client,
    base_url: String,
    credentials: Option<(String, String)>,
}

#[derive(Clone, Copy, Debug)]
pub enum ReplayKind {
    Python,
    Pwn,
}

impl TulipClient {
    pub fn from_config(config: &TulipConfig) -> Result<Self> {
        let base_url = config
            .api_url
            .as_deref()
            .context("tulip.api_url is not configured")?;
        let credentials = match (&config.username_env, &config.password_env) {
            (Some(username_env), Some(password_env)) => {
                let username = std::env::var(username_env)
                    .with_context(|| format!("Tulip username is missing in {username_env}"))?;
                let password = std::env::var(password_env)
                    .with_context(|| format!("Tulip password is missing in {password_env}"))?;
                if username.is_empty() || password.is_empty() {
                    anyhow::bail!("Tulip username and password cannot be empty");
                }
                Some((username, password))
            }
            (None, None) => None,
            _ => anyhow::bail!(
                "tulip.username_env and tulip.password_env must be configured together"
            ),
        };
        Ok(Self {
            http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(30))
                .build()?,
            base_url: base_url.trim_end_matches('/').to_owned(),
            credentials,
        })
    }

    fn request(&self, method: reqwest::Method, url: String) -> reqwest::RequestBuilder {
        let request = self.http.request(method, url);
        match &self.credentials {
            Some((username, password)) => request.basic_auth(username, Some(password)),
            None => request,
        }
    }

    pub async fn search(&self, query: Value) -> Result<Value, ApiError> {
        let response = self
            .request(reqwest::Method::POST, format!("{}/query", self.base_url))
            .json(&query)
            .send()
            .await?;
        Self::json_response(response).await
    }

    pub async fn flow(&self, id: Uuid) -> Result<Value, ApiError> {
        let response = self
            .request(reqwest::Method::GET, format!("{}/flow/{id}", self.base_url))
            .send()
            .await?;
        Self::json_response(response).await
    }

    pub async fn star(&self, id: Uuid, star: bool) -> Result<(), ApiError> {
        let response = self
            .request(reqwest::Method::POST, format!("{}/star", self.base_url))
            .json(&serde_json::json!({"id": id, "star": star}))
            .send()
            .await?;
        let status = response.status();
        let body = response.text().await?;
        if !status.is_success() {
            return Err(ApiError::BadGateway(format!(
                "Tulip returned {status}: {body}"
            )));
        }
        Ok(())
    }

    pub async fn transaction_replay(&self, id: Uuid, index: usize) -> Result<String, ApiError> {
        let response = self
            .request(
                reqwest::Method::POST,
                format!("{}/to_single_python_request", self.base_url),
            )
            .query(&[("id", id.to_string()), ("index", index.to_string())])
            .send()
            .await?;
        let status = response.status();
        let body = response.text().await?;
        if !status.is_success() {
            return Err(ApiError::BadGateway(format!(
                "Tulip returned {status}: {body}"
            )));
        }
        Ok(body)
    }

    pub async fn replay(&self, id: Uuid, kind: ReplayKind) -> Result<String, ApiError> {
        let path = match kind {
            ReplayKind::Python => format!("to_python_request/{id}"),
            ReplayKind::Pwn => format!("to_pwn/{id}"),
        };
        let response = self
            .request(reqwest::Method::GET, format!("{}/{}", self.base_url, path))
            .send()
            .await?;
        let status = response.status();
        let body = response.text().await?;
        if !status.is_success() {
            return Err(ApiError::BadGateway(format!(
                "Tulip returned {status}: {body}"
            )));
        }
        Ok(body)
    }

    async fn json_response(response: reqwest::Response) -> Result<Value, ApiError> {
        let status = response.status();
        let body = response.text().await?;
        if !status.is_success() {
            return Err(ApiError::BadGateway(format!(
                "Tulip returned {status}: {body}"
            )));
        }
        serde_json::from_str(&body)
            .context("Tulip returned invalid JSON")
            .map_err(ApiError::from)
    }
}

impl From<reqwest::Error> for ApiError {
    fn from(value: reqwest::Error) -> Self {
        Self::BadGateway(value.to_string())
    }
}
