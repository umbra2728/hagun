use anyhow::{Context, Result};
use serde_json::Value;
use uuid::Uuid;

use crate::error::ApiError;

#[derive(Clone)]
pub struct TulipClient {
    http: reqwest::Client,
    base_url: String,
}

#[derive(Clone, Copy, Debug)]
pub enum ReplayKind {
    Python,
    Pwn,
}

impl TulipClient {
    pub fn new(base_url: &str) -> Result<Self> {
        Ok(Self {
            http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(30))
                .build()?,
            base_url: base_url.trim_end_matches('/').to_owned(),
        })
    }

    pub async fn search(&self, query: Value) -> Result<Value, ApiError> {
        let response = self
            .http
            .post(format!("{}/query", self.base_url))
            .json(&query)
            .send()
            .await?;
        Self::json_response(response).await
    }

    pub async fn flow(&self, id: Uuid) -> Result<Value, ApiError> {
        let response = self
            .http
            .get(format!("{}/flow/{id}", self.base_url))
            .send()
            .await?;
        Self::json_response(response).await
    }

    pub async fn star(&self, id: Uuid, star: bool) -> Result<(), ApiError> {
        let response = self
            .http
            .post(format!("{}/star", self.base_url))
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
            .http
            .post(format!("{}/to_single_python_request", self.base_url))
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
            .http
            .get(format!("{}/{}", self.base_url, path))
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
