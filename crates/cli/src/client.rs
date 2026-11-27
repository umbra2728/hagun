use anyhow::{Context, Result};
use futures::StreamExt;
use reqwest::{Method, RequestBuilder};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::path::Path;
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

#[derive(Debug)]
pub struct ApiError {
    pub status: reqwest::StatusCode,
    pub code: String,
    pub message: String,
    pub hint: Option<String>,
    pub transient: bool,
    pub retry_after: Option<u64>,
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "server returned {} [{}]: {}",
            self.status, self.code, self.message
        )
    }
}

impl std::error::Error for ApiError {}

use hagun_core::{
    config::RunnerConfigResponse,
    model::{
        FlagIngest, FlagRecord, FlagStatus, ListResponse, RunFinish, RunRecord, RunStart,
        RunStatus, RunnerRoundFinish, RunnerRoundStart, ScoreboardDiff, ScoreboardSnapshot,
    },
    stats::{AttackRecord, ExploitStats, OverviewStats, ServiceStats, StatsResponse, TargetStats},
};

#[derive(Clone, Debug, Deserialize)]
pub struct RunnerSample {
    pub game_round: Option<i64>,
    pub accepted: i64,
    pub flags: i64,
    pub errors: i64,
    pub points: f64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct RunnerRecord {
    pub runner_id: String,
    #[serde(default = "unknown_host")]
    pub host: String,
    pub exploit: String,
    pub exploit_hash: Option<String>,
    pub received_at: chrono::DateTime<chrono::Utc>,
    pub age_secs: i64,
    pub state: String,
    pub current_runner_round_id: Option<Uuid>,
    pub spool_pending: i64,
    pub runs: i64,
    pub targets: i64,
    pub flags: i64,
    pub accepted: i64,
    pub errors: i64,
    pub points: f64,
    pub last_run: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub samples: Vec<RunnerSample>,
}

fn unknown_host() -> String {
    "unknown".to_owned()
}

#[derive(Clone, Default)]
pub struct StatsQuery<'a> {
    pub rounds: Option<i64>,
    pub team: Option<&'a str>,
    pub service: Option<&'a str>,
    pub exploit: Option<&'a str>,
    pub version: Option<&'a str>,
    pub limit: Option<i64>,
    pub source: Option<&'a str>,
    pub mine: Option<bool>,
    pub against_me: Option<bool>,
}

#[derive(Clone, Default)]
pub struct RunQuery<'a> {
    pub exploit: Option<&'a str>,
    pub status: Option<RunStatus>,
    pub team: Option<&'a str>,
    pub service: Option<&'a str>,
    pub runner_id: Option<&'a str>,
    pub target_host: Option<&'a str>,
    pub since: Option<chrono::DateTime<chrono::Utc>>,
    pub until: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Clone, Default)]
pub struct FlagQuery<'a> {
    pub run_id: Option<uuid::Uuid>,
    pub status: Option<FlagStatus>,
    pub pending: bool,
    pub exploit: Option<&'a str>,
    pub team: Option<&'a str>,
    pub service: Option<&'a str>,
    pub runner_id: Option<&'a str>,
    pub since: Option<chrono::DateTime<chrono::Utc>>,
    pub until: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Clone)]
pub struct ApiClient {
    http: reqwest::Client,
    base_url: String,
    token: String,
}

impl ApiClient {
    pub fn new(base_url: &str, token: &str) -> Result<Self> {
        Ok(Self {
            http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(30))
                .build()?,
            base_url: base_url.trim_end_matches('/').to_owned(),
            token: token.to_owned(),
        })
    }

    pub async fn health(&self) -> Result<Value> {
        self.get("/api/v1/health").await
    }

    pub async fn checksystem_health(&self) -> Result<Value> {
        self.get("/api/v1/health/checksystem").await
    }

    pub async fn runner_config(&self) -> Result<RunnerConfigResponse> {
        self.get("/api/v1/runner/config").await
    }

    pub async fn runner_heartbeat(&self, body: Value) -> Result<()> {
        self.post_empty("/api/v1/runner/heartbeat", &body).await
    }

    pub async fn list_runners(
        &self,
        rounds: i64,
        limit: i64,
        offset: i64,
    ) -> Result<ListResponse<RunnerRecord>> {
        self.get(&format!(
            "/api/v1/runners?rounds={rounds}&limit={limit}&offset={offset}"
        ))
        .await
    }

    pub async fn ingest_flags(&self, flags: &[FlagIngest]) -> Result<Vec<FlagRecord>> {
        self.post("/api/v1/runner/flags", &flags).await
    }

    pub async fn start_run(&self, start: &RunStart) -> Result<()> {
        self.post_empty("/api/v1/runs", start).await
    }

    pub async fn start_runner_round(&self, start: &RunnerRoundStart) -> Result<()> {
        self.post_empty("/api/v1/runner/rounds", start).await
    }

    pub async fn finish_runner_round(&self, id: Uuid, finish: &RunnerRoundFinish) -> Result<()> {
        self.put_empty(&format!("/api/v1/runner/rounds/{id}"), finish)
            .await
    }

    pub async fn finish_run(&self, id: Uuid, finish: &RunFinish) -> Result<()> {
        self.put_empty(&format!("/api/v1/runs/{id}"), finish).await
    }

    pub async fn list_runs(
        &self,
        query: RunQuery<'_>,
        limit: i64,
        offset: i64,
    ) -> Result<ListResponse<RunRecord>> {
        let mut path = format!("/api/v1/runs?limit={limit}&offset={offset}");
        if let Some(value) = query.exploit {
            path.push_str("&exploit=");
            path.push_str(&urlencoding::encode(value));
        }
        if let Some(value) = query.status {
            path.push_str(&format!("&status={}", value.as_str()));
        }
        if let Some(value) = query.team {
            path.push_str("&team=");
            path.push_str(&urlencoding::encode(value));
        }
        if let Some(value) = query.service {
            path.push_str("&service=");
            path.push_str(&urlencoding::encode(value));
        }
        if let Some(value) = query.runner_id {
            path.push_str("&runner_id=");
            path.push_str(&urlencoding::encode(value));
        }
        if let Some(value) = query.target_host {
            path.push_str("&target_host=");
            path.push_str(&urlencoding::encode(value));
        }
        if let Some(value) = query.since {
            path.push_str(&format!(
                "&since={}",
                urlencoding::encode(&value.to_rfc3339())
            ));
        }
        if let Some(value) = query.until {
            path.push_str(&format!(
                "&until={}",
                urlencoding::encode(&value.to_rfc3339())
            ));
        }
        self.get(&path).await
    }

    pub async fn get_run(&self, id: Uuid) -> Result<RunRecord> {
        self.get(&format!("/api/v1/runs/{id}")).await
    }

    pub async fn get_flag(&self, id: Uuid) -> Result<FlagRecord> {
        self.get(&format!("/api/v1/flags/{id}")).await
    }

    pub async fn retry_flag(&self, id: Uuid) -> Result<FlagRecord> {
        self.post(&format!("/api/v1/flags/{id}/retry"), &serde_json::json!({}))
            .await
    }

    pub async fn list_flags(
        &self,
        query: FlagQuery<'_>,
        limit: i64,
        offset: i64,
    ) -> Result<ListResponse<FlagRecord>> {
        let mut path = format!("/api/v1/flags?limit={limit}&offset={offset}");
        if let Some(value) = query.run_id {
            path.push_str(&format!("&run_id={value}"));
        }
        if let Some(value) = query.status {
            path.push_str(&format!("&status={}", value.as_str()));
        }
        if query.pending {
            path.push_str("&pending=true");
        }
        if let Some(value) = query.exploit {
            path.push_str("&exploit=");
            path.push_str(&urlencoding::encode(value));
        }
        if let Some(value) = query.team {
            path.push_str("&team=");
            path.push_str(&urlencoding::encode(value));
        }
        if let Some(value) = query.service {
            path.push_str("&service=");
            path.push_str(&urlencoding::encode(value));
        }
        if let Some(value) = query.runner_id {
            path.push_str("&runner_id=");
            path.push_str(&urlencoding::encode(value));
        }
        if let Some(value) = query.since {
            path.push_str(&format!(
                "&since={}",
                urlencoding::encode(&value.to_rfc3339())
            ));
        }
        if let Some(value) = query.until {
            path.push_str(&format!(
                "&until={}",
                urlencoding::encode(&value.to_rfc3339())
            ));
        }
        self.get(&path).await
    }

    pub async fn scoreboard_snapshots(
        &self,
        limit: i64,
        offset: i64,
    ) -> Result<ListResponse<ScoreboardSnapshot>> {
        self.get(&format!(
            "/api/v1/scoreboard/snapshots?limit={limit}&offset={offset}"
        ))
        .await
    }

    pub async fn scoreboard_latest(&self) -> Result<ScoreboardSnapshot> {
        self.get("/api/v1/scoreboard/latest").await
    }

    pub async fn scoreboard_diff(
        &self,
        team: Option<&str>,
        service: Option<&str>,
        from_snapshot_id: Option<i64>,
        to_snapshot_id: Option<i64>,
        from_round: Option<i64>,
        to_round: Option<i64>,
    ) -> Result<ScoreboardDiff> {
        let mut path = "/api/v1/scoreboard/diffs?".to_owned();
        if let Some(team) = team {
            path.push_str(&format!("team={}&", urlencoding::encode(team)));
        }
        if let Some(service) = service {
            path.push_str(&format!("service={}&", urlencoding::encode(service)));
        }
        if let Some(id) = from_snapshot_id {
            path.push_str(&format!("from_snapshot_id={id}&"));
        }
        if let Some(id) = to_snapshot_id {
            path.push_str(&format!("to_snapshot_id={id}&"));
        }
        if let Some(round) = from_round {
            path.push_str(&format!("from_round={round}&"));
        }
        if let Some(round) = to_round {
            path.push_str(&format!("to_round={round}&"));
        }
        self.get(&path).await
    }

    pub async fn stats_overview(&self, rounds: Option<i64>) -> Result<OverviewStats> {
        self.get(&stats_path(
            "/api/v1/stats/overview",
            StatsQuery {
                rounds,
                ..Default::default()
            },
        ))
        .await
    }

    pub async fn stats_exploits(
        &self,
        query: StatsQuery<'_>,
    ) -> Result<StatsResponse<ExploitStats>> {
        self.get(&stats_path("/api/v1/stats/exploits", query)).await
    }

    pub async fn stats_services(
        &self,
        query: StatsQuery<'_>,
    ) -> Result<StatsResponse<ServiceStats>> {
        self.get(&stats_path("/api/v1/stats/services", query)).await
    }

    pub async fn stats_targets(&self, query: StatsQuery<'_>) -> Result<StatsResponse<TargetStats>> {
        self.get(&stats_path("/api/v1/stats/targets", query)).await
    }

    pub async fn stats_attacks(
        &self,
        query: StatsQuery<'_>,
    ) -> Result<StatsResponse<AttackRecord>> {
        self.get(&stats_path("/api/v1/stats/attacks", query)).await
    }

    pub async fn export_ndjson(&self, path: &Path) -> Result<()> {
        let response = self
            .request(Method::GET, "/api/v1/export.ndjson")
            .send()
            .await?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await?;
            return Err(Self::api_error(status, &body));
        }
        let mut stream = response.bytes_stream();
        let mut file = tokio::fs::File::create(path).await?;
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            file.write_all(&chunk).await?;
        }
        file.flush().await?;
        Ok(())
    }

    pub async fn star_flow(&self, id: Uuid, star: bool) -> Result<()> {
        if star {
            self.post_empty(
                &format!("/api/v1/traffic/flows/{id}/star",),
                &serde_json::json!({}),
            )
            .await
        } else {
            Self::empty(
                self.request(
                    reqwest::Method::DELETE,
                    &format!("/api/v1/traffic/flows/{id}/star"),
                )
                .send()
                .await?,
            )
            .await
        }
    }

    pub async fn transaction_replay(&self, id: Uuid, index: usize) -> Result<String> {
        let response = self
            .request(
                reqwest::Method::GET,
                &format!("/api/v1/traffic/flows/{id}/transactions/{index}/replay"),
            )
            .send()
            .await?;
        Self::text(response).await
    }

    pub async fn config_status(&self) -> Result<Value> {
        self.get("/api/v1/config").await
    }

    pub async fn traffic_search(&self, query: Value) -> Result<Value> {
        self.post("/api/v1/traffic/search", &query).await
    }

    pub async fn traffic_flow(&self, id: Uuid) -> Result<Value> {
        self.get(&format!("/api/v1/traffic/flows/{id}")).await
    }

    pub async fn traffic_replay(&self, id: Uuid, kind: &str) -> Result<String> {
        let response = self
            .request(
                Method::GET,
                &format!("/api/v1/traffic/flows/{id}/replay?kind={kind}"),
            )
            .send()
            .await?;
        Self::text(response).await
    }

    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        let response = self.request(Method::GET, path).send().await?;
        Self::json(response).await
    }

    async fn post<T: DeserializeOwned, B: Serialize + ?Sized>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T> {
        let response = self.request(Method::POST, path).json(body).send().await?;
        Self::json(response).await
    }

    async fn post_empty<B: Serialize + ?Sized>(&self, path: &str, body: &B) -> Result<()> {
        let response = self.request(Method::POST, path).json(body).send().await?;
        Self::empty(response).await
    }

    async fn put_empty<B: Serialize + ?Sized>(&self, path: &str, body: &B) -> Result<()> {
        let response = self.request(Method::PUT, path).json(body).send().await?;
        Self::empty(response).await
    }

    fn request(&self, method: Method, path: &str) -> RequestBuilder {
        self.http
            .request(method, format!("{}{}", self.base_url, path))
            .bearer_auth(&self.token)
    }

    async fn json<T: DeserializeOwned>(response: reqwest::Response) -> Result<T> {
        let status = response.status();
        let body = response.text().await?;
        if !status.is_success() {
            return Err(Self::api_error(status, &body));
        }
        serde_json::from_str(&body).with_context(|| format!("invalid server JSON: {body}"))
    }

    fn api_error(status: reqwest::StatusCode, body: &str) -> anyhow::Error {
        let parsed = serde_json::from_str::<Value>(body).ok();
        let string_field = |name: &str| {
            parsed
                .as_ref()
                .and_then(|value| value.get(name))
                .and_then(Value::as_str)
        };
        let code = string_field("code")
            .or_else(|| string_field("error"))
            .unwrap_or("http_error")
            .to_owned();
        let message = string_field("message").unwrap_or(body).to_owned();
        let hint = string_field("hint").map(str::to_owned);
        let transient = parsed
            .as_ref()
            .and_then(|value| value.get("transient"))
            .and_then(Value::as_bool)
            .unwrap_or_else(|| status.is_server_error() || status.as_u16() == 429);
        let retry_after = parsed
            .as_ref()
            .and_then(|value| value.get("retry_after"))
            .and_then(Value::as_u64);
        ApiError {
            status,
            code,
            message,
            hint,
            transient,
            retry_after,
        }
        .into()
    }

    async fn text(response: reqwest::Response) -> Result<String> {
        let status = response.status();
        let body = response.text().await?;
        if !status.is_success() {
            return Err(Self::api_error(status, &body));
        }
        Ok(body)
    }

    async fn empty(response: reqwest::Response) -> Result<()> {
        let status = response.status();
        let body = response.text().await?;
        if !status.is_success() {
            return Err(Self::api_error(status, &body));
        }
        Ok(())
    }
}

fn stats_path(base: &str, query: StatsQuery<'_>) -> String {
    let mut parts = Vec::new();
    if let Some(value) = query.rounds {
        parts.push(format!("rounds={value}"));
    }
    if let Some(value) = query.team {
        parts.push(format!("team={}", urlencoding::encode(value)));
    }
    if let Some(value) = query.service {
        parts.push(format!("service={}", urlencoding::encode(value)));
    }
    if let Some(value) = query.exploit {
        parts.push(format!("exploit={}", urlencoding::encode(value)));
    }
    if let Some(value) = query.version {
        parts.push(format!("version={}", urlencoding::encode(value)));
    }
    if let Some(value) = query.limit {
        parts.push(format!("limit={value}"));
    }
    if let Some(value) = query.source {
        parts.push(format!("source={}", urlencoding::encode(value)));
    }
    if query.mine == Some(true) {
        parts.push("mine=true".to_owned());
    }
    if query.against_me == Some(true) {
        parts.push("against_me=true".to_owned());
    }
    if parts.is_empty() {
        base.to_owned()
    } else {
        format!("{base}?{}", parts.join("&"))
    }
}
