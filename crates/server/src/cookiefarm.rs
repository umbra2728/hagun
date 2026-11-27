use std::{collections::HashMap, time::Duration};

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::checksystem::{Checksystem, SubmissionOutcome};
use hagun_core::model::{FlagRecord, MetricSample, NormalizedScoreboard};

const STATUS_UNSUBMITTED: i64 = 0;
const STATUS_ACCEPTED: i64 = 1;
const STATUS_DENIED: i64 = 2;
const STATUS_ERROR: i64 = 3;
const STATUS_NOT_VALID: i64 = 4;

pub struct CookieFarm {
    http: reqwest::Client,
    base_url: String,
    token: String,
}

#[derive(Serialize)]
struct LoginRequest<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<&'a str>,
    password: &'a str,
}

#[derive(Serialize)]
struct SubmitFlagsRequest<'a> {
    flags: Vec<SubmitFlag<'a>>,
}

#[derive(Serialize)]
struct SubmitFlag<'a> {
    flag_code: &'a str,
    service_name: &'a str,
    port_service: u16,
    submit_time: u64,
    response_time: u64,
    msg: &'static str,
    status: i64,
    team_id: i64,
    username: &'a str,
    exploit_name: &'a str,
}

impl<'a> From<&'a FlagRecord> for SubmitFlag<'a> {
    fn from(flag: &'a FlagRecord) -> Self {
        Self {
            flag_code: &flag.flag,
            service_name: flag.service.as_deref().unwrap_or_default(),
            port_service: 0,
            submit_time: u64::try_from(flag.found_at.timestamp()).unwrap_or_default(),
            response_time: 0,
            msg: "",
            status: STATUS_UNSUBMITTED,
            team_id: flag
                .team
                .as_deref()
                .and_then(|team| team.parse().ok())
                .unwrap_or_default(),
            username: &flag.runner_id,
            exploit_name: &flag.exploit,
        }
    }
}

#[derive(Deserialize)]
struct FlagsResponse {
    flags: Vec<StoredFlag>,
}

#[derive(Deserialize)]
struct StoredFlag {
    flag_code: String,
    msg: String,
    status: i64,
}

#[derive(Deserialize)]
struct StatsResponse {
    flags_stats: Vec<TeamStats>,
}

#[derive(Deserialize)]
struct TeamStats {
    team_id: i64,
    total_flags: f64,
    accepted_flags: NullableCount,
    denied_flags: NullableCount,
    unsubmitted_flags: NullableCount,
    error_flags: NullableCount,
    not_valid_flags: NullableCount,
}

#[derive(Deserialize)]
struct NullableCount {
    #[serde(rename = "Float64")]
    value: f64,
    #[serde(rename = "Valid")]
    valid: bool,
}

impl NullableCount {
    fn value(&self) -> Option<f64> {
        self.valid.then_some(self.value)
    }
}

#[derive(Deserialize)]
struct ChartsResponse {
    exploit_share: Vec<ExploitShare>,
    exploit_status_percentage: Vec<ExploitStatus>,
    total_flags: f64,
}

#[derive(Deserialize)]
struct ExploitShare {
    name: String,
    value: f64,
    percentage: f64,
}

#[derive(Deserialize)]
struct ExploitStatus {
    name: String,
    queued: f64,
    accepted: f64,
    denied: f64,
    error: f64,
    invalid: f64,
    queued_count: f64,
    accepted_count: f64,
    denied_count: f64,
    error_count: f64,
    invalid_count: f64,
}

impl CookieFarm {
    pub fn new(base_url: &str, token: &str) -> Result<Self> {
        Self::with_client(base_url, token, http_client()?)
    }

    pub async fn authenticate(
        base_url: &str,
        username: Option<&str>,
        password: &str,
    ) -> Result<Self> {
        let http = http_client()?;
        let base_url = normalize_base_url(base_url)?;
        let response = http
            .post(format!("{base_url}/api/v1/auth/login"))
            .json(&LoginRequest { username, password })
            .send()
            .await?;
        let status = response.status();
        let token = session_token(response.headers())?;
        let body = response.text().await?;
        if !status.is_success() {
            bail!("CookieFarm login returned {status}: {body}");
        }
        let token = token.context("CookieFarm login did not return a token cookie")?;
        Self::with_client(&base_url, &token, http)
    }

    fn with_client(base_url: &str, token: &str, http: reqwest::Client) -> Result<Self> {
        if token.is_empty() {
            bail!("CookieFarm JWT token is empty");
        }
        Ok(Self {
            http,
            base_url: normalize_base_url(base_url)?,
            token: token.to_owned(),
        })
    }

    fn endpoint(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }

    async fn stored_flags(&self) -> Result<Vec<StoredFlag>> {
        let response = self
            .http
            .get(self.endpoint("/api/v1/flags"))
            .bearer_auth(&self.token)
            .send()
            .await?;
        let response: FlagsResponse = decode_response("flag lookup", response).await?;
        Ok(response.flags)
    }

    async fn fetch_metrics(&self) -> Result<Vec<MetricSample>> {
        let (stats, charts) = tokio::try_join!(
            self.http
                .get(self.endpoint("/api/v1/stats"))
                .bearer_auth(&self.token)
                .send(),
            self.http
                .get(self.endpoint("/api/v1/stats/charts"))
                .query(&[("tick_seconds", 60)])
                .bearer_auth(&self.token)
                .send()
        )?;
        let (stats, charts) = tokio::try_join!(
            decode_response::<StatsResponse>("statistics", stats),
            decode_response::<ChartsResponse>("statistics charts", charts)
        )?;
        let mut samples = Vec::new();
        for team in stats.flags_stats {
            let labels = Some(format!("team_id=\"{}\"", team.team_id));
            samples.push(MetricSample {
                metric: "cookiefarm_team_flags_total".to_owned(),
                labels: labels.clone(),
                value: team.total_flags,
            });
            for (status, value) in [
                ("accepted", team.accepted_flags.value()),
                ("denied", team.denied_flags.value()),
                ("unsubmitted", team.unsubmitted_flags.value()),
                ("error", team.error_flags.value()),
                ("invalid", team.not_valid_flags.value()),
            ] {
                if let Some(value) = value {
                    samples.push(MetricSample {
                        metric: "cookiefarm_team_flags".to_owned(),
                        labels: Some(format!("team_id=\"{}\",status=\"{status}\"", team.team_id)),
                        value,
                    });
                }
            }
        }
        samples.push(MetricSample {
            metric: "cookiefarm_flags_total".to_owned(),
            labels: None,
            value: charts.total_flags,
        });
        for exploit in charts.exploit_share {
            let labels = exploit_labels(&exploit.name, None);
            samples.push(MetricSample {
                metric: "cookiefarm_exploit_flags_total".to_owned(),
                labels: labels.clone(),
                value: exploit.value,
            });
            samples.push(MetricSample {
                metric: "cookiefarm_exploit_share_percent".to_owned(),
                labels,
                value: exploit.percentage,
            });
        }
        for exploit in charts.exploit_status_percentage {
            for (status, percentage, count) in [
                ("queued", exploit.queued, exploit.queued_count),
                ("accepted", exploit.accepted, exploit.accepted_count),
                ("denied", exploit.denied, exploit.denied_count),
                ("error", exploit.error, exploit.error_count),
                ("invalid", exploit.invalid, exploit.invalid_count),
            ] {
                samples.push(MetricSample {
                    metric: "cookiefarm_exploit_flags".to_owned(),
                    labels: exploit_labels(&exploit.name, Some(status)),
                    value: count,
                });
                samples.push(MetricSample {
                    metric: "cookiefarm_exploit_status_percent".to_owned(),
                    labels: exploit_labels(&exploit.name, Some(status)),
                    value: percentage,
                });
            }
        }
        Ok(samples)
    }
}

#[async_trait]
impl Checksystem for CookieFarm {
    async fn submit(&self, flags: &[FlagRecord]) -> Result<Vec<SubmissionOutcome>> {
        if flags.is_empty() {
            return Ok(Vec::new());
        }
        let payload = SubmitFlagsRequest {
            flags: flags.iter().map(SubmitFlag::from).collect(),
        };
        let response = self
            .http
            .post(self.endpoint("/api/v1/submit-flags-standalone"))
            .bearer_auth(&self.token)
            .json(&payload)
            .send()
            .await?;
        let _: serde_json::Value = decode_response("flag submission", response).await?;
        let stored = self.stored_flags().await?;
        let by_code = stored
            .iter()
            .map(|flag| (flag.flag_code.as_str(), flag))
            .collect::<HashMap<_, _>>();
        flags
            .iter()
            .map(|flag| {
                let verdict = by_code.get(flag.flag.as_str()).with_context(|| {
                    format!(
                        "CookieFarm returned no stored verdict for flag {}",
                        flag.flag
                    )
                })?;
                Ok(submission_outcome(verdict.status, &verdict.msg))
            })
            .collect()
    }

    async fn scoreboard(&self) -> Result<(Option<i64>, NormalizedScoreboard)> {
        bail!("CookieFarm does not expose a game scoreboard API")
    }

    async fn collect_metrics(&self) -> Result<Vec<MetricSample>> {
        self.fetch_metrics().await
    }
}

fn exploit_labels(exploit: &str, status: Option<&str>) -> Option<String> {
    let exploit = exploit
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n");
    Some(match status {
        Some(status) => format!("exploit=\"{exploit}\",status=\"{status}\""),
        None => format!("exploit=\"{exploit}\""),
    })
}

fn http_client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()?)
}

fn normalize_base_url(base_url: &str) -> Result<String> {
    let base_url = base_url.trim_end_matches('/');
    if base_url.is_empty() {
        bail!("CookieFarm base URL is empty");
    }
    Ok(base_url.to_owned())
}

fn session_token(headers: &reqwest::header::HeaderMap) -> Result<Option<String>> {
    for value in headers.get_all(reqwest::header::SET_COOKIE) {
        let value = value
            .to_str()
            .context("CookieFarm returned a non-UTF-8 Set-Cookie header")?;
        let Some(cookie) = value.split(';').next() else {
            continue;
        };
        if let Some(token) = cookie.strip_prefix("token=")
            && !token.is_empty()
        {
            return Ok(Some(token.to_owned()));
        }
    }
    Ok(None)
}

async fn decode_response<T: DeserializeOwned>(
    operation: &str,
    response: reqwest::Response,
) -> Result<T> {
    let status = response.status();
    let body = response.text().await?;
    if !status.is_success() {
        bail!("CookieFarm {operation} returned {status}: {body}");
    }
    serde_json::from_str(&body)
        .with_context(|| format!("invalid CookieFarm JSON for {operation}: {body}"))
}

fn submission_outcome(status: i64, message: &str) -> SubmissionOutcome {
    let message = if message.is_empty() {
        format!("CookieFarm flag status {status}")
    } else {
        message.to_owned()
    };
    if status == STATUS_DENIED && message.to_ascii_lowercase().contains("already stolen") {
        return SubmissionOutcome::Accepted(message);
    }
    match status {
        STATUS_ACCEPTED => SubmissionOutcome::Accepted(message),
        STATUS_DENIED => SubmissionOutcome::Rejected(message),
        STATUS_UNSUBMITTED | STATUS_ERROR | STATUS_NOT_VALID => SubmissionOutcome::Retry(message),
        _ => SubmissionOutcome::Retry(format!(
            "CookieFarm returned unknown flag status {status}: {message}"
        )),
    }
}
