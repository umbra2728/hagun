use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ListResponse<T> {
    pub items: Vec<T>,
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct FlagIngest {
    pub flag: String,
    pub exploit: String,
    pub team: Option<String>,
    pub service: Option<String>,
    pub runner_id: String,
    pub run_id: Uuid,
    #[serde(default)]
    pub occurrence_id: Option<Uuid>,
    #[serde(default)]
    pub found_game_round: Option<i64>,
    pub found_at: DateTime<Utc>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FlagStatus {
    Queued,
    Submitting,
    Accepted,
    Rejected,
    RetryWait,
    Expired,
}

impl FlagStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Submitting => "submitting",
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::RetryWait => "retry_wait",
            Self::Expired => "expired",
        }
    }
}

impl TryFrom<&str> for FlagStatus {
    type Error = String;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value {
            "queued" => Ok(Self::Queued),
            "submitting" => Ok(Self::Submitting),
            "accepted" => Ok(Self::Accepted),
            "rejected" => Ok(Self::Rejected),
            "retry_wait" => Ok(Self::RetryWait),
            "expired" => Ok(Self::Expired),
            _ => Err(format!("unknown flag status {value}")),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct FlagRecord {
    #[serde(default)]
    pub is_new: bool,
    pub id: Uuid,
    pub flag: String,
    pub exploit: String,
    pub team: Option<String>,
    pub service: Option<String>,
    pub runner_id: String,
    pub run_id: Uuid,
    pub found_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub status: FlagStatus,
    pub attempt_count: i64,
    pub next_attempt_at: DateTime<Utc>,
    pub last_response: Option<String>,
    pub submitted_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Running,
    Completed,
    Error,
    Timeout,
    Cancelled,
}

impl RunStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Error => "error",
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
        }
    }
}

impl TryFrom<&str> for RunStatus {
    type Error = String;

    fn try_from(value: &str) -> Result<Self, String> {
        match value {
            "running" => Ok(Self::Running),
            "completed" => Ok(Self::Completed),
            "error" => Ok(Self::Error),
            "timeout" => Ok(Self::Timeout),
            "cancelled" => Ok(Self::Cancelled),
            _ => Err(format!("unknown run status {value}")),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RunRecord {
    pub id: Uuid,
    pub runner_id: String,
    pub runner_round_id: Option<Uuid>,
    pub game_round: Option<i64>,
    pub config_revision: Option<u64>,
    pub exploit: String,
    pub exploit_hash: Option<String>,
    pub service: Option<String>,
    pub target_host: String,
    pub target_team: Option<String>,
    pub command: Vec<String>,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub status: RunStatus,
    pub exit_code: Option<i32>,
    pub flag_count: i64,
    pub stdout_tail: String,
    pub stderr_tail: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RunStart {
    pub id: Uuid,
    pub runner_id: String,
    pub runner_round_id: Option<Uuid>,
    pub game_round: Option<i64>,
    pub config_revision: Option<u64>,
    pub exploit: String,
    pub exploit_hash: Option<String>,
    pub service: Option<String>,
    pub target_host: String,
    pub target_team: Option<String>,
    pub command: Vec<String>,
    pub started_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RunnerRoundStart {
    pub id: Uuid,
    pub runner_id: String,
    pub exploit: String,
    pub exploit_hash: Option<String>,
    pub game_round: Option<i64>,
    pub config_revision: u64,
    pub interval_secs: u64,
    pub timeout_secs: u64,
    pub concurrency: usize,
    pub target_count: usize,
    pub started_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RunnerRoundFinish {
    pub finished_at: DateTime<Utc>,
    pub completed: usize,
    pub error: usize,
    pub timeout: usize,
    pub cancelled: usize,
    pub flags: i64,
    pub accepted: i64,
    pub rejected: i64,
    pub duplicates: i64,
    pub pending: i64,
    pub duration_ms: i64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RunFinish {
    pub finished_at: DateTime<Utc>,
    pub status: RunStatus,
    pub exit_code: Option<i32>,
    pub flag_count: i64,
    pub stdout_tail: String,
    pub stderr_tail: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ScoreboardSnapshot {
    pub id: i64,
    pub captured_at: DateTime<Utc>,
    pub game_round: Option<i64>,
    pub payload: NormalizedScoreboard,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
pub struct GameMetadata {
    pub hardness: Option<f64>,
    pub inflation: Option<bool>,
    pub round_time_secs: Option<u64>,
    pub flag_lifetime_rounds: Option<u64>,
    pub start_time: Option<String>,
    pub game_running: Option<bool>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
pub struct NormalizedScoreboard {
    #[serde(default)]
    pub game: Option<GameMetadata>,
    pub teams: BTreeMap<String, TeamScore>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ServiceRound {
    pub team_id: String,
    pub team_name: String,
    pub task_id: String,
    pub service_name: String,
    pub round: i64,
    pub observation_id: String,
    pub status: Option<i64>,
    pub stolen: Option<i64>,
    pub lost: Option<i64>,
    pub score: Option<f64>,
    pub checks: Option<i64>,
    pub checks_passed: Option<i64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct MetricSample {
    pub metric: String,
    pub labels: Option<String>,
    pub value: f64,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct ChecksystemCollection {
    pub game_round: Option<i64>,
    pub scoreboard: NormalizedScoreboard,
    pub service_rounds: Vec<ServiceRound>,
    pub metrics: Vec<MetricSample>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
pub struct TeamScore {
    pub total: Option<f64>,
    pub services: BTreeMap<String, ServiceScore>,
    #[serde(default)]
    pub metrics: BTreeMap<String, f64>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
pub struct ServiceScore {
    pub attack: Option<f64>,
    pub defense: Option<f64>,
    pub sla: Option<f64>,
    #[serde(default)]
    pub metrics: BTreeMap<String, f64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ScoreboardDiff {
    pub previous_snapshot_id: i64,
    pub current_snapshot_id: i64,
    pub previous_captured_at: DateTime<Utc>,
    pub current_captured_at: DateTime<Utc>,
    pub teams: BTreeMap<String, TeamDiff>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct TeamDiff {
    pub total: Option<NumericDiff>,
    pub services: BTreeMap<String, ServiceDiff>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
pub struct ServiceDiff {
    pub attack: Option<NumericDiff>,
    pub defense: Option<NumericDiff>,
    pub sla: Option<NumericDiff>,
    pub metrics: BTreeMap<String, NumericDiff>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq)]
pub struct NumericDiff {
    pub previous: f64,
    pub current: f64,
    pub delta: f64,
}

impl NumericDiff {
    pub fn new(previous: f64, current: f64) -> Option<Self> {
        if previous == current {
            return None;
        }
        Some(Self {
            previous,
            current,
            delta: current - previous,
        })
    }
}
