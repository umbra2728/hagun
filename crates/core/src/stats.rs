use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct StatsMeta {
    pub generated_at: DateTime<Utc>,
    pub from_round: i64,
    pub to_round: i64,
    pub latest_game_round: Option<i64>,
    pub config_revision: u64,
    pub coverage: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct StatsResponse<T> {
    pub meta: StatsMeta,
    pub items: Vec<T>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct OverviewStats {
    pub meta: StatsMeta,
    pub score: Option<f64>,
    pub score_delta: Option<f64>,
    pub runs: i64,
    pub errors: i64,
    pub extracted: i64,
    pub unique: i64,
    pub accepted_new: i64,
    pub already_stolen: i64,
    pub rejected: i64,
    pub pending: i64,
    pub points: f64,
    pub points_known: i64,
    pub points_per_hour: Option<f64>,
    pub top_exploit: Option<ExploitStats>,
    pub worst_service: Option<ServiceStats>,
    pub recent_attacks: Vec<AttackRecord>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ExploitStats {
    pub exploit: String,
    pub exploit_hash: Option<String>,
    pub runs: i64,
    pub errors: i64,
    pub timeouts: i64,
    pub extracted: i64,
    pub unique: i64,
    pub duplicates: i64,
    pub accepted_new: i64,
    pub already_stolen: i64,
    pub rejected: i64,
    pub acceptance_rate: Option<f64>,
    pub duplicate_rate: Option<f64>,
    pub points: f64,
    pub points_known: i64,
    pub points_per_run: Option<f64>,
    pub points_per_hour: Option<f64>,
    pub last_run: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ServiceStats {
    pub team_id: String,
    pub team: String,
    pub task_id: String,
    pub service: String,
    pub hagun_team: Option<String>,
    pub hagun_service: Option<String>,
    pub is_friendly: bool,
    pub status: Option<i64>,
    pub status_text: String,
    pub sla_percent: Option<f64>,
    pub interval_sla_percent: Option<f64>,
    pub score: Option<f64>,
    pub score_delta: Option<f64>,
    pub stolen_delta: Option<i64>,
    pub lost_delta: Option<i64>,
    pub checks_delta: Option<i64>,
    pub checks_passed_delta: Option<i64>,
    pub estimated_next_flag_points: Option<f64>,
    pub points: Option<f64>,
    pub last_observation: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TargetStats {
    pub team_id: String,
    pub team: String,
    pub task_id: String,
    pub service: String,
    pub status: Option<i64>,
    pub status_text: String,
    pub estimated_next_flag_points: Option<f64>,
    pub lost_delta: Option<i64>,
    pub my_paid: Option<i64>,
    pub my_points: Option<f64>,
    pub last_run: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AttackRecord {
    pub source: String,
    pub received_at: DateTime<Utc>,
    pub game_round: Option<i64>,
    pub attacker_id: String,
    pub victim_id: String,
    pub task_id: String,
    pub attacker_name: Option<String>,
    pub victim_name: Option<String>,
    pub task_name: Option<String>,
    pub points: Option<f64>,
    pub is_mine: bool,
    pub exploit: Option<String>,
    pub run_id: Option<Uuid>,
}
