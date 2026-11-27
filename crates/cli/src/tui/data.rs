use std::{collections::BTreeMap, future::Future, path::PathBuf, time::Duration};

use anyhow::Result;
use chrono::{DateTime, Utc};
use hagun_core::{
    model::{ListResponse, RunRecord, ScoreboardDiff, ScoreboardSnapshot},
    stats::{AttackRecord, ExploitStats, OverviewStats, ServiceStats, StatsResponse, TargetStats},
};
use uuid::Uuid;

use crate::{
    client::{ApiClient, RunQuery, RunnerRecord, RunnerSample, StatsQuery},
    config::Connection,
    spool,
};

use crate::{RunnerInfo, discover_runners};

use super::app::View;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Liveness {
    Live,
    Stale,
    Offline,
}

impl Liveness {
    pub fn from_remote(state: &str, age_secs: i64) -> Self {
        match state {
            "live" => Self::Live,
            "stale" => Self::Stale,
            "offline" => Self::Offline,
            _ if age_secs <= 15 => Self::Live,
            _ if age_secs <= 60 => Self::Stale,
            _ => Self::Offline,
        }
    }
}

#[derive(Clone, Debug)]
pub struct LocalRunner {
    pub info: RunnerInfo,
    pub spool_pending: usize,
}

#[derive(Clone, Debug)]
pub struct LocalUpdate {
    pub runners: Vec<LocalRunner>,
    pub errors: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct RunnerRow {
    pub runner_id: String,
    pub agent: String,
    pub exploit: String,
    pub exploit_hash: Option<String>,
    pub current_runner_round_id: Option<Uuid>,
    pub current_round: Option<i64>,
    pub spool_pending: i64,
    pub received_at: Option<DateTime<Utc>>,
    pub runs: Option<i64>,
    pub targets: Option<i64>,
    pub flags: Option<i64>,
    pub accepted: Option<i64>,
    pub errors: Option<i64>,
    pub points: Option<f64>,
    pub last_run: Option<DateTime<Utc>>,
    pub samples: Vec<RunnerSample>,
    pub state: String,
    pub liveness: Liveness,
    pub local: Option<LocalRunner>,
}

impl RunnerRow {
    pub fn acceptance(&self) -> Option<f64> {
        match (self.accepted, self.flags) {
            (Some(_), Some(0)) => None,
            (Some(accepted), Some(flags)) if flags > 0 => Some(accepted as f64 / flags as f64),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub struct RemoteUpdate {
    pub runners: Option<ListResponse<RunnerRecord>>,
    pub runners_unavailable: bool,
    pub overview: Option<OverviewStats>,
    pub exploits: Option<StatsResponse<ExploitStats>>,
    pub attacks: Option<StatsResponse<AttackRecord>>,
    pub against_me: Option<StatsResponse<AttackRecord>>,
    pub tulip: Option<Vec<TulipFlow>>,
    pub tulip_unavailable: bool,
    pub scoreboard: Option<ScoreboardSnapshot>,
    pub scoreboard_diff: Option<ScoreboardDiff>,
    pub services: Option<StatsResponse<ServiceStats>>,
    pub targets: Option<StatsResponse<TargetStats>>,
    pub errors: Vec<String>,
    pub diagnostics: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct TulipFlow {
    pub id: Uuid,
    pub time: String,
    pub source: String,
    pub destination: String,
    pub service: Option<String>,
    pub flags_in: Option<i64>,
    pub flags_out: Option<i64>,
    pub packets: usize,
    pub starred: bool,
}

#[derive(Debug)]
struct Diagnostic {
    short: String,
    full: String,
}

pub async fn fetch_local(connection: Connection, data_dir: Option<PathBuf>) -> Result<LocalUpdate> {
    let discovered = discover_runners(&connection, data_dir.as_ref()).await?;
    let mut errors = Vec::new();
    let runners = futures::future::join_all(discovered.into_iter().map(|info| async move {
        let status = spool::status(&info.data_dir).await;
        let spool_errors = status
            .errors
            .into_iter()
            .map(|issue| format!("{}: {}", issue.spool, issue.error))
            .collect::<Vec<_>>();
        (
            LocalRunner {
                info,
                spool_pending: status.flags_pending + status.runs_pending,
            },
            spool_errors,
        )
    }))
    .await;
    let runners = runners
        .into_iter()
        .map(|(runner, spool_errors)| {
            errors.extend(spool_errors);
            runner
        })
        .collect();
    Ok(LocalUpdate { runners, errors })
}

pub async fn fetch_remote(client: ApiClient, tulip_filter: String, view: View) -> RemoteUpdate {
    let runners = bounded_runners(client.list_runners(20, 500, 0));
    let overview = bounded("overview", client.stats_overview(Some(20)));
    let exploits = bounded(
        "exploits",
        client.stats_exploits(StatsQuery {
            rounds: Some(20),
            limit: Some(500),
            ..Default::default()
        }),
    );
    let attacks = bounded(
        "attacks",
        client.stats_attacks(StatsQuery {
            rounds: Some(20),
            limit: Some(500),
            ..Default::default()
        }),
    );
    let against_me = bounded(
        "against-me",
        client.stats_attacks(StatsQuery {
            rounds: Some(20),
            limit: Some(200),
            against_me: Some(true),
            ..Default::default()
        }),
    );
    let tulip = async {
        if view == View::Tulip {
            bounded_tulip(tulip_search(client.clone(), tulip_filter)).await
        } else {
            (None, false, None)
        }
    };
    let scoreboard = async {
        if view == View::Scoreboard {
            bounded("scoreboard", client.scoreboard_latest()).await
        } else {
            (None, None)
        }
    };
    let scoreboard_diff = async {
        if view == View::Scoreboard {
            bounded(
                "scoreboard diff",
                client.scoreboard_diff(None, None, None, None, None, None),
            )
            .await
        } else {
            (None, None)
        }
    };
    let services = async {
        if view == View::Scoreboard {
            bounded(
                "services",
                client.stats_services(StatsQuery {
                    rounds: Some(20),
                    limit: Some(500),
                    ..Default::default()
                }),
            )
            .await
        } else {
            (None, None)
        }
    };
    let targets = async {
        if view == View::Scoreboard {
            bounded(
                "targets",
                client.stats_targets(StatsQuery {
                    rounds: Some(20),
                    limit: Some(500),
                    ..Default::default()
                }),
            )
            .await
        } else {
            (None, None)
        }
    };
    let (
        runners,
        overview,
        exploits,
        attacks,
        against_me,
        tulip,
        scoreboard,
        scoreboard_diff,
        services,
        targets,
    ) = tokio::join!(
        runners,
        overview,
        exploits,
        attacks,
        against_me,
        tulip,
        scoreboard,
        scoreboard_diff,
        services,
        targets
    );
    let mut diagnostics = Vec::new();
    let (runners, runners_unavailable) = collect_runners(runners, &mut diagnostics);
    let overview = collect(overview, &mut diagnostics);
    let exploits = collect(exploits, &mut diagnostics);
    let attacks = collect(attacks, &mut diagnostics);
    let against_me = collect(against_me, &mut diagnostics);
    let (tulip, tulip_unavailable) = collect_tulip(tulip, &mut diagnostics);
    let scoreboard = collect(scoreboard, &mut diagnostics);
    let scoreboard_diff = collect(scoreboard_diff, &mut diagnostics);
    let services = collect(services, &mut diagnostics);
    let targets = collect(targets, &mut diagnostics);
    RemoteUpdate {
        runners,
        runners_unavailable,
        overview,
        exploits,
        attacks,
        against_me,
        tulip,
        tulip_unavailable,
        scoreboard,
        scoreboard_diff,
        services,
        targets,
        errors: diagnostics
            .iter()
            .map(|error| error.short.clone())
            .collect(),
        diagnostics: diagnostics.into_iter().map(|error| error.full).collect(),
    }
}

async fn bounded<T: Send>(
    name: &'static str,
    future: impl Future<Output = Result<T>> + Send,
) -> (Option<T>, Option<Diagnostic>) {
    match tokio::time::timeout(Duration::from_secs(2), future).await {
        Ok(Ok(value)) => (Some(value), None),
        Ok(Err(error)) => (None, Some(diagnostic(name, error))),
        Err(_) => (
            None,
            Some(Diagnostic {
                short: format!("{name} timeout"),
                full: format!("{name}: request exceeded 2s"),
            }),
        ),
    }
}

async fn bounded_runners(
    future: impl Future<Output = Result<ListResponse<RunnerRecord>>> + Send,
) -> (Option<ListResponse<RunnerRecord>>, bool, Option<Diagnostic>) {
    match tokio::time::timeout(Duration::from_secs(2), future).await {
        Ok(Ok(value)) => (Some(value), false, None),
        Ok(Err(error))
            if error
                .downcast_ref::<crate::client::ApiError>()
                .is_some_and(|api| api.status == reqwest::StatusCode::NOT_FOUND) =>
        {
            (None, true, None)
        }
        Ok(Err(error)) => (None, false, Some(diagnostic("runners", error))),
        Err(_) => (
            None,
            false,
            Some(Diagnostic {
                short: "runners timeout".to_owned(),
                full: "runners: request exceeded 2s".to_owned(),
            }),
        ),
    }
}

async fn tulip_search(client: ApiClient, filter: String) -> Result<serde_json::Value> {
    let mut body = serde_json::json!({
        "time_from": (Utc::now() - chrono::Duration::minutes(15)).to_rfc3339()
    });
    let mut regex = Vec::new();
    for token in filter.split_whitespace() {
        if let Some(service) = token.strip_prefix("service=") {
            let config = client.runner_config().await?;
            let service = config
                .services
                .get(service)
                .ok_or_else(|| anyhow::anyhow!("unknown Tulip service {service}"))?;
            body["port_dst"] = serde_json::json!(service.port);
        } else if let Some(since) = token.strip_prefix("since=") {
            body["time_from"] = serde_json::json!(crate::parse_since(since)?.to_rfc3339());
        } else if let Some(value) = token.strip_prefix("regex=") {
            regex.push(value);
        } else {
            regex.push(token);
        }
    }
    if !regex.is_empty() {
        body["regex_insensitive"] = serde_json::json!(regex.join(" "));
    }
    client.traffic_search(body).await
}

async fn bounded_tulip(
    future: impl Future<Output = Result<serde_json::Value>> + Send,
) -> (Option<Vec<TulipFlow>>, bool, Option<Diagnostic>) {
    match tokio::time::timeout(Duration::from_secs(3), future).await {
        Ok(Ok(value)) => (Some(parse_tulip_flows(&value)), false, None),
        Ok(Err(error))
            if error
                .downcast_ref::<crate::client::ApiError>()
                .is_some_and(|api| {
                    api.status == reqwest::StatusCode::NOT_FOUND
                        || (api.message.to_lowercase().contains("tulip")
                            && (api.message.to_lowercase().contains("not configured")
                                || api.message.to_lowercase().contains("unavailable")))
                }) =>
        {
            (None, true, None)
        }
        Ok(Err(error)) => (None, false, Some(diagnostic("Tulip", error))),
        Err(_) => (
            None,
            false,
            Some(Diagnostic {
                short: "Tulip timeout".to_owned(),
                full: "Tulip: request exceeded 3s".to_owned(),
            }),
        ),
    }
}

fn collect_tulip(
    result: (Option<Vec<TulipFlow>>, bool, Option<Diagnostic>),
    errors: &mut Vec<Diagnostic>,
) -> (Option<Vec<TulipFlow>>, bool) {
    if let Some(error) = result.2 {
        errors.push(error);
    }
    (result.0, result.1)
}

pub fn parse_tulip_flows(value: &serde_json::Value) -> Vec<TulipFlow> {
    let flows = value
        .as_array()
        .or_else(|| value["flows"].as_array())
        .or_else(|| value["items"].as_array());
    flows
        .into_iter()
        .flatten()
        .filter_map(|flow| {
            let id = Uuid::parse_str(flow["id"].as_str()?).ok()?;
            let flags = flow["flags"].as_array();
            let flags_in = flow["flags_in"].as_i64().or_else(|| {
                flags.and_then(|flags| {
                    let count = flags
                        .iter()
                        .filter(|flag| matches!(flag["direction"].as_str(), Some("in" | "c")))
                        .count() as i64;
                    (count > 0).then_some(count)
                })
            });
            let flags_out = flow["flags_out"].as_i64().or_else(|| {
                flags.and_then(|flags| {
                    let count = flags
                        .iter()
                        .filter(|flag| matches!(flag["direction"].as_str(), Some("out" | "s")))
                        .count() as i64;
                    (count > 0).then_some(count)
                })
            });
            Some(TulipFlow {
                id,
                time: flow["time"].as_str().unwrap_or("-").to_owned(),
                source: format!(
                    "{}:{}",
                    flow["ip_src"].as_str().unwrap_or("-"),
                    flow["port_src"].as_u64().unwrap_or_default()
                ),
                destination: format!(
                    "{}:{}",
                    flow["ip_dst"].as_str().unwrap_or("-"),
                    flow["port_dst"].as_u64().unwrap_or_default()
                ),
                service: flow["service"]
                    .as_str()
                    .or_else(|| flow["service_name"].as_str())
                    .map(str::to_owned),
                flags_in,
                flags_out,
                packets: flow["packets_count"]
                    .as_u64()
                    .or_else(|| flow["packets"].as_u64())
                    .map(|value| value as usize)
                    .or_else(|| flow["items"].as_array().map(Vec::len))
                    .unwrap_or(0),
                starred: flow["starred"].as_bool().unwrap_or(false),
            })
        })
        .collect()
}

pub async fn tulip_flow_detail(client: ApiClient, id: Uuid) -> Result<(String, String)> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let flow = tokio::time::timeout(Duration::from_secs(2), client.traffic_flow(id))
        .await
        .map_err(|_| anyhow::anyhow!("Tulip flow request exceeded 2s"))??;
    let mut content = format!(
        "{}:{} → {}:{}\n{}\n\n",
        flow["ip_src"].as_str().unwrap_or("-"),
        flow["port_src"].as_u64().unwrap_or_default(),
        flow["ip_dst"].as_str().unwrap_or("-"),
        flow["port_dst"].as_u64().unwrap_or_default(),
        flow["time"].as_str().unwrap_or("-")
    );
    for (index, item) in flow["items"].as_array().into_iter().flatten().enumerate() {
        let data = item["data"].as_str().unwrap_or_default();
        let decoded = STANDARD
            .decode(data)
            .unwrap_or_else(|_| data.as_bytes().to_vec());
        content.push_str(&format!(
            "--- {} / {} / packet {} ---\n{}\n\n",
            item["direction"].as_str().unwrap_or("?"),
            item["kind"].as_str().unwrap_or("raw"),
            index + 1,
            String::from_utf8_lossy(&decoded)
        ));
    }
    Ok((format!("Tulip flow {id}"), content))
}

fn diagnostic(name: &str, error: anyhow::Error) -> Diagnostic {
    let short = if let Some(api) = error.downcast_ref::<crate::client::ApiError>() {
        format!("{name} HTTP {}", api.status.as_u16())
    } else {
        format!("{name} unavailable")
    };
    Diagnostic {
        short,
        full: format!("{name}: {error}"),
    }
}

fn collect<T>(result: (Option<T>, Option<Diagnostic>), errors: &mut Vec<Diagnostic>) -> Option<T> {
    if let Some(error) = result.1 {
        errors.push(error);
    }
    result.0
}

fn collect_runners(
    result: (Option<ListResponse<RunnerRecord>>, bool, Option<Diagnostic>),
    errors: &mut Vec<Diagnostic>,
) -> (Option<ListResponse<RunnerRecord>>, bool) {
    if let Some(error) = result.2 {
        errors.push(error);
    }
    (result.0, result.1)
}

pub fn merge_rows(
    local: &[LocalRunner],
    remote: Option<&ListResponse<RunnerRecord>>,
    hostname: &str,
) -> Vec<RunnerRow> {
    let mut rows = BTreeMap::new();
    if let Some(remote) = remote {
        for record in &remote.items {
            let row = RunnerRow {
                agent: agent_name(&record.host, &record.runner_id),
                runner_id: record.runner_id.clone(),
                exploit: record.exploit.clone(),
                exploit_hash: record.exploit_hash.clone(),
                current_runner_round_id: record.current_runner_round_id,
                current_round: record
                    .samples
                    .iter()
                    .rev()
                    .find_map(|sample| sample.game_round),
                spool_pending: record.spool_pending,
                received_at: Some(record.received_at),
                runs: Some(record.runs),
                targets: Some(record.targets),
                flags: Some(record.flags),
                accepted: Some(record.accepted),
                errors: Some(record.errors),
                points: Some(record.points),
                last_run: record.last_run,
                samples: record.samples.clone(),
                state: record.state.clone(),
                liveness: Liveness::from_remote(&record.state, record.age_secs),
                local: None,
            };
            rows.insert(merge_key(&record.runner_id, &record.exploit), row);
        }
    }
    for local_runner in local {
        let info = &local_runner.info;
        let exploit = info.exploit.clone().unwrap_or_else(|| info.name.clone());
        let runner_id = info
            .runner_id
            .clone()
            .unwrap_or_else(|| format!("local:{}", info.data_dir.display()));
        let key = merge_key(&runner_id, &exploit);
        let running = matches!(info.status.as_str(), "running" | "pausing" | "paused");
        if let Some(row) = rows.get_mut(&key) {
            row.agent = agent_name(hostname, &runner_id);
            row.local = Some(local_runner.clone());
            row.liveness = if running {
                Liveness::Live
            } else {
                Liveness::Offline
            };
            row.state = local_state(&info.status).to_owned();
            row.spool_pending = local_runner.spool_pending as i64;
            row.exploit_hash = info.exploit_hash.clone().or(row.exploit_hash.clone());
            row.current_runner_round_id = info.current_runner_round_id;
        } else {
            rows.insert(
                key,
                RunnerRow {
                    agent: agent_name(hostname, &runner_id),
                    runner_id,
                    exploit,
                    exploit_hash: info.exploit_hash.clone(),
                    current_runner_round_id: info.current_runner_round_id,
                    current_round: None,
                    spool_pending: local_runner.spool_pending as i64,
                    received_at: None,
                    runs: None,
                    targets: None,
                    flags: None,
                    accepted: None,
                    errors: None,
                    points: None,
                    last_run: None,
                    samples: Vec::new(),
                    state: local_state(&info.status).to_owned(),
                    liveness: if running {
                        Liveness::Live
                    } else {
                        Liveness::Offline
                    },
                    local: Some(local_runner.clone()),
                },
            );
        }
    }
    let mut rows = rows.into_values().collect::<Vec<_>>();
    rows.sort_by(|left, right| {
        left.liveness
            .cmp(&right.liveness)
            .then_with(|| left.agent.cmp(&right.agent))
            .then_with(|| left.exploit.cmp(&right.exploit))
    });
    rows
}

fn merge_key(runner_id: &str, exploit: &str) -> String {
    format!("{runner_id}\0{exploit}")
}

fn agent_name(host: &str, runner_id: &str) -> String {
    let host = if host.is_empty() { "unknown" } else { host };
    let host = host.chars().take(12).collect::<String>();
    let short = runner_id.chars().take(6).collect::<String>();
    format!("{host}/{short}")
}

fn local_state(status: &str) -> &str {
    match status {
        "running" => "run",
        "pausing" => "pausing",
        "paused" => "paused",
        "stale_pid" => "stale-pid",
        _ => "stopped",
    }
}

impl Ord for Liveness {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.rank().cmp(&other.rank())
    }
}

impl PartialOrd for Liveness {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Liveness {
    fn rank(self) -> u8 {
        match self {
            Self::Live => 0,
            Self::Stale => 1,
            Self::Offline => 2,
        }
    }
}

#[derive(Clone, Debug)]
pub struct EventRow {
    pub received_at: DateTime<Utc>,
    pub round: Option<i64>,
    pub direction: &'static str,
    pub attacker: String,
    pub victim: String,
    pub service: String,
    pub points: Option<f64>,
    pub exploit: Option<String>,
}

pub fn event_rows(
    attacks: Option<&StatsResponse<AttackRecord>>,
    against_me: Option<&StatsResponse<AttackRecord>>,
) -> Vec<EventRow> {
    let mut rows = BTreeMap::<String, EventRow>::new();
    if let Some(incoming) = against_me {
        for attack in &incoming.items {
            insert_event(&mut rows, attack, "IN");
        }
    }
    if let Some(attacks) = attacks {
        for attack in &attacks.items {
            let direction = if attack.is_mine { "OUT" } else { "LIVE" };
            insert_event(&mut rows, attack, direction);
        }
    }
    let mut rows = rows.into_values().collect::<Vec<_>>();
    rows.sort_by_key(|row| std::cmp::Reverse(row.received_at));
    rows
}

fn insert_event(
    rows: &mut BTreeMap<String, EventRow>,
    attack: &AttackRecord,
    direction: &'static str,
) {
    let key = format!(
        "{}:{}:{}:{}:{}",
        attack.received_at.timestamp_nanos_opt().unwrap_or_default(),
        attack.attacker_id,
        attack.victim_id,
        attack.task_id,
        attack.run_id.map(|id| id.to_string()).unwrap_or_default()
    );
    rows.entry(key).or_insert_with(|| EventRow {
        received_at: attack.received_at,
        round: attack.game_round,
        direction,
        attacker: attack
            .attacker_name
            .clone()
            .unwrap_or_else(|| attack.attacker_id.clone()),
        victim: attack
            .victim_name
            .clone()
            .unwrap_or_else(|| attack.victim_id.clone()),
        service: attack
            .task_name
            .clone()
            .unwrap_or_else(|| attack.task_id.clone()),
        points: attack.points,
        exploit: attack.exploit.clone(),
    });
}

pub async fn local_log(data_dir: PathBuf) -> Result<Option<(String, String)>> {
    const MAX_LOG_BYTES: u64 = 4 * 1024 * 1024;
    let mut entries = match tokio::fs::read_dir(data_dir.join("logs")).await {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut latest = None;
    while let Some(entry) = entries.next_entry().await? {
        if !entry.file_type().await?.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if Uuid::parse_str(name.split('.').next().unwrap_or_default()).is_err()
            || !(name.ends_with(".stdout") || name.ends_with(".stderr"))
        {
            continue;
        }
        let metadata = entry.metadata().await?;
        let modified = metadata
            .modified()
            .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
        if latest
            .as_ref()
            .is_none_or(|(_, current): &(PathBuf, std::time::SystemTime)| modified > *current)
        {
            latest = Some((entry.path(), modified));
        }
    }
    let Some((path, _)) = latest else {
        return Ok(None);
    };
    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    let mut file = tokio::fs::File::open(&path).await?;
    let length = file.metadata().await?.len();
    let skipped = length.saturating_sub(MAX_LOG_BYTES);
    file.seek(std::io::SeekFrom::Start(skipped)).await?;
    let mut bytes = Vec::with_capacity((length - skipped) as usize);
    file.read_to_end(&mut bytes).await?;
    let mut content = String::from_utf8_lossy(&bytes).into_owned();
    if skipped > 0 {
        content = format!("showing last {MAX_LOG_BYTES} bytes of {length}\n\n{content}");
    }
    Ok(Some((path.display().to_string(), content)))
}

pub async fn remote_log(client: ApiClient, runner_id: String) -> Result<(String, String)> {
    let runs = tokio::time::timeout(
        Duration::from_secs(2),
        client.list_runs(
            RunQuery {
                runner_id: Some(&runner_id),
                ..Default::default()
            },
            1,
            0,
        ),
    )
    .await
    .map_err(|_| anyhow::anyhow!("latest run request exceeded 2s"))??;
    let Some(run) = runs.items.first() else {
        anyhow::bail!("no server runs for this runner");
    };
    let run: RunRecord = tokio::time::timeout(Duration::from_secs(2), client.get_run(run.id))
        .await
        .map_err(|_| anyhow::anyhow!("run detail request exceeded 2s"))??;
    Ok((
        format!("server run {} / {}", run.id, run.exploit),
        format!(
            "status: {}  target: {}  started: {}\n\n--- stdout tail ---\n{}\n\n--- stderr tail ---\n{}",
            run.status.as_str(),
            run.target_host,
            run.started_at.to_rfc3339(),
            run.stdout_tail,
            run.stderr_tail
        ),
    ))
}
