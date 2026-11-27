use std::{
    collections::{BTreeSet, VecDeque},
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use chrono::Utc;
use futures::{StreamExt, stream::FuturesUnordered};
use regex::bytes::Regex;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::{
    fs,
    io::{AsyncBufReadExt, AsyncRead, AsyncWriteExt, BufReader},
    process::{Child, Command},
    sync::{Mutex, mpsc, watch},
};
use uuid::Uuid;

use crate::{
    client::{ApiClient, FlagQuery},
    fsutil,
    spool::{FlagSpool, RunEvent, RunSpool, SpoolStore},
};
use hagun_core::{
    config::{GameConfig, RunnerConfigResponse, RunnerDefaults},
    model::{
        FlagIngest, FlagStatus, RunFinish, RunStart, RunStatus, RunnerRoundFinish, RunnerRoundStart,
    },
};

pub const DEFAULT_LOG_RETENTION_BYTES: u64 = 1024 * 1024 * 1024;
pub const DEFAULT_RUNNER_LOG_MAX_BYTES: u64 = 10 * 1024 * 1024;
pub const DEFAULT_SPOOL_MAX_BYTES: u64 = 1024 * 1024 * 1024;

fn default_log_retention_bytes() -> u64 {
    DEFAULT_LOG_RETENTION_BYTES
}

fn default_runner_log_max_bytes() -> u64 {
    DEFAULT_RUNNER_LOG_MAX_BYTES
}

fn default_spool_max_bytes() -> u64 {
    DEFAULT_SPOOL_MAX_BYTES
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct RunOptions {
    pub command: Vec<String>,
    pub name: Option<String>,
    pub service: Option<String>,
    pub once: bool,
    pub targets: Vec<String>,
    pub exclude_targets: Vec<String>,
    pub global_concurrency: Option<usize>,
    #[serde(default = "default_log_retention_bytes")]
    pub log_retention_bytes: u64,
    #[serde(default = "default_runner_log_max_bytes")]
    pub runner_log_max_bytes: u64,
    #[serde(default = "default_spool_max_bytes")]
    pub spool_max_bytes: u64,
    pub interval_secs: Option<u64>,
    pub timeout_secs: Option<u64>,
    pub verdict_wait_secs: u64,
    pub concurrency: Option<usize>,
    pub data_dir: PathBuf,
    pub json: bool,
    pub fail_on_error: bool,
    pub detach: bool,
    pub dry_run: bool,
}

#[derive(Debug, Default)]
struct RoundStats {
    targets: usize,
    completed: usize,
    error: usize,
    timeout: usize,
    cancelled: usize,
    flags: i64,
    accepted: i64,
    rejected: i64,
    duplicates: i64,
    pending: i64,
}

#[derive(Clone, Copy)]
struct RoundContext {
    id: Uuid,
    game_round: Option<i64>,
    revision: u64,
    timeout_secs: u64,
    log_tail_bytes: usize,
}

struct TargetOutcome {
    status: RunStatus,
    flags: i64,
    accepted: i64,
    rejected: i64,
    duplicates: i64,
    pending: i64,
}

impl Default for TargetOutcome {
    fn default() -> Self {
        Self {
            status: RunStatus::Completed,
            flags: 0,
            accepted: 0,
            rejected: 0,
            duplicates: 0,
            pending: 0,
        }
    }
}

impl RoundStats {
    fn record(&mut self, outcome: TargetOutcome) {
        let status = outcome.status;
        match status {
            RunStatus::Completed => self.completed += 1,
            RunStatus::Error => self.error += 1,
            RunStatus::Timeout => self.timeout += 1,
            RunStatus::Cancelled => self.cancelled += 1,
            RunStatus::Running => {}
        }
        self.flags += outcome.flags;
        self.accepted += outcome.accepted;
        self.rejected += outcome.rejected;
        self.duplicates += outcome.duplicates;
        self.pending += outcome.pending;
    }

    fn failed(&self) -> usize {
        self.error + self.timeout + self.cancelled
    }
}

pub struct Runner {
    api: ApiClient,
    options: RunOptions,
    config: watch::Receiver<RunnerConfigResponse>,
    config_sender: watch::Sender<RunnerConfigResponse>,
    runner_id: String,
    exploit: String,
    exploit_hash: Arc<Mutex<String>>,
    current_runner_round_id: Arc<Mutex<Option<Uuid>>>,
    active_runs: Arc<Mutex<BTreeSet<Uuid>>>,
    shutdown: watch::Sender<bool>,
    _shutdown_guard: watch::Receiver<bool>,
    metadata_spool: Arc<RunSpool>,
    spool_store: SpoolStore,
    _ownership: RunnerOwnership,
}

impl Runner {
    pub async fn new(api: ApiClient, options: RunOptions) -> Result<Self> {
        if options.command.is_empty() {
            bail!("exploit command cannot be empty");
        }
        fsutil::create_dir_all(&options.data_dir)?;
        fsutil::create_dir_all(&options.data_dir.join("logs"))?;
        let ownership = RunnerOwnership::acquire(&options.data_dir).await?;
        let runner_id = load_or_create_runner_id(&options.data_dir).await?;
        let exploit = derive_exploit_name(&options.command, options.name.as_deref());
        let exploit_hash = compute_exploit_hash(&options.command)?;
        let initial = match load_cached_config(&options.data_dir).await {
            Ok(config) => config,
            Err(cache_error) => {
                match tokio::time::timeout(Duration::from_secs(2), api.runner_config()).await {
                    Ok(Ok(config)) => {
                        save_cached_config(&options.data_dir, &config).await?;
                        config
                    }
                    Ok(Err(error)) => {
                        return Err(error).context(format!(
                            "failed to fetch runner configuration; cache unavailable: {cache_error}"
                        ));
                    }
                    Err(_) => {
                        bail!(
                            "runner configuration request exceeded 2s and no valid cache is available at {}",
                            options.data_dir.join("config.json").display()
                        )
                    }
                }
            }
        };
        let spool_store = SpoolStore::open(&options.data_dir).await?;
        let (config_sender, receiver) = watch::channel(initial);
        let (shutdown, shutdown_guard) = watch::channel(false);
        let metadata_spool = Arc::new(RunSpool::new(spool_store.clone(), api.clone()));
        Ok(Self {
            api,
            options,
            config: receiver,
            config_sender,
            runner_id,
            exploit,
            exploit_hash: Arc::new(Mutex::new(exploit_hash)),
            current_runner_round_id: Arc::new(Mutex::new(None)),
            active_runs: Arc::new(Mutex::new(BTreeSet::new())),
            shutdown,
            _shutdown_guard: shutdown_guard,
            metadata_spool,
            spool_store,
            _ownership: ownership,
        })
    }

    pub async fn run(self) -> Result<()> {
        let data_dir = self.options.data_dir.clone();
        write_runner_pid(&data_dir).await?;
        self.run_inner().await
    }

    async fn run_inner(self) -> Result<()> {
        spawn_config_refresh(
            self.api.clone(),
            self.options.data_dir.clone(),
            self.config_sender.clone(),
            self.shutdown.clone(),
        );
        let shutdown = self.shutdown.clone();
        tokio::spawn(async move {
            wait_for_shutdown_signal().await;
            let _ = shutdown.send(true);
        });
        let (flag_sender, flag_receiver) = mpsc::channel(1024);
        let spool = Arc::new(FlagSpool::new(self.spool_store.clone(), self.api.clone()));
        let spool_task = tokio::spawn(spool.clone().run(flag_receiver, self.shutdown.clone()));
        let metadata_shutdown = self.shutdown.clone();
        let metadata = self.metadata_spool.clone();
        let metadata_task = tokio::spawn(async move {
            let mut interval = fsutil::skipped_interval(Duration::from_secs(5));
            let mut shutdown = metadata_shutdown.subscribe();
            loop {
                if *shutdown.borrow() {
                    break;
                }
                tokio::select! {
                    _ = interval.tick() => {}
                    _ = metadata.notify.notified() => {}
                    _ = shutdown.changed() => break,
                }
                match metadata.flush().await {
                    Ok(outcome) => {
                        if let Some(error) = outcome.error {
                            eprintln!("run metadata delivery incomplete: {error}");
                        }
                    }
                    Err(error) => {
                        metadata_shutdown.send(true).ok();
                        return Err(error);
                    }
                }
            }
            match metadata.flush().await {
                Ok(outcome) => {
                    if let Some(error) = outcome.error {
                        eprintln!("final run metadata delivery incomplete: {error}");
                    }
                    Ok(())
                }
                Err(error) => Err(error),
            }
        });
        let heartbeat_task = spawn_heartbeat(&self, spool.clone());
        let maintenance_task = spawn_maintenance(&self);
        write_runner_metadata(&self).await?;
        mark_runner_ready(&self.options.data_dir).await?;
        let result = if self.options.once {
            match self.execute_round(&flag_sender).await {
                Ok(stats) if self.options.fail_on_error && stats.failed() > 0 => {
                    Err(anyhow::anyhow!("one or more targets failed"))
                }
                Ok(_) => Ok(()),
                Err(error) => Err(error),
            }
        } else {
            self.periodic(&flag_sender).await
        };
        self.shutdown.send(true).ok();
        *self.current_runner_round_id.lock().await = None;
        write_runner_metadata(&self).await?;
        drop(flag_sender);
        heartbeat_task.abort();
        maintenance_task.abort();
        let mut spool_task = spool_task;
        let mut metadata_task = metadata_task;
        let spool_result = bounded_drain(&mut spool_task, "flag spool").await;
        let metadata_result = bounded_drain(&mut metadata_task, "run metadata spool").await;
        result?;
        spool_result?;
        metadata_result?;
        Ok(())
    }

    async fn periodic(&self, flag_sender: &mpsc::Sender<FlagIngest>) -> Result<()> {
        loop {
            if *self.shutdown.subscribe().borrow() {
                return Ok(());
            }
            if self.options.data_dir.join("runner.paused").exists() {
                let mut shutdown = self.shutdown.subscribe();
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                    _ = shutdown.changed() => {}
                }
                continue;
            }
            let started = Instant::now();
            let stats = self.execute_round(flag_sender).await?;
            if self.options.fail_on_error && stats.failed() > 0 {
                bail!("one or more targets failed");
            }
            let interval = Duration::from_secs(
                self.options
                    .interval_secs
                    .unwrap_or(self.config.borrow().runner.interval_secs),
            );
            let (next_start, skipped) = next_round_schedule(started, Instant::now(), interval);
            if skipped > 0 {
                self.emit(json!({
                    "event": "round_skipped",
                    "reason": "previous_round_overran_interval",
                    "skipped": skipped,
                    "next_start_in_ms": next_start.duration_since(Instant::now()).as_millis()
                }));
            }
            let mut shutdown = self.shutdown.subscribe();
            if *shutdown.borrow() {
                return Ok(());
            }
            tokio::select! {
                _ = tokio::time::sleep(next_start.saturating_duration_since(Instant::now())) => {}
                _ = shutdown.changed() => {}
            }
        }
    }

    async fn execute_round(&self, flag_sender: &mpsc::Sender<FlagIngest>) -> Result<RoundStats> {
        let result = self.execute_round_inner(flag_sender).await;
        *self.current_runner_round_id.lock().await = None;
        write_runner_metadata(self).await?;
        result
    }

    async fn execute_round_inner(
        &self,
        flag_sender: &mpsc::Sender<FlagIngest>,
    ) -> Result<RoundStats> {
        let spool_size = crate::spool::database_size(&self.options.data_dir)?;
        if spool_size > self.options.spool_max_bytes {
            bail!(
                "spool exceeds {spool_size} bytes (limit {}); flush required: hagun spool flush --data-dir {}",
                self.options.spool_max_bytes,
                self.options.data_dir.display()
            );
        }
        let config = self.config.borrow().clone();
        let regex = Regex::new(&config.game.flag_regex)?;
        let targets = select_targets(&self.options, &config)?;
        let concurrency = self.options.concurrency.unwrap_or(targets.len()).max(1);
        let runner_round_id = Uuid::new_v4();
        let exploit_hash = compute_exploit_hash(&self.options.command)?;
        *self.exploit_hash.lock().await = exploit_hash.clone();
        *self.current_runner_round_id.lock().await = Some(runner_round_id);
        write_runner_metadata(self).await?;
        let round_started_at = Utc::now();
        let round_started_instant = Instant::now();
        self.metadata_spool
            .send(RunEvent::RunnerRoundStart(RunnerRoundStart {
                id: runner_round_id,
                runner_id: self.runner_id.clone(),
                exploit: self.exploit.clone(),
                exploit_hash: Some(exploit_hash),
                game_round: config.game_round,
                config_revision: config.revision,
                interval_secs: self
                    .options
                    .interval_secs
                    .unwrap_or(config.runner.interval_secs),
                timeout_secs: self
                    .options
                    .timeout_secs
                    .unwrap_or(config.runner.timeout_secs),
                concurrency,
                target_count: targets.len(),
                started_at: round_started_at,
            }))
            .await?;
        let mut stats = RoundStats {
            targets: targets.len(),
            ..Default::default()
        };
        self.emit(json!({
            "event": "round_started",
            "runner_round_id": runner_round_id,
            "game_round": config.game_round,
            "config_revision": config.revision,
            "targets": targets.len(),
            "concurrency": concurrency
        }));
        let mut tasks = FuturesUnordered::new();
        let mut targets = targets.into_iter();
        let mut active = 0;
        let mut stop_scheduling = false;
        let mut fatal_error = None;
        loop {
            while active < concurrency && !stop_scheduling {
                if *self.shutdown.subscribe().borrow() {
                    stats.cancelled += targets.len();
                    stop_scheduling = true;
                    break;
                }
                let Some((host, team)) = targets.next() else {
                    break;
                };
                let future = self.execute_target(
                    RoundContext {
                        id: runner_round_id,
                        game_round: config.game_round,
                        revision: config.revision,
                        timeout_secs: self
                            .options
                            .timeout_secs
                            .unwrap_or(config.runner.timeout_secs),
                        log_tail_bytes: config.runner.log_tail_bytes,
                    },
                    host,
                    team,
                    regex.clone(),
                    flag_sender.clone(),
                );
                tasks.push(future);
                active += 1;
            }
            if active == 0 {
                break;
            }
            let Some((_, outcome)) = tasks.next().await else {
                break;
            };
            match outcome {
                Ok(outcome) => stats.record(outcome),
                Err(error) => {
                    stats.record(TargetOutcome {
                        status: RunStatus::Error,
                        ..Default::default()
                    });
                    if fatal_error.is_none() {
                        fatal_error = Some(error);
                    }
                    self.shutdown.send(true).ok();
                }
            }
            active -= 1;
        }
        self.metadata_spool
            .send(RunEvent::RunnerRoundFinish {
                id: runner_round_id,
                finish: RunnerRoundFinish {
                    finished_at: Utc::now(),
                    completed: stats.completed,
                    error: stats.error,
                    timeout: stats.timeout,
                    cancelled: stats.cancelled,
                    flags: stats.flags,
                    accepted: stats.accepted,
                    rejected: stats.rejected,
                    duplicates: stats.duplicates,
                    pending: stats.pending,
                    duration_ms: round_started_instant.elapsed().as_millis() as i64,
                },
            })
            .await?;
        self.emit(json!({
            "event": "round_finished",
            "runner_round_id": runner_round_id,
            "game_round": config.game_round,
            "targets": stats.targets,
            "completed": stats.completed,
            "error": stats.error,
            "timeout": stats.timeout,
            "cancelled": stats.cancelled,
            "flags": stats.flags,
            "accepted": stats.accepted,
            "rejected": stats.rejected,
            "duplicates": stats.duplicates,
            "pending": stats.pending,
            "verdicts_settled": stats.pending == 0
        }));
        match fatal_error {
            Some(error) => Err(error),
            None => Ok(stats),
        }
    }

    async fn execute_target(
        &self,
        round: RoundContext,
        host: String,
        team: Option<String>,
        regex: Regex,
        flag_sender: mpsc::Sender<FlagIngest>,
    ) -> (Uuid, Result<TargetOutcome>) {
        let run_id = Uuid::new_v4();
        let result = self
            .execute_target_inner(round, run_id, host, team, regex, flag_sender)
            .await;
        (run_id, result)
    }

    async fn execute_target_inner(
        &self,
        round: RoundContext,
        run_id: Uuid,
        host: String,
        team: Option<String>,
        regex: Regex,
        flag_sender: mpsc::Sender<FlagIngest>,
    ) -> Result<TargetOutcome> {
        self.active_runs.lock().await.insert(run_id);
        let start = RunStart {
            id: run_id,
            runner_id: self.runner_id.clone(),
            runner_round_id: Some(round.id),
            game_round: round.game_round,
            config_revision: Some(round.revision),
            exploit: self.exploit.clone(),
            exploit_hash: Some(self.exploit_hash.lock().await.clone()),
            service: self.options.service.clone(),
            target_host: host.clone(),
            target_team: team.clone(),
            command: self.options.command.clone(),
            started_at: Utc::now(),
        };
        self.metadata_spool
            .send(RunEvent::Start(start.clone()))
            .await?;
        let finish = match self
            .spawn_and_wait(round, run_id, &host, team.clone(), regex, flag_sender)
            .await
        {
            Ok(finish) => finish,
            Err(error) => {
                self.emit(
                    json!({"event": "run_error", "run_id": run_id, "target": host, "error": error.to_string()}),
                );
                RunFinish {
                    finished_at: Utc::now(),
                    status: RunStatus::Error,
                    exit_code: None,
                    flag_count: 0,
                    stdout_tail: String::new(),
                    stderr_tail: error.to_string(),
                }
            }
        };
        self.metadata_spool
            .send(RunEvent::Finish {
                id: run_id,
                finish: finish.clone(),
            })
            .await?;
        let report = self.flag_report(run_id, finish.flag_count).await;
        let duplicates = (finish.flag_count - report.unique - report.local_pending).max(0);
        let pending = report.pending + report.local_pending;
        let verdicts_settled = pending == 0;
        self.emit(json!({
            "event": "run_finished",
            "run_id": run_id,
            "runner_round_id": round.id,
            "game_round": round.game_round,
            "target": host,
            "team": team,
            "status": finish.status,
            "exit_code": finish.exit_code,
            "flags": finish.flag_count,
            "accepted": report.accepted,
            "rejected": report.rejected,
            "duplicates": duplicates,
            "pending": pending,
            "verdicts_settled": verdicts_settled,
            "duration_ms": (finish.finished_at - start.started_at).num_milliseconds()
        }));
        self.active_runs.lock().await.remove(&run_id);
        Ok(TargetOutcome {
            status: finish.status,
            flags: finish.flag_count,
            accepted: report.accepted,
            rejected: report.rejected,
            duplicates,
            pending,
        })
    }

    async fn spawn_and_wait(
        &self,
        round: RoundContext,
        run_id: Uuid,
        host: &str,
        team: Option<String>,
        regex: Regex,
        flag_sender: mpsc::Sender<FlagIngest>,
    ) -> Result<RunFinish> {
        let _global_permit = self.acquire_global_permit().await?;
        let mut command = Command::new(&self.options.command[0]);
        command.args(&self.options.command[1..]).arg(host);
        command.env("HAGUN_TARGET_HOST", host);
        command.env("HAGUN_TARGET_TEAM", team.clone().unwrap_or_default());
        command.env(
            "HAGUN_SERVICE",
            self.options.service.clone().unwrap_or_default(),
        );
        command.env("HAGUN_RUN_ID", run_id.to_string());
        command.env("HAGUN_RUNNER_ROUND_ID", round.id.to_string());
        command.env(
            "HAGUN_GAME_ROUND",
            round
                .game_round
                .map(|value| value.to_string())
                .unwrap_or_default(),
        );
        command.env("HAGUN_EXPLOIT_NAME", &self.exploit);
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        #[cfg(unix)]
        command.process_group(0);
        let mut child = command
            .spawn()
            .with_context(|| format!("failed to spawn {}", self.options.command[0]))?;
        let process_group_id = child.id().context("missing child process id")?;
        let stdout = child.stdout.take().context("missing child stdout")?;
        let stderr = child.stderr.take().context("missing child stderr")?;
        let stdout_path = self
            .options
            .data_dir
            .join("logs")
            .join(format!("{run_id}.stdout"));
        let stderr_path = self
            .options
            .data_dir
            .join("logs")
            .join(format!("{run_id}.stderr"));
        let tail_limit = round.log_tail_bytes;
        let exploit = self.exploit.clone();
        let service = self.options.service.clone();
        let runner_id = self.runner_id.clone();
        let mut stdout_task = tokio::spawn(async move {
            read_stream(
                stdout,
                stdout_path,
                tail_limit,
                Some(regex),
                Some(StreamMeta {
                    exploit,
                    service,
                    team,
                    runner_id,
                    run_id,
                    game_round: round.game_round,
                    flag_sender,
                }),
            )
            .await
        });
        let mut stderr_task =
            tokio::spawn(
                async move { read_stream(stderr, stderr_path, tail_limit, None, None).await },
            );
        let timeout = round.timeout_secs;
        let mut shutdown = self.shutdown.subscribe();
        let status = if *shutdown.borrow() {
            kill_child_group(&mut child).await?;
            RunStatus::Cancelled
        } else {
            tokio::select! {
                result = child.wait() => {
                    let exit = result?;
                    if exit.success() { RunStatus::Completed } else { RunStatus::Error }
                }
                _ = tokio::time::sleep(Duration::from_secs(timeout)) => {
                    kill_child_group(&mut child).await?;
                    RunStatus::Timeout
                }
                _ = shutdown.changed() => {
                    kill_child_group(&mut child).await?;
                    RunStatus::Cancelled
                }
            }
        };
        let ((stdout_tail, flag_count), (stderr_tail, _)) = match tokio::time::timeout(
            Duration::from_secs(2),
            wait_stream_tasks(&mut stdout_task, &mut stderr_task),
        )
        .await
        {
            Ok(result) => result?,
            Err(_) => {
                kill_remaining_process_group(&mut child, process_group_id).await?;
                match tokio::time::timeout(
                    Duration::from_secs(2),
                    wait_stream_tasks(&mut stdout_task, &mut stderr_task),
                )
                .await
                {
                    Ok(result) => result?,
                    Err(_) => {
                        stdout_task.abort();
                        stderr_task.abort();
                        let _ = stdout_task.await;
                        let _ = stderr_task.await;
                        bail!("stdout/stderr drain did not finish after process-group kill");
                    }
                }
            }
        };
        let exit_code = if status == RunStatus::Completed || status == RunStatus::Error {
            child
                .try_wait()
                .ok()
                .flatten()
                .and_then(|value| value.code())
        } else {
            None
        };
        Ok(RunFinish {
            finished_at: Utc::now(),
            status,
            exit_code,
            flag_count,
            stdout_tail,
            stderr_tail,
        })
    }

    fn emit(&self, event: serde_json::Value) {
        if self.options.json {
            println!("{event}");
        } else {
            match event.get("event").and_then(|value| value.as_str()) {
                Some("round_started") => println!(
                    "round started: {} targets, concurrency {}",
                    event["targets"], event["concurrency"]
                ),
                Some("round_skipped") => println!("round skipped: previous round overran interval"),
                Some("round_finished") => println!(
                    "round finished: {} completed, {} error, {} timeout, {} cancelled, {} flags, {} accepted, {} rejected, {} duplicates, {} pending, verdicts={}",
                    event["completed"],
                    event["error"],
                    event["timeout"],
                    event["cancelled"],
                    event["flags"],
                    event["accepted"],
                    event["rejected"],
                    event["duplicates"],
                    event["pending"],
                    if event["verdicts_settled"].as_bool().unwrap_or(false) {
                        "settled"
                    } else {
                        "partial"
                    }
                ),
                Some("run_finished") => println!(
                    "{} {} exit={} flags={} accepted={} rejected={} duplicates={} pending={} verdicts={} duration={}ms",
                    event["target"].as_str().unwrap_or("unknown"),
                    event["status"].as_str().unwrap_or("unknown"),
                    event["exit_code"],
                    event["flags"],
                    event["accepted"],
                    event["rejected"],
                    event["duplicates"],
                    event["pending"],
                    if event["verdicts_settled"].as_bool().unwrap_or(false) {
                        "settled"
                    } else {
                        "partial"
                    },
                    event["duration_ms"]
                ),
                Some("run_error") => eprintln!(
                    "run failed on {}: {}",
                    event["target"].as_str().unwrap_or("unknown"),
                    event["error"].as_str().unwrap_or("unknown error")
                ),
                Some("server_warning") => eprintln!("server warning: {}", event["error"]),
                _ => println!("{event}"),
            }
        }
    }
}

pub async fn dry_run(api: Option<ApiClient>, options: RunOptions) -> Result<()> {
    if options.command.is_empty() {
        return Err(crate::error::CliError::new(
            "invalid_usage",
            "exploit command cannot be empty",
        )
        .into());
    }
    let cached = load_cached_config(&options.data_dir).await;
    let remote = if cached.is_err() {
        match &api {
            Some(api) => Some(
                match tokio::time::timeout(Duration::from_secs(2), api.runner_config()).await {
                    Ok(result) => result,
                    Err(_) => anyhow::bail!("runner configuration request exceeded 2s"),
                },
            ),
            None => None,
        }
    } else {
        None
    };
    let (config, config_source) = match cached {
        Ok(config) => (config, "cache"),
        Err(cache_error) => match remote {
            Some(Ok(config)) => (config, "server"),
            _remote if !options.targets.is_empty() => {
                let literal = options.targets.iter().all(|target| {
                    target
                        .trim_start_matches('[')
                        .trim_end_matches(']')
                        .parse::<std::net::IpAddr>()
                        .is_ok()
                });
                if !literal {
                    return Err(crate::error::CliError::new(
                        "invalid_target",
                        "offline dry-run requires literal IP targets; aliases and hostnames require server/cache configuration",
                    )
                    .into());
                }
                (
                    RunnerConfigResponse {
                        revision: 0,
                        game_round: None,
                        game: GameConfig::default(),
                        runner: RunnerDefaults::default(),
                        teams: Default::default(),
                        services: Default::default(),
                    },
                    "offline-defaults",
                )
            }
            Some(Err(error)) => {
                return Err(error).context(
                    "failed to fetch runner configuration and no valid cache is available",
                );
            }
            _ => {
                return Err(crate::error::CliError::config(format!(
                    "runner configuration is unavailable: {cache_error}; pass --target for an offline dry-run"
                ))
                .into());
            }
        },
    };
    let targets = select_targets(&options, &config).map_err(|_| {
        crate::error::CliError::new("invalid_target", "no targets selected")
            .with_hint("Pass --target or run hagun teams to inspect configured targets")
    })?;
    if targets.is_empty() {
        return Err(
            crate::error::CliError::new("invalid_target", "no targets selected")
                .with_hint("Pass --target or run hagun teams to inspect configured targets")
                .into(),
        );
    }
    let concurrency = options.concurrency.unwrap_or(targets.len()).max(1);
    let interval_secs = options.interval_secs.unwrap_or(config.runner.interval_secs);
    let timeout_secs = options.timeout_secs.unwrap_or(config.runner.timeout_secs);
    let environment = [
        "HAGUN_TARGET_HOST",
        "HAGUN_TARGET_TEAM",
        "HAGUN_SERVICE",
        "HAGUN_RUN_ID",
        "HAGUN_RUNNER_ROUND_ID",
        "HAGUN_GAME_ROUND",
        "HAGUN_EXPLOIT_NAME",
    ];
    if options.json {
        println!(
            "{}",
            json!({
                "event": "dry_run_started",
                "targets": targets.len(),
                "concurrency": concurrency,
                "interval_secs": interval_secs,
                "timeout_secs": timeout_secs,
                "config_source": config_source,
                "revision": config.revision,
                "environment": environment,
            })
        );
    } else {
        println!(
            "dry-run: {} targets, concurrency {}, interval {}s, timeout {}s, config {} (revision {})",
            targets.len(),
            concurrency,
            interval_secs,
            timeout_secs,
            config_source,
            config.revision
        );
        println!("environment: {}", environment.join(", "));
    }
    for (host, team) in targets {
        let mut command = options.command.clone();
        command.push(host.clone());
        if options.json {
            println!(
                "{}",
                json!({
                    "event": "dry_run_target",
                    "target": host,
                    "team": team,
                    "command": command,
                })
            );
        } else {
            println!(
                "target: {} (team {})\n  command: {}",
                host,
                team.as_deref().unwrap_or("-"),
                shell_words::join(&command)
            );
        }
    }
    Ok(())
}

#[derive(Default)]
struct FlagReport {
    unique: i64,
    local_pending: i64,
    accepted: i64,
    rejected: i64,
    pending: i64,
}

impl Runner {
    async fn flag_report(&self, run_id: Uuid, extracted: i64) -> FlagReport {
        if extracted == 0 || self.options.verdict_wait_secs == 0 {
            return FlagReport {
                local_pending: extracted,
                ..Default::default()
            };
        }
        let wait = Duration::from_secs(self.options.verdict_wait_secs);
        let result = tokio::time::timeout(wait, async {
            loop {
                let mut report = self.flag_report_once(run_id).await?;
                report.local_pending = (extracted - report.unique).max(0);
                if report.pending + report.local_pending == 0 {
                    return Ok::<FlagReport, anyhow::Error>(report);
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        })
        .await;
        match result {
            Ok(Ok(report)) => report,
            Ok(Err(error)) => {
                self.emit(json!({"event": "server_warning", "error": error.to_string()}));
                FlagReport {
                    local_pending: extracted,
                    ..Default::default()
                }
            }
            Err(_) => {
                self.emit(json!({"event": "server_warning", "error": format!("verdict reporting exceeded {wait:?}")}));
                FlagReport {
                    local_pending: extracted,
                    ..Default::default()
                }
            }
        }
    }

    async fn flag_report_once(&self, run_id: Uuid) -> Result<FlagReport> {
        let query = FlagQuery {
            run_id: Some(run_id),
            ..Default::default()
        };
        let mut report = FlagReport::default();
        let mut offset = 0;
        loop {
            let response = self.api.list_flags(query.clone(), 1000, offset).await?;
            let received = response.items.len();
            for flag in response.items {
                report.unique += 1;
                match flag.status {
                    FlagStatus::Accepted => report.accepted += 1,
                    FlagStatus::Rejected => report.rejected += 1,
                    FlagStatus::Queued | FlagStatus::Submitting | FlagStatus::RetryWait => {
                        report.pending += 1
                    }
                    FlagStatus::Expired => {}
                }
            }
            offset += received as i64;
            if received < 1000 || offset >= response.total {
                break;
            }
        }
        Ok(report)
    }
}

#[derive(Clone)]
struct StreamMeta {
    exploit: String,
    service: Option<String>,
    team: Option<String>,
    runner_id: String,
    run_id: Uuid,
    game_round: Option<i64>,
    flag_sender: mpsc::Sender<FlagIngest>,
}

async fn wait_stream_tasks(
    stdout: &mut tokio::task::JoinHandle<Result<(String, i64)>>,
    stderr: &mut tokio::task::JoinHandle<Result<(String, i64)>>,
) -> Result<((String, i64), (String, i64))> {
    let (stdout, stderr) = tokio::join!(stdout, stderr);
    Ok((stdout??, stderr??))
}

async fn read_stream<R: AsyncRead + Unpin>(
    reader: R,
    path: PathBuf,
    tail_limit: usize,
    regex: Option<Regex>,
    meta: Option<StreamMeta>,
) -> Result<(String, i64)> {
    let mut reader = BufReader::new(reader);
    let mut file = fsutil::create_file(&path).await?;
    let mut written = 0_u64;
    let mut tail = Tail::new(tail_limit);
    let mut flag_count = 0;
    loop {
        let mut line = Vec::new();
        let eof = loop {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                break true;
            }
            let take = available
                .iter()
                .position(|byte| *byte == b'\n')
                .map(|index| index + 1)
                .unwrap_or(available.len());
            if line.len() + take > 1024 * 1024 {
                bail!("log line exceeds 1 MiB limit");
            }
            let terminated = available[take - 1] == b'\n';
            line.extend_from_slice(&available[..take]);
            reader.consume(take);
            if terminated {
                break false;
            }
        };
        if line.is_empty() && eof {
            break;
        }
        if written >= 16 * 1024 * 1024 {
            file.flush().await?;
            drop(file);
            rotate_log(&path, 0, 3).await?;
            file = fsutil::create_file(&path).await?;
            written = 0;
        }
        file.write_all(&line).await?;
        written += line.len() as u64;
        tail.push(&line);
        if let (Some(regex), Some(meta)) = (&regex, &meta) {
            for matched in regex.find_iter(&line) {
                let flag = String::from_utf8_lossy(matched.as_bytes()).to_string();
                meta.flag_sender
                    .send(FlagIngest {
                        flag,
                        exploit: meta.exploit.clone(),
                        team: meta.team.clone(),
                        service: meta.service.clone(),
                        runner_id: meta.runner_id.clone(),
                        run_id: meta.run_id,
                        occurrence_id: Some(Uuid::new_v4()),
                        found_game_round: meta.game_round,
                        found_at: Utc::now(),
                    })
                    .await?;
                flag_count += 1;
            }
        }
        if eof {
            break;
        }
    }
    file.flush().await?;
    Ok((tail.as_string(), flag_count))
}

struct Tail {
    limit: usize,
    bytes: VecDeque<u8>,
}

impl Tail {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            bytes: VecDeque::with_capacity(limit),
        }
    }

    fn push(&mut self, bytes: &[u8]) {
        self.bytes.extend(bytes);
        while self.bytes.len() > self.limit {
            self.bytes.pop_front();
        }
    }

    fn as_string(&self) -> String {
        String::from_utf8_lossy(&self.bytes.iter().copied().collect::<Vec<_>>()).to_string()
    }
}

async fn rotate_log(path: &Path, max_bytes: u64, keep: usize) -> Result<()> {
    let Ok(metadata) = fs::metadata(path).await else {
        return Ok(());
    };
    if metadata.len() <= max_bytes || keep == 0 {
        return Ok(());
    }
    let oldest = path.with_extension(format!(
        "{}.{keep}",
        path.extension()
            .and_then(|value| value.to_str())
            .unwrap_or_default()
    ));
    if fs::metadata(&oldest).await.is_ok() {
        fs::remove_file(&oldest).await?;
    }
    for index in (1..keep).rev() {
        let source = path.with_extension(format!(
            "{}.{index}",
            path.extension()
                .and_then(|value| value.to_str())
                .unwrap_or_default()
        ));
        let destination = path.with_extension(format!(
            "{}.{}",
            path.extension()
                .and_then(|value| value.to_str())
                .unwrap_or_default(),
            index + 1
        ));
        if fs::metadata(&source).await.is_ok() {
            fs::rename(source, destination).await?;
        }
    }
    let first = path.with_extension(format!(
        "{}.1",
        path.extension()
            .and_then(|value| value.to_str())
            .unwrap_or_default()
    ));
    fs::rename(path, first).await?;
    Ok(())
}

async fn bounded_drain(task: &mut tokio::task::JoinHandle<Result<()>>, name: &str) -> Result<()> {
    match tokio::time::timeout(Duration::from_secs(5), &mut *task).await {
        Ok(result) => {
            result??;
            Ok(())
        }
        Err(_) => {
            task.abort();
            let _ = task.await;
            eprintln!("{name} final drain exceeded 5s; pending records remain on disk");
            Ok(())
        }
    }
}

fn spawn_heartbeat(runner: &Runner, flags: Arc<FlagSpool>) -> tokio::task::JoinHandle<()> {
    let api = runner.api.clone();
    let runner_id = runner.runner_id.clone();
    let exploit = runner.exploit.clone();
    let exploit_hash = runner.exploit_hash.clone();
    let current_runner_round_id = runner.current_runner_round_id.clone();
    let runs = runner.metadata_spool.clone();
    let shutdown = runner.shutdown.clone();
    let host = host_name();
    let data_dir = runner.options.data_dir.clone();
    tokio::spawn(async move {
        let mut interval = fsutil::skipped_interval(Duration::from_secs(5));
        let mut stopped = shutdown.subscribe();
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    let current_runner_round_id = *current_runner_round_id.lock().await;
                    let paused = fs::try_exists(data_dir.join("runner.paused")).await.unwrap_or(false);
                    let state = pause_state(paused, current_runner_round_id.is_some());
                    let spool_pending = match (flags.pending_count().await, runs.pending_count().await) {
                        (Ok(flags), Ok(runs)) => flags + runs,
                        (Err(error), _) => {
                            eprintln!("heartbeat skipped: failed to read flag spool count: {error}");
                            continue;
                        }
                        (_, Err(error)) => {
                            eprintln!("heartbeat skipped: failed to read run event spool count: {error}");
                            continue;
                        }
                    };
                    let body = json!({
                        "runner_id": runner_id,
                        "host": host,
                        "exploit": exploit,
                        "exploit_hash": exploit_hash.lock().await.clone(),
                        "seen_at": Utc::now(),
                        "current_runner_round_id": current_runner_round_id,
                        "spool_pending": spool_pending,
                        "state": state,
                    });
                    if let Ok(Err(error)) = tokio::time::timeout(
                        Duration::from_secs(2),
                        api.runner_heartbeat(body),
                    )
                    .await
                    {
                        eprintln!("runner heartbeat failed: {error}");
                    }
                }
                _ = stopped.changed() => break,
            }
        }
    })
}

fn spawn_maintenance(runner: &Runner) -> tokio::task::JoinHandle<()> {
    let data_dir = runner.options.data_dir.clone();
    let active_runs = runner.active_runs.clone();
    let retention_bytes = runner.options.log_retention_bytes;
    let runner_log_max_bytes = runner.options.runner_log_max_bytes;
    let shutdown = runner.shutdown.clone();
    tokio::spawn(async move {
        let mut interval = fsutil::skipped_interval(Duration::from_secs(30));
        let mut stopped = shutdown.subscribe();
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    if let Err(error) = copytruncate_log(&data_dir.join("runner.log"), runner_log_max_bytes, 3).await {
                        eprintln!("runner log rotation failed: {error}");
                    }
                    if let Err(error) = enforce_log_retention(&data_dir, retention_bytes, &active_runs).await {
                        eprintln!("run log retention failed: {error}");
                    }
                }
                _ = stopped.changed() => break,
            }
        }
    })
}

async fn copytruncate_log(path: &Path, max_bytes: u64, keep: usize) -> Result<()> {
    let Ok(metadata) = fs::metadata(path).await else {
        return Ok(());
    };
    if metadata.len() <= max_bytes || keep == 0 {
        return Ok(());
    }
    let extension = path
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or_default();
    let oldest = path.with_extension(format!("{extension}.{keep}"));
    if fs::metadata(&oldest).await.is_ok() {
        fs::remove_file(oldest).await?;
    }
    for index in (1..keep).rev() {
        let source = path.with_extension(format!("{extension}.{index}"));
        if fs::metadata(&source).await.is_ok() {
            fs::rename(
                &source,
                path.with_extension(format!("{extension}.{}", index + 1)),
            )
            .await?;
        }
    }
    fs::copy(path, path.with_extension(format!("{extension}.1"))).await?;
    fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)
        .await?;
    Ok(())
}

async fn enforce_log_retention(
    data_dir: &Path,
    budget_bytes: u64,
    active_runs: &Arc<Mutex<BTreeSet<Uuid>>>,
) -> Result<()> {
    let mut entries = Vec::new();
    let mut total = 0_u64;
    let mut directory = match fs::read_dir(data_dir.join("logs")).await {
        Ok(directory) => directory,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    while let Some(entry) = directory.next_entry().await? {
        if !entry.file_type().await?.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let Some(run_id) = name
            .split('.')
            .next()
            .and_then(|value| Uuid::parse_str(value).ok())
        else {
            continue;
        };
        let metadata = entry.metadata().await?;
        total += metadata.len();
        entries.push((
            entry.path(),
            run_id,
            metadata.len(),
            metadata
                .modified()
                .unwrap_or(std::time::SystemTime::UNIX_EPOCH),
        ));
    }
    entries.sort_by_key(|(_, _, _, modified)| *modified);
    for (path, run_id, size, _) in entries {
        if total <= budget_bytes {
            break;
        }
        if active_runs.lock().await.contains(&run_id) {
            continue;
        }
        match fs::remove_file(&path).await {
            Ok(()) => total = total.saturating_sub(size),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                total = total.saturating_sub(size);
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

pub fn pause_state(paused: bool, active_round: bool) -> &'static str {
    match (paused, active_round) {
        (true, true) => "pausing",
        (true, false) => "paused",
        (false, _) => "running",
    }
}

pub async fn pause(data_dir: &Path) -> Result<&'static str> {
    let running = fs::read_to_string(data_dir.join("runner.pid"))
        .await
        .ok()
        .and_then(|value| value.trim().parse::<u32>().ok())
        .is_some_and(process_exists);
    if !running {
        return Err(crate::error::CliError::new(
            "runner_not_running",
            "cannot pause a stopped runner; start it first or use resume to clear a stale pause marker",
        )
        .into());
    }
    fs::write(data_dir.join("runner.paused"), b"paused\n").await?;
    let active = fs::read(data_dir.join("runner.json"))
        .await
        .ok()
        .and_then(|source| serde_json::from_slice::<serde_json::Value>(&source).ok())
        .is_some_and(|metadata| !metadata["current_runner_round_id"].is_null());
    Ok(pause_state(true, active))
}

pub async fn resume(data_dir: &Path) -> Result<()> {
    match fs::remove_file(data_dir.join("runner.paused")).await {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

async fn write_runner_metadata(runner: &Runner) -> Result<()> {
    let value = json!({
        "runner_id": runner.runner_id,
        "name": runner.exploit,
        "exploit": runner.exploit,
        "exploit_hash": runner.exploit_hash.lock().await.clone(),
        "pid": std::process::id(),
        "data_dir": runner.options.data_dir,
        "command": runner.options.command,
        "options": runner.options,
        "current_runner_round_id": *runner.current_runner_round_id.lock().await,
        "state": pause_state(
            runner.options.data_dir.join("runner.paused").exists(),
            runner.current_runner_round_id.lock().await.is_some()
        ),
        "updated_at": Utc::now(),
    });
    fsutil::atomic_write(
        &runner.options.data_dir.join("runner.json"),
        serde_json::to_vec(&value)?,
    )
    .await
}

#[derive(Debug)]
pub struct RunnerOwnership {
    data_dir: PathBuf,
    pid: u32,
}

impl RunnerOwnership {
    pub async fn acquire(data_dir: &Path) -> Result<Self> {
        let pid = std::process::id();
        let lock_path = data_dir.join("runner.lock");
        for _ in 0..2 {
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
                .await
            {
                Ok(mut file) => {
                    file.write_all(pid.to_string().as_bytes()).await?;
                    file.flush().await?;
                    return Ok(Self {
                        data_dir: data_dir.to_owned(),
                        pid,
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    let holder = fs::read_to_string(&lock_path)
                        .await
                        .ok()
                        .and_then(|value| value.trim().parse::<u32>().ok());
                    if let Some(holder) = holder {
                        if process_exists(holder) {
                            return Err(crate::error::CliError::new(
                                "runner_running",
                                format!("runner is already running with pid {holder}"),
                            )
                            .into());
                        }
                    } else if fs::metadata(&lock_path)
                        .await
                        .ok()
                        .and_then(|metadata| metadata.modified().ok())
                        .and_then(|modified| modified.elapsed().ok())
                        .is_none_or(|age| age < Duration::from_secs(60))
                    {
                        return Err(crate::error::CliError::new(
                            "runner_starting",
                            "runner lock is being initialized; retry shortly",
                        )
                        .into());
                    }
                    fs::remove_file(&lock_path).await?;
                }
                Err(error) => return Err(error.into()),
            }
        }
        bail!("failed to acquire runner lock {}", lock_path.display())
    }
}

impl Drop for RunnerOwnership {
    fn drop(&mut self) {
        let lock_path = self.data_dir.join("runner.lock");
        if std::fs::read_to_string(&lock_path)
            .is_ok_and(|value| value.trim() == self.pid.to_string())
        {
            let _ = std::fs::remove_file(lock_path);
        }
        let pid_path = self.data_dir.join("runner.pid");
        if std::fs::read_to_string(&pid_path)
            .is_ok_and(|value| value.trim() == self.pid.to_string())
        {
            let _ = std::fs::remove_file(pid_path);
        }
        let ready_path = self.data_dir.join("runner.ready");
        if std::fs::read_to_string(&ready_path)
            .is_ok_and(|value| value.trim() == self.pid.to_string())
        {
            let _ = std::fs::remove_file(ready_path);
        }
    }
}

pub async fn detach(options: RunOptions) -> Result<u32> {
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    detach_with_arguments(options, arguments).await
}

pub async fn restart(data_dir: &Path, config: Option<&PathBuf>) -> Result<u32> {
    let (options, arguments) = saved_runner_arguments(data_dir, config).await?;
    stop(data_dir).await?;
    detach_with_arguments(options, arguments).await
}

pub async fn supervise_saved(data_dir: &Path, config: Option<&PathBuf>) -> Result<()> {
    let (_, arguments) = saved_runner_arguments(data_dir, config).await?;
    supervise(data_dir, arguments).await
}

async fn saved_runner_arguments(
    data_dir: &Path,
    config: Option<&PathBuf>,
) -> Result<(RunOptions, Vec<String>)> {
    let metadata = fs::read(data_dir.join("runner.json")).await?;
    let metadata: serde_json::Value = serde_json::from_slice(&metadata)?;
    let options: RunOptions = serde_json::from_value(metadata["options"].clone())?;
    if options.once {
        bail!("runners restart and supervise support periodic runners only");
    }
    let mut arguments = vec!["run".to_owned()];
    if let Some(config) = config {
        arguments.push("--config".to_owned());
        arguments.push(config.to_string_lossy().to_string());
    }
    if options.json {
        arguments.push("--json".to_owned());
    }
    if let Some(name) = &options.name {
        arguments.extend(["--name".to_owned(), name.clone()]);
    }
    if let Some(service) = &options.service {
        arguments.extend(["--service".to_owned(), service.clone()]);
    }
    for target in &options.targets {
        arguments.extend(["--target".to_owned(), target.clone()]);
    }
    for target in &options.exclude_targets {
        arguments.extend(["--exclude-target".to_owned(), target.clone()]);
    }
    if let Some(value) = options.global_concurrency {
        arguments.extend(["--global-concurrency".to_owned(), value.to_string()]);
    }
    arguments.extend([
        "--log-retention-bytes".to_owned(),
        options.log_retention_bytes.to_string(),
        "--runner-log-max-bytes".to_owned(),
        options.runner_log_max_bytes.to_string(),
        "--spool-max-bytes".to_owned(),
        options.spool_max_bytes.to_string(),
    ]);
    if let Some(value) = options.interval_secs {
        arguments.extend(["--interval".to_owned(), value.to_string()]);
    }
    if let Some(value) = options.timeout_secs {
        arguments.extend(["--timeout".to_owned(), value.to_string()]);
    }
    arguments.extend([
        "--verdict-wait-secs".to_owned(),
        options.verdict_wait_secs.to_string(),
    ]);
    if let Some(value) = options.concurrency {
        arguments.extend(["--concurrency".to_owned(), value.to_string()]);
    }
    if options.fail_on_error {
        arguments.push("--fail-on-error".to_owned());
    }
    arguments.extend([
        "--data-dir".to_owned(),
        data_dir.to_string_lossy().to_string(),
        "--".to_owned(),
    ]);
    arguments.extend(options.command.clone());
    Ok((options, arguments))
}

async fn detach_with_arguments(options: RunOptions, arguments: Vec<String>) -> Result<u32> {
    if let Ok(value) = fs::read_to_string(options.data_dir.join("watchdog.pid")).await
        && let Ok(pid) = value.trim().parse::<u32>()
        && process_exists(pid)
    {
        return Err(crate::error::CliError::new(
            "runner_running",
            format!("runner watchdog is already running with pid {pid}"),
        )
        .into());
    }
    if let Ok(value) = fs::read_to_string(options.data_dir.join("runner.pid")).await {
        if let Ok(pid) = value.trim().parse::<u32>()
            && process_exists(pid)
        {
            return Err(crate::error::CliError::new(
                "runner_running",
                format!("runner is already running with pid {pid}"),
            )
            .into());
        }
        let _ = fs::remove_file(options.data_dir.join("runner.pid")).await;
    }
    fsutil::create_dir_all(&options.data_dir)?;
    fsutil::create_dir_all(&options.data_dir.join("logs"))?;
    let log_path = options.data_dir.join("runner.log");
    rotate_log(&log_path, options.runner_log_max_bytes, 3).await?;
    let log = fsutil::open_log(&log_path)?;
    let error_log = log.try_clone()?;
    let mut filtered_arguments = Vec::new();
    let mut exploit_arguments = false;
    let mut detach_removed = false;
    for argument in arguments {
        if argument == "--" {
            exploit_arguments = true;
            filtered_arguments.push(argument);
        } else if argument == "--detach" && !exploit_arguments && !detach_removed {
            detach_removed = true;
        } else {
            filtered_arguments.push(argument);
        }
    }
    let supervised = !options.once;
    let launch_arguments = if supervised {
        let mut launch = vec![
            "__watchdog".to_owned(),
            options.data_dir.to_string_lossy().to_string(),
            "--".to_owned(),
        ];
        launch.extend(filtered_arguments);
        launch
    } else {
        filtered_arguments
    };
    for name in ["runner.stop", "watchdog.armed", "runner.paused"] {
        match fs::remove_file(options.data_dir.join(name)).await {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    let mut command = Command::new(std::env::current_exe()?);
    command
        .args(launch_arguments)
        .stdin(Stdio::null())
        .stdout(log)
        .stderr(error_log);
    #[cfg(unix)]
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
    }
    let mut child = command.spawn()?;
    let pid = child.id().context("failed to get detached process id")?;
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            if !supervised && status.success() {
                return Ok(pid);
            }
            if let Some(holder) = fs::read_to_string(options.data_dir.join("runner.lock"))
                .await
                .ok()
                .and_then(|value| value.trim().parse::<u32>().ok())
                && holder != pid
                && process_exists(holder)
            {
                return Err(crate::error::CliError::new(
                    "runner_running",
                    format!("runner is already running with pid {holder}"),
                )
                .into());
            }
            let detail = last_log_line(&log_path).await;
            bail!("detached runner exited with {status} before startup: {detail}");
        }
        if supervised {
            let watchdog_ready = fs::read_to_string(options.data_dir.join("watchdog.pid"))
                .await
                .is_ok_and(|value| value.trim() == pid.to_string());
            let runner_pid = fs::read_to_string(options.data_dir.join("runner.pid"))
                .await
                .ok()
                .and_then(|value| value.trim().parse::<u32>().ok());
            let runner_ready = fs::read_to_string(options.data_dir.join("runner.ready"))
                .await
                .ok()
                .and_then(|value| value.trim().parse::<u32>().ok());
            if watchdog_ready
                && let Some(runner_pid) = runner_pid
                && Some(runner_pid) == runner_ready
                && process_exists(runner_pid)
            {
                fs::write(options.data_dir.join("watchdog.armed"), b"ready\n").await?;
                return Ok(runner_pid);
            }
        } else if fs::read_to_string(options.data_dir.join("runner.ready"))
            .await
            .is_ok_and(|value| value.trim() == pid.to_string())
        {
            return Ok(pid);
        }
        if started.elapsed() >= Duration::from_secs(10) {
            let _ = stop(&options.data_dir).await;
            bail!("detached runner did not become ready within 10s");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

pub async fn supervise(data_dir: &Path, arguments: Vec<String>) -> Result<()> {
    if arguments.is_empty() {
        bail!("watchdog runner arguments cannot be empty");
    }
    let _ownership = WatchdogOwnership::acquire(data_dir).await?;
    let mut signals = SupervisorSignals::new()?;
    let watchdog_pid = std::process::id();
    fs::write(data_dir.join("watchdog.pid"), watchdog_pid.to_string()).await?;
    let mut backoff_secs = 1_u64;
    let mut reached_readiness = false;
    loop {
        if data_dir.join("runner.stop").exists() {
            return Ok(());
        }
        let mut command = Command::new(std::env::current_exe()?);
        command.args(&arguments).stdin(Stdio::null());
        #[cfg(unix)]
        command.process_group(0);
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(error) if !reached_readiness => return Err(error.into()),
            Err(error) => {
                eprintln!("watchdog failed to spawn runner: {error}");
                if !wait_backoff(&mut signals, backoff_secs).await {
                    fs::write(data_dir.join("runner.stop"), b"stopped\n").await?;
                    return Ok(());
                }
                backoff_secs = (backoff_secs * 2).min(30);
                continue;
            }
        };
        let child_pid = child.id().context("watchdog runner has no pid")?;
        let started = Instant::now();
        let mut ready = false;
        let status = loop {
            tokio::select! {
                result = child.wait() => break result?,
                _ = signals.wait() => {
                    stop_supervised_child(data_dir, &mut child, child_pid).await?;
                    return Ok(());
                }
                _ = tokio::time::sleep(Duration::from_millis(50)) => {
                    if fs::read_to_string(data_dir.join("runner.ready"))
                        .await
                        .is_ok_and(|value| value.trim() == child_pid.to_string())
                    {
                        ready = true;
                        fs::write(data_dir.join("watchdog.armed"), b"ready\n").await?;
                    }
                }
            }
        };
        reached_readiness |= ready || data_dir.join("watchdog.armed").exists();
        if !reached_readiness {
            bail!("runner exited before initial readiness: {status}");
        }
        if data_dir.join("runner.stop").exists() {
            return Ok(());
        }
        eprintln!("watchdog restarting runner after unexpected exit {status}");
        if !wait_backoff(&mut signals, backoff_secs).await {
            fs::write(data_dir.join("runner.stop"), b"stopped\n").await?;
            return Ok(());
        }
        if ready && started.elapsed() >= Duration::from_secs(30) {
            backoff_secs = 1;
        } else {
            backoff_secs = (backoff_secs * 2).min(30);
        }
    }
}

struct SupervisorSignals {
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
}

impl SupervisorSignals {
    fn new() -> Result<Self> {
        #[cfg(unix)]
        {
            Ok(Self {
                terminate: tokio::signal::unix::signal(
                    tokio::signal::unix::SignalKind::terminate(),
                )?,
            })
        }
        #[cfg(not(unix))]
        {
            Ok(Self {})
        }
    }

    async fn wait(&mut self) {
        #[cfg(unix)]
        tokio::select! {
            _ = self.terminate.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

async fn wait_backoff(signals: &mut SupervisorSignals, seconds: u64) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(Duration::from_secs(seconds)) => true,
        _ = signals.wait() => false,
    }
}

async fn stop_supervised_child(data_dir: &Path, child: &mut Child, pid: u32) -> Result<()> {
    fs::write(data_dir.join("runner.stop"), b"stopped\n").await?;
    #[cfg(unix)]
    unsafe {
        libc::kill(-(pid as i32), libc::SIGTERM);
    }
    #[cfg(not(unix))]
    {
        let _ = child.start_kill();
    }
    if tokio::time::timeout(Duration::from_secs(35), child.wait())
        .await
        .is_err()
    {
        kill_child_group(child).await?;
    }
    cleanup_runner_files(data_dir, pid as i32).await;
    Ok(())
}

async fn last_log_line(path: &Path) -> String {
    fs::read_to_string(path)
        .await
        .ok()
        .and_then(|content| {
            content
                .lines()
                .rfind(|line| !line.trim().is_empty())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "no diagnostic output".to_owned())
}

struct WatchdogOwnership {
    data_dir: PathBuf,
    pid: u32,
}

impl WatchdogOwnership {
    async fn acquire(data_dir: &Path) -> Result<Self> {
        let pid = std::process::id();
        let path = data_dir.join("watchdog.lock");
        for _ in 0..2 {
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .await
            {
                Ok(mut file) => {
                    file.write_all(pid.to_string().as_bytes()).await?;
                    file.flush().await?;
                    return Ok(Self {
                        data_dir: data_dir.to_owned(),
                        pid,
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    let holder = fs::read_to_string(&path)
                        .await
                        .ok()
                        .and_then(|value| value.trim().parse::<u32>().ok());
                    if let Some(holder) = holder
                        && process_exists(holder)
                    {
                        bail!("runner watchdog is already running with pid {holder}");
                    }
                    fs::remove_file(&path).await?;
                }
                Err(error) => return Err(error.into()),
            }
        }
        bail!("failed to acquire runner watchdog lock {}", path.display());
    }
}

impl Drop for WatchdogOwnership {
    fn drop(&mut self) {
        for name in ["watchdog.lock", "watchdog.pid"] {
            let path = self.data_dir.join(name);
            if std::fs::read_to_string(&path)
                .is_ok_and(|value| value.trim() == self.pid.to_string())
            {
                let _ = std::fs::remove_file(path);
            }
        }
    }
}

pub enum StopOutcome {
    Stopped(u32),
    AlreadyStopped,
}

pub async fn stop(data_dir: &Path) -> Result<StopOutcome> {
    let supervised = stop_watchdog(data_dir).await?;
    resume(data_dir).await?;
    let value = match fs::read_to_string(data_dir.join("runner.pid")).await {
        Ok(value) => value,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && supervised => {
            match fs::read_to_string(data_dir.join("runner.lock")).await {
                Ok(value) => value,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(StopOutcome::AlreadyStopped);
                }
                Err(error) => return Err(error.into()),
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(StopOutcome::AlreadyStopped);
        }
        Err(error) => return Err(error.into()),
    };
    let Ok(pid) = value.trim().parse::<i32>() else {
        let _ = fs::remove_file(data_dir.join("runner.pid")).await;
        return Ok(StopOutcome::AlreadyStopped);
    };
    if pid <= 0 {
        let _ = fs::remove_file(data_dir.join("runner.pid")).await;
        return Ok(StopOutcome::AlreadyStopped);
    }
    #[cfg(unix)]
    {
        let result = unsafe { libc::kill(-pid, libc::SIGTERM) };
        if result != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ESRCH) {
                cleanup_runner_files(data_dir, pid).await;
                return Ok(StopOutcome::AlreadyStopped);
            }
            bail!("failed to stop runner process group {pid}: {error}");
        }
    }
    #[cfg(not(unix))]
    {
        let status = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .status()
            .await?;
        if !status.success() && process_exists(pid as u32) {
            bail!("failed to stop runner process tree {pid}");
        }
    }
    let deadline = Instant::now() + Duration::from_secs(35);
    while process_exists(pid as u32) {
        if Instant::now() >= deadline {
            bail!("runner process {pid} did not stop within 35s");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    cleanup_runner_files(data_dir, pid).await;
    Ok(StopOutcome::Stopped(pid as u32))
}

async fn stop_watchdog(data_dir: &Path) -> Result<bool> {
    if !data_dir.exists() {
        return Ok(false);
    }
    fs::write(data_dir.join("runner.stop"), "stopped\n").await?;
    let _ = fs::remove_file(data_dir.join("watchdog.armed")).await;
    let supervised =
        data_dir.join("watchdog.pid").exists() || data_dir.join("watchdog.lock").exists();
    let value = match fs::read_to_string(data_dir.join("watchdog.pid")).await {
        Ok(value) => value,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(supervised),
        Err(error) => return Err(error.into()),
    };
    let Ok(pid) = value.trim().parse::<i32>() else {
        let _ = fs::remove_file(data_dir.join("watchdog.pid")).await;
        return Ok(supervised);
    };
    if pid <= 0 {
        let _ = fs::remove_file(data_dir.join("watchdog.pid")).await;
        return Ok(supervised);
    }
    if process_exists(pid as u32) {
        #[cfg(unix)]
        {
            let result = unsafe { libc::kill(pid, libc::SIGTERM) };
            if result != 0 {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::ESRCH) {
                    bail!("failed to stop runner watchdog {pid}: {error}");
                }
            }
        }
        #[cfg(not(unix))]
        {
            let status = Command::new("taskkill")
                .args(["/PID", &pid.to_string(), "/T", "/F"])
                .status()
                .await?;
            if !status.success() && process_exists(pid as u32) {
                bail!("failed to stop runner watchdog {pid}");
            }
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while process_exists(pid as u32) {
            if Instant::now() >= deadline {
                bail!("runner watchdog {pid} did not stop within 5s");
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    for name in ["watchdog.lock", "watchdog.pid"] {
        let path = data_dir.join(name);
        if fs::read_to_string(&path)
            .await
            .is_ok_and(|value| value.trim() == pid.to_string())
        {
            let _ = fs::remove_file(path).await;
        }
    }
    Ok(supervised)
}

async fn cleanup_runner_files(data_dir: &Path, pid: i32) {
    for name in ["runner.lock", "runner.pid", "runner.ready"] {
        let path = data_dir.join(name);
        if fs::read_to_string(&path)
            .await
            .is_ok_and(|value| value.trim() == pid.to_string())
        {
            let _ = fs::remove_file(path).await;
        }
    }
}

async fn write_runner_pid(data_dir: &Path) -> Result<()> {
    fs::write(data_dir.join("runner.pid"), std::process::id().to_string()).await?;
    Ok(())
}

async fn mark_runner_ready(data_dir: &Path) -> Result<()> {
    fs::write(
        data_dir.join("runner.ready"),
        std::process::id().to_string(),
    )
    .await?;
    Ok(())
}

async fn load_or_create_runner_id(data_dir: &Path) -> Result<String> {
    let path = data_dir.join("runner_id");
    match fs::read_to_string(&path).await {
        Ok(value) => Ok(value.trim().to_owned()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let value = Uuid::new_v4().to_string();
            fs::write(path, &value).await?;
            Ok(value)
        }
        Err(error) => Err(error.into()),
    }
}

async fn save_cached_config(data_dir: &Path, config: &RunnerConfigResponse) -> Result<()> {
    fsutil::atomic_write(&data_dir.join("config.json"), serde_json::to_vec(config)?).await
}

pub fn host_name() -> String {
    #[cfg(unix)]
    {
        let mut buffer = [0_u8; 256];
        if unsafe { libc::gethostname(buffer.as_mut_ptr().cast(), buffer.len()) } == 0 {
            let end = buffer
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(buffer.len());
            let host = String::from_utf8_lossy(&buffer[..end]).trim().to_owned();
            if !host.is_empty() {
                return host;
            }
        }
    }
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .filter(|host| !host.trim().is_empty())
        .unwrap_or_else(|| "unknown".to_owned())
}

#[cfg(target_os = "linux")]
fn proc_stat_is_live(stat: &str) -> Option<bool> {
    let end = stat.rfind(") ")?;
    let state = stat.as_bytes().get(end + 2)?;
    Some(!matches!(state, b'Z' | b'X'))
}

pub fn process_exists(pid: u32) -> bool {
    #[cfg(unix)]
    {
        if unsafe { libc::kill(pid as i32, 0) } != 0 {
            return false;
        }
        #[cfg(target_os = "linux")]
        {
            return match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
                Ok(stat) => proc_stat_is_live(&stat).unwrap_or(false),
                Err(_) => false,
            };
        }
        #[cfg(not(target_os = "linux"))]
        {
            std::process::Command::new("ps")
                .args(["-o", "stat=", "-p", &pid.to_string()])
                .output()
                .map(|output| {
                    let state = String::from_utf8_lossy(&output.stdout);
                    let state = state.trim_start();
                    !state.is_empty() && !state.starts_with('Z')
                })
                .unwrap_or(false)
        }
    }
    #[cfg(not(unix))]
    {
        std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH"])
            .output()
            .map(|output| String::from_utf8_lossy(&output.stdout).contains(&pid.to_string()))
            .unwrap_or(false)
    }
}

async fn load_cached_config(data_dir: &Path) -> Result<RunnerConfigResponse> {
    let source = fs::read(data_dir.join("config.json")).await?;
    Ok(serde_json::from_slice(&source)?)
}

fn spawn_config_refresh(
    api: ApiClient,
    data_dir: PathBuf,
    sender: watch::Sender<RunnerConfigResponse>,
    shutdown: watch::Sender<bool>,
) {
    tokio::spawn(async move {
        let mut stopped = shutdown.subscribe();
        let mut failures = 0_u64;
        loop {
            let poll_secs = sender.borrow().runner.config_poll_secs.max(1);
            let delay = poll_secs * failures.clamp(1, 15);
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(delay)) => {
                    match api.runner_config().await {
                        Ok(config) => {
                            failures = 0;
                            if let Err(error) = save_cached_config(&data_dir, &config).await {
                                eprintln!("failed to cache configuration: {error}");
                            }
                            sender.send(config).ok();
                        }
                        Err(error) => {
                            failures += 1;
                            if failures == 1 || failures.is_power_of_two() {
                                eprintln!("configuration refresh failed: {error}");
                            }
                        }
                    }
                }
                _ = stopped.changed() => break,
            }
        }
    });
}

fn resolve_target(config: &RunnerConfigResponse, target: &str) -> (String, Option<String>) {
    if let Some(team) = config.teams.get(target) {
        return (team.host.clone(), Some(target.to_owned()));
    }
    let mut matching = config.teams.iter().filter(|(_, team)| team.host == target);
    let Some((name, _)) = matching.next() else {
        return (target.to_owned(), None);
    };
    if matching.next().is_some() {
        return (target.to_owned(), None);
    }
    (target.to_owned(), Some(name.clone()))
}

fn select_targets(
    options: &RunOptions,
    config: &RunnerConfigResponse,
) -> Result<Vec<(String, Option<String>)>> {
    let candidates = if options.targets.is_empty() {
        config
            .teams
            .iter()
            .filter(|(name, _)| name.as_str() != config.game.friendly_team)
            .map(|(name, team)| (team.host.clone(), Some(name.clone())))
            .collect::<Vec<_>>()
    } else {
        options
            .targets
            .iter()
            .map(|target| resolve_target(config, target))
            .collect()
    };
    let mut targets = Vec::new();
    for (host, team) in candidates {
        let excluded = options.exclude_targets.iter().any(|excluded| {
            team.as_deref() == Some(excluded.as_str())
                || host == *excluded
                || resolve_target(config, excluded).0 == host
        });
        if !excluded
            && !targets.iter().any(
                |(existing_host, existing_team): &(String, Option<String>)| {
                    *existing_host == host && *existing_team == team
                },
            )
        {
            targets.push((host, team));
        }
    }
    if targets.is_empty() {
        bail!("no targets selected");
    }
    Ok(targets)
}

fn next_round_schedule(started: Instant, finished: Instant, interval: Duration) -> (Instant, u64) {
    let interval = interval.max(Duration::from_millis(1));
    let elapsed = finished.saturating_duration_since(started);
    let skipped = elapsed.as_nanos() / interval.as_nanos();
    let next = started + interval.mul_f64(skipped as f64 + 1.0);
    (next, skipped.min(u64::MAX as u128) as u64)
}

fn compute_exploit_hash(command: &[String]) -> Result<String> {
    if let Some(path) = exploit_source_path(command) {
        return Ok(format!("{:x}", Sha256::digest(std::fs::read(path)?)));
    }
    Ok(format!(
        "{:x}",
        Sha256::digest(command.join(" ").as_bytes())
    ))
}

fn derive_exploit_name(command: &[String], explicit: Option<&str>) -> String {
    if let Some(name) = explicit {
        return name.to_owned();
    }
    if let Some(path) = exploit_source_path(command)
        && let Some(name) = path.file_name()
    {
        return name.to_string_lossy().to_string();
    }
    Path::new(&command[0])
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string()
}

fn exploit_source_path(command: &[String]) -> Option<&Path> {
    let files = command
        .iter()
        .map(String::as_str)
        .map(Path::new)
        .filter(|path| path.is_file())
        .collect::<Vec<_>>();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Some(path) = files.iter().copied().find(|path| {
            std::fs::metadata(path)
                .map(|metadata| metadata.permissions().mode() & 0o111 != 0)
                .unwrap_or(false)
        }) {
            return Some(path);
        }
    }
    const SCRIPT_EXTENSIONS: &[&str] = &["py", "sh", "rb", "js", "ts", "pl", "php", "go"];
    files
        .iter()
        .copied()
        .find(|path| {
            path.extension()
                .and_then(|extension| extension.to_str())
                .is_some_and(|extension| SCRIPT_EXTENSIONS.contains(&extension))
        })
        .or_else(|| files.first().copied())
}

pub fn sanitized_exploit_name(command: &[String], explicit: Option<&str>) -> String {
    let name = derive_exploit_name(command, explicit);
    let sanitized = name
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-') {
                character
            } else {
                '_'
            }
        })
        .collect::<String>()
        .trim_matches('.')
        .chars()
        .take(80)
        .collect::<String>();
    if sanitized.is_empty() {
        "exploit".to_owned()
    } else {
        sanitized
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(mut terminate) => {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = terminate.recv() => {}
            }
        }
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

struct GlobalPermit {
    _file: std::fs::File,
}

impl Runner {
    async fn acquire_global_permit(&self) -> Result<Option<GlobalPermit>> {
        let Some(limit) = self.options.global_concurrency else {
            return Ok(None);
        };
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let directory = self
                .options
                .data_dir
                .parent()
                .unwrap_or(&self.options.data_dir);
            fsutil::create_dir_all(directory)?;
            let mut stopped = self.shutdown.subscribe();
            loop {
                if *stopped.borrow() {
                    bail!("global concurrency wait cancelled");
                }
                for index in 0..limit {
                    let path = directory.join(format!(".hagun-global-{index}.lock"));
                    let file = std::fs::OpenOptions::new()
                        .create(true)
                        .truncate(false)
                        .read(true)
                        .write(true)
                        .open(path)?;
                    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0
                    {
                        return Ok(Some(GlobalPermit { _file: file }));
                    }
                    let error = std::io::Error::last_os_error();
                    if error.raw_os_error() != Some(libc::EWOULDBLOCK) {
                        return Err(error.into());
                    }
                }
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                    _ = stopped.changed() => bail!("global concurrency wait cancelled"),
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = limit;
            bail!("--global-concurrency is currently supported only on Unix")
        }
    }
}

async fn kill_remaining_process_group(child: &mut Child, pid: u32) -> Result<()> {
    #[cfg(unix)]
    {
        let result = unsafe { libc::kill(-(pid as i32), libc::SIGKILL) };
        if result != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error.into());
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = child.start_kill();
    }
    child.wait().await?;
    Ok(())
}

async fn kill_child_group(child: &mut Child) -> Result<()> {
    #[cfg(unix)]
    if let Some(id) = child.id() {
        let result = unsafe { libc::kill(-(id as i32), libc::SIGKILL) };
        if result != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                child.start_kill()?;
            }
        }
    }
    #[cfg(not(unix))]
    child.start_kill()?;
    child.wait().await?;
    Ok(())
}
