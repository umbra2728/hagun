use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use hagun_core::model::{FlagIngest, RunFinish, RunStart, RunnerRoundFinish, RunnerRoundStart};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, Notify, mpsc, oneshot, watch};
use uuid::Uuid;

use crate::{client::ApiClient, fsutil, runner::RunnerOwnership};

const FLAG_BATCH_SIZE: usize = 500;

#[derive(Clone, Debug, Serialize, serde::Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum RunEvent {
    Start(RunStart),
    Finish { id: Uuid, finish: RunFinish },
    RunnerRoundStart(RunnerRoundStart),
    RunnerRoundFinish { id: Uuid, finish: RunnerRoundFinish },
}

impl RunEvent {
    fn identity(&self) -> String {
        match self {
            Self::Start(start) => format!("start:{}", start.id),
            Self::Finish { id, .. } => format!("finish:{id}"),
            Self::RunnerRoundStart(start) => format!("round_start:{}", start.id),
            Self::RunnerRoundFinish { id, .. } => format!("round_finish:{id}"),
        }
    }
}

#[derive(Default, Serialize)]
pub struct DeliveryOutcome {
    pub delivered: usize,
    pub error: Option<String>,
}

#[derive(Serialize)]
pub struct SpoolIssue {
    pub spool: String,
    pub error: String,
}

#[derive(Serialize)]
pub struct SpoolStatus {
    pub data_dir: PathBuf,
    pub database_path: PathBuf,
    pub database_size_bytes: u64,
    pub flags_pending: usize,
    pub runs_pending: usize,
    pub flags_path: PathBuf,
    pub runs_path: PathBuf,
    pub errors: Vec<SpoolIssue>,
}

#[derive(Serialize)]
pub struct SpoolFlushReport {
    pub data_dir: PathBuf,
    pub database_path: PathBuf,
    pub flags_delivered: usize,
    pub runs_delivered: usize,
    pub flags_pending: usize,
    pub runs_pending: usize,
    pub errors: Vec<SpoolIssue>,
}

#[derive(Serialize)]
pub struct SpoolExportReport {
    pub output: PathBuf,
    pub flags_exported: usize,
    pub runs_exported: usize,
    pub errors: Vec<SpoolIssue>,
}

struct QueuedPayload {
    id: i64,
    payload: String,
}

enum Request {
    RecordFlag {
        key: String,
        run_id: String,
        payload: String,
        response: oneshot::Sender<Result<()>>,
    },
    RecordEvent {
        key: String,
        payload: String,
        response: oneshot::Sender<Result<()>>,
    },
    PendingCounts {
        response: oneshot::Sender<Result<(usize, usize)>>,
    },
    FlagBatch {
        limit: usize,
        response: oneshot::Sender<Result<Vec<QueuedPayload>>>,
    },
    DeleteFlags {
        ids: Vec<i64>,
        response: oneshot::Sender<Result<()>>,
    },
    FirstEvent {
        response: oneshot::Sender<Result<Option<QueuedPayload>>>,
    },
    DeleteEvent {
        id: i64,
        response: oneshot::Sender<Result<()>>,
    },
}

#[derive(Clone)]
pub struct SpoolStore {
    sender: std::sync::mpsc::Sender<Request>,
}

impl SpoolStore {
    pub async fn open(data_dir: &Path) -> Result<Self> {
        let data_dir = data_dir.to_owned();
        tokio::task::spawn_blocking(move || {
            fsutil::create_dir_all(&data_dir)?;
            let mut connection = open_connection(&data_dir.join("hagun.sqlite3"))?;
            migrate_legacy(&mut connection, &data_dir)?;
            let (sender, receiver) = std::sync::mpsc::channel();
            std::thread::Builder::new()
                .name("hagun-spool".to_owned())
                .spawn(move || {
                    while let Ok(request) = receiver.recv() {
                        handle_request(&connection, request);
                    }
                })?;
            Ok(Self { sender })
        })
        .await?
    }

    async fn request<T>(
        &self,
        build: impl FnOnce(oneshot::Sender<Result<T>>) -> Request,
    ) -> Result<T> {
        let (response, receiver) = oneshot::channel();
        self.sender
            .send(build(response))
            .map_err(|_| anyhow::anyhow!("SQLite spool worker is unavailable"))?;
        receiver
            .await
            .map_err(|_| anyhow::anyhow!("SQLite spool worker dropped a request"))?
    }

    async fn record_flag(&self, flag: &FlagIngest, payload: String) -> Result<()> {
        let key = flag_identity(flag, &payload);
        let run_id = flag.run_id.to_string();
        self.request(|response| Request::RecordFlag {
            key,
            run_id,
            payload,
            response,
        })
        .await
    }

    async fn record_event(&self, event: &RunEvent, payload: String) -> Result<()> {
        let key = event.identity();
        self.request(|response| Request::RecordEvent {
            key,
            payload,
            response,
        })
        .await
    }

    async fn pending_counts(&self) -> Result<(usize, usize)> {
        self.request(|response| Request::PendingCounts { response })
            .await
    }

    async fn flag_batch(&self, limit: usize) -> Result<Vec<QueuedPayload>> {
        self.request(|response| Request::FlagBatch { limit, response })
            .await
    }

    async fn delete_flags(&self, ids: Vec<i64>) -> Result<()> {
        self.request(|response| Request::DeleteFlags { ids, response })
            .await
    }

    async fn first_event(&self) -> Result<Option<QueuedPayload>> {
        self.request(|response| Request::FirstEvent { response })
            .await
    }

    async fn delete_event(&self, id: i64) -> Result<()> {
        self.request(|response| Request::DeleteEvent { id, response })
            .await
    }
}

fn handle_request(connection: &Connection, request: Request) {
    match request {
        Request::RecordFlag {
            key,
            run_id,
            payload,
            response,
        } => {
            let result = connection
                .execute(
                    "INSERT OR IGNORE INTO flags(occurrence_key, run_id, payload) VALUES (?1, ?2, ?3)",
                    (&key, &run_id, &payload),
                )
                .map(|_| ())
                .map_err(Into::into);
            let _ = response.send(result);
        }
        Request::RecordEvent {
            key,
            payload,
            response,
        } => {
            let result = connection
                .execute(
                    "INSERT OR IGNORE INTO events(event_key, payload) VALUES (?1, ?2)",
                    (&key, &payload),
                )
                .map(|_| ())
                .map_err(Into::into);
            let _ = response.send(result);
        }
        Request::PendingCounts { response } => {
            let result = pending_counts(connection);
            let _ = response.send(result);
        }
        Request::FlagBatch { limit, response } => {
            let result = (|| {
                let mut statement =
                    connection.prepare("SELECT id, payload FROM flags ORDER BY id LIMIT ?1")?;
                let rows = statement.query_map([limit], |row| {
                    Ok(QueuedPayload {
                        id: row.get(0)?,
                        payload: row.get(1)?,
                    })
                })?;
                Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
            })();
            let _ = response.send(result);
        }
        Request::DeleteFlags { ids, response } => {
            let result = (|| {
                let transaction = connection.unchecked_transaction()?;
                for id in ids {
                    transaction.execute("DELETE FROM flags WHERE id = ?1", [id])?;
                }
                transaction.commit()?;
                Ok(())
            })();
            let _ = response.send(result);
        }
        Request::FirstEvent { response } => {
            let result = connection
                .query_row(
                    "SELECT id, payload FROM events ORDER BY id LIMIT 1",
                    [],
                    |row| {
                        Ok(QueuedPayload {
                            id: row.get(0)?,
                            payload: row.get(1)?,
                        })
                    },
                )
                .optional()
                .map_err(Into::into);
            let _ = response.send(result);
        }
        Request::DeleteEvent { id, response } => {
            let result = connection
                .execute("DELETE FROM events WHERE id = ?1", [id])
                .map(|_| ())
                .map_err(Into::into);
            let _ = response.send(result);
        }
    }
}

fn pending_counts(connection: &Connection) -> Result<(usize, usize)> {
    let flags = connection
        .query_row("SELECT COUNT(*) FROM flags", [], |row| row.get::<_, i64>(0))?
        as usize;
    let events = connection.query_row("SELECT COUNT(*) FROM events", [], |row| {
        row.get::<_, i64>(0)
    })? as usize;
    Ok((flags, events))
}

fn open_connection(path: &Path) -> Result<Connection> {
    let connection = Connection::open(path)?;
    connection.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=FULL;
         PRAGMA busy_timeout=5000;
         CREATE TABLE IF NOT EXISTS flags(
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             occurrence_key TEXT NOT NULL UNIQUE,
             run_id TEXT NOT NULL,
             payload TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS flags_run_id ON flags(run_id);
         CREATE TABLE IF NOT EXISTS events(
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             event_key TEXT NOT NULL UNIQUE,
             payload TEXT NOT NULL
         );",
    )?;
    Ok(connection)
}

fn migrate_legacy(connection: &mut Connection, data_dir: &Path) -> Result<()> {
    migrate_flags(connection, &data_dir.join("flags.jsonl"))?;
    migrate_events(connection, &data_dir.join("runs.jsonl"))?;
    Ok(())
}

fn migrate_flags(connection: &mut Connection, path: &Path) -> Result<()> {
    migrate_file(
        path,
        |transaction, payload| {
            let flag: FlagIngest = serde_json::from_str(payload)?;
            let key = flag_identity(&flag, payload);
            transaction.execute(
                "INSERT OR IGNORE INTO flags(occurrence_key, run_id, payload) VALUES (?1, ?2, ?3)",
                (&key, flag.run_id.to_string(), payload),
            )?;
            Ok(())
        },
        connection,
    )
}

fn migrate_events(connection: &mut Connection, path: &Path) -> Result<()> {
    migrate_file(
        path,
        |transaction, payload| {
            let event: RunEvent = serde_json::from_str(payload)?;
            transaction.execute(
                "INSERT OR IGNORE INTO events(event_key, payload) VALUES (?1, ?2)",
                (&event.identity(), payload),
            )?;
            Ok(())
        },
        connection,
    )
}

fn migrate_file(
    path: &Path,
    mut insert: impl FnMut(&rusqlite::Transaction, &str) -> Result<()>,
    connection: &mut Connection,
) -> Result<()> {
    use std::io::BufRead;
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let transaction = connection.transaction()?;
    for (index, line) in std::io::BufReader::new(file).lines().enumerate() {
        let line =
            line.with_context(|| format!("failed to read {} line {}", path.display(), index + 1))?;
        let payload = line.trim();
        if payload.is_empty() {
            continue;
        }
        insert(&transaction, payload)
            .with_context(|| format!("failed to import {} line {}", path.display(), index + 1))?;
    }
    transaction.commit()?;
    let imported = imported_path(path);
    std::fs::rename(path, &imported).with_context(|| {
        format!(
            "import committed but failed to rename {} to {}; retry is idempotent",
            path.display(),
            imported.display()
        )
    })?;
    Ok(())
}

fn imported_path(path: &Path) -> PathBuf {
    let initial = PathBuf::from(format!("{}.imported", path.display()));
    if !initial.exists() {
        return initial;
    }
    for index in 1.. {
        let candidate = PathBuf::from(format!("{}.{index}.imported", path.display()));
        if !candidate.exists() {
            return candidate;
        }
    }
    unreachable!()
}

fn flag_identity(flag: &FlagIngest, payload: &str) -> String {
    flag.occurrence_id
        .map(|id| id.to_string())
        .unwrap_or_else(|| format!("sha256:{:x}", Sha256::digest(payload.as_bytes())))
}

pub struct FlagSpool {
    store: SpoolStore,
    api: ApiClient,
    delivery: Mutex<()>,
    notify: Notify,
}

impl FlagSpool {
    pub fn new(store: SpoolStore, api: ApiClient) -> Self {
        Self {
            store,
            api,
            delivery: Mutex::new(()),
            notify: Notify::new(),
        }
    }

    pub async fn run(
        self: Arc<Self>,
        mut receiver: mpsc::Receiver<FlagIngest>,
        shutdown: watch::Sender<bool>,
    ) -> Result<()> {
        let delivery_spool = self.clone();
        let delivery_shutdown = shutdown.clone();
        let delivery_task: tokio::task::JoinHandle<Result<()>> = tokio::spawn(async move {
            let mut interval = fsutil::skipped_interval(Duration::from_secs(5));
            loop {
                tokio::select! {
                    _ = interval.tick() => {}
                    _ = delivery_spool.notify.notified() => {}
                }
                match delivery_spool.flush().await {
                    Ok(outcome) => {
                        if let Some(error) = outcome.error {
                            eprintln!("flag delivery failed: {error}");
                        }
                    }
                    Err(error) => {
                        eprintln!("failed to update flag spool: {error}");
                        delivery_shutdown.send(true).ok();
                        return Err(error);
                    }
                }
            }
        });
        let mut failure = None;
        while let Some(flag) = receiver.recv().await {
            if let Err(error) = self.record(flag).await {
                eprintln!("failed to persist flag spool: {error}");
                shutdown.send(true).ok();
                if failure.is_none() {
                    failure = Some(error);
                }
            }
        }
        match tokio::time::timeout(Duration::from_secs(2), self.flush()).await {
            Ok(Ok(outcome)) => {
                if let Some(error) = outcome.error {
                    eprintln!("final flag delivery incomplete: {error}");
                }
            }
            Ok(Err(error)) => {
                if failure.is_none() {
                    failure = Some(error);
                }
            }
            Err(_) => {
                eprintln!("final flag delivery exceeded 2s; pending records remain in SQLite")
            }
        }
        delivery_task.abort();
        if let Ok(Err(error)) = delivery_task.await
            && failure.is_none()
        {
            failure = Some(error);
        }
        match failure {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    pub async fn record(&self, flag: FlagIngest) -> Result<()> {
        let payload = serde_json::to_string(&flag)?;
        self.store.record_flag(&flag, payload).await?;
        self.notify.notify_one();
        Ok(())
    }

    pub async fn flush(&self) -> Result<DeliveryOutcome> {
        let _delivery = self.delivery.lock().await;
        let mut outcome = DeliveryOutcome::default();
        loop {
            let batch = self.store.flag_batch(FLAG_BATCH_SIZE).await?;
            if batch.is_empty() {
                return Ok(outcome);
            }
            let flags = batch
                .iter()
                .map(|record| serde_json::from_str::<FlagIngest>(&record.payload))
                .collect::<std::result::Result<Vec<_>, _>>()?;
            if let Err(error) = self.api.ingest_flags(&flags).await {
                outcome.error = Some(error.to_string());
                return Ok(outcome);
            }
            self.store
                .delete_flags(batch.iter().map(|record| record.id).collect())
                .await?;
            outcome.delivered += batch.len();
        }
    }

    pub async fn pending_count(&self) -> Result<usize> {
        self.store.pending_counts().await.map(|(flags, _)| flags)
    }
}

pub struct RunSpool {
    store: SpoolStore,
    api: ApiClient,
    delivery: Mutex<()>,
    pub notify: Notify,
}

impl RunSpool {
    pub fn new(store: SpoolStore, api: ApiClient) -> Self {
        Self {
            store,
            api,
            delivery: Mutex::new(()),
            notify: Notify::new(),
        }
    }

    pub async fn send(&self, event: RunEvent) -> Result<()> {
        let payload = serde_json::to_string(&event)?;
        self.store.record_event(&event, payload).await?;
        self.notify.notify_one();
        Ok(())
    }

    pub async fn flush(&self) -> Result<DeliveryOutcome> {
        let _delivery = self.delivery.lock().await;
        let mut outcome = DeliveryOutcome::default();
        loop {
            let Some(record) = self.store.first_event().await? else {
                return Ok(outcome);
            };
            let event: RunEvent = serde_json::from_str(&record.payload)?;
            let result = match &event {
                RunEvent::Start(start) => self.api.start_run(start).await,
                RunEvent::Finish { id, finish } => self.api.finish_run(*id, finish).await,
                RunEvent::RunnerRoundStart(start) => self.api.start_runner_round(start).await,
                RunEvent::RunnerRoundFinish { id, finish } => {
                    self.api.finish_runner_round(*id, finish).await
                }
            };
            if let Err(error) = result {
                outcome.error = Some(error.to_string());
                return Ok(outcome);
            }
            self.store.delete_event(record.id).await?;
            outcome.delivered += 1;
        }
    }

    pub async fn pending_count(&self) -> Result<usize> {
        self.store.pending_counts().await.map(|(_, events)| events)
    }
}

pub fn database_size(data_dir: &Path) -> std::io::Result<u64> {
    let mut total = 0_u64;
    for name in ["hagun.sqlite3", "hagun.sqlite3-wal"] {
        match std::fs::metadata(data_dir.join(name)) {
            Ok(metadata) => total = total.saturating_add(metadata.len()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(total)
}

pub async fn status(data_dir: &Path) -> SpoolStatus {
    let data_dir = data_dir.to_owned();
    let fallback = data_dir.clone();
    tokio::task::spawn_blocking(move || status_sync(&data_dir))
        .await
        .unwrap_or_else(|error| SpoolStatus {
            flags_pending: 0,
            runs_pending: 0,
            flags_path: fallback.join("flags.jsonl"),
            runs_path: fallback.join("runs.jsonl"),
            database_path: fallback.join("hagun.sqlite3"),
            database_size_bytes: 0,
            data_dir: fallback,
            errors: vec![SpoolIssue {
                spool: "sqlite".to_owned(),
                error: error.to_string(),
            }],
        })
}

fn status_sync(data_dir: &Path) -> SpoolStatus {
    let database_path = data_dir.join("hagun.sqlite3");
    let flags_path = data_dir.join("flags.jsonl");
    let runs_path = data_dir.join("runs.jsonl");
    let mut errors = Vec::new();
    let database_size_bytes = match database_size(data_dir) {
        Ok(size) => size,
        Err(error) => {
            errors.push(SpoolIssue {
                spool: "sqlite".to_owned(),
                error: error.to_string(),
            });
            0
        }
    };
    let (mut flags_pending, mut runs_pending) = if database_path.exists() {
        match Connection::open_with_flags(&database_path, OpenFlags::SQLITE_OPEN_READ_ONLY) {
            Ok(connection) => match pending_counts(&connection) {
                Ok(counts) => counts,
                Err(error) => {
                    errors.push(SpoolIssue {
                        spool: "sqlite".to_owned(),
                        error: error.to_string(),
                    });
                    (0, 0)
                }
            },
            Err(error) => {
                errors.push(SpoolIssue {
                    spool: "sqlite".to_owned(),
                    error: error.to_string(),
                });
                (0, 0)
            }
        }
    } else {
        (0, 0)
    };
    let (legacy_flags, flag_errors) = count_legacy(&flags_path);
    let (legacy_runs, run_errors) = count_legacy(&runs_path);
    flags_pending += legacy_flags;
    runs_pending += legacy_runs;
    errors.extend(flag_errors.into_iter().map(|error| SpoolIssue {
        spool: "flags".to_owned(),
        error,
    }));
    errors.extend(run_errors.into_iter().map(|error| SpoolIssue {
        spool: "runs".to_owned(),
        error,
    }));
    SpoolStatus {
        data_dir: data_dir.to_owned(),
        database_path,
        database_size_bytes,
        flags_pending,
        runs_pending,
        flags_path,
        runs_path,
        errors,
    }
}

pub async fn export(data_dir: &Path, output: &Path) -> Result<SpoolExportReport> {
    let data_dir = data_dir.to_owned();
    let output = output.to_owned();
    tokio::task::spawn_blocking(move || export_sync(&data_dir, &output)).await?
}

fn export_sync(data_dir: &Path, output: &Path) -> Result<SpoolExportReport> {
    use std::io::Write;
    if let Some(parent) = output.parent() {
        fsutil::create_dir_all(parent)?;
    }
    let mut writer = std::io::BufWriter::new(std::fs::File::create(output)?);
    let mut errors = Vec::new();
    let mut flags_exported = 0;
    let mut runs_exported = 0;
    let database_path = data_dir.join("hagun.sqlite3");
    if database_path.exists() {
        match Connection::open_with_flags(&database_path, OpenFlags::SQLITE_OPEN_READ_ONLY) {
            Ok(connection) => {
                match export_table(&connection, "flags", &mut writer) {
                    Ok(count) => flags_exported += count,
                    Err(error) => errors.push(SpoolIssue {
                        spool: "flags".to_owned(),
                        error: error.to_string(),
                    }),
                }
                match export_table(&connection, "events", &mut writer) {
                    Ok(count) => runs_exported += count,
                    Err(error) => errors.push(SpoolIssue {
                        spool: "runs".to_owned(),
                        error: error.to_string(),
                    }),
                }
            }
            Err(error) => errors.push(SpoolIssue {
                spool: "sqlite".to_owned(),
                error: error.to_string(),
            }),
        }
    }
    for (path, spool, count) in [
        (data_dir.join("flags.jsonl"), "flags", &mut flags_exported),
        (data_dir.join("runs.jsonl"), "runs", &mut runs_exported),
    ] {
        match std::fs::read_to_string(path) {
            Ok(source) => {
                for line in source.lines().filter(|line| !line.trim().is_empty()) {
                    writeln!(writer, "{line}")?;
                    *count += 1;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => errors.push(SpoolIssue {
                spool: spool.to_owned(),
                error: error.to_string(),
            }),
        }
    }
    writer.flush()?;
    Ok(SpoolExportReport {
        output: output.to_owned(),
        flags_exported,
        runs_exported,
        errors,
    })
}

fn export_table(
    connection: &Connection,
    table: &str,
    writer: &mut impl std::io::Write,
) -> Result<usize> {
    if !["flags", "events"].contains(&table) {
        bail!("invalid export table");
    }
    let mut statement = connection.prepare(&format!("SELECT payload FROM {table} ORDER BY id"))?;
    let mut rows = statement.query([])?;
    let mut count = 0;
    while let Some(row) = rows.next()? {
        writeln!(writer, "{}", row.get::<_, String>(0)?)?;
        count += 1;
    }
    Ok(count)
}

pub async fn flush(data_dir: &Path, api: ApiClient) -> Result<SpoolFlushReport> {
    fsutil::create_dir_all(data_dir)?;
    let _ownership = RunnerOwnership::acquire(data_dir).await?;
    let store = SpoolStore::open(data_dir).await?;
    let flags = FlagSpool::new(store.clone(), api.clone());
    let runs = RunSpool::new(store, api);
    let flag_outcome = flags.flush().await?;
    let run_outcome = runs.flush().await?;
    let (flags_pending, runs_pending) = flags.store.pending_counts().await?;
    let errors = flag_outcome
        .error
        .into_iter()
        .map(|error| SpoolIssue {
            spool: "flags".to_owned(),
            error,
        })
        .chain(run_outcome.error.into_iter().map(|error| SpoolIssue {
            spool: "runs".to_owned(),
            error,
        }))
        .collect::<Vec<_>>();
    Ok(SpoolFlushReport {
        data_dir: data_dir.to_owned(),
        database_path: data_dir.join("hagun.sqlite3"),
        flags_delivered: flag_outcome.delivered,
        runs_delivered: run_outcome.delivered,
        flags_pending,
        runs_pending,
        errors,
    })
}

fn count_legacy(path: &Path) -> (usize, Vec<String>) {
    match std::fs::read_to_string(path) {
        Ok(source) => {
            let mut count = 0;
            let mut errors = Vec::new();
            for (index, line) in source.lines().enumerate() {
                if line.trim().is_empty() {
                    continue;
                }
                match serde_json::from_str::<serde_json::Value>(line) {
                    Ok(_) => count += 1,
                    Err(error) => errors.push(format!("line {}: {error}", index + 1)),
                }
            }
            (count, errors)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (0, Vec::new()),
        Err(error) => (0, vec![error.to_string()]),
    }
}
