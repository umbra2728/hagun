mod client;
mod config;
mod error;
mod fsutil;
mod output;
mod runner;
mod spool;
mod tui;

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use client::ApiClient;
use config::{ClientConfig, Connection};
use hagun_core::model::FlagStatus;
use regex::Regex;
use runner::{RunOptions, Runner};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use uuid::Uuid;

const ROOT_AFTER_HELP: &str = "QUICK START:\n  hagun run --detach -- uv run ./exploit.py\n  hagun status\n  hagun tui\n  hagun runners list\n  hagun runners logs exploit.py --follow\n  hagun flags list --status pending\n  hagun flags ingest --file ./attack.log\n  hagun traffic search --regex 'UNION' --since 10m --limit 50\n\nCONFIG:\n  ~/.config/hagun/client.toml\n\nAGENTS:\n  Start with hagun status --json. Use --json for machine-readable output. Runner events are NDJSON; list commands return one JSON document.";

const RUN_LONG_ABOUT: &str = "Execute a local command once per target. No exploit registration or SDK is required. The target is appended as the final argument. The default target set is every configured enemy, and default concurrency equals the target count.\n\nEach process receives HAGUN_TARGET_HOST, HAGUN_TARGET_TEAM, HAGUN_SERVICE, HAGUN_RUN_ID, HAGUN_RUNNER_ROUND_ID, HAGUN_GAME_ROUND, and HAGUN_EXPLOIT_NAME. Flags are extracted from stdout. Full logs and the offline flag spool stay on this machine.";

const RUN_AFTER_HELP: &str = "EXAMPLES:\n  hagun run ./exploit.py\n  hagun run --once --target 10.10.30.127 -- uv run ./exploit.py\n  hagun run --detach --target team-02 --target team-03 -- ./exploit-go\n\nPERIODIC RUNS:\n  Omit --once to repeat execution. Overrun rounds skip scheduled starts without creating a backlog. Detached periodic runners restart after unexpected exits. Use hagun runners stop <name> for an explicit stop without restart.";

#[derive(Parser)]
#[command(
    name = "hagun",
    version,
    about = "Run exploits and query the Hagun Attack/Defense API",
    long_about = "Autonomous exploit runner and API client for Attack/Defense CTF. Executes local commands on your machine, delivers flags with an offline spool, and provides access to runs, flags, scoreboard snapshots, and Tulip flows.",
    after_help = ROOT_AFTER_HELP,
    arg_required_else_help = true
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    #[command(about = "List configured teams and the friendly team")]
    Teams {
        #[command(flatten)]
        connection: Connection,
        #[arg(long, help = "Emit teams and public runner config as JSON")]
        json: bool,
    },
    #[command(about = "Check server, ForcAD, Tulip, configuration, and local spool health")]
    Doctor {
        #[command(flatten)]
        connection: Connection,
        #[arg(long, help = "Runner state directory to inspect")]
        data_dir: Option<PathBuf>,
        #[arg(long, help = "Emit the health report as JSON")]
        json: bool,
    },
    #[command(about = "Show active server configuration and hot-reload status")]
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    #[command(about = "Run a local exploit command against CTF targets", long_about = RUN_LONG_ABOUT, after_help = RUN_AFTER_HELP)]
    Run(RunArgs),
    #[command(name = "__watchdog", hide = true)]
    Watchdog {
        data_dir: PathBuf,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<String>,
    },
    #[command(about = "Inspect exploit execution records on the server")]
    Runs {
        #[command(subcommand)]
        command: RunsCommand,
    },
    #[command(about = "Inspect flags and their jury submission status")]
    Flags {
        #[command(subcommand)]
        command: FlagsCommand,
    },
    #[command(about = "Read scoreboard snapshots and numeric diffs")]
    Scoreboard {
        #[command(subcommand)]
        command: Option<ScoreboardCommand>,
    },
    #[command(about = "Show execution, flag, service, target, and attack statistics")]
    Stats {
        #[command(subcommand)]
        command: StatsCommand,
    },
    #[command(about = "Export all collected statistics as streaming NDJSON")]
    Export {
        #[command(flatten)]
        connection: Connection,
        #[arg(
            long,
            default_value = "hagun-export.ndjson",
            help = "Output NDJSON file"
        )]
        output: PathBuf,
        #[arg(long, help = "Emit the export result as JSON")]
        json: bool,
    },
    #[command(about = "Search and replay flows from your team's Tulip instance")]
    Traffic {
        #[command(subcommand)]
        command: TrafficCommand,
    },
    #[command(about = "Stop a detached runner by its state directory")]
    Stop {
        #[command(flatten)]
        connection: Connection,
        #[arg(long, help = "Runner state directory containing runner.pid")]
        data_dir: Option<PathBuf>,
    },
    #[command(about = "List, inspect, stop, and restart local runners")]
    Runners {
        #[command(subcommand)]
        command: RunnersCommand,
    },
    #[command(about = "Inspect or safely deliver offline spool files")]
    Spool {
        #[command(subcommand)]
        command: SpoolCommand,
    },
    #[command(about = "Show local runners, spools, and best-effort server status")]
    Status {
        #[command(flatten)]
        connection: Connection,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    #[command(about = "Open interactive mission control for runners, exploits, and events")]
    Tui {
        #[command(flatten)]
        connection: Connection,
        #[arg(long, help = "Local runner state directory")]
        data_dir: Option<PathBuf>,
    },
    #[command(about = "Read full stdout/stderr files written by a local runner")]
    Logs {
        #[command(flatten)]
        connection: Connection,
        run_id: Uuid,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(
            long,
            default_value = "stdout",
            help = "Log stream to read: stdout or stderr"
        )]
        stream: LogStream,
        #[arg(long, help = "Follow the log file and print new data until Ctrl+C")]
        follow: bool,
        #[arg(
            long,
            default_value_t = 30,
            help = "Seconds to wait for a missing log file before failing"
        )]
        follow_timeout_secs: u64,
    },
}

#[derive(Subcommand)]
enum RunnersCommand {
    #[command(about = "List discovered local runners")]
    List {
        #[command(flatten)]
        connection: Connection,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    #[command(about = "Read a runner.log by exploit name or data directory")]
    Logs {
        #[command(flatten)]
        connection: Connection,
        name_or_data_dir: String,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long)]
        follow: bool,
        #[arg(long, default_value_t = 5)]
        follow_timeout_secs: u64,
    },
    #[command(about = "Stop one named runner or all discovered runners")]
    Stop {
        #[command(flatten)]
        connection: Connection,
        name: Option<String>,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    #[command(about = "Restart a stopped detached runner from its machine metadata")]
    Restart {
        #[command(flatten)]
        connection: Connection,
        name: String,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    #[command(about = "Soft-pause a local periodic runner after its active round")]
    Pause {
        #[command(flatten)]
        connection: Connection,
        name: String,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    #[command(about = "Resume a paused local runner without changing its schedule")]
    Resume {
        #[command(flatten)]
        connection: Connection,
        name: String,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    #[command(about = "Run the saved watchdog in the foreground for systemd")]
    Supervise {
        #[command(flatten)]
        connection: Connection,
        name: Option<String>,
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum SpoolCommand {
    #[command(about = "Count pending local flag and run metadata records")]
    Status {
        #[command(flatten)]
        connection: Connection,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    #[command(about = "Deliver pending spool records without starting an exploit")]
    Flush {
        #[command(flatten)]
        connection: Connection,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    #[command(about = "Export pending SQLite and legacy records as combined JSONL without network")]
    Export {
        #[command(flatten)]
        connection: Connection,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum ConfigCommand {
    #[command(about = "Validate the local client TOML and data directory")]
    Validate {
        #[command(flatten)]
        connection: Connection,
        #[arg(long, help = "Emit validation details as JSON")]
        json: bool,
    },
    #[command(about = "Display the active public server configuration and last reload error")]
    Status {
        #[command(flatten)]
        connection: Connection,
        #[arg(long, help = "Emit the full configuration as JSON")]
        json: bool,
    },
}

#[derive(Subcommand)]
enum RunsCommand {
    #[command(about = "List runs with exploit filtering and pagination")]
    List {
        #[command(flatten)]
        connection: Connection,
        #[arg(long, help = "Filter runs by exploit name")]
        exploit: Option<String>,
        #[arg(long, help = "Filter runs by target team name")]
        team: Option<String>,
        #[arg(long, help = "Filter runs by service name")]
        service: Option<String>,
        #[arg(long, help = "Filter runs by runner UUID")]
        runner_id: Option<String>,
        #[arg(long, help = "Filter runs by target host")]
        target_host: Option<String>,
        #[arg(long, help = "Filter runs started after this RFC3339 timestamp")]
        since: Option<String>,
        #[arg(long, help = "Filter runs started before this RFC3339 timestamp")]
        until: Option<String>,
        #[arg(long, help = "Filter runs by execution status")]
        status: Option<RunStatusFilter>,
        #[arg(
            long,
            default_value_t = 100,
            help = "Maximum number of records to return"
        )]
        limit: i64,
        #[arg(
            long,
            default_value_t = 0,
            help = "Number of records to skip for pagination"
        )]
        offset: i64,
        #[arg(long, help = "Emit one JSON document instead of pretty text")]
        json: bool,
    },
    #[command(about = "Show one run with status, exit code, and log tails")]
    Show {
        #[command(flatten)]
        connection: Connection,
        #[arg(help = "UUID of the run")]
        run_id: Uuid,
        #[arg(long, help = "Emit one JSON document instead of pretty text")]
        json: bool,
    },
}

#[derive(Subcommand)]
enum FlagsCommand {
    #[command(about = "Show one flag and its latest jury verdict")]
    Show {
        #[command(flatten)]
        connection: Connection,
        flag_id: Uuid,
        #[arg(long)]
        json: bool,
    },
    #[command(about = "Queue one flag for jury retry")]
    Retry {
        #[command(flatten)]
        connection: Connection,
        flag_id: Uuid,
        #[arg(long)]
        json: bool,
    },
    #[command(about = "Submit literal flags or extract them from arguments, files, or stdin")]
    Ingest {
        #[command(flatten)]
        connection: Connection,
        #[arg(value_name = "TEXT", num_args = 0.., conflicts_with = "file", help = "Literal flags or text containing flags")]
        values: Vec<String>,
        #[arg(
            long,
            help = "Read text from this file instead of stdin; use - for stdin"
        )]
        file: Option<PathBuf>,
        #[arg(long, help = "Override the configured flag regex")]
        regex: Option<String>,
        #[arg(long, help = "Attach optional team metadata")]
        team: Option<String>,
        #[arg(long, help = "Attach optional service metadata")]
        service: Option<String>,
        #[arg(long, help = "Emit the ingested flag records as JSON")]
        json: bool,
    },
    #[command(about = "List flags with jury status filtering and pagination")]
    List {
        #[command(flatten)]
        connection: Connection,
        #[arg(long, help = "Filter flags by exploit name")]
        exploit: Option<String>,
        #[arg(long, help = "Filter flags by team name")]
        team: Option<String>,
        #[arg(long, help = "Filter flags by service name")]
        service: Option<String>,
        #[arg(long, help = "Filter flags by runner UUID")]
        runner_id: Option<String>,
        #[arg(long, help = "Filter flags discovered after this RFC3339 timestamp")]
        since: Option<String>,
        #[arg(long, help = "Filter flags discovered before this RFC3339 timestamp")]
        until: Option<String>,
        #[arg(long, help = "Filter flags by run UUID")]
        run_id: Option<Uuid>,
        #[arg(
            long,
            value_name = "STATUS",
            help = "Filter flags: pending, queued, submitting, accepted, rejected, retry_wait, expired"
        )]
        status: Option<FlagStatusFilter>,
        #[arg(
            long,
            default_value_t = 100,
            help = "Maximum number of records to return"
        )]
        limit: i64,
        #[arg(
            long,
            default_value_t = 0,
            help = "Number of records to skip for pagination"
        )]
        offset: i64,
        #[arg(long, help = "Emit one JSON document instead of pretty text")]
        json: bool,
    },
}

#[derive(Subcommand)]
enum ScoreboardCommand {
    #[command(about = "Show the latest normalized scoreboard")]
    Show {
        #[command(flatten)]
        connection: Connection,
        #[arg(long, help = "Emit the latest snapshot as JSON")]
        json: bool,
    },
    #[command(about = "List stored scoreboard snapshots with pagination")]
    Snapshots {
        #[command(flatten)]
        connection: Connection,
        #[arg(
            long,
            default_value_t = 100,
            help = "Maximum number of records to return"
        )]
        limit: i64,
        #[arg(
            long,
            default_value_t = 0,
            help = "Number of records to skip for pagination"
        )]
        offset: i64,
        #[arg(long, help = "Emit one JSON document instead of pretty text")]
        json: bool,
    },
    #[command(about = "Compare the latest two scoreboard snapshots")]
    Diff {
        #[command(flatten)]
        connection: Connection,
        #[arg(long, help = "Limit the diff to one team")]
        team: Option<String>,
        #[arg(long, help = "Limit the diff to one service")]
        service: Option<String>,
        #[arg(long, help = "Compare from this snapshot ID")]
        from_snapshot_id: Option<i64>,
        #[arg(long, help = "Compare to this snapshot ID")]
        to_snapshot_id: Option<i64>,
        #[arg(long, help = "Compare from this game round")]
        from_round: Option<i64>,
        #[arg(long, help = "Compare to this game round")]
        to_round: Option<i64>,
        #[arg(long, help = "Emit one JSON document instead of pretty text")]
        json: bool,
    },
}

#[derive(Args)]
struct StatsArgs {
    #[command(flatten)]
    connection: Connection,
    #[arg(long, default_value_t = 10, help = "Number of latest game rounds")]
    rounds: i64,
    #[arg(long, help = "Filter by team ID, configured name, or checksystem name")]
    team: Option<String>,
    #[arg(
        long,
        help = "Filter by service ID, configured name, or checksystem name"
    )]
    service: Option<String>,
    #[arg(long, help = "Filter by exploit name")]
    exploit: Option<String>,
    #[arg(long, help = "Filter by exploit hash")]
    version: Option<String>,
    #[arg(long, default_value_t = 100, help = "Maximum rows to return")]
    limit: i64,
    #[arg(long, help = "Emit the stats DTO as JSON")]
    json: bool,
}

#[derive(Args)]
struct StatsOverviewArgs {
    #[command(flatten)]
    connection: Connection,
    #[arg(long, default_value_t = 10, help = "Number of latest game rounds")]
    rounds: i64,
    #[arg(long, help = "Emit the stats DTO as JSON")]
    json: bool,
}

#[derive(Args)]
struct StatsScopeArgs {
    #[command(flatten)]
    connection: Connection,
    #[arg(long, default_value_t = 10, help = "Number of latest game rounds")]
    rounds: i64,
    #[arg(long, help = "Filter by team ID, configured name, or checksystem name")]
    team: Option<String>,
    #[arg(
        long,
        help = "Filter by service ID, configured name, or checksystem name"
    )]
    service: Option<String>,
    #[arg(long, default_value_t = 100, help = "Maximum rows to return")]
    limit: i64,
    #[arg(long, help = "Emit the stats DTO as JSON")]
    json: bool,
}

#[derive(Args)]
struct StatsAttackArgs {
    #[command(flatten)]
    connection: Connection,
    #[arg(long, default_value_t = 10, help = "Number of latest game rounds")]
    rounds: i64,
    #[arg(long, default_value_t = 100, help = "Maximum rows to return")]
    limit: i64,
    #[arg(
        long,
        help = "Attack source: forcad_live, skipper_public, hackerdom_live, mctf_live, themis_internal, or hagun_submission"
    )]
    source: Option<String>,
    #[arg(long, help = "Show only attacks credited to the friendly team")]
    mine: bool,
    #[arg(long, help = "Show only attacks against the friendly team")]
    against_me: bool,
    #[arg(long, help = "Emit the stats DTO as JSON")]
    json: bool,
}

#[derive(Subcommand)]
enum StatsCommand {
    #[command(about = "Show the current game and flag summary")]
    Overview(StatsOverviewArgs),
    #[command(about = "Compare exploit yield, reliability, duplicates, and points")]
    Exploits(StatsArgs),
    #[command(about = "Show friendly and global service statuses and SLA")]
    Services(StatsScopeArgs),
    #[command(about = "Rank enemy targets by estimated value and recent activity")]
    Targets(StatsScopeArgs),
    #[command(about = "Show live game thefts and accepted Hagun submissions")]
    Attacks(StatsAttackArgs),
}

#[derive(Subcommand)]
enum TrafficCommand {
    #[command(about = "Compare two flows by their decoded payload")]
    Diff {
        #[command(flatten)]
        connection: Connection,
        #[arg(help = "Flow to compare from")]
        before: Uuid,
        #[arg(help = "Flow to compare to")]
        after: Uuid,
        #[arg(long, help = "Print only inserted/deleted/equal line counts")]
        stat: bool,
        #[arg(long, help = "Maximum bytes to include from each flow before diffing")]
        max_bytes: Option<usize>,
        #[arg(long, help = "Ignore HTTP Date headers when comparing flows")]
        ignore_timestamps: bool,
        #[arg(long, help = "Emit the diff as JSON")]
        json: bool,
    },
    #[command(about = "Star or unstar a Tulip flow")]
    Star {
        #[command(flatten)]
        connection: Connection,
        #[arg(help = "UUID of the Tulip flow")]
        flow_id: Uuid,
        #[arg(long, help = "Remove the star instead of adding it")]
        unstar: bool,
    },
    #[command(about = "Generate replay code for one HTTP transaction inside a flow")]
    Transaction {
        #[command(flatten)]
        connection: Connection,
        #[arg(help = "UUID of the Tulip flow")]
        flow_id: Uuid,
        #[arg(help = "Zero-based transaction index inside the flow")]
        index: usize,
    },
    #[command(about = "Search flows using a regex, service port, or raw Tulip query")]
    Search {
        #[command(flatten)]
        connection: Connection,
        #[arg(long, help = "Case-insensitive regex matched against flow data")]
        regex: Option<String>,
        #[arg(long, help = "Filter by destination port from the configured service")]
        service: Option<String>,
        #[arg(
            long,
            value_name = "JSON",
            help = "Raw Tulip /query JSON object; cannot be combined with structured filters"
        )]
        query: Option<String>,
        #[arg(
            long,
            help = "Only flows after a duration such as 30m or an RFC3339 timestamp"
        )]
        since: Option<String>,
        #[arg(long, default_value_t = 100, value_parser = parse_positive_usize)]
        limit: usize,
        #[arg(long, help = "Emit one JSON document instead of pretty text")]
        json: bool,
    },
    #[command(about = "Retrieve one Tulip flow and its payload items")]
    Flow {
        #[command(flatten)]
        connection: Connection,
        #[arg(help = "UUID of the Tulip flow")]
        flow_id: Uuid,
        #[arg(long, help = "Emit one JSON document instead of pretty text")]
        json: bool,
    },
    #[command(about = "Generate Python or pwntools replay code for a flow")]
    Replay {
        #[command(flatten)]
        connection: Connection,
        #[arg(help = "UUID of the Tulip flow")]
        flow_id: Uuid,
        #[arg(
            long,
            default_value = "python",
            help = "Replay generator: python or pwn"
        )]
        kind: ReplayKind,
    },
}

#[derive(Debug, Args)]
struct RunArgs {
    #[command(flatten)]
    connection: Connection,
    #[arg(
        long,
        help = "Exploit name used in stats [default: filename or executable]"
    )]
    name: Option<String>,
    #[arg(long, help = "Optional service metadata attached to each run")]
    service: Option<String>,
    #[arg(
        long,
        help = "Run one round and exit instead of repeating periodically"
    )]
    once: bool,
    #[arg(
        long,
        help = "Attack this host or team; repeat to select multiple targets"
    )]
    target: Vec<String>,
    #[arg(
        long,
        help = "Exclude this host or team; repeat for multiple exclusions"
    )]
    exclude_target: Vec<String>,
    #[arg(long, value_parser = parse_positive_usize, help = "Shared exploit process limit across runners in the common runners directory")]
    global_concurrency: Option<usize>,
    #[arg(long, default_value_t = runner::DEFAULT_LOG_RETENTION_BYTES, value_parser = clap::value_parser!(u64).range(1..), help = "Total completed run-log budget in bytes")]
    log_retention_bytes: u64,
    #[arg(long, default_value_t = runner::DEFAULT_RUNNER_LOG_MAX_BYTES, value_parser = clap::value_parser!(u64).range(1..), help = "Copytruncate runner.log above this size in bytes")]
    runner_log_max_bytes: u64,
    #[arg(long, default_value_t = runner::DEFAULT_SPOOL_MAX_BYTES, value_parser = clap::value_parser!(u64).range(1..), help = "Maximum SQLite spool plus WAL size before rounds stop and require a flush")]
    spool_max_bytes: u64,
    #[arg(
        long,
        value_name = "SECONDS",
        value_parser = clap::value_parser!(u64).range(1..),
        help = "Seconds between round starts [default: runner.interval_secs]"
    )]
    interval: Option<u64>,
    #[arg(
        long,
        value_name = "SECONDS",
        value_parser = clap::value_parser!(u64).range(1..),
        help = "Timeout for each target process [default: runner.timeout_secs]"
    )]
    timeout: Option<u64>,
    #[arg(
        long,
        default_value_t = 0,
        value_name = "SECONDS",
        help = "Maximum time to wait for pending flag verdicts; 0 disables waiting"
    )]
    verdict_wait_secs: u64,
    #[arg(
        long,
        value_name = "N",
        value_parser = parse_positive_usize,
        help = "Maximum concurrent processes [default: number of targets]"
    )]
    concurrency: Option<usize>,
    #[arg(
        long,
        value_name = "DIR",
        help = "Runner state and logs directory [default: client.toml data_dir or ~/.local/share/hagun]"
    )]
    data_dir: Option<PathBuf>,
    #[arg(long, help = "Emit runner events as newline-delimited JSON")]
    json: bool,
    #[arg(long, help = "Exit with an error if any target fails or times out")]
    fail_on_error: bool,
    #[arg(long, help = "Run the exploit in the background and return its PID")]
    detach: bool,
    #[arg(
        long,
        help = "Print targets and commands without starting exploit processes",
        conflicts_with = "detach"
    )]
    dry_run: bool,
    #[arg(
        trailing_var_arg = true,
        allow_hyphen_values = true,
        required = true,
        value_name = "COMMAND [ARGS...]"
    )]
    command: Vec<String>,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum LogStream {
    Stdout,
    Stderr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum FlagStatusFilter {
    Pending,
    Queued,
    Submitting,
    Accepted,
    Rejected,
    RetryWait,
    Expired,
}

impl From<FlagStatusFilter> for FlagStatus {
    fn from(value: FlagStatusFilter) -> Self {
        match value {
            FlagStatusFilter::Pending | FlagStatusFilter::Queued => Self::Queued,
            FlagStatusFilter::Submitting => Self::Submitting,
            FlagStatusFilter::Accepted => Self::Accepted,
            FlagStatusFilter::Rejected => Self::Rejected,
            FlagStatusFilter::RetryWait => Self::RetryWait,
            FlagStatusFilter::Expired => Self::Expired,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum RunStatusFilter {
    Running,
    Completed,
    Error,
    Timeout,
    Cancelled,
}

impl From<RunStatusFilter> for hagun_core::model::RunStatus {
    fn from(value: RunStatusFilter) -> Self {
        match value {
            RunStatusFilter::Running => Self::Running,
            RunStatusFilter::Completed => Self::Completed,
            RunStatusFilter::Error => Self::Error,
            RunStatusFilter::Timeout => Self::Timeout,
            RunStatusFilter::Cancelled => Self::Cancelled,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ReplayKind {
    Python,
    Pwn,
}

#[tokio::main]
async fn main() {
    let json_argument = std::env::args_os()
        .take_while(|argument| argument != "--")
        .any(|argument| argument == "--json");
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error)
            if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) =>
        {
            error.exit()
        }
        Err(error) if json_argument => {
            print_error(
                ErrorReport {
                    code: "invalid_usage".to_owned(),
                    message: error.to_string(),
                    hint: Some("Run hagun --help for command usage".to_owned()),
                    transient: false,
                    retry_after: None,
                },
                true,
            );
            std::process::exit(2);
        }
        Err(error) => error.exit(),
    };
    let json = json_requested(&cli.command);
    if let Err(error) = execute(cli.command).await {
        report_error(&error, json);
        std::process::exit(1);
    }
}

async fn execute(command: Commands) -> Result<()> {
    match command {
        Commands::Teams { connection, json } => {
            let config = connection.client()?.runner_config().await?;
            if json {
                print_value(config, true)?;
            } else {
                output::teams(&config);
            }
        }
        Commands::Doctor {
            connection,
            data_dir,
            json,
        } => {
            let report = doctor(&connection, data_dir.as_ref()).await?;
            if json {
                print_value(report, true)?;
            } else {
                output::doctor(&report);
            }
        }
        Commands::Config { command } => match command {
            ConfigCommand::Validate { connection, json } => {
                let config = ClientConfig::load(connection.config.as_ref())?;
                let server = connection
                    .server
                    .as_deref()
                    .or(config.server.as_deref())
                    .unwrap_or("http://127.0.0.1:8080");
                let url = reqwest::Url::parse(server).map_err(|error| {
                    error::CliError::config(format!("invalid server URL in client config: {error}"))
                })?;
                if !matches!(url.scheme(), "http" | "https") {
                    return Err(error::CliError::config("server URL must use HTTP or HTTPS").into());
                }
                let data_dir = connection.data_dir(None)?;
                tokio::fs::create_dir_all(&data_dir).await?;
                let probe = data_dir.join(format!(".write-test-{}", Uuid::new_v4()));
                tokio::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&probe)
                    .await?;
                tokio::fs::remove_file(probe).await?;
                if config.api_token.is_none() && connection.token.is_none() {
                    return Err(
                        error::CliError::config("api_token is missing in client.toml").into(),
                    );
                }
                if json {
                    print_value(
                        json!({"valid": true, "server": server, "data_dir": data_dir}),
                        true,
                    )?;
                } else {
                    println!(
                        "client config is valid: server={server}, data_dir={}",
                        data_dir.display()
                    );
                }
            }
            ConfigCommand::Status { connection, json } => {
                let value = connection.client()?.config_status().await?;
                if json {
                    print_value(value, true)?;
                } else {
                    output::config_status(&value);
                }
            }
        },
        Commands::Run(args) => {
            let detached_name = runner::sanitized_exploit_name(&args.command, args.name.as_deref());
            let data_dir = match args.data_dir.as_ref() {
                Some(path) => args.connection.data_dir(Some(path))?,
                None if args.detach => args
                    .connection
                    .data_dir(None)?
                    .join("runners")
                    .join(detached_name),
                None => args.connection.data_dir(None)?,
            };
            let options = RunOptions {
                command: args.command,
                name: args.name,
                service: args.service,
                once: args.once,
                targets: args.target,
                exclude_targets: args.exclude_target,
                global_concurrency: args.global_concurrency,
                log_retention_bytes: args.log_retention_bytes,
                runner_log_max_bytes: args.runner_log_max_bytes,
                spool_max_bytes: args.spool_max_bytes,
                interval_secs: args.interval,
                timeout_secs: args.timeout,
                verdict_wait_secs: args.verdict_wait_secs,
                concurrency: args.concurrency,
                data_dir,
                json: args.json,
                fail_on_error: args.fail_on_error,
                detach: args.detach,
                dry_run: args.dry_run,
            };
            if options.dry_run {
                runner::dry_run(args.connection.optional_client()?, options).await?;
            } else if options.detach {
                let json = options.json;
                let pid = runner::detach(options).await?;
                if json {
                    println!("{}", json!({"event": "detached", "pid": pid}));
                } else {
                    println!("detached runner started: pid={pid}");
                }
            } else {
                let runner = Runner::new(args.connection.client()?, options).await?;
                runner.run().await?;
            }
        }
        Commands::Watchdog {
            data_dir,
            arguments,
        } => runner::supervise(&data_dir, arguments).await?,
        Commands::Runs { command } => match command {
            RunsCommand::List {
                connection,
                exploit,
                team,
                service,
                runner_id,
                target_host,
                since,
                until,
                status,
                limit,
                offset,
                json,
            } => {
                let query = client::RunQuery {
                    exploit: exploit.as_deref(),
                    status: status.map(Into::into),
                    team: team.as_deref(),
                    service: service.as_deref(),
                    runner_id: runner_id.as_deref(),
                    target_host: target_host.as_deref(),
                    since: parse_time(since)?,
                    until: parse_time(until)?,
                };
                let response = connection.client()?.list_runs(query, limit, offset).await?;
                if json {
                    print_value(response, true)?;
                } else {
                    output::runs(response);
                }
            }
            RunsCommand::Show {
                connection,
                run_id,
                json,
            } => {
                let run = connection.client()?.get_run(run_id).await?;
                if json {
                    print_value(run, true)?;
                } else {
                    output::run_details(&run);
                }
            }
        },
        Commands::Flags { command } => match command {
            FlagsCommand::Show {
                connection,
                flag_id,
                json,
            } => {
                let flag = connection.client()?.get_flag(flag_id).await?;
                if json {
                    print_value(flag, true)?;
                } else {
                    output::flag_details(&flag);
                }
            }
            FlagsCommand::Retry {
                connection,
                flag_id,
                json,
            } => {
                let flag = connection.client()?.retry_flag(flag_id).await?;
                if json {
                    print_value(flag, true)?;
                } else {
                    output::flag_details(&flag);
                }
            }
            FlagsCommand::Ingest {
                connection,
                values,
                file,
                regex,
                team,
                service,
                json,
            } => {
                let text = if !values.is_empty() {
                    values.join(" ")
                } else {
                    match file {
                        Some(path) if path != Path::new("-") => {
                            tokio::fs::read_to_string(path).await?
                        }
                        _ => {
                            let mut buffer = String::new();
                            tokio::io::AsyncReadExt::read_to_string(
                                &mut tokio::io::stdin(),
                                &mut buffer,
                            )
                            .await?;
                            buffer
                        }
                    }
                };
                let config = connection.client()?.runner_config().await?;
                let pattern = regex.unwrap_or(config.game.flag_regex);
                let regex = Regex::new(&pattern)?;
                let run_id = Uuid::new_v4();
                let flags = regex
                    .find_iter(&text)
                    .map(|matched| hagun_core::model::FlagIngest {
                        flag: matched.as_str().to_owned(),
                        exploit: "manual".to_owned(),
                        team: team.clone(),
                        service: service.clone(),
                        runner_id: "manual".to_owned(),
                        run_id,
                        occurrence_id: Some(Uuid::new_v4()),
                        found_game_round: config.game_round,
                        found_at: chrono::Utc::now(),
                    })
                    .collect::<Vec<_>>();
                if flags.is_empty() {
                    bail!("no flags matched {pattern}");
                }
                if flags.len() > 1000 {
                    bail!("ingest accepts at most 1000 flags per command");
                }
                let records = connection.client()?.ingest_flags(&flags).await?;
                if json {
                    print_value(records, true)?;
                } else {
                    let accepted = records
                        .iter()
                        .filter(|record| record.status == FlagStatus::Accepted)
                        .count();
                    let rejected = records
                        .iter()
                        .filter(|record| record.status == FlagStatus::Rejected)
                        .count();
                    let duplicates = records.iter().filter(|record| !record.is_new).count();
                    let pending = records
                        .iter()
                        .filter(|record| {
                            matches!(
                                record.status,
                                FlagStatus::Queued | FlagStatus::Submitting | FlagStatus::RetryWait
                            )
                        })
                        .count();
                    println!(
                        "ingested {} flags: {accepted} accepted, {rejected} rejected, {pending} pending, {duplicates} duplicates",
                        records.len()
                    );
                }
            }
            FlagsCommand::List {
                connection,
                status,
                run_id,
                exploit,
                team,
                service,
                runner_id,
                since,
                until,
                limit,
                offset,
                json,
            } => {
                let query = client::FlagQuery {
                    run_id,
                    status: status.and_then(|status| match status {
                        FlagStatusFilter::Pending => None,
                        _ => Some(status.into()),
                    }),
                    pending: status == Some(FlagStatusFilter::Pending),
                    exploit: exploit.as_deref(),
                    team: team.as_deref(),
                    service: service.as_deref(),
                    runner_id: runner_id.as_deref(),
                    since: parse_time(since)?,
                    until: parse_time(until)?,
                };
                let response =
                    list_flags(&connection.client()?, query, status, limit, offset).await?;
                if json {
                    print_value(response, true)?;
                } else {
                    output::flags(response);
                }
            }
        },
        Commands::Scoreboard { command } => match command {
            Some(ScoreboardCommand::Show { connection, json }) => {
                let snapshot = connection.client()?.scoreboard_latest().await?;
                if json {
                    print_value(snapshot, true)?;
                } else {
                    output::scoreboard(&snapshot);
                }
            }
            Some(ScoreboardCommand::Snapshots {
                connection,
                limit,
                offset,
                json,
            }) => {
                let response = connection
                    .client()?
                    .scoreboard_snapshots(limit, offset)
                    .await?;
                if json {
                    print_value(response, true)?;
                } else {
                    output::scoreboard_snapshots(response);
                }
            }
            Some(ScoreboardCommand::Diff {
                connection,
                team,
                service,
                from_snapshot_id,
                to_snapshot_id,
                from_round,
                to_round,
                json,
            }) => {
                let diff = connection
                    .client()?
                    .scoreboard_diff(
                        team.as_deref(),
                        service.as_deref(),
                        from_snapshot_id,
                        to_snapshot_id,
                        from_round,
                        to_round,
                    )
                    .await?;
                if json {
                    print_value(diff, true)?;
                } else {
                    output::scoreboard_diff(&diff);
                }
            }
            None => {
                let snapshot = Connection::from_environment()
                    .client()?
                    .scoreboard_latest()
                    .await?;
                output::scoreboard(&snapshot);
            }
        },
        Commands::Stats { command } => match command {
            StatsCommand::Overview(args) => {
                let value = args
                    .connection
                    .client()?
                    .stats_overview(Some(args.rounds))
                    .await?;
                if args.json {
                    print_value(value, true)?;
                } else {
                    output::stats_overview(&value);
                }
            }
            StatsCommand::Exploits(args) => {
                let value = args
                    .connection
                    .client()?
                    .stats_exploits(stats_query(&args))
                    .await?;
                if args.json {
                    print_value(value, true)?;
                } else {
                    output::stats_exploits(value);
                }
            }
            StatsCommand::Services(args) => {
                let value = args
                    .connection
                    .client()?
                    .stats_services(scoped_stats_query(&args))
                    .await?;
                if args.json {
                    print_value(value, true)?;
                } else {
                    output::stats_services(value);
                }
            }
            StatsCommand::Targets(args) => {
                let value = args
                    .connection
                    .client()?
                    .stats_targets(scoped_stats_query(&args))
                    .await?;
                if args.json {
                    print_value(value, true)?;
                } else {
                    output::stats_targets(value);
                }
            }
            StatsCommand::Attacks(args) => {
                let query = client::StatsQuery {
                    rounds: Some(args.rounds),
                    limit: Some(args.limit),
                    source: args.source.as_deref(),
                    mine: Some(args.mine),
                    against_me: Some(args.against_me),
                    ..Default::default()
                };
                let value = args.connection.client()?.stats_attacks(query).await?;
                if args.json {
                    print_value(value, true)?;
                } else {
                    output::stats_attacks(value);
                }
            }
        },
        Commands::Export {
            connection,
            output,
            json,
        } => {
            connection.client()?.export_ndjson(&output).await?;
            if json {
                print_value(json!({"exported": output}), true)?;
            } else {
                println!("exported NDJSON to {}", output.display());
            }
        }
        Commands::Traffic { command } => match command {
            TrafficCommand::Diff {
                connection,
                before,
                after,
                stat,
                max_bytes,
                ignore_timestamps,
                json,
            } => {
                let before = connection.client()?.traffic_flow(before).await?;
                let after = connection.client()?.traffic_flow(after).await?;
                if json {
                    print_value(
                        output::traffic_diff_json(
                            &before,
                            &after,
                            stat,
                            max_bytes,
                            ignore_timestamps,
                        ),
                        true,
                    )?;
                } else {
                    output::traffic_diff(&before, &after, stat, max_bytes, ignore_timestamps);
                }
            }
            TrafficCommand::Star {
                connection,
                flow_id,
                unstar,
            } => {
                connection.client()?.star_flow(flow_id, !unstar).await?;
                if unstar {
                    println!("unstarred {flow_id}");
                } else {
                    println!("starred {flow_id}");
                }
            }
            TrafficCommand::Transaction {
                connection,
                flow_id,
                index,
            } => {
                let replay = connection
                    .client()?
                    .transaction_replay(flow_id, index)
                    .await?;
                print!("{replay}");
            }
            TrafficCommand::Search {
                connection,
                regex,
                service,
                query,
                since,
                limit,
                json,
            } => {
                let client = connection.client()?;
                let body = build_traffic_query(&client, regex, service, query, since).await?;
                let value = limit_traffic_results(client.traffic_search(body).await?, limit);
                if json {
                    print_value(value, true)?;
                } else {
                    output::traffic_search(&value);
                }
            }
            TrafficCommand::Flow {
                connection,
                flow_id,
                json,
            } => {
                let value = connection.client()?.traffic_flow(flow_id).await?;
                if json {
                    print_value(value, true)?;
                } else {
                    output::traffic_flow(&value);
                }
            }
            TrafficCommand::Replay {
                connection,
                flow_id,
                kind,
            } => {
                let kind = match kind {
                    ReplayKind::Python => "python",
                    ReplayKind::Pwn => "pwn",
                };
                print!(
                    "{}",
                    connection.client()?.traffic_replay(flow_id, kind).await?
                );
            }
        },
        Commands::Tui {
            connection,
            data_dir,
        } => tui::run(connection, data_dir).await?,
        Commands::Status {
            connection,
            data_dir,
            json,
        } => {
            let report = aggregate_status(&connection, data_dir.as_ref()).await?;
            if json {
                print_value(report, true)?;
            } else {
                output::status(&report);
            }
        }
        Commands::Spool { command } => match command {
            SpoolCommand::Status {
                connection,
                data_dir,
                json,
            } => {
                let data_dir = connection.data_dir(data_dir.as_ref())?;
                let report = spool::status(&data_dir).await;
                if json {
                    print_value(report, true)?;
                } else {
                    println!(
                        "spool: {} flags, {} run events pending\nflags: {}\nruns: {}",
                        report.flags_pending,
                        report.runs_pending,
                        report.flags_path.display(),
                        report.runs_path.display()
                    );
                    for issue in report.errors {
                        eprintln!("{} spool: {}", issue.spool, issue.error);
                    }
                }
            }
            SpoolCommand::Flush {
                connection,
                data_dir,
                json,
            } => {
                let data_dir = connection.data_dir(data_dir.as_ref())?;
                let report = spool::flush(&data_dir, connection.client()?).await?;
                let failed = !report.errors.is_empty();
                if json {
                    print_value(&report, true)?;
                } else {
                    println!(
                        "delivered {} flags and {} run events; remaining {} flags and {} run events",
                        report.flags_delivered,
                        report.runs_delivered,
                        report.flags_pending,
                        report.runs_pending
                    );
                    for issue in &report.errors {
                        eprintln!("{} spool: {}", issue.spool, issue.error);
                    }
                }
                if failed {
                    return Err(error::CliError::new(
                        "spool_flush_incomplete",
                        "some spool records remain undelivered",
                    )
                    .into());
                }
            }
            SpoolCommand::Export {
                connection,
                data_dir,
                output,
                json,
            } => {
                let data_dir = connection.data_dir(data_dir.as_ref())?;
                let report = spool::export(&data_dir, &output).await?;
                if json {
                    print_value(&report, true)?;
                } else {
                    println!(
                        "exported {} flags and {} run events to {}",
                        report.flags_exported,
                        report.runs_exported,
                        report.output.display()
                    );
                    for issue in &report.errors {
                        eprintln!("{} spool: {}", issue.spool, issue.error);
                    }
                }
            }
        },
        Commands::Runners { command } => match command {
            RunnersCommand::List {
                connection,
                data_dir,
                json,
            } => {
                let runners = discover_runners(&connection, data_dir.as_ref()).await?;
                if json {
                    print_value(runners, true)?;
                } else if runners.is_empty() {
                    println!("No runners found");
                } else {
                    for runner in runners {
                        println!(
                            "{}  {}  pid={}  {}",
                            runner.name,
                            runner.status,
                            runner
                                .pid
                                .map(|pid| pid.to_string())
                                .unwrap_or_else(|| "-".to_owned()),
                            runner.data_dir.display()
                        );
                    }
                }
            }
            RunnersCommand::Logs {
                connection,
                name_or_data_dir,
                data_dir,
                follow,
                follow_timeout_secs,
            } => {
                let data_dir =
                    resolve_runner(&connection, &name_or_data_dir, data_dir.as_ref()).await?;
                let path = data_dir.join("runner.log");
                if follow {
                    follow_log(path, follow_timeout_secs).await?;
                } else {
                    let content = tokio::fs::read(&path)
                        .await
                        .with_context(|| format!("failed to read {}", path.display()))?;
                    print!("{}", String::from_utf8_lossy(&content));
                }
            }
            RunnersCommand::Stop {
                connection,
                name,
                all,
                data_dir,
                json,
            } => {
                if all && (name.is_some() || data_dir.is_some()) {
                    bail!("--all cannot be combined with a runner name or --data-dir");
                }
                let paths = if all {
                    discover_runners(&connection, None)
                        .await?
                        .into_iter()
                        .map(|runner| runner.data_dir)
                        .collect::<Vec<_>>()
                } else if let Some(name) = name {
                    vec![resolve_runner(&connection, &name, data_dir.as_ref()).await?]
                } else if data_dir.is_some() {
                    vec![connection.data_dir(data_dir.as_ref())?]
                } else {
                    let runners = discover_runners(&connection, None).await?;
                    match runners.as_slice() {
                        [runner] => vec![runner.data_dir.clone()],
                        [] => vec![connection.data_dir(None)?],
                        _ => bail!("multiple runners found; pass a name or --all"),
                    }
                };
                let mut results = Vec::new();
                for path in paths {
                    let outcome = runner::stop(&path).await?;
                    let result = match outcome {
                        runner::StopOutcome::Stopped(pid) => {
                            json!({"data_dir": path, "status": "stopped", "pid": pid})
                        }
                        runner::StopOutcome::AlreadyStopped => {
                            json!({"data_dir": path, "status": "already_stopped"})
                        }
                    };
                    if !json {
                        println!(
                            "{}: {}",
                            path.display(),
                            result["status"].as_str().unwrap_or_default()
                        );
                    }
                    results.push(result);
                }
                if json {
                    print_value(results, true)?;
                }
            }
            RunnersCommand::Restart {
                connection,
                name,
                data_dir,
                json,
            } => {
                let data_dir = resolve_runner(&connection, &name, data_dir.as_ref()).await?;
                let pid = runner::restart(&data_dir, connection.config.as_ref()).await?;
                if json {
                    print_value(
                        json!({"data_dir": data_dir, "pid": pid, "status": "running"}),
                        true,
                    )?;
                } else {
                    println!("restarted runner: pid={pid}");
                }
            }
            RunnersCommand::Pause {
                connection,
                name,
                data_dir,
                json,
            } => {
                let data_dir = resolve_runner(&connection, &name, data_dir.as_ref()).await?;
                let state = runner::pause(&data_dir).await?;
                if json {
                    print_value(json!({"data_dir": data_dir, "state": state}), true)?;
                } else {
                    println!("runner {state}; active round will complete before pausing");
                }
            }
            RunnersCommand::Resume {
                connection,
                name,
                data_dir,
                json,
            } => {
                let data_dir = resolve_runner(&connection, &name, data_dir.as_ref()).await?;
                runner::resume(&data_dir).await?;
                if json {
                    print_value(json!({"data_dir": data_dir, "state": "resumed"}), true)?;
                } else {
                    println!("pause marker cleared; runner will resume if it is running");
                }
            }
            RunnersCommand::Supervise {
                connection,
                name,
                data_dir,
            } => {
                let data_dir = if let Some(name) = name {
                    resolve_runner(&connection, &name, data_dir.as_ref()).await?
                } else if let Some(path) = data_dir {
                    connection.data_dir(Some(&path))?
                } else {
                    let runners = discover_runners(&connection, None).await?;
                    match runners.as_slice() {
                        [runner] => runner.data_dir.clone(),
                        [] => connection.data_dir(None)?,
                        _ => bail!("multiple runners found; pass a name or --data-dir"),
                    }
                };
                runner::supervise_saved(&data_dir, connection.config.as_ref()).await?;
            }
        },
        Commands::Stop {
            connection,
            data_dir,
        } => {
            let data_dir = if let Some(path) = data_dir {
                connection.data_dir(Some(&path))?
            } else {
                let runners = discover_runners(&connection, None).await?;
                match runners.as_slice() {
                    [runner] => runner.data_dir.clone(),
                    [] => connection.data_dir(None)?,
                    _ => bail!("multiple runners found; use hagun runners stop <name> or --all"),
                }
            };
            match runner::stop(&data_dir).await? {
                runner::StopOutcome::Stopped(pid) => println!("stopped runner process group {pid}"),
                runner::StopOutcome::AlreadyStopped => println!("runner is already stopped"),
            }
        }
        Commands::Logs {
            connection,
            run_id,
            data_dir,
            stream,
            follow,
            follow_timeout_secs,
        } => {
            let data_dir = connection.data_dir(data_dir.as_ref())?;
            let stream = match stream {
                LogStream::Stdout => "stdout",
                LogStream::Stderr => "stderr",
            };
            let path = data_dir.join("logs").join(format!("{run_id}.{stream}"));
            if follow {
                follow_log(path, follow_timeout_secs).await?;
            } else {
                let content = tokio::fs::read(&path)
                    .await
                    .with_context(|| format!("failed to read {}", path.display()))?;
                print!("{}", String::from_utf8_lossy(&content));
            }
        }
    }
    Ok(())
}

async fn follow_log(path: PathBuf, timeout_secs: u64) -> Result<()> {
    let mut position = 0_u64;
    let started = std::time::Instant::now();
    let mut warned = false;
    loop {
        match tokio::fs::metadata(&path).await {
            Ok(metadata) if metadata.len() > position => {
                let mut file = tokio::fs::File::open(&path).await?;
                file.seek(std::io::SeekFrom::Start(position)).await?;
                let mut buffer = Vec::new();
                let read = file.read_to_end(&mut buffer).await?;
                position += read as u64;
                print!("{}", String::from_utf8_lossy(&buffer));
                std::io::Write::flush(&mut std::io::stdout())?;
            }
            Ok(_) => tokio::time::sleep(std::time::Duration::from_millis(250)).await,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if !warned {
                    eprintln!("waiting for log file {}", path.display());
                    warned = true;
                }
                if started.elapsed() >= std::time::Duration::from_secs(timeout_secs) {
                    bail!(
                        "log file did not appear within {timeout_secs}s: {}",
                        path.display()
                    );
                }
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
            Err(error) => return Err(error.into()),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
struct RunnerInfo {
    name: String,
    data_dir: PathBuf,
    runner_id: Option<String>,
    exploit: Option<String>,
    exploit_hash: Option<String>,
    pid: Option<u32>,
    status: String,
    current_runner_round_id: Option<Uuid>,
    updated_at: Option<String>,
}

async fn inspect_runner(data_dir: PathBuf) -> Result<RunnerInfo> {
    let metadata = tokio::fs::read(data_dir.join("runner.json"))
        .await
        .ok()
        .and_then(|source| serde_json::from_slice::<Value>(&source).ok())
        .unwrap_or_else(|| json!({}));
    let (pid, process_status) = runner_status(&data_dir).await?;
    let status = if process_status == "running" && data_dir.join("runner.paused").exists() {
        if metadata["current_runner_round_id"].is_null() {
            "paused"
        } else {
            "pausing"
        }
    } else {
        process_status
    };
    let name = metadata["name"]
        .as_str()
        .or_else(|| metadata["exploit"].as_str())
        .map(str::to_owned)
        .or_else(|| {
            data_dir
                .file_name()
                .map(|name| name.to_string_lossy().to_string())
        })
        .unwrap_or_else(|| "hagun".to_owned());
    Ok(RunnerInfo {
        name,
        runner_id: metadata["runner_id"].as_str().map(str::to_owned),
        exploit: metadata["exploit"].as_str().map(str::to_owned),
        exploit_hash: metadata["exploit_hash"].as_str().map(str::to_owned),
        pid,
        status: status.to_owned(),
        current_runner_round_id: metadata["current_runner_round_id"]
            .as_str()
            .and_then(|value| Uuid::parse_str(value).ok()),
        updated_at: metadata["updated_at"].as_str().map(str::to_owned),
        data_dir,
    })
}

async fn discover_runners(
    connection: &Connection,
    explicit: Option<&PathBuf>,
) -> Result<Vec<RunnerInfo>> {
    let base = connection.data_dir(explicit)?;
    let mut paths = Vec::new();
    if [
        "runner.json",
        "runner.pid",
        "flags.jsonl",
        "runs.jsonl",
        "config.json",
    ]
    .iter()
    .any(|name| base.join(name).exists())
    {
        paths.push(base.clone());
    }
    let runners_dir = if base.file_name().is_some_and(|name| name == "runners") {
        base
    } else {
        base.join("runners")
    };
    if let Ok(mut entries) = tokio::fs::read_dir(runners_dir).await {
        while let Some(entry) = entries.next_entry().await? {
            if entry.file_type().await?.is_dir() {
                paths.push(entry.path());
            }
        }
    }
    paths.sort();
    paths.dedup();
    let mut runners = Vec::new();
    for path in paths {
        runners.push(inspect_runner(path).await?);
    }
    Ok(runners)
}

async fn resolve_runner(
    connection: &Connection,
    reference: &str,
    explicit: Option<&PathBuf>,
) -> Result<PathBuf> {
    if let Some(path) = explicit {
        return connection.data_dir(Some(path));
    }
    let path = PathBuf::from(reference);
    if path.is_absolute() || path.components().count() > 1 || path.exists() {
        return connection.data_dir(Some(&path));
    }
    let matches = discover_runners(connection, None)
        .await?
        .into_iter()
        .filter(|runner| {
            runner.name == reference
                || runner.exploit.as_deref() == Some(reference)
                || runner
                    .data_dir
                    .file_name()
                    .is_some_and(|name| name == std::ffi::OsStr::new(reference))
        })
        .map(|runner| runner.data_dir)
        .collect::<Vec<_>>();
    match matches.as_slice() {
        [path] => Ok(path.clone()),
        [] => Ok(connection.data_dir(None)?.join("runners").join(reference)),
        _ => bail!("runner name {reference} is ambiguous; pass --data-dir"),
    }
}

async fn runner_status(data_dir: &Path) -> Result<(Option<u32>, &'static str)> {
    let path = data_dir.join("runner.pid");
    let value = match tokio::fs::read_to_string(path).await {
        Ok(value) => value,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok((None, "not_running"));
        }
        Err(error) => return Err(error.into()),
    };
    let Ok(pid) = value.trim().parse::<i32>() else {
        return Ok((None, "stale_pid"));
    };
    if pid <= 0 {
        return Ok((None, "stale_pid"));
    }
    if runner::process_exists(pid as u32) {
        Ok((Some(pid as u32), "running"))
    } else {
        Ok((Some(pid as u32), "stale_pid"))
    }
}

async fn doctor(connection: &Connection, data_dir: Option<&PathBuf>) -> Result<Value> {
    let data_dir = connection.data_dir(data_dir)?;
    let (runner_pid, runner_status) = runner_status(&data_dir).await?;
    let spool = spool::status(&data_dir).await;
    let cached = tokio::fs::read(data_dir.join("config.json"))
        .await
        .ok()
        .and_then(|source| {
            serde_json::from_slice::<hagun_core::config::RunnerConfigResponse>(&source).ok()
        });
    let mut report = json!({
        "health": "unreachable",
        "revision": Value::Null,
        "config_error": Value::Null,
        "runner_pid": runner_pid,
        "runner_status": runner_status,
        "friendly_team": cached.as_ref().map(|config| config.game.friendly_team.clone()),
        "teams_count": cached.as_ref().map_or(0, |config| config.teams.len()),
        "forcad_health": "unreachable",
        "tulip_health": "unreachable",
        "spool_pending": spool.flags_pending + spool.runs_pending,
        "spool_error": spool.errors.first().map(|issue| issue.error.clone()),
        "spool_path": spool.flags_path,
        "runs_spool_path": spool.runs_path,
        "data_dir": data_dir,
        "remote_errors": {},
    });
    let Some(client) = connection.optional_client()? else {
        report["remote_errors"] =
            json!({"connection": "API token is not configured; local report only"});
        return Ok(report);
    };
    let timeout = std::time::Duration::from_secs(2);
    let (health, config, config_status, forcad, tulip) = tokio::join!(
        tokio::time::timeout(timeout, client.health()),
        tokio::time::timeout(timeout, client.runner_config()),
        tokio::time::timeout(timeout, client.config_status()),
        tokio::time::timeout(timeout, client.checksystem_health()),
        tokio::time::timeout(timeout, client.traffic_search(json!({}))),
    );
    let mut errors = serde_json::Map::new();
    match health {
        Ok(Ok(value)) => report["health"] = value["status"].clone(),
        result => {
            errors.insert("health".to_owned(), json!(remote_error(result)));
        }
    }
    match config {
        Ok(Ok(value)) => {
            report["friendly_team"] = json!(value.game.friendly_team);
            report["teams_count"] = json!(value.teams.len());
        }
        result => {
            errors.insert("runner_config".to_owned(), json!(remote_error(result)));
        }
    }
    match config_status {
        Ok(Ok(value)) => {
            report["revision"] = value["revision"].clone();
            report["config_error"] = value["error"].clone();
        }
        result => {
            errors.insert("config".to_owned(), json!(remote_error(result)));
        }
    }
    match forcad {
        Ok(Ok(value)) => {
            report["forcad_health"] = json!(value["status"].as_str().unwrap_or("unknown"));
        }
        result => {
            report["forcad_health"] = json!("unreachable");
            errors.insert("forcad".to_owned(), json!(remote_error(result)));
        }
    }
    match tulip {
        Ok(Ok(_)) => report["tulip_health"] = json!("reachable"),
        result => {
            errors.insert("tulip".to_owned(), json!(remote_error(result)));
        }
    }
    report["remote_errors"] = Value::Object(errors);
    Ok(report)
}

fn remote_error<T>(result: std::result::Result<Result<T>, tokio::time::error::Elapsed>) -> String {
    match result {
        Ok(Ok(_)) => String::new(),
        Ok(Err(error)) => error.to_string(),
        Err(_) => "check exceeded 2s".to_owned(),
    }
}

async fn aggregate_status(connection: &Connection, data_dir: Option<&PathBuf>) -> Result<Value> {
    let runners = discover_runners(connection, data_dir).await?;
    let local = futures::future::join_all(runners.iter().map(|runner| async move {
        let spool = spool::status(&runner.data_dir).await;
        json!({"runner": runner, "spool": spool})
    }))
    .await;
    let remote = match connection.optional_client()? {
        Some(client) => {
            let timeout = std::time::Duration::from_secs(2);
            let (health, stats, config) = tokio::join!(
                tokio::time::timeout(timeout, client.health()),
                tokio::time::timeout(timeout, client.stats_overview(Some(1))),
                tokio::time::timeout(timeout, client.runner_config()),
            );
            let mut value = json!({"health": "unreachable", "pending": Value::Null, "last_round": Value::Null, "errors": {}});
            let mut errors = serde_json::Map::new();
            match health {
                Ok(Ok(health)) => value["health"] = health["status"].clone(),
                result => {
                    errors.insert("health".to_owned(), json!(remote_error(result)));
                }
            }
            match stats {
                Ok(Ok(stats)) => {
                    value["pending"] = json!(stats.pending);
                    value["stats"] = json!(stats);
                }
                result => {
                    errors.insert("stats".to_owned(), json!(remote_error(result)));
                }
            }
            match config {
                Ok(Ok(config)) => value["last_round"] = json!(config.game_round),
                result => {
                    errors.insert("config".to_owned(), json!(remote_error(result)));
                }
            }
            value["errors"] = Value::Object(errors);
            value
        }
        None => {
            json!({"health": "unreachable", "errors": {"connection": "API token is not configured; local report only"}})
        }
    };
    Ok(json!({"runners": local, "server": remote}))
}

async fn build_traffic_query(
    client: &ApiClient,
    regex: Option<String>,
    service: Option<String>,
    query: Option<String>,
    since: Option<String>,
) -> Result<Value> {
    if query.is_some() && (regex.is_some() || service.is_some() || since.is_some()) {
        bail!("--query cannot be combined with --regex, --service, or --since");
    }
    if let Some(query) = query {
        let value: Value = serde_json::from_str(&query).context("--query must be a JSON object")?;
        if !value.is_object() {
            bail!("--query must be a JSON object");
        }
        return Ok(value);
    }
    let mut body = json!({});
    if let Some(since) = since {
        body["time_from"] = json!(parse_since(&since)?.to_rfc3339());
    }
    if let Some(regex) = regex {
        body["regex_insensitive"] = Value::String(regex);
    }
    if let Some(service) = service {
        let config = client.runner_config().await?;
        let service = config
            .services
            .get(&service)
            .with_context(|| format!("unknown service {service}"))?;
        body["port_dst"] = json!(service.port);
    }
    Ok(body)
}

async fn list_flags(
    client: &ApiClient,
    query: client::FlagQuery<'_>,
    status: Option<FlagStatusFilter>,
    limit: i64,
    offset: i64,
) -> Result<hagun_core::model::ListResponse<hagun_core::model::FlagRecord>> {
    let mut query = query;
    query.pending = status == Some(FlagStatusFilter::Pending);
    client.list_flags(query, limit, offset).await
}

fn scoped_stats_query(args: &StatsScopeArgs) -> client::StatsQuery<'_> {
    client::StatsQuery {
        rounds: Some(args.rounds),
        team: args.team.as_deref(),
        service: args.service.as_deref(),
        limit: Some(args.limit),
        ..Default::default()
    }
}

fn stats_query(args: &StatsArgs) -> client::StatsQuery<'_> {
    client::StatsQuery {
        rounds: Some(args.rounds),
        team: args.team.as_deref(),
        service: args.service.as_deref(),
        exploit: args.exploit.as_deref(),
        version: args.version.as_deref(),
        limit: Some(args.limit),
        ..Default::default()
    }
}

fn limit_traffic_results(mut value: Value, limit: usize) -> Value {
    if let Some(items) = value.as_array_mut() {
        items.truncate(limit);
        return value;
    }
    for key in ["items", "flows"] {
        if let Some(items) = value.get_mut(key).and_then(Value::as_array_mut) {
            items.truncate(limit);
        }
    }
    value
}

fn parse_since(value: &str) -> Result<chrono::DateTime<chrono::Utc>> {
    if let Ok(timestamp) = chrono::DateTime::parse_from_rfc3339(value) {
        return Ok(timestamp.with_timezone(&chrono::Utc));
    }
    let mut rest = value;
    let mut seconds = 0_i64;
    while !rest.is_empty() {
        let digits = rest
            .char_indices()
            .take_while(|(_, character)| character.is_ascii_digit())
            .map(|(index, character)| index + character.len_utf8())
            .last()
            .unwrap_or(0);
        if digits == 0 {
            bail!(
                "invalid --since value {value}; use RFC3339 or a duration such as 30m, 2h, or 1h30m"
            );
        }
        let amount = rest[..digits].parse::<i64>()?;
        let unit = rest[digits..].chars().next().unwrap_or_default();
        let multiplier = match unit {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86400,
            _ => bail!("invalid --since duration unit in {value}"),
        };
        seconds = seconds.saturating_add(amount.saturating_mul(multiplier));
        rest = &rest[digits + unit.len_utf8()..];
    }
    Ok(chrono::Utc::now() - chrono::Duration::seconds(seconds))
}

fn parse_positive_usize(value: &str) -> std::result::Result<usize, String> {
    let parsed = value.parse::<usize>().map_err(|error| error.to_string())?;
    if parsed == 0 {
        return Err("value must be positive".to_owned());
    }
    Ok(parsed)
}

fn parse_time(value: Option<String>) -> Result<Option<chrono::DateTime<chrono::Utc>>> {
    match value {
        Some(value) => Ok(Some(
            chrono::DateTime::parse_from_rfc3339(&value)
                .map(|parsed| parsed.with_timezone(&chrono::Utc))
                .map_err(|error| anyhow::anyhow!("invalid RFC3339 timestamp {value}: {error}"))?,
        )),
        None => Ok(None),
    }
}

fn json_requested(command: &Commands) -> bool {
    match command {
        Commands::Run(args) => args.json,
        Commands::Runs { command } => match command {
            RunsCommand::List { json, .. } | RunsCommand::Show { json, .. } => *json,
        },
        Commands::Flags { command } => match command {
            FlagsCommand::List { json, .. }
            | FlagsCommand::Ingest { json, .. }
            | FlagsCommand::Show { json, .. }
            | FlagsCommand::Retry { json, .. } => *json,
        },
        Commands::Scoreboard { command } => match command {
            Some(ScoreboardCommand::Show { json, .. })
            | Some(ScoreboardCommand::Snapshots { json, .. })
            | Some(ScoreboardCommand::Diff { json, .. }) => *json,
            None => false,
        },
        Commands::Stats { command } => match command {
            StatsCommand::Overview(args) => args.json,
            StatsCommand::Exploits(args) => args.json,
            StatsCommand::Services(args) | StatsCommand::Targets(args) => args.json,
            StatsCommand::Attacks(args) => args.json,
        },
        Commands::Export { json, .. } => *json,
        Commands::Traffic { command } => match command {
            TrafficCommand::Diff { json, .. } => *json,
            TrafficCommand::Search { json, .. } | TrafficCommand::Flow { json, .. } => *json,
            TrafficCommand::Replay { .. }
            | TrafficCommand::Star { .. }
            | TrafficCommand::Transaction { .. } => false,
        },
        Commands::Config { command } => match command {
            ConfigCommand::Status { json, .. } | ConfigCommand::Validate { json, .. } => *json,
        },
        Commands::Teams { json, .. }
        | Commands::Doctor { json, .. }
        | Commands::Status { json, .. } => *json,
        Commands::Spool { command } => match command {
            SpoolCommand::Status { json, .. }
            | SpoolCommand::Flush { json, .. }
            | SpoolCommand::Export { json, .. } => *json,
        },
        Commands::Runners { command } => match command {
            RunnersCommand::List { json, .. }
            | RunnersCommand::Stop { json, .. }
            | RunnersCommand::Restart { json, .. }
            | RunnersCommand::Pause { json, .. }
            | RunnersCommand::Resume { json, .. } => *json,
            RunnersCommand::Logs { .. } | RunnersCommand::Supervise { .. } => false,
        },
        Commands::Stop { .. }
        | Commands::Logs { .. }
        | Commands::Watchdog { .. }
        | Commands::Tui { .. } => false,
    }
}

struct ErrorReport {
    code: String,
    message: String,
    hint: Option<String>,
    transient: bool,
    retry_after: Option<u64>,
}

fn report_error(error: &anyhow::Error, json: bool) {
    print_error(error_report(error), json);
}

fn error_report(error: &anyhow::Error) -> ErrorReport {
    if let Some(api) = error.downcast_ref::<client::ApiError>() {
        ErrorReport {
            code: api.code.clone(),
            message: api.to_string(),
            hint: api.hint.clone().or_else(|| {
                (api.code == "unauthorized")
                    .then_some("Check api_token in client.toml or pass --token".to_owned())
            }),
            transient: api.transient,
            retry_after: api.retry_after,
        }
    } else if let Some(cli) = error.downcast_ref::<error::CliError>() {
        ErrorReport {
            code: cli.code.to_owned(),
            message: cli.message.clone(),
            hint: cli.hint.clone(),
            transient: cli.transient,
            retry_after: cli.retry_after,
        }
    } else if error.downcast_ref::<reqwest::Error>().is_some() {
        ErrorReport {
            code: "upstream_unavailable".to_owned(),
            message: error.to_string(),
            hint: Some("Check the server URL and run hagun doctor".to_owned()),
            transient: true,
            retry_after: Some(1),
        }
    } else {
        ErrorReport {
            code: "operation_failed".to_owned(),
            message: error.to_string(),
            hint: None,
            transient: false,
            retry_after: None,
        }
    }
}

fn print_error(report: ErrorReport, json: bool) {
    if json {
        eprintln!(
            "{}",
            serde_json::json!({
                "error": report.code,
                "code": report.code,
                "message": report.message,
                "hint": report.hint,
                "transient": report.transient,
                "retry_after": report.retry_after,
            })
        );
    } else {
        eprintln!("{}", report.message);
        if let Some(hint) = report.hint {
            eprintln!("Hint: {hint}");
        }
    }
}

fn print_value<T: Serialize>(value: T, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string(&value)?);
    } else {
        println!("{}", serde_json::to_string_pretty(&value)?);
    }
    Ok(())
}
