ALTER TABLE runs ADD COLUMN runner_round_id BLOB;
ALTER TABLE runs ADD COLUMN game_round INTEGER;
ALTER TABLE runs ADD COLUMN config_revision INTEGER;

CREATE TABLE runner_rounds (
    id BLOB PRIMARY KEY,
    runner_id TEXT NOT NULL,
    exploit TEXT NOT NULL,
    exploit_hash TEXT,
    game_round INTEGER,
    config_revision INTEGER NOT NULL,
    interval_secs INTEGER NOT NULL,
    timeout_secs INTEGER NOT NULL,
    concurrency INTEGER NOT NULL,
    target_count INTEGER NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    completed INTEGER,
    error INTEGER,
    timeout INTEGER,
    cancelled INTEGER,
    flags INTEGER,
    accepted INTEGER,
    rejected INTEGER,
    duplicates INTEGER,
    pending INTEGER,
    duration_ms INTEGER
);

CREATE INDEX runner_rounds_started_at_idx ON runner_rounds(started_at DESC);
CREATE INDEX runner_rounds_exploit_idx ON runner_rounds(exploit, started_at DESC);

CREATE TABLE flag_occurrences (
    occurrence_id BLOB PRIMARY KEY,
    flag_id BLOB NOT NULL REFERENCES flags(id),
    run_id BLOB NOT NULL,
    found_at TEXT NOT NULL,
    received_at TEXT NOT NULL,
    found_game_round INTEGER,
    is_new INTEGER NOT NULL
);

CREATE INDEX flag_occurrences_run_idx ON flag_occurrences(run_id);
CREATE INDEX flag_occurrences_found_at_idx ON flag_occurrences(found_at DESC);
CREATE INDEX flag_occurrences_flag_idx ON flag_occurrences(flag_id);

ALTER TABLE submission_attempts ADD COLUMN verdict_kind TEXT;
ALTER TABLE submission_attempts ADD COLUMN points_awarded REAL;
ALTER TABLE submission_attempts ADD COLUMN game_round INTEGER;

CREATE TABLE service_round_observations (
    team_id TEXT NOT NULL,
    team_name TEXT NOT NULL,
    task_id TEXT NOT NULL,
    service_name TEXT NOT NULL,
    round INTEGER NOT NULL,
    observation_id TEXT NOT NULL,
    status INTEGER,
    stolen INTEGER,
    lost INTEGER,
    score REAL,
    checks INTEGER,
    checks_passed INTEGER,
    observed_at TEXT NOT NULL,
    PRIMARY KEY (team_id, task_id, observation_id)
);

CREATE INDEX service_round_observations_round_idx ON service_round_observations(round DESC);
CREATE INDEX service_round_observations_task_idx ON service_round_observations(task_id, round DESC);

CREATE TABLE stolen_flag_events (
    id BLOB PRIMARY KEY,
    received_at TEXT NOT NULL,
    game_round INTEGER,
    attacker_id TEXT NOT NULL,
    victim_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    attacker_delta REAL,
    payload TEXT NOT NULL
);

CREATE INDEX stolen_flag_events_received_at_idx ON stolen_flag_events(received_at DESC);

CREATE TABLE forcad_metrics (
    captured_at TEXT NOT NULL,
    metric TEXT NOT NULL,
    labels TEXT,
    value REAL NOT NULL
);

CREATE INDEX forcad_metrics_captured_at_idx ON forcad_metrics(captured_at DESC);
CREATE INDEX forcad_metrics_name_idx ON forcad_metrics(metric, captured_at DESC);

CREATE TABLE tulip_flows (
    id TEXT PRIMARY KEY,
    collected_at TEXT NOT NULL,
    flow_time TEXT NOT NULL,
    duration REAL,
    ip_src TEXT,
    ip_dst TEXT,
    port_src INTEGER,
    port_dst INTEGER,
    service TEXT,
    pcap_id TEXT,
    pcap_name TEXT,
    packets_count INTEGER,
    packets_size INTEGER,
    flags_in INTEGER,
    flags_out INTEGER,
    tags TEXT NOT NULL,
    payload TEXT NOT NULL
);

CREATE INDEX tulip_flows_time_idx ON tulip_flows(flow_time DESC);
CREATE INDEX tulip_flows_destination_idx ON tulip_flows(ip_dst, port_dst, flow_time DESC);

CREATE TABLE collection_gaps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    window_start TEXT NOT NULL,
    window_end TEXT NOT NULL,
    reason TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);

CREATE INDEX collection_gaps_source_idx ON collection_gaps(source, recorded_at DESC);
