CREATE TABLE runs (
    id BLOB PRIMARY KEY,
    runner_id TEXT NOT NULL,
    exploit TEXT NOT NULL,
    service TEXT,
    target_host TEXT NOT NULL,
    target_team TEXT,
    command TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL,
    exit_code INTEGER,
    flag_count INTEGER NOT NULL DEFAULT 0,
    stdout_tail TEXT NOT NULL DEFAULT '',
    stderr_tail TEXT NOT NULL DEFAULT ''
);

CREATE INDEX runs_started_at_idx ON runs(started_at DESC);
CREATE INDEX runs_exploit_idx ON runs(exploit, started_at DESC);

CREATE TABLE flags (
    id BLOB PRIMARY KEY,
    flag TEXT NOT NULL UNIQUE,
    exploit TEXT NOT NULL,
    team TEXT,
    service TEXT,
    runner_id TEXT NOT NULL,
    run_id BLOB NOT NULL,
    found_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    status TEXT NOT NULL,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TEXT NOT NULL,
    last_response TEXT,
    submitted_at TEXT
);

CREATE INDEX flags_outbox_idx ON flags(status, next_attempt_at);
CREATE INDEX flags_found_at_idx ON flags(found_at DESC);

CREATE TABLE submission_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    flag_id BLOB NOT NULL REFERENCES flags(id),
    attempt_number INTEGER NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    outcome TEXT NOT NULL,
    response TEXT,
    error TEXT
);

CREATE TABLE scoreboard_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    captured_at TEXT NOT NULL,
    game_round INTEGER,
    payload TEXT NOT NULL
);

CREATE INDEX scoreboard_snapshots_captured_at_idx ON scoreboard_snapshots(captured_at DESC);
