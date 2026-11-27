CREATE TABLE runner_heartbeats (
    runner_id TEXT NOT NULL,
    exploit TEXT NOT NULL,
    exploit_hash TEXT,
    seen_at TEXT NOT NULL,
    current_runner_round_id BLOB,
    spool_pending INTEGER NOT NULL,
    received_at TEXT NOT NULL,
    PRIMARY KEY (runner_id, exploit)
);

CREATE INDEX runner_heartbeats_seen_at_idx ON runner_heartbeats(seen_at DESC);

CREATE TABLE flag_retry_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    flag_id BLOB NOT NULL REFERENCES flags(id),
    requested_at TEXT NOT NULL,
    previous_status TEXT NOT NULL,
    previous_expires_at TEXT NOT NULL,
    new_expires_at TEXT NOT NULL
);

CREATE INDEX flag_retry_events_flag_idx ON flag_retry_events(flag_id, requested_at DESC);

DELETE FROM collection_gaps
WHERE id NOT IN (
    SELECT MIN(id) FROM collection_gaps GROUP BY source, window_start, window_end, reason
);

CREATE UNIQUE INDEX collection_gaps_unique_idx
ON collection_gaps(source, window_start, window_end, reason);
