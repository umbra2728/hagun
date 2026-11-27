ALTER TABLE runs ADD COLUMN received_at TEXT;

UPDATE runs SET received_at = started_at WHERE received_at IS NULL;

CREATE INDEX runs_reaper_idx ON runs(status, received_at);
