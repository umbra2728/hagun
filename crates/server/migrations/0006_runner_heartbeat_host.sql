ALTER TABLE runner_heartbeats ADD COLUMN host TEXT NOT NULL DEFAULT 'unknown';

CREATE INDEX runner_heartbeats_received_at_idx ON runner_heartbeats(received_at DESC);
CREATE INDEX runs_runner_round_stats_idx ON runs(game_round, runner_id, exploit);
CREATE INDEX submission_attempts_runner_round_stats_idx ON submission_attempts(game_round, flag_id);
