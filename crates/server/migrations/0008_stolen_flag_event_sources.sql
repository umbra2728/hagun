ALTER TABLE stolen_flag_events ADD COLUMN source TEXT NOT NULL DEFAULT 'forcad_live';

UPDATE stolen_flag_events SET source = 'forcad_live' WHERE source IS NULL OR source = '';

DELETE FROM stolen_flag_events
WHERE id NOT IN (
    SELECT MIN(id) FROM stolen_flag_events
    GROUP BY attacker_id, victim_id, task_id, game_round
);

CREATE UNIQUE INDEX stolen_flag_events_dedup_idx
ON stolen_flag_events(attacker_id, victim_id, task_id, game_round);
