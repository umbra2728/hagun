use std::collections::{BTreeMap, BTreeSet};

use crate::model::{
    NormalizedScoreboard, NumericDiff, ScoreboardDiff, ScoreboardSnapshot, ServiceDiff,
    ServiceScore, TeamDiff,
};

pub fn diff_snapshots(
    previous: &ScoreboardSnapshot,
    current: &ScoreboardSnapshot,
) -> ScoreboardDiff {
    ScoreboardDiff {
        previous_snapshot_id: previous.id,
        current_snapshot_id: current.id,
        previous_captured_at: previous.captured_at,
        current_captured_at: current.captured_at,
        teams: diff_teams(&previous.payload, &current.payload),
    }
}

fn diff_teams(
    previous: &NormalizedScoreboard,
    current: &NormalizedScoreboard,
) -> BTreeMap<String, TeamDiff> {
    let names = previous
        .teams
        .keys()
        .chain(current.teams.keys())
        .cloned()
        .collect::<BTreeSet<_>>();
    let mut result = BTreeMap::new();
    for name in names {
        let before = previous.teams.get(&name).cloned().unwrap_or_default();
        let after = current.teams.get(&name).cloned().unwrap_or_default();
        let services = before
            .services
            .keys()
            .chain(after.services.keys())
            .cloned()
            .collect::<BTreeSet<_>>();
        let mut service_diffs = BTreeMap::new();
        for service in services {
            let old = before.services.get(&service).cloned().unwrap_or_default();
            let new = after.services.get(&service).cloned().unwrap_or_default();
            let diff = diff_service(&old, &new);
            if diff != ServiceDiff::default() {
                service_diffs.insert(service, diff);
            }
        }
        let total = match (before.total, after.total) {
            (Some(old), Some(new)) => NumericDiff::new(old, new),
            (None, Some(new)) => NumericDiff::new(0.0, new),
            (Some(old), None) => NumericDiff::new(old, 0.0),
            (None, None) => None,
        };
        if total.is_some() || !service_diffs.is_empty() {
            result.insert(
                name,
                TeamDiff {
                    total,
                    services: service_diffs,
                },
            );
        }
    }
    result
}

fn diff_service(previous: &ServiceScore, current: &ServiceScore) -> ServiceDiff {
    let metrics = previous
        .metrics
        .keys()
        .chain(current.metrics.keys())
        .cloned()
        .collect::<BTreeSet<_>>();
    let mut metric_diffs = BTreeMap::new();
    for name in metrics {
        let old = previous.metrics.get(&name).copied();
        let new = current.metrics.get(&name).copied();
        let diff = match (old, new) {
            (Some(old), Some(new)) => NumericDiff::new(old, new),
            (None, Some(new)) => NumericDiff::new(0.0, new),
            (Some(old), None) => NumericDiff::new(old, 0.0),
            (None, None) => None,
        };
        if let Some(diff) = diff {
            metric_diffs.insert(name, diff);
        }
    }
    ServiceDiff {
        attack: diff_optional(previous.attack, current.attack),
        defense: diff_optional(previous.defense, current.defense),
        sla: diff_optional(previous.sla, current.sla),
        metrics: metric_diffs,
    }
}

fn diff_optional(previous: Option<f64>, current: Option<f64>) -> Option<NumericDiff> {
    match (previous, current) {
        (Some(old), Some(new)) => NumericDiff::new(old, new),
        (None, Some(new)) => NumericDiff::new(0.0, new),
        (Some(old), None) => NumericDiff::new(old, 0.0),
        (None, None) => None,
    }
}
