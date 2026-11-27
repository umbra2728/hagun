use std::sync::{
    Arc,
    atomic::{AtomicI64, Ordering},
};

use anyhow::Result;
use async_trait::async_trait;

use hagun_core::model::{
    ChecksystemCollection, FlagRecord, MetricSample, NormalizedScoreboard, ServiceScore, TeamScore,
};

#[derive(Clone, Debug)]
pub enum SubmissionOutcome {
    Accepted(String),
    Rejected(String),
    Retry(String),
}

pub fn parse_flag_points(response: &str) -> Option<f64> {
    let value = response
        .split("Earned ")
        .nth(1)?
        .split(" flag points")
        .next()?;
    value.parse().ok()
}

pub fn verdict_metadata(outcome: &str, response: Option<&str>) -> (String, Option<f64>) {
    let response_text = response.unwrap_or_default();
    if response_text.contains("Flag already stolen") {
        return ("already_stolen".to_owned(), Some(0.0));
    }
    if outcome == "accepted" {
        return (
            "accepted_new".to_owned(),
            response.and_then(parse_flag_points),
        );
    }
    if outcome == "retry_wait" {
        return ("retry".to_owned(), None);
    }
    let kind = if response_text.contains("your own") {
        "rejected_own"
    } else if response_text.contains("too old") {
        "rejected_expired"
    } else if response_text.contains("invalid") {
        "rejected_invalid"
    } else if outcome == "rejected" {
        "rejected"
    } else {
        outcome
    };
    (kind.to_owned(), None)
}

#[async_trait]
pub trait Checksystem: Send + Sync {
    async fn submit(&self, flags: &[FlagRecord]) -> Result<Vec<SubmissionOutcome>>;
    async fn scoreboard(&self) -> Result<(Option<i64>, NormalizedScoreboard)>;
    async fn collection_stored(&self, _collection: &ChecksystemCollection) {}
    async fn collect_metrics(&self) -> Result<Vec<MetricSample>> {
        Ok(Vec::new())
    }
    async fn collect(&self) -> Result<ChecksystemCollection> {
        let (game_round, scoreboard) = self.scoreboard().await?;
        Ok(ChecksystemCollection {
            game_round,
            scoreboard,
            ..Default::default()
        })
    }
}

pub struct MockChecksystem {
    round: AtomicI64,
    accepted: AtomicI64,
}

impl MockChecksystem {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            round: AtomicI64::new(0),
            accepted: AtomicI64::new(0),
        })
    }
}

#[async_trait]
impl Checksystem for MockChecksystem {
    async fn submit(&self, flags: &[FlagRecord]) -> Result<Vec<SubmissionOutcome>> {
        let mut outcomes = Vec::with_capacity(flags.len());
        for flag in flags {
            if flag.flag.contains("TEMP") {
                outcomes.push(SubmissionOutcome::Retry(
                    "mock temporary failure".to_owned(),
                ));
            } else if flag.flag.contains("REJECT") {
                outcomes.push(SubmissionOutcome::Rejected("mock rejected flag".to_owned()));
            } else {
                self.accepted.fetch_add(1, Ordering::Relaxed);
                outcomes.push(SubmissionOutcome::Accepted("mock accepted flag".to_owned()));
            }
        }
        Ok(outcomes)
    }

    async fn scoreboard(&self) -> Result<(Option<i64>, NormalizedScoreboard)> {
        let round = self.round.fetch_add(1, Ordering::Relaxed) + 1;
        let accepted = self.accepted.load(Ordering::Relaxed) as f64;
        let mut scoreboard = NormalizedScoreboard::default();
        scoreboard.teams.insert(
            "home".to_owned(),
            TeamScore {
                total: Some(accepted),
                services: std::collections::BTreeMap::from([(
                    "mock".to_owned(),
                    ServiceScore {
                        attack: Some(accepted),
                        defense: Some(0.0),
                        sla: Some(100.0),
                        metrics: Default::default(),
                    },
                )]),
                metrics: Default::default(),
            },
        );
        Ok((Some(round), scoreboard))
    }
}
