use std::{collections::BTreeMap, sync::Mutex};

use chrono::{DateTime, Utc};
use serde_json::{Value, json};

#[derive(Default)]
pub struct HealthTracker {
    components: Mutex<BTreeMap<String, ComponentHealth>>,
}

#[derive(Default)]
struct ComponentHealth {
    last_success: Option<DateTime<Utc>>,
    last_error_at: Option<DateTime<Utc>>,
    last_error: Option<String>,
}

impl HealthTracker {
    pub fn success(&self, component: &str) {
        let mut components = self.lock();
        let health = components.entry(component.to_owned()).or_default();
        health.last_success = Some(Utc::now());
        health.last_error = None;
        health.last_error_at = None;
    }

    pub fn error(&self, component: &str, error: &str) {
        let mut components = self.lock();
        let health = components.entry(component.to_owned()).or_default();
        health.last_error_at = Some(Utc::now());
        health.last_error = Some(error.to_owned());
    }

    pub fn snapshot(&self) -> Value {
        let now = Utc::now();
        let components = self.lock();
        let values = components
            .iter()
            .map(|(name, health)| {
                (
                    name.clone(),
                    json!({
                        "last_success": health.last_success,
                        "last_success_age_secs": health.last_success.map(|at| age(now, at)),
                        "last_error": health.last_error,
                        "last_error_at": health.last_error_at,
                        "last_error_age_secs": health.last_error_at.map(|at| age(now, at)),
                    }),
                )
            })
            .collect::<BTreeMap<_, _>>();
        json!(values)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, ComponentHealth>> {
        self.components
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }
}

fn age(now: DateTime<Utc>, at: DateTime<Utc>) -> i64 {
    (now - at).num_seconds().max(0)
}
