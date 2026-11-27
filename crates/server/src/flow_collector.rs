use std::collections::HashMap;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};

use crate::{store::Store, tulip::TulipClient};

pub async fn collect_window(
    store: &Store,
    client: &TulipClient,
    service: Option<&str>,
    port: Option<u16>,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    previous: &HashMap<String, String>,
) -> Result<HashMap<String, String>> {
    let flows = query_window(store, client, service, port, start, end, 0).await?;
    let mut current = HashMap::new();
    let mut changed = Vec::new();
    for flow in flows {
        let id = flow["id"].as_str().context("Tulip flow is missing id")?;
        let key = format!("{}:{id}", service.unwrap_or(""));
        let payload = serde_json::to_string(&flow)?;
        if previous.get(&key) == Some(&payload) {
            current.insert(key, payload);
            continue;
        }
        current.insert(key, payload);
        changed.push(flow);
    }
    store.upsert_tulip_flows(&changed, service).await?;
    Ok(current)
}

async fn query_window(
    store: &Store,
    client: &TulipClient,
    service: Option<&str>,
    port: Option<u16>,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    depth: usize,
) -> Result<Vec<Value>> {
    let mut query = json!({
        "time_from": start.to_rfc3339(),
        "time_to": end.to_rfc3339(),
    });
    if let Some(port) = port {
        query["port_dst"] = json!(port);
    }
    let response = client
        .search(query)
        .await
        .map_err(|error| anyhow::anyhow!(format!("{error:?}")))?;
    let flows = response
        .as_array()
        .context("Tulip query did not return an array")?
        .clone();
    if flows.len() < 1000 {
        return Ok(flows);
    }
    let duration = end - start;
    if depth >= 6 || duration.num_milliseconds() <= 1000 {
        let reason = "Tulip returned the 1000-row cap at maximum split depth";
        store
            .record_collection_gap(service.unwrap_or("all"), start, end, reason)
            .await?;
        bail!("{reason}");
    }
    let midpoint = start + Duration::milliseconds(duration.num_milliseconds() / 2);
    let mut left = Box::pin(query_window(
        store,
        client,
        service,
        port,
        start,
        midpoint,
        depth + 1,
    ))
    .await?;
    let right = Box::pin(query_window(
        store,
        client,
        service,
        port,
        midpoint,
        end,
        depth + 1,
    ))
    .await?;
    left.extend(right);
    Ok(left)
}
