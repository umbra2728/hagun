use anyhow::Result;
use axum::{
    body::Body,
    http::{StatusCode, header},
    response::Response,
};
use futures::StreamExt;
use serde_json::{Map, Value, json};
use sqlx::{Column, Row, TypeInfo, ValueRef, sqlite::SqliteRow};

use crate::store::Store;

const TABLES: &[&str] = &[
    "runs",
    "runner_rounds",
    "flags",
    "flag_occurrences",
    "submission_attempts",
    "flag_retry_events",
    "runner_heartbeats",
    "scoreboard_snapshots",
    "service_round_observations",
    "forcad_metrics",
    "stolen_flag_events",
    "tulip_flows",
    "collection_gaps",
];

pub async fn export(store: Store) -> Result<Response> {
    let mut transaction = store.pool.begin().await?;
    let stream = async_stream::stream! {
        for table in TABLES {
            let sql = format!("SELECT * FROM {table}");
            let mut rows = sqlx::query(&sql).fetch(&mut *transaction);
            while let Some(row) = rows.next().await {
                match row {
                    Ok(row) => {
                        let line = json!({"table": table, "data": row_to_json(&row)}).to_string() + "\n";
                        yield Ok::<String, std::io::Error>(line);
                    }
                    Err(error) => {
                        yield Err(std::io::Error::other(error));
                        break;
                    }
                }
            }
        }
    };
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/x-ndjson")
        .body(Body::from_stream(stream))?)
}

fn row_to_json(row: &SqliteRow) -> Value {
    let mut output = Map::new();
    for column in row.columns() {
        let name = column.name();
        let type_name = row
            .try_get_raw(name)
            .map(|value| value.type_info().name().to_owned())
            .unwrap_or_else(|_| "NULL".to_owned());
        let value = match type_name.as_str() {
            "INTEGER" => row
                .try_get::<Option<i64>, _>(name)
                .map(Value::from)
                .unwrap_or(Value::Null),
            "REAL" => row
                .try_get::<Option<f64>, _>(name)
                .map(Value::from)
                .unwrap_or(Value::Null),
            "TEXT" => row
                .try_get::<Option<String>, _>(name)
                .map(Value::from)
                .unwrap_or(Value::Null),
            "BLOB" => row
                .try_get::<Option<Vec<u8>>, _>(name)
                .map(|value| value.map(|bytes| hex(bytes.as_slice())))
                .map(Value::from)
                .unwrap_or(Value::Null),
            _ => Value::Null,
        };
        output.insert(name.to_owned(), value);
    }
    Value::Object(output)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
