use base64::{Engine, engine::general_purpose::STANDARD};
use hagun_core::model::{
    FlagRecord, ListResponse, NumericDiff, RunRecord, ScoreboardDiff, ScoreboardSnapshot,
};
use hagun_core::stats::{
    AttackRecord, ExploitStats, OverviewStats, ServiceStats, StatsResponse, TargetStats,
};
use serde_json::Value;
use unicode_width::UnicodeWidthStr;

pub fn runs(response: ListResponse<RunRecord>) {
    println!("Runs: {}", response.total);
    let rows = response
        .items
        .into_iter()
        .map(|run| {
            vec![
                run.status.as_str().to_owned(),
                run.flag_count.to_string(),
                run.target_host,
                run.exploit,
                run.exploit_hash
                    .map(|hash| hash.chars().take(8).collect())
                    .unwrap_or_default(),
                run.id.to_string(),
                run.started_at.to_rfc3339(),
            ]
        })
        .collect();
    table(
        &[
            "STATUS", "FLAGS", "TARGET", "EXPLOIT", "HASH", "RUN", "STARTED",
        ],
        rows,
    );
}

pub fn run_details(run: &RunRecord) {
    println!("Run:        {}", run.id);
    println!("Status:     {}", run.status.as_str());
    println!("Exploit:    {}", run.exploit);
    println!("Hash:       {}", run.exploit_hash.as_deref().unwrap_or("-"));
    println!(
        "Target:     {} / {}",
        run.target_team.as_deref().unwrap_or("unknown"),
        run.target_host
    );
    println!("Service:    {}", run.service.as_deref().unwrap_or("-"));
    println!(
        "Exit code:  {}",
        run.exit_code
            .map_or_else(|| "-".to_owned(), |value| value.to_string())
    );
    println!("Flags:      {}", run.flag_count);
    println!("Started:    {}", run.started_at.to_rfc3339());
    println!(
        "Finished:   {}",
        run.finished_at
            .map_or_else(|| "-".to_owned(), |value| value.to_rfc3339())
    );
    println!("Command:    {}", run.command.join(" "));
    println!("\nShowing bounded log tails; full logs are on the runner.");
    println!("\n--- stdout ---\n{}", run.stdout_tail);
    println!("\n--- stderr ---\n{}", run.stderr_tail);
}

pub fn flags(response: ListResponse<FlagRecord>) {
    println!("Flags: {}", response.total);
    let rows = response
        .items
        .into_iter()
        .map(|flag| {
            vec![
                flag.status.as_str().to_owned(),
                flag.attempt_count.to_string(),
                flag.team.unwrap_or_else(|| "-".to_owned()),
                flag.exploit,
                flag.flag,
            ]
        })
        .collect();
    table(&["STATUS", "TRIES", "TEAM", "EXPLOIT", "FLAG"], rows);
}

pub fn flag_details(flag: &FlagRecord) {
    println!("Flag:       {}", flag.id);
    println!("Value:      {}", flag.flag);
    println!("Status:     {}", flag.status.as_str());
    println!("Exploit:    {}", flag.exploit);
    println!("Team:       {}", flag.team.as_deref().unwrap_or("-"));
    println!("Service:    {}", flag.service.as_deref().unwrap_or("-"));
    println!("Run:        {}", flag.run_id);
    println!("Attempts:   {}", flag.attempt_count);
    println!("Found:      {}", flag.found_at.to_rfc3339());
    println!("Expires:    {}", flag.expires_at.to_rfc3339());
    println!("Next try:   {}", flag.next_attempt_at.to_rfc3339());
    println!(
        "Submitted:  {}",
        flag.submitted_at
            .map(|value| value.to_rfc3339())
            .unwrap_or_else(|| "-".to_owned())
    );
    println!(
        "Verdict:    {}",
        flag.last_response
            .as_deref()
            .unwrap_or("no jury response yet")
    );
}

pub fn scoreboard_snapshots(response: ListResponse<ScoreboardSnapshot>) {
    println!("Snapshots: {}", response.total);
    let rows = response
        .items
        .into_iter()
        .map(|snapshot| {
            vec![
                snapshot.id.to_string(),
                snapshot
                    .game_round
                    .map_or_else(|| "-".to_owned(), |value| value.to_string()),
                snapshot.captured_at.to_rfc3339(),
                snapshot.payload.teams.len().to_string(),
            ]
        })
        .collect();
    table(&["ID", "ROUND", "CAPTURED", "TEAMS"], rows);
}

pub fn scoreboard(snapshot: &ScoreboardSnapshot) {
    println!(
        "Scoreboard: round {}, captured {}",
        snapshot
            .game_round
            .map_or_else(|| "-".to_owned(), |value| value.to_string()),
        snapshot.captured_at.to_rfc3339()
    );
    let mut teams = snapshot.payload.teams.iter().collect::<Vec<_>>();
    teams.sort_by(|(_, left), (_, right)| {
        right
            .total
            .unwrap_or(f64::NEG_INFINITY)
            .partial_cmp(&left.total.unwrap_or(f64::NEG_INFINITY))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    for (team_name, team) in teams {
        println!("\n{}  total={}", team_name, optional_number(team.total));
        for (service_name, service) in &team.services {
            println!(
                "  {}: attack={} defense={} sla={} checks={}/{} status={}",
                service_name,
                optional_number(service.attack),
                optional_number(service.defense),
                optional_number(service.sla),
                optional_number(service.metrics.get("checks_passed").copied()),
                optional_number(service.metrics.get("checks").copied()),
                optional_number(service.metrics.get("status").copied())
            );
        }
    }
}

pub fn scoreboard_diff(diff: &ScoreboardDiff) {
    println!(
        "Diff: snapshot {} → {}",
        diff.previous_snapshot_id, diff.current_snapshot_id
    );
    if diff.teams.is_empty() {
        println!("No changes");
        return;
    }
    for (team_name, team) in &diff.teams {
        println!("\n{team_name}");
        if let Some(total) = team.total {
            println!("  total: {}", numeric_diff(total));
        }
        for (service_name, service) in &team.services {
            println!("  {service_name}");
            for (name, value) in [
                ("attack", service.attack),
                ("defense", service.defense),
                ("sla", service.sla),
            ] {
                if let Some(value) = value {
                    println!("    {name}: {}", numeric_diff(value));
                }
            }
            for (name, value) in &service.metrics {
                println!("    {name}: {}", numeric_diff(*value));
            }
        }
    }
}

pub fn traffic_search(value: &Value) {
    let Some(flows) = value.as_array() else {
        println!("{value}");
        return;
    };
    println!("Flows: {}", flows.len());
    let rows = flows
        .iter()
        .map(|flow| {
            vec![
                flow["id"].as_str().unwrap_or("-").to_owned(),
                format!(
                    "{}:{}",
                    flow["ip_dst"].as_str().unwrap_or("-"),
                    flow["port_dst"].as_u64().unwrap_or_default()
                ),
                flow["time"].as_str().unwrap_or("-").to_owned(),
                flow["flags"].as_array().map_or(0, Vec::len).to_string(),
                flow["tags"]
                    .as_array()
                    .map(|tags| {
                        tags.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(",")
                    })
                    .unwrap_or_default(),
            ]
        })
        .collect();
    table(&["FLOW", "DESTINATION", "TIME", "FLAGS", "TAGS"], rows);
}

pub fn stats_overview(value: &OverviewStats) {
    stats_meta(&value.meta);
    println!(
        "Score: {} ({})",
        optional_number(value.score),
        value
            .score_delta
            .map(|delta| format!("{delta:+.2}"))
            .unwrap_or_else(|| "-".to_owned())
    );
    println!(
        "Runs: {} ({} errors), extracted: {}, unique: {}",
        value.runs, value.errors, value.extracted, value.unique
    );
    println!(
        "Flags: {} accepted new, {} already stolen, {} rejected, {} pending",
        value.accepted_new, value.already_stolen, value.rejected, value.pending
    );
    println!(
        "Points: {:.2} ({} known, {}/hour)",
        value.points,
        value.points_known,
        value
            .points_per_hour
            .map(|points| format!("{points:.2}"))
            .unwrap_or_else(|| "-".to_owned())
    );
    if let Some(exploit) = &value.top_exploit {
        println!(
            "Top exploit: {} ({:.2} points, {} paid)",
            exploit.exploit, exploit.points, exploit.accepted_new
        );
    }
    if let Some(service) = &value.worst_service {
        println!(
            "Worst service: {} / {} ({} SLA)",
            service.team,
            service.service,
            service
                .interval_sla_percent
                .or(service.sla_percent)
                .map(|sla| format!("{sla:.1}%"))
                .unwrap_or_else(|| "-".to_owned())
        );
    }
    if !value.recent_attacks.is_empty() {
        println!("Recent attacks:");
        for attack in &value.recent_attacks {
            println!(
                "  {} → {} / {}: {} points",
                attack
                    .attacker_name
                    .as_deref()
                    .unwrap_or(&attack.attacker_id),
                attack.victim_name.as_deref().unwrap_or(&attack.victim_id),
                attack.task_name.as_deref().unwrap_or(&attack.task_id),
                attack
                    .points
                    .map(|points| format!("{points:.2}"))
                    .unwrap_or_else(|| "-".to_owned())
            );
        }
    }
}

pub fn stats_exploits(response: StatsResponse<ExploitStats>) {
    stats_meta(&response.meta);
    let rows = response
        .items
        .into_iter()
        .map(|item| {
            vec![
                item.exploit,
                item.exploit_hash
                    .map(|hash| hash.chars().take(8).collect())
                    .unwrap_or_else(|| "-".to_owned()),
                item.runs.to_string(),
                item.errors.to_string(),
                item.timeouts.to_string(),
                item.extracted.to_string(),
                item.unique.to_string(),
                item.accepted_new.to_string(),
                item.already_stolen.to_string(),
                item.rejected.to_string(),
                percent(item.acceptance_rate),
                percent(item.duplicate_rate),
                format!("{:.2}", item.points),
                optional_number(item.points_per_run),
                optional_number(item.points_per_hour),
            ]
        })
        .collect();
    table(
        &[
            "EXPLOIT",
            "HASH",
            "RUNS",
            "ERR",
            "TMO",
            "EXTRACTED",
            "UNIQUE",
            "PAID",
            "STOLEN",
            "REJ",
            "ACCEPT%",
            "DUP%",
            "POINTS",
            "PTS/RUN",
            "PTS/HOUR",
        ],
        rows,
    );
}

pub fn stats_services(response: StatsResponse<ServiceStats>) {
    stats_meta(&response.meta);
    let rows = response
        .items
        .into_iter()
        .map(|item| {
            vec![
                format!("{}{}", if item.is_friendly { "*" } else { "" }, item.team),
                item.service,
                item.status_text,
                optional_number(item.sla_percent),
                optional_number(item.interval_sla_percent),
                optional_number(item.score_delta),
                optional_i64(item.stolen_delta),
                optional_i64(item.lost_delta),
                optional_number(item.estimated_next_flag_points),
                optional_number(item.points),
            ]
        })
        .collect();
    table(
        &[
            "TEAM",
            "SERVICE",
            "STATUS",
            "SLA NOW",
            "SLA WINDOW",
            "SCORE Δ",
            "STOLEN Δ",
            "LOST Δ",
            "EST NEXT",
            "POINTS",
        ],
        rows,
    );
}

pub fn stats_targets(response: StatsResponse<TargetStats>) {
    stats_meta(&response.meta);
    let rows = response
        .items
        .into_iter()
        .map(|item| {
            vec![
                item.team,
                item.service,
                item.status_text,
                optional_number(item.estimated_next_flag_points),
                optional_i64(item.lost_delta),
                item.my_paid
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "-".to_owned()),
                optional_number(item.my_points),
                item.last_run
                    .map(|time| time.to_rfc3339())
                    .unwrap_or_else(|| "never".to_owned()),
            ]
        })
        .collect();
    table(
        &[
            "TEAM",
            "SERVICE",
            "STATUS",
            "EST NEXT",
            "LOST Δ",
            "MY PAID",
            "MY POINTS",
            "LAST RUN",
        ],
        rows,
    );
}

pub fn stats_attacks(response: StatsResponse<AttackRecord>) {
    stats_meta(&response.meta);
    let rows = response
        .items
        .into_iter()
        .map(|item| {
            vec![
                item.received_at.to_rfc3339(),
                item.game_round
                    .map(|round| round.to_string())
                    .unwrap_or_else(|| "-".to_owned()),
                item.source,
                item.attacker_name.unwrap_or(item.attacker_id),
                item.victim_name.unwrap_or(item.victim_id),
                item.task_name.unwrap_or(item.task_id),
                optional_number(item.points),
                item.exploit.unwrap_or_else(|| "-".to_owned()),
            ]
        })
        .collect();
    table(
        &[
            "TIME", "ROUND", "SOURCE", "ATTACKER", "VICTIM", "SERVICE", "POINTS", "EXPLOIT",
        ],
        rows,
    );
}

fn stats_meta(meta: &hagun_core::stats::StatsMeta) {
    println!(
        "Rounds: {} → {} | revision {} | coverage: {}",
        meta.from_round,
        meta.to_round,
        meta.config_revision,
        meta.coverage
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
}

fn percent(value: Option<f64>) -> String {
    value
        .map(|value| format!("{:.1}%", value * 100.0))
        .unwrap_or_else(|| "-".to_owned())
}

fn optional_i64(value: Option<i64>) -> String {
    value
        .map(|value| value.to_string())
        .unwrap_or_else(|| "-".to_owned())
}

pub fn traffic_diff(
    before: &Value,
    after: &Value,
    stat: bool,
    max_bytes: Option<usize>,
    ignore_timestamps: bool,
) {
    let left = flow_text_limited(before, max_bytes, ignore_timestamps);
    let right = flow_text_limited(after, max_bytes, ignore_timestamps);
    let diff = similar::TextDiff::from_lines(&left, &right);
    if stat {
        let (inserted, deleted, equal) = diff_counts(&left, &right);
        println!("inserted={inserted} deleted={deleted} equal={equal}");
        return;
    }
    for change in diff.iter_all_changes() {
        match change.tag() {
            similar::ChangeTag::Delete => print!("- {}", change),
            similar::ChangeTag::Insert => print!("+ {}", change),
            similar::ChangeTag::Equal => print!("  {}", change),
        }
    }
}

fn diff_counts(left: &str, right: &str) -> (usize, usize, usize) {
    let diff = similar::TextDiff::from_lines(left, right);
    let mut inserted = 0;
    let mut deleted = 0;
    let mut equal = 0;
    for change in diff.iter_all_changes() {
        match change.tag() {
            similar::ChangeTag::Insert => inserted += 1,
            similar::ChangeTag::Delete => deleted += 1,
            similar::ChangeTag::Equal => equal += 1,
        }
    }
    (inserted, deleted, equal)
}

pub fn traffic_diff_json(
    before: &Value,
    after: &Value,
    stat: bool,
    max_bytes: Option<usize>,
    ignore_timestamps: bool,
) -> Value {
    let left = flow_text_limited(before, max_bytes, ignore_timestamps);
    let right = flow_text_limited(after, max_bytes, ignore_timestamps);
    let (inserted, deleted, equal) = diff_counts(&left, &right);
    if stat {
        return serde_json::json!({"before": before["id"], "after": after["id"], "stats": {"inserted": inserted, "deleted": deleted, "equal": equal}});
    }
    let diff = similar::TextDiff::from_lines(&left, &right);
    let changes = diff
        .iter_all_changes()
        .map(|change| {
            let tag = match change.tag() {
                similar::ChangeTag::Delete => "delete",
                similar::ChangeTag::Insert => "insert",
                similar::ChangeTag::Equal => "equal",
            };
            serde_json::json!({"tag": tag, "text": change.to_string()})
        })
        .collect::<Vec<_>>();
    serde_json::json!({"before": before["id"], "after": after["id"], "changes": changes, "stats": {"inserted": inserted, "deleted": deleted, "equal": equal}})
}

fn flow_text_limited(flow: &Value, max_bytes: Option<usize>, ignore_timestamps: bool) -> String {
    let mut text = flow_text(flow, ignore_timestamps);
    if let Some(max_bytes) = max_bytes {
        text = String::from_utf8_lossy(
            &text
                .into_bytes()
                .into_iter()
                .take(max_bytes)
                .collect::<Vec<_>>(),
        )
        .into_owned();
    }
    text
}

fn flow_text(flow: &Value, ignore_timestamps: bool) -> String {
    flow["items"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|item| {
            let direction = item["direction"].as_str().unwrap_or("?");
            let data = item["data"].as_str().unwrap_or_default();
            let decoded = STANDARD
                .decode(data)
                .unwrap_or_else(|_| data.as_bytes().to_vec());
            let decoded = String::from_utf8_lossy(&decoded);
            let text = if ignore_timestamps {
                decoded
                    .lines()
                    .filter(|line| !line.trim_start().to_ascii_lowercase().starts_with("date:"))
                    .collect::<Vec<_>>()
                    .join("\n")
            } else {
                decoded.into_owned()
            };
            format!("{}:{}\n{}", direction, item["kind"], text)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn traffic_flow(value: &Value) {
    println!("Flow: {}", value["id"].as_str().unwrap_or("unknown"));
    println!(
        "Source:      {}:{}",
        value["ip_src"].as_str().unwrap_or("-"),
        value["port_src"].as_u64().unwrap_or_default()
    );
    println!(
        "Destination: {}:{}",
        value["ip_dst"].as_str().unwrap_or("-"),
        value["port_dst"].as_u64().unwrap_or_default()
    );
    println!("Time:        {}", value["time"].as_str().unwrap_or("-"));
    println!("Tags:        {}", value["tags"]);
    println!(
        "Flags found: {}",
        value["flags"].as_array().map_or(0, Vec::len)
    );
    for (index, item) in value["items"].as_array().into_iter().flatten().enumerate() {
        let direction = match item["direction"].as_str().unwrap_or("?") {
            "c" => "client → server",
            "s" => "server → client",
            _ => "unknown",
        };
        let data = item["data"].as_str().unwrap_or_default();
        let decoded = STANDARD
            .decode(data)
            .unwrap_or_else(|_| data.as_bytes().to_vec());
        println!(
            "\n--- {} / {} / transaction #{} ---\n{}",
            direction,
            item["kind"].as_str().unwrap_or("raw"),
            index,
            String::from_utf8_lossy(&decoded)
        );
    }
}

pub fn teams(config: &hagun_core::config::RunnerConfigResponse) {
    println!("Friendly team: {}", config.game.friendly_team);
    let rows = config
        .teams
        .iter()
        .map(|(name, team)| {
            vec![
                name.clone(),
                team.host.clone(),
                if name == &config.game.friendly_team {
                    "yes".to_owned()
                } else {
                    String::new()
                },
            ]
        })
        .collect();
    table(&["TEAM", "HOST", "FRIENDLY"], rows);
    println!(
        "Services: {}",
        config
            .services
            .keys()
            .cloned()
            .collect::<Vec<_>>()
            .join(", ")
    );
}

pub fn status(value: &Value) {
    println!(
        "Server: {} | last round: {} | pending: {}",
        value["server"]["health"].as_str().unwrap_or("unreachable"),
        value["server"]["last_round"],
        value["server"]["pending"]
    );
    if let Some(errors) = value["server"]["errors"].as_object() {
        for (check, error) in errors {
            println!(
                "Server {check} error: {}",
                error.as_str().unwrap_or("unknown")
            );
        }
    }
    let runners = value["runners"].as_array().cloned().unwrap_or_default();
    if runners.is_empty() {
        println!("Runners: none found");
    }
    for entry in runners {
        let runner = &entry["runner"];
        println!(
            "Runner {}: {} pid={} spool={} flags + {} runs | {}",
            runner["name"].as_str().unwrap_or("unknown"),
            runner["status"].as_str().unwrap_or("unknown"),
            runner["pid"],
            entry["spool"]["flags_pending"],
            entry["spool"]["runs_pending"],
            runner["data_dir"].as_str().unwrap_or("-")
        );
    }
}

pub fn doctor(value: &Value) {
    println!(
        "Health:   {}",
        value["health"].as_str().unwrap_or("unknown")
    );
    println!(
        "Runner:   {} (pid {})",
        value["runner_status"].as_str().unwrap_or("unknown"),
        value["runner_pid"]
            .as_u64()
            .map(|pid| pid.to_string())
            .unwrap_or_else(|| "-".to_owned())
    );
    println!("Revision: {}", value["revision"]);
    println!(
        "Config:   {}",
        value["config_error"].as_str().unwrap_or("ok")
    );
    println!(
        "Friendly: {}",
        value["friendly_team"].as_str().unwrap_or("-")
    );
    println!("Teams:    {}", value["teams_count"]);
    println!(
        "ForcAD:   {}",
        value["forcad_health"].as_str().unwrap_or("unreachable")
    );
    println!(
        "Tulip:    {}",
        value["tulip_health"].as_str().unwrap_or("unreachable")
    );
    if let Some(pending) = value["spool_pending"].as_u64() {
        println!("Spool:    {pending} pending records");
    } else {
        println!(
            "Spool:    unknown ({})",
            value["spool_error"].as_str().unwrap_or("read failed")
        );
    }
    println!("Data dir: {}", value["data_dir"].as_str().unwrap_or("-"));
    println!("Flags:    {}", value["spool_path"].as_str().unwrap_or("-"));
    println!(
        "Runs:     {}",
        value["runs_spool_path"].as_str().unwrap_or("-")
    );
    if let Some(errors) = value["remote_errors"].as_object() {
        for (check, error) in errors {
            println!(
                "Remote {check}: {}",
                error.as_str().unwrap_or("unreachable")
            );
        }
    }
}

pub fn config_status(value: &Value) {
    let config = &value["config"];
    println!("Revision: {}", value["revision"]);
    println!("Error:    {}", value["error"].as_str().unwrap_or("-"));
    println!(
        "Driver:   {}",
        config["checksystem"]["driver"].as_str().unwrap_or("-")
    );
    println!(
        "Friendly: {}",
        config["game"]["friendly_team"].as_str().unwrap_or("-")
    );
    println!(
        "Teams:    {}",
        config["teams"].as_object().map_or(0, |teams| teams.len())
    );
    println!(
        "Services: {}",
        config["services"]
            .as_object()
            .map_or(0, |services| services.len())
    );
    let submit = config["checksystem"]["submit_url"].as_str().unwrap_or("-");
    let public_submit = config["checksystem"]["public_submit_url"]
        .as_str()
        .unwrap_or("not configured");
    println!("Submit (docker): {submit}");
    println!("Submit (public): {public_submit}");
    println!(
        "Tulip (public): {}",
        config["tulip"]["web_url"]
            .as_str()
            .unwrap_or("not configured")
    );
}

fn table(headers: &[&str], rows: Vec<Vec<String>>) {
    if rows.is_empty() {
        println!("No records");
    } else {
        print!("{}", render_table(headers, &rows));
    }
}

fn render_table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut widths = headers
        .iter()
        .map(|header| UnicodeWidthStr::width(*header))
        .collect::<Vec<_>>();
    for row in rows {
        for (index, cell) in row.iter().enumerate() {
            widths[index] = widths[index].max(UnicodeWidthStr::width(cell.as_str()));
        }
    }
    let headers = headers
        .iter()
        .map(|header| header.to_string())
        .collect::<Vec<_>>();
    let separator = widths
        .iter()
        .map(|width| "-".repeat(*width))
        .collect::<Vec<_>>();
    let mut output = render_row(&headers, &widths);
    output.push_str(&render_row(&separator, &widths));
    for row in rows {
        output.push_str(&render_row(row, &widths));
    }
    output
}

fn render_row(cells: &[String], widths: &[usize]) -> String {
    let line = cells
        .iter()
        .enumerate()
        .map(|(index, cell)| {
            let padding = widths[index].saturating_sub(UnicodeWidthStr::width(cell.as_str()));
            format!("{cell}{}", " ".repeat(padding))
        })
        .collect::<Vec<_>>()
        .join("  ");
    format!("{}\n", line.trim_end())
}

fn optional_number(value: Option<f64>) -> String {
    value.map_or_else(
        || "-".to_owned(),
        |number| {
            if number.fract().abs() < 0.0001 {
                format!("{number:.0}")
            } else {
                format!("{number:.2}")
            }
        },
    )
}

fn numeric_diff(value: NumericDiff) -> String {
    format!(
        "{} → {} ({:+.2})",
        value.previous, value.current, value.delta
    )
}
