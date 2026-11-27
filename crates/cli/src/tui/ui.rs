use hagun_core::stats::ExploitStats;
use ratatui::{
    Frame,
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    text::{Line, Span, Text},
    widgets::{
        Block, BorderType, Borders, Cell, Clear, Padding, Paragraph, Row, Sparkline, Table, Wrap,
    },
};

use super::{
    app::{App, View},
    data::{Liveness, RunnerRow},
    theme::Theme,
};

pub fn draw(frame: &mut Frame, app: &App, theme: &Theme) {
    let area = frame.area();
    let header_height = if area.height >= 8 { 2 } else { 1 };
    let kpi_height = if area.width >= 100 && area.height >= 18 {
        4
    } else if area.width >= 80 && area.height >= 14 {
        1
    } else {
        0
    };
    let footer_height = if area.height >= 8 { 1 } else { 0 };
    let status_height = if area.height >= 10 { 1 } else { 0 };
    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(header_height),
            Constraint::Length(kpi_height),
            Constraint::Min(1),
            Constraint::Length(footer_height),
            Constraint::Length(status_height),
        ])
        .split(area);
    draw_header(frame, layout[0], app, theme);
    if kpi_height == 4 {
        draw_kpi_cards(frame, layout[1], app, theme);
    } else if kpi_height == 1 {
        draw_kpi_strip(frame, layout[1], app, theme);
    }
    match app.view {
        View::Farm => draw_farm(frame, layout[2], app, theme),
        View::Exploits => draw_exploits(frame, layout[2], app, theme),
        View::Tulip => draw_tulip(frame, layout[2], app, theme),
        View::Scoreboard => draw_scoreboard(frame, layout[2], app, theme),
        View::Logs => draw_logs(frame, layout[2], app, theme),
        View::Help => draw_help(frame, layout[2], app, theme),
    }
    if footer_height > 0 {
        draw_footer(frame, layout[3], app, theme);
    }
    if status_height > 0 {
        draw_status(frame, layout[4], app, theme);
    }
    if app.confirm_stop {
        draw_confirmation(frame, area, app, theme);
    }
}

fn panel(title: impl Into<String>, theme: &Theme) -> Block<'_> {
    Block::default()
        .title(Span::styled(format!(" {} ", title.into()), theme.blue()))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(theme.panel_border())
        .padding(Padding::new(1, 1, 0, 0))
        .style(theme.base())
}

fn draw_header(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let round = app
        .overview
        .as_ref()
        .and_then(|overview| overview.meta.latest_game_round)
        .or_else(|| app.overview.as_ref().map(|overview| overview.meta.to_round));
    let (icon, connection) = app.connection_badge();
    let title = match app.view {
        View::Farm => "Farm",
        View::Exploits => "Exploits",
        View::Tulip => "Tulip",
        View::Scoreboard => "Scoreboard",
        View::Logs => "Logs",
        View::Help => "Help",
    };
    let line = Line::from(vec![
        Span::styled("HAGUN", theme.header()),
        Span::styled(format!("  /  {title}"), theme.value(theme.blue())),
        Span::styled(
            format!(
                "    round {}",
                round.map_or_else(|| "-".to_owned(), |value| value.to_string())
            ),
            theme.muted(),
        ),
    ]);
    frame.render_widget(Paragraph::new(line), area);
    let badge = Line::from(vec![
        Span::styled(format!("{icon} {connection}"), theme.base()),
        Span::styled(
            app.last_remote_update
                .map(|updated| format!("  {}s", updated.elapsed().as_secs()))
                .unwrap_or_default(),
            theme.muted(),
        ),
    ]);
    frame.render_widget(Paragraph::new(badge).alignment(Alignment::Right), area);
    if area.height > 1 {
        let subtitle = if app.local_loading || app.remote_loading {
            "↻ refreshing snapshots"
        } else {
            "Game pulse · mission control"
        };
        frame.render_widget(
            Paragraph::new(Span::styled(subtitle, theme.muted()))
                .alignment(Alignment::Left)
                .scroll((1, 0)),
            Rect {
                y: area.y + 1,
                height: 1,
                ..area
            },
        );
    }
}

fn draw_kpi_cards(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let cards = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Ratio(1, 4),
            Constraint::Ratio(1, 4),
            Constraint::Ratio(1, 4),
            Constraint::Ratio(1, 4),
        ])
        .spacing(1)
        .split(area);
    let acceptance = app.overview.as_ref().map(|overview| {
        if overview.unique > 0 {
            format!(
                "{:.0}%",
                overview.accepted_new as f64 * 100.0 / overview.unique as f64
            )
        } else {
            "-".to_owned()
        }
    });
    let values = [
        (
            "Flags",
            "◆",
            app.overview
                .as_ref()
                .map(|overview| overview.extracted.to_string())
                .unwrap_or_else(|| "-".to_owned()),
            app.overview
                .as_ref()
                .map(|overview| format!("{} unique", overview.unique))
                .unwrap_or_else(|| "awaiting snapshot".to_owned()),
            theme.blue(),
        ),
        (
            "Accepted",
            "✓",
            acceptance.unwrap_or_else(|| "-".to_owned()),
            app.overview
                .as_ref()
                .map(|overview| format!("{} accepted new", overview.accepted_new))
                .unwrap_or_else(|| "awaiting snapshot".to_owned()),
            theme.accepted(),
        ),
        (
            "Points",
            "↗",
            app.overview
                .as_ref()
                .map(|overview| format!("{:.1}", overview.points))
                .unwrap_or_else(|| "-".to_owned()),
            app.overview
                .as_ref()
                .and_then(|overview| overview.points_per_hour)
                .map(|value| format!("+{value:.1} / hour"))
                .unwrap_or_else(|| "rate unavailable".to_owned()),
            theme.accent(),
        ),
        (
            "Pending",
            "!",
            app.overview
                .as_ref()
                .map(|overview| overview.pending.to_string())
                .unwrap_or_else(|| "-".to_owned()),
            app.overview
                .as_ref()
                .map(|overview| format!("{} errors", overview.errors))
                .unwrap_or_else(|| "awaiting snapshot".to_owned()),
            theme.pending(),
        ),
    ];
    for (index, (label, icon, value, detail, style)) in cards.iter().zip(values) {
        let lines = vec![
            Line::from(vec![
                Span::styled(format!("{icon} "), style),
                Span::styled(value, theme.value(style)),
            ]),
            Line::from(Span::styled(detail, theme.muted())),
        ];
        frame.render_widget(Paragraph::new(lines).block(panel(label, theme)), *index);
    }
}

fn draw_kpi_strip(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let content = if let Some(overview) = &app.overview {
        format!(
            "◆ {}   ✓ {}   ↗ {:.1}   ! {} pending",
            overview.extracted, overview.accepted_new, overview.points, overview.pending
        )
    } else {
        "◆ -   ✓ -   ↗ -   ! -".to_owned()
    };
    frame.render_widget(Paragraph::new(Span::styled(content, theme.muted())), area);
}

fn draw_farm(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let detail_height = if area.width >= 100 && area.height >= 14 {
        6
    } else {
        0
    };
    let remaining_height = area
        .height
        .saturating_sub(detail_height + u16::from(detail_height > 0));
    let events_height = if remaining_height >= 18 {
        7
    } else if remaining_height >= 15 {
        5
    } else {
        0
    };
    let mut constraints = vec![Constraint::Min(6)];
    if detail_height > 0 {
        constraints.push(Constraint::Length(detail_height));
    }
    if events_height > 0 {
        constraints.push(Constraint::Length(events_height));
    }
    let sections = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .spacing(1)
        .split(area);
    draw_runner_table(frame, sections[0], app, theme);
    let mut index = 1;
    if detail_height > 0 {
        draw_runner_detail(frame, sections[index], app, theme);
        index += 1;
    }
    if events_height > 0 {
        draw_farm_events(frame, sections[index], app, theme);
    }
}

fn draw_runner_table(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let rows = app.filtered_rows();
    let title = if app.filter.is_empty() {
        format!("Active runners · {}", rows.len())
    } else {
        format!("Active runners · {} · /{}", rows.len(), app.filter)
    };
    let block = panel(title, theme);
    if rows.is_empty() {
        let lines = vec![
            Line::from(Span::styled(
                "No runners in the current snapshot",
                theme.value(theme.blue()),
            )),
            Line::from(""),
            Line::from(Span::styled("Start a local runner:", theme.muted())),
            Line::from(Span::styled(
                "hagun run --detach -- uv run ./exploit.py",
                theme.value(theme.teal()),
            )),
        ];
        frame.render_widget(Paragraph::new(lines).block(block), area);
        return;
    }
    let compact = area.width < 80;
    let header = if compact {
        vec!["Agent", "Exploit", "Flags", "Acc", "State"]
    } else {
        vec![
            "Agent", "Exploit", "Tgt", "Flags", "Acc", "Err", "Round", "State",
        ]
    };
    let widths = if compact {
        vec![
            Constraint::Length(18),
            Constraint::Min(10),
            Constraint::Length(6),
            Constraint::Length(6),
            Constraint::Length(9),
        ]
    } else {
        vec![
            Constraint::Length(19),
            Constraint::Min(12),
            Constraint::Length(4),
            Constraint::Length(6),
            Constraint::Length(6),
            Constraint::Length(4),
            Constraint::Length(6),
            Constraint::Length(10),
        ]
    };
    let (start, end) = visible_window(rows.len(), app.farm_selection, table_window_rows(area));
    let table_rows = rows[start..end].iter().enumerate().map(|(offset, runner)| {
        let index = start + offset;
        let selected = index == app.farm_selection;
        let row_style = if selected {
            theme.selection()
        } else {
            theme.base()
        };
        let mut cells = vec![
            Cell::from(runner.agent.clone()),
            Cell::from(runner.exploit.clone()),
        ];
        if !compact {
            cells.push(Cell::from(number(runner.targets)));
        }
        cells.push(Cell::from(number(runner.flags)));
        cells.push(Cell::from(number(runner.accepted)).style(theme.accepted()));
        if !compact {
            cells.push(Cell::from(number(runner.errors)).style(
                if runner.errors.unwrap_or(0) > 0 {
                    theme.error()
                } else {
                    theme.muted()
                },
            ));
            cells.push(Cell::from(optional(runner.current_round)));
        }
        cells.push(state_cell(runner, theme));
        Row::new(cells).style(row_style)
    });
    frame.render_widget(
        Table::new(table_rows, widths)
            .header(Row::new(header).style(theme.muted()))
            .block(block)
            .column_spacing(1),
        area,
    );
}

fn state_cell(runner: &RunnerRow, theme: &Theme) -> Cell<'static> {
    let icon = match runner.liveness {
        Liveness::Live => "●",
        Liveness::Stale => "!",
        Liveness::Offline => "×",
    };
    Cell::from(format!("{icon} {}", runner.state)).style(theme.state(runner.liveness))
}

fn draw_runner_detail(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let sections = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .spacing(1)
        .split(area);
    let Some(runner) = app.selected_row() else {
        frame.render_widget(
            Paragraph::new("No runner selected").block(panel("Runner detail", theme)),
            sections[0],
        );
        frame.render_widget(
            Paragraph::new("no samples yet").block(panel("Accepted / round", theme)),
            sections[1],
        );
        return;
    };
    let acceptance = runner
        .acceptance()
        .map(|value| format!("{:.0}% accepted", value * 100.0))
        .unwrap_or_else(|| "acceptance -".to_owned());
    let lines = vec![
        Line::from(vec![
            Span::styled(&runner.exploit, theme.value(theme.blue())),
            Span::styled(
                format!(
                    "  v{}  ",
                    runner
                        .exploit_hash
                        .as_deref()
                        .map(|hash| hash.chars().take(8).collect::<String>())
                        .unwrap_or_else(|| "-".to_owned())
                ),
                theme.muted(),
            ),
            Span::styled(format!("● {}", runner.state), theme.state(runner.liveness)),
        ]),
        Line::from(Span::styled(
            format!(
                "{} targets · {} · spool {}",
                number(runner.targets),
                acceptance,
                runner.spool_pending
            ),
            theme.base(),
        )),
        Line::from(Span::styled(
            format!(
                "{} runs · {} pts · last {}",
                number(runner.runs),
                runner
                    .points
                    .map(|value| format!("{value:.2}"))
                    .unwrap_or_else(|| "-".to_owned()),
                runner
                    .last_run
                    .map(|value| value.format("%m-%d %H:%M").to_string())
                    .unwrap_or_else(|| "-".to_owned())
            ),
            theme.muted(),
        )),
        Line::from(Span::styled(
            format!(
                "heartbeat {}",
                runner
                    .received_at
                    .map(|value| value.to_rfc3339())
                    .unwrap_or_else(|| "-".to_owned())
            ),
            theme.muted(),
        )),
    ];
    frame.render_widget(
        Paragraph::new(lines)
            .block(panel("Runner detail", theme))
            .wrap(Wrap { trim: true }),
        sections[0],
    );
    if runner.samples.is_empty() {
        frame.render_widget(
            Paragraph::new("no samples yet")
                .style(theme.muted())
                .block(panel("Accepted / round", theme)),
            sections[1],
        );
    } else {
        let values = runner
            .samples
            .iter()
            .map(|sample| sample.accepted.max(0) as u64)
            .collect::<Vec<_>>();
        let last = values.last().copied().unwrap_or(0);
        let max = values.iter().copied().max().unwrap_or(1).max(1);
        frame.render_widget(
            Sparkline::default()
                .block(panel(format!("Accepted / round · last {last}"), theme))
                .data(&values)
                .max(max)
                .style(theme.accepted()),
            sections[1],
        );
    }
}

fn draw_farm_events(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let mut lines = Vec::new();
    if let Some(runner) = app.selected_row() {
        lines.extend(runner.samples.iter().rev().take(3).map(|sample| {
            Line::from(vec![
                Span::styled(
                    format!(
                        "r{} ",
                        sample
                            .game_round
                            .map_or_else(|| "-".to_owned(), |round| round.to_string())
                    ),
                    theme.muted(),
                ),
                Span::styled(format!("{} ", runner.exploit), theme.blue()),
                Span::styled(format!("+{} flags", sample.flags), theme.base()),
                Span::styled(
                    format!(
                        "  ✓ {}  ↗ {:.2}  × {}",
                        sample.accepted, sample.points, sample.errors
                    ),
                    if sample.errors > 0 {
                        theme.error()
                    } else {
                        theme.accepted()
                    },
                ),
            ])
        }));
    }
    lines.extend(app.events().iter().take(2).map(|event| {
        Line::from(vec![
            Span::styled(
                format!("r{} {} ", optional(event.round), event.direction),
                if event.direction == "IN" {
                    theme.error()
                } else {
                    theme.accepted()
                },
            ),
            Span::styled(
                format!(
                    "{} → {} / {} / {}",
                    event.attacker,
                    event.victim,
                    event.service,
                    event.exploit.as_deref().unwrap_or("-")
                ),
                theme.base(),
            ),
            Span::styled(
                format!(
                    "  {}",
                    event
                        .points
                        .map(|value| format!("{value:+.2}"))
                        .unwrap_or_else(|| "-".to_owned())
                ),
                theme.muted(),
            ),
        ])
    }));
    if lines.is_empty() {
        lines.push(Line::from(Span::styled("No recent events", theme.muted())));
    }
    frame.render_widget(
        Paragraph::new(lines).block(panel("Game pulse", theme)),
        area,
    );
}

fn draw_exploits(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let filtered = app.filtered_exploits();
    let block = panel(format!("Exploit analytics · {}", filtered.len()), theme);
    if filtered.is_empty() {
        frame.render_widget(
            Paragraph::new("No exploit statistics in the current snapshot")
                .style(theme.muted())
                .block(block),
            area,
        );
        return;
    }
    let compact = area.width < 80;
    let header = if compact {
        vec!["Exploit", "Runs", "Acc", "Accept", "Points"]
    } else {
        vec![
            "Exploit", "Version", "Runs", "Flags", "Acc", "Dup", "Err", "Accept", "Points",
            "Pts/run",
        ]
    };
    let widths = if compact {
        vec![
            Constraint::Min(14),
            Constraint::Length(5),
            Constraint::Length(6),
            Constraint::Length(8),
            Constraint::Length(9),
        ]
    } else {
        vec![
            Constraint::Min(12),
            Constraint::Length(8),
            Constraint::Length(5),
            Constraint::Length(6),
            Constraint::Length(6),
            Constraint::Length(5),
            Constraint::Length(4),
            Constraint::Length(8),
            Constraint::Length(9),
            Constraint::Length(8),
        ]
    };
    let (start, end) = visible_window(
        filtered.len(),
        app.exploit_selection,
        table_window_rows(area),
    );
    let rows = filtered[start..end]
        .iter()
        .enumerate()
        .map(|(offset, item)| {
            let index = start + offset;
            let selected = index == app.exploit_selection;
            let values = exploit_cells(item, compact);
            Row::new(values).style(if selected {
                theme.selection()
            } else {
                theme.base()
            })
        });
    frame.render_widget(
        Table::new(rows, widths)
            .header(Row::new(header).style(theme.muted()))
            .block(block)
            .column_spacing(1),
        area,
    );
}

fn exploit_cells(item: &ExploitStats, compact: bool) -> Vec<Cell<'static>> {
    let acceptance = item
        .acceptance_rate
        .map(|value| format!("{:.1}%", value * 100.0))
        .unwrap_or_else(|| "-".to_owned());
    let points = format!("{:.2}", item.points);
    if compact {
        vec![
            Cell::from(item.exploit.clone()),
            Cell::from(item.runs.to_string()),
            Cell::from(item.accepted_new.to_string()),
            Cell::from(acceptance),
            Cell::from(points),
        ]
    } else {
        vec![
            Cell::from(item.exploit.clone()),
            Cell::from(
                item.exploit_hash
                    .as_deref()
                    .map(|hash| hash.chars().take(8).collect::<String>())
                    .unwrap_or_else(|| "-".to_owned()),
            ),
            Cell::from(item.runs.to_string()),
            Cell::from(item.extracted.to_string()),
            Cell::from(item.accepted_new.to_string()),
            Cell::from(item.duplicates.to_string()),
            Cell::from(item.errors.to_string()),
            Cell::from(acceptance),
            Cell::from(points),
            Cell::from(
                item.points_per_run
                    .map(|value| format!("{value:.2}"))
                    .unwrap_or_else(|| "-".to_owned()),
            ),
        ]
    }
}

fn draw_tulip(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let title = if app.filter.is_empty() {
        "Tulip · last 15m".to_owned()
    } else {
        format!("Tulip · /{}", app.filter)
    };
    let block = panel(title, theme);
    if app.tulip_unavailable {
        frame.render_widget(
            Paragraph::new(vec![
                Line::from(Span::styled(
                    "Tulip is not configured on this server",
                    theme.value(theme.blue()),
                )),
                Line::from(Span::styled(
                    "Runners and scoreboard data remain available",
                    theme.muted(),
                )),
            ])
            .block(block),
            area,
        );
        return;
    }
    let Some(flows) = &app.tulip else {
        frame.render_widget(
            Paragraph::new("Loading Tulip flows…")
                .style(theme.muted())
                .block(block),
            area,
        );
        return;
    };
    if flows.is_empty() {
        frame.render_widget(
            Paragraph::new(vec![
                Line::from("No flows matched the current search"),
                Line::from(Span::styled(
                    "/ regex=UNION service=web since=30m",
                    theme.muted(),
                )),
            ])
            .block(block),
            area,
        );
        return;
    }
    let compact = area.width < 80;
    let header = if compact {
        vec!["Time", "Destination", "Flags", "Pkts", "*"]
    } else {
        vec![
            "Time",
            "Source → destination",
            "Service",
            "In/out",
            "Packets",
            "*",
        ]
    };
    let widths = if compact {
        vec![
            Constraint::Length(9),
            Constraint::Min(18),
            Constraint::Length(8),
            Constraint::Length(6),
            Constraint::Length(3),
        ]
    } else {
        vec![
            Constraint::Length(9),
            Constraint::Min(28),
            Constraint::Length(14),
            Constraint::Length(9),
            Constraint::Length(8),
            Constraint::Length(3),
        ]
    };
    let (start, end) = visible_window(flows.len(), app.tulip_selection, table_window_rows(area));
    let rows = flows[start..end].iter().enumerate().map(|(offset, flow)| {
        let index = start + offset;
        let time = flow.time.chars().take(12).collect::<String>();
        let flags = format!(
            "{}/{}",
            flow.flags_in
                .map_or_else(|| "-".to_owned(), |value| value.to_string()),
            flow.flags_out
                .map_or_else(|| "-".to_owned(), |value| value.to_string())
        );
        let star = Cell::from(if flow.starred { "*" } else { "-" }).style(if flow.starred {
            theme.value(theme.accent())
        } else {
            theme.muted()
        });
        let cells = if compact {
            vec![
                Cell::from(time),
                Cell::from(flow.destination.clone()),
                Cell::from(flags),
                Cell::from(flow.packets.to_string()),
                star,
            ]
        } else {
            vec![
                Cell::from(time),
                Cell::from(format!("{} → {}", flow.source, flow.destination)),
                Cell::from(flow.service.clone().unwrap_or_else(|| "-".to_owned())),
                Cell::from(flags),
                Cell::from(flow.packets.to_string()),
                star,
            ]
        };
        Row::new(cells).style(if index == app.tulip_selection {
            theme.selection()
        } else {
            theme.base()
        })
    });
    frame.render_widget(
        Table::new(rows, widths)
            .header(Row::new(header).style(theme.muted()))
            .block(block)
            .column_spacing(1),
        area,
    );
}

fn draw_scoreboard(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let friendly = app
        .services
        .as_ref()
        .and_then(|response| response.items.iter().find(|service| service.is_friendly));
    let friendly_team = friendly.map(|service| service.team.as_str());
    let total = friendly_team.and_then(|team| {
        app.scoreboard
            .as_ref()
            .and_then(|snapshot| snapshot.payload.teams.get(team))
            .and_then(|team| team.total)
    });
    let delta = friendly_team.and_then(|team| {
        app.scoreboard_diff
            .as_ref()
            .and_then(|diff| diff.teams.get(team))
            .and_then(|team| team.total)
            .map(|diff| diff.delta)
    });
    let team_metrics = friendly_team.and_then(|team| {
        app.scoreboard
            .as_ref()
            .and_then(|snapshot| snapshot.payload.teams.get(team))
            .map(|team| &team.metrics)
    });
    let has_score_breakdown = team_metrics.is_some_and(|metrics| {
        ["attack", "defense", "sla"]
            .iter()
            .any(|name| metrics.contains_key(*name))
    });
    let round = app
        .scoreboard
        .as_ref()
        .and_then(|snapshot| snapshot.game_round);
    let mut summary = vec![Line::from(vec![
        Span::styled("Friendly total  ", theme.muted()),
        Span::styled(
            total.map_or_else(|| "-".to_owned(), |value| format!("{value:.2}")),
            theme.value(theme.blue()),
        ),
        Span::styled("   Δ ", theme.muted()),
        Span::styled(
            delta.map_or_else(|| "-".to_owned(), |value| format!("{value:+.2}")),
            theme.accepted(),
        ),
    ])];
    if let Some(metrics) = team_metrics.filter(|_| has_score_breakdown) {
        summary.push(Line::from(vec![
            Span::styled("Attack ", theme.muted()),
            Span::styled(
                metrics
                    .get("attack")
                    .map_or_else(|| "-".to_owned(), |value| format!("{value:.2}")),
                theme.value(theme.blue()),
            ),
            Span::styled("   Defense ", theme.muted()),
            Span::styled(
                metrics
                    .get("defense")
                    .map_or_else(|| "-".to_owned(), |value| format!("{value:.2}")),
                theme.value(theme.blue()),
            ),
            Span::styled("   SLA ", theme.muted()),
            Span::styled(
                metrics
                    .get("sla")
                    .map_or_else(|| "-".to_owned(), |value| format!("{value:.2}")),
                theme.value(theme.blue()),
            ),
        ]));
    }
    summary.push(Line::from(Span::styled(
        format!(
            "round {} · {} teams · score and target deltas from the latest snapshots",
            round.map_or_else(|| "-".to_owned(), |value| value.to_string()),
            app.scoreboard
                .as_ref()
                .map_or(0, |snapshot| snapshot.payload.teams.len())
        ),
        theme.muted(),
    )));
    let sections = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(if has_score_breakdown { 5 } else { 4 }),
            Constraint::Min(5),
        ])
        .spacing(1)
        .split(area);
    frame.render_widget(
        Paragraph::new(summary).block(panel("Friendly scoreboard", theme)),
        sections[0],
    );
    if area.width >= 100 {
        let tables = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
            .spacing(1)
            .split(sections[1]);
        draw_service_table(frame, tables[0], app, theme);
        draw_target_table(frame, tables[1], app, theme);
    } else {
        let tables = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
            .spacing(1)
            .split(sections[1]);
        draw_service_table(frame, tables[0], app, theme);
        draw_target_table(frame, tables[1], app, theme);
    }
}

fn draw_service_table(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let services = app.filtered_services();
    let block = panel(format!("Services · {}", services.len()), theme);
    if services.is_empty() {
        frame.render_widget(
            Paragraph::new(if app.services.is_some() {
                "No services match the current filter"
            } else {
                "Loading service status…"
            })
            .style(theme.muted())
            .block(block),
            area,
        );
        return;
    }
    let compact = area.width < 80;
    let header = if compact {
        vec!["Team/service", "State", "SLA", "Score", "Stolen/lost"]
    } else {
        vec![
            "Team/service",
            "State",
            "SLA",
            "Attack",
            "Defense",
            "Score Δ",
            "Stolen",
            "Lost",
        ]
    };
    let widths = if compact {
        vec![
            Constraint::Min(18),
            Constraint::Length(8),
            Constraint::Length(7),
            Constraint::Length(8),
            Constraint::Length(12),
        ]
    } else {
        vec![
            Constraint::Min(18),
            Constraint::Length(8),
            Constraint::Length(7),
            Constraint::Length(8),
            Constraint::Length(8),
            Constraint::Length(8),
            Constraint::Length(7),
            Constraint::Length(7),
        ]
    };
    let rows = services.iter().map(|service| {
        let scoreboard_service = app.scoreboard.as_ref().and_then(|snapshot| {
            snapshot
                .payload
                .teams
                .get(&service.team)
                .and_then(|team| team.services.get(&service.service))
        });
        let name = format!(
            "{}{} / {}",
            if service.is_friendly { "* " } else { "" },
            service.team,
            service.service
        );
        let state = Cell::from(service.status_text.clone()).style(if service.status_text == "UP" {
            theme.accepted()
        } else {
            theme.error()
        });
        let sla = service
            .interval_sla_percent
            .or(service.sla_percent)
            .map(|value| format!("{value:.0}%"))
            .unwrap_or_else(|| "-".to_owned());
        let cells = if compact {
            vec![
                Cell::from(name),
                state,
                Cell::from(sla),
                Cell::from(
                    service
                        .score_delta
                        .map(|value| format!("{value:+.1}"))
                        .unwrap_or_else(|| "-".to_owned()),
                ),
                Cell::from(format!(
                    "{}/{}",
                    optional(service.stolen_delta),
                    optional(service.lost_delta)
                )),
            ]
        } else {
            vec![
                Cell::from(name),
                state,
                Cell::from(sla),
                Cell::from(
                    scoreboard_service
                        .and_then(|item| item.attack)
                        .map(|value| format!("{value:.1}"))
                        .unwrap_or_else(|| "-".to_owned()),
                ),
                Cell::from(
                    scoreboard_service
                        .and_then(|item| item.defense)
                        .map(|value| format!("{value:.1}"))
                        .unwrap_or_else(|| "-".to_owned()),
                ),
                Cell::from(
                    service
                        .score_delta
                        .map(|value| format!("{value:+.1}"))
                        .unwrap_or_else(|| "-".to_owned()),
                ),
                Cell::from(optional(service.stolen_delta)),
                Cell::from(optional(service.lost_delta)),
            ]
        };
        Row::new(cells).style(theme.base())
    });
    frame.render_widget(
        Table::new(rows, widths)
            .header(Row::new(header).style(theme.muted()))
            .block(block)
            .column_spacing(1),
        area,
    );
}

fn draw_target_table(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let targets = app.filtered_targets();
    let block = panel("Actionable targets", theme);
    if targets.is_empty() {
        frame.render_widget(
            Paragraph::new(if app.targets.is_some() {
                "No targets match the current filter"
            } else {
                "Loading target ranking…"
            })
            .style(theme.muted())
            .block(block),
            area,
        );
        return;
    }
    let rows = targets
        .iter()
        .skip(app.scoreboard_scroll)
        .take(area.height.saturating_sub(3) as usize)
        .map(|target| {
            Row::new(vec![
                Cell::from(format!("{} / {}", target.team, target.service)),
                Cell::from(
                    target
                        .estimated_next_flag_points
                        .map(|value| format!("{value:.2}"))
                        .unwrap_or_else(|| "-".to_owned()),
                )
                .style(theme.accepted()),
                Cell::from(optional(target.lost_delta)).style(theme.error()),
                Cell::from(
                    target
                        .last_run
                        .map(|value| value.format("%m-%d %H:%M").to_string())
                        .unwrap_or_else(|| "never".to_owned()),
                ),
            ])
            .style(theme.base())
        });
    frame.render_widget(
        Table::new(
            rows,
            [
                Constraint::Min(16),
                Constraint::Length(8),
                Constraint::Length(7),
                Constraint::Length(13),
            ],
        )
        .header(Row::new(vec!["Target", "Value", "Lost", "Last run"]).style(theme.muted()))
        .block(block)
        .column_spacing(1),
        area,
    );
}

fn draw_logs(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let Some(logs) = &app.logs else {
        frame.render_widget(
            Paragraph::new("No log selected").block(panel("Logs", theme)),
            area,
        );
        return;
    };
    let scroll = logs.scroll.min(logs.lines.len().saturating_sub(1));
    let title = if logs.title.chars().count() > 64 {
        format!(
            "Logs · {}…",
            logs.title.chars().take(63).collect::<String>()
        )
    } else {
        format!("Logs · {}", logs.title)
    };
    let mut lines = vec![Line::from(Span::styled(
        format!("line {}/{} · bounded viewer", scroll + 1, logs.lines.len()),
        theme.muted(),
    ))];
    lines.extend(
        logs.lines
            .iter()
            .skip(scroll)
            .map(|line| Line::from(line.clone())),
    );
    frame.render_widget(
        Paragraph::new(Text::from(lines))
            .block(panel(title, theme))
            .style(theme.base()),
        area,
    );
}

fn draw_help(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let mut lines = vec![
        Line::from(Span::styled("Navigate", theme.value(theme.blue()))),
        Line::from("1 Farm   2 Exploits   3 Tulip   4 Scoreboard   Tab next view"),
        Line::from("j/k or arrows move   Enter detail/logs   / filter/search   Esc clear or back"),
        Line::from(""),
        Line::from(Span::styled("Operate", theme.value(theme.blue()))),
        Line::from("r refresh   R restart   p pause/resume   x stop   y/n confirm   q back/quit"),
        Line::from("Tulip: Enter decoded flow   g Python replay   s star/unstar"),
        Line::from("Tulip search: / regex=UNION service=web since=30m (default last 15m)"),
        Line::from("Remote runners are read-only. Ctrl+C always exits."),
        Line::from(""),
        Line::from(Span::styled("Read the farm", theme.value(theme.blue()))),
        Line::from(vec![
            Span::styled("● live", theme.accepted()),
            Span::raw(" recent heartbeat or local process"),
        ]),
        Line::from(vec![
            Span::styled("! stale/partial", theme.pending()),
            Span::raw(" retained data or partially unavailable API"),
        ]),
        Line::from(vec![
            Span::styled("× offline", theme.error()),
            Span::raw(" stopped or no current heartbeat"),
        ]),
        Line::from("Local logs use a 4 MiB bounded viewer. Remote logs are server tails."),
    ];
    if app.runners_unavailable {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "Compatibility",
            theme.value(theme.pending()),
        )));
        lines.push(Line::from(
            "This server does not provide GET /runners (404). Farm shows local runners; other live statistics remain available.",
        ));
    }
    if !app.remote_diagnostics.is_empty() || !app.local_errors.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "Diagnostics",
            theme.value(theme.pending()),
        )));
        lines.extend(
            app.remote_diagnostics
                .iter()
                .map(|error| Line::from(error.clone())),
        );
        lines.extend(
            app.local_errors
                .iter()
                .map(|error| Line::from(error.clone())),
        );
    }
    frame.render_widget(
        Paragraph::new(lines)
            .block(panel("Mission control help", theme))
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn draw_footer(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let content = if area.width < 80 {
        "1/2/3 Views  / Filter  ? Help  q Quit".to_owned()
    } else if app.view == View::Logs {
        "j/k Scroll  Home/End  PgUp/PgDn  q Back  ? Help".to_owned()
    } else if app.view == View::Tulip {
        "Enter Detail  g Python replay  s Star/unstar  / Search  ↻ Refresh  ? Help  q Back"
            .to_owned()
    } else if area.width < 110 {
        "1 Farm  2 Exploits  3 Tulip  4 Scoreboard  Enter Detail  / Filter  ? Help  q Quit"
            .to_owned()
    } else {
        "1 Farm  2 Exploits  3 Tulip  4 Scoreboard  Enter Detail  ↻ Refresh  p Pause  R Restart  x Stop  ? Help".to_owned()
    };
    let filter = if app.filtering {
        format!("   /{}", app.filter)
    } else {
        String::new()
    };
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(content, theme.blue()),
            Span::styled(filter, theme.value(theme.accent())),
        ])),
        area,
    );
}

fn draw_status(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let mut status = app.status.clone();
    if let Some(error) = app.remote_errors.first() {
        status.push_str(&format!(" · {error}"));
    }
    if !app.local_errors.is_empty() {
        status.push_str(" · local snapshot unavailable");
    }
    let style = if app.remote_errors.is_empty() && app.local_errors.is_empty() {
        theme.muted()
    } else {
        theme.pending()
    };
    frame.render_widget(Paragraph::new(status).style(style), area);
}

fn draw_confirmation(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage(38),
            Constraint::Length(7),
            Constraint::Percentage(55),
        ])
        .split(area);
    let horizontal = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(20),
            Constraint::Percentage(60),
            Constraint::Percentage(20),
        ])
        .split(vertical[1]);
    let popup = horizontal[1];
    frame.render_widget(Clear, popup);
    let name = app
        .selected_row()
        .map(|row| row.exploit)
        .unwrap_or_else(|| "selected runner".to_owned());
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(Span::styled(
                "Stop this local runner?",
                theme.value(theme.pending()),
            )),
            Line::from(""),
            Line::from("y confirm   n / Esc cancel"),
        ])
        .alignment(Alignment::Center)
        .block(panel(format!("Stop · {name}"), theme)),
        popup,
    );
}

fn table_window_rows(area: Rect) -> usize {
    area.height.saturating_sub(3) as usize
}

fn visible_window(total: usize, selection: usize, height: usize) -> (usize, usize) {
    if total == 0 || height == 0 {
        return (0, 0);
    }
    let height = height.min(total);
    let selection = selection.min(total - 1);
    let start = selection
        .saturating_sub(height.saturating_sub(1))
        .min(total - height);
    (start, start + height)
}

fn number(value: Option<i64>) -> String {
    value.map_or_else(|| "-".to_owned(), |value| value.to_string())
}

fn optional<T: ToString>(value: Option<T>) -> String {
    value.map_or_else(|| "-".to_owned(), |value| value.to_string())
}
