pub mod app;
pub mod data;
pub mod theme;
pub mod ui;

use std::{
    io::{IsTerminal, Write},
    path::PathBuf,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use app::{App, Effect, Message};
use crossterm::{
    event::{Event, EventStream, KeyEventKind},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use futures::StreamExt;
use ratatui::{Terminal, backend::CrosstermBackend};
use tokio::sync::mpsc;

use crate::{client::ApiClient, config::Connection, runner};

pub async fn run(connection: Connection, data_dir: Option<PathBuf>) -> Result<()> {
    if !std::io::stdout().is_terminal() {
        bail!(
            "hagun tui requires an interactive terminal; use hagun status --json for scripted status"
        );
    }
    let client = connection.optional_client()?;
    let api_available = client.is_some();
    let mut app = App::new(runner::host_name(), api_available);
    if !api_available {
        app.remote_loading = false;
        app.status = "local-only mode; API token is not configured".to_owned();
    }
    let _terminal_guard = TerminalGuard::new()?;
    let backend = CrosstermBackend::new(std::io::stdout());
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;
    let (sender, mut receiver) = mpsc::unbounded_channel();
    schedule_local(connection.clone(), data_dir.clone(), sender.clone());
    if let Some(client) = &client {
        schedule_remote(
            client.clone(),
            String::new(),
            app::View::Farm,
            sender.clone(),
        );
    }
    let mut input = EventStream::new();
    let mut redraw = tokio::time::interval(Duration::from_millis(150));
    redraw.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut automatic = tokio::time::interval(Duration::from_secs(5));
    automatic.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    automatic.tick().await;
    while !app.quit {
        terminal.draw(|frame| ui::draw(frame, &app, &theme::Theme::from_environment()))?;
        tokio::select! {
            event = input.next() => {
                match event {
                    Some(Ok(Event::Key(key))) if key.kind != KeyEventKind::Release => {
                        if let Some(effect) = app.handle_key(key) {
                            execute_effect(effect, &mut app, &connection, &data_dir, &client, &sender);
                        }
                    }
                    Some(Ok(_)) => {}
                    Some(Err(error)) => return Err(error.into()),
                    None => break,
                }
            }
            message = receiver.recv() => {
                let Some(message) = message else { break };
                if let Some(effect) = app.apply(message) {
                    execute_effect(effect, &mut app, &connection, &data_dir, &client, &sender);
                }
            }
            _ = redraw.tick() => {}
            _ = automatic.tick() => {
                if !app.local_loading {
                    app.local_loading = true;
                    schedule_local(connection.clone(), data_dir.clone(), sender.clone());
                }
                if app.api_available
                    && !app.remote_loading
                    && let Some(client) = &client
                {
                    app.remote_loading = true;
                    schedule_remote(
                        client.clone(),
                        tulip_filter(&app),
                        app.view,
                        sender.clone(),
                    );
                }
            }
        }
    }
    Ok(())
}

fn execute_effect(
    effect: Effect,
    app: &mut App,
    connection: &Connection,
    data_dir: &Option<PathBuf>,
    client: &Option<ApiClient>,
    sender: &mpsc::UnboundedSender<Message>,
) {
    match effect {
        Effect::RefreshAll => {
            schedule_local(connection.clone(), data_dir.clone(), sender.clone());
            if let Some(client) = client {
                schedule_remote(client.clone(), tulip_filter(app), app.view, sender.clone());
            }
        }
        Effect::RefreshLocal => {
            app.local_loading = true;
            schedule_local(connection.clone(), data_dir.clone(), sender.clone());
        }
        Effect::RefreshRemote => {
            if let Some(client) = client {
                schedule_remote(client.clone(), tulip_filter(app), app.view, sender.clone());
            }
        }
        Effect::OpenLog(row) => {
            let client = client.clone();
            let sender = sender.clone();
            tokio::spawn(async move {
                let result = load_log(*row, client).await;
                let _ = sender.send(Message::Log(result));
            });
        }
        Effect::Stop(local) => {
            let sender = sender.clone();
            tokio::spawn(async move {
                let name = local.info.name.clone();
                let result = runner::stop(&local.info.data_dir)
                    .await
                    .map(|_| format!("stopped {name}"))
                    .map_err(|error| format!("stop failed for {name}: {error}"));
                let _ = sender.send(Message::Action(result));
            });
        }
        Effect::Restart(local) => {
            let sender = sender.clone();
            let config = connection.config.clone();
            tokio::spawn(async move {
                let name = local.info.name.clone();
                let result = runner::restart(&local.info.data_dir, config.as_ref())
                    .await
                    .map(|pid| format!("restarted {name}: pid {pid}"))
                    .map_err(|error| format!("restart failed for {name}: {error}"));
                let _ = sender.send(Message::Action(result));
            });
        }
        Effect::TogglePause(local, pause) => {
            let sender = sender.clone();
            tokio::spawn(async move {
                let name = local.info.name.clone();
                let result = if pause {
                    runner::pause(&local.info.data_dir)
                        .await
                        .map(|state| format!("{name}: {state}"))
                        .map_err(|error| format!("pause failed for {name}: {error}"))
                } else {
                    runner::resume(&local.info.data_dir)
                        .await
                        .map(|_| format!("resumed {name}"))
                        .map_err(|error| format!("resume failed for {name}: {error}"))
                };
                let _ = sender.send(Message::Action(result));
            });
        }
        Effect::OpenTulipFlow(flow) => {
            let sender = sender.clone();
            let client = client.clone();
            tokio::spawn(async move {
                let result = match client {
                    Some(client) => data::tulip_flow_detail(client, flow.id)
                        .await
                        .map_err(|error| error.to_string()),
                    None => Err("Tulip requires server access".to_owned()),
                };
                let _ = sender.send(Message::Log(result));
            });
        }
        Effect::ReplayTulip(flow) => {
            let sender = sender.clone();
            let client = client.clone();
            tokio::spawn(async move {
                let result = match client {
                    Some(client) => client
                        .traffic_replay(flow.id, "python")
                        .await
                        .map(|replay| (format!("Python replay · {}", flow.id), replay))
                        .map_err(|error| error.to_string()),
                    None => Err("Tulip replay requires server access".to_owned()),
                };
                let _ = sender.send(Message::Log(result));
            });
        }
        Effect::StarTulip(flow) => {
            let sender = sender.clone();
            let client = client.clone();
            tokio::spawn(async move {
                let star = !flow.starred;
                let result = match client {
                    Some(client) => client
                        .star_flow(flow.id, star)
                        .await
                        .map(|_| {
                            if star {
                                "Tulip flow starred".to_owned()
                            } else {
                                "Tulip flow unstarred".to_owned()
                            }
                        })
                        .map_err(|error| format!("Tulip star failed: {error}")),
                    None => Err("Tulip star requires server access".to_owned()),
                };
                let _ = sender.send(Message::TulipAction {
                    id: flow.id,
                    star,
                    result,
                });
            });
        }
    }
}

fn tulip_filter(app: &App) -> String {
    if app.view == app::View::Tulip {
        app.filter.clone()
    } else {
        String::new()
    }
}

async fn load_log(
    row: data::RunnerRow,
    client: Option<ApiClient>,
) -> Result<(String, String), String> {
    if let Some(local) = row.local {
        match data::local_log(local.info.data_dir).await {
            Ok(Some(log)) => return Ok(log),
            Ok(None) if client.is_none() => {
                return Err("no local stdout/stderr files for this runner".to_owned());
            }
            Ok(None) => {}
            Err(error) if client.is_none() => return Err(error.to_string()),
            Err(_) => {}
        }
    }
    let Some(client) = client else {
        return Err("no local logs and server is unavailable".to_owned());
    };
    data::remote_log(client, row.runner_id)
        .await
        .map_err(|error| error.to_string())
}

fn schedule_local(
    connection: Connection,
    data_dir: Option<PathBuf>,
    sender: mpsc::UnboundedSender<Message>,
) {
    tokio::spawn(async move {
        let result = data::fetch_local(connection, data_dir)
            .await
            .map_err(|error| error.to_string());
        let _ = sender.send(Message::Local(result));
    });
}

fn schedule_remote(
    client: ApiClient,
    filter: String,
    view: app::View,
    sender: mpsc::UnboundedSender<Message>,
) {
    tokio::spawn(async move {
        let update = data::fetch_remote(client, filter, view).await;
        let _ = sender.send(Message::Remote(Box::new(update)));
    });
}

struct TerminalGuard;

impl TerminalGuard {
    fn new() -> Result<Self> {
        enable_raw_mode().context("failed to enable terminal raw mode")?;
        if let Err(error) = execute!(std::io::stdout(), EnterAlternateScreen) {
            let _ = disable_raw_mode();
            return Err(error.into());
        }
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |information| {
            restore_terminal();
            previous(information);
        }));
        Ok(Self)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        restore_terminal();
    }
}

fn restore_terminal() {
    let _ = disable_raw_mode();
    let _ = execute!(std::io::stdout(), LeaveAlternateScreen);
    let _ = std::io::stdout().flush();
}
