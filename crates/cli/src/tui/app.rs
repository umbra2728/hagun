use std::time::Instant;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use hagun_core::{
    model::{ListResponse, ScoreboardDiff, ScoreboardSnapshot},
    stats::{AttackRecord, ExploitStats, OverviewStats, ServiceStats, StatsResponse, TargetStats},
};

use crate::client::RunnerRecord;

use super::data::{
    EventRow, LocalRunner, LocalUpdate, RemoteUpdate, RunnerRow, TulipFlow, event_rows, merge_rows,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum View {
    Farm,
    Exploits,
    Tulip,
    Scoreboard,
    Logs,
    Help,
}

#[derive(Debug)]
pub enum Message {
    Local(Result<LocalUpdate, String>),
    Remote(Box<RemoteUpdate>),
    Log(Result<(String, String), String>),
    Action(Result<String, String>),
    TulipAction {
        id: uuid::Uuid,
        star: bool,
        result: Result<String, String>,
    },
}

#[derive(Debug)]
pub enum Effect {
    RefreshAll,
    RefreshLocal,
    RefreshRemote,
    OpenLog(Box<RunnerRow>),
    OpenTulipFlow(TulipFlow),
    ReplayTulip(TulipFlow),
    StarTulip(TulipFlow),
    TogglePause(LocalRunner, bool),
    Stop(LocalRunner),
    Restart(LocalRunner),
}

#[derive(Debug)]
pub struct LogView {
    pub title: String,
    pub lines: Vec<String>,
    pub scroll: usize,
}

pub struct App {
    pub view: View,
    pub return_view: View,
    pub local: Vec<LocalRunner>,
    pub remote_runners: Option<ListResponse<RunnerRecord>>,
    pub runners_unavailable: bool,
    pub overview: Option<OverviewStats>,
    pub exploits: Option<StatsResponse<ExploitStats>>,
    pub attacks: Option<StatsResponse<AttackRecord>>,
    pub against_me: Option<StatsResponse<AttackRecord>>,
    pub tulip: Option<Vec<TulipFlow>>,
    pub tulip_unavailable: bool,
    pub scoreboard: Option<ScoreboardSnapshot>,
    pub scoreboard_diff: Option<ScoreboardDiff>,
    pub services: Option<StatsResponse<ServiceStats>>,
    pub targets: Option<StatsResponse<TargetStats>>,
    pub remote_errors: Vec<String>,
    pub remote_diagnostics: Vec<String>,
    pub remote_partial: bool,
    pub local_errors: Vec<String>,
    pub last_remote_update: Option<Instant>,
    pub local_loading: bool,
    pub remote_loading: bool,
    pub remote_refresh_pending: bool,
    pub action_loading: bool,
    pub hostname: String,
    pub api_available: bool,
    pub farm_selection: usize,
    pub exploit_selection: usize,
    pub tulip_selection: usize,
    pub scoreboard_scroll: usize,
    pub filter: String,
    pub filtering: bool,
    pub confirm_stop: bool,
    pub status: String,
    pub quit: bool,
    pub logs: Option<LogView>,
}

impl App {
    pub fn new(hostname: String, api_available: bool) -> Self {
        Self {
            view: View::Farm,
            return_view: View::Farm,
            local: Vec::new(),
            remote_runners: None,
            runners_unavailable: false,
            overview: None,
            exploits: None,
            attacks: None,
            against_me: None,
            tulip: None,
            tulip_unavailable: false,
            scoreboard: None,
            scoreboard_diff: None,
            services: None,
            targets: None,
            remote_errors: Vec::new(),
            remote_diagnostics: Vec::new(),
            remote_partial: false,
            local_errors: Vec::new(),
            last_remote_update: None,
            local_loading: true,
            remote_loading: api_available,
            remote_refresh_pending: false,
            action_loading: false,
            hostname,
            api_available,
            farm_selection: 0,
            exploit_selection: 0,
            tulip_selection: 0,
            scoreboard_scroll: 0,
            filter: String::new(),
            filtering: false,
            confirm_stop: false,
            status: "loading local and server snapshots".to_owned(),
            quit: false,
            logs: None,
        }
    }

    pub fn connection_badge(&self) -> (&'static str, &'static str) {
        if !self.api_available {
            return ("●", "local");
        }
        if self.last_remote_update.is_some() {
            if self.remote_partial {
                ("◐", "partial")
            } else if self.remote_errors.is_empty() {
                ("●", "live")
            } else {
                ("!", "stale")
            }
        } else if self.remote_loading {
            ("↻", "connecting")
        } else {
            ("×", "offline")
        }
    }

    pub fn rows(&self) -> Vec<RunnerRow> {
        merge_rows(&self.local, self.remote_runners.as_ref(), &self.hostname)
    }

    pub fn filtered_rows(&self) -> Vec<RunnerRow> {
        let needle = self.filter.to_lowercase();
        self.rows()
            .into_iter()
            .filter(|row| {
                needle.is_empty()
                    || format!(
                        "{} {} {} {}",
                        row.agent, row.exploit, row.state, row.runner_id
                    )
                    .to_lowercase()
                    .contains(&needle)
            })
            .collect()
    }

    pub fn events(&self) -> Vec<EventRow> {
        event_rows(self.attacks.as_ref(), self.against_me.as_ref())
    }

    pub fn filtered_exploits(&self) -> Vec<ExploitStats> {
        let needle = self.filter.to_lowercase();
        self.exploits
            .as_ref()
            .map(|response| {
                response
                    .items
                    .iter()
                    .filter(|item| {
                        needle.is_empty()
                            || format!("{} {:?}", item.exploit, item.exploit_hash)
                                .to_lowercase()
                                .contains(&needle)
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn selected_tulip(&self) -> Option<TulipFlow> {
        self.tulip
            .as_ref()
            .and_then(|flows| flows.get(self.tulip_selection).cloned())
    }

    pub fn filtered_services(&self) -> Vec<ServiceStats> {
        let needle = self.filter.to_lowercase();
        self.services
            .as_ref()
            .map(|response| {
                response
                    .items
                    .iter()
                    .filter(|item| {
                        needle.is_empty()
                            || format!("{} {}", item.team, item.service)
                                .to_lowercase()
                                .contains(&needle)
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn filtered_targets(&self) -> Vec<TargetStats> {
        let needle = self.filter.to_lowercase();
        let mut targets = self
            .targets
            .as_ref()
            .map(|response| {
                response
                    .items
                    .iter()
                    .filter(|item| {
                        needle.is_empty()
                            || format!("{} {}", item.team, item.service)
                                .to_lowercase()
                                .contains(&needle)
                    })
                    .cloned()
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        targets.sort_by(|left, right| {
            right
                .estimated_next_flag_points
                .unwrap_or(f64::NEG_INFINITY)
                .total_cmp(&left.estimated_next_flag_points.unwrap_or(f64::NEG_INFINITY))
        });
        targets
    }

    pub fn selected_row(&self) -> Option<RunnerRow> {
        let rows = self.filtered_rows();
        rows.get(self.farm_selection.min(rows.len().saturating_sub(1)))
            .cloned()
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> Option<Effect> {
        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C'))
        {
            self.quit = true;
            return None;
        }
        if self.confirm_stop {
            return match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => self.stop_confirmed(),
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc | KeyCode::Char('q') => {
                    self.confirm_stop = false;
                    self.status = "stop cancelled".to_owned();
                    None
                }
                _ => None,
            };
        }
        if self.filtering {
            return match key.code {
                KeyCode::Enter => {
                    self.filtering = false;
                    self.clamp_selection();
                    if self.view == View::Tulip && self.api_available {
                        if self.remote_loading {
                            self.remote_refresh_pending = true;
                            None
                        } else {
                            self.remote_loading = true;
                            Some(Effect::RefreshRemote)
                        }
                    } else {
                        None
                    }
                }
                KeyCode::Esc => {
                    self.filtering = false;
                    self.filter.clear();
                    self.clamp_selection();
                    None
                }
                KeyCode::Backspace => {
                    self.filter.pop();
                    self.clamp_selection();
                    None
                }
                KeyCode::Char(character) => {
                    self.filter.push(character);
                    self.clamp_selection();
                    None
                }
                _ => None,
            };
        }
        if key.code == KeyCode::Char('?') {
            if self.view == View::Help {
                self.view = self.return_view;
            } else {
                self.return_view = self.view;
                self.view = View::Help;
            }
            return None;
        }
        if self.view == View::Logs {
            return self.handle_log_key(key);
        }
        match key.code {
            KeyCode::Char('q') => {
                if self.view == View::Help {
                    self.view = self.return_view;
                } else if !self.filter.is_empty() {
                    self.filter.clear();
                    self.clamp_selection();
                } else {
                    self.quit = true;
                }
                None
            }
            KeyCode::Esc => {
                if self.view == View::Help {
                    self.view = self.return_view;
                }
                self.filter.clear();
                self.filtering = false;
                self.clamp_selection();
                None
            }
            KeyCode::Tab => {
                let view = match self.view {
                    View::Farm => View::Exploits,
                    View::Exploits => View::Tulip,
                    View::Tulip => View::Scoreboard,
                    View::Scoreboard | View::Logs | View::Help => View::Farm,
                };
                self.switch_view(view)
            }
            KeyCode::Char('1') => self.switch_view(View::Farm),
            KeyCode::Char('2') => self.switch_view(View::Exploits),
            KeyCode::Char('3') => self.switch_view(View::Tulip),
            KeyCode::Char('4') => self.switch_view(View::Scoreboard),
            KeyCode::Char('/')
                if matches!(
                    self.view,
                    View::Farm | View::Exploits | View::Tulip | View::Scoreboard
                ) =>
            {
                self.filtering = true;
                None
            }
            KeyCode::Char('r') => {
                if self.api_available && self.remote_loading {
                    self.remote_refresh_pending = true;
                }
                let refresh_local = !self.local_loading;
                let refresh_remote = self.api_available && !self.remote_loading;
                if refresh_local {
                    self.local_loading = true;
                }
                if refresh_remote {
                    self.remote_loading = true;
                }
                match (refresh_local, refresh_remote) {
                    (true, true) => {
                        self.status = "refresh scheduled".to_owned();
                        Some(Effect::RefreshAll)
                    }
                    (true, false) => {
                        self.status = "local refresh scheduled".to_owned();
                        Some(Effect::RefreshLocal)
                    }
                    (false, true) => {
                        self.status = "remote refresh scheduled".to_owned();
                        Some(Effect::RefreshRemote)
                    }
                    (false, false) => {
                        self.status = "refresh already in progress".to_owned();
                        None
                    }
                }
            }
            KeyCode::Char('R') => self.restart_selected(),
            KeyCode::Char('x') => self.request_stop(),
            KeyCode::Char('p') => self.toggle_pause(),
            KeyCode::Char('g') if self.view == View::Tulip => self.replay_tulip(),
            KeyCode::Char('s') if self.view == View::Tulip => self.star_tulip(),
            KeyCode::Enter => self.open_selected(),
            KeyCode::Down | KeyCode::Char('j') => {
                self.move_selection(1);
                None
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.move_selection(-1);
                None
            }
            _ => None,
        }
    }

    fn switch_view(&mut self, view: View) -> Option<Effect> {
        self.view = view;
        self.filter.clear();
        self.filtering = false;
        self.clamp_selection();
        if self.api_available && matches!(view, View::Tulip | View::Scoreboard) {
            if self.remote_loading {
                self.remote_refresh_pending = true;
                self.status = "refresh already in progress; view data queued".to_owned();
                None
            } else {
                self.remote_loading = true;
                self.status = format!(
                    "loading {} snapshot",
                    match view {
                        View::Tulip => "Tulip",
                        View::Scoreboard => "scoreboard",
                        _ => unreachable!(),
                    }
                );
                Some(Effect::RefreshRemote)
            }
        } else {
            None
        }
    }

    fn handle_log_key(&mut self, key: KeyEvent) -> Option<Effect> {
        let Some(logs) = &mut self.logs else {
            self.view = self.return_view;
            return None;
        };
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => self.view = self.return_view,
            KeyCode::Down | KeyCode::Char('j') => {
                logs.scroll = logs
                    .scroll
                    .saturating_add(1)
                    .min(logs.lines.len().saturating_sub(1));
            }
            KeyCode::Up | KeyCode::Char('k') => logs.scroll = logs.scroll.saturating_sub(1),
            KeyCode::Home => logs.scroll = 0,
            KeyCode::End => logs.scroll = logs.lines.len().saturating_sub(1),
            KeyCode::PageDown => {
                logs.scroll = logs
                    .scroll
                    .saturating_add(20)
                    .min(logs.lines.len().saturating_sub(1));
            }
            KeyCode::PageUp => logs.scroll = logs.scroll.saturating_sub(20),
            _ => {}
        }
        None
    }

    fn move_selection(&mut self, delta: i64) {
        if self.view == View::Scoreboard {
            let length = self.filtered_targets().len();
            self.scoreboard_scroll = if length == 0 {
                0
            } else {
                (self.scoreboard_scroll as i64 + delta).clamp(0, length as i64 - 1) as usize
            };
            return;
        }
        let length = match self.view {
            View::Farm => self.filtered_rows().len(),
            View::Exploits => self.filtered_exploits().len(),
            View::Tulip => self.tulip.as_ref().map_or(0, Vec::len),
            View::Scoreboard | View::Logs | View::Help => 0,
        };
        let selection = match self.view {
            View::Farm => &mut self.farm_selection,
            View::Exploits => &mut self.exploit_selection,
            View::Tulip => &mut self.tulip_selection,
            View::Scoreboard | View::Logs | View::Help => return,
        };
        if length == 0 {
            *selection = 0;
        } else {
            *selection = (*selection as i64 + delta).clamp(0, length as i64 - 1) as usize;
        }
    }

    fn clamp_selection(&mut self) {
        self.farm_selection = self
            .farm_selection
            .min(self.filtered_rows().len().saturating_sub(1));
        self.exploit_selection = self
            .exploit_selection
            .min(self.filtered_exploits().len().saturating_sub(1));
        self.tulip_selection = self
            .tulip_selection
            .min(self.tulip.as_ref().map_or(0, Vec::len).saturating_sub(1));
        self.scoreboard_scroll = self
            .scoreboard_scroll
            .min(self.filtered_targets().len().saturating_sub(1));
    }

    fn request_stop(&mut self) -> Option<Effect> {
        if self.view != View::Farm {
            self.status = "select a runner in farm first".to_owned();
            return None;
        }
        let Some(row) = self.selected_row() else {
            self.status = "no runner selected".to_owned();
            return None;
        };
        if row.local.is_none() {
            self.status = "remote runners are read-only".to_owned();
            return None;
        }
        if self.action_loading {
            self.status = "another local action is still running".to_owned();
            return None;
        }
        self.confirm_stop = true;
        self.status = format!("confirm stop for {}", row.exploit);
        None
    }

    fn stop_confirmed(&mut self) -> Option<Effect> {
        self.confirm_stop = false;
        let Some(local) = self.selected_row().and_then(|row| row.local) else {
            self.status = "local runner is no longer available".to_owned();
            return None;
        };
        self.action_loading = true;
        self.status = format!("stopping {}", local.info.name);
        Some(Effect::Stop(local))
    }

    fn restart_selected(&mut self) -> Option<Effect> {
        if self.view != View::Farm {
            self.status = "select a runner in farm first".to_owned();
            return None;
        }
        let Some(row) = self.selected_row() else {
            self.status = "no runner selected".to_owned();
            return None;
        };
        let Some(local) = row.local else {
            self.status = "remote runners are read-only".to_owned();
            return None;
        };
        if self.action_loading {
            self.status = "another local action is still running".to_owned();
            return None;
        }
        self.action_loading = true;
        self.status = format!("restarting {}", local.info.name);
        Some(Effect::Restart(local))
    }

    fn toggle_pause(&mut self) -> Option<Effect> {
        if self.view != View::Farm {
            self.status = "select a runner in farm first".to_owned();
            return None;
        }
        let Some(row) = self.selected_row() else {
            self.status = "no runner selected".to_owned();
            return None;
        };
        let Some(local) = row.local else {
            self.status = "remote runners are read-only".to_owned();
            return None;
        };
        if self.action_loading {
            self.status = "another local action is still running".to_owned();
            return None;
        }
        let pause = !matches!(local.info.status.as_str(), "pausing" | "paused");
        self.action_loading = true;
        self.status = if pause {
            format!("pausing {} after the active round", local.info.name)
        } else {
            format!("resuming {}", local.info.name)
        };
        Some(Effect::TogglePause(local, pause))
    }

    fn replay_tulip(&mut self) -> Option<Effect> {
        let Some(flow) = self.selected_tulip() else {
            self.status = "no Tulip flow selected".to_owned();
            return None;
        };
        self.return_view = View::Tulip;
        self.view = View::Logs;
        self.logs = Some(LogView {
            title: format!("Python replay · {}", flow.id),
            lines: vec!["loading replay...".to_owned()],
            scroll: 0,
        });
        Some(Effect::ReplayTulip(flow))
    }

    fn star_tulip(&mut self) -> Option<Effect> {
        if self.action_loading {
            self.status = "another action is still running".to_owned();
            return None;
        }
        let Some(flow) = self.selected_tulip() else {
            self.status = "no Tulip flow selected".to_owned();
            return None;
        };
        self.action_loading = true;
        self.status = if flow.starred {
            "unstarring Tulip flow".to_owned()
        } else {
            "starring Tulip flow".to_owned()
        };
        Some(Effect::StarTulip(flow))
    }

    fn open_selected(&mut self) -> Option<Effect> {
        if self.view == View::Tulip {
            let Some(flow) = self.selected_tulip() else {
                self.status = "no Tulip flow selected".to_owned();
                return None;
            };
            self.return_view = View::Tulip;
            self.view = View::Logs;
            self.logs = Some(LogView {
                title: format!("Tulip flow · {}", flow.id),
                lines: vec!["loading flow...".to_owned()],
                scroll: 0,
            });
            return Some(Effect::OpenTulipFlow(flow));
        }
        if self.view != View::Farm {
            self.status = "open runner logs from farm or a Tulip flow".to_owned();
            return None;
        }
        let Some(row) = self.selected_row() else {
            self.status = "no runner selected".to_owned();
            return None;
        };
        if row.local.is_none() && !self.api_available {
            self.status = "remote logs require server access".to_owned();
            return None;
        }
        self.return_view = View::Farm;
        self.view = View::Logs;
        self.logs = Some(LogView {
            title: format!("loading logs for {}", row.exploit),
            lines: vec!["loading...".to_owned()],
            scroll: 0,
        });
        Some(Effect::OpenLog(Box::new(row)))
    }

    pub fn apply(&mut self, message: Message) -> Option<Effect> {
        match message {
            Message::Local(result) => {
                self.local_loading = false;
                match result {
                    Ok(update) => {
                        self.local = update.runners;
                        self.local_errors = update.errors;
                        self.status = format!("local snapshot: {} runners", self.local.len());
                    }
                    Err(error) => {
                        self.local_errors = vec![error];
                        self.status = "local refresh failed; previous snapshot retained".to_owned();
                    }
                }
                self.clamp_selection();
                None
            }
            Message::Remote(update) => {
                let update = *update;
                self.remote_loading = false;
                let updated = update.runners.is_some()
                    || update.overview.is_some()
                    || update.exploits.is_some()
                    || update.attacks.is_some()
                    || update.against_me.is_some()
                    || update.tulip.is_some()
                    || update.scoreboard.is_some()
                    || update.scoreboard_diff.is_some()
                    || update.services.is_some()
                    || update.targets.is_some();
                if update.runners_unavailable {
                    self.remote_runners = None;
                    self.runners_unavailable = true;
                } else {
                    if let Some(value) = update.runners {
                        self.remote_runners = Some(value);
                        self.runners_unavailable = false;
                    }
                }
                if let Some(value) = update.overview {
                    self.overview = Some(value);
                }
                if let Some(value) = update.exploits {
                    self.exploits = Some(value);
                }
                if let Some(value) = update.attacks {
                    self.attacks = Some(value);
                }
                if let Some(value) = update.against_me {
                    self.against_me = Some(value);
                }
                if let Some(value) = update.tulip {
                    self.tulip = Some(value);
                    self.tulip_unavailable = false;
                } else if update.tulip_unavailable {
                    self.tulip = None;
                    self.tulip_unavailable = true;
                }
                if let Some(value) = update.scoreboard {
                    self.scoreboard = Some(value);
                }
                if let Some(value) = update.scoreboard_diff {
                    self.scoreboard_diff = Some(value);
                }
                if let Some(value) = update.services {
                    self.services = Some(value);
                }
                if let Some(value) = update.targets {
                    self.targets = Some(value);
                }
                self.remote_errors = update.errors;
                self.remote_diagnostics = update.diagnostics;
                self.remote_partial = updated && !self.remote_errors.is_empty();
                if updated {
                    self.last_remote_update = Some(Instant::now());
                    self.status = if self.remote_errors.is_empty() {
                        "server snapshot live".to_owned()
                    } else {
                        "server partially available; previous values retained".to_owned()
                    };
                } else {
                    self.status = "server unavailable; last good snapshot retained".to_owned();
                }
                self.clamp_selection();
                if self.remote_refresh_pending && self.api_available {
                    self.remote_refresh_pending = false;
                    self.remote_loading = true;
                    Some(Effect::RefreshRemote)
                } else {
                    None
                }
            }
            Message::Log(result) => {
                match result {
                    Ok((title, content)) => {
                        self.logs = Some(LogView {
                            title,
                            lines: content.lines().map(str::to_owned).collect(),
                            scroll: 0,
                        });
                    }
                    Err(error) => {
                        self.logs = Some(LogView {
                            title: "log unavailable".to_owned(),
                            lines: vec![error],
                            scroll: 0,
                        });
                    }
                }
                None
            }
            Message::TulipAction { id, star, result } => {
                self.action_loading = false;
                match result {
                    Ok(message) => {
                        if let Some(flow) = self
                            .tulip
                            .as_mut()
                            .and_then(|flows| flows.iter_mut().find(|flow| flow.id == id))
                        {
                            flow.starred = star;
                        }
                        self.status = message;
                    }
                    Err(message) => self.status = message,
                }
                if self.api_available {
                    if self.remote_loading {
                        self.remote_refresh_pending = true;
                        None
                    } else {
                        self.remote_loading = true;
                        Some(Effect::RefreshRemote)
                    }
                } else {
                    None
                }
            }
            Message::Action(result) => {
                self.action_loading = false;
                self.status = match result {
                    Ok(message) | Err(message) => message,
                };
                if self.local_loading {
                    None
                } else {
                    self.local_loading = true;
                    Some(Effect::RefreshLocal)
                }
            }
        }
    }
}
