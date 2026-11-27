use ratatui::style::{Color, Modifier, Style};

use super::data::Liveness;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Palette {
    Terminal,
    Catppuccin,
}

pub struct Theme {
    colors: bool,
    truecolor: bool,
    palette: Palette,
}

impl Theme {
    pub fn from_environment() -> Self {
        let truecolor = std::env::var("COLORTERM")
            .map(|value| {
                let value = value.to_lowercase();
                value.contains("truecolor") || value.contains("24bit")
            })
            .unwrap_or(false)
            || std::env::var("TERM")
                .map(|value| {
                    let value = value.to_lowercase();
                    value.contains("truecolor") || value.contains("24bit")
                })
                .unwrap_or(false);
        let palette = std::env::var("HAGUN_TUI_THEME")
            .map(|value| {
                if value.eq_ignore_ascii_case("catppuccin") {
                    Palette::Catppuccin
                } else {
                    Palette::Terminal
                }
            })
            .unwrap_or(Palette::Terminal);
        Self {
            colors: std::env::var_os("NO_COLOR").is_none(),
            truecolor,
            palette,
        }
    }

    pub fn base(&self) -> Style {
        self.color(0xcdd6f4, Color::White)
    }

    pub fn muted(&self) -> Style {
        self.color(0xa6adc8, Color::DarkGray)
    }

    pub fn accent(&self) -> Style {
        self.color(0xcba6f7, Color::Magenta)
    }

    pub fn blue(&self) -> Style {
        self.color(0x89b4fa, Color::Blue)
    }

    pub fn teal(&self) -> Style {
        self.color(0x94e2d5, Color::Cyan)
    }

    pub fn accepted(&self) -> Style {
        self.color(0xa6e3a1, Color::Green)
    }

    pub fn pending(&self) -> Style {
        self.color(0xf9e2af, Color::Yellow)
    }

    pub fn error(&self) -> Style {
        self.color(0xf38ba8, Color::Red)
    }

    pub fn value(&self, style: Style) -> Style {
        style.add_modifier(Modifier::BOLD)
    }

    pub fn header(&self) -> Style {
        self.value(self.accent())
    }

    pub fn state(&self, state: Liveness) -> Style {
        match state {
            Liveness::Live => self.accepted(),
            Liveness::Stale => self.pending(),
            Liveness::Offline => self.error(),
        }
    }

    pub fn selection(&self) -> Style {
        if self.colors {
            self.color(0xf5e0dc, Color::White)
                .bg(self.color_value(0x45475a, Color::DarkGray))
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().add_modifier(Modifier::REVERSED)
        }
    }

    pub fn panel_border(&self) -> Style {
        self.muted()
    }

    fn color(&self, rgb: u32, ansi: Color) -> Style {
        if self.colors {
            Style::default().fg(self.color_value(rgb, ansi))
        } else {
            Style::default()
        }
    }

    fn color_value(&self, rgb: u32, ansi: Color) -> Color {
        if self.palette == Palette::Catppuccin && self.truecolor && self.colors {
            Color::Rgb(
                ((rgb >> 16) & 0xff) as u8,
                ((rgb >> 8) & 0xff) as u8,
                (rgb & 0xff) as u8,
            )
        } else {
            ansi
        }
    }
}
