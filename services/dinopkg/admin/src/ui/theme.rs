//! Retro ANSI color themes and palette definitions.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Theme {
    Slate,
    AmberCrt,
    Mono,
}

impl Theme {
    pub const fn next(self) -> Self {
        match self {
            Self::Slate => Self::AmberCrt,
            Self::AmberCrt => Self::Mono,
            Self::Mono => Self::Slate,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Slate => "Slate",
            Self::AmberCrt => "Amber CRT",
            Self::Mono => "Mono",
        }
    }

    pub const fn palette(self) -> Palette {
        match self {
            Self::Slate => SLATE_PALETTE,
            Self::AmberCrt => AMBER_CRT_PALETTE,
            Self::Mono => MONO_PALETTE,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub bg_canvas: &'static str,
    pub bg_bar: &'static str,
    pub bg_modal: &'static str,
    pub bg_sel: &'static str,
    pub white: &'static str,
    pub gray: &'static str,
    pub cyan: &'static str,
    pub amber: &'static str,
    pub green: &'static str,
    pub phosphor: &'static str,
    pub red: &'static str,
    pub bold: &'static str,
    pub normal: &'static str,
}

impl Palette {
    /// Resets SGR text attributes (`bold`, `underline`, `reverse`) while keeping
    /// the canvas background and primary text foreground active (never emits bare `\x1b[0m`).
    pub fn rst(&self) -> String {
        format!("{}{}{}", self.normal, self.bg_canvas, self.white)
    }

    /// Resets attributes while preserving `bg_bar`.
    pub fn rst_bar(&self) -> String {
        format!("{}{}{}", self.normal, self.bg_bar, self.white)
    }
}

const SLATE_PALETTE: Palette = Palette {
    bg_canvas: "\x1b[48;5;233m",
    bg_bar: "\x1b[48;5;236m",
    bg_modal: "\x1b[48;5;235m",
    bg_sel: "\x1b[48;5;24m\x1b[1;38;5;231m",
    white: "\x1b[38;5;253m",
    gray: "\x1b[38;5;249m",
    cyan: "\x1b[38;5;74m",
    amber: "\x1b[1;38;5;221m",
    green: "\x1b[1;38;5;114m",
    phosphor: "\x1b[1;38;5;114m",
    red: "\x1b[1;38;5;203m",
    bold: "\x1b[1m",
    normal: "\x1b[22;24;27m",
};

const AMBER_CRT_PALETTE: Palette = Palette {
    bg_canvas: "\x1b[48;5;233m",
    bg_bar: "\x1b[48;5;236m",
    bg_modal: "\x1b[48;5;235m",
    bg_sel: "\x1b[48;5;94m\x1b[1;38;5;231m",
    white: "\x1b[38;5;223m",
    gray: "\x1b[38;5;180m",
    cyan: "\x1b[38;5;215m",
    amber: "\x1b[1;38;5;221m",
    green: "\x1b[1;38;5;114m",
    phosphor: "\x1b[1;38;5;214m",
    red: "\x1b[1;38;5;203m",
    bold: "\x1b[1m",
    normal: "\x1b[22;24;27m",
};

const MONO_PALETTE: Palette = Palette {
    bg_canvas: "\x1b[39;49m",
    bg_bar: "\x1b[7m",
    bg_modal: "\x1b[7m",
    bg_sel: "\x1b[7;1m",
    white: "\x1b[39m",
    gray: "\x1b[39m",
    cyan: "\x1b[1m",
    amber: "\x1b[1m",
    green: "\x1b[1m",
    phosphor: "\x1b[1m",
    red: "\x1b[7;1m",
    bold: "\x1b[1m",
    normal: "\x1b[22;24;27m",
};
