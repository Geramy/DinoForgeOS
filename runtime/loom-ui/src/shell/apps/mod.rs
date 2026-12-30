//! First-class applications for `DinoShell`, split into focused per-app modules.

pub mod browser;
pub mod camera;
pub mod dialer;
pub mod files;
pub mod messages;
pub mod monitor;
pub mod monitor_types;
pub mod nearby;
pub mod security;
pub mod settings;
pub mod setup;
pub mod setup_input;
pub mod setup_security;
pub mod store;
pub mod store_actions;
pub mod store_layout;
pub mod store_types;
pub mod terminal;

use crate::layout::Rect;
use crate::shell::{DinoShell, ModernFrame, ShellApp};

impl DinoShell {
    pub(crate) fn draw_app_body<'a>(&'a self, f: &mut ModernFrame<'a>, app: ShellApp, body: Rect) {
        match app {
            ShellApp::Terminal => self.draw_terminal_body(f, body),
            ShellApp::Browser => self.draw_browser_body(f, body),
            ShellApp::Monitor => self.draw_monitor_body(f, body),
            ShellApp::Files => self.draw_files_body(f, body),
            ShellApp::Camera => self.draw_camera_body(f, body),
            ShellApp::Dialer => self.draw_dialer_body(f, body),
            ShellApp::Messages => self.draw_messages_body(f, body),
            ShellApp::Nearby => self.draw_nearby_body(f, body),
            ShellApp::Security => self.draw_security_body(f, body),
            ShellApp::Settings => self.draw_settings_body(f, body),
            ShellApp::Setup => self.draw_setup_body(f, body),
            ShellApp::Store => self.draw_store_body(f, body),
        }
    }
}
