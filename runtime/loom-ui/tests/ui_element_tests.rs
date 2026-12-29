//! Integration tests for CRTP static-dispatch `UiElement` widgets and `HardwareSurface` dirty rects.

use runtime_loom_gfx::{DirtyRect, HardwareSurface};
use runtime_loom_ui::elements::{
    AppSquircle, Button, Card, InstalledAppSquircle, Keycap, Pill, ProgressBar, SuggestionPill,
    TextInput, ToggleSwitch, UiElement, WindowChrome, emit_ui_element, render_ui_element,
};
use runtime_loom_ui::layout::Rect;
use runtime_loom_ui::shell::{LAYER_SHADOW_PAD, LAYER_WIN_BASE, ModernFrame, ShellApp, ShellWindow};

#[test]
fn crtp_ui_elements_measure_hit_test_and_draw_on_hardware_surface() {
    let mut fb = vec![0u32; 400 * 300];
    let mut surf = HardwareSurface::new(fb.as_mut_ptr(), 0, 400, 300, 400, false);

    let btn = Button::new(
        Rect {
            x: 20,
            y: 20,
            w: 120,
            h: 36,
        },
        10,
        0x38BDF8FF,
        0x0284C7FF,
        0xFFFFFFFF,
        14,
        true,
        "Apply",
    );
    assert_eq!(btn.measure(300, 100), (120, 36));
    assert!(btn.hit_test(50, 35));
    assert!(!btn.hit_test(19, 35));
    assert!(!btn.hit_test(140, 35));

    let dirty_btn = render_ui_element(&mut surf, &btn);
    assert_eq!(dirty_btn, DirtyRect::new(20, 20, 120, 36));

    let toggle = ToggleSwitch::new(200, 26, true);
    assert_eq!(toggle.measure(100, 100), (44, 24));
    assert!(toggle.hit_test(220, 35));
    let dirty_toggle = toggle.draw_surface(&mut surf);
    assert_eq!(dirty_toggle, DirtyRect::new(200, 26, 44, 24));

    let input = TextInput::new(
        Rect {
            x: 20,
            y: 80,
            w: 240,
            h: 34,
        },
        "",
        "ssh-ed25519 AAAA...",
        true,
    );
    let dirty_in = render_ui_element(&mut surf, &input);
    assert_eq!(dirty_in, DirtyRect::new(20, 80, 240, 34));

    let progress = ProgressBar::new(20, 130, 200, 12, 65, 0x34D399FF, 0x059669FF);
    let pill = Pill::new(
        Rect {
            x: 240,
            y: 125,
            w: 80,
            h: 22,
        },
        11,
        0x1E293BFF,
        0x38BDF8FF,
        12,
        true,
        "Active",
    );
    let card = Card::glass(
        Rect {
            x: 16,
            y: 160,
            w: 180,
            h: 90,
        },
        14,
        0x0C1528DE,
        0xFFFFFF18,
    );
    let sq = AppSquircle::new(
        Rect {
            x: 210,
            y: 170,
            w: 48,
            h: 48,
        },
        ShellApp::Terminal,
    );
    let inst_sq = InstalledAppSquircle::new(
        Rect {
            x: 270,
            y: 170,
            w: 48,
            h: 48,
        },
        0,
        0x8B5CF6FF,
    );
    let kc = Keycap::new(
        Rect {
            x: 20,
            y: 260,
            w: 40,
            h: 30,
        },
        "Q",
        true,
    );
    let sug = SuggestionPill::new(
        Rect {
            x: 70,
            y: 260,
            w: 96,
            h: 26,
        },
        "dinoforge",
        true,
    );

    let mut frame = ModernFrame::new();
    emit_ui_element(&mut frame, &card);
    emit_ui_element(&mut frame, &progress);
    emit_ui_element(&mut frame, &pill);
    emit_ui_element(&mut frame, &sq);
    emit_ui_element(&mut frame, &inst_sq);
    emit_ui_element(&mut frame, &kc);
    emit_ui_element(&mut frame, &sug);
    assert!(frame.cmd_len >= 8);
    assert!(frame.text_len >= 3);

    // Combined surface dirty rect encloses all drawn elements and contains non-zero rendered pixels.
    let combined = surf.take_dirty();
    assert!(!combined.is_empty());
    assert!(combined.x <= 20 && combined.y <= 20);
    assert!(combined.w >= 240 && combined.h >= 94);
    assert!(fb.iter().any(|&px| px != 0));
}

#[test]
fn window_chrome_ui_element_includes_shadow_padding_in_dirty_rect() {
    let win_rect = Rect {
        x: 60,
        y: 50,
        w: 320,
        h: 220,
    };
    let win = ShellWindow {
        app: ShellApp::Settings,
        rect: win_rect,
        restore_rect: win_rect,
        open: true,
        minimized: false,
        maximized: false,
        layer_id: LAYER_WIN_BASE,
    };
    let chrome = WindowChrome::new(&win, true, true, true);
    assert_eq!(chrome.bounds(), win_rect);
    assert!(chrome.hit_test(100, 100));
    let dirty = chrome.dirty_rect(800, 600);
    assert_eq!(
        dirty,
        DirtyRect::new(
            60 - LAYER_SHADOW_PAD,
            50 - LAYER_SHADOW_PAD,
            320 + LAYER_SHADOW_PAD * 2,
            220 + LAYER_SHADOW_PAD * 2,
        )
    );
}
