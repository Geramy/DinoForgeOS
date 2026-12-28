//! Integration tests for `DinoShell` native OS Window Handles (`ExternalWindowHost`):
//! - `DinoShell::allocate_external_window` across Desktop, Tablet, and Phone form factors
//! - Ring-buffer input routing (mouse, touch, keyboard, Swype, resize, OSK avoidance height, close)
//! - `DinoShell::dispatch_external_present` / `commit_present` dirty-rect tracking & layer flagging

use runtime_abi::syscall::{
    DeviceId, WIN_EV_CLOSE, WIN_EV_KEY_CHAR, WIN_EV_MOUSE_MOVE, WIN_EV_OSK_HEIGHT, WIN_EV_RESIZE,
    WIN_EV_TOUCH_DOWN, WIN_FLAG_BGR8, WIN_FLAG_GLASS_CHROME, WIN_FLAG_LOOM_GPU, WIN_MOD_SWYPE,
    WindowEventMsg, WindowPresentMsg,
};
use runtime_loom_ui::{
    DinoShell, LAYER_WIN_BASE, MAX_EXTERNAL_WINDOWS, ShellMode, layer_dirty_bit,
};

#[test]
fn allocate_external_window_respects_form_factor_and_slot_capacity() {
    let mut shell = DinoShell::new_with_mode(1280, 800, ShellMode::Desktop);
    shell.dirty_layers = 0;

    let firefox = shell
        .allocate_external_window("Firefox", 1024, 720, DeviceId(3))
        .expect("must allocate Firefox window handle");
    assert_eq!(firefox.window_id, 1);
    // Built-in Terminal (2) and Monitor (3) are open; external window gets free layer 4
    assert_eq!(firefox.layer_id, LAYER_WIN_BASE + 2);
    assert_eq!(firefox.width, 1024);
    assert_eq!(firefox.height, 720);
    assert_eq!(firefox.stride_pixels, 1024);
    assert_eq!(firefox.scale_milli, 1000);
    assert_eq!(firefox.form_factor, 0);
    assert_eq!(
        firefox.flags,
        WIN_FLAG_BGR8 | WIN_FLAG_LOOM_GPU | WIN_FLAG_GLASS_CHROME
    );
    assert_ne!(firefox.surface_vmo.0, 0);
    assert_ne!(firefox.event_channel.0, 0);
    assert_ne!(firefox.present_channel.0, 0);
    assert_ne!(shell.dirty_layers & layer_dirty_bit(firefox.layer_id), 0);

    let slot = shell
        .external_windows
        .find(firefox.window_id)
        .expect("active Firefox slot");
    assert_eq!(slot.title_str(), "Firefox");

    // Fill remaining 7 slots up to MAX_EXTERNAL_WINDOWS (8 total)
    for i in 1..MAX_EXTERNAL_WINDOWS {
        let h = shell
            .allocate_external_window("Client", 640, 480, DeviceId::INVALID)
            .expect("must allocate within 8-slot budget");
        assert_eq!(h.flags, WIN_FLAG_BGR8 | WIN_FLAG_GLASS_CHROME);
        assert_eq!(shell.external_windows.active_count(), i + 1);
    }
    // 9th simultaneous external window is cleanly rejected
    assert!(
        shell
            .allocate_external_window("Overflow", 400, 300, DeviceId::INVALID)
            .is_none()
    );

    // Phone form factor reports form_factor == 2 and HiDPI scale 2000
    let mut phone = DinoShell::new_with_mode(412, 915, ShellMode::Phone);
    let ph = phone
        .allocate_external_window("Firefox Mobile", 412, 860, DeviceId(1))
        .expect("phone external handle");
    assert_eq!(ph.form_factor, 2);
    assert_eq!(ph.scale_milli, 2000);
}

#[test]
fn external_window_routes_mouse_touch_swype_resize_osk_and_close_events() {
    let mut shell = DinoShell::new_with_mode(1280, 800, ShellMode::Desktop);
    let h = shell
        .allocate_external_window("Firefox", 1024, 700, DeviceId(2))
        .expect("allocate Firefox");

    // 1. Mouse move
    assert!(shell.external_windows.push_shell_input(
        h.window_id,
        WindowEventMsg {
            kind: WIN_EV_MOUSE_MOVE,
            window_id: 0, // host fills window_id automatically
            a: 320,
            b: 240,
            mods: 0,
            _pad: 0,
            timestamp_ns: 100,
        },
    ));

    // 2. Touch down
    assert!(shell.external_windows.push_shell_input(
        h.window_id,
        WindowEventMsg {
            kind: WIN_EV_TOUCH_DOWN,
            window_id: h.window_id,
            a: 410,
            b: 512,
            mods: 0,
            _pad: 0,
            timestamp_ns: 200,
        },
    ));

    // 3. Keyboard char
    assert!(shell.external_windows.push_shell_input(
        h.window_id,
        WindowEventMsg {
            kind: WIN_EV_KEY_CHAR,
            window_id: h.window_id,
            a: b'g' as u32,
            b: 0,
            mods: 0,
            _pad: 0,
            timestamp_ns: 300,
        },
    ));

    // 4. Swype committed word streamed as WIN_MOD_SWYPE key events
    assert_eq!(shell.external_windows.push_swype_word(h.window_id, "hi", 400), 2);

    // 5. Resize updates handle dimensions and enqueues WIN_EV_RESIZE
    assert!(shell.external_windows.resize_window(h.window_id, 1200, 760));
    let updated = shell.external_windows.find(h.window_id).unwrap().handle;
    assert_eq!(updated.width, 1200);
    assert_eq!(updated.height, 760);
    assert_eq!(updated.stride_pixels, 1200);

    // 6. OSK toggle broadcasts WIN_EV_OSK_HEIGHT for iOS/Android-style keyboard avoidance
    shell.set_osk_visible(true, true);
    let expected_osk_h = shell.osk_rect().h;
    assert!(expected_osk_h > 0);

    // 7. Close enqueues final WIN_EV_CLOSE and deactivates the slot
    assert!(shell.external_windows.close_window(h.window_id));
    assert_eq!(shell.external_windows.active_count(), 0);
    assert!(shell.external_windows.find(h.window_id).is_none());
    // Closing twice returns false; pushing new events to a closed window returns false
    assert!(!shell.external_windows.close_window(h.window_id));
    assert!(!shell.external_windows.push_shell_input(
        h.window_id,
        WindowEventMsg::empty(),
    ));

    // Drain events in strict FIFO order and verify every single one
    let e0 = shell.external_windows.pop_event(h.window_id).unwrap();
    assert_eq!(e0.kind, WIN_EV_MOUSE_MOVE);
    assert_eq!(e0.window_id, h.window_id);
    assert_eq!((e0.a, e0.b), (320, 240));

    let e1 = shell.external_windows.pop_event(h.window_id).unwrap();
    assert_eq!(e1.kind, WIN_EV_TOUCH_DOWN);
    assert_eq!((e1.a, e1.b), (410, 512));

    let e2 = shell.external_windows.pop_event(h.window_id).unwrap();
    assert_eq!(e2.kind, WIN_EV_KEY_CHAR);
    assert_eq!(e2.a, b'g' as u32);

    let e3a = shell.external_windows.pop_event(h.window_id).unwrap();
    assert_eq!(e3a.kind, WIN_EV_KEY_CHAR);
    assert_eq!(e3a.a, b'h' as u32);
    assert_eq!(e3a.mods, WIN_MOD_SWYPE);

    let e3b = shell.external_windows.pop_event(h.window_id).unwrap();
    assert_eq!(e3b.kind, WIN_EV_KEY_CHAR);
    assert_eq!(e3b.a, b'i' as u32);
    assert_eq!(e3b.mods, WIN_MOD_SWYPE);

    let e4 = shell.external_windows.pop_event(h.window_id).unwrap();
    assert_eq!(e4.kind, WIN_EV_RESIZE);
    assert_eq!((e4.a, e4.b), (1200, 760));

    let e5 = shell.external_windows.pop_event(h.window_id).unwrap();
    assert_eq!(e5.kind, WIN_EV_OSK_HEIGHT);
    assert_eq!((e5.a, e5.b), (expected_osk_h, 1));

    let e6 = shell.external_windows.pop_event(h.window_id).unwrap();
    assert_eq!(e6.kind, WIN_EV_CLOSE);

    assert!(shell.external_windows.pop_event(h.window_id).is_none());
}

#[test]
fn dispatch_external_present_accumulates_damage_and_sets_dirty_layer_bit() {
    let mut shell = DinoShell::new_with_mode(1280, 800, ShellMode::Desktop);
    let h = shell
        .allocate_external_window("Firefox", 800, 600, DeviceId(5))
        .expect("allocate Firefox");

    // Clear initial dirty flags to verify commit_present re-marks ONLY this layer
    shell.dirty_layers = 0;
    let _ = shell.external_windows.take_dirty_layer_mask();

    // First partial dirty-rect commit
    assert!(shell.dispatch_external_present(WindowPresentMsg {
        window_id: h.window_id,
        layer_id: h.layer_id,
        dmg_x: 16,
        dmg_y: 24,
        dmg_w: 200,
        dmg_h: 120,
        loom_gpu_submitted: 1,
        frame_seq: 1,
    }));
    assert_eq!(shell.dirty_layers, layer_dirty_bit(h.layer_id));

    // Second partial dirty-rect commit unions cleanly and increments frame counter
    shell.dirty_layers = 0;
    assert!(shell.dispatch_external_present(WindowPresentMsg {
        window_id: h.window_id,
        layer_id: h.layer_id,
        dmg_x: 180,
        dmg_y: 100,
        dmg_w: 300,
        dmg_h: 100,
        loom_gpu_submitted: 0,
        frame_seq: 2,
    }));
    assert_eq!(shell.dirty_layers, layer_dirty_bit(h.layer_id));

    let slot = shell.external_windows.find(h.window_id).unwrap();
    assert_eq!(slot.frame_count, 2);
    assert_eq!(slot.last_frame_seq, 2);
    assert!(!slot.last_loom_gpu_submitted);
    assert!(slot.dirty);
    // Union of (16,24,200,120) [16..216, 24..144] and (180,100,300,100) [180..480, 100..200]
    // => (16, 24, 464, 176)
    assert_eq!(slot.last_damage, Some((16, 24, 464, 176)));

    // Mismatched layer_id or unknown window_id is rejected
    assert!(!shell.dispatch_external_present(WindowPresentMsg {
        window_id: h.window_id,
        layer_id: h.layer_id + 1,
        dmg_x: 0,
        dmg_y: 0,
        dmg_w: 10,
        dmg_h: 10,
        loom_gpu_submitted: 0,
        frame_seq: 3,
    }));
    assert!(!shell.dispatch_external_present(WindowPresentMsg {
        window_id: 999,
        layer_id: h.layer_id,
        dmg_x: 0,
        dmg_y: 0,
        dmg_w: 10,
        dmg_h: 10,
        loom_gpu_submitted: 0,
        frame_seq: 4,
    }));
}
