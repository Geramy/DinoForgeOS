//! Integration tests for `DinoShell` native OS Window Handles (`ExternalWindowHost`):
//! - `DinoShell::allocate_external_window` across Desktop, Tablet, and Phone form factors
//! - Ring-buffer input routing (mouse, touch, keyboard, Swype, resize, OSK avoidance height, close)
//! - `DinoShell::dispatch_external_present` / `commit_present` dirty-rect tracking & layer flagging

use runtime_abi::syscall::{
    DeviceId, WIN_EV_CLOSE, WIN_EV_FOCUS, WIN_EV_KEY_BACKSPACE, WIN_EV_KEY_CHAR, WIN_EV_KEY_ENTER,
    WIN_EV_MOUSE_BUTTON, WIN_EV_MOUSE_MOVE, WIN_EV_OSK_HEIGHT, WIN_EV_RESIZE, WIN_EV_TOUCH_DOWN,
    WIN_FLAG_BGR8, WIN_FLAG_GLASS_CHROME, WIN_FLAG_LOOM_GPU, WIN_MOD_SWYPE, WindowEventMsg,
    WindowPresentMsg,
};
use runtime_loom_gfx::HardwareSurface;
use runtime_loom_ui::elements::window_chrome::{
    titlebar_rect, traffic_close_rect, traffic_max_rect, traffic_min_rect, window_body_rect,
};
use runtime_loom_ui::shell::{
    COMPOSITOR_PROTO_MAGIC, COMPOSITOR_SOCKET_PATH, WIN_REQ_CLOSE, WIN_REQ_CREATE, WindowCreateReq,
};
use runtime_loom_ui::{
    DinoShell, LAYER_SHADOW_PAD, LAYER_WIN_BASE, MAX_EXTERNAL_WINDOWS, ModernFrame, ShellAction,
    ShellApp, ShellMode, UiInputEvent, layer_dirty_bit,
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

#[test]
fn window_create_req_wire_abi_and_roundtrip() {
    assert_eq!(COMPOSITOR_SOCKET_PATH, "/run/loom-compositor.sock");
    assert_eq!(core::mem::size_of::<WindowCreateReq>(), 80);
    assert_eq!(core::mem::align_of::<WindowCreateReq>(), 4);

    let req = WindowCreateReq::new_create(
        "Firefox",
        1024,
        720,
        WIN_FLAG_BGR8 | WIN_FLAG_LOOM_GPU | WIN_FLAG_GLASS_CHROME,
    );
    assert_eq!(req.magic, COMPOSITOR_PROTO_MAGIC);
    assert_eq!(req.op, WIN_REQ_CREATE);
    assert_eq!(req.width, 1024);
    assert_eq!(req.height, 720);
    assert_eq!(req.title_str(), "Firefox");

    let decoded = WindowCreateReq::from_bytes(req.as_bytes()).expect("valid wire decode");
    assert_eq!(decoded, req);

    let mut bad = [0u8; 80];
    bad[0..4].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    assert!(WindowCreateReq::from_bytes(&bad).is_none());

    let close_req = WindowCreateReq::new_close(7);
    assert_eq!(close_req.op, WIN_REQ_CLOSE);
    assert_eq!(close_req.window_id, 7);
}

#[test]
fn external_window_integrates_liquid_glass_chrome_drag_focus_input_and_osk_avoidance() {
    let mut shell = DinoShell::new_with_mode(1280, 800, ShellMode::Desktop);
    // Built-in Terminal (2) and Monitor (3) are open; simulate kernel GfxCreateLayer id = 5
    // while DinoShell allocates chrome layer 4.
    let ext = shell
        .open_external_window_with_content_layer("Firefox", 720, 480, DeviceId(2), 5)
        .expect("integrated external window");
    assert_eq!(ext.layer_id, 5);
    assert!(shell.is_external_content_layer(5));
    assert_eq!(shell.focused_external_window_id(), Some(ext.window_id));
    assert_eq!(shell.focused_window_title(), "Firefox");

    let chrome_lid = shell.external_windows.find(ext.window_id).unwrap().chrome_layer_id;
    assert_eq!(chrome_lid, 4);

    // 1. Liquid Glass chrome renders with anti-aliased rounded corners and zero muddy halo
    let (_, _, lw, lh, vis, _) = shell.layer_placement(chrome_lid);
    assert!(vis && lw > 720 && lh > 480);
    let mut frame = ModernFrame::new();
    shell.compose_layer_into(chrome_lid, &mut frame);
    assert!(frame.texts().iter().any(|t| t.text == "Firefox"));

    let mut layer_buf = vec![0u32; (lw as usize) * (lh as usize)];
    let mut ls = HardwareSurface::new_alpha_layer(layer_buf.as_mut_ptr(), lw, lh, lw, true);
    ls.clear_transparent();
    for c in frame.cmds() {
        ls.execute_cmd(c);
    }
    assert_eq!(layer_buf[0] >> 24, 0, "outer shadow pad corner must remain transparent");
    let pad = LAYER_SHADOW_PAD as usize;
    assert!(
        (layer_buf[pad * (lw as usize) + pad] >> 24) < 130,
        "rounded corner outside 20px arc must only contain soft shadow"
    );

    // Drain initial WIN_EV_FOCUS(1)
    let f0 = shell.external_windows.pop_event(ext.window_id).unwrap();
    assert_eq!(f0.kind, WIN_EV_FOCUS);
    assert_eq!(f0.a, 1);

    // 2. Titlebar drag returns TranslateOnly and updates content_layer_placement cleanly!
    let (bx0, by0, bw0, bh0, bvis0, _) = shell.external_content_layer_placement(5).unwrap();
    assert!(bvis0 && bw0 == 720 && bh0 == 480);
    let win_r = shell.external_windows.find(ext.window_id).unwrap().rect;
    let tb = titlebar_rect(win_r);
    assert_eq!(
        shell.handle_event(UiInputEvent::MouseMove {
            x: tb.x + 120,
            y: tb.y + 12,
        }),
        ShellAction::CursorMoved
    );
    assert_eq!(
        shell.handle_event(UiInputEvent::MouseButton {
            left: true,
            pressed: true,
        }),
        ShellAction::TranslateOnly
    );
    assert_eq!(
        shell.handle_event(UiInputEvent::MouseMove {
            x: tb.x + 180,
            y: tb.y + 42,
        }),
        ShellAction::TranslateOnly
    );
    assert_eq!(
        shell.handle_event(UiInputEvent::MouseButton {
            left: true,
            pressed: false,
        }),
        ShellAction::TranslateOnly
    );
    let (bx1, by1, _, _, _, _) = shell.external_content_layer_placement(5).unwrap();
    assert_eq!((bx1, by1), (bx0 + 60, by0 + 30));

    // 3. Mouse & Keyboard (including 'k'!) forward into external window body in local coords
    let _ = shell.handle_event(UiInputEvent::MouseMove {
        x: bx1 + 25,
        y: by1 + 40,
    });
    let _ = shell.handle_event(UiInputEvent::MouseButton {
        left: true,
        pressed: true,
    });
    let _ = shell.handle_event(UiInputEvent::MouseButton {
        left: true,
        pressed: false,
    });
    let _ = shell.handle_event(UiInputEvent::KeyChar(b'k'));
    let _ = shell.handle_event(UiInputEvent::KeyBackspace);
    let _ = shell.handle_event(UiInputEvent::KeyEnter);

    // Clicking body on Desktop with physical keyboard MUST NOT pop OSK
    assert!(!shell.osk_visible);

    let ev_mv = shell.external_windows.pop_event(ext.window_id).unwrap();
    assert_eq!(ev_mv.kind, WIN_EV_MOUSE_MOVE);
    assert_eq!((ev_mv.a, ev_mv.b), (25, 40));

    let ev_mv2 = shell.external_windows.pop_event(ext.window_id).unwrap();
    assert_eq!(ev_mv2.kind, WIN_EV_MOUSE_MOVE);
    let ev_down = shell.external_windows.pop_event(ext.window_id).unwrap();
    assert_eq!((ev_down.kind, ev_down.a, ev_down.b), (WIN_EV_MOUSE_BUTTON, 0, 1));
    let ev_up = shell.external_windows.pop_event(ext.window_id).unwrap();
    assert_eq!((ev_up.kind, ev_up.a, ev_up.b), (WIN_EV_MOUSE_BUTTON, 0, 0));

    let ev_k = shell.external_windows.pop_event(ext.window_id).unwrap();
    assert_eq!((ev_k.kind, ev_k.a), (WIN_EV_KEY_CHAR, b'k' as u32));
    assert_eq!(
        shell.external_windows.pop_event(ext.window_id).unwrap().kind,
        WIN_EV_KEY_BACKSPACE
    );
    assert_eq!(
        shell.external_windows.pop_event(ext.window_id).unwrap().kind,
        WIN_EV_KEY_ENTER
    );

    // 4. OSK keyboard avoidance lifts focused external window ABOVE osk_rect().y & sends WIN_EV_OSK_HEIGHT
    shell.set_osk_visible(true, true);
    let osk_top = shell.osk_rect().y;
    let (_, by_avoid, _, bh_avoid, _, _) = shell.external_content_layer_placement(5).unwrap();
    assert!(by_avoid + bh_avoid <= osk_top);
    let ev_osk = shell.external_windows.pop_event(ext.window_id).unwrap();
    assert_eq!(ev_osk.kind, WIN_EV_OSK_HEIGHT);
    assert!(ev_osk.a > 0 && ev_osk.b == 1);

    // Physical keyboard key dismisses non-pinned OSK cleanly
    shell.set_osk_visible(false, false);
    let _ = shell.external_windows.pop_event(ext.window_id); // drain OSK hide
    shell.set_osk_visible(true, false);
    let _ = shell.external_windows.pop_event(ext.window_id); // drain OSK show
    let _ = shell.handle_event(UiInputEvent::KeyChar(b'a'));
    assert!(!shell.osk_visible);
    let ev_osk_hide = shell.external_windows.pop_event(ext.window_id).unwrap();
    assert_eq!((ev_osk_hide.kind, ev_osk_hide.a, ev_osk_hide.b), (WIN_EV_OSK_HEIGHT, 0, 0));
    let _ = shell.external_windows.pop_event(ext.window_id); // 'a'

    // 5. Green traffic light maximizes and sends WIN_EV_RESIZE
    let cur_r = shell.windows[shell.win_count - 1].rect;
    let max_btn = traffic_max_rect(cur_r);
    let _ = shell.handle_event(UiInputEvent::TouchDown {
        x: max_btn.x + 8,
        y: max_btn.y + 8,
    });
    let ev_res = shell.external_windows.pop_event(ext.window_id).unwrap();
    assert_eq!(ev_res.kind, WIN_EV_RESIZE);
    let max_body = window_body_rect(shell.windows[shell.win_count - 1].rect);
    assert_eq!((ev_res.a, ev_res.b), (max_body.w, max_body.h));
    // Before backing VMO/layer is reallocated, clamped_present_blit prevents OOB stride/bounds!
    let pre_clamp = shell
        .external_windows
        .clamped_present_blit(WindowPresentMsg {
            window_id: ext.window_id,
            layer_id: ext.layer_id,
            dmg_x: 0,
            dmg_y: 0,
            dmg_w: max_body.w,
            dmg_h: max_body.h,
            loom_gpu_submitted: 0,
            frame_seq: 10,
        })
        .expect("clamped blit against pre-resize backing");
    assert_eq!(pre_clamp, (5, 720, 0, 0, 720, 480));
    // Once WindowServer reallocates surface_vmo & recreates GfxLayerSlot, backing matches max_body!
    assert!(shell.external_windows.update_window_backing(
        ext.window_id,
        8,
        runtime_abi::syscall::CapId(99),
        max_body.w,
        max_body.h,
    ));
    let post_clamp = shell
        .external_windows
        .clamped_present_blit(WindowPresentMsg {
            window_id: ext.window_id,
            layer_id: 8,
            dmg_x: 0,
            dmg_y: 0,
            dmg_w: max_body.w,
            dmg_h: max_body.h,
            loom_gpu_submitted: 0,
            frame_seq: 11,
        })
        .expect("post-backing blit");
    assert_eq!(post_clamp, (8, max_body.w, 0, 0, max_body.w, max_body.h));
    assert!(shell.external_windows.update_window_backing(
        ext.window_id,
        5,
        ext.surface_vmo,
        720,
        480,
    ));

    // 6. Yellow traffic light minimizes (hides content layer & unfocuses); focusing restores
    let min_btn = traffic_min_rect(shell.windows[shell.win_count - 1].rect);
    let _ = shell.handle_event(UiInputEvent::TouchDown {
        x: min_btn.x + 8,
        y: min_btn.y + 8,
    });
    assert!(!shell.external_content_layer_placement(5).unwrap().4);
    let ev_unfocus = shell.external_windows.pop_event(ext.window_id).unwrap();
    assert_eq!((ev_unfocus.kind, ev_unfocus.a), (WIN_EV_FOCUS, 0));

    // Restore window and click Red close traffic light -> emits CloseExternalWindow & WIN_EV_CLOSE
    shell.windows[shell.win_count - 1].minimized = false;
    let close_btn = traffic_close_rect(shell.windows[shell.win_count - 1].rect);
    assert_eq!(
        shell.handle_event(UiInputEvent::TouchDown {
            x: close_btn.x + 8,
            y: close_btn.y + 8,
        }),
        ShellAction::CloseExternalWindow(ext.window_id)
    );
    assert_eq!(shell.external_windows.active_count(), 0);
    assert_eq!(
        shell.external_windows.pop_event(ext.window_id).unwrap().kind,
        WIN_EV_CLOSE
    );
    assert_ne!(shell.focused_app(), Some(ShellApp::Browser));
}

#[test]
fn clamp_external_content_size_prevents_post_alloc_stride_mismatch() {
    let mut shell = DinoShell::new_with_mode(1280, 800, ShellMode::Desktop);
    let (cw, ch) = shell.clamp_external_content_size(1280, 800);
    assert!(cw < 1280 && ch < 800);
    let h = shell
        .open_external_window_with_content_layer("Nightly", cw, ch, DeviceId(2), 7)
        .expect("clamped external window");
    assert_eq!((h.width, h.height, h.stride_pixels), (cw, ch, cw));
    let (_, _, bw, bh, vis, _) = shell.external_content_layer_placement(7).unwrap();
    assert!(vis);
    assert_eq!((bw, bh), (cw, ch));
    // Only initial WIN_EV_FOCUS(1) queued; zero spurious WIN_EV_RESIZE mismatch!
    let ev0 = shell.external_windows.pop_event(h.window_id).unwrap();
    assert_eq!(ev0.kind, WIN_EV_FOCUS);
    assert!(shell.external_windows.pop_event(h.window_id).is_none());
}
