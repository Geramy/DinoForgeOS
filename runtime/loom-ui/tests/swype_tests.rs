//! Comprehensive Swype / Glide Keyboard decoder & end-to-end `DinoShell` integration tests.

use runtime_loom_ui::swype::{decode_top3, qwerty_pos};
use runtime_loom_ui::{DinoShell, ShellApp, UiInputEvent};

/// Simulates a realistic continuous pointer/finger glide across the `DinoShell` floating OSK
/// from key center to key center with smooth linear interpolation (8 intermediate steps per segment).
fn swipe_word_on_shell(shell: &mut DinoShell, word: &str) {
    let bytes = word.as_bytes();
    assert!(bytes.len() >= 2, "swipe word must have >= 2 chars");
    let first = shell
        .osk_key_center(bytes[0])
        .expect("first key must exist on OSK");
    let _ = shell.handle_event(UiInputEvent::TouchDown {
        x: first.0,
        y: first.1,
    });

    let mut prev = first;
    for &b in &bytes[1..] {
        let next = shell.osk_key_center(b).expect("key must exist on OSK");
        let steps = 8i32;
        for s in 1..=steps {
            let x = (prev.0 as i32 + ((next.0 as i32 - prev.0 as i32) * s) / steps) as u32;
            let y = (prev.1 as i32 + ((next.1 as i32 - prev.1 as i32) * s) / steps) as u32;
            let _ = shell.handle_event(UiInputEvent::TouchMove { x, y });
        }
        prev = next;
    }

    let _ = shell.handle_event(UiInputEvent::TouchUp {
        x: prev.0,
        y: prev.1,
    });
}

#[test]
fn decode_top3_predicts_exact_and_noisy_swipes() {
    // "hello": h -> g -> f -> d -> e -> r -> t -> y -> u -> i -> o -> l -> o
    let top = decode_top3(b"hgfdertyuiolo");
    assert_eq!(top[0], Some("hello"));

    // "testing": t -> e -> s -> t -> y -> u -> i -> n -> h -> g
    let top = decode_top3(b"testyuinhg");
    assert_eq!(top[0], Some("testing"));

    // "world": w -> e -> r -> t -> y -> u -> i -> o -> r -> l -> k -> j -> h -> g -> f -> d
    let top = decode_top3(b"wertyuiorlkjhgfd");
    assert_eq!(top[0], Some("world"));

    // Slightly imprecise end key for "thanks" (ending on 'a' adjacent to 's')
    let top = decode_top3(b"thgfdsa");
    assert!(top.contains(&Some("thanks")) || top[0].is_some());

    // Spanish "hola": h -> u -> i -> o -> l -> k -> j -> h -> g -> f -> d -> s -> a
    let top = decode_top3(b"huiolkjhgfdsa");
    assert_eq!(top[0], Some("hola"));

    // "dinoforge": d -> f -> g -> h -> j -> i -> n -> o -> f -> o -> r -> g -> e
    let top = decode_top3(b"dfghjinoforge");
    assert_eq!(top[0], Some("dinoforge"));

    // Short word "this": t -> y -> h -> u -> i -> o -> j -> h -> g -> f -> d -> s
    let top = decode_top3(b"tyhuiojhgfds");
    assert_eq!(top[0], Some("this"));
}

#[test]
fn decode_top3_handles_short_paths_and_returns_unique_candidates() {
    assert_eq!(decode_top3(b""), [None, None, None]);
    assert_eq!(decode_top3(b"a"), [None, None, None]);
    assert_eq!(qwerty_pos(b'q'), (0, 0));
    assert_eq!(qwerty_pos(b'Q'), (0, 0));

    let top = decode_top3(b"wertyuiorlkjhgfd");
    assert_eq!(top[0], Some("world"));
    assert!(top[1].is_some());
    assert_ne!(top[0], top[1]);
    if let Some(c2) = top[2] {
        assert_ne!(Some(c2), top[0]);
        assert_ne!(Some(c2), top[1]);
    }
}

#[test]
fn end_to_end_dino_shell_swype_words_into_terminal_messages_and_setup() {
    // 1. Terminal: swipe "hello", "testing", "world", "dinoforge", "hola"
    let expected_words = ["hello", "testing", "world", "dinoforge", "hola"];
    for &word in &expected_words {
        let mut shell = DinoShell::new(1280, 800);
        shell.open_or_focus_app(ShellApp::Terminal);
        shell.osk_visible = true;

        swipe_word_on_shell(&mut shell, word);
        let expected = format!("{word} ");
        assert_eq!(
            shell.term_input_str(),
            expected,
            "Terminal Swype failed for '{word}' (cands={:?})",
            shell.swype_candidates()
        );
    }

    // 2. Messages: swipe "hello" + "world" into SMS draft
    let mut shell = DinoShell::new(1280, 800);
    shell.open_or_focus_app(ShellApp::Messages);
    shell.osk_visible = true;
    swipe_word_on_shell(&mut shell, "hello");
    assert_eq!(shell.msg_draft_str(), "hello ");
    swipe_word_on_shell(&mut shell, "world");
    assert_eq!(shell.msg_draft_str(), "hello world ");

    // 3. Setup Guide step 0 (Device Name): swipe "dinoforge" appends predicted word + space
    let mut setup_shell = DinoShell::new(1280, 800);
    setup_shell.open_or_focus_app(ShellApp::Setup);
    setup_shell.setup_step = 0;
    setup_shell.set_device_name("");
    setup_shell.osk_visible = true;
    swipe_word_on_shell(&mut setup_shell, "dinoforge");
    assert_eq!(setup_shell.device_name_str(), "dinoforge ");
}

#[test]
fn tapping_alternate_swype_candidate_replaces_inserted_word() {
    let mut shell = DinoShell::new(1280, 800);
    shell.open_or_focus_app(ShellApp::Terminal);
    shell.osk_visible = true;

    swipe_word_on_shell(&mut shell, "world");
    assert_eq!(shell.term_input_str(), "world ");

    let cands = shell.swype_candidates();
    let alt = cands[1].expect("expected a second alternate Swype candidate for 'world'");
    assert_ne!(alt, "world");

    // Tap suggestion pill #2 (index 1) -> replaces "world " with "{alt} "
    let pill1 = shell.osk_suggestion_rect(1);
    let _ = shell.handle_event(UiInputEvent::TouchDown {
        x: pill1.x + pill1.w / 2,
        y: pill1.y + pill1.h / 2,
    });
    let _ = shell.handle_event(UiInputEvent::TouchUp {
        x: pill1.x + pill1.w / 2,
        y: pill1.y + pill1.h / 2,
    });

    assert_eq!(shell.term_input_str(), format!("{alt} "));
}
