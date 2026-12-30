use runtime_loom_ui::{DinoShell, ShellAction, UiInputEvent};

#[test]
fn side_buttons_change_volume_and_lock_only_on_press() {
    let mut shell = DinoShell::new(1280, 720);
    let original_volume = shell.volume_pct;
    assert!(matches!(
        shell.handle_event(UiInputEvent::SideButton {
            button: 2,
            pressed: false,
        }),
        ShellAction::None
    ));
    assert_eq!(shell.volume_pct, original_volume);

    assert!(matches!(
        shell.handle_event(UiInputEvent::SideButton {
            button: 2,
            pressed: true,
        }),
        ShellAction::Redraw
    ));
    assert_eq!(shell.volume_pct, original_volume + 5);
    assert!(matches!(
        shell.handle_event(UiInputEvent::SideButton {
            button: 3,
            pressed: true,
        }),
        ShellAction::Redraw
    ));
    assert_eq!(shell.volume_pct, original_volume);

    assert!(!shell.locked);
    assert!(matches!(
        shell.handle_event(UiInputEvent::SideButton {
            button: 1,
            pressed: true,
        }),
        ShellAction::Redraw
    ));
    assert!(shell.locked);
}
