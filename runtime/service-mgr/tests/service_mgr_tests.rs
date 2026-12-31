use runtime_service_mgr::{
    CallerIdentity, DenyReason, IpcAccessDecision, IpcBroker, MAX_SERVICES, PowerClass, PowerMode,
    PowerState, PromptReason, RestartPolicy, SSHD_UNIT_ID, ServiceState, ServiceSupervisor,
    ServiceUnit, ServiceVisibility, SshAuthMode, StateTransition, SupervisorError, ThrottleAction,
    UnitParseError, compute_backoff_ms, default_sshd_unit, evaluate_power, parse_hex_sha256,
    parse_ssh_grant, parse_unit_toml, upsert_ssh_grant,
};

const PUB_SYS_HEX: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const PUB_A_HEX: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PUB_B_HEX: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn key_from_byte(b: u8) -> [u8; 32] {
    [b; 32]
}

#[test]
fn toml_unit_parsing_full_and_validation() {
    let toml = format!(
        r#"
# DinoForgeOS service unit
[service]
name = "sessiond"
exec = "/services/sessiond"
after = ["userd", "netd"] # dependency list
power_class = "critical"
restart_policy = "always"
visibility = "system_only"
owner_uid = 0
publisher_key_sha256 = "{PUB_SYS_HEX}"
required_caps = 0x15
cpu_quota_pct = 90
wake_interval_ms = 250
"#
    );

    let unit = parse_unit_toml(&toml).expect("valid service unit should parse");
    assert_eq!(unit.name_str(), "sessiond");
    assert_eq!(unit.exec_str(), "/services/sessiond");
    assert_eq!(unit.dep_count(), 2);
    assert_eq!(unit.dep_str(0), Some("userd"));
    assert_eq!(unit.dep_str(1), Some("netd"));
    assert_eq!(unit.power_class, PowerClass::Critical);
    assert_eq!(unit.restart_policy, RestartPolicy::Always);
    assert_eq!(unit.visibility, ServiceVisibility::SystemOnly);
    assert_eq!(unit.owner_uid, 0);
    assert_eq!(unit.publisher_key_sha256, parse_hex_sha256(PUB_SYS_HEX).unwrap());
    assert_eq!(unit.required_caps, 0x15);
    assert_eq!(unit.cpu_quota_pct, 90);
    assert_eq!(unit.wake_interval_ms, 250);

    // Missing required fields or bad values must fail cleanly
    assert_eq!(
        parse_unit_toml("exec = \"/services/x\""),
        Err(UnitParseError::MissingName)
    );
    assert_eq!(
        parse_unit_toml("name = \"x\""),
        Err(UnitParseError::MissingExec)
    );
    assert_eq!(
        parse_unit_toml("name = \"x\"\nexec = \"/bin/x\"\ncpu_quota_pct = 0"),
        Err(UnitParseError::InvalidQuota)
    );
    assert_eq!(
        parse_unit_toml("name = \"x\"\nexec = \"/bin/x\"\npublisher_key_sha256 = \"deadbeef\""),
        Err(UnitParseError::InvalidSha256Hex)
    );
}

#[test]
fn dag_topological_order_and_cycle_detection() {
    let mut sup = ServiceSupervisor::new();

    // Register out of dependency order: cloudsync -> indexer -> sessiond -> userd
    let cloudsync = parse_unit_toml(
        r#"
        name = "cloudsync"
        exec = "/services/cloudsync"
        after = ["indexer", "userd"]
        power_class = "opportunistic"
        "#,
    )
    .unwrap();
    let indexer = parse_unit_toml(
        r#"
        name = "indexer"
        exec = "/services/indexer"
        after = ["sessiond"]
        power_class = "background"
        "#,
    )
    .unwrap();
    let sessiond = parse_unit_toml(
        r#"
        name = "sessiond"
        exec = "/services/sessiond"
        after = ["userd"]
        power_class = "critical"
        "#,
    )
    .unwrap();
    let userd = parse_unit_toml(
        r#"
        name = "userd"
        exec = "/services/userd"
        power_class = "critical"
        "#,
    )
    .unwrap();

    sup.register(cloudsync).unwrap();
    sup.register(indexer).unwrap();
    sup.register(sessiond).unwrap();
    sup.register(userd).unwrap();

    let mut order = [0usize; MAX_SERVICES];
    let count = sup.compute_start_order(&mut order).unwrap();
    assert_eq!(count, 4);

    let names: Vec<&str> = order[..count]
        .iter()
        .map(|&i| sup.get(i).unwrap().unit.name_str())
        .collect();
    assert_eq!(names, vec!["userd", "sessiond", "indexer", "cloudsync"]);

    // Missing dependency must be detected
    let mut sup_missing = ServiceSupervisor::new();
    sup_missing
        .register(
            parse_unit_toml(
                r#"
                name = "orphan"
                exec = "/services/orphan"
                after = ["ghost"]
                "#,
            )
            .unwrap(),
        )
        .unwrap();
    assert_eq!(
        sup_missing.compute_start_order(&mut order),
        Err(SupervisorError::MissingDependency {
            service_idx: 0,
            dep_idx: 0,
        })
    );

    // Cycle A -> B -> A must be detected
    let mut sup_cycle = ServiceSupervisor::new();
    sup_cycle
        .register(
            parse_unit_toml("name = \"a\"\nexec = \"/services/a\"\nafter = [\"b\"]").unwrap(),
        )
        .unwrap();
    sup_cycle
        .register(
            parse_unit_toml("name = \"b\"\nexec = \"/services/b\"\nafter = [\"a\"]").unwrap(),
        )
        .unwrap();
    assert_eq!(
        sup_cycle.compute_start_order(&mut order),
        Err(SupervisorError::DependencyCycle)
    );
}

#[test]
fn power_and_thermal_throttling_matrix() {
    let balanced_ac = PowerState {
        mode: PowerMode::Balanced,
        battery_pct: 80,
        charging: true,
        thermal_throttled: false,
    };
    let balanced_batt = PowerState {
        mode: PowerMode::Balanced,
        battery_pct: 50,
        charging: false,
        thermal_throttled: false,
    };
    let low_batt_unplugged = PowerState {
        mode: PowerMode::Balanced,
        battery_pct: 14,
        charging: false,
        thermal_throttled: false,
    };
    let saver_batt = PowerState {
        mode: PowerMode::BatterySaver,
        battery_pct: 40,
        charging: false,
        thermal_throttled: false,
    };
    let ultra_ac = PowerState {
        mode: PowerMode::UltraSaver,
        battery_pct: 90,
        charging: true,
        thermal_throttled: false,
    };
    let thermal_hot = PowerState {
        mode: PowerMode::Balanced,
        battery_pct: 80,
        charging: true,
        thermal_throttled: true,
    };

    // Critical NEVER throttles or pauses, even in UltraSaver or thermal throttle
    for st in [balanced_ac, low_batt_unplugged, ultra_ac, thermal_hot] {
        let d = evaluate_power(PowerClass::Critical, 100, 1000, st);
        assert_eq!(d.run_state, ThrottleAction::RunFull);
        assert_eq!(d.effective_cpu_quota_pct, 100);
        assert_eq!(d.effective_wake_ms, 1000);
    }

    // Interactive: 100% in Balanced, 60% in BatterySaver, 30% in UltraSaver
    let i_bal = evaluate_power(PowerClass::Interactive, 100, 1000, balanced_batt);
    assert_eq!(i_bal.run_state, ThrottleAction::RunFull);
    assert_eq!(i_bal.effective_cpu_quota_pct, 100);

    let i_saver = evaluate_power(PowerClass::Interactive, 100, 1000, saver_batt);
    assert_eq!(i_saver.run_state, ThrottleAction::RunThrottled);
    assert_eq!(i_saver.effective_cpu_quota_pct, 60);

    let i_ultra = evaluate_power(PowerClass::Interactive, 100, 1000, ultra_ac);
    assert_eq!(i_ultra.run_state, ThrottleAction::RunThrottled);
    assert_eq!(i_ultra.effective_cpu_quota_pct, 30);

    // Background: 50% in Balanced, 15% in BatterySaver, Paused in UltraSaver or <15% unplugged
    let b_bal = evaluate_power(PowerClass::Background, 100, 1000, balanced_batt);
    assert_eq!(b_bal.run_state, ThrottleAction::RunThrottled);
    assert_eq!(b_bal.effective_cpu_quota_pct, 50);

    let b_saver = evaluate_power(PowerClass::Background, 100, 1000, saver_batt);
    assert_eq!(b_saver.run_state, ThrottleAction::RunThrottled);
    assert_eq!(b_saver.effective_cpu_quota_pct, 15);

    let b_low = evaluate_power(PowerClass::Background, 100, 1000, low_batt_unplugged);
    assert_eq!(b_low.run_state, ThrottleAction::Paused);
    assert_eq!(b_low.effective_cpu_quota_pct, 0);

    let b_ultra = evaluate_power(PowerClass::Background, 100, 1000, ultra_ac);
    assert_eq!(b_ultra.run_state, ThrottleAction::Paused);
    assert_eq!(b_ultra.effective_cpu_quota_pct, 0);

    // Opportunistic: runs ONLY when charging; Paused whenever on battery
    let o_ac = evaluate_power(PowerClass::Opportunistic, 80, 5000, balanced_ac);
    assert_eq!(o_ac.run_state, ThrottleAction::RunFull);
    assert_eq!(o_ac.effective_cpu_quota_pct, 80);

    let o_batt = evaluate_power(PowerClass::Opportunistic, 80, 5000, balanced_batt);
    assert_eq!(o_batt.run_state, ThrottleAction::Paused);
    assert_eq!(o_batt.effective_cpu_quota_pct, 0);

    // Thermal throttling halves non-critical quotas and doubles wake interval
    let i_hot = evaluate_power(PowerClass::Interactive, 100, 1000, thermal_hot);
    assert_eq!(i_hot.run_state, ThrottleAction::RunThrottled);
    assert_eq!(i_hot.effective_cpu_quota_pct, 50);
    assert_eq!(i_hot.effective_wake_ms, 2000);

    let b_hot = evaluate_power(PowerClass::Background, 100, 1000, thermal_hot);
    assert_eq!(b_hot.run_state, ThrottleAction::RunThrottled);
    assert_eq!(b_hot.effective_cpu_quota_pct, 25); // 50% halved -> 25%
    assert_eq!(b_hot.effective_wake_ms, 4000); // 2x * 2x -> 4x

    let o_hot = evaluate_power(PowerClass::Opportunistic, 80, 5000, thermal_hot);
    assert_eq!(o_hot.run_state, ThrottleAction::RunThrottled);
    assert_eq!(o_hot.effective_cpu_quota_pct, 40);
    assert_eq!(o_hot.effective_wake_ms, 10000);
}

#[test]
fn supervisor_dynamic_power_transitions_and_crash_backoff() {
    let mut sup = ServiceSupervisor::new();
    let idx_crit = sup
        .register(
            parse_unit_toml(
                r#"
                name = "userd"
                exec = "/services/userd"
                power_class = "critical"
                restart_policy = "always"
                "#,
            )
            .unwrap(),
        )
        .unwrap();
    let idx_bg = sup
        .register(
            parse_unit_toml(
                r#"
                name = "indexer"
                exec = "/services/indexer"
                power_class = "background"
                restart_policy = "on_failure"
                "#,
            )
            .unwrap(),
        )
        .unwrap();
    let idx_opp = sup
        .register(
            parse_unit_toml(
                r#"
                name = "cloudsync"
                exec = "/services/cloudsync"
                power_class = "opportunistic"
                restart_policy = "never"
                "#,
            )
            .unwrap(),
        )
        .unwrap();

    // Start all 3 while plugged in + Balanced
    assert_eq!(sup.mark_running(idx_crit, 101).unwrap(), ServiceState::Running(101));
    assert_eq!(sup.mark_running(idx_bg, 102).unwrap(), ServiceState::Throttled(102));
    assert_eq!(sup.mark_running(idx_opp, 103).unwrap(), ServiceState::Running(103));

    // Unplug power at 10% battery -> indexer & cloudsync pause, userd keeps Running!
    let mut trans = [StateTransition::empty(); MAX_SERVICES];
    let n = sup.apply_power_state(
        PowerState {
            mode: PowerMode::Balanced,
            battery_pct: 10,
            charging: false,
            thermal_throttled: false,
        },
        &mut trans,
    );
    assert_eq!(n, 2);
    assert_eq!(sup.get(idx_crit).unwrap().state, ServiceState::Running(101));
    assert_eq!(sup.get(idx_bg).unwrap().state, ServiceState::PausedPower);
    assert_eq!(sup.get(idx_opp).unwrap().state, ServiceState::PausedPower);

    // Plug back in -> paused services transition to Starting so daemon can respawn them
    let n_resume = sup.apply_power_state(PowerState::balanced_ac(), &mut trans);
    assert_eq!(n_resume, 2);
    assert_eq!(sup.get(idx_bg).unwrap().state, ServiceState::Starting);
    assert_eq!(sup.get(idx_opp).unwrap().state, ServiceState::Starting);

    // Exponential crash backoff: 1s -> 2s -> 4s -> 8s -> 16s -> 30s max
    assert_eq!(compute_backoff_ms(1), 1_000);
    assert_eq!(compute_backoff_ms(2), 2_000);
    assert_eq!(compute_backoff_ms(3), 4_000);
    assert_eq!(compute_backoff_ms(4), 8_000);
    assert_eq!(compute_backoff_ms(5), 16_000);
    assert_eq!(compute_backoff_ms(6), 30_000);
    assert_eq!(compute_backoff_ms(12), 30_000);

    let mut now = 10_000u64;
    let expected_backoffs = [1_000u32, 2_000, 4_000, 8_000, 16_000, 30_000, 30_000];
    for (i, &exp_ms) in expected_backoffs.iter().enumerate() {
        let pid = 200 + i as u32;
        sup.mark_running(idx_bg, pid).unwrap();
        let tr = sup.on_child_exit(pid, -11, now).expect("should track exit");
        assert_eq!(
            tr.new_state,
            ServiceState::CrashBackoff {
                restart_at_ms: now + exp_ms as u64,
                backoff_ms: exp_ms,
            }
        );

        let mut due = [0usize; MAX_SERVICES];
        assert_eq!(sup.due_restarts(now + exp_ms as u64 - 1, &mut due), 0);
        assert_eq!(sup.due_restarts(now + exp_ms as u64, &mut due), 1);
        assert_eq!(due[0], idx_bg);
        now += exp_ms as u64;
    }

    // Clean exit on OnFailure -> Stopped (no backoff, resets crash_count)
    sup.mark_running(idx_bg, 500).unwrap();
    let clean = sup.on_child_exit(500, 0, now).unwrap();
    assert_eq!(clean.new_state, ServiceState::Stopped);
    assert_eq!(sup.get(idx_bg).unwrap().crash_count, 0);

    // Non-zero exit on Never -> Failed
    sup.mark_running(idx_opp, 600).unwrap();
    let failed = sup.on_child_exit(600, 1, now).unwrap();
    assert_eq!(failed.new_state, ServiceState::Failed);
}

#[test]
fn ipc_broker_same_publisher_fast_path_and_strict_consent_queue() {
    let mut broker = IpcBroker::new();

    let pub_a = parse_hex_sha256(PUB_A_HEX).unwrap();
    let pub_b = parse_hex_sha256(PUB_B_HEX).unwrap();
    let pub_sys = parse_hex_sha256(PUB_SYS_HEX).unwrap();

    // 1. CrossUserPrompt service owned by uid=1000, publisher A, requiring caps 0x03
    let mut svc_notes = ServiceUnit::empty();
    svc_notes.set_name("notesd").unwrap();
    svc_notes.set_exec("/services/notesd").unwrap();
    svc_notes.owner_uid = 1000;
    svc_notes.publisher_key_sha256 = pub_a;
    svc_notes.visibility = ServiceVisibility::CrossUserPrompt;
    svc_notes.required_caps = 0x03;

    // Same publisher + same UID + required caps -> automatic zero-prompt AllowSamePublisher!
    let caller_same_pub = CallerIdentity::new("com.acme.editor", 1000, pub_a, 0x07);
    assert_eq!(
        broker.check_access(&caller_same_pub, &svc_notes),
        IpcAccessDecision::AllowSamePublisher
    );
    assert_eq!(broker.pending_count(), 0);

    // Same publisher BUT missing statically audited capability -> immediate Deny!
    let caller_missing_cap = CallerIdentity::new("com.acme.lite", 1000, pub_a, 0x01);
    assert_eq!(
        broker.check_access(&caller_missing_cap, &svc_notes),
        IpcAccessDecision::Deny(DenyReason::MissingAuditedCaps {
            required: 0x03,
            present: 0x01,
        })
    );

    // Different publisher, same UID -> PromptUser queued, NEVER auto-approved on repeated calls!
    let caller_other_pub = CallerIdentity::new("com.other.sync", 1000, pub_b, 0x0F);
    let dec1 = broker.check_access(&caller_other_pub, &svc_notes);
    let consent_id = match dec1 {
        IpcAccessDecision::PromptUser {
            consent_id,
            reason,
            audited_caps,
        } => {
            assert_eq!(reason, PromptReason::CrossPublisher);
            assert_eq!(audited_caps, 0x0F);
            consent_id
        }
        other => panic!("expected PromptUser, got {other:?}"),
    };
    assert_eq!(broker.pending_count(), 1);

    // Retrying before user grants MUST STILL return PromptUser with same consent_id (never auto-approve!)
    assert_eq!(
        broker.check_access(&caller_other_pub, &svc_notes),
        IpcAccessDecision::PromptUser {
            consent_id,
            reason: PromptReason::CrossPublisher,
            audited_caps: 0x0F,
        }
    );
    assert_eq!(broker.pending_count(), 1);

    // Only after explicit grant_consent does it become AllowAlreadyConsented!
    assert!(broker.grant_consent(consent_id));
    assert_eq!(broker.pending_count(), 0);
    assert_eq!(
        broker.check_access(&caller_other_pub, &svc_notes),
        IpcAccessDecision::AllowAlreadyConsented
    );

    // Cross-user same-publisher caller (uid=1001) -> PromptUser(CrossUser), deny_consent -> Deny(UserDenied)
    let caller_cross_user = CallerIdentity::new("com.acme.editor", 1001, pub_a, 0x03);
    let cross_id = match broker.check_access(&caller_cross_user, &svc_notes) {
        IpcAccessDecision::PromptUser {
            consent_id,
            reason,
            ..
        } => {
            assert_eq!(reason, PromptReason::CrossUser);
            consent_id
        }
        other => panic!("expected CrossUser PromptUser, got {other:?}"),
    };
    assert!(broker.deny_consent(cross_id));
    assert_eq!(
        broker.check_access(&caller_cross_user, &svc_notes),
        IpcAccessDecision::Deny(DenyReason::UserDenied)
    );

    // Revoking previously consented app immediately denies future access!
    assert!(broker.revoke_app("com.other.sync"));
    assert!(broker.is_revoked("com.other.sync"));
    assert_eq!(
        broker.check_access(&caller_other_pub, &svc_notes),
        IpcAccessDecision::Deny(DenyReason::AppRevoked)
    );

    // SystemOnly service rejects non-root & wrong-publisher callers, allows root + system publisher
    let mut svc_sys = ServiceUnit::empty();
    svc_sys.set_name("userd").unwrap();
    svc_sys.set_exec("/services/userd").unwrap();
    svc_sys.owner_uid = 0;
    svc_sys.publisher_key_sha256 = pub_sys;
    svc_sys.visibility = ServiceVisibility::SystemOnly;
    svc_sys.required_caps = 0x01;

    let caller_user = CallerIdentity::new("com.acme.editor", 1000, pub_sys, 0xFF);
    assert_eq!(
        broker.check_access(&caller_user, &svc_sys),
        IpcAccessDecision::Deny(DenyReason::SystemOnly)
    );
    let caller_sys = CallerIdentity::new("dinoforge.sessiond", 0, pub_sys, 0xFF);
    assert_eq!(
        broker.check_access(&caller_sys, &svc_sys),
        IpcAccessDecision::AllowSamePublisher
    );

    // All-zero publisher key MUST NEVER match AllowSamePublisher
    let mut svc_zero = ServiceUnit::empty();
    svc_zero.set_name("unsigned").unwrap();
    svc_zero.set_exec("/services/unsigned").unwrap();
    svc_zero.owner_uid = 1000;
    svc_zero.publisher_key_sha256 = key_from_byte(0);
    svc_zero.visibility = ServiceVisibility::UserIsolated;
    let caller_zero = CallerIdentity::new("com.unsigned.app", 1000, key_from_byte(0), 0);
    assert!(matches!(
        broker.check_access(&caller_zero, &svc_zero),
        IpcAccessDecision::PromptUser {
            reason: PromptReason::CrossPublisher,
            ..
        }
    ));

    // UserIsolated strictly denies cross-user callers
    let caller_other_uid = CallerIdentity::new("com.other.uid", 2000, pub_a, 0);
    assert_eq!(
        broker.check_access(&caller_other_uid, &svc_zero),
        IpcAccessDecision::Deny(DenyReason::UserIsolatedMismatch)
    );
}

#[test]
fn same_publisher_visibility_and_cross_user_and_publisher_prompt() {
    let mut broker = IpcBroker::new();
    let pub_a = parse_hex_sha256(PUB_A_HEX).unwrap();
    let pub_b = parse_hex_sha256(PUB_B_HEX).unwrap();

    // SamePublisher service owned by uid=1000
    let mut svc_pub = ServiceUnit::empty();
    svc_pub.set_name("sessiond").unwrap();
    svc_pub.set_exec("/services/sessiond").unwrap();
    svc_pub.owner_uid = 1000;
    svc_pub.publisher_key_sha256 = pub_a;
    svc_pub.visibility = ServiceVisibility::SamePublisher;
    svc_pub.required_caps = 0x02;

    // Different publisher -> PublisherMismatch
    let caller_b = CallerIdentity::new("com.other.app", 1000, pub_b, 0x02);
    assert_eq!(
        broker.check_access(&caller_b, &svc_pub),
        IpcAccessDecision::Deny(DenyReason::PublisherMismatch)
    );

    // Same publisher, different UID -> PromptUser(CrossUser)
    let caller_a_other_uid = CallerIdentity::new("com.acme.helper", 2000, pub_a, 0x02);
    let cid = match broker.check_access(&caller_a_other_uid, &svc_pub) {
        IpcAccessDecision::PromptUser {
            consent_id,
            reason,
            ..
        } => {
            assert_eq!(reason, PromptReason::CrossUser);
            consent_id
        }
        other => panic!("expected CrossUser prompt, got {other:?}"),
    };
    assert!(broker.grant_consent(cid));
    assert!(broker.is_consented("com.acme.helper", 2000, "sessiond", 1000));
    assert_eq!(
        broker.check_access(&caller_a_other_uid, &svc_pub),
        IpcAccessDecision::AllowAlreadyConsented
    );

    // CrossUserPrompt service with both different user AND different publisher
    let mut svc_cloud = ServiceUnit::empty();
    svc_cloud.set_name("cloudsync").unwrap();
    svc_cloud.set_exec("/services/cloudsync").unwrap();
    svc_cloud.owner_uid = 1000;
    svc_cloud.publisher_key_sha256 = pub_a;
    svc_cloud.visibility = ServiceVisibility::CrossUserPrompt;
    svc_cloud.required_caps = 0x04;

    let caller_both = CallerIdentity::new("com.third.backup", 2000, pub_b, 0x04);
    assert!(matches!(
        broker.check_access(&caller_both, &svc_cloud),
        IpcAccessDecision::PromptUser {
            reason: PromptReason::CrossUserAndPublisher,
            audited_caps: 0x04,
            ..
        }
    ));
}

#[test]
fn default_four_service_units_parse_dag_and_throttle_cleanly() {
    const SYSTEM_PUB: &str =
        "d10f0a9e00000000000000000000000000000000000000000000000000000001";

    let raw_units = [
        format!(
            "name = \"cloudsync\"\nexec = \"/services/cloudsync\"\nafter = [\"userd\", \"indexer\"]\npower_class = \"opportunistic\"\nrestart_policy = \"on_failure\"\nvisibility = \"cross_user_prompt\"\nowner_uid = 1000\npublisher_key_sha256 = \"{SYSTEM_PUB}\"\nrequired_caps = 0x0C\ncpu_quota_pct = 60\nwake_interval_ms = 15000\n"
        ),
        format!(
            "name = \"indexer\"\nexec = \"/services/indexer\"\nafter = [\"userd\", \"sessiond\"]\npower_class = \"background\"\nrestart_policy = \"on_failure\"\nvisibility = \"user_isolated\"\nowner_uid = 1000\npublisher_key_sha256 = \"{SYSTEM_PUB}\"\nrequired_caps = 0x04\ncpu_quota_pct = 80\nwake_interval_ms = 5000\n"
        ),
        format!(
            "name = \"sessiond\"\nexec = \"/services/sessiond\"\nafter = [\"userd\"]\npower_class = \"critical\"\nrestart_policy = \"always\"\nvisibility = \"same_publisher\"\nowner_uid = 0\npublisher_key_sha256 = \"{SYSTEM_PUB}\"\nrequired_caps = 0x03\ncpu_quota_pct = 100\nwake_interval_ms = 16\n"
        ),
        format!(
            "name = \"userd\"\nexec = \"/services/userd\"\nafter = []\npower_class = \"critical\"\nrestart_policy = \"always\"\nvisibility = \"system_only\"\nowner_uid = 0\npublisher_key_sha256 = \"{SYSTEM_PUB}\"\nrequired_caps = 0x01\ncpu_quota_pct = 100\nwake_interval_ms = 500\n"
        ),
    ];

    let mut sup = ServiceSupervisor::new();
    for raw in &raw_units {
        let u = parse_unit_toml(raw).unwrap();
        sup.register(u).unwrap();
    }
    // Duplicate registration must fail cleanly
    let dup = parse_unit_toml(&raw_units[3]).unwrap();
    assert_eq!(sup.register(dup), Err(SupervisorError::DuplicateService));

    let mut order = [0usize; MAX_SERVICES];
    let n = sup.compute_start_order(&mut order).unwrap();
    let ordered: Vec<&str> = order[..n]
        .iter()
        .map(|&i| sup.get(i).unwrap().unit.name_str())
        .collect();
    assert_eq!(ordered, vec!["userd", "sessiond", "indexer", "cloudsync"]);

    // Verify battery unplugged at 50%: cloudsync paused, indexer throttled to 40% (50% of 80%), userd/sessiond full 100%
    let mut trans = [StateTransition::empty(); MAX_SERVICES];
    for (i, &idx) in order[..n].iter().enumerate() {
        sup.mark_running(idx, 10 + i as u32).unwrap();
    }
    sup.apply_power_state(
        PowerState {
            mode: PowerMode::Balanced,
            battery_pct: 50,
            charging: false,
            thermal_throttled: false,
        },
        &mut trans,
    );

    assert_eq!(sup.find("userd").unwrap().1.throttle.effective_cpu_quota_pct, 100);
    assert_eq!(sup.find("sessiond").unwrap().1.throttle.effective_cpu_quota_pct, 100);
    assert_eq!(sup.find("indexer").unwrap().1.throttle.effective_cpu_quota_pct, 40);
    assert_eq!(sup.find("cloudsync").unwrap().1.state, ServiceState::PausedPower);
}

#[test]
fn sshd_unit_defaults_disabled_and_respects_enable_disable_by_unit_id() {
    let userd = parse_unit_toml("name = \"userd\"\nexec = \"/services/userd\"\n").unwrap();
    let sshd = default_sshd_unit();
    assert_eq!(sshd.name_str(), "sshd");
    assert_eq!(sshd.service_id_str(), SSHD_UNIT_ID);
    assert_eq!(sshd.exec_str(), "/sbin/sshd");
    assert_eq!(sshd.arg_count(), 2);
    assert_eq!(sshd.arg_str(0), Some("-D"));
    assert_eq!(sshd.arg_str(1), Some("-e"));
    assert!(!sshd.enabled, "sshd must be disabled by default at boot");

    let mut sup = ServiceSupervisor::new();
    sup.register(userd).unwrap();
    let sshd_idx = sup.register(sshd).unwrap();

    // Boot state of sshd MUST be Disabled and mark_starting/mark_running must NOT start it.
    assert_eq!(sup.find("sshd").unwrap().1.state, ServiceState::Disabled);
    assert_eq!(
        sup.find_by_name_or_id(SSHD_UNIT_ID).unwrap().1.state,
        ServiceState::Disabled
    );
    assert_eq!(sup.mark_starting(sshd_idx).unwrap(), ServiceState::Disabled);
    assert_eq!(sup.mark_running(sshd_idx, 999).unwrap(), ServiceState::Disabled);

    // Explicit enable allows starting (Background class runs Throttled under Balanced AC, Running under Performance); disable returns cleanly to Disabled.
    assert_eq!(sup.set_enabled(SSHD_UNIT_ID, true).unwrap(), ServiceState::Stopped);
    assert_eq!(sup.mark_starting(sshd_idx).unwrap(), ServiceState::Starting);
    assert_eq!(sup.mark_running(sshd_idx, 4242).unwrap(), ServiceState::Throttled(4242));

    assert_eq!(sup.set_enabled("sshd", false).unwrap(), ServiceState::Disabled);
    assert_eq!(sup.find("sshd").unwrap().1.state, ServiceState::Disabled);
}

#[test]
fn grants_db_ssh_consent_requires_explicit_opt_in_and_preserves_kernel_grants() {
    // 1. Absent or empty grants.db -> fails closed (never silently auto-approved).
    assert!(!parse_ssh_grant("", "admin").granted);
    assert!(!parse_ssh_grant("# grants\nfirefox:net\n", "admin").granted);

    // 2. Explicit opt-in preserves existing kernel grants and records mode + timestamp.
    let existing = "# grants\nfirefox:net\napps/demo/app:path:apps/demo/\n!deny:evil:net\n";
    let mut buf = [0u8; 512];
    let n1 = upsert_ssh_grant(existing, "admin", true, SshAuthMode::KeysOnly, 123456, &mut buf);
    assert!(n1 > 0);
    let db1 = core::str::from_utf8(&buf[..n1]).unwrap();
    assert!(db1.contains("firefox:net\n"));
    assert!(db1.contains("apps/demo/app:path:apps/demo/\n"));
    assert!(db1.contains("!deny:evil:net\n"));
    let rec1 = parse_ssh_grant(db1, "admin");
    assert!(rec1.granted);
    assert!(!rec1.explicit_denied);
    assert_eq!(rec1.mode, SshAuthMode::KeysOnly);
    assert_eq!(rec1.timestamp_ns, 123456);

    // 3. Switching mode to PasswordAndKeys updates cleanly without duplicating lines.
    let mut buf2 = [0u8; 512];
    let n2 = upsert_ssh_grant(db1, "admin", true, SshAuthMode::PasswordAndKeys, 789000, &mut buf2);
    let db2 = core::str::from_utf8(&buf2[..n2]).unwrap();
    assert_eq!(db2.matches("ssh_server_remote_access:admin").count(), 1);
    let rec2 = parse_ssh_grant(db2, "admin");
    assert!(rec2.granted);
    assert_eq!(rec2.mode, SshAuthMode::PasswordAndKeys);
    assert_eq!(rec2.timestamp_ns, 789000);

    // 4. Explicit disable writes !deny: and parse_ssh_grant rejects access.
    let mut buf3 = [0u8; 512];
    let n3 = upsert_ssh_grant(db2, "admin", false, SshAuthMode::KeysOnly, 999000, &mut buf3);
    let db3 = core::str::from_utf8(&buf3[..n3]).unwrap();
    let rec3 = parse_ssh_grant(db3, "admin");
    assert!(!rec3.granted);
    assert!(rec3.explicit_denied);
    assert!(db3.contains("firefox:net\n"));
}

#[test]
fn collect_service_units_handles_large_listings_and_scoped_dir() {
    use runtime_service_mgr::collect_service_unit_entries;

    // Build a >4 KiB multi-directory rootfs listing where `config/services/*.toml` appears
    // well past the old 2048-byte `fs::list` truncation boundary.
    let mut big_listing = String::new();
    for i in 0..200 {
        big_listing.push_str(&format!("usr/lib/libfoo_{i:04}.so\n"));
    }
    assert!(big_listing.len() > 2048);
    big_listing.push_str("config/services/userd.toml\n");
    big_listing.push_str("config/services/sessiond.toml\n");
    big_listing.push_str("config/services/sshd.toml\n");
    big_listing.push_str("config/services/README.md\n");
    assert!(big_listing.len() > 4096);

    let mut out = [""; 16];
    let n = collect_service_unit_entries(&big_listing, false, &mut out);
    assert_eq!(n, 3);
    assert_eq!(&out[..n], &["userd.toml", "sessiond.toml", "sshd.toml"]);

    // Scoped `list_dir("/config/services")` returns bare filenames without `config/services/`.
    let scoped_listing = "userd.toml\nsessiond.toml\nsshd.toml\nsubdir/nested.toml\nnotes.txt\n";
    let mut scoped_out = [""; 16];
    let m = collect_service_unit_entries(scoped_listing, true, &mut scoped_out);
    assert_eq!(m, 3);
    assert_eq!(&scoped_out[..m], &["userd.toml", "sessiond.toml", "sshd.toml"]);
}

#[test]
fn boot_units_start_desktop_after_userd_without_config_files() {
    use runtime_service_mgr::{default_sessiond_unit, default_userd_unit};

    let sessiond = default_sessiond_unit();
    assert_eq!(sessiond.exec_str(), "/services/sessiond");
    assert!(sessiond.enabled);
    assert_eq!(sessiond.power_class, PowerClass::Critical);
    assert_eq!(sessiond.restart_policy, RestartPolicy::Always);
    assert_eq!(sessiond.visibility, ServiceVisibility::SamePublisher);
    assert_eq!(sessiond.dep_str(0), Some("userd"));
    assert_eq!(sessiond.required_caps, 0x03);
    assert_eq!(sessiond.wake_interval_ms, 16);
    assert_eq!(
        sessiond.publisher_key_sha256,
        parse_hex_sha256("d10f0a9e00000000000000000000000000000000000000000000000000000001")
            .unwrap()
    );

    let mut sup = ServiceSupervisor::new();
    // Register dependents first to exercise the boot DAG when protected TOMLs cannot be read.
    sup.register(sessiond).unwrap();
    sup.register(default_sshd_unit()).unwrap();
    sup.register(default_userd_unit()).unwrap();

    let mut order = [0usize; MAX_SERVICES];
    let count = sup.compute_start_order(&mut order).unwrap();
    assert_eq!(count, 3);
    assert_eq!(sup.get(order[0]).unwrap().unit.name_str(), "userd");
    assert_eq!(sup.get(order[1]).unwrap().unit.name_str(), "sessiond");
    assert_eq!(sup.get(order[2]).unwrap().unit.name_str(), "sshd");
}
