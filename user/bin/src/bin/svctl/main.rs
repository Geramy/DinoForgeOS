#![no_std]
#![no_main]

//! `/bin/svctl` — DinoForgeOS Service Manager & IPC Policy Control Utility.

mod grant_ops;
mod service_cmds;
mod unit_load;
mod util;

use core::fmt::Write;
use core::panic::PanicInfo;
use runtime_service_mgr::ServiceSupervisor;
use runtime_syslib::{Console, exit, proc};

use crate::grant_ops::cmd_service;
use crate::service_cmds::{cmd_list, cmd_policy, cmd_power};
use crate::unit_load::load_units;

fn print_usage(out: &mut Console) {
    let _ = writeln!(out, "DinoForgeOS Service Control (/bin/svctl)");
    let _ = writeln!(out, "usage:");
    let _ = writeln!(out, "  svctl list");
    let _ = writeln!(out, "  svctl status <name>");
    let _ = writeln!(
        out,
        "  svctl service <enable|disable|status> <name> [--mode keys_only|password_and_keys] [--pubkey <key>]"
    );
    let _ = writeln!(
        out,
        "  svctl power <ultra|saver|balanced|perf|turbo> [battery_pct] [charging|battery] [thermal]"
    );
    let _ = writeln!(
        out,
        "  svctl policy <caller> <service> [caller_uid] [caps_hex] [pub_key_hex]"
    );
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut out = Console;
    let mut arg_buf = [0u8; 512];
    let alen = proc::get_args(&mut arg_buf);
    let raw_args = core::str::from_utf8(&arg_buf[..alen.min(arg_buf.len())]).unwrap_or("");

    let mut args = [""; 9];
    let mut argc = 0usize;
    if raw_args.contains('\0') {
        for tok in raw_args.split('\0').filter(|s| !s.is_empty()) {
            if argc < args.len() {
                args[argc] = tok;
                argc += 1;
            }
        }
    } else {
        for tok in raw_args.trim().split_whitespace() {
            if argc < args.len() {
                args[argc] = tok;
                argc += 1;
            }
        }
    }
    if argc > 0 && (args[0] == "svctl" || args[0].ends_with("/svctl")) {
        args.copy_within(1..argc, 0);
        argc -= 1;
    }

    if argc == 0 || args[0] == "-h" || args[0] == "--help" {
        print_usage(&mut out);
        exit(0);
    }

    let mut sup = ServiceSupervisor::new();
    let loaded = load_units(&mut sup);
    if loaded == 0 {
        let _ = writeln!(out, "svctl: no service units found in /config/services/");
        exit(1);
    }

    let code = match args[0] {
        "list" => cmd_list(&sup, &mut out),
        "status" => {
            if argc < 2 {
                let _ = writeln!(out, "svctl: usage: svctl status <name>");
                1
            } else {
                cmd_service(&mut sup, "status", args[1], &[], &mut out)
            }
        }
        "service" => {
            if argc < 3 {
                let _ = writeln!(
                    out,
                    "svctl: usage: svctl service <enable|disable|status> <name> [--mode keys_only|password_and_keys] [--pubkey <key>]"
                );
                1
            } else {
                cmd_service(&mut sup, args[1], args[2], &args[3..argc], &mut out)
            }
        }
        "enable" | "disable" => {
            if argc < 2 {
                let _ = writeln!(out, "svctl: usage: svctl {} <name>", args[0]);
                1
            } else {
                cmd_service(&mut sup, args[0], args[1], &args[2..argc], &mut out)
            }
        }
        "power" => {
            if argc < 2 {
                let _ = writeln!(
                    out,
                    "svctl: usage: svctl power <ultra|saver|balanced|perf|turbo> [battery_pct] [charging|battery] [thermal]"
                );
                1
            } else {
                let batt = if argc > 2 { Some(args[2]) } else { None };
                let chg = if argc > 3 { Some(args[3]) } else { None };
                let therm = if argc > 4 { Some(args[4]) } else { None };
                cmd_power(&mut sup, args[1], batt, chg, therm, &mut out)
            }
        }
        "policy" => {
            if argc < 3 {
                let _ = writeln!(
                    out,
                    "svctl: usage: svctl policy <caller> <service> [uid] [caps_hex] [pub_hex]"
                );
                1
            } else {
                let uid = if argc > 3 { Some(args[3]) } else { None };
                let caps = if argc > 4 { Some(args[4]) } else { None };
                let pub_hex = if argc > 5 { Some(args[5]) } else { None };
                cmd_policy(&sup, args[1], args[2], uid, caps, pub_hex, &mut out)
            }
        }
        other => {
            let _ = writeln!(out, "svctl: unknown subcommand '{}'", other);
            print_usage(&mut out);
            1
        }
    };

    exit(code)
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    exit(1)
}
