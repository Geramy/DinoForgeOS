use anyhow::{Context, Result, bail};
use runtime_abi::sysconfig::SysConfigSection;
use runtime_service_mgr::SshAuthMode;
use std::fmt::Write as _;

use crate::atomic_lkg::{read_blob_file, rollback_from_lkg};
use crate::dino_sys::{kernel_sysconfig_apply, kernel_sysconfig_query};
use crate::pipeline::{CompileOptions, compile_and_stage, diff_active_vs_pending};
use crate::service::{ServiceCmdOptions, ServicePaths, run_service_command};
use crate::signing::load_verifying_key;
use crate::toml_merge::{
    get_config_value, list_config_values, load_and_merge_sysconfig, set_conf_d_override,
};

use super::{CommonFlags, parse_common_flag, take_arg};

pub fn run_dinoctl_args(args: &[String]) -> Result<String> {
    let mut common = CommonFlags::default();
    let mut positional: Vec<String> = Vec::new();
    let mut apply_after_set = false;
    let mut svc_opts = ServiceCmdOptions::default();

    let mut i = 1usize;
    while i < args.len() {
        if parse_common_flag(args, &mut i, &mut common)? {
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--apply" => apply_after_set = true,
            "--mode" => {
                let raw = take_arg(args, &mut i, "--mode")?;
                svc_opts.mode = SshAuthMode::parse(&raw)
                    .with_context(|| format!("invalid --mode '{raw}' (expected keys_only|password_and_keys)"))?;
            }
            "--pubkey" => {
                svc_opts.pubkey = Some(take_arg(args, &mut i, "--pubkey")?);
            }
            "--user" => {
                svc_opts.user = take_arg(args, &mut i, "--user")?;
            }
            "-h" | "--help" => {
                return Ok(
                    "Usage:\n  dinoctl [--root <dir>] [--ram-bytes <N>] [--arch aarch64|x86_64|riscv64] \
                     tune <get <k> | set <k> <v> [--apply] [--dry-run] | list [section] | diff | apply [--dry-run] | rollback>\n  \
                     dinoctl [--root <dir>] service <enable|disable|status> <name> [--mode keys_only|password_and_keys] [--pubkey <key>] [--user <user>]\n"
                        .to_string(),
                );
            }
            other => positional.push(other.to_string()),
        }
        i += 1;
    }

    if positional.first().map(String::as_str) == Some("service") {
        let action = positional
            .get(1)
            .map(String::as_str)
            .context("usage: dinoctl service <enable|disable|status> <name>")?;
        let name = positional
            .get(2)
            .map(String::as_str)
            .context("usage: dinoctl service <enable|disable|status> <name>")?;
        let svc_paths = match common.root_dir {
            Some(ref r) => ServicePaths::under_root(r),
            None => ServicePaths::system_defaults(),
        };
        return run_service_command(&svc_paths, action, name, &svc_opts);
    }

    if positional.first().map(String::as_str) != Some("tune") {
        bail!("expected 'dinoctl tune <...>' or 'dinoctl service <enable|disable|status> <name>'");
    }
    let sub = positional
        .get(1)
        .map(String::as_str)
        .context("missing tune subcommand (get|set|list|diff|apply|rollback)")?;

    run_tune_subcommand(sub, &positional, &common, apply_after_set)
}

fn run_tune_subcommand(
    sub: &str,
    positional: &[String],
    common: &CommonFlags,
    apply_after_set: bool,
) -> Result<String> {
    match sub {
        "get" => {
            let key = positional.get(2).context("usage: dinoctl tune get <section.key>")?;
            let blob = load_active_or_merged_blob(common)?;
            let val = get_config_value(&blob, key)?;
            Ok(format!("{key} = {val}\n"))
        }
        "list" => {
            let filter = match positional.get(2).map(String::as_str) {
                None => None,
                Some("net") => Some(SysConfigSection::Net),
                Some("mm") => Some(SysConfigSection::Mm),
                Some("sched") => Some(SysConfigSection::Sched),
                Some("fs") => Some(SysConfigSection::Fs),
                Some("security") => Some(SysConfigSection::Security),
                Some(other) => bail!("unknown section '{other}'"),
            };
            let blob = load_active_or_merged_blob(common)?;
            let mut out = String::new();
            for (k, v) in list_config_values(&blob, filter) {
                writeln!(out, "{k} = {v}")?;
            }
            Ok(out)
        }
        "set" => run_tune_set(positional, common, apply_after_set),
        "diff" => {
            let diffs = diff_active_vs_pending(&common.paths, common.ram_override_bytes, common.release_mode)?;
            if diffs.is_empty() {
                return Ok("no pending differences\n".to_string());
            }
            let mut out = String::new();
            for d in diffs {
                writeln!(out, "~ {}: {} -> {}", d.path, d.before, d.after)?;
            }
            Ok(out)
        }
        "apply" => {
            let opts = make_compile_opts(common, common.dry_run);
            let res = compile_and_stage(&common.paths, &opts)?;
            let mut out = format!(
                "{}: gen={} estimated_ram={}B dso={}B ({} changes)\n",
                if res.dry_run { "dry-run OK" } else { "applied" },
                res.blob.header.generation,
                res.blob.header.estimated_ram_bytes,
                res.dso_size_bytes,
                res.diffs.len()
            );
            if !res.dry_run && cfg!(target_os = "dinoforge") {
                match kernel_sysconfig_apply(&res.blob) {
                    Ok((q, reboot)) => {
                        writeln!(
                            out,
                            "kernel live swap OK: gen={} rcu_epoch={} user_ro_va=0x{:x} reboot_required={}",
                            q.generation, q.rcu_epoch, q.user_ro_va, reboot
                        )?;
                    }
                    Err(e) => {
                        writeln!(out, "kernel SysConfigApply note: {e}")?;
                    }
                }
            }
            for d in &res.diffs {
                writeln!(out, "  {} : {} -> {}", d.path, d.before, d.after)?;
            }
            Ok(out)
        }
        "query" => {
            let q = kernel_sysconfig_query()?;
            Ok(format!(
                "kernel sysconfig: abi={} gen={} rcu_epoch={} vmo_cap={} user_ro_va=0x{:x} kernel_ro_va=0x{:x} flags=0x{:x}\n",
                q.abi_version, q.generation, q.rcu_epoch, q.vmo_cap_id, q.user_ro_va, q.kernel_ro_va, q.flags
            ))
        }
        "rollback" => {
            let vk = if common.paths.verifying_key_path.exists() {
                Some(load_verifying_key(&common.paths.verifying_key_path)?)
            } else {
                None
            };
            let ram = common.ram_override_bytes.unwrap_or_else(|| {
                load_and_merge_sysconfig(&common.paths.base_toml, None, None, common.release_mode)
                    .map(|m| m.target_ram_bytes)
                    .unwrap_or(2 * 1024 * 1024 * 1024)
            });
            let restored = rollback_from_lkg(
                &common.paths.lkg_path,
                &common.paths.bin_path,
                &common.paths.dso_path,
                vk.as_ref(),
                ram,
                common.release_mode,
                common.arch,
            )?;
            Ok(format!(
                "rolled back to LKG gen={} estimated_ram={}B\n",
                restored.header.generation, restored.header.estimated_ram_bytes
            ))
        }
        other => bail!("unknown tune subcommand '{other}'"),
    }
}

fn run_tune_set(
    positional: &[String],
    common: &CommonFlags,
    apply_after_set: bool,
) -> Result<String> {
    let key = positional.get(2).context("usage: dinoctl tune set <section.key> <value>")?;
    let val = positional.get(3).context("usage: dinoctl tune set <section.key> <value>")?;
    let dropin = common.paths.conf_d_dir.join("99-dinoctl.toml");

    if common.dry_run {
        let tmp_dir = std::env::temp_dir().join(format!("dinoctl_dry_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir)?;
        if common.paths.conf_d_dir.exists() {
            for entry in std::fs::read_dir(&common.paths.conf_d_dir)? {
                let p = entry?.path();
                if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("toml") {
                    let dest = tmp_dir.join(p.file_name().context("overlay name")?);
                    std::fs::copy(&p, &dest)?;
                }
            }
        }
        let tmp_drop = tmp_dir.join("99-dinoctl.toml");
        let res = set_conf_d_override(&tmp_drop, key, val, common.release_mode).and_then(|()| {
            load_and_merge_sysconfig(
                &common.paths.base_toml,
                Some(&tmp_dir),
                common.ram_override_bytes,
                common.release_mode,
            )
        });
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let merged = res?;
        return Ok(format!(
            "dry-run OK: {key} = {val} (estimated_ram={}B)\n",
            merged.blob.header.estimated_ram_bytes
        ));
    }

    set_conf_d_override(&dropin, key, val, common.release_mode)?;
    let mut out = format!("updated {} ({key} = {val})\n", dropin.display());
    if apply_after_set {
        let opts = make_compile_opts(common, false);
        let res = compile_and_stage(&common.paths, &opts)?;
        writeln!(
            out,
            "applied gen={} estimated_ram={}B",
            res.blob.header.generation, res.blob.header.estimated_ram_bytes
        )?;
    }
    Ok(out)
}

fn make_compile_opts(common: &CommonFlags, dry_run: bool) -> CompileOptions {
    CompileOptions {
        ram_override_bytes: common.ram_override_bytes,
        release_mode: common.release_mode,
        dry_run,
        arch: common.arch,
        auto_keygen: true,
        generation_override: None,
        promote_previous_to_lkg: true,
        attach_pki: common.attach_pki,
        require_tier1_pki: common.require_tier1_pki,
        oracle_response_path: common.oracle_response_path.clone(),
    }
}

fn load_active_or_merged_blob(common: &CommonFlags) -> Result<runtime_abi::sysconfig::SysConfigBlob> {
    if common.paths.bin_path.exists() {
        read_blob_file(&common.paths.bin_path)
    } else {
        Ok(load_and_merge_sysconfig(
            &common.paths.base_toml,
            Some(&common.paths.conf_d_dir),
            common.ram_override_bytes,
            common.release_mode,
        )?
        .blob)
    }
}
