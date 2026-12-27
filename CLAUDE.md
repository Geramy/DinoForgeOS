# Claude & AI Agent Entry Point

**Read [`AGENTS.md`](AGENTS.md) in full before making any code or documentation changes.** `AGENTS.md` is the authoritative engineering constitution for DinoForgeOS and overrides generic defaults.

### Quick TL;DR
1. **Keep files modular and `lib.rs` thin (~20–80 lines):** Put chip drivers in `drivers/<domain>/.../src/devices/<chip>.rs`, emitters in `forge/codegen/src/emitters/`, UI widgets in `runtime/loom-ui/src/elements/`, and **all tests in `tests/`**.
2. **Use CRTP Base Cores + Real Silicon & Loom Family Extension:** Reuse shared engines in `kernel/driver-kit/src/*_crtp.rs`; implement real register offsets, wire protocols, and mock-MMIO tests. Loom handles both compute and graphics shaders—branch only for new GPU vendor families, and extend existing families (e.g., Adreno 810 → 830 → 850, RDNA 3 → 3.5 → 4, M4 → M5) in place with incremental deltas. (See [`docs/DRIVERS.md`](docs/DRIVERS.md).)
3. **Strict `#![no_std]`, zero `dyn` hot paths, zero `#[cfg(target_arch)]` leaks:** Arch-specific code stays strictly in `kernel/arch/<isa>` behind `kernel/hal`.
4. **Auto-probe non-phone hardware & enforce adaptive UI rules:** Non-phone BAR/IRQ/BDF metadata comes from `forge/probe` (`xtask probe --cache`); `loom-ui` form factor comes strictly from the compiled profile (`config/devices.toml`) with **never** a top-bar mode switch button.
5. **Verify cleanly & clean up:** Run `RUSTFLAGS="-D warnings" cargo test` and multi-profile `cargo run -p xtask -- build --profile <name>`, and **never** leave QEMU processes running in the background.
