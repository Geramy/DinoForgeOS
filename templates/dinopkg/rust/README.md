# dinoforge-rust-app (Rust + DinoPkg)

## Build for DinoForgeOS (`aarch64` or `x86_64`)

```bash
# Build via DinoForgeOS Rust std wrapper (aarch64 or x86_64)
/path/to/DinoForgeOS/ports/rust-dinoforge/scripts/cargo-dinoforge.sh aarch64 build --release
mkdir -p bin && cp target/aarch64-unknown-dinoforge/release/dinoforge-rust-app bin/

# Validate & package
dinopkg check
dinopkg pack
```
