use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=SQLITE3_LIB_DIR");
    println!("cargo:rerun-if-env-changed=PKG_CONFIG_PATH");

    if let Ok(dir) = env::var("SQLITE3_LIB_DIR") {
        let path = PathBuf::from(&dir);
        if path.is_dir() {
            println!("cargo:rustc-link-search=native={}", path.display());
            println!("cargo:rustc-link-lib=sqlite3");
            return;
        }
    }

    if let Ok(output) = Command::new("pkg-config")
        .args(["--libs-only-L", "sqlite3"])
        .output()
        && output.status.success()
    {
        let stdout = String::from_utf8_lossy(&output.stdout);
        for token in stdout.split_whitespace() {
            if let Some(dir) = token.strip_prefix("-L") {
                println!("cargo:rustc-link-search=native={dir}");
            }
        }
        println!("cargo:rustc-link-lib=sqlite3");
        return;
    }

    let candidate_dirs = [
        "/opt/homebrew/opt/sqlite/lib",
        "/opt/homebrew/lib",
        "/usr/local/opt/sqlite/lib",
        "/usr/local/lib",
        "/usr/lib/x86_64-linux-gnu",
        "/usr/lib/aarch64-linux-gnu",
        "/usr/lib64",
        "/usr/lib",
    ];

    for dir in candidate_dirs {
        let p = PathBuf::from(dir);
        if p.join("libsqlite3.a").exists()
            || p.join("libsqlite3.dylib").exists()
            || p.join("libsqlite3.so").exists()
            || p.join("libsqlite3.tbd").exists()
        {
            println!("cargo:rustc-link-search=native={dir}");
            break;
        }
    }

    println!("cargo:rustc-link-lib=sqlite3");
}
