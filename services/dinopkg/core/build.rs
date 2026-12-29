use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=ZSTD_LIB_DIR");
    println!("cargo:rerun-if-env-changed=PKG_CONFIG_PATH");

    if let Ok(dir) = env::var("ZSTD_LIB_DIR") {
        let path = PathBuf::from(&dir);
        if path.is_dir() {
            println!("cargo:rustc-link-search=native={}", path.display());
            println!("cargo:rustc-link-lib=zstd");
            return;
        }
    }

    if let Ok(output) = Command::new("pkg-config")
        .args(["--libs-only-L", "libzstd"])
        .output()
        && output.status.success()
    {
        let stdout = String::from_utf8_lossy(&output.stdout);
        for token in stdout.split_whitespace() {
            if let Some(dir) = token.strip_prefix("-L") {
                println!("cargo:rustc-link-search=native={dir}");
            }
        }
        println!("cargo:rustc-link-lib=zstd");
        return;
    }

    let candidate_dirs = [
        "/opt/homebrew/opt/zstd/lib",
        "/opt/homebrew/lib",
        "/usr/local/opt/zstd/lib",
        "/usr/local/lib",
        "/usr/lib/x86_64-linux-gnu",
        "/usr/lib/aarch64-linux-gnu",
        "/usr/lib64",
        "/usr/lib",
    ];

    for dir in candidate_dirs {
        let p = PathBuf::from(dir);
        if p.join("libzstd.a").exists()
            || p.join("libzstd.dylib").exists()
            || p.join("libzstd.so").exists()
        {
            println!("cargo:rustc-link-search=native={dir}");
            break;
        }
    }

    println!("cargo:rustc-link-lib=zstd");
}
