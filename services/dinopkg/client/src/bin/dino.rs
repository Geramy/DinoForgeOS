use std::io::Write;

fn main() {
    std::panic::set_hook(Box::new(|info| {
        let msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
            *s
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.as_str()
        } else {
            "unknown panic"
        };
        if let Some(loc) = info.location() {
            let _ = writeln!(
                std::io::stderr(),
                "dino: panic at {}:{}:{}: {msg}",
                loc.file(),
                loc.line(),
                loc.column()
            );
        } else {
            let _ = writeln!(std::io::stderr(), "dino: panic: {msg}");
        }
    }));

    let args: Vec<String> = std::env::args().collect();
    match dinopkg_client::run_cli(&args) {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            let _ = writeln!(std::io::stderr(), "dino: error: {err}");
            std::process::exit(1);
        }
    }
}
