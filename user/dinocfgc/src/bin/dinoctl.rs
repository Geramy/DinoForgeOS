use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match dinocfgc::cli::run_dinoctl_args(&args) {
        Ok(out) => {
            print!("{out}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("dinoctl error: {e:#}");
            ExitCode::FAILURE
        }
    }
}
