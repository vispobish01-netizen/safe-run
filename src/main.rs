use owo_colors::OwoColorize;
use std::process::ExitCode;

fn main() -> ExitCode {
    match safe_run::run() {
        Ok(code) => ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(1)),
        Err(err) => {
            eprintln!("{} {}", "safe-run error:".red().bold(), err);
            ExitCode::FAILURE
        }
    }
}
