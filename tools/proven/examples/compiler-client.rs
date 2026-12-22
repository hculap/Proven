//! Fail closed on every transport, custody or command error.
use std::process::ExitCode;

fn main() -> ExitCode {
    match proven::engine::peer::dispatch::invoke() {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("Proven compiler dispatch refused: {e}");
            ExitCode::from(125)
        }
    }
}
