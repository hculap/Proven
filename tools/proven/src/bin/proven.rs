#[path = "../host/mod.rs"]
mod host;

fn main() -> std::process::ExitCode {
    std::process::ExitCode::from(proven::interface::run_cli(&mut host::Host))
}
