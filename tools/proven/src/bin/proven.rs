#[path = "../host/mod.rs"]
mod host;

fn main() -> std::process::ExitCode {
    if let Some(status) = proven::engine::peer::operator_request() {
        return std::process::ExitCode::from(status);
    }
    if let Some(status) = proven::integrity::resident::measurement_request() {
        return std::process::ExitCode::from(status);
    }
    std::process::ExitCode::from(proven::interface::run_cli(&mut host::Host))
}
