//! Separate operator-only application admission. The SDK CLI never invokes this binary.
#[path = "prepare/mod.rs"]
mod prepare;

fn main() -> std::process::ExitCode {
    std::process::ExitCode::from(prepare::main())
}
