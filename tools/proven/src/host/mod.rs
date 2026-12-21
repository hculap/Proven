//! The only product command dispatcher. All trust roots arrive from the
//! operator or the pinned installed distribution, never from project TOML.
mod background;
mod build;
mod diagnostics;
mod files;
mod gate;
mod incremental;
mod live;
mod model;
mod mutations;
mod policy;
mod presentation;
mod refusal;
mod store;
mod strict;
mod testing;
mod watch;
mod workflow;
use files::*;
use policy::Context;
use proven::{
    action, checker as ck,
    diagnostic::{Diagnostic, exit_code},
    engine,
    generation::{Project, Tree, Variant},
    integrity::{self, digest, file_digest},
    interface::{self, Command, Control, Engine, Reply, Request},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use store::Run;

type Checks<T> = Result<T, Vec<Diagnostic>>;
type Map = BTreeMap<String, String>;

fn deny(code: &str, reason: impl Into<String>) -> Vec<Diagnostic> {
    vec![Diagnostic::policy(code, reason)]
}
fn require(test: bool, code: &str, why: impl Into<String>) -> Checks<()> {
    if test { Ok(()) } else { Err(deny(code, why)) }
}
fn tool(error: impl ToString) -> Vec<Diagnostic> {
    vec![Diagnostic::error(
        6,
        "host",
        "HOST_ERROR",
        error.to_string(),
        "Inspect the isolated operator log. Repair the environment and rerun the affected stage.",
    )]
}
fn now() -> Checks<u64> {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(tool)?
            .as_millis(),
    )
    .map_err(tool)
}

pub struct Host;
impl Engine for Host {
    fn invoke(
        &mut self,
        r: &Request,
        control: &Control,
        events: &mut dyn FnMut(&Reply) -> std::io::Result<()>,
    ) -> Reply {
        match workflow::invoke(r, control, events) {
            Ok(reply) => reply,
            Err(errors) if matches!(r.command, Command::Report { .. }) => {
                presentation::rejected(&r.app, r.command.run_id(), errors)
            }
            Err(errors) => Reply::failure(errors),
        }
    }
    fn mcp_access(&mut self, app: &Path) -> Checks<interface::Access> {
        require(
            std::env::var_os("PROVEN_SEALED_SDK").is_none(),
            "SDK_MODE",
            "MCP cannot select the sealed SDK profile",
        )?;
        Context::diagnostic(app)?.access()
    }
    fn refused_report(&mut self, app: &Path, id: Option<&str>, causes: Vec<Diagnostic>) -> Reply {
        presentation::rejected(app, id, causes)
    }
}
