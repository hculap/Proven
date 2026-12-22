//! Public CLI and MCP adapters to the same trusted project engine.
//! This layer cannot confer authority, issue a verdict or launch a tool.

mod cli;
mod reply;
mod schema;
mod service;
mod tools;
mod wire;

pub use cli::{Cli, parse, run_cli};
pub use reply::{Artifact, Contract, Description, Freshness, Reply, SCHEMA_VERSION};
pub use schema::{error_schema, result_schema, tool_list};
pub use service::serve;

use crate::diagnostic::Diagnostic;
use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackgroundAction {
    Start,
    Status(String),
    Cancel(String),
    /// Internal worker. A job ID alone never authorizes this operation.
    Worker(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    New {
        name: String,
    },
    Check {
        only: Option<String>,
    },
    Prove,
    Background {
        action: BackgroundAction,
    },
    Dev,
    Build,
    Test {
        run_id: String,
        suite: Option<String>,
    },
    Mutate {
        run_id: String,
    },
    Openapi {
        check: bool,
    },
    Report {
        run_id: String,
        strict: bool,
    },
    Describe,
    Contracts {
        operation_id: Option<String>,
    },
    Goals {
        run_id: String,
    },
    Explain {
        run_id: String,
        index: usize,
    },
    ReadReport {
        run_id: String,
    },
    Help {
        topic: Option<String>,
    },
    Mcp,
}

impl Command {
    pub fn name(&self) -> &'static str {
        match self {
            Self::New { .. } => "new",
            Self::Check { .. } => "check",
            Self::Prove | Self::Background { .. } => "prove",
            Self::Dev => "dev",
            Self::Build => "build",
            Self::Test { .. } => "test",
            Self::Mutate { .. } => "mutate",
            Self::Openapi { .. } => "openapi",
            Self::Report { .. } => "report",
            Self::Describe => "describe",
            Self::Contracts { .. } => "contracts",
            Self::Goals { .. } => "goals",
            Self::Explain { .. } => "explain",
            Self::ReadReport { .. } => "read-report",
            Self::Help { .. } => "help",
            Self::Mcp => "mcp",
        }
    }

    pub fn run_id(&self) -> Option<&str> {
        match self {
            Self::Test { run_id, .. }
            | Self::Mutate { run_id }
            | Self::Report { run_id, .. }
            | Self::Goals { run_id }
            | Self::Explain { run_id, .. }
            | Self::ReadReport { run_id } => Some(run_id),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Client {
    Cli,
    /// Expected identities rechecked against the trusted host before invoking
    /// the engine. The engine must check again at the actual point of use.
    Mcp {
        project_id: String,
        snapshot: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub app: PathBuf,
    pub command: Command,
    pub client: Client,
}

/// Only these execution requests exist over MCP. Each requires an external grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Permission {
    Check,
    Prove,
    Test,
    Mutate,
}

/// Construct only from current, independently trusted operator state.
/// Never deserialize this value from a client or a candidate project.
#[derive(Debug, Clone)]
pub struct Access {
    pub project_id: String,
    pub snapshot: String,
    grants: BTreeSet<Permission>,
    timeout: Duration,
}

impl Access {
    pub fn read_only(project_id: String, snapshot: String) -> Self {
        Self {
            project_id,
            snapshot,
            grants: BTreeSet::new(),
            timeout: tools::MAX_TIMEOUT,
        }
    }

    #[must_use]
    pub fn allow(mut self, permission: Permission) -> Self {
        self.grants.insert(permission);
        self
    }

    pub fn allows(&self, permission: Permission) -> bool {
        self.grants.contains(&permission)
    }

    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.min(tools::MAX_TIMEOUT);
        self
    }
}

/// Cancellation is one way. A tool cannot clear it or extend the deadline.
#[derive(Clone, Debug)]
pub struct Control {
    cancelled: Arc<AtomicBool>,
    noticed: Arc<AtomicBool>,
    start: Instant,
    timeout: Option<Duration>,
}

impl Control {
    /// Constrain a single invocation by the operator's limit. An existing
    /// client deadline and cancellation token remain in force.
    pub fn bounded(&self, limit: Duration) -> Self {
        Self {
            cancelled: self.cancelled.clone(),
            noticed: self.noticed.clone(),
            start: self.start,
            timeout: Some(self.timeout.map_or(limit, |t| t.min(limit))),
        }
    }

    pub fn new(timeout: Option<Duration>) -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            noticed: Arc::new(AtomicBool::new(false)),
            start: Instant::now(),
            timeout,
        }
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    /// Whether the work has seen the cancellation. Whoever waits for a tool
    /// polls all the time, sees it at once and stops that tool.
    pub fn noticed(&self) -> bool {
        self.noticed.load(Ordering::Acquire)
    }

    /// The CLI relies on the engine's own per-process time limits.
    pub fn remaining(&self) -> Option<Duration> {
        self.timeout.map(|t| t.saturating_sub(self.start.elapsed()))
    }

    /// Callback for process supervision in develop_controlled and
    /// compile_controlled. It is safe to poll without allocating.
    pub fn poll(&self) -> io::Result<()> {
        if self.remaining() == Some(Duration::ZERO) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if self.cancelled.load(Ordering::Acquire) {
            self.noticed.store(true, Ordering::Release);
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(())
    }

    pub fn check(&self) -> Result<(), Vec<Diagnostic>> {
        match self.poll() {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::TimedOut => Err(vec![timeout_error()]),
            Err(_) => Err(vec![Diagnostic::error(
                6,
                "interface",
                "CANCELLED",
                "The client cancelled the request.",
                "Check for interrupted work before issuing a new request.",
            )]),
        }
    }
}

fn timeout_error() -> Diagnostic {
    Diagnostic::error(
        6,
        "interface",
        "TIMEOUT",
        "The request exceeded its deadline.",
        "Check the host logs and resource limits before starting a fresh run.",
    )
}

/// The operator supplies this engine, including authorization at every
/// check, launch, read, and publication. Only dev may stream events.
/// Poll Control while running a child and stop its process group on error.
pub trait Engine: Send {
    fn invoke(
        &mut self,
        request: &Request,
        control: &Control,
        events: &mut dyn FnMut(&Reply) -> io::Result<()>,
    ) -> Reply;

    /// Archive a strict-report refusal discovered before dispatch. The
    /// optional run ID is an untrusted hint only. The operator authenticates
    /// it independently or issues a fresh failure ID. No execution here.
    fn refused_report(
        &mut self,
        app: &Path,
        run_id: Option<&str>,
        causes: Vec<Diagnostic>,
    ) -> Reply;

    /// Read current authority for a single call. No project execution here.
    fn mcp_access(&mut self, app: &Path) -> Result<Access, Vec<Diagnostic>>;
}

fn valid_id(id: &str) -> bool {
    id.len() <= 128
        && id.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
}

fn valid_symbol(name: &str, prefix: bool) -> bool {
    if prefix {
        return crate::engine::valid_prefix(name);
    }
    name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

#[cfg(test)]
mod tests;
