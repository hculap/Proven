//! Strict records for the peer, action client and independent census.
use serde::{Deserialize, Serialize};

macro_rules! record {
    ($name:ident { $($field:ident: $ty:ty,)+ }) => {
        #[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
        #[serde(deny_unknown_fields, rename_all = "camelCase")]
        pub struct $name { $(pub $field: $ty,)+ }
    };
}

record!(Offer {
    role: String,
    session: String,
    generation: u64,
    ticket: u8,
    driver_argv_sha256: String,
    argv_sha256: String,
});

record!(Identity {
    pid: u32,
    start: u64,
    thread: u32,
    session: String,
    pipes: [u64; 3],
    owner_fds: [u32; 3],
    owner_pid: u32,
    pid_fd: u32,
    proc_fd: u32,
    idle_fd: u32,
    device: u64,
    inode: u64,
    compiler_sha256: String,
    argv_sha256: String,
});

record!(Idle {
    identity: Identity,
    generation: u64,
    number: u8,
    last_sha256: String,
});

record!(Entered {
    identity: Identity,
    answer: String,
});

record!(Process {
    pid: u32,
    start: u64,
    observed_image: bool,
    start_ns: u64,
    stop_ns: u64,
    elapsed_ns: u64,
    compiler: String,
    compiler_sha256: String,
});

record!(Returned {
    process: Process,
    answer: String,
    exit: u8,
    stderr_hex: String,
});

// Absolute Unix wall time and monotonic elapsed time since Fleet construction.
record!(When {
    wall_ns: u64,
    elapsed_ns: u64,
});

record!(Stopped {
    identity: Identity,
    offer: Offer,
    exit: u8,
    requests: u8,
    stderr_bytes: u64,
    stderr_sha256: String,
    stopped_at: When,
});

record!(Trace {
    offer: Offer,
    nonce: String,
    sandbox: u32,
    device: u64,
    inode: u64,
    driver_argv: Vec<String>,
    argv: Vec<String>,
    previous_sha256: Option<String>,
    born: When,
    activated: When,
    entered_at: When,
    released: When,
    returned_at: When,
    finished: When,
    token: String,
    entered: Entered,
    go: String,
    returned: Returned,
    stopped: Option<Stopped>,
    empty_test: bool,
});
