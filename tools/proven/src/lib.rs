//! Shared host-side integrity checks for the Proven SDK and its operator.
// Linux SO_PEERCRED through the pinned nightly's safe standard library.
#![feature(peer_credentials_unix_socket, linux_pidfd, process_setsid)]
pub mod action;
pub mod checker;
pub mod diagnostic;
pub mod engine;
pub mod generation;
pub mod integrity;
pub mod interface;
pub mod manifest;
pub mod report;
