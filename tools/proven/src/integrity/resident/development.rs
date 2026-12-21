//! A sealed diagnostic still remeasures the current development inputs.
//! The parsed manifest and the exact compiler and Bazel images are held
//! by this process. Bracket every use with the live launcher measurement.
use super::{Manifest, Session, bad, immutable::Source};
use crate::integrity::{BAZEL, Inventory, RATTLE, file_digest};
use std::io;
use std::path::Path;

// The walk still validates each name, entry kind, link and mode. Never
// match a basename, another bin entry, a path alias or a nested tool.
fn scan_bin(root: &Path, bazel_digest: impl Fn() -> io::Result<String>) -> io::Result<Inventory> {
    let bazel = root.join(BAZEL);
    Manifest::development_entries(root, "bin", &|file| {
        if file.as_os_str() == bazel.as_os_str() {
            bazel_digest()
        } else {
            file_digest(file)
        }
    })
}

impl Session {
    /// This grants no build capability and returns no manifest or digest.
    pub fn verify_development(&self, root: &Path, pin: &str) -> io::Result<()> {
        let mut sdk = self.0.lock().map_err(|_| bad("SDK supervisor failed"))?;
        let mut verify = || {
            if !self.is_sealed()
                || sdk.witness.is_none()
                || sdk.root().as_os_str() != root.as_os_str()
                || sdk.pin != pin
            {
                return Err(bad("development SDK outside measured installation"));
            }
            sdk.manifest()?;
            let custody = sdk
                .custody
                .as_ref()
                .filter(|held| held.images.is_some())
                .ok_or_else(|| bad("missing immutable SDK images"))?;
            let compiler = root.join(RATTLE);
            if compiler.canonicalize()? != compiler {
                return Err(bad("indirect development compiler"));
            }
            let executable = custody.digest(root, Source::Compiler)?;
            let mut observed = scan_bin(root, || custody.digest(root, Source::Bazel))?;
            observed.extend(Manifest::development_area(root, "share")?);
            sdk.verified
                .check_development(&compiler, &observed, &executable)?;
            sdk.manifest().map(drop)
        };
        let result = verify();
        if result.is_err() {
            sdk.custody = None;
        }
        result
    }
}

#[cfg(test)]
mod tests;
