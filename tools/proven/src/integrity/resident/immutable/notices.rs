//! Content-addressed repository notices on a live, independently sealed SDK.
//! The complete host inventory remains authoritative on every observation.
use super::{Filesystem, Session, Stamp, bad, file_digest, is_digest};
use crate::integrity::{Entry, Inventory};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::OnceLock;

const PREFIX: &str = "share/notices/repository/notices/";
type Measure<'a> = dyn Fn(&Path, &str, &fs::Metadata) -> io::Result<String> + 'a;

#[derive(Default)]
pub(super) struct Notices(OnceLock<BTreeMap<String, Stamp>>);

fn notice<'a>(name: &'a str, entry: &Entry) -> Option<&'a str> {
    let digest = name.strip_prefix(PREFIX)?;
    match entry {
        Entry::File {
            sha256,
            executable: false,
        } if is_digest(digest) && digest == sha256 => Some(digest),
        _ => None,
    }
}

impl Notices {
    fn check(&self, root: &Path, fs: Filesystem, entries: &Inventory) -> io::Result<()> {
        let mut current = BTreeMap::new();
        for (path, entry) in entries
            .range(PREFIX.to_owned()..)
            .take_while(|(path, _)| path.starts_with(PREFIX))
        {
            let Some(digest) = notice(path, entry) else {
                continue;
            };
            let file = root.join(path);
            let stamp = Stamp::read(&file, fs)?;
            if stamp.mode & 0o111 != 0 {
                return Err(bad("executable SDK notice"));
            }
            if self.0.get().is_none()
                && (file_digest(&file)? != digest || Stamp::read(&file, fs)? != stamp)
            {
                return Err(bad("unverified SDK notice"));
            }
            current.insert(path["share/".len()..].to_owned(), stamp);
        }
        // Never re-enroll changed files, even if a new Context is opened.
        match self.0.get() {
            Some(original) if original == &current => Ok(()),
            Some(_) => Err(bad("changed SDK notices")),
            None => self
                .0
                .set(current)
                .map_err(|_| bad("overlapping SDK notice measurement")),
        }
    }

    fn observe<E>(
        &self,
        root: &Path,
        fs: Filesystem,
        entries: &Inventory,
        check: impl FnOnce(&Measure<'_>) -> Result<(), E>,
    ) -> io::Result<Result<(), E>> {
        self.check(root, fs, entries)?;
        let bundle = root.join("share");
        let originals = self.0.get().ok_or_else(|| bad("missing SDK notices"))?;
        let result = check(&|path, relative, meta| {
            let Some(stamp) = originals.get(relative) else {
                return file_digest(path);
            };
            if path.as_os_str() != bundle.join(relative).as_os_str()
                || Stamp::from(meta, fs.device)? != *stamp
            {
                return Err(bad("SDK notice identity changed during inventory"));
            }
            let (_, digest) = relative
                .rsplit_once('/')
                .ok_or_else(|| bad("invalid SDK notice"))?;
            Ok(digest.to_owned())
        });
        self.check(root, fs, entries)?;
        Ok(result)
    }
}

impl Session {
    /// Check the exact SDK bundle in this process only. Neither the notice
    /// table nor its measurement function can escape the live observation.
    pub fn check_bundle<E>(
        &self,
        root: &Path,
        pin: &str,
        bundle: &Path,
        check: impl FnOnce(&Measure<'_>) -> Result<(), E>,
    ) -> io::Result<Result<(), E>> {
        let mut sdk = self.0.lock().map_err(|_| bad("SDK supervisor failed"))?;
        let verify = || {
            if !self.is_sealed()
                || sdk.witness.is_none()
                || sdk.root().as_os_str() != root.as_os_str()
                || sdk.pin != pin
                || root.join("share").as_os_str() != bundle.as_os_str()
            {
                return Err(bad("unmeasured SDK bundle"));
            }
            sdk.manifest()?;
            let images = sdk
                .custody
                .as_ref()
                .and_then(|held| held.images.as_ref())
                .ok_or_else(|| bad("missing immutable SDK images"))?;
            let result =
                images
                    .notices
                    .observe(root, images.filesystem, &sdk.verified.entries, check)?;
            sdk.manifest()?;
            Ok(result)
        };
        let result = verify();
        if !matches!(result, Ok(Ok(()))) {
            sdk.custody = None;
        }
        result
    }
}

#[cfg(test)]
mod tests;
