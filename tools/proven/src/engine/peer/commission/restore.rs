//! Restore-only enrollment for a cache produced on a different runner.
//! The externally reviewed cold authorization is part of the installed
//! seal. No application profile or executable decision is issued here.

use super::*;
use crate::integrity::is_digest;
use std::collections::BTreeSet;

const RECEIPT: &str = "/sdk/share/locks/worker-restore.json";
const MANIFEST: &str = "/sdk/share/locks/worker-cache.json";
const SEALED: &str = "/sdk/lib/worker-cache";

macro_rules! record {
    ($name:ident { $($field:ident: $type:ty),* $(,)? }) => {
        #[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
        #[serde(deny_unknown_fields, rename_all = "camelCase")]
        struct $name { $( $field: $type ),* }
    };
}

record!(Requested {
    format: String,
    release_credit: bool,
    authorization_sha256: String,
    restore_sha256: String,
});
record!(Artifact {
    id: u64,
    name: String,
    zip_sha256: String,
    tar_sha256: String
});
record!(Authorization {
    format: String,
    signed: bool,
    release_credit: bool,
    mode: String,
    repository: String,
    workflow: String,
    run: u64,
    attempt: u32,
    revision: String,
    commission: Artifact,
    cold: Artifact,
    inventory_sha256: String,
    assessment_sha256: String,
    cold_receipt_sha256: String,
    worker_sha256: String,
    cache_manifest_sha256: String,
    projection_sha256: String,
    review_sha256: String,
    dispatch_sha256: String,
    command_sha256: String,
});
record!(Source {
    format: String,
    signed: bool,
    release_credit: bool,
    mode: String,
    restored: bool,
    authorization_sha256: String,
    authorization: Authorization,
    worker_sha256: String,
    worker_cache_sha256: String,
    archive_sha256: String,
    projection_sha256: String,
    upstream_projection_sha256: String,
    library_sha256: String,
    files: usize,
});
record!(Manifest {
    archive_sha256: String,
    files: BTreeMap<String, String>,
});

fn canonical(value: &impl Serialize) -> io::Result<Vec<u8>> {
    let mut result = serde_json::to_vec(&serde_json::to_value(value)?)?;
    result.push(b'\n');
    Ok(result)
}

impl Source {
    fn check(&self, request: &Requested, component: &str, session: &str) -> io::Result<()> {
        let a = &self.authorization;
        let pins = [
            &a.commission.zip_sha256,
            &a.commission.tar_sha256,
            &a.cold.zip_sha256,
            &a.cold.tar_sha256,
            &a.inventory_sha256,
            &a.assessment_sha256,
            &a.cold_receipt_sha256,
            &a.worker_sha256,
            &a.cache_manifest_sha256,
            &a.projection_sha256,
            &a.review_sha256,
            &a.dispatch_sha256,
            &a.command_sha256,
            &self.upstream_projection_sha256,
            &self.library_sha256,
            &self.authorization_sha256,
        ];
        require(
            request.format == "proven.worker-restoration.v1"
                && !request.release_credit
                && is_digest(&request.restore_sha256)
                && request.authorization_sha256 == self.authorization_sha256
                && self.authorization_sha256 == digest(&canonical(a)?)
                && self.format == "proven.worker-restore-input.v1"
                && !self.signed
                && !self.release_credit
                && !self.restored
                && self.mode == "restore-only"
                && a.mode == self.mode
                && !a.signed
                && !a.release_credit
                && a.format == "proven.worker-restore-authorization.v1"
                && a.repository == "hculap/Proven"
                && a.workflow == ".github/workflows/worker-commission.yml"
                && a.run > 0
                && a.attempt == 1
                && session != format!("gh-{}-1", a.run)
                && a.revision.len() == 40
                && a.revision
                    .bytes()
                    .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
                && a.commission.name == "worker-commission-1"
                && a.cold.name == "worker-cold-1"
                && a.cold.id > 0
                && a.commission.id > 0
                && a.cold.id != a.commission.id
                && self.worker_sha256 == component
                && a.worker_sha256 == self.worker_sha256
                && self.worker_cache_sha256 == a.cache_manifest_sha256
                && self.archive_sha256 == a.cold.tar_sha256
                && self.projection_sha256 == a.projection_sha256
                && pins.iter().all(|p| is_digest(p))
                && pins.iter().collect::<BTreeSet<_>>().len() == pins.len()
                && (57..=65536).contains(&self.files),
            "unapproved cold-to-restore handoff",
        )
    }
}

fn approved(files: &BTreeMap<String, String>) -> io::Result<()> {
    let mut actions = 0;
    let mut compiler = false;
    for (name, pin) in files {
        let mut path = name.split('/');
        let section = path.next();
        let shard = path.next();
        let key = path.next().unwrap_or_default();
        require(
            is_digest(key) && is_digest(pin) && path.next().is_none() && shard == Some(&key[..2]),
            "malformed cache member",
        )?;
        match section {
            Some("ac") => actions += 1,
            Some("cas") => {
                require(
                    key == pin && !matches!(key, ENGINE | PRISTINE),
                    "bad cache content",
                )?;
                compiler |= key == DRIVER;
            }
            _ => return Err(bad("unrecognized cache section")),
        }
    }
    require(actions == 56 && compiler, "incomplete commissioning cache")
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Restore {
    source: Source,
    manifest: Manifest,
}

impl Restore {
    pub(super) fn read(
        settings: &serde_json::Value,
        component: &str,
        session: &str,
    ) -> io::Result<Self> {
        let request: Requested = serde_json::from_value(settings.clone())?;
        let raw = fs::read(RECEIPT)?;
        let source: Source = serde_json::from_slice(&raw)?;
        require(
            raw == canonical(&source)? && digest(&raw) == request.restore_sha256,
            "changed restoration input",
        )?;
        source.check(&request, component, session)?;
        let raw = fs::read(MANIFEST)?;
        require(
            digest(&raw) == source.worker_cache_sha256,
            "changed cache manifest",
        )?;
        let manifest: Manifest = serde_json::from_slice(&raw)?;
        require(
            manifest.archive_sha256 == source.archive_sha256
                && manifest.files.len() == source.files,
            "changed restoration archive",
        )?;
        approved(&manifest.files)?;
        // The entire SDK was already verified by the sealed launcher.
        for name in manifest.files.keys() {
            let path = Path::new(SEALED).join(name);
            let meta = path.symlink_metadata()?;
            require(
                meta.is_file()
                    && meta.nlink() == 1
                    && path.canonicalize()? == path
                    && meta.mode() & 0o7777 == 0o444,
                "indirect sealed cache member",
            )?;
        }
        Ok(Self { source, manifest })
    }

    pub(super) fn verify_contents(&self) -> io::Result<()> {
        let mut observed = BTreeMap::new();
        let cache = Path::new(CACHE);
        journal::package(cache, cache, &mut observed, 0)?;
        require(
            observed == self.manifest.files,
            "changed writable restoration cache",
        )
    }

    pub(super) fn projection(&self) -> &str {
        &self.source.upstream_projection_sha256
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn pin(label: &str) -> String {
        digest(label.as_bytes())
    }

    fn source() -> Source {
        let artifact = |id, name: &str| Artifact {
            id,
            name: name.into(),
            zip_sha256: pin(&format!("{name}-zip")),
            tar_sha256: pin(&format!("{name}-tar")),
        };
        let a = Authorization {
            format: "proven.worker-restore-authorization.v1".into(),
            signed: false,
            release_credit: false,
            mode: "restore-only".into(),
            repository: "hculap/Proven".into(),
            workflow: ".github/workflows/worker-commission.yml".into(),
            run: 100,
            attempt: 1,
            revision: "d".repeat(40),
            commission: artifact(9, "worker-commission-1"),
            cold: artifact(10, "worker-cold-1"),
            inventory_sha256: pin("inventory"),
            assessment_sha256: pin("independent"),
            cold_receipt_sha256: pin("receipt"),
            worker_sha256: pin("worker"),
            cache_manifest_sha256: pin("manifest"),
            projection_sha256: pin("projection"),
            review_sha256: pin("review"),
            dispatch_sha256: pin("journal"),
            command_sha256: pin("command"),
        };
        Source {
            format: "proven.worker-restore-input.v1".into(),
            signed: false,
            release_credit: false,
            mode: "restore-only".into(),
            restored: false,
            authorization_sha256: digest(&canonical(&a).unwrap()),
            worker_sha256: a.worker_sha256.clone(),
            worker_cache_sha256: a.cache_manifest_sha256.clone(),
            archive_sha256: a.cold.tar_sha256.clone(),
            projection_sha256: a.projection_sha256.clone(),
            upstream_projection_sha256: pin("actions"),
            library_sha256: pin("library"),
            files: 65,
            authorization: a,
        }
    }

    fn settings(s: &Source) -> Requested {
        Requested {
            format: "proven.worker-restoration.v1".into(),
            release_credit: false,
            authorization_sha256: s.authorization_sha256.clone(),
            restore_sha256: digest(&canonical(s).unwrap()),
        }
    }

    #[test]
    fn new_session_preserves_distinct_prior_observations() {
        let s = source();
        let request = settings(&s);
        let check = |s: &Source, r: &Requested| s.check(r, &pin("worker"), "gh-101-1");
        check(&s, &request).unwrap();
        assert!(s.check(&request, &pin("worker"), "gh-100-1").is_err());
        assert!(s.check(&request, &pin("other"), "gh-101-1").is_err());
        let mut v = s.clone();
        v.authorization.run += 1;
        assert!(check(&v, &request).is_err());
        for case in 0..15 {
            let mut s = s.clone();
            let a = &mut s.authorization;
            match case {
                0 => s.signed = true,
                1 => s.release_credit = true,
                2 => s.restored = true,
                3 => a.signed = true,
                4 => a.release_credit = true,
                5 => a.review_sha256 = a.assessment_sha256.clone(),
                6 => a.attempt = 2,
                7 => a.cold.id = a.commission.id,
                8 => a.cache_manifest_sha256 = pin("mixed-cache"),
                9 => a.projection_sha256 = pin("mixed-projection"),
                10 => a.cold.tar_sha256 = pin("mixed-archive"),
                11 => a.dispatch_sha256.clear(),
                12 => a.workflow.push('!'),
                13 => a.mode = "application".into(),
                _ => s.mode = "cold".into(),
            }
            s.authorization_sha256 = digest(&canonical(a).unwrap());
            assert!(check(&s, &settings(&s)).is_err(), "case {case}");
        }
    }

    #[test]
    fn only_complete_action_roster_and_direct_cas_names() {
        let mut files = BTreeMap::new();
        for n in 0..56 {
            let key = pin(&format!("{n}"));
            files.insert(format!("ac/{}/{key}", &key[..2]), pin("content"));
        }
        let name = format!("cas/{}/{DRIVER}", &DRIVER[..2]);
        assert!(approved(&files).is_err());
        files.insert(name.clone(), DRIVER.into());
        approved(&files).unwrap();
        for path in [
            "cas/x",
            "ac/../blob",
            "ac",
            "cas/../data",
            "ac/ab/",
            "ac/ac/extra",
            "data",
            "",
        ] {
            let mut invalid = files.clone();
            invalid.insert(path.into(), pin(path));
            assert!(approved(&invalid).is_err());
        }
        let mut missing = files.clone();
        missing.pop_first();
        assert!(approved(&missing).is_err());
        for extra in [ENGINE, PRISTINE] {
            let mut changed = files.clone();
            changed.insert(format!("cas/{}/{extra}", &extra[..2]), extra.into());
            assert!(approved(&changed).is_err());
        }
        files.insert(name, pin("bad"));
        assert!(approved(&files).is_err());
    }
}
