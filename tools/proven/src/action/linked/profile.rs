use super::{BTreeMap, Digests, Path, bad, check, io};
use crate::action::{Projection, component, digest, is_digest};
use crate::integrity::file_digest;
use serde::Deserialize;

fn immutable(package: &str, file: &str) -> bool {
    file == "BUILD.bazel" || package == "app" && file == "src/openapi.json"
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Receipt {
    compiler_sha256: String,
    cache_sha256: String,
    library: Library,
}

#[derive(Deserialize)]
pub(super) struct Library {
    #[serde(rename = "logic.json")]
    pub logic: BTreeMap<String, Projection>,
    #[serde(rename = "logic-sources.json")]
    pub sources: BTreeMap<String, Projection>,
    #[serde(rename = "proof-products.json")]
    pub products: Digests,
    #[serde(rename = "theorems.json")]
    pub theorems: Digests,
}

/// The reviewed app/runtime source map includes BUILD.bazel and every source
/// in each package. A disk cache is opt-in and limited to the measured cold
/// upstream receipt. The controller verifies extraction and cache freshness.
pub struct LinkedProfile {
    pub(super) name: String,
    pub(super) inputs: BTreeMap<String, Digests>,
    pub(super) compiler: String,
    pub(super) lock: String,
    pub(super) cache: Option<String>,
    pub(super) library: Library,
}

impl LinkedProfile {
    /// Supply independently approved input hashes and separately measured
    /// compiler, library receipt and (if used) pristine cache archive bytes.
    /// The cache parameter is the lowercase SHA-256 of that archive.
    pub fn pinned(
        name: &str,
        compiler_sha256: &str,
        library_lock_bytes: &[u8],
        cache_archive_sha256: Option<&str>,
        inputs: BTreeMap<String, Digests>,
    ) -> io::Result<Self> {
        check(
            digest(library_lock_bytes)
                == digest(include_bytes!("../../../../../toolchain/library.lock.json")),
            "unapproved cold library receipt",
        )?;
        Self::measured(
            name,
            compiler_sha256,
            library_lock_bytes,
            cache_archive_sha256,
            inputs,
        )
    }

    /// Only the non-deserializable, measured supplemental compiler authority
    /// may enter this path. Keep the public pristine profile independent.
    pub(crate) fn companion(
        name: &str,
        auth: &crate::engine::peer::ProgramAuthority,
        inputs: BTreeMap<String, Digests>,
    ) -> io::Result<Self> {
        Self::measured(
            name,
            auth.client(),
            auth.bytes(),
            Some(auth.archive()),
            inputs,
        )
    }

    fn measured(
        name: &str,
        compiler_sha256: &str,
        library_lock_bytes: &[u8],
        cache_archive_sha256: Option<&str>,
        inputs: BTreeMap<String, Digests>,
    ) -> io::Result<Self> {
        check(
            !name.is_empty()
                && name != "runtime"
                && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'),
            "invalid application crate name",
        )?;
        let lock = digest(library_lock_bytes);
        let receipt: Receipt = serde_json::from_slice(library_lock_bytes)?;
        check(
            is_digest(compiler_sha256) && compiler_sha256 == receipt.compiler_sha256,
            "different compiler in cold library receipt",
        )?;
        if let Some(cache) = cache_archive_sha256 {
            check(
                is_digest(cache) && cache == receipt.cache_sha256,
                "unapproved upstream cache archive",
            )?;
        }
        check(inputs.len() == 2, "expected exactly two packages")?;
        for (package, entry) in [("runtime", "src/lib.rt"), ("app", "src/main.rt")] {
            let paths = inputs
                .get(package)
                .ok_or_else(|| bad("missing linked package"))?;
            check(
                paths.contains_key("BUILD.bazel") && paths.contains_key(entry),
                "incomplete linked package",
            )?;
            for (file, hash) in paths {
                let allowed = immutable(package, file)
                    || file
                        .split_once('/')
                        .is_some_and(|(directory, name)| match directory {
                            "src" => name.ends_with(".rt"),
                            "specs" | "lemmas" | "proofs" => name.ends_with(".antt"),
                            _ => false,
                        });
                check(
                    allowed
                        && !file.contains('=')
                        && file.split('/').all(component)
                        && is_digest(hash),
                    format!("unrecognized package input {file}"),
                )?;
            }
        }
        Ok(Self {
            name: name.to_owned(),
            inputs,
            compiler: compiler_sha256.to_owned(),
            lock,
            cache: cache_archive_sha256.map(str::to_owned),
            library: receipt.library,
        })
    }

    pub fn target(&self) -> String {
        format!("//app:{}", self.name)
    }

    pub fn test_targets(&self) -> [String; 2] {
        [
            "//runtime:runtime_test".to_owned(),
            format!("{}_test", self.target()),
        ]
    }

    /// For an unmodified build, compare both directories to the trusted
    /// input map and link/inputs.json before invoking Bazel. Review executable
    /// rules and all other workspace inputs separately before this step.
    pub fn verify_inputs(&self, workspace: &Path, link: &Path) -> io::Result<Digests> {
        check(link.symlink_metadata()?.is_dir(), "indirect linked capture")?;
        self.check_inputs(workspace, link, false)
    }

    /// Read the configured program or test graph before executing the build.
    /// This is a preflight only. The audit repeats the check on retained logs.
    pub fn plan(&self, bytes: &[u8], tests: bool) -> io::Result<super::LinkedPlan> {
        super::LinkedPlan::parse(bytes, self, tests, "app")
    }

    /// The approved paths and hashes consumed by the application actions.
    /// The pinned rules include all of src/**, including app/src/openapi.json.
    /// BUILD.bazel is separately verified against inputs.json and the trusted map.
    pub fn sources(&self) -> Digests {
        sources(&self.inputs)
    }

    /// Borrow the same authenticated upstream projections for attribution.
    pub fn failure_library(&self) -> crate::action::FailureLibrary<'_> {
        crate::action::FailureLibrary {
            logic: &self.library.logic,
            sources: &self.library.sources,
            products: &self.library.products,
        }
    }

    pub(super) fn check_inputs(
        &self,
        workspace: &Path,
        link: &Path,
        mutation: bool,
    ) -> io::Result<Digests> {
        check(
            workspace.symlink_metadata()?.is_dir(),
            "expected direct workspace",
        )?;
        let mut actual = BTreeMap::new();
        for package in self.inputs.keys() {
            let root = workspace.join(package);
            check(root.symlink_metadata()?.is_dir(), "indirect linked package")?;
            let mut rows = Digests::new();
            let mut pending = vec![root.clone()];
            while let Some(dir) = pending.pop() {
                for entry in std::fs::read_dir(dir)? {
                    let entry = entry?;
                    let path = entry.path();
                    if entry.file_type()?.is_dir() {
                        pending.push(path);
                        continue;
                    }
                    let file = path
                        .strip_prefix(&root)
                        .ok()
                        .and_then(Path::to_str)
                        .ok_or_else(|| bad("invalid source path"))?;
                    check(
                        entry.file_type()?.is_file() && self.inputs[package].contains_key(file),
                        format!("unexpected or indirect package source {file}"),
                    )?;
                    let hash = file_digest(&path)?;
                    if !mutation || immutable(package, file) {
                        check(
                            self.inputs[package][file] == hash,
                            format!("unapproved source {package}/{file}"),
                        )?;
                    }
                    rows.insert(file.to_owned(), hash);
                }
            }
            check(
                rows.keys().eq(self.inputs[package].keys()),
                "incomplete linked input closure",
            )?;
            actual.insert(package.to_owned(), rows);
        }
        let observed: Recorded =
            serde_json::from_reader(crate::action::direct_file(&link.join("inputs.json"))?)?;
        check(
            observed.runtime == actual["runtime"] && observed.app == actual["app"],
            "recorded linked inputs disagree",
        )?;
        Ok(sources(&actual))
    }
}

fn sources(inputs: &BTreeMap<String, Digests>) -> Digests {
    inputs
        .iter()
        .flat_map(|(package, files)| {
            files
                .iter()
                .filter(|(p, _)| *p != "BUILD.bazel")
                .map(move |(path, hash)| (format!("{package}/{path}"), hash.clone()))
        })
        .collect()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Recorded {
    #[serde(deserialize_with = "source_map")]
    app: Digests,
    #[serde(deserialize_with = "source_map")]
    runtime: Digests,
}

fn source_map<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Digests, D::Error> {
    input.deserialize_map(crate::action::archive::SourceManifest)
}
