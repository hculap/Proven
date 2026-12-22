//! Public run artifacts have a separate, operator-owned integrity anchor.
//! Only observed results produced under the private lock can replace it.
use super::*;
use std::os::unix::fs::OpenOptionsExt;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Proof {
    pub name: String,
    pub directory: String,
    pub executable: String,
    pub identity: String,
    pub receipt: String,
    pub elapsed_ms: u64,
    pub input_sha256: String,
    pub status: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ResultRow {
    pub run_id: String,
    pub input_sha256: String,
    pub id: String,
    pub passed: bool,
    pub complete: bool,
    pub evidence: Vec<String>,
    pub reason: String,
    pub detail: Value,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct State {
    pub schema_version: u8,
    pub run_id: String,
    pub project: String,
    pub profile: String,
    pub revision: String,
    pub source_id: String,
    pub started: u64,
    pub inputs: Map,
    pub after: Map,
    pub generated: Map,
    pub proof: Option<Proof>,
    pub tests: BTreeMap<String, ResultRow>,
    pub mutations: BTreeMap<String, ResultRow>,
    pub subset: Option<String>,
    pub diagnostics: Vec<Diagnostic>,
    pub checker_receipts: Vec<String>,
    pub verified_tests: bool,
    pub verified_mutations: bool,
    /// Whether a decision of this run was made on a machine with a network.
    /// Absent if none was. The checker receives no such fact.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub networked: bool,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Anchor {
    run_id: String,
    project: String,
    private_id: String,
    source_id: String,
    inputs_sha256: String,
    files: Map,
}

pub struct Run {
    pub directory: PathBuf,
    pub state: State,
    anchor_root: PathBuf,
    previous: Map,
}

pub fn lock(ctx: &Context) -> Checks<fs::File> {
    let f = handle(ctx)?;
    f.try_lock()
        .map_err(|_| deny("RUN_BUSY", "The operator is processing an earlier request"))?;
    Ok(f)
}

// A diagnostic command never opens another run or mutates a publication.
// It has its own unique run and checker requests. Native cache changes use
// the per-layout exclusive lock in incremental::Session.
pub fn handle(ctx: &Context) -> Checks<fs::File> {
    let file = ctx.plan.private.join("host.lock");
    require(!file.is_symlink(), "STATE_LOCK", "Indirect lock")?;
    let f = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .mode(0o600)
        .read(true)
        .write(true)
        .open(file)
        .map_err(tool)?;
    checked_file(&ctx.plan.private, "host.lock")?;
    Ok(f)
}

impl Context {
    /// Resolve a contested run only through the operator's private directory.
    /// A failed input comparison still permits measuring that run, never using it.
    pub(super) fn contested_files(&self, id: &str) -> Checks<(String, Map)> {
        require(
            safe_name(id) && id.len() <= 128,
            "RUN_ID",
            "Invalid run identifier",
        )?;
        let bytes = read(&self.state_base()?, &format!("{id}.json")).map_err(|_| {
            deny(
                "UNKNOWN_RUN",
                format!("Missing independent record for {id}"),
            )
        })?;
        let record: Anchor = serde_json::from_slice(&bytes).map_err(tool)?;
        require(
            record.run_id == id
                && record.private_id == self.private_id()?
                && record.project == self.rules.project,
            "RUN_SCOPE",
            "The contested record has a different authority",
        )?;
        Ok((digest(&bytes), record.files))
    }

    fn state_base(&self) -> Checks<PathBuf> {
        let dir = self.plan.private.join("records");
        private(&dir)?;
        Ok(dir)
    }
    pub fn private_id(&self) -> Checks<String> {
        sha(&(
            &self.app,
            &self.rules.project,
            &self.rules.profile,
            &self.plan.bundle_files,
            &self.plan.revision,
        ))
    }

    pub fn latest(&self) -> Checks<Option<String>> {
        let file = format!("latest/{}.json", self.source_id()?);
        if !self.plan.private.join(&file).try_exists().map_err(tool)? {
            return Ok(None);
        }
        data(&self.plan.private, &file).map(Some)
    }

    pub fn mark_latest(&self, run: &Run) -> Checks<()> {
        require(
            run.state.proof.is_some(),
            "NO_PUBLICATION",
            "Cannot activate an unsuccessful build",
        )?;
        json(
            &self.plan.private,
            &format!("latest/{}.json", self.source_id()?),
            run.id(),
        )
    }
}

impl Run {
    pub fn start(ctx: &Context) -> Checks<Self> {
        let reservation = ctx.plan.private.join("next-run-id");
        let id = if reservation.try_exists().map_err(tool)? {
            require(
                !ctx.rules.b15 && ctx.plan.prepared.is_some(),
                "RESERVED_ID",
                "Externally reserved IDs require an isolated diagnostic profile",
            )?;
            let raw = String::from_utf8(read(&ctx.plan.private, "next-run-id")?).map_err(tool)?;
            let id = raw.strip_suffix('\n').unwrap_or(&raw);
            require(
                id.len() <= 128
                    && id.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
                    && !ctx
                        .state_base()?
                        .join(format!("{id}.json"))
                        .try_exists()
                        .map_err(tool)?,
                "RESERVED_ID",
                "Invalid or reused controller reservation",
            )?;
            write(
                &ctx.plan.private,
                &format!("reservations/{id}"),
                raw.as_bytes(),
            )?;
            fs::remove_file(reservation).map_err(tool)?;
            id.to_owned()
        } else {
            unique()?
        };
        let source_id = ctx.source_id()?;
        let anchor_root = ctx.state_base()?;
        let inputs = ctx.world_inputs(&ctx.sources, None)?;
        let state = State {
            schema_version: 1,
            run_id: id.clone(),
            project: ctx.rules.project.clone(),
            profile: ctx.rules.profile.clone(),
            revision: ctx.plan.revision.clone(),
            source_id,
            started: ctx.started,
            inputs,
            after: Map::new(),
            generated: Map::new(),
            proof: None,
            tests: BTreeMap::new(),
            mutations: BTreeMap::new(),
            subset: None,
            diagnostics: vec![],
            checker_receipts: vec![],
            verified_tests: false,
            verified_mutations: false,
            networked: ctx.networked(),
        };
        mkdirs(&ctx.app, "out")?;
        let directory = ctx.path_root.join(&id);
        fresh(&directory)?;
        Ok(Self {
            directory,
            state,
            anchor_root,
            previous: Map::new(),
        })
    }

    pub fn open(ctx: &Context, id: &str) -> Checks<Self> {
        require(
            safe_name(id) && id.len() <= 128,
            "RUN_ID",
            "Invalid run identifier",
        )?;
        let anchor_root = ctx.state_base()?;
        let name = format!("{id}.json");
        let anchor: Anchor = data(&anchor_root, &name).map_err(|_| {
            deny(
                "UNKNOWN_RUN",
                format!("Missing independent record for {id}"),
            )
        })?;
        require(
            anchor.run_id == id
                && anchor.private_id == ctx.private_id()?
                && anchor.project == ctx.rules.project
                && anchor.source_id == ctx.source_id()?,
            "RUN_SCOPE",
            "Stale revision, project, profile or application inputs",
        )?;
        let directory = ctx.path_root.join(id);
        let files = snapshot(&directory, &[]).map_err(|_| {
            deny(
                "ARTIFACT_PATH",
                "Run files are missing, indirect or outside the artifact directory",
            )
        })?;
        if files != anchor.files {
            let mut errors = Vec::new();
            for key in files
                .keys()
                .chain(anchor.files.keys())
                .collect::<BTreeSet<_>>()
            {
                if files.get(key) == anchor.files.get(key) {
                    continue;
                }
                let code = if key == "bin/publication.json" {
                    "RECEIPT_MISMATCH"
                } else if key.starts_with("bin/") {
                    "ELF_MISMATCH"
                } else if key.ends_with("receipt.json") || key == "state.json" {
                    "RECEIPT_MISMATCH"
                } else {
                    "EVIDENCE_DRIFT"
                };
                errors.push(Diagnostic::policy(
                    code,
                    format!("Run {id} has a missing, stale or substituted file: {key}"),
                ));
            }
            return Err(errors);
        }
        let state: State = data(&directory, "state.json")?;
        let inputs = ctx.world_inputs(
            &ctx.sources,
            (!state.generated.is_empty()).then_some(&state.generated),
        )?;
        let hash = sha(&inputs)?;
        require(
            state.schema_version == 1
                && state.run_id == id
                && state.source_id == anchor.source_id
                && state.project == ctx.rules.project
                && state.profile == ctx.rules.profile
                && state.revision == ctx.plan.revision
                && state.inputs == inputs
                && state.after == inputs
                && anchor.inputs_sha256 == hash,
            "MIXED_SCOPE",
            "Run, before/after hashes, revision or scope do not agree",
        )?;
        for (key, row) in state.tests.iter().chain(&state.mutations) {
            require(
                row.id == *key
                    && row.run_id == id
                    && row.input_sha256 == hash
                    && !row.evidence.is_empty()
                    && row.evidence.iter().all(|p| files.contains_key(p)),
                "MIXED_EVIDENCE",
                format!("Invalid evidence for {key}"),
            )?;
        }
        if let Some(proof) = &state.proof {
            background::require_complete(ctx, id)?;
            require(
                hash == proof.input_sha256
                    && proof.status == "PROVED"
                    && files.get(&proof.executable) == Some(&proof.identity)
                    && files.contains_key(&proof.receipt),
                "ELF_MISMATCH",
                "Publication and verdict receipt do not agree",
            )?;
        }
        let run = Self {
            directory,
            state,
            anchor_root,
            previous: files,
        };
        run.remeasure(ctx)?;
        Ok(run)
    }

    pub fn id(&self) -> &str {
        &self.state.run_id
    }

    pub fn remeasure(&self, ctx: &Context) -> Checks<Map> {
        let files = ctx.fresh()?;
        let generated = if self.state.generated.is_empty() {
            None
        } else {
            let actual = snapshot(&self.directory.join("generated"), &[])?;
            require(
                actual == self.state.generated,
                "GENERATION_DRIFT",
                "Generated files changed after authorization",
            )?;
            Some(actual)
        };
        let observed = ctx.world_inputs(&files, generated.as_ref())?;
        require(
            self.state.inputs == observed,
            "STALE_INPUTS",
            "Before and after maps disagree",
        )?;
        Ok(observed)
    }

    pub fn record(&mut self, ctx: &Context, receipt: &ck::Receipt) -> Checks<String> {
        let path = ctx.archive(&self.directory, receipt)?;
        self.state.checker_receipts.push(path.clone());
        self.state.networked |= ctx.networked();
        Ok(path)
    }

    pub fn row(
        &self,
        id: &str,
        passed: bool,
        complete: bool,
        evidence: Vec<String>,
        reason: String,
        detail: Value,
    ) -> Checks<ResultRow> {
        for link in &evidence {
            checked_file(&self.directory, link)?;
        }
        Ok(ResultRow {
            run_id: self.id().into(),
            input_sha256: sha(&self.state.inputs)?,
            id: id.into(),
            passed,
            complete,
            evidence,
            reason,
            detail,
        })
    }

    pub fn generated(&mut self, ctx: &Context, tree: Tree) -> Checks<()> {
        let target = self.directory.join("generated");
        fresh(&target)?;
        tree.write(&target)?;
        for name in [
            "bindings.json",
            "openapi.json",
            "ir.json",
            "instance.json",
            "sources.json",
        ] {
            write(&self.directory, name, &read(&target, name)?)?;
        }
        self.state.generated = snapshot(&target, &[])?;
        self.state.inputs = ctx.world_inputs(&ctx.sources, Some(&self.state.generated))?;
        self.state.after = self.remeasure(ctx)?;
        Ok(())
    }

    pub fn save(&mut self, ctx: &Context) -> Checks<()> {
        let after = self.remeasure(ctx)?;
        self.state.after = after;
        json(&self.directory, "state.json", &self.state)?;
        let mut lines = Vec::new();
        for d in &self.state.diagnostics {
            serde_json::to_writer(&mut lines, d).map_err(tool)?;
            lines.push(b'\n');
        }
        put(&self.directory, "diagnostics.jsonl", &lines)?;
        let files = snapshot(&self.directory, &[])?;
        for (path, digest) in &self.previous {
            if matches!(
                path.as_str(),
                "state.json" | "report.json" | "report.md" | "inputs.json" | "diagnostics.jsonl"
            ) {
                continue;
            }
            require(
                files.get(path) == Some(digest),
                "RECORD_DRIFT",
                format!("Previously sealed input changed: {path}"),
            )?;
        }
        let anchor = Anchor {
            run_id: self.id().to_owned(),
            private_id: ctx.private_id()?,
            project: ctx.rules.project.clone(),
            source_id: ctx.source_id()?,
            inputs_sha256: sha(&self.state.inputs)?,
            files,
        };
        json(&self.anchor_root, &format!("{}.json", self.id()), &anchor)?;
        self.previous = anchor.files;
        Ok(())
    }
}
