//! Evidence for a refused report invocation. A disputed public run is data.
//! Never parse its files as a report, attribute execution or reuse a receipt.
use super::*;
use proven::report::{Inputs, Report};

#[derive(Default)]
pub(super) struct Observation {
    files: Map,
    limits: BTreeSet<String>,
}

impl Observation {
    fn missing(&mut self, what: &str, errors: &[Diagnostic]) {
        let codes: BTreeSet<_> = errors.iter().map(|d| d.code.as_str()).collect();
        self.limits.insert(format!(
            "Refusal measurement unavailable for {what} ({})",
            codes.into_iter().collect::<Vec<_>>().join(", ")
        ));
    }

    fn file(&mut self, path: &str, result: Checks<String>) {
        match result {
            Ok(pin) => {
                self.files.insert(path.into(), pin);
            }
            Err(errors) => self.missing(path, &errors),
        }
    }

    // Only the operator's external record may select an existing run. Even
    // when an actual ELF is measured here it is never promoted to a tested ELF.
    fn contested(&mut self, ctx: &Context, id: &str) -> Option<Map> {
        let (pin, expected) = match ctx.contested_files(id) {
            Ok(record) => record,
            Err(e) => {
                self.missing("the requested run's independent record", &e);
                return None;
            }
        };
        self.files.insert("request/anchor.json".into(), pin);
        let observed = match snapshot(&ctx.path_root.join(id), &[]) {
            Ok(files) => files,
            Err(e) => {
                self.missing("the requested run's direct files", &e);
                return None;
            }
        };
        self.measure_run(&expected, &observed)
    }

    fn measure_run(&mut self, expected: &Map, observed: &Map) -> Option<Map> {
        // Keep a digest of every supplied byte via the canonical index. List
        // generated files, published artifacts and all differences explicitly.
        // This keeps refusal replies bounded on runs with thousands of logs.
        self.file("request/file-index", sha(observed));
        let mut generated = Map::new();
        for (path, hash) in observed {
            if let Some(name) = path.strip_prefix("generated/") {
                generated.insert(name.to_string(), hash.clone());
            } else if path.starts_with("bin/") || expected.get(path) != Some(hash) {
                self.files.insert(format!("submitted/{path}"), hash.clone());
            }
        }
        for (path, hash) in expected {
            if observed.get(path) != Some(hash) {
                self.files.insert(format!("expected/{path}"), hash.clone());
            }
        }
        (!generated.is_empty()).then_some(generated)
    }

    fn paths(&mut self) {
        // Input names are data, not Markdown links or paths to follow. The
        // report grammar forbids URI delimiters even in map keys.
        let mut names = Map::new();
        self.files.retain(|name, pin| {
            if name.contains(['?', '#', '%', ':']) || relative(name).is_err() {
                names.insert(
                    format!("nonportable/{}", digest(name.as_bytes())),
                    pin.clone(),
                );
                false
            } else {
                true
            }
        });
        if !names.is_empty() {
            self.limits.insert(
                "Nonportable input names are identified by SHA-256 of their UTF-8 map key.".into(),
            );
            self.files.extend(names);
        }
    }
}

pub(super) fn observe(
    app: &Path,
    context: &Checks<Context>,
    requested: Option<&str>,
    recheck: bool,
) -> Observation {
    let mut observation = Observation::default();
    let mut collect = |ctx: &Context| -> Checks<()> {
        let sources = if recheck {
            ctx.measure_sources()?
        } else {
            ctx.sources.clone()
        };
        let generated = requested.and_then(|id| observation.contested(ctx, id));
        let world = ctx.world_inputs(&sources, generated.as_ref())?;
        observation.files.extend(world);
        observation
            .files
            .insert("toolchain/authority".into(), ctx.authority.clone());
        observation.file("request/source-id", ctx.source_id_for(&sources));
        Ok(())
    };
    let errors = match context {
        Ok(ctx) => collect(ctx).err(),
        Err(errors) => Some(errors.clone()),
    };
    if let Some(errors) = errors {
        // Without confirmed authority, don't crawl arbitrary trees or use a
        // candidate-supplied revision, control directory or claimed digest.
        observation.missing("trusted project scope and full inputs", &errors);
        observation.file("project/api.toml", one(app, "api.toml"));
        observation.file(
            "toolchain/cli",
            std::env::current_exe()
                .map_err(tool)
                .and_then(|path| file_digest(&path).map_err(tool)),
        );
    }
    observation.paths();
    observation
}

pub(super) fn attach(report: &mut Report, before: Observation, after: Observation) {
    report.checks.limitations.push(
        "The maps describe the refused invocation. Submitted files are observations only. Expected hashes come from the separate operator record. No earlier build, proof or test is credited.".into(),
    );
    report
        .checks
        .limitations
        .extend(before.limits.union(&after.limits).cloned());
    report.inputs = Inputs::new(before.files, after.files);
    if let Some(cli) = report.inputs.files.get("toolchain/cli") {
        let tools = &mut report.run.toolchain;
        tools
            .digests
            .entry("Proven CLI".into())
            .or_insert_with(|| cli.clone());
        tools
            .versions
            .insert("Proven CLI".into(), env!("CARGO_PKG_VERSION").into());
    }
    if report.inputs.sha256 != report.inputs.after_sha256 {
        report
            .checks
            .limitations
            .push("Inputs changed during refusal measurement.".into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn refused() -> Report {
        Report::rejected(
            "denied".into(),
            "unavailable".into(),
            "PR".into(),
            "//app:sample".into(),
            deny("ELF_MISMATCH", "Conflicting bytes in the original run"),
        )
    }

    #[test]
    fn compares_an_observation_with_operator_bytes_without_approving_either() {
        let expected = Map::from([
            ("bin/app".into(), digest(b"built")),
            ("generated/defs".into(), digest(b"original")),
            ("logs/missing".into(), digest(b"log")),
            ("same".into(), digest(b"unchanged")),
        ]);
        let submitted = Map::from([
            ("bin/app".into(), digest(b"swapped")),
            ("generated/defs".into(), digest(b"altered")),
            ("added/item".into(), digest(b"extra")),
            ("same".into(), digest(b"unchanged")),
        ]);
        let mut before = Observation::default();
        let generated = before.measure_run(&expected, &submitted).unwrap();
        prefix(&mut before.files, "generated", &generated).unwrap();
        let mut after = Observation::default();
        let original = after.measure_run(&expected, &expected).unwrap();
        prefix(&mut after.files, "generated", &original).unwrap();
        let mut r = refused();
        attach(&mut r, before, after);
        let f = &r.inputs.files;
        assert_eq!(f["expected/bin/app"], digest(b"built"));
        assert_eq!(f["submitted/bin/app"], digest(b"swapped"));
        assert_eq!(f["submitted/added/item"], digest(b"extra"));
        assert_eq!(f["generated/defs"], digest(b"altered"));
        assert_eq!(f["expected/generated/defs"], digest(b"original"));
        assert_eq!(f["expected/logs/missing"], digest(b"log"));
        assert_eq!(f["request/file-index"], sha(&submitted).unwrap());
        assert_eq!(
            r.inputs.after["request/file-index"],
            sha(&expected).unwrap()
        );
        assert_ne!(r.inputs.sha256, r.inputs.after_sha256);
        assert!(r.build.executed_sha256.is_none() && r.build.actions.is_empty());
        assert_eq!(exit_code(&r.diagnostics), 3);
        Report::parse(&r.render().unwrap().json).unwrap();
    }

    #[test]
    fn path_delimiters_cannot_redirect_a_refusal_link_or_hide_a_change() {
        let mut before = Observation::default();
        let mut after = Observation::default();
        let bad = "submitted/escape?url";
        let key = format!("nonportable/{}", digest(bad.as_bytes()));
        for (o, value) in [(&mut before, b"a"), (&mut after, b"b")] {
            o.files.insert(bad.into(), digest(value));
            o.paths();
            assert_eq!(o.files[&key], digest(value));
        }
        let mut r = refused();
        attach(&mut r, before, after);
        assert_ne!(r.inputs.sha256, r.inputs.after_sha256);
        Report::parse(&r.render().unwrap().json).unwrap();
    }

    #[test]
    fn absent_authority_keeps_a_measured_manifest_without_crawling_the_project() {
        let app = std::env::temp_dir().join(unique().unwrap());
        fresh(&app).unwrap();
        let bytes = b"format = 15\n";
        write(&app, "api.toml", bytes).unwrap();
        symlink("/does/not/exist", app.join("other")).unwrap();
        let reply = presentation::rejected(
            &app,
            Some("absent"),
            deny("UNKNOWN_RUN", "No operator record"),
        );
        assert_eq!(exit_code(&reply.diagnostics), 3);
        assert_eq!(reply.complete, Some(false));
        assert_eq!(reply.decision.as_deref(), Some("REJECTED"));
        let root = app.join(reply.data["refusalRoot"].as_str().unwrap());
        let r = Report::parse(&read(&root, "report.json").unwrap()).unwrap();
        r.verify_links(&root).unwrap();
        assert_eq!(r.inputs.files["project/api.toml"], digest(bytes));
        assert_eq!(
            r.inputs.files["toolchain/cli"],
            file_digest(&std::env::current_exe().unwrap()).unwrap()
        );
        assert_eq!(r.inputs.files.len(), 2);
        assert_eq!(r.inputs.files, r.inputs.after);
        assert_eq!(r.run.commit, "unavailable");
        assert!(
            r.checks
                .limitations
                .iter()
                .any(|s| s.contains("trusted project scope"))
        );
        assert!(r.build.executed_sha256.is_none());
        assert_eq!(
            r.render().unwrap().inputs,
            read(&root, "inputs.json").unwrap()
        );
        assert_eq!(
            r.render().unwrap().markdown,
            read(&root, "report.md").unwrap()
        );
        fs::remove_dir_all(&app).unwrap();
    }
}
