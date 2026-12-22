//! The unverified preview of a development session. It compiles and runs
//! the current source before a proof exists. Nothing here opens a run,
//! takes the operator lock, asks the checker or marks a publication. The
//! compiler and its output stay in scratch space that no proof reads.
use super::service::{PORT, Process};
use super::*;
use build::Scratch;
use engine::preview::{Answer, Compiler, Layout, problems};
use proven::diagnostic::Span;

const LABEL: &str = "Unverified preview. No proof covers it.";
const FIRST: &str = "Unverified preview. No proof covers it, and the full proof that follows can still reject the same source.";
const ALONE: &str = "Unverified preview. No proof covers it, and none will follow, because this SDK has no review for this source. Like any program that you compile yourself, it runs with all your rights and without a sandbox.";

pub(super) fn failure(errors: Vec<Diagnostic>) -> Reply {
    let mut reply = Reply::failure(errors);
    reply.result = "PREVIEW_FAILED".into();
    reply.complete = Some(false);
    reply.limitations = vec![LABEL.into()];
    reply
}

/// This preview compiled, but its program did not start or stopped again.
/// What the reader was told about the source still holds.
pub(super) fn stopped(built: Reply, errors: Vec<Diagnostic>) -> Reply {
    let mut reply = failure(errors);
    reply.limitations = built.limitations;
    reply.project_id = built.project_id;
    reply.snapshot = built.snapshot;
    reply.data = built.data;
    reply.data.remove("preview");
    reply
}

/// Only a proof or a test reads these files. A preview compiles none of
/// them, so a project can add them after its endpoint already answers.
const PROOFS: [&str; 6] = [
    "proofs/Lib.antt",
    "specs/Contract.antt",
    "specs/Models.antt",
    "specs/Preservation.antt",
    "specs/Witnesses.antt",
    "tests/caller.rt",
];

/// The program that a preview compiles and the name of its crate.
type Subject = (Tree, String);

/// A reviewed source takes its declarations from the review, as the strict
/// path does. Any other source of an installed SDK is its own authority.
/// That is enough to show it. The proof never reads this tree.
fn subject(ctx: &Context, source: &Path) -> Checks<Subject> {
    if !ctx.unreviewed() {
        ctx.validate_review()?;
        return Ok((
            ctx.sources_tree(source, Variant::Production)?,
            ctx.program_name()?,
        ));
    }
    own(source)
}

/// The source is a private copy. The user's project gets no new file.
fn own(source: &Path) -> Checks<Subject> {
    let declare = || {
        for name in PROOFS {
            if !source.join(name).exists() {
                replace(source, name, b"")?;
            }
        }
        let project = Project::load(source, source)?;
        let name = project.catalogue.crate_name.clone();
        require(
            proven::manifest::identifier(&name),
            "PROGRAM_NAME",
            "The crateName in policy/catalogue.json is no valid identifier",
        )?;
        Ok((project.extending(Variant::Production, &[])?, name))
    };
    declare().map_err(|errors: Vec<_>| errors.into_iter().map(correctable).collect())
}

/// Nothing is refused here. Without a review, a declaration that does not
/// fit the project is a mistake in the source, like a type error.
fn correctable(mut error: Diagnostic) -> Diagnostic {
    if error.exit == 3 || error.code == "GEN_INPUT" {
        error.exit = 2;
        error.phase = "declaration".into();
        error.suggested_action = "Correct the project files and save them again.".into();
    }
    error
}

/// The files that the running compiler sees. Only changed ones are
/// replaced, so that it recompiles no more than the edit reaches.
struct Workspace {
    root: PathBuf,
    written: Map,
}

impl Workspace {
    fn new(root: PathBuf) -> Checks<Self> {
        fresh(&root)?;
        Ok(Self {
            root,
            written: Map::new(),
        })
    }

    fn place(&mut self, name: &str, hash: &str, bytes: &[u8]) -> Checks<()> {
        // Forget the old content first. An error here must not leave a
        // record that lets the next build skip this file.
        self.written.remove(name);
        replace(&self.root, name, bytes)?;
        self.written.insert(name.to_owned(), hash.to_owned());
        Ok(())
    }

    fn update(&mut self, bundle: &Path, protected: &Map, tree: &Tree) -> Checks<()> {
        let mut names = BTreeSet::new();
        for (name, hash) in protected {
            if !name.starts_with("runtime/src/") {
                continue;
            }
            names.insert(name.clone());
            if self.written.get(name) != Some(hash) {
                let bytes = read(bundle, name)?;
                require(
                    digest(&bytes) == *hash,
                    "TRUSTED_INPUT",
                    "The SDK runtime changed",
                )?;
                self.place(name, hash, &bytes)?;
            }
        }
        for (path, bytes) in &tree.files {
            let Some(name) = path.to_str().filter(|n| n.starts_with("app/src/")) else {
                continue;
            };
            names.insert(name.to_owned());
            let hash = digest(bytes);
            if self.written.get(name) != Some(&hash) {
                self.place(name, &hash, bytes)?;
            }
        }
        let gone = self.written.keys().filter(|name| !names.contains(*name));
        for name in gone.cloned().collect::<Vec<_>>() {
            fs::remove_file(checked_file(&self.root, &name)?).map_err(tool)?;
            self.written.remove(&name);
        }
        Ok(())
    }

    /// Keep the compiler's wording. Point at the user's file wherever the
    /// generator's source map has one.
    fn explain(&self, tree: &Tree, writable: &BTreeSet<String>, report: &str) -> Vec<Diagnostic> {
        let map: Value = tree
            .files
            .get(Path::new("sources.json"))
            .and_then(|raw| serde_json::from_slice(raw).ok())
            .unwrap_or_default();
        let rows = map["assembly"].as_array().map_or(&[][..], Vec::as_slice);
        let app = self
            .written
            .iter()
            .filter_map(|(name, hash)| Some((name.strip_prefix("app/")?.into(), hash.clone())))
            .collect();
        let mut errors = Vec::new();
        for problem in problems(&self.root, &app, report) {
            let mut d = Diagnostic::error(
                2,
                "preview",
                "PREVIEW_COMPILE",
                problem.message,
                "Correct the source at the indicated location and save it again.",
            );
            d.generated_span = problem.span.map(|s| Span {
                path: s.path,
                line: s.line,
                column: s.column,
                end_line: s.end_line,
                end_column: s.end_column,
            });
            d.source_span = d
                .generated_span
                .as_ref()
                .and_then(|span| diagnostics::map_source(span, rows));
            d.facts.push(problem.details);
            d.permitted_edits.extend(writable.iter().cloned());
            errors.push(d);
        }
        if errors.is_empty() {
            let mut d = Diagnostic::error(
                6,
                "preview",
                "PREVIEW_TOOL",
                "The compiler rejected the preview without naming an error.",
                "Inspect the quoted compiler output and wait for the full proof.",
            );
            let start = report.ceil_char_boundary(report.len().saturating_sub(4096));
            d.facts.push(report[start..].to_owned());
            errors.push(d);
        }
        errors
    }
}

/// How long each stage of the latest build took.
struct Stages(Instant, serde_json::Map<String, Value>);

impl Stages {
    fn done(&mut self, name: &str) {
        let now = Instant::now();
        let spent = now.duration_since(self.0).as_millis() as u64;
        self.1.insert(name.into(), json!(spent));
        self.0 = now;
    }
}

pub(super) struct Builder {
    // Dropped in this order. The compiler works inside the scratch space.
    // It serves one crate name.
    compiler: Option<(String, Compiler)>,
    workspace: Workspace,
    scratch: Scratch,
    serial: u64,
    copy: Option<PathBuf>,
}

impl Builder {
    pub(super) fn new(ctx: &Context) -> Checks<Self> {
        let scratch = Scratch::new(ctx)?;
        Ok(Self {
            compiler: None,
            workspace: Workspace::new(scratch.0.join("workspace"))?,
            scratch,
            serial: 0,
            copy: None,
        })
    }

    pub(super) fn build(
        &mut self,
        ctx: &Context,
        poll: engine::Poll<'_>,
    ) -> (Reply, Option<Image>) {
        let mut stages = Stages(ctx.start, serde_json::Map::new());
        stages.done("open");
        let (mut reply, image) = match self.compile(ctx, poll, &mut stages) {
            Ok(image) => {
                let mut reply = Reply::new("PREVIEW_UNVERIFIED");
                reply.complete = Some(false);
                (reply, Some(image))
            }
            Err(errors) => (failure(errors), None),
        };
        if ctx.unreviewed() {
            reply.limitations = vec![ALONE.into()];
        } else {
            reply.limitations = vec![FIRST.into()];
            reply.project_id = Some(ctx.rules.project.clone());
        }
        reply.snapshot = ctx.source_id().ok();
        reply.data.insert("previewMs".into(), json!(stages.1));
        (reply, image)
    }

    fn compile(
        &mut self,
        ctx: &Context,
        poll: engine::Poll<'_>,
        stages: &mut Stages,
    ) -> Checks<Image> {
        ctx.admit_machine()?;
        self.serial += 1;
        // Generate from a private copy, as the strict path does. A project is
        // small, so this copy always runs to its end.
        let source = self.scratch.0.join(format!("source-{}", self.serial));
        stage_cache(&ctx.source_root, &source, &ctx.sources, &Control::new(None))?;
        let subject = subject(ctx, &source);
        fs::remove_dir_all(&source).map_err(tool)?;
        let (tree, name) = subject?;
        self.workspace
            .update(&ctx.plan.bundle, &ctx.plan.bundle_files, &tree)?;
        stages.done("generate");
        let answer = self.answer(ctx, name, poll)?;
        stages.done("compile");
        match answer {
            Answer::Rejected(report) => {
                // A review limits the edits. Without one, any file may change.
                let mut writable = ctx.rules.writable.clone();
                if ctx.unreviewed() {
                    writable.clear();
                }
                Err(self.workspace.explain(&tree, &writable, &report))
            }
            Answer::Built(program) => {
                let image = self.keep(&program)?;
                stages.done("copy");
                Ok(image)
            }
        }
    }

    /// Ask the running compiler, or start one. After an error the process
    /// is gone and the next build starts another. So does this one if the
    /// process was lost since its last answer.
    fn answer(&mut self, ctx: &Context, name: String, poll: engine::Poll<'_>) -> Checks<Answer> {
        let running = self
            .compiler
            .take()
            .filter(|(served, _)| *served == name)
            .and_then(|(_, mut compiler)| compiler.rebuild().is_ok().then_some(compiler));
        let mut compiler = match running {
            Some(compiler) => compiler,
            None => {
                let (sdk, _) = ctx
                    .sdk
                    .as_ref()
                    .ok_or_else(|| deny("SDK_PIN", "Missing installed toolchain"))?;
                let output = self.scratch.0.join(format!("compiler-{}", self.serial));
                fresh(&output)?;
                Compiler::start(&Layout {
                    compiler: &sdk.join(integrity::RATTLE),
                    library: &sdk.join("lib/upstream/rattle/library"),
                    workspace: &self.workspace.root,
                    output: &output,
                    name: &name,
                })
                .map_err(tool)?
            }
        };
        let answer = compiler.answer(poll).map_err(tool)?;
        self.compiler = Some((name, compiler));
        Ok(answer)
    }

    /// The compiler patches its own file in the next build, so run a copy.
    /// The previous program has been retired by then.
    fn keep(&mut self, program: &Path) -> Checks<Image> {
        if let Some(previous) = self.copy.take() {
            fs::remove_file(previous).map_err(tool)?;
        }
        let name = format!("preview-{}", self.serial);
        let path = self.scratch.0.join(&name);
        fs::copy(program, &path).map_err(tool)?;
        self.copy = Some(path.clone());
        executable(&path)?;
        Image::open(&self.scratch.0, &name, &file_digest(&path).map_err(tool)?)
    }
}

/// A running program that no proof covers. It has no way to a publication.
pub(super) struct Preview(Process);

impl Preview {
    pub(super) fn start(
        image: Image,
        app: &Path,
        control: &Control,
        reply: &mut Reply,
    ) -> Checks<Self> {
        let mut process = Process::launch(&image, app, "Unverified preview", control)?;
        image.observe(process.id())?;
        process.alive()?;
        reply.data.insert(
            "preview".into(),
            json!({
                "verified": false,
                "address": format!("127.0.0.1:{PORT}"),
                "port": PORT,
                "pid": process.id(),
                "sha256": image.sha256,
            }),
        );
        Ok(Self(process))
    }
}

impl rounds::Program for Preview {
    fn poll(&mut self) -> Checks<bool> {
        self.0.alive().map(|()| true)
    }

    fn stop(mut self) -> Checks<()> {
        self.0.reap()
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::Scratch;
    use super::*;

    fn tree(entries: &[(&str, &str)]) -> Tree {
        Tree {
            files: entries
                .iter()
                .map(|(name, text)| (name.into(), text.as_bytes().to_vec()))
                .collect(),
        }
    }

    fn inode(path: &Path) -> u64 {
        use std::os::unix::fs::MetadataExt;
        path.metadata().unwrap().ino()
    }

    #[test]
    fn the_compiler_sees_only_sources_and_only_changed_files_move() {
        let root = Scratch::new();
        let bundle = root.0.join("share");
        fs::create_dir_all(bundle.join("runtime/src")).unwrap();
        fs::write(bundle.join("runtime/src/lib.rt"), "runtime").unwrap();
        let mut protected = Map::from([
            ("runtime/src/lib.rt".into(), digest(b"runtime")),
            ("runtime/proofs/Lib.antt".into(), digest(b"proof")),
            ("claims/hello.json".into(), digest(b"claims")),
        ]);
        let mut space = Workspace::new(root.0.join("workspace")).unwrap();
        let first = tree(&[
            ("app/src/main.rt", "one"),
            ("app/src/extra.rt", "extra"),
            ("app/proofs/Lib.antt", "proof"),
            ("app/BUILD.bazel", "rules"),
            ("sources.json", "{}"),
        ]);
        space.update(&bundle, &protected, &first).unwrap();
        let seen = snapshot(&space.root, &[]).unwrap();
        assert_eq!(
            seen.keys().collect::<Vec<_>>(),
            ["app/src/extra.rt", "app/src/main.rt", "runtime/src/lib.rt"]
        );
        assert_eq!(seen, space.written);
        let main = space.root.join("app/src/main.rt");
        let runtime = space.root.join("runtime/src/lib.rt");
        let before = (inode(&main), inode(&runtime));
        // Keep the old inodes in use, so that a new file cannot reuse one.
        let _held = (fs::File::open(&main).unwrap(), fs::File::open(&runtime));
        let second = tree(&[("app/src/main.rt", "two")]);
        space.update(&bundle, &protected, &second).unwrap();
        assert_ne!(inode(&main), before.0);
        assert_eq!(inode(&runtime), before.1);
        assert_eq!(fs::read(&main).unwrap(), b"two");
        assert!(!space.root.join("app/src/extra.rt").exists());
        // A runtime that differs from the SDK never reaches the compiler,
        // and the record forgets nothing that is still there.
        protected.insert("runtime/src/lib.rt".into(), digest(b"other"));
        assert_eq!(
            space.update(&bundle, &protected, &second).unwrap_err()[0].code,
            "TRUSTED_INPUT"
        );
        assert_eq!(snapshot(&space.root, &[]).unwrap(), space.written);
    }

    #[test]
    fn a_file_that_could_not_be_replaced_is_written_again() {
        let root = Scratch::new();
        let mut space = Workspace::new(root.0.join("workspace")).unwrap();
        let bundle = root.0.clone();
        let source = |text| tree(&[("app/src/main.rt", text)]);
        space.update(&bundle, &Map::new(), &source("one")).unwrap();
        let path = space.root.join("app/src/main.rt");
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(space.update(&bundle, &Map::new(), &source("two")).is_err());
        fs::remove_dir(&path).unwrap();
        // The first content again. A stale record would skip it.
        space.update(&bundle, &Map::new(), &source("one")).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"one");
    }

    // Hello with another endpoint, written as a user would write it.
    #[test]
    fn a_project_without_a_review_declares_its_own_endpoints() {
        let hello = Path::new("../../examples/hello");
        let root = Scratch::new();
        let app = root.0.join("app");
        copy(
            &hello.canonicalize().unwrap(),
            &app,
            &snapshot(&hello.canonicalize().unwrap(), &[]).unwrap(),
        )
        .unwrap();
        let edit = |name: &str, from: &str, to: &str| {
            let text = fs::read_to_string(app.join(name)).unwrap();
            assert_eq!(text.matches(from).count(), 1, "{name}: {from}");
            replace(&app, name, text.replace(from, to).as_bytes()).unwrap();
        };
        let (original, name) = own(&app).unwrap();
        assert_eq!(name, "hello");
        let reviewed = Project::load(hello, hello).unwrap();
        let same = reviewed.extending(Variant::Production, &[]).unwrap();
        assert!(original.files == same.files);

        edit(
            "api.toml",
            "[route.hello]",
            "[model.Health]\nstatus = \"string\"\n\n[route.health]\nget = \"/health\"\nok = \"Health\"\naccess = \"none\"\n\n[route.hello]",
        );
        let error = own(&app).err().unwrap();
        assert_eq!(exit_code(&error), 2, "{error:?}");
        edit(
            "policy/catalogue.json",
            "\"hello\": [",
            "\"health\": [\"ExactResponse\"], \"hello\": [",
        );
        let error = own(&app).err().unwrap();
        assert_eq!((exit_code(&error), &*error[0].code), (2, "BINDING"));
        assert_eq!(error[0].phase, "declaration");
        assert!(error[0].suggested_action.starts_with("Correct"));
        edit(
            "policy/bindings.json",
            "\"hello\": {",
            "\"health\": {\"kind\":\"constant\",\"value\":{\"status\":\"up\"},\"tests\":[\"response\"],\"assumptions\":[\"A02\"]}, \"hello\": {",
        );
        let (tree, _) = own(&app).unwrap();
        let text = |path: &str| String::from_utf8(tree.files[Path::new(path)].clone()).unwrap();
        assert!(text("app/src/main.rt").contains("health"));
        assert!(text("openapi.json").contains("/health"));
        // A handler with a body of its own next to the constant.
        edit(
            "api.toml",
            "[route.hello]",
            "[model.Terms]\nleft = \"i32\"\nright = \"i32\"\n\n[model.Sum]\nsum = \"i64\"\n\n[route.add]\npost = \"/add\"\nbody = \"Terms\"\nok = \"Sum\"\naccess = \"none\"\n\n[route.hello]",
        );
        edit(
            "policy/catalogue.json",
            "\"hello\": [",
            "\"add\": [\"ExactSum\"], \"hello\": [",
        );
        edit(
            "policy/bindings.json",
            "\"hello\": {",
            "\"add\": {\"kind\":\"handler\",\"decision\":\"Addition\",\"success\":\"Added\",\"clauses\":[{\"id\":\"sum\",\"predicate\":\"AddsBoth\",\"args\":[\"a\",\"result\"],\"properties\":[\"ExactSum\"]}],\"tests\":[\"response\"],\"assumptions\":[\"A01\"]}, \"hello\": {",
        );
        assert_eq!(exit_code(&own(&app).err().unwrap()), 2);
        let body = "{\n    Addition::Added(Sum { sum: a.r.left as i64 + a.r.right as i64 })\n}\n";
        replace(&app, "bodies/add.rt", body.as_bytes()).unwrap();
        let (tree, _) = own(&app).unwrap();
        let main = String::from_utf8(tree.files[Path::new("app/src/main.rt")].clone()).unwrap();
        assert!(main.contains("Sum { sum: a.r.left as i64 + a.r.right as i64 }"));
        // Nothing that only a proof or a test reads reaches the program.
        for folder in ["proofs", "specs", "tests"] {
            fs::remove_dir_all(app.join(folder)).unwrap();
        }
        let (bare, _) = own(&app).unwrap();
        let compiled = |tree: &Tree| {
            let mut files = tree.files.clone();
            files.retain(|path, _| path.starts_with("app/src") && !path.ends_with("witnesses.rt"));
            files
        };
        assert_eq!(compiled(&bare).len(), 2);
        assert!(compiled(&bare) == compiled(&tree));
        // The reviewed declarations still refuse the same source.
        assert!(Project::load(&app, hello).is_err());
        // Bytes that are no text can be repaired like any other mistake.
        fs::write(app.join("bodies/add.rt"), [0xff, 0xfe]).unwrap();
        let error = own(&app).err().unwrap();
        assert_eq!((exit_code(&error), &*error[0].code), (2, "GEN_INPUT"));
        assert!(error[0].message.contains("bodies/add.rt"), "{error:?}");
        fs::remove_file(app.join("policy/bindings.json")).unwrap();
        assert_eq!(exit_code(&own(&app).err().unwrap()), 2);
    }

    /// Write the files that the public guide shows under one label.
    fn copy_guide(label: &str, app: &Path) -> BTreeSet<String> {
        let guide = fs::read_to_string("../../docs/sdk/USER-GUIDE.md").unwrap();
        let mut names = BTreeSet::new();
        for block in guide.split(&format!("\n**{label}** · `")).skip(1) {
            let (name, rest) = block.split_once('`').unwrap();
            let (_, text) = rest.split_once("```").unwrap().1.split_once('\n').unwrap();
            let (text, _) = text.split_once("```\n").unwrap();
            replace(app, name, text.as_bytes()).unwrap();
            names.insert(name.to_owned());
        }
        names
    }

    // Both own projects of the guide, as a reader would copy them.
    #[test]
    fn the_projects_of_the_user_guide_can_be_previewed() {
        let hello = Path::new("../../examples/hello").canonicalize().unwrap();
        let root = Scratch::new();
        let (app, panel) = (root.0.join("app"), root.0.join("panel"));
        copy(&hello, &app, &snapshot(&hello, &[]).unwrap()).unwrap();
        fs::create_dir(&panel).unwrap();
        let program = |app: &Path| {
            let (tree, name) = own(app).unwrap();
            let main = tree.files[Path::new("app/src/main.rt")].clone();
            (name, String::from_utf8(main).unwrap())
        };
        assert_eq!(copy_guide("Your file", &app).len(), 4);
        let (name, main) = program(&app);
        assert_eq!(name, "hello");
        assert!(main.contains("Addition::Added(Sum { sum: left + right })"));
        assert_eq!(copy_guide("Project source", &panel).len(), 13);
        let (name, main) = program(&panel);
        assert_eq!(name, "panel");
        assert!(main.contains("Setting::Applied(Indicator { lamp: b })"));
    }

    // A real generated program and a report in the compiler's own layout.
    #[test]
    fn a_compile_error_points_at_the_body_that_the_user_wrote() {
        let example = Path::new("../../examples/inventory");
        let project = Project::load(example, example).unwrap();
        let tree = project.server(Variant::Production).unwrap();
        let root = Scratch::new();
        let mut space = Workspace::new(root.0.join("workspace")).unwrap();
        space.update(&root.0, &Map::new(), &tree).unwrap();
        let main = String::from_utf8(tree.files[Path::new("app/src/main.rt")].clone()).unwrap();
        let (name, body) = fs::read_dir(example.join("bodies"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .map(|path| {
                let name = path.file_name().unwrap().to_str().unwrap().to_owned();
                (name, fs::read_to_string(path).unwrap())
            })
            .min()
            .unwrap();
        let (index, wanted) = body
            .lines()
            .enumerate()
            .find(|(_, line)| line.len() > 8 && main.lines().filter(|l| l == line).count() == 1)
            .unwrap();
        let line = main.lines().position(|l| l == wanted).unwrap() + 1;
        let column = wanted.len() - wanted.trim_start().len() + 1;
        let gap = " ".repeat(line.to_string().len());
        let report = format!(
            "error: expected an expression\n{gap}--> app/src/main.rt:{line}:{column}\n{gap} |\n{line} | {wanted}\n{gap} | {}^^\n\nfound 1 error\n",
            " ".repeat(column - 1)
        );
        let writable = BTreeSet::from([format!("bodies/{name}")]);
        let errors = space.explain(&tree, &writable, &report);
        assert_eq!(errors.len(), 1);
        let d = &errors[0];
        assert_eq!((d.code.as_str(), d.exit), ("PREVIEW_COMPILE", 2));
        assert_eq!(d.message, "expected an expression");
        assert_eq!(d.generated_span.as_ref().unwrap().line, line);
        let span = d.source_span.as_ref().unwrap();
        assert_eq!(span.path, format!("bodies/{name}"));
        assert_eq!((span.line, span.column), (index + 1, column));
        assert_eq!(d.permitted_edits, [format!("bodies/{name}")]);
        let unknown = space.explain(&tree, &writable, "Segmentation fault\n");
        assert_eq!(unknown[0].code, "PREVIEW_TOOL");
        assert_eq!(exit_code(&unknown), 6);
    }

    #[test]
    fn a_preview_failure_is_labelled_and_names_no_result() {
        let reply = failure(vec![Diagnostic::error(
            2,
            "preview",
            "PREVIEW_COMPILE",
            "x",
            "y",
        )]);
        let doc = reply.document("dev", Duration::ZERO);
        assert_eq!(doc["result"], "PREVIEW_FAILED");
        assert_eq!(doc["exit"], 2);
        assert_eq!(doc["complete"], false);
        assert_eq!(doc["limitations"][0], LABEL);
        // A program that does not start keeps the label of its build.
        let mut built = Reply::new("PREVIEW_UNVERIFIED");
        built.limitations = vec![ALONE.into()];
        built.snapshot = Some("source".into());
        built.data.insert("previewMs".into(), json!({}));
        built.data.insert("preview".into(), json!({}));
        let later = stopped(built, tool("x")).document("dev", Duration::ZERO);
        assert_eq!(
            (&later["result"], &later["exit"]),
            (&json!("PREVIEW_FAILED"), &json!(6))
        );
        assert_eq!(
            (&later["limitations"][0], &later["snapshot"]),
            (&json!(ALONE), &json!("source"))
        );
        assert!(later["data"]["previewMs"].is_object() && later["data"]["preview"].is_null());
        for name in [
            "runId", "proof", "decision", "elf", "sha256", "address", "port",
        ] {
            assert!(doc[name].is_null(), "{name}");
        }
        let mut text = Vec::new();
        reply
            .write(&mut text, "dev", false, Duration::ZERO)
            .unwrap();
        assert!(
            String::from_utf8(text)
                .unwrap()
                .contains("Unverified preview.")
        );
    }
}
