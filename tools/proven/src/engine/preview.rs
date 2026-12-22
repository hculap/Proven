//! One compiler process that rebuilds an application without checking a
//! proof, the way the pinned Rattle iterates on its own projects. It gives
//! an executable or a report for a labelled preview. Neither is a plan,
//! receipt, cache entry or verdict, and no strict step reads them.
use super::dev::diagnostics::{excerpt, summary};
use super::tools::{direct, path};
use super::{DevSpan, Digests, Path, PathBuf, Poll, bad, create, fs, io, require};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

/// The crates of the pinned standard library, each after the ones it uses.
/// The edges are those of its BUILD.bazel files.
const LIBRARY: [(&str, &str); 7] = [
    ("core", ""),
    ("os", ",core"),
    ("access", ",core,os"),
    ("heap", ",core,os,access"),
    ("global", ",core"),
    ("alloc", ",core,global"),
    ("std", ",core,os,access,heap,global,alloc"),
];
const PAUSE: Duration = Duration::from_millis(5);
/// The compiler stops after one hundred errors. Never keep more than this.
const MESSAGES: u64 = 1 << 20;

pub struct Layout<'a> {
    pub compiler: &'a Path,
    /// The library directory of the same SDK.
    pub library: &'a Path,
    /// Holds runtime/ and app/. The caller changes it only between builds.
    pub workspace: &'a Path,
    /// A fresh private directory for this process.
    pub output: &'a Path,
    pub name: &'a str,
}

#[derive(Debug)]
pub enum Answer {
    /// The next build moves or patches this file. Copy it before use.
    Built(PathBuf),
    Rejected(String),
}

pub struct Compiler {
    child: Child,
    input: ChildStdin,
    answers: mpsc::Receiver<io::Result<String>>,
    messages: fs::File,
    program: PathBuf,
}

impl Drop for Compiler {
    fn drop(&mut self) {
        // A single process without children. The session keeps nothing.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn arguments(layout: &Layout<'_>) -> io::Result<Vec<String>> {
    let library = path(layout.library)?;
    require(
        !library.contains([',', '=']),
        "unsupported standard library path",
    )?;
    let mut argv = vec![
        "build".to_owned(),
        "--unproved".into(),
        "--incremental".into(),
        "--crate-name".into(),
        layout.name.into(),
        "--output".into(),
        path(&layout.output.join(layout.name))?.into(),
        "--library-crates".into(),
        LIBRARY.map(|(name, _)| name).join(","),
    ];
    argv.extend(LIBRARY.map(|(name, uses)| format!("{name}={library}/{name}/src/lib.rt{uses}")));
    argv.push("runtime=runtime/src/lib.rt,core,std".into());
    argv.push(format!("{}=app/src/main.rt,core,std,runtime", layout.name));
    Ok(argv)
}

impl Compiler {
    /// The first build starts at once and also compiles the library.
    /// Collect its answer before asking for another build.
    pub fn start(layout: &Layout<'_>) -> io::Result<Self> {
        direct(layout.library)?;
        let mut command = Command::new(layout.compiler);
        command.args(arguments(layout)?);
        Self::attach(command, layout)
    }

    fn attach(mut command: Command, layout: &Layout<'_>) -> io::Result<Self> {
        direct(layout.workspace)?;
        direct(layout.output)?;
        let log = layout.output.join("messages");
        let errors = create(&log)?;
        // Stay in the caller's process group, as the running service does.
        // A lost caller also closes stdin, which ends the compiler.
        let mut child = command
            .current_dir(layout.workspace)
            .env_clear()
            .env("HOME", layout.output)
            .env("PATH", "/usr/bin:/bin")
            .env("LANG", "C.UTF-8")
            .env("LC_ALL", "C.UTF-8")
            .env("TZ", "UTC")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(errors)
            .spawn()?;
        let (send, answers) = mpsc::channel();
        let streams = child.stdin.take().zip(child.stdout.take());
        let reader = streams.ok_or_else(|| bad("missing compiler streams"));
        let reader = reader.and_then(|(input, output)| {
            thread::Builder::new()
                .name("proven-preview-answers".into())
                .spawn(move || {
                    for line in BufReader::new(output).lines() {
                        if send.send(line).is_err() {
                            break;
                        }
                    }
                })?;
            Ok((input, fs::File::open(&log)?))
        });
        match reader {
            Ok((input, messages)) => Ok(Self {
                child,
                input,
                answers,
                messages,
                program: layout.output.join(layout.name),
            }),
            Err(error) => {
                child.kill()?;
                child.wait()?;
                Err(error)
            }
        }
    }

    pub fn rebuild(&mut self) -> io::Result<()> {
        self.input.write_all(b"\n")
    }

    /// Wait for the build in progress. After any error the process and its
    /// pending answer no longer match, so the caller must drop it.
    pub fn answer(&mut self, poll: Poll<'_>) -> io::Result<Answer> {
        let line = loop {
            match self.answers.recv_timeout(PAUSE) {
                Ok(line) => break line?,
                Err(mpsc::RecvTimeoutError::Timeout) => poll()?,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    let _ = self.child.kill();
                    let status = self.child.wait()?;
                    let text = self.report()?;
                    let last = text.trim_end().lines().next_back().unwrap_or_default();
                    return Err(bad(format!("compiler stopped ({status}) {last}")));
                }
            }
        };
        // The compiler writes its whole report before it answers.
        let report = self.report()?;
        match line.as_str() {
            "ok" => {
                require(
                    self.program.symlink_metadata()?.is_file(),
                    "missing preview executable",
                )?;
                Ok(Answer::Built(self.program.clone()))
            }
            "failed" => Ok(Answer::Rejected(report)),
            _ => Err(bad("unexpected answer from the compiler")),
        }
    }

    /// Everything written since the previous answer.
    fn report(&mut self) -> io::Result<String> {
        let mut bytes = Vec::new();
        (&self.messages).take(MESSAGES).read_to_end(&mut bytes)?;
        self.messages.seek(SeekFrom::End(0))?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
}

/// One error of a rejected build in the compiler's own words.
#[derive(Debug)]
pub struct Problem {
    pub message: String,
    /// The complete block with its source excerpt.
    pub details: String,
    pub span: Option<DevSpan>,
}

/// Split only at column zero, where an excerpt never starts. Locations
/// refer to the workspace that the build has just read.
pub fn problems(workspace: &Path, app: &Digests, report: &str) -> Vec<Problem> {
    let mut blocks: Vec<String> = Vec::new();
    for line in report.lines() {
        if line.starts_with("error: ") {
            blocks.push(line.to_owned());
        } else if let Some(block) = blocks.last_mut()
            && summary(line).is_none()
        {
            block.push('\n');
            block.push_str(line);
        }
    }
    blocks
        .into_iter()
        .map(|block| {
            let (header, rest) = block.split_once('\n').unwrap_or((&block, ""));
            Problem {
                message: header.trim_start_matches("error: ").to_owned(),
                span: excerpt(workspace, app, rest),
                details: block.trim_end().to_owned(),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::directory;
    use crate::engine::tests::Scratch;
    use std::cell::Cell;

    // Stands in for the compiler's session protocol. It never compiles, and
    // its file is no program. `next` selects the behavior of each build.
    const SESSION: &str = r#"
        while :; do
            [ -f "$1" ] && mv "$1" "$1.partial"
            case "$(cat next)" in
                good) echo 'note: this build checks no proof' >&2; echo made > "$1"; echo ok ;;
                lost) echo ok ;;
                bad) printf 'error: expected a type\n%s\n\nfound 1 error\n\n' "$(cat next.text)" >&2; echo failed ;;
                slow) exec sleep 20 ;;
                stop) echo 'error: compiler bug: stand-in' >&2; exit 3 ;;
                *) echo unknown ;;
            esac
            read line || exit 0
        done"#;

    struct Case {
        scratch: Scratch,
        compiler: Compiler,
    }

    impl Case {
        fn new(first: &str) -> Self {
            let scratch = Scratch::new();
            let root = scratch.0.canonicalize().unwrap();
            let (workspace, output) = (root.join("workspace"), root.join("output"));
            directory(&workspace).unwrap();
            directory(&output).unwrap();
            fs::write(workspace.join("next"), first).unwrap();
            fs::write(workspace.join("next.text"), "").unwrap();
            let mut command = Command::new("/bin/sh");
            command
                .args(["-c", SESSION, "session"])
                .arg(output.join("app"));
            let layout = Layout {
                compiler: Path::new("/bin/sh"),
                library: &root,
                workspace: &workspace,
                output: &output,
                name: "app",
            };
            let compiler = Compiler::attach(command, &layout).unwrap();
            Self { scratch, compiler }
        }

        fn next(&mut self, behavior: &str) -> io::Result<Answer> {
            fs::write(self.scratch.0.join("workspace/next"), behavior).unwrap();
            self.compiler.rebuild()?;
            self.compiler.answer(&|| Ok(()))
        }
    }

    #[test]
    fn one_process_answers_every_build_and_reports_only_its_own_errors() {
        let mut case = Case::new("bad");
        let pid = case.compiler.child.id();
        let Answer::Rejected(first) = case.compiler.answer(&|| Ok(())).unwrap() else {
            panic!("a failed first build must not end the session");
        };
        assert!(first.starts_with("error: expected a type"));
        for _ in 0..2 {
            let Answer::Built(program) = case.next("good").unwrap() else {
                panic!("expected a program");
            };
            assert_eq!(fs::read(&program).unwrap(), b"made\n");
            fs::write(
                case.scratch.0.join("workspace/next.text"),
                "  --> app/src/main.rt:1:1",
            )
            .unwrap();
            let Answer::Rejected(report) = case.next("bad").unwrap() else {
                panic!("expected a rejection");
            };
            assert_eq!(report.matches("error: ").count(), 1);
            assert!(!report.contains("note: "));
            assert!(!program.exists());
        }
        assert_eq!(case.compiler.child.id(), pid);
    }

    #[test]
    fn a_missing_program_unknown_answer_or_lost_process_is_never_a_preview() {
        for (behavior, reason) in [
            ("lost", "No such file"),
            ("other", "unexpected answer"),
            ("stop", "compiler bug: stand-in"),
        ] {
            let mut case = Case::new("good");
            case.compiler.answer(&|| Ok(())).unwrap();
            let error = case.next(behavior).unwrap_err().to_string();
            assert!(error.contains(reason), "{behavior} {error}");
        }
    }

    #[test]
    fn cancellation_stops_a_running_build() {
        let mut case = Case::new("slow");
        let pid = case.compiler.child.id();
        let polls = Cell::new(0);
        let result = case.compiler.answer(&|| {
            polls.set(polls.get() + 1);
            if polls.get() < 3 {
                Ok(())
            } else {
                Err(io::ErrorKind::Interrupted.into())
            }
        });
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
        drop(case);
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
    }

    #[test]
    fn arguments_never_request_a_proof_and_reject_ambiguous_paths() {
        let layout = |library| Layout {
            compiler: Path::new("/sdk/rattle"),
            library,
            workspace: Path::new("/private/workspace"),
            output: Path::new("/private/output"),
            name: "hello",
        };
        let argv = arguments(&layout(Path::new("/sdk/library"))).unwrap();
        assert_eq!(argv[..3], ["build", "--unproved", "--incremental"]);
        assert_eq!(argv[8], "core,os,access,heap,global,alloc,std");
        assert_eq!(argv[9], "core=/sdk/library/core/src/lib.rt");
        assert_eq!(
            argv[15..],
            [
                "std=/sdk/library/std/src/lib.rt,core,os,access,heap,global,alloc",
                "runtime=runtime/src/lib.rt,core,std",
                "hello=app/src/main.rt,core,std,runtime",
            ]
        );
        for path in ["/sdk,os", "/sdk=x", "/sdk x", "sdk"] {
            assert!(arguments(&layout(Path::new(path))).is_err(), "{path}");
        }
    }

    // Two reports of the pinned compiler for edits of the Hello example,
    // with shorter line numbers.
    #[test]
    fn every_error_keeps_its_wording_and_checked_location() {
        let scratch = Scratch::new();
        fs::create_dir_all(scratch.0.join("app/src")).unwrap();
        let source = "fn main() {}\nfn broken() -> u32 { \"x\" }\nfn other() -> bool { nothing }\n";
        fs::write(scratch.0.join("app/src/main.rt"), source).unwrap();
        let app = Digests::from([("src/main.rt".to_owned(), String::new())]);
        let report = r#"error: expected `u32`, found `&str`
 --> app/src/main.rt:2:22
  |
2 | fn broken() -> u32 { "x" }
  |                      ^^^

error: nothing named `nothing` is in scope
 --> app/src/main.rt:3:22
  |
3 | fn other() -> bool { nothing }
  |                      ^^^^^^^

found 2 errors
"#;
        let found = problems(&scratch.0, &app, report);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].message, "expected `u32`, found `&str`");
        assert!(found[0].details.ends_with("^^^"));
        assert_eq!(found[1].message, "nothing named `nothing` is in scope");
        for (problem, line, end) in [(&found[0], 2, 25), (&found[1], 3, 29)] {
            let span = problem.span.as_ref().unwrap();
            assert_eq!(span.path, "app/src/main.rt");
            assert_eq!((span.line, span.column, span.end_column), (line, 22, end));
        }
        // A location is not trusted when the file says something else.
        fs::write(scratch.0.join("app/src/main.rt"), "fn main() {}\n").unwrap();
        for problem in problems(&scratch.0, &app, report) {
            assert!(problem.span.is_none());
        }
        let missing =
            "error: can't read app/src/extra.rt: No such file or directory (os error 2)\n";
        let found = problems(&scratch.0, &app, missing);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].details, missing.trim_end());
        assert!(found[0].span.is_none());
        assert!(problems(&scratch.0, &app, "compiler bug\n").is_empty());
    }
}
