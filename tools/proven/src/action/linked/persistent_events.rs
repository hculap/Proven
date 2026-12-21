//! Persistent Bazel 9.3.1, scoped to the reviewed Linux SDK guest.
//! A BEP identifies an invocation. It does not authenticate the transport,
//! server process, input tree, spawns or bytes on disk. The caller supplies
//! those bindings and keeps the original event files immutable.

use super::{
    BTreeMap, BTreeSet, Invocation, LinkedProfile, Outcome, Path, archive, bad, check, io,
};
use crate::action::{BIN, COMPILER, direct_file, hash_json, is_digest, progress::Stream};
use crate::engine::peer::GraphFormat;
use crate::integrity::{digest, file_digest};
use serde::de::{Deserialize, Error, MapAccess, SeqAccess, Visitor};
use serde_json::{Value, json};
use std::io::Read;
use std::path::{Component, PathBuf};

// The SDK guest launch environment and .bazelrc are a single profile.
// Launch paths for individual invocations are provided independently.
const BAZEL: &str = "/sdk/bin/bazel";
const ROOT: &str = "/work/guest/home/.cache/bazel/_bazel_tester/";
const ENV: [&str; 5] = [
    "HOME=/work/guest/home",
    "LANG=C.UTF-8",
    "LC_ALL=C.UTF-8",
    "PATH=/sdk/bin:/usr/bin:/bin",
    "TZ=UTC",
];
const REPOSITORIES: [&str; 4] = [
    "--repo_env=CC=/sdk/bin/cc",
    "--repository_cache=/sdk/lib/repos",
    "--repo_contents_cache=/work/guest/home/repos",
    "--repository_disable_download",
];
const CHECKSUM: &str = "060db1ce816a256d28a878df4c169a62aeaa4d8240ab5c5cf71e6a2c349378f2";
const BASE_CONFIGURATION: &str = "46fd4fde3383b146da3c6f90c7fab8d20ef047f50feac118ea922e9a8c7ef776";
const UPSTREAM: [&str; 2] = ["@rattle//library/std", "@rattle//bazel:checked_linux_logic"];
const STD: &str = "@@rattle+//library/std:std";
const LOGIC: &str = "@@rattle+//bazel:checked_linux_logic";
const LOGIC_DIR: &str = "external/rattle+/bazel/checked_linux_logic";

// Fixed portions of the SDK command metadata, from the BEPs of
// 50881013770 (cold and changed) and 50883779308 (analysis and restore).
// Dynamic paths, argv and option values are compared independently below.
const STARTUP: &str = "34ea9b454427da824e7e62fc2ad2a71bfe6188bc685783815b02a5cc849ff262";
const FIRST_GRAPH: &str = "77936f06f5dc505ad194febfcfffe6d323f30cc0041af0e669b696b02bb92db1";
const NEXT_GRAPH: &str = "ab31c3faeaaf533cc589ae0373f7eeaaca9f7adc670ade43faa9d898768a2069";
const BUILD: &str = "11177ab491477fe30893c704f0466ca49f363c4c1291099a4f56c8933bea8223";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Role {
    Graph,
    Upstream,
    Program(Outcome),
}

#[derive(Clone, Copy)]
pub(super) struct Request<'a> {
    pub role: Role,
    pub warm_graph: GraphFormat,
    /// Local, sealed copy of the specific BEP.
    pub events: &'a Path,
    /// Absolute invocation directory inside the guest.
    pub original: &'a Path,
    pub workspace: &'a Path,
    pub cache: &'a Path,
    pub id: &'a str,
    pub profile: &'a LinkedProfile,
    pub checksum: &'a str,
    /// From the authenticated peer, never inferred from this BEP.
    pub server_pid: u32,
}

pub(super) struct Evidence {
    pub invocation: Invocation,
    pub server_pid: u32,
    pub events_sha256: String,
    pub published_sha256: Option<String>,
    pub published_length: Option<u64>,
    role: Role,
    ids: BTreeSet<String>,
    outputs: BTreeSet<PathBuf>,
    builds: u64,
    cache: PathBuf,
    exec_root: String,
    application: String,
    inputs: String,
}

fn path(p: &Path) -> io::Result<&str> {
    let name = archive::path_text(p)?;
    check(
        p.components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
            && p.components().collect::<PathBuf>().as_os_str() == p.as_os_str()
            && p.file_name().is_some(),
        "ambiguous persistent path",
    )?;
    Ok(name)
}

fn uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == b'-',
            14 => c == b'4',
            19 => matches!(c, b'8' | b'9' | b'a' | b'b'),
            _ => c.is_ascii_digit() || (b'a'..=b'f').contains(&c),
        })
}

fn fields(v: &Value, keys: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|o| o.len() == keys.len() && keys.iter().all(|k| o.contains_key(*k)))
}

fn text(v: &Value) -> io::Result<&str> {
    v.as_str().ok_or_else(|| bad("missing BEP string"))
}

fn list(v: &Value) -> io::Result<&[Value]> {
    v.as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| bad("missing BEP list"))
}

fn decimal(v: &Value) -> io::Result<u64> {
    let raw = text(v)?;
    let n: u64 = raw.parse().map_err(|_| bad("invalid BEP integer"))?;
    check(n.to_string() == raw, "ambiguous BEP integer")?;
    Ok(n)
}

// utc() validates the calendar. BEP carries the same timestamp as epoch ms.
fn timestamp(value: &Value, epoch: &Value) -> io::Result<u64> {
    let [y, m, d, h, min, s, ns] = archive::utc(text(value)?)?;
    check(
        y >= 1970 && ns.is_multiple_of(1_000_000),
        "invalid BEP precision",
    )?;
    let leap = |n: u32| n / 4 - n / 100 + n / 400;
    let before = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    let days = (y - 1970) * 365 + leap(y - 1) - leap(1969) + before[m as usize - 1] + d - 1
        + u32::from(m > 2 && leap(y) != leap(y - 1));
    let ms =
        u64::from(days) * 86_400_000 + u64::from(((h * 60 + min) * 60 + s) * 1000 + ns / 1_000_000);
    check(ms == decimal(epoch)?, "inconsistent BEP clock")?;
    Ok(ms)
}

fn workspace_date(v: &Value, epoch: &Value) -> io::Result<()> {
    let fields = text(v)?.split(' ').collect::<Vec<_>>();
    let [year, month, day, hour, minute, second, weekday] = fields.as_slice() else {
        return Err(bad("invalid workspace date"));
    };
    let mm = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|m| m == month)
    .ok_or_else(|| bad("invalid workspace month"))?
        + 1;
    let iso = json!(format!("{year}-{mm:02}-{day}T{hour}:{minute}:{second}Z"));
    let seconds = decimal(epoch)?;
    let expected =
        ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][(seconds / 86_400 % 7) as usize];
    check(
        *weekday == expected && timestamp(&iso, &json!(format!("{seconds}000")))? / 1000 == seconds,
        "inconsistent workspace date",
    )
}

// Value alone silently accepts repeated keys, including escaped duplicates.
struct Unique(Value);
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Json;
        impl<'de> Visitor<'de> for Json {
            type Value = Unique;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("BEP JSON")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Unique, A::Error> {
                let mut out = serde_json::Map::new();
                while let Some(k) = a.next_key::<String>()? {
                    if out.insert(k, a.next_value::<Unique>()?.0).is_some() {
                        return Err(A::Error::custom("duplicate BEP key"));
                    }
                }
                Ok(Unique(Value::Object(out)))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Unique, A::Error> {
                let mut out = Vec::new();
                while let Some(Unique(v)) = a.next_element()? {
                    out.push(v)
                }
                Ok(Unique(Value::Array(out)))
            }
            fn visit_str<E: Error>(self, s: &str) -> Result<Unique, E> {
                Ok(Unique(s.into()))
            }
            fn visit_bool<E: Error>(self, b: bool) -> Result<Unique, E> {
                Ok(Unique(b.into()))
            }
            fn visit_u64<E: Error>(self, n: u64) -> Result<Unique, E> {
                Ok(Unique(n.into()))
            }
            fn visit_i64<E: Error>(self, n: i64) -> Result<Unique, E> {
                Ok(Unique(n.into()))
            }
            fn visit_f64<E: Error>(self, n: f64) -> Result<Unique, E> {
                Ok(Unique(n.into()))
            }
        }
        d.deserialize_any(Json)
    }
}

fn one<'a>(rows: &'a [Value], payload: &str) -> io::Result<&'a Value> {
    let mut matched = rows.iter().filter_map(|r| r.get(payload));
    let value = matched
        .next()
        .ok_or_else(|| bad(format!("missing BEP {payload}")))?;
    check(matched.next().is_none(), format!("duplicate BEP {payload}"))?;
    Ok(value)
}

fn records(raw: &[u8], role: Role) -> io::Result<Vec<Value>> {
    let body = raw
        .strip_suffix(b"\n")
        .ok_or_else(|| bad("unterminated BEP"))?;
    let mut rows = Vec::new();
    let mut seen = BTreeSet::new();
    let mut announced = BTreeSet::from([serde_json::to_vec(&json!({"started":{}}))?]);
    let mut finished = false;
    for line in body.split(|&v| v == b'\n') {
        check(rows.len() < 4096 && !line.is_empty(), "invalid BEP extent")?;
        let Unique(row) = serde_json::from_slice(line)?;
        let id = &row["id"];
        let key = serde_json::to_vec(id)?;
        // BEP progress may be serialized out of successor order.
        check(
            (!rows.is_empty() || id == &json!({"started":{}})) && seen.insert(key),
            "wrong opening or duplicate BEP event",
        )?;
        let kind = id
            .as_object()
            .filter(|m| m.len() == 1)
            .and_then(|m| m.keys().next())
            .ok_or_else(|| bad("ambiguous BEP id"))?
            .as_str();
        let payload = match kind {
            "started"
            | "buildMetadata"
            | "unstructuredCommandLine"
            | "optionsParsed"
            | "structuredCommandLine"
            | "progress"
            | "configuration"
            | "workspaceStatus"
            | "buildMetrics"
            | "buildToolLogs" => kind,
            "pattern" => "expanded",
            "workspace" => "workspaceInfo",
            "targetConfigured" => "configured",
            "targetCompleted" if role == Role::Graph => "aborted",
            "targetCompleted" => "completed",
            "actionCompleted" if role == Role::Program(Outcome::Failure) => "action",
            "namedSet" if matches!(role, Role::Upstream | Role::Program(Outcome::Success)) => {
                "namedSetOfFiles"
            }
            "convenienceSymlinksIdentified" if role != Role::Graph => kind,
            "buildFinished" => "finished",
            _ => return Err(bad("unexpected persistent BEP event")),
        };
        if matches!(
            kind,
            "started"
                | "buildMetadata"
                | "unstructuredCommandLine"
                | "optionsParsed"
                | "workspace"
                | "workspaceStatus"
                | "buildFinished"
                | "buildMetrics"
                | "buildToolLogs"
                | "convenienceSymlinksIdentified"
        ) {
            check(id[kind] == json!({}), "ambiguous BEP identity")?;
        }
        check(
            row[payload].is_object()
                && row.as_object().is_some_and(|m| {
                    m.keys()
                        .all(|k| k == "id" || k == "children" || k == payload || k == "lastMessage")
                })
                && if payload == "buildMetrics" {
                    row["lastMessage"] == true
                } else {
                    row.get("lastMessage").is_none()
                },
            "unexpected BEP payload or terminal marker",
        )?;
        check(
            match payload {
                "progress" => true,
                "aborted" | "buildToolLogs" | "buildMetrics" => finished,
                _ => !finished,
            },
            "BEP entry outside its phase",
        )?;
        if payload == "finished" {
            finished = true
        }
        if let Some(children) = row.get("children") {
            for child in list(children)? {
                announced.insert(serde_json::to_vec(child)?);
            }
        }
        rows.push(row);
    }
    check(
        finished && seen == announced && rows.last().is_some_and(|v| v["lastMessage"] == true),
        "incomplete persistent BEP",
    )?;
    one(&rows, "buildToolLogs")?;
    Ok(rows)
}

// Check the launcher decoration separately from the server's progress.
// Program stdout/stderr are bound by audit_peer or ordinary instead.
fn progress(rows: &[Value], req: &Request<'_>, first: bool) -> io::Result<()> {
    let mut stream = Stream::default();
    for row in rows {
        let children = row
            .get("children")
            .map(list)
            .transpose()?
            .unwrap_or_default();
        let next = children
            .iter()
            .filter_map(|c| c.get("progress"))
            .map(|v| serde_json::from_value(v.clone()))
            .collect::<Result<Vec<_>, _>>()?;
        stream.observe(
            row.get("started").is_some(),
            row["id"]
                .get("progress")
                .cloned()
                .map(serde_json::from_value)
                .transpose()?,
            row.get("progress")
                .cloned()
                .map(serde_json::from_value)
                .transpose()?,
            next.into_iter(),
        )?;
    }
    let (combined, stdout) = stream.finish()?;
    check(stdout.is_empty(), "unexpected persistent BEP stdout")?;
    if matches!(req.role, Role::Program(_)) {
        return Ok(());
    }
    let dir = req
        .events
        .parent()
        .ok_or_else(|| bad("missing persistent command directory"))?;
    let before = if first {
        "Extracting Bazel installation...\nStarting local Bazel server (9.3.1) and connecting to it...\n"
    } else {
        ""
    };
    let after = "INFO: Build Event Protocol files produced successfully.\n";
    let size = before.len() + combined.len() + after.len();
    let mut err = Vec::new();
    direct_file(&dir.join("stderr"))?
        .take(size as u64 + 1)
        .read_to_end(&mut err)?;
    check(
        direct_file(&dir.join("stdout"))?.metadata()?.len() == 0
            && err.len() == size
            && err.starts_with(before.as_bytes())
            && err.ends_with(after.as_bytes())
            && digest(&err[before.len()..size - after.len()]) == digest(combined.as_bytes()),
        "persistent client output differs from BEP progress",
    )
}

fn startup(rows: &[Value], start: &Value, parsed: &Value, workspace: &str) -> io::Result<String> {
    let info = one(rows, "workspaceInfo")?;
    check(
        fields(info, &["localExecRoot"]),
        "ambiguous workspace metadata",
    )?;
    let root = text(&info["localExecRoot"])?;
    let base = root
        .strip_suffix("/execroot/_main")
        .ok_or_else(|| bad("unexpected exec root"))?;
    check(
        base.strip_prefix(ROOT).is_some_and(|s| {
            s.len() == 32
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }),
        "different hosted output base",
    )?;
    let detail = format!("{base}/failure_detail.rawproto");
    let mut launch = list(start)?.to_owned();
    let mut flags = list(&parsed["startupOptions"])?.to_owned();
    for (name, value) in [
        ("output_base", base),
        ("workspace_directory", workspace),
        ("failure_detail_out", &detail),
    ] {
        let form = format!("--{name}={value}");
        let entry = launch
            .iter_mut()
            .find(|v| v["optionName"] == name)
            .ok_or_else(|| bad("missing startup identity"))?;
        check(
            entry["optionValue"] == value && entry["combinedForm"] == form,
            "wrong startup identity",
        )?;
        let opt = entry
            .as_object_mut()
            .ok_or_else(|| bad("invalid startup flag"))?;
        opt.remove("combinedForm");
        opt.remove("optionValue");
        if name != "workspace_directory" {
            let item = flags
                .iter_mut()
                .find(|v| **v == form)
                .ok_or_else(|| bad("missing parsed startup option"))?;
            *item = json!(format!("--{name}"));
        }
    }
    check(
        hash_json(&(launch, flags))? == STARTUP,
        "different persistent server options",
    )?;
    Ok(root.to_owned())
}

fn option_details(
    options: &[Value],
    expected: &[(&str, String)],
    metadata: &str,
) -> io::Result<()> {
    check(
        options.len() == expected.len(),
        "unexpected persistent option count",
    )?;
    let mut tags = Vec::new();
    for (entry, (source, form)) in options.iter().zip(expected) {
        let plain = form
            .strip_prefix("--")
            .ok_or_else(|| bad("bad option form"))?;
        let (key, value) = match plain {
            "nobuild" => ("build", "0"),
            "noexecution_log_sort" => ("execution_log_sort", "0"),
            _ => plain.split_once('=').unwrap_or((plain, "1")),
        };
        let combined = if key == "define" {
            "--define checked=off"
        } else {
            form.as_str()
        };
        check(
            entry["optionName"] == key
                && entry["optionValue"] == value
                && entry["source"] == *source
                && entry["combinedForm"] == combined,
            format!("changed option {key}"),
        )?;
        let mut fixed = entry
            .as_object()
            .ok_or_else(|| bad("invalid option metadata"))?
            .clone();
        for field in ["combinedForm", "source", "optionValue"] {
            fixed.remove(field);
        }
        tags.push(fixed);
    }
    check(
        hash_json(&tags)? == metadata,
        "different canonical option tags",
    )
}

fn describe(arg: &str) -> String {
    if let Some((flag, value)) = arg.split_once('=')
        && value
            .bytes()
            .any(|b| !b.is_ascii_alphanumeric() && !b"_+./:-".contains(&b))
    {
        return format!("{flag}='{}'", value.replace('\'', "'\\''"));
    }
    arg.to_owned()
}

fn command(rows: &[Value], req: &Request<'_>, first: bool) -> io::Result<String> {
    let graph = req.role == Role::Graph;
    let mode = if graph { "aquery" } else { "build" };
    let workspace = path(req.workspace)?;
    let origin = path(req.original)?;
    let cache = path(req.cache)?;
    let app = req.profile.target();
    let residual = match req.role {
        Role::Graph => vec![format!("deps({app})")],
        Role::Upstream => UPSTREAM.map(String::from).to_vec(),
        Role::Program(_) => vec![app],
    };
    let lines = rows
        .iter()
        .filter(|r| r.get("structuredCommandLine").is_some())
        .collect::<Vec<_>>();
    check(
        lines.len() == 3
            && lines[1]["id"]["structuredCommandLine"] == json!({"commandLineLabel":"tool"})
            && lines[1]["structuredCommandLine"] == json!({}),
        "wrong structured command records",
    )?;
    let mut sections = Vec::new();
    for (i, label) in [(0, "original"), (2, "canonical")] {
        let line = &lines[i]["structuredCommandLine"];
        let parts = list(&line["sections"])?;
        check(
            lines[i]["id"]["structuredCommandLine"] == json!({"commandLineLabel":label})
                && fields(line, &["commandLineLabel", "sections"])
                && line["commandLineLabel"] == label
                && parts.len() == 5
                && [1, 3].iter().all(|&k| {
                    fields(&parts[k], &["sectionLabel", "optionList"])
                        && fields(&parts[k]["optionList"], &["option"])
                })
                && parts[0] == json!({"sectionLabel":"executable","chunkList":{"chunk":["bazel"]}})
                && parts[2] == json!({"sectionLabel":"command","chunkList":{"chunk":[mode]}})
                && parts[4] == json!({"sectionLabel":"residual","chunkList":{"chunk":residual}})
                && parts[1]["sectionLabel"] == "startup options"
                && parts[3]["sectionLabel"] == "command options",
            "wrong command sections, target or executable",
        )?;
        sections.push((
            &parts[1]["optionList"]["option"],
            list(&parts[3]["optionList"]["option"])?,
        ));
    }
    let parsed = one(rows, "optionsParsed")?;
    check(
        fields(
            parsed,
            &[
                "startupOptions",
                "cmdLine",
                "explicitCmdLine",
                "invocationPolicy",
            ],
        ),
        "unexpected parsed option groups",
    )?;
    let exec = startup(rows, sections[1].0, parsed, workspace)?;
    check(
        sections[0].0
            == &json!([{"combinedForm":"--nosystem_rc"},{},{"combinedForm":"--nohome_rc"},{}]),
        "unexpected client startup flags",
    )?;
    let options = sections[1].1;
    let mut explicit = vec![
        "--define=checked=off".to_owned(),
        "--lockfile_mode=error".into(),
        "--jobs=4".into(),
        "--spawn_strategy=sandboxed".into(),
        format!("--invocation_id={}", req.id),
        format!("--build_event_json_file={origin}/events.jsonl"),
        format!("--disk_cache={cache}"),
    ];
    if graph {
        let format = req.warm_graph.for_warm(!first);
        explicit.extend([
            "--include_commandline".into(),
            "--include_param_files".into(),
            format.option().into(),
            format!("--output_file={origin}/{}", format.file()),
        ]);
    } else {
        explicit.extend([
            format!("--execution_log_json_file={origin}/spawns.json"),
            "--noexecution_log_sort".into(),
        ]);
    }
    let aliases = [
        "build_python_zip",
        "incompatible_default_to_explicit_init_py",
        "python_path",
        "experimental_python_import_all_repositories",
    ]
    .map(|s| format!("--flag_alias={s}=@@rules_python+//python/config_settings:{s}"));
    let client = ["--isatty=0", "--terminal_columns=80"];
    let rc = format!("{workspace}/.bazelrc");
    let mut expected = Vec::new();
    let mut cmd = Vec::new();
    let mut description = Vec::new();
    if graph {
        expected.push(("Option required by aquery", "--nobuild".to_owned()));
        description.push("--nobuild".into());
        cmd.push("--nobuild".to_owned());
    }
    description.extend(aliases.iter().map(|s| describe(s)));
    expected.extend(aliases.map(|s| ("module resolution", s)));
    expected.extend(client.map(|s| ("client", s.to_owned())));
    let mut defaults = REPOSITORIES.to_vec();
    defaults.extend([
        "--define=checked=off",
        "--incompatible_strict_action_env",
        "--sandbox_default_allow_network=false",
        "--keep_going",
    ]);
    expected.extend(defaults.iter().map(|&s| (rc.as_str(), s.to_owned())));
    defaults[6] = "--nosandbox_default_allow_network";
    defaults.insert(7, "--jobs=4");
    description.extend(defaults.iter().map(|s| describe(s)));
    description.extend(explicit.iter().map(|s| describe(s)));
    cmd.extend(defaults.into_iter().map(String::from));
    cmd.extend(explicit.iter().cloned());
    check(
        parsed["invocationPolicy"] == json!({})
            && parsed["cmdLine"] == json!(cmd)
            && parsed["explicitCmdLine"] == json!(explicit)
            && one(rows, "started")?["optionsDescription"] == description.join(" "),
        "different effective Bazel command",
    )?;

    // The launcher puts timing before RC overrides in the raw line, but
    // structured lines group the RC registrations first.
    let mut overrides = vec!["--rc_source=client".to_owned(), format!("--rc_source={rc}")];
    overrides.extend(client.map(|s| format!("--default_override=0:common={s}")));
    // The launcher emitted both section orders within run 50887364389.
    // Keep order inside each section and require the raw line to agree.
    let test = ["--nocache_test_results", "--test_output=all"]
        .map(|s| format!("--default_override=1:test={s}"));
    let common = REPOSITORIES.map(|s| format!("--default_override=1:common={s}"));
    let common_first = options
        .get(expected.len() + overrides.len())
        .is_some_and(|o| o["combinedForm"] == common[0]);
    let (a, b) = if common_first {
        (&common[..], &test[..])
    } else {
        (&test[..], &common[..])
    };
    overrides.extend_from_slice(a);
    overrides.extend(
        [
            "--define",
            "checked=off",
            "--incompatible_strict_action_env",
            "--sandbox_default_allow_network=false",
            "--jobs=4",
            "--keep_going",
        ]
        .map(|s| format!("--default_override=1:build={s}")),
    );
    overrides.extend_from_slice(b);
    let mut timing = Vec::new();
    for name in ["startup_time", "command_wait_time", "extract_data_time"] {
        if name == "extract_data_time" && !first {
            continue;
        }
        let entry = options
            .iter()
            .find(|v| v["optionName"] == name)
            .ok_or_else(|| bad("missing startup timing"))?;
        timing.push(format!("--{name}={}", decimal(&entry["optionValue"])?));
    }
    if first {
        timing.push("--restart_reason=no_daemon".into())
    }
    timing.push(format!("--binary_path={BAZEL}"));
    let mut environment = ENV.map(|s| format!("--client_env={s}")).to_vec();
    environment.push(format!("--client_cwd={workspace}"));
    let generated = "options generated by bazel launcher";
    let args = "command line options";
    let prefix = expected.len();
    for (source, values) in [
        (generated, &overrides),
        (args, &timing),
        (generated, &environment),
        (args, &explicit),
    ] {
        expected.extend(values.iter().map(|v| (source, v.clone())));
    }
    let tags = if first {
        FIRST_GRAPH
    } else if graph {
        NEXT_GRAPH
    } else {
        BUILD
    };
    option_details(options, &expected, tags)?;
    check(
        sections[0].1 == &options[prefix..],
        "original and canonical commands disagree",
    )?;
    let mut raw = vec![mode.to_owned()];
    raw.extend(timing);
    raw.extend(overrides);
    raw.extend(environment);
    raw.extend(["--define".into(), "checked=off".into()]);
    raw.extend(explicit.into_iter().skip(1));
    raw.extend(residual);
    check(
        one(rows, "unstructuredCommandLine")? == &json!({"args":raw}),
        "unexpected client arguments or order",
    )?;
    Ok(exec)
}

// Resolve each default output group through its own BEP set closure. A leaf
// can occur in two transitive sets, always with the same digest and URI.
fn published(rows: &[Value], req: &Request<'_>, exec: &str) -> io::Result<Option<(String, u64)>> {
    let mut sets = BTreeMap::<u64, &Value>::new();
    for row in rows.iter().filter(|v| v.get("namedSetOfFiles").is_some()) {
        let id = decimal(&row["id"]["namedSet"]["id"])?;
        let item = &row["namedSetOfFiles"];
        if let Some(children) = item.get("fileSets") {
            for child in list(children)? {
                check(
                    sets.contains_key(&decimal(&child["id"])?),
                    "unresolved output set",
                )?;
            }
        }
        check(sets.insert(id, item).is_none(), "repeated output set")?;
    }
    let mut seen = BTreeSet::new();
    let mut result = None;
    for row in rows.iter().filter(|v| v.get("completed").is_some()) {
        let name = text(&row["id"]["targetCompleted"]["label"])?;
        let done = &row["completed"];
        let id = decimal(&done["outputGroup"][0]["fileSets"][0]["id"])?;
        let mut expected = json!({"success":true,"outputGroup":[{"name":"default","fileSets":[{"id":id.to_string()}]}]});
        if name == LOGIC {
            expected["directoryOutput"] = json!([{"name":LOGIC_DIR,"pathPrefix":["bazel-out","k8-fastbuild","bin"],
                 "digest":"d5d81f8868c59c5ff4fa158dba3e9cb3e4f8cf632bd417bde59105b564a5e24a"}]);
        }
        check(done == &expected, "wrong output group or directory")?;
        let mut stack = vec![id];
        let mut outputs = BTreeMap::<String, String>::new();
        let mut local = BTreeSet::new();
        while let Some(k) = stack.pop() {
            if !local.insert(k) {
                continue;
            }
            check(seen.insert(k), "shared program and library output sets")?;
            let entry = sets.get(&k).ok_or_else(|| bad("missing published set"))?;
            if let Some(children) = entry.get("fileSets") {
                for child in list(children)? {
                    stack.push(decimal(&child["id"])?);
                }
            }
            if let Some(files) = entry.get("files") {
                for file in list(files)? {
                    let key = format!("{BIN}{}", text(&file["name"])?);
                    let pin = text(&file["digest"])?;
                    check(
                        file["pathPrefix"] == json!(["bazel-out", "k8-fastbuild", "bin"])
                            && file["uri"] == format!("file://{exec}/{key}")
                            && is_digest(pin)
                            && match file.get("length") {
                                Some(v) => decimal(v)? > 0,
                                None => pin == digest(&[]),
                            }
                            && outputs
                                .insert(key, pin.to_owned())
                                .is_none_or(|old| old == pin),
                        "invalid published file or digest",
                    )?;
                }
            }
        }
        match name {
            STD => check(
                hash_json(&outputs)?
                    == "6169c582d6613c8f9d1a091f8cc2e0639ee1cff5857c88a1b06061cbc027a063",
                "different upstream standard library output map",
            )?,
            LOGIC => {
                let pin = req
                    .profile
                    .library
                    .logic
                    .get(&format!("{BIN}{LOGIC_DIR}"))
                    .ok_or_else(|| bad("absent Linux logic pin"))?;
                check(
                    outputs.len() == pin.count && hash_json(&outputs)? == pin.sha256,
                    "different Linux logic set",
                )?;
            }
            _ => {
                let key = format!("{BIN}app/{}", req.profile.name);
                check(
                    id == 0
                        && sets.len() == 1
                        && outputs.len() == 1
                        && outputs.contains_key(&key)
                        && list(&sets[&id]["files"])?.len() == 1,
                    "unexpected application publication",
                )?;
                let length = decimal(&sets[&id]["files"][0]["length"])?;
                result = outputs.remove(&key).map(|h| (h, length));
            }
        }
    }
    check(sets.len() == seen.len(), "unreferenced published set")?;
    Ok(result)
}

// Validate event-level failure attribution. The caller must additionally
// pass the log through failure::ordinary with the authenticated plan/spawns.
fn rejection(rows: &[Value], req: &Request<'_>, exec: &str) -> io::Result<()> {
    let app = req.profile.target();
    let product = format!("{BIN}app/{}", req.profile.name);
    let mut causes = BTreeSet::new();
    let mut matched = false;
    let end = one(rows, "finished")?;
    let done = one(rows, "completed")?;
    let detail = &end["failureDetail"];
    check(
        done == &json!({"failureDetail":detail}) && detail.is_object(),
        "unexpected failed target",
    )?;
    let mut complete = false;
    for row in rows {
        if let Some(action) = row.get("action") {
            let id = &row["id"]["actionCompleted"];
            let command = list(&action["commandLine"])?;
            let label = text(&id["label"])?;
            let output = text(&id["primaryOutput"])?;
            let kind = text(&action["type"])?;
            let cause = &action["failureDetail"];
            let from = archive::utc(text(&action["startTime"])?)?;
            let to = archive::utc(text(&action["endTime"])?)?;
            let planned = match kind {
                "RattleTheorem" => {
                    (label == app && output == format!("{product}.theorem"))
                        || (label == format!("{app}.tests")
                            && output == format!("{product}.tests.theorem"))
                }
                "RattleBodies" => label == app && output == format!("{product}.rtb"),
                _ => false,
            };
            check(
                !complete
                    && planned
                    && id["configuration"] == json!({"id":req.checksum})
                    && id["configuration"] == action["configuration"]
                    && action["label"] == label
                    && action.get("success").is_none()
                    && action["exitCode"] == 1
                    && command.first().is_some_and(|v| v == COMPILER)
                    && cause["spawn"] == json!({"code":"NON_ZERO_EXIT","spawnExitCode":1})
                    && text(&cause["message"])?
                        .lines()
                        .next()
                        .is_some_and(|s| s.contains(label) && s.contains(output))
                    && archive::utc(text(&one(rows, "started")?["startTime"])?)? <= from
                    && from <= to
                    && to <= archive::utc(text(&end["finishTime"])?)?
                    && action["stderr"]["name"] == "stderr"
                    && text(&action["stderr"]["uri"])?
                        .strip_prefix(&format!("file://{exec}/bazel-out/_tmp/actions/stderr-"))
                        .is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
                    && causes.insert(serde_json::to_vec(&row["id"])?),
                "invalid persistent failure action",
            )?;
            matched |= cause == detail;
        }
        if row.get("completed").is_some() {
            for id in list(&row["children"])? {
                check(
                    causes.remove(&serde_json::to_vec(id)?),
                    "unattributed persistent cause",
                )?;
            }
            complete = true;
        }
    }
    check(
        complete && matched && causes.is_empty(),
        "failure and target disagree",
    )
}

fn targets(rows: &[Value], req: &Request<'_>, exec: &str) -> io::Result<Option<(String, u64)>> {
    let app = req.profile.target();
    let (patterns, expected) = match req.role {
        Role::Upstream => (
            UPSTREAM.to_vec(),
            vec![(STD, "_library rule"), (LOGIC, "checked_logic rule")],
        ),
        _ => (vec![app.as_str()], vec![(app.as_str(), "_binary rule")]),
    };
    let mut configured = BTreeSet::new();
    let mut completed = BTreeSet::new();
    let mut configurations = BTreeSet::new();
    let mut expanded = false;
    let configured_ids = expected
        .iter()
        .map(|(label, _)| json!({"targetConfigured":{"label":label}}))
        .collect::<Vec<_>>();
    for row in rows {
        let id = &row["id"];
        if let Some(c) = id.get("configuration") {
            let k = text(&c["id"])?;
            check(
                configurations.insert(k)
                    && row["configuration"]
                        == json!({
                "mnemonic":"k8-fastbuild","platformName":"k8","cpu":"k8","makeVariable":{
                "TARGET_CPU":"x86_64","COMPILATION_MODE":"fastbuild","BINDIR":"bazel-out/k8-fastbuild/bin",
                "GENDIR":"bazel-out/k8-fastbuild/bin","checked":"off"}}),
                "invalid build configuration",
            )?;
        }
        if let Some(pattern) = id.get("pattern") {
            check(
                !expanded
                    && pattern == &json!({"pattern":patterns})
                    && row["expanded"] == json!({})
                    && row["children"] == json!(configured_ids),
                "unexpected target expansion",
            )?;
            expanded = true;
        }
        if let Some(target) = id.get("targetConfigured") {
            check(
                fields(target, &["label"]) && fields(&row["configured"], &["targetKind"]),
                "ambiguous configured target",
            )?;
            let label = text(&target["label"])?;
            check(
                expanded
                    && configured.insert(label)
                    && expected.contains(&(label, text(&row["configured"]["targetKind"])?))
                    && row["children"]
                        == json!([{"targetCompleted":{"label":label,"configuration":{"id":req.checksum}}}]),
                "unexpected configured target",
            )?;
        }
        if let Some(target) = id.get("targetCompleted") {
            let label = text(&target["label"])?;
            check(
                configured.contains(label)
                    && completed.insert(label)
                    && target == &json!({"label":label,"configuration":{"id":req.checksum}}),
                "different target completion",
            )?;
        }
    }
    check(
        configurations == BTreeSet::from([BASE_CONFIGURATION, req.checksum])
            && configured.len() == expected.len()
            && completed == configured,
        "incomplete target roster",
    )?;
    match req.role {
        Role::Graph => {
            // A successful aquery emits NO_BUILD *after* buildFinished.
            check(
                one(rows, "aborted")? == &json!({"reason":"NO_BUILD"}),
                "unexpected analysis abort",
            )?;
            Ok(None)
        }
        Role::Program(Outcome::Failure) => {
            rejection(rows, req, exec)?;
            Ok(None)
        }
        _ => published(rows, req, exec),
    }
}

struct Observed {
    invocation: Invocation,
    events_sha256: String,
    published_sha256: Option<String>,
    published_length: Option<u64>,
    exec_root: String,
}

fn read(req: &Request<'_>, analyses: usize, builds: u64) -> io::Result<Observed> {
    const MAX: u64 = 8 * 1024 * 1024;
    let mut raw = Vec::new();
    direct_file(req.events)?
        .take(MAX + 1)
        .read_to_end(&mut raw)?;
    check(raw.len() <= MAX as usize, "oversized persistent BEP")?;
    let events_sha256 = digest(&raw);
    let rows = records(&raw, req.role)?;
    let begin = one(&rows, "started")?;
    let end = one(&rows, "finished")?;
    let metrics = one(&rows, "buildMetrics")?;
    let graph = req.role == Role::Graph;
    let failed = req.role == Role::Program(Outcome::Failure);
    let mode = if graph { "aquery" } else { "build" };
    let workspace = path(req.workspace)?;
    let mut counts = json!({"numAnalyses":analyses});
    if builds != 0 {
        counts["numBuilds"] = json!(builds)
    }
    check(
        fields(
            begin,
            &[
                "uuid",
                "startTimeMillis",
                "buildToolVersion",
                "optionsDescription",
                "command",
                "workingDirectory",
                "workspaceDirectory",
                "serverPid",
                "startTime",
                "host",
                "user",
            ],
        ) && fields(
            end,
            if failed {
                &[
                    "finishTimeMillis",
                    "exitCode",
                    "finishTime",
                    "failureDetail",
                ]
            } else {
                &[
                    "finishTimeMillis",
                    "exitCode",
                    "finishTime",
                    "overallSuccess",
                ]
            },
        ) && metrics["cumulativeMetrics"] == counts
            && one(&rows, "buildMetadata")? == &json!({})
            && begin["host"] == "unknown"
            && begin["user"] == "tester"
            && begin["workspaceDirectory"] == workspace
            && begin["workingDirectory"] == workspace
            && begin["uuid"] == req.id
            && uuid(req.id)
            && begin["command"] == mode
            && begin["buildToolVersion"] == "9.3.1"
            && req.server_pid > 1
            && decimal(&begin["serverPid"])? == u64::from(req.server_pid),
        "different persistent server, invocation or profile",
    )?;
    let start = timestamp(&begin["startTime"], &begin["startTimeMillis"])?;
    let stop = timestamp(&end["finishTime"], &end["finishTimeMillis"])?;
    check(
        start <= stop
            && if failed {
                end.get("overallSuccess").is_none()
                    && end["exitCode"] == json!({"name":"BUILD_FAILURE","code":1})
            } else {
                end["overallSuccess"] == true
                    && end["exitCode"] == json!({"name":"SUCCESS"})
                    && end.get("failureDetail").is_none()
            },
        "unexpected persistent build result",
    )?;
    let status = one(&rows, "workspaceStatus")?;
    if graph {
        check(status == &json!({}), "analysis carried build status")?;
    } else {
        let items = list(&status["item"])?;
        check(
            fields(status, &["item"])
                && items.len() == 5
                && items[0] == json!({"key":"BUILD_EMBED_LABEL"})
                && items[1] == json!({"key":"BUILD_HOST","value":"unknown"})
                && items[2]["key"] == "BUILD_TIMESTAMP"
                && (start / 1000..=stop / 1000 + 1).contains(&decimal(&items[2]["value"])?)
                && items[3] == json!({"key":"BUILD_USER","value":"tester"})
                && items[4]["key"] == "FORMATTED_DATE"
                && items[4]["value"].is_string(),
            "unexpected persistent workspace status",
        )?;
        workspace_date(&items[4]["value"], &items[2]["value"])?;
    }
    progress(&rows, req, analyses == 1)?;
    let exec_root = command(&rows, req, analyses == 1)?;
    let (published_sha256, published_length) = targets(&rows, req, &exec_root)?.unzip();
    let invocation = if let Role::Program(outcome) = req.role {
        let request = archive::Request {
            command: mode,
            targets: &[req.profile.target()],
            checksum: req.checksum,
            cache: Some(path(req.cache)?),
        };
        let verified = archive::events(req.events, &request, req.original, outcome)?;
        check(
            verified.invocation_id == req.id
                && verified.workspace == workspace
                && verified.start == begin["startTime"]
                && verified.finish == end["finishTime"]
                && file_digest(req.events)? == events_sha256,
            "changed persistent event file",
        )?;
        verified
    } else {
        Invocation {
            workspace: workspace.to_owned(),
            invocation_id: req.id.to_owned(),
            bazel: "9.3.1".to_owned(),
            start: text(&begin["startTime"])?.to_owned(),
            finish: text(&end["finishTime"])?.to_owned(),
            status: "SUCCESS".to_owned(),
        }
    };
    Ok(Observed {
        invocation,
        events_sha256,
        published_sha256,
        published_length,
        exec_root,
    })
}

/// Carry the immediately preceding evidence through the whole session, even
/// across failed programs. A new graph is the only point for new app inputs.
pub(super) fn audit(req: Request<'_>, previous: Option<&Evidence>) -> io::Result<Evidence> {
    check(
        req.events.file_name().is_some_and(|s| s == "events.jsonl")
            && req.profile.cache.is_some()
            && req.checksum == CHECKSUM,
        "unexpected persistent input or configuration",
    )?;
    let application = hash_json(&(
        &req.profile.name,
        &req.profile.compiler,
        &req.profile.lock,
        &req.profile.cache,
        req.profile.inputs.get("runtime"),
    ))?;
    let inputs = hash_json(&req.profile.inputs)?;
    let (mut ids, mut outputs, prior_builds) = if let Some(prev) = previous {
        let valid = match (prev.role, req.role) {
            (Role::Graph, Role::Upstream) => prev.ids.len() == 1,
            (Role::Graph, Role::Program(_)) => prev.ids.len() > 1,
            (Role::Upstream, Role::Program(_)) | (Role::Program(_), Role::Graph) => true,
            _ => false,
        };
        check(
            valid
                && prev.server_pid == req.server_pid
                && prev.cache == req.cache
                && prev.invocation.workspace == path(req.workspace)?
                && prev.application == application
                && (req.role == Role::Graph || prev.inputs == inputs),
            "unexpected persistent transition or changed identity",
        )?;
        (prev.ids.clone(), prev.outputs.clone(), prev.builds)
    } else {
        check(req.role == Role::Graph, "initial analysis required")?;
        (BTreeSet::new(), BTreeSet::new(), 0)
    };
    check(
        ids.insert(req.id.to_owned()) && outputs.insert(req.original.to_owned()),
        "reused persistent invocation or evidence path",
    )?;
    let builds = prior_builds + u64::from(req.role != Role::Graph);
    let observed = read(&req, ids.len(), builds)?;
    if let Some(prev) = previous {
        check(
            prev.exec_root == observed.exec_root
                && archive::utc(&prev.invocation.finish)?
                    < archive::utc(&observed.invocation.start)?,
            "overlapping commands or new execution root",
        )?;
    }
    Ok(Evidence {
        invocation: observed.invocation,
        events_sha256: observed.events_sha256,
        published_sha256: observed.published_sha256,
        published_length: observed.published_length,
        exec_root: observed.exec_root,
        server_pid: req.server_pid,
        role: req.role,
        ids,
        outputs,
        builds,
        cache: req.cache.to_owned(),
        application,
        inputs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const LEGACY: &str = "50881013770";
    const RESTORE: &str = "50883779308";

    fn captures() -> PathBuf {
        std::env::var_os("PROVEN_BEP_FIXTURES")
            .expect("supply the sealed result roots")
            .into()
    }
    fn profile(name: &str, inputs: &Path) -> LinkedProfile {
        let lock = include_bytes!("../../../../../toolchain/library.lock.json");
        let v: Value = serde_json::from_slice(lock).unwrap();
        let data = serde_json::from_slice(&fs::read(inputs).unwrap()).unwrap();
        LinkedProfile::pinned(
            name,
            text(&v["compilerSha256"]).unwrap(),
            lock,
            v["cacheSha256"].as_str(),
            data,
        )
        .unwrap()
    }
    fn request<'a>(
        role: Role,
        events: &'a Path,
        original: &'a Path,
        id: &'a str,
        profile: &'a LinkedProfile,
    ) -> Request<'a> {
        Request {
            role,
            warm_graph: GraphFormat::Json,
            events,
            original,
            id,
            profile,
            workspace: Path::new("/work/module"),
            cache: Path::new("/work/cache"),
            checksum: CHECKSUM,
            server_pid: 12,
        }
    }
    #[test]
    fn rejects_repeated_metadata_and_noncanonical_ids() {
        assert!(serde_json::from_str::<Unique>(r#"{"id":{"pid":"12","\u0070id":"12"}}"#).is_err());
        assert!(!uuid("7174f107-2682-3731-b251-d2d19d0085f2"));
        assert!(!uuid("7174f107-2682-4731-1251-d2d19d0085f2"));
        assert!(path(Path::new("/result/../alias")).is_err());
        assert!(path(Path::new("/result//alias")).is_err());
    }

    const MAIN: &str = "50887364389";
    const CHAIN: [(&str, &str, &str); 9] = [
        (
            "baseline-graph",
            "c5069fad-9670-4e03-ab9d-b78babc21fe4",
            "c7379f952c0695794f066d1975b5ae210d5f0b6d4a151d78c8554b0892cd178a",
        ),
        (
            "upstream",
            "b8726961-5863-43b3-8965-02c5a9c48f36",
            "388d933802a057051e0b59ce72a7e6f9dcbaf2cc594e7ae444a03c54d03db03a",
        ),
        (
            "baseline",
            "8c132c9f-759c-460d-8c14-b05f152a8913",
            "cf55b46cf638793cb782bf959bb7f8c13838ff40b7658b9c4b9e825968cb5b59",
        ),
        (
            "edited-graph",
            "f32bd695-b5c1-4709-b20b-855dc2e6d9bb",
            "1b5b86a6434e0e3082a0be85b8b3bfe95ffe58c91cf05d80a6201c6ef1c1506e",
        ),
        (
            "edited",
            "6fec3da3-22aa-4090-8066-42597bc343a5",
            "1cd8be30c07925f94b1c05508f3a8fce43282175e17d4c84e7c03015f91dccc4",
        ),
        (
            "broken-graph",
            "e1c16277-553e-48ea-be86-9b928068abf8",
            "245f04fef643880eaf8b32d8c69f5572312d90bceba8413662d39ec6e50fc000",
        ),
        (
            "broken",
            "01219c34-ca49-4bb3-a90b-16f24d20689c",
            "7860600e084cc0fb51363e03312e58e98380cc808efa0b1f7376771e72dd6b5c",
        ),
        (
            "repair-graph",
            "4dfca1ac-c703-47cb-a50b-12a3643bdca5",
            "8bf91c777c8287923e12b6b4170468c95c15e02c52ea1f1e449a6f916555cf24",
        ),
        (
            "repair",
            "525c9a6c-023e-4be4-90bb-59204b54390f",
            "510d36490269b4640b2d1604e4af629114f54df4209956e79886d7b71acb67f2",
        ),
    ];

    // Start each refusal test from an accepted, byte-identical capture.
    // Copies under the test temp root are the only writable fixtures.
    fn controls(req: Request<'_>, prev: Option<&Evidence>, stage: &str) {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "persistent-bep-{}-{stage}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&dir).unwrap();
        let original = req.events.parent().unwrap();
        for name in ["stdout", "stderr", "events.jsonl"] {
            fs::copy(original.join(name), dir.join(name)).unwrap();
        }
        let path = dir.join("events.jsonl");
        let req = Request {
            events: &path,
            ..req
        };
        audit(req, prev).unwrap();
        let raw = fs::read_to_string(&path).unwrap();
        let refuse = |before: &str, after: &str| {
            // The producer escapes equals signs in string values.
            let altered = raw.replace(
                &before.replace('=', r"\u003d"),
                &after.replace('=', r"\u003d"),
            );
            assert!(raw != altered, "missing fixture marker {before}");
            fs::write(&path, altered).unwrap();
            assert!(
                audit(req, prev).is_err(),
                "accepted {stage} change to {before}"
            );
        };
        match stage {
            "baseline-graph" => {
                let stderr = fs::read(dir.join("stderr")).unwrap();
                fs::write(dir.join("stdout"), b"extra\n").unwrap();
                assert!(audit(req, prev).is_err());
                fs::write(dir.join("stdout"), []).unwrap();
                for bytes in [&stderr[1..], &stderr[..stderr.len() - 1]] {
                    fs::write(dir.join("stderr"), bytes).unwrap();
                    assert!(audit(req, prev).is_err());
                }
                fs::write(dir.join("stderr"), stderr).unwrap();
                for (a, b) in [
                    ("--jobs=4", "--jobs=8"),
                    ("--spawn_strategy=sandboxed", "--spawn_strategy=local"),
                    ("checked=off", "checked=on"),
                    ("--lockfile_mode=error", "--lockfile_mode=update"),
                    ("--nohome_rc", "--home_rc"),
                    ("NO_BUILD", "UNKNOWN"),
                    ("--include_param_files", "--noinclude_param_files"),
                    ("program.json", "other.json"),
                    ("/work/module", "/work/different"),
                    ("/work/guest/home/repos", "/work/guest/other"),
                    ("/sdk/bin/cc", "/tmp/cc"),
                    ("/work/cache", "/work/other"),
                    ("build_event_json_file", "build_event_binary_file"),
                    ("INFO: Invocation ID:", "INFO: Incorrect ID:"),
                    ("9.3.1", "9.3.2"),
                    (r#""serverPid":"12""#, r#""serverPid":"13""#),
                    (
                        r#""serverPid":"12""#,
                        r#""serverPid":"12","serverPid":"12""#,
                    ),
                    (r#""lastMessage":true"#, r#""lastMessage":false"#),
                    (r#""checked":"off""#, r#""checked":"on""#),
                    (
                        r#""optionName":"jobs","optionValue":"4""#,
                        r#""optionName":"jobs","optionValue":"3""#,
                    ),
                ] {
                    refuse(a, b);
                }
            }
            "upstream" => {
                let stderr = fs::read(dir.join("stderr")).unwrap();
                fs::write(
                    dir.join("stderr"),
                    [b"extra\n".as_slice(), &stderr].concat(),
                )
                .unwrap();
                assert!(audit(req, prev).is_err());
                fs::write(dir.join("stderr"), stderr).unwrap();
                refuse("@@rattle+//library/std:std", "@@rattle+//library/os:os");
                refuse(
                    "@rattle//bazel:checked_linux_logic",
                    "@rattle//bazel:checked_logic",
                );
                refuse(
                    "d5d81f8868c59c5ff4fa158dba3e9cb3e4f8cf632bd417bde59105b564a5e24a",
                    &"0".repeat(64),
                );
            }
            "baseline" => {
                refuse("--noexecution_log_sort", "--execution_log_sort");
                refuse("/baseline/spawns.json", "/different/spawns.json");
                refuse(r#""name":"app/hello""#, r#""name":"app/other""#);
                refuse(CHECKSUM, BASE_CONFIGURATION);
                refuse(r#""success":true"#, r#""success":false"#);
                refuse("Dec 21", "Dec 22");
                refuse(r#""length":"316480""#, r#""length":"0""#);
            }
            "broken" => {
                refuse("BUILD_FAILURE", "SUCCESS");
                refuse(r#""spawnExitCode":1"#, r#""spawnExitCode":0"#);
                refuse("hello.tests.theorem", "hello.verdict");
                refuse("RattleTheorem", "RattlePublish");
                fs::write(&path, &raw).unwrap();
                assert!(
                    audit(
                        Request {
                            role: Role::Program(Outcome::Success),
                            ..req
                        },
                        prev
                    )
                    .is_err()
                );
            }
            "repair" => {
                refuse(r#""numAnalyses":9"#, r#""numAnalyses":8"#);
                // Even internally consistent rewrites must not reset history.
                for (before, after, updated) in [
                    (
                        req.id,
                        CHAIN[0].1,
                        Request {
                            id: CHAIN[0].1,
                            ..req
                        },
                    ),
                    (
                        "/result/repair",
                        "/result/baseline",
                        Request {
                            original: Path::new("/result/baseline"),
                            ..req
                        },
                    ),
                    (
                        r#""serverPid":"12""#,
                        r#""serverPid":"13""#,
                        Request {
                            server_pid: 13,
                            ..req
                        },
                    ),
                    (
                        "/work/cache",
                        "/work/other",
                        Request {
                            cache: Path::new("/work/other"),
                            ..req
                        },
                    ),
                ] {
                    fs::write(&path, raw.replace(before, after)).unwrap();
                    assert!(audit(updated, prev).is_err());
                }
            }
            _ => unreachable!(),
        }
        for name in ["stdout", "stderr", "events.jsonl"] {
            fs::remove_file(dir.join(name)).unwrap();
        }
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    #[ignore = "requires the sealed four-view persistent BEPs"]
    fn four_views() {
        let root = captures().join(MAIN);
        let mut last = None;
        for (index, (stage, id, sha)) in CHAIN.into_iter().enumerate() {
            let view = stage
                .strip_suffix("-graph")
                .unwrap_or(if stage == "upstream" {
                    "baseline"
                } else {
                    stage
                });
            let p = profile("hello", &root.join(format!("{view}.inputs.json")));
            let role = match stage {
                "upstream" => Role::Upstream,
                "broken" => Role::Program(Outcome::Failure),
                _ if stage.ends_with("-graph") => Role::Graph,
                _ => Role::Program(Outcome::Success),
            };
            let events = root.join(stage).join("events.jsonl");
            let original = Path::new("/result").join(stage);
            let req = request(role, &events, &original, id, &p);
            let item = audit(req, last.as_ref()).unwrap_or_else(|e| panic!("{stage}: {e}"));
            assert_eq!(item.events_sha256, sha);
            assert_eq!(item.ids.len(), index + 1);
            if matches!(
                stage,
                "baseline-graph" | "upstream" | "baseline" | "broken" | "repair"
            ) {
                controls(req, last.as_ref(), stage);
            }
            if index > 0 {
                assert!(audit(req, None).is_err());
            }
            assert!(audit(req, Some(&item)).is_err());
            let pin = match stage {
                "baseline" | "repair" => {
                    Some("eee3c86b892abc5eb9a128e11921536610202af91dea35a95346891c7e07100f")
                }
                "edited" => {
                    Some("a22fa292ef1c9a8f2de98392c51d701c8cb064edb74a3fd7c6c41a1f9cfcc9bc")
                }
                _ => None,
            };
            assert_eq!(item.published_sha256.as_deref(), pin);
            assert_eq!(item.published_length, pin.map(|_| 316480));
            last = Some(item);
        }
    }

    #[test]
    #[ignore = "requires original BEPs from the two hosted persistent probes"]
    fn original_captures() {
        let root = captures();
        let p = profile("hello", &root.join(RESTORE).join("baseline.inputs.json"));
        // The early hello experiment did not issue the separate restore.
        // Exercise only its individual event readers, never accept that
        // shortened command sequence as a persistent session.
        for (index, (stage, id, sha)) in [
            (
                "cold-graph",
                "7174f107-2682-4731-b251-d2d19d0085f2",
                "8370d4d8e633835bc955577655ba8f81d084e69ded724933166f11451803d97b",
            ),
            (
                "cold",
                "e6b8958b-75ba-4140-bade-8e4910075796",
                "997ea7e2c756fbcfb820ec1af9fc6f1182724681219431fa581dee16625fa331",
            ),
            (
                "changed-graph",
                "3b81330c-b85b-4358-952e-b11414a410bb",
                "3693033ab8e5dc6f375154bf9e465dae2f38e5479330e5939aa5d1aea75301fc",
            ),
            (
                "changed",
                "045d918a-36e5-496f-9f5b-de5ccbadaa6b",
                "879b87a74aee1ea38ea450ad0871c4edaed90556721263fda1eceb9f0e369bcd",
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let events = root.join(LEGACY).join(stage).join("events.jsonl");
            let original = Path::new("/result").join(stage);
            let graph = index % 2 == 0;
            let role = if graph {
                Role::Graph
            } else {
                Role::Program(Outcome::Success)
            };
            let req = request(role, &events, &original, id, &p);
            let obs = read(&req, index + 1, (index as u64).div_ceil(2)).unwrap();
            assert_eq!(obs.events_sha256, sha);
            if !graph {
                let published = if index == 1 {
                    "a22fa292ef1c9a8f2de98392c51d701c8cb064edb74a3fd7c6c41a1f9cfcc9bc"
                } else {
                    "eee3c86b892abc5eb9a128e11921536610202af91dea35a95346891c7e07100f"
                };
                assert_eq!(obs.published_sha256.as_deref(), Some(published));
            }
        }
        let mut last = None;
        for (stage, role, id, sha) in [
            (
                "baseline-graph",
                Role::Graph,
                "5f91f43b-c322-4d40-af21-f04ec9453f66",
                "b51ea7e72fdccafaec4e4c2eb3f856480ceec84f6fce3190c47967f3b138a341",
            ),
            (
                "upstream",
                Role::Upstream,
                "9ee9bd8b-48ab-411b-b861-994b5484de0f",
                "0219276cf33e7d1a59ad84559ce6104cd2f76ac464ccaca1d067755b7abe8ea3",
            ),
        ] {
            let events = root.join(RESTORE).join(stage).join("events.jsonl");
            let original = Path::new("/result").join(stage);
            let audited = audit(request(role, &events, &original, id, &p), last.as_ref()).unwrap();
            assert_eq!(audited.events_sha256, sha);
            assert!(audited.published_sha256.is_none());
            last = Some(audited);
        }
    }
}
