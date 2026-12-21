use super::cli::parse;
use super::*;
use crate::diagnostic::Diagnostic;
use serde_json::{Value, json};
use std::ffi::OsString;
use std::io;

fn args(text: &str, env: Option<&str>) -> Result<Cli, Vec<Diagnostic>> {
    parse(
        text.split_ascii_whitespace().map(OsString::from),
        env.map(OsString::from),
    )
}

#[test]
fn background_proofs_are_distinct_from_strict_builds() {
    let parse_ok = |text| args(text, None).unwrap().command;
    assert_eq!(parse_ok("build --strict --json"), Command::Build);
    for (text, action) in [
        ("prove --background --strict", BackgroundAction::Start),
        ("prove --status job", BackgroundAction::Status("job".into())),
        ("prove --cancel job", BackgroundAction::Cancel("job".into())),
    ] {
        assert_eq!(parse_ok(text), Command::Background { action });
    }
    for invalid in [
        "prove --status a --cancel b",
        "prove --cancel",
        "prove --background --worker job",
        "prove --status ../../root",
        "prove --background --background",
        "check --background",
        "build --background",
        "build --strict --run-id old",
        "build --strict --only initial",
    ] {
        assert!(args(invalid, None).is_err(), "{invalid}");
    }
}

#[test]
fn commands_are_strict_and_run_ids_are_explicit() {
    let parse_ok = |text| args(text, None).unwrap().command;
    assert_eq!(parse_ok("prove"), Command::Prove);
    assert_eq!(parse_ok("prove --strict"), Command::Prove);
    assert_eq!(parse_ok("build"), Command::Build);
    assert_eq!(
        parse_ok("test --suite T04 --run-id a"),
        Command::Test {
            run_id: "a".into(),
            suite: Some("T04".into())
        }
    );
    assert_eq!(
        parse_ok("openapi --check"),
        Command::Openapi { check: true }
    );
    assert_eq!(
        parse_ok("report --strict --run-id a"),
        Command::Report {
            run_id: "a".into(),
            strict: true
        }
    );
    assert_eq!(
        parse_ok("new my-api"),
        Command::New {
            name: "my-api".into()
        }
    );
    assert_eq!(
        parse_ok("check --only item-or-part"),
        Command::Check {
            only: Some("item-or-part".into())
        }
    );
    assert_eq!(
        args("mutate", Some("run")).unwrap().command,
        Command::Mutate {
            run_id: "run".into()
        }
    );
    for name in [
        "check",
        "prove",
        "test",
        "mutate",
        "dev",
        "build",
        "new",
        "openapi",
        "report",
        "mcp",
        "describe",
        "contracts",
        "goals",
        "read-report",
        "explain",
    ] {
        let c = args(&format!("{name} --help --json --app sample"), None).unwrap();
        assert_eq!(c.app, PathBuf::from("sample"));
        assert!(c.json);
        assert_eq!(
            c.command,
            Command::Help {
                topic: Some(name.into())
            }
        );
        if name != "check" {
            assert!(args(&format!("{name} --only name"), Some("run")).is_err());
        }
    }
    for text in [
        "test",
        "report",
        "mutate",
        "explain",
        "prove --unsafe",
        "check --only",
        "new ../p",
        "new /a",
        "new .",
        "new ..",
        "--help --help",
        "check --only=a/b",
        "dev --strict",
        "test --run-id a --suite ../test",
        "test --suite x --run-id ../../b",
        "mcp --policy reviewer",
    ] {
        assert!(args(text, None).is_err(), "{text}");
    }
    assert_eq!(
        Reply::failure(args("report --bad --run-id different", Some("run")).unwrap_err())
            .exit_code(),
        3
    );
    assert_eq!(
        Reply::failure(args("test --run-id a --run-id b", None).unwrap_err()).exit_code(),
        3
    );
    assert!(args("test --run-id run", Some("run")).is_ok());
}

#[test]
fn rendering_preserves_all_causes_and_terminal_safety() {
    let mut reply = Reply::failure(
        [2, 4, 5, 3, 6]
            .map(|n| {
                Diagnostic::error(
                    n,
                    "phase",
                    format!("TEST{n}").as_str(),
                    "message\u{1b}[2J",
                    "action",
                )
            })
            .into(),
    );
    reply.elf = Some("out/application".into());
    reply.sha256 = Some("a".repeat(64));
    let render = |json| {
        let mut bytes = Vec::new();
        reply
            .write(&mut bytes, "prove", json, Duration::ZERO)
            .unwrap();
        String::from_utf8(bytes).unwrap()
    };
    let text = render(false);
    let doc: Value = serde_json::from_str(&render(true)).unwrap();
    assert_eq!(doc["exit"], 6);
    assert_eq!(doc["diagnostics"].as_array().unwrap().len(), 5);
    assert!(!text.contains('\u{1b}'));
    assert!(text.contains("ELF  out/application"));
    for key in ["TEST2", "TEST3", "TEST4", "TEST5", "TEST6"] {
        assert!(text.contains(key));
    }
    assert_eq!(doc["diagnostics"][0]["message"], "message\u{1b}[2J");
}

use super::wire::{Frame, Protocol};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{self, SyncSender};
use std::thread;

const PROJECT: &str = "project-a";
fn identity() -> Value {
    json!({"projectId":PROJECT,"snapshot":"a".repeat(64)})
}

fn rpc(id: u32, method: &str, mut params: Value) -> Value {
    params["_meta"] = json!({
        "io.modelcontextprotocol/protocolVersion":"2026-07-28",
        "io.modelcontextprotocol/clientCapabilities":{},
    });
    json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})
}

fn call(id: u32, tool: &str, arguments: Value) -> Value {
    rpc(id, "tools/call", json!({"name":tool,"arguments":arguments}))
}

fn receive(protocol: &mut Protocol, msg: Value) -> Frame {
    protocol.receive(msg.to_string().as_bytes(), None)
}

fn immediate(frame: Frame) -> Value {
    match frame {
        Frame::Send(v) => v,
        _ => panic!("expected immediate response"),
    }
}

#[test]
fn discovery_and_versioning() {
    let mut p = Protocol::default();
    let m = rpc(5, "server/discover", json!({}));
    let discovery = immediate(receive(&mut p, m.clone()));
    assert_eq!(discovery["id"], 5);
    assert_eq!(discovery["result"]["resultType"], "complete");
    assert_eq!(discovery["result"]["ttlMs"], 0);
    assert_eq!(discovery["result"]["cacheScope"], "private");
    assert_eq!(
        discovery["result"]["_meta"]["dev.proven/errorSchema"],
        error_schema()
    );
    let mut bad = m.clone();
    bad["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"] = json!("1900-01-01");
    let refusal = immediate(receive(&mut p, bad));
    assert_eq!(refusal["error"]["code"], -32022);
    assert_eq!(refusal["error"]["data"]["requested"], "1900-01-01");
    let mut bad = m;
    bad["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"] = json!(false);
    assert_eq!(immediate(receive(&mut p, bad))["error"]["code"], -32602);
    let list = immediate(receive(&mut p, rpc(6, "tools/list", json!({}))));
    let tools = list["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 9);
    for tool in tools {
        assert_eq!(tool["inputSchema"]["additionalProperties"], false);
        assert_eq!(tool["outputSchema"], result_schema());
        assert_eq!(
            tool["outputSchema"]["properties"]["schemaVersion"]["const"],
            1
        );
    }
    let oldlist = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
    assert_eq!(
        immediate(receive(&mut p, oldlist.clone()))["error"]["code"],
        -32602
    );
    let init = json!({"jsonrpc":"2.0","id":"init","method":"initialize","params":{
        "clientInfo":{"name":"client","version":"local"},"capabilities":{},"protocolVersion":"2025-11-25"
    }});
    assert_eq!(
        immediate(receive(&mut p, init))["result"]["protocolVersion"],
        "2025-11-25"
    );
    assert_eq!(
        immediate(receive(&mut p, oldlist.clone()))["error"]["code"],
        -32602
    );
    assert!(matches!(
        receive(
            &mut p,
            json!({"jsonrpc":"2.0","method":"notifications/initialized"})
        ),
        Frame::Ignore
    ));
    let old = immediate(receive(&mut p, oldlist));
    assert_eq!(old["result"]["tools"].as_array().unwrap(), tools);
    assert!(old["result"].get("resultType").is_none());
}

#[test]
fn malformed_messages_cannot_reach_the_engine() {
    let mut p = Protocol::default();
    for line in [
        br#"{"jsonrpc":"2.0","id":1,"\u0069d":2,"method":"tools/list"}"#.as_slice(),
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"arguments":{"a":1,"a":2}}}"#,
        b"{}{}",
        b"{\n",
        b"\xff",
        &b"[".repeat(200),
    ] {
        assert_eq!(immediate(p.receive(line, None))["error"]["code"], -32700);
    }
    for msg in [
        json!([]),
        json!(false),
        json!({"jsonrpc":"2.0","method":"tools/list","id":null}),
        json!({"jsonrpc":"2.0","method":"tools/list","id":1.5}),
    ] {
        assert_eq!(immediate(receive(&mut p, msg))["error"]["code"], -32600);
    }
    let request = rpc(7, "tools/list", json!({}));
    assert_eq!(
        immediate(p.receive(request.to_string().as_bytes(), Some(&json!(7))))["error"]["code"],
        -32600
    );
    assert_eq!(
        immediate(receive(&mut p, rpc(8, "shell", json!({}))))["error"]["code"],
        -32601
    );
    assert_eq!(
        immediate(receive(&mut p, call(9, "proven_shell", json!({}))))["error"]["code"],
        -32602
    );
    assert_eq!(
        immediate(receive(&mut p, call(10, "proven_test", json!([]))))["error"]["code"],
        -32602
    );
    for (name, object) in [
        ("proven_describe", json!({"path":"../other"})),
        ("proven_check", json!({"only":"--policy=mine"})),
        (
            "proven_check",
            json!({"allow":true,"snapshot":"a".repeat(64),"projectId":PROJECT}),
        ),
        (
            "proven_check",
            json!({"only":"a/b","snapshot":"a".repeat(64),"projectId":PROJECT}),
        ),
        (
            "proven_test",
            json!({"runId":"..","snapshot":"a".repeat(64),"projectId":PROJECT}),
        ),
        (
            "proven_explain",
            json!({"index":-1,"snapshot":"a".repeat(64),"projectId":PROJECT,"runId":"r"}),
        ),
        (
            "proven_contracts",
            json!({"operationId":null,"snapshot":"a".repeat(64),"projectId":PROJECT}),
        ),
        (
            "proven_prove",
            json!({"snapshot":"a".repeat(64),"projectId":PROJECT,"timeoutMs":0}),
        ),
    ] {
        let v = immediate(receive(&mut p, call(1, name, object)));
        assert_eq!(v["result"]["isError"], true);
        assert!(v["result"]["structuredContent"]["exit"] != 0);
    }
}

/// Deliberately never issues a verification result. Records attempted calls.
struct Recorder {
    requests: Vec<Request>,
    access: Access,
    block: Option<SyncSender<&'static str>>,
    foreign: bool,
}

impl Default for Recorder {
    fn default() -> Self {
        Self {
            requests: Vec::new(),
            access: Access::read_only(PROJECT.into(), "a".repeat(64)),
            block: None,
            foreign: false,
        }
    }
}

impl Engine for Recorder {
    fn refused_report(&mut self, app: &Path, id: Option<&str>, causes: Vec<Diagnostic>) -> Reply {
        let mut reply = Reply::failure(causes);
        reply.run_id = id.map(str::to_owned);
        reply.data.insert("app".into(), json!(app));
        reply
    }
    fn mcp_access(&mut self, _: &Path) -> Result<Access, Vec<Diagnostic>> {
        Ok(self.access.clone())
    }
    fn invoke(
        &mut self,
        r: &Request,
        control: &Control,
        _: &mut dyn FnMut(&Reply) -> io::Result<()>,
    ) -> Reply {
        self.requests.push(r.clone());
        if let Some(ch) = self.block.take() {
            ch.send("start").unwrap();
            let limit = Instant::now() + Duration::from_secs(5);
            while control.check().is_ok() {
                assert!(Instant::now() < limit, "interruption missing");
                thread::sleep(Duration::from_millis(1));
            }
            ch.send("stopped").unwrap();
        }
        let mut reply = Reply::failure(vec![Diagnostic::error(
            6,
            "test",
            "RECORDED",
            "No project engine.",
            "Run the integration suite.",
        )]);
        if self.foreign {
            reply.run_id = Some("foreign".to_owned());
        }
        reply
    }
}

fn invoke(engine: &mut Recorder, tool: &str, args: Value) -> Reply {
    let Frame::Call { task, .. } = receive(&mut Protocol::default(), call(1, tool, args)) else {
        panic!("bad fixture {tool}");
    };
    let timeout = task.timeout;
    task.execute(
        engine,
        Path::new("app"),
        Control::new(Some(timeout)),
        |_| {},
    )
}

#[test]
fn every_tool_maps_to_the_cli_request_before_execution() {
    let mut engine = Recorder::default();
    for perm in [
        Permission::Check,
        Permission::Prove,
        Permission::Test,
        Permission::Mutate,
    ] {
        engine.access = engine.access.allow(perm);
    }
    for (tool, extra, cli) in [
        ("proven_describe", json!({}), "describe"),
        (
            "proven_contracts",
            json!({"operationId":"lookup"}),
            "contracts --operation lookup",
        ),
        ("proven_goals", json!({"runId":"r"}), "goals --run-id r"),
        (
            "proven_explain",
            json!({"runId":"r","index":12}),
            "explain --run-id r --index 12",
        ),
        (
            "proven_report",
            json!({"runId":"r"}),
            "read-report --run-id r",
        ),
        (
            "proven_check",
            json!({"only":"lookup"}),
            "check --only lookup",
        ),
        ("proven_prove", json!({}), "prove --strict"),
        (
            "proven_test",
            json!({"runId":"r","suite":"T04"}),
            "test --run-id r --suite T04",
        ),
        ("proven_mutate", json!({"runId":"r"}), "mutate --run-id r"),
    ] {
        let mut input = if tool == "proven_describe" {
            json!({})
        } else {
            identity()
        };
        input
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let reply = invoke(&mut engine, tool, input);
        assert_eq!(reply.diagnostics[0].code, "RECORDED");
        let request = engine.requests.pop().unwrap();
        assert_eq!(request.command, args(cli, None).unwrap().command);
        assert_eq!(
            request.client,
            Client::Mcp {
                project_id: PROJECT.into(),
                snapshot: "a".repeat(64)
            }
        );
        assert_eq!(request.app, PathBuf::from("app"));
    }
}

#[test]
fn no_execution_on_missing_grant_or_identity_mismatch() {
    let mut engine = Recorder::default();
    for tool in [
        "proven_prove",
        "proven_check",
        "proven_mutate",
        "proven_test",
    ] {
        let mut params = identity();
        if matches!(tool, "proven_mutate" | "proven_test") {
            params["runId"] = json!("r");
        }
        assert_eq!(
            invoke(&mut engine, tool, params).diagnostics[0].code,
            "EXECUTION_DENIED"
        );
    }
    engine.access = engine.access.allow(Permission::Check);
    for (field, val, code) in [
        ("snapshot", "b".repeat(64), "STALE_SNAPSHOT"),
        ("projectId", "foreign".into(), "FOREIGN_PROJECT"),
    ] {
        let mut input = identity();
        input[field] = json!(val);
        assert_eq!(
            invoke(&mut engine, "proven_check", input).diagnostics[0].code,
            code
        );
    }
    assert!(engine.requests.is_empty());
    let mut input = identity();
    input["runId"] = json!("run-1");
    engine.foreign = true;
    let reply = invoke(&mut engine, "proven_goals", input);
    assert_eq!(reply.diagnostics[0].code, "FOREIGN_RESULT");
    assert!(reply.run_id.is_none());
}

#[test]
fn help_and_usage_are_independent_of_the_project() {
    let mut engine = Recorder::default();
    for cmd in [
        "new", "build", "check", "prove", "test", "mutate", "dev", "report", "openapi", "mcp",
    ] {
        for json in [true, false] {
            let mut input = vec![cmd.into(), "--help".into()];
            if json {
                input.push("--json".into());
            }
            let mut out = Vec::new();
            assert_eq!(
                super::cli::execute(&mut engine, input, None, &mut out).unwrap(),
                0
            );
            let text = String::from_utf8(out).unwrap();
            if json {
                let v: Value = serde_json::from_str(&text).unwrap();
                assert_eq!(v["command"], "help");
                assert!(v["data"]["help"].as_str().unwrap().contains(cmd));
            } else {
                assert!(text.contains(&format!("proven {cmd} ")));
            }
        }
    }
    let mut out = Vec::new();
    assert_eq!(
        super::cli::execute(
            &mut engine,
            vec![
                "build".into(),
                "--only".into(),
                "bad".into(),
                "--json".into()
            ],
            None,
            &mut out
        )
        .unwrap(),
        2
    );
    let doc: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(doc["exit"], 2);
    assert!(engine.requests.is_empty());
}

fn stream(
    mut engine: Recorder,
    exercise: impl FnOnce(&mut UnixStream, &mut BufReader<UnixStream>),
) -> Recorder {
    let (mut client, mut output) = UnixStream::pair().unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    let input = BufReader::new(output.try_clone().unwrap());
    let session = thread::spawn(move || {
        serve(&mut engine, PathBuf::from("sample"), input, &mut output).unwrap();
        engine
    });
    let mut responses = BufReader::new(client.try_clone().unwrap());
    exercise(&mut client, &mut responses);
    client.shutdown(std::net::Shutdown::Write).unwrap();
    let engine = session.join().unwrap();
    let mut line = String::new();
    assert_eq!(
        responses.read_line(&mut line).unwrap(),
        0,
        "unexpected extra response {line}"
    );
    engine
}

fn read(reader: &mut impl BufRead) -> Value {
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    serde_json::from_str(&line).unwrap()
}

#[test]
fn framing_recovery_and_structured_error_delivery() {
    let engine = stream(Recorder::default(), |client, server| {
        writeln!(client, "{}", "x".repeat(262145)).unwrap();
        assert_eq!(read(server)["error"]["code"], -32700);
        let b = call(1, "proven_check", identity()).to_string();
        for byte in b.as_bytes().chunks(17) {
            client.write_all(byte).unwrap();
        }
        writeln!(client).unwrap();
        let reply = read(server);
        assert_eq!(reply["result"]["isError"], true);
        let body = &reply["result"]["structuredContent"];
        assert_eq!(body["exit"], 3);
        assert_eq!(
            &serde_json::from_str::<Value>(reply["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap(),
            body
        );
        writeln!(client, "{}", rpc(2, "tools/list", json!({}))).unwrap();
        assert_eq!(read(server)["id"], 2);
    });
    assert!(engine.requests.is_empty());
}

#[test]
fn cancellation_stops_execution_and_suppresses_late_replies() {
    let (tx, rx) = mpsc::sync_channel(2);
    let engine = Recorder {
        block: Some(tx),
        ..Recorder::default()
    };
    let engine = stream(engine, |client, server| {
        writeln!(client, "{}", call(4, "proven_describe", json!({}))).unwrap();
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), "start");
        writeln!(client, "{}", call(5, "proven_describe", json!({}))).unwrap();
        let busy = read(server);
        assert_eq!(busy["id"], 5);
        assert_eq!(
            busy["result"]["structuredContent"]["diagnostics"][0]["code"],
            "BUSY"
        );
        writeln!(
            client,
            "{}",
            json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":4}})
        )
        .unwrap();
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), "stopped");
        writeln!(client, "{}", rpc(6, "server/discover", json!({}))).unwrap();
        assert_eq!(read(server)["id"], 6);
    });
    assert_eq!(engine.requests.len(), 1);
}

#[test]
fn shorter_host_or_client_deadline_wins() {
    for host_first in [true, false] {
        let (tx, rx) = mpsc::sync_channel(2);
        let mut engine = Recorder {
            block: Some(tx),
            ..Recorder::default()
        };
        if host_first {
            engine.access = engine.access.with_timeout(Duration::from_millis(150));
        }
        let engine = stream(engine, |client, server| {
            let millis = if host_first { 10_000 } else { 150 };
            writeln!(
                client,
                "{}",
                call(7, "proven_describe", json!({"timeoutMs":millis}))
            )
            .unwrap();
            assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), "start");
            let reply = read(server);
            assert_eq!(reply["id"], 7);
            assert_eq!(reply["result"]["isError"], true);
            let body = &reply["result"]["structuredContent"];
            assert_eq!(body["exit"], 6);
            assert_eq!(body["diagnostics"][0]["code"], "TIMEOUT");
            assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), "stopped");
        });
        assert_eq!(engine.requests.len(), 1);
    }
}

#[test]
fn public_contracts_match_discovery() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/mcp/schemas-v1.json");
    let schemas: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(schemas["schemaVersion"], SCHEMA_VERSION);
    assert_eq!(schemas["error"], error_schema());
    assert_eq!(schemas["result"], result_schema());
    let tools = tool_list();
    assert_eq!(schemas["inputs"].as_object().unwrap().len(), tools.len());
    for tool in tools {
        let name = tool["name"].as_str().unwrap();
        assert_eq!(schemas["inputs"][name], tool["inputSchema"]);
        assert_eq!(schemas["result"], tool["outputSchema"]);
    }
}

#[test]
fn conflicting_strict_report_requests_failure_archival_only() {
    let mut engine = Recorder::default();
    let mut out = Vec::new();
    let code = super::cli::execute(
        &mut engine,
        [
            "report", "--strict", "--app", "project", "--run-id", "foreign", "--json",
        ]
        .map(OsString::from)
        .into(),
        Some("operator".into()),
        &mut out,
    )
    .unwrap();
    let reply: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(code, 3);
    assert_eq!(reply["runId"], "operator");
    assert_eq!(reply["command"], "report");
    assert_eq!(reply["data"]["app"], "project");
    assert_eq!(reply["diagnostics"][0]["code"], "RUN_CONFLICT");
    assert!(engine.requests.is_empty());
}
