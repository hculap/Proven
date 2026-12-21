use super::*;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

#[test]
fn lexical_boundaries() {
    let source = r##"
        // fn route() { unused() }
        fn route() -> bool
            ensures ok { specs.P a }
        {
            /* /* } */ route() */
            let _ = "handler(s, bad)";
            let _ = r#"handler(s, bad)"#;
            let _ = '}';
            'outer: loop {
                let o = handler(s, a);
                return true;
            }
        }
    "##;
    let p = source::Program::parse(source).unwrap();
    assert_eq!(p.calls("handler"), [11]);
    assert!(p.calls("route").is_empty());
    assert_eq!(p.function("route").unwrap().opening, 5);
    assert!(source::Program::parse("fn x() { /* unclosed }").is_err());
    assert!(source::Program::parse("fn x() {} fn x() {}").is_err());
    assert!(source::Program::parse("fn x() { [) }").is_err());
    let expected = "let o = f(s, a);";
    source::direct_call(expected, "f", "s, a").unwrap();
    for (actual, kind) in [
        ("let o = g(s, a); // let o = f(s, a);", Kind::Callee),
        ("let o = f(s, a + 1);", Kind::Arguments),
        ("let o = f(s, a); f(s,a);", Kind::Callee),
        ("let o = alias::f(s,a);", Kind::Callee),
    ] {
        assert_eq!(
            source::direct_call(actual, "f", "s, a").unwrap_err().kind,
            kind
        );
    }
}

#[test]
fn render_binds_the_exact_effect_pattern_for_each_profile() {
    let read = Route {
        operation_id: "sample".into(),
        method: "GET".into(),
        template: "/sample".into(),
        access: "read".into(),
        symbol: "demo::sample".into(),
        claims: vec![],
        binding: json!({"kind":"handler", "decision":"Choice", "success":"Ready",
                        "errors":{"busy":"Busy"}}),
    };
    let mut write = read.clone();
    write.method = "POST".into();
    write.access = "transition".into();
    write.binding["outcome"] = json!("Change");
    let arm = r#"ProvenReply::ResultOf(Effect::Ran_sample(ARGS)) => match RESULT {
        Choice::Ready(body) => runtime::core::ok(encode_View(&body)),
        Choice::Busy => runtime::core::error(409, "busy"),
    },"#;
    for (path, query, body, pattern) in [
        (json!({}), json!({}), None, "o"),
        (json!({"page":"N"}), json!({}), None, "_, o"),
        (json!({}), json!({"size":"N"}), None, "_, o"),
        (json!({}), json!({}), Some("Batch"), "_, o"),
        (json!({"page":"N"}), json!({"size":"N"}), None, "_, _, o"),
        (
            json!({"page":"N","part":"N"}),
            json!({"size":"N","limit":"N"}),
            Some("Batch"),
            "_, _, _, _, _, o",
        ),
    ] {
        let op = json!({"path":path, "query":query, "body":body,
                        "ok":"View", "errors":{"busy":409}});
        let (row, selected, other) = if body.is_some() {
            (&write, "o.decision", "o")
        } else {
            (&read, "o", "o.decision")
        };
        for flat in [true, false] {
            let expected = server::response(row, &op, flat).unwrap();
            let expected = format!("{{ match effect {{ {expected} }} }}");
            let check = |actual: &str| {
                let src = format!("fn render() {{ match effect {{ {actual} }} }}");
                source::Program::parse(&src)?.check("render", &expected, Kind::Result)
            };
            let args = if flat { pattern } else { "_, o" };
            let wrong_selector = arm.replace("RESULT", other).replace("ARGS", args);
            let arm = arm.replace("RESULT", selected);
            let correct = arm.replace("ARGS", args);
            check(&correct).unwrap();
            for wrong in [
                arm.replace("ARGS", &format!("_, {args}")),
                arm.replace("ARGS", args.strip_prefix("_, ").unwrap_or("")),
                arm.replace("ARGS", ".., o"),
                arm.replace("ARGS", "_, named, o"),
                arm.replace("ARGS", "_, o, _"),
                correct.replace("Ran_sample", "Ran_other"),
                correct.replace("ResultOf", "Returned_sample"),
                wrong_selector,
                correct.replace("Choice::Ready", "Choice::Other"),
                correct.replace("encode_View", "encode_Other"),
            ] {
                assert_eq!(check(&wrong).unwrap_err().kind, Kind::Result, "{wrong}");
            }
        }
    }
}

#[test]
fn protected_sets_cannot_disagree() {
    let declaration = br#"format = 2
wire = "general-v1"
openapi = "/spec.json"
[route.read]
get = "/thing"
access = "none""#;
    let cat = br#"{"crateName":"neutral","format":2,"wire":"general-v1","properties":{"spec":[],"read":[]}}"#;
    let policy = br#"{"operations":{
        "read":{"kind":"constant","value":{"ok":true},"tests":["a"],"assumptions":["env"]},
        "spec":{"kind":"schema","tests":["b"],"assumptions":["env"]}
    }}"#;
    let rows = routes(declaration, cat, policy).unwrap();
    let catalogue = |ids| {
        let mut data: serde_json::Value = serde_json::from_slice(cat).unwrap();
        data["properties"]["read"] = ids;
        serde_json::to_vec(&data).unwrap()
    };
    let unordered = catalogue(serde_json::json!(["Z", "C", "A"]));
    let projected = routes(declaration, &unordered, policy).unwrap();
    assert_eq!(projected[0].claims, ["A", "C", "Z"]);
    let duplicate = catalogue(serde_json::json!(["Z", "A", "Z"]));
    assert_eq!(
        routes(declaration, &duplicate, policy).unwrap_err().kind,
        Kind::Authority
    );
    let api = declaration::api(declaration).unwrap();
    assert_eq!(rows[1].symbol, "neutral::spec");
    assert_eq!(rows[1].template, "/spec.json");
    for absent in [0, 1] {
        let mut changed = rows.clone();
        changed.remove(absent);
        assert!(declaration::coverage(&api, &changed).is_err());
    }
    let mut altered = rows.clone();
    altered[0].access = "transition".into();
    assert!(declaration::coverage(&api, &altered).is_err());
    altered = rows.clone();
    altered.push(rows[1].clone());
    assert!(declaration::coverage(&api, &altered).is_err());
}

struct Trial {
    path: PathBuf,
    files: Digests,
    bodies: Digests,
    declaration: Vec<u8>,
    routes: Vec<Route>,
}

impl Trial {
    fn open(sample: &str, project: &str, seal: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "route-binding-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        let data = Path::new("../../out/input/rust/reports").join(sample);
        let mut files = Digests::new();
        let mut todo = vec![data.clone()];
        while let Some(dir) = todo.pop() {
            for e in fs::read_dir(dir).unwrap() {
                let f = e.unwrap().path();
                let key = f.strip_prefix(&data).unwrap();
                if f.is_dir() {
                    fs::create_dir(path.join(key)).unwrap();
                    todo.push(f);
                } else {
                    let bytes = fs::read(&f).unwrap();
                    files.insert(key.to_str().unwrap().to_string(), digest(&bytes));
                    fs::write(path.join(key), bytes).unwrap();
                }
            }
        }
        assert_eq!(super::super::hash_json(&files).unwrap(), seal);
        let example = Path::new("../../examples").join(project);
        let read = |file: &str| fs::read(example.join(file)).unwrap();
        let declaration = read("api.toml");
        let routes = routes(
            &declaration,
            &read("policy/catalogue.json"),
            &read("policy/bindings.json"),
        )
        .unwrap();
        let mut bodies = Digests::new();
        for row in &routes {
            if row.binding["kind"] == "handler" {
                let file = format!("bodies/{}.rt", row.operation_id);
                bodies.insert(file.clone(), digest(&read(&file)));
            }
        }
        Self {
            path,
            files,
            bodies,
            declaration,
            routes,
        }
    }
    fn check(&self, variant: Variant) -> Result<Receipt> {
        audit_variant(
            &self.path,
            &Authority {
                declaration: &self.declaration,
                files: &self.files,
                bodies: &self.bodies,
                routes: &self.routes,
            },
            variant,
        )
    }
    fn edit(&self, before: &str, after: &str, reason: Kind) {
        self.edit_file(MAIN, before, after, reason);
    }
    fn edit_file(&self, name: &str, before: &str, after: &str, reason: Kind) {
        let file = self.path.join(name);
        let text = fs::read_to_string(&file).unwrap();
        assert_eq!(text.matches(before).count(), 1, "{before}");
        fs::write(&file, text.replace(before, after)).unwrap();
        let error = self.check(Variant::Production).unwrap_err();
        assert_eq!(error.kind, reason, "{before} yielded {error}");
        println!("{before} -> {after}: {error}");
        fs::write(file, text).unwrap();
    }
}

impl Drop for Trial {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.path).unwrap()
    }
}

const STANDARD: &str = "variants-005015-407419013/generate";
const STANDARD_SEAL: &str = "ddc6711a6246b3af977c358ff6f30e27560d2ab0831bf2cf471b2ccfbc61b990";

#[test]
#[ignore = "requires retained generated inputs, no program execution"]
fn archived_declarations() {
    for (case, project, expected, variant) in [
        (STANDARD, "inventory", STANDARD_SEAL, Variant::Production),
        (
            "variants-005015-407419013/counts",
            "inventory",
            "cf224600fc226071aad6b3b32658b61d135ccca5a1553889102ec64a4f0333f5",
            Variant::Counts,
        ),
        (
            "variants-005015-407419013/pressure",
            "inventory",
            "c9d85cdf5da5e1a30b77b024bd11c4e63081d75b434c038e9fc1060bcf4cdcf3",
            Variant::Pressure,
        ),
        (
            "g7-hello1",
            "hello",
            "8e38a13e86642fb29a1ca25a441e8c523d2e94e25c6078301c0623c805f580ca",
            Variant::Production,
        ),
        (
            "g7-echo5",
            "echo",
            "e9d848507a61bd55b96d558ff1ae7a680b062d246fcad89a50776c173f1f36e6",
            Variant::Production,
        ),
    ] {
        let trial = Trial::open(case, project, expected);
        let receipt = trial
            .check(variant)
            .unwrap_or_else(|e| panic!("{case}: {e:?}"));
        assert_eq!(receipt.operations.len(), trial.routes.len());
        if variant != Variant::Production {
            assert!(trial.check(Variant::Production).is_err());
        }
        println!(
            "{case} {:?} {} {}",
            variant,
            receipt.operations.len(),
            receipt.instance_sha256
        );
    }
}

#[test]
#[ignore = "requires retained generated inputs, no program execution"]
fn archived_dispatch_substitutions() {
    let trial = Trial::open(STANDARD, "inventory", STANDARD_SEAL);
    trial.check(Variant::Production).unwrap();
    trial.edit(
        "let o = reserve(s, r);",
        "let o = other(s, r);",
        Kind::Callee,
    );
    trial.edit(
        "let o = reserve(s, r);",
        "let o = reserve(s, altered);",
        Kind::Arguments,
    );
    trial.edit("if body_quantity < 1", "if body_quantity < 0", Kind::Guard);
    trial.edit("state = outcome.after;", "state = initial();", Kind::Commit);
    trial.edit(
        "match validate_reserve(c)",
        "match validate_other(c)",
        Kind::Guard,
    );
    trial.edit(
        "let t = dispatch(s, Command::Call_reserve(c));",
        "let t = dispatch(s, Command::Call_reserve(altered));",
        Kind::Arguments,
    );
    trial.edit("pub fn openapi()", "pub fn missing()", Kind::Coverage);
    let name = trial.path.join("app/specs/Generality.antt");
    let bytes = fs::read(&name).unwrap();
    fs::remove_file(&name).unwrap();
    assert!(trial.check(Variant::Production).is_err());
    fs::write(name, bytes).unwrap();
    trial.check(Variant::Production).unwrap();
}

#[test]
#[ignore = "requires historical app and compiler snapshots"]
fn historical_misses_are_rejected() {
    let old = Trial::open(
        "variants-002852-821618522/generate",
        "inventory",
        "3ecb55c45c78a06ce3d77e129b75113a6befad19408b28708cbc4d02c5636d43",
    );
    assert!(old.check(Variant::Production).is_err());
    let source = source::Program::parse(&fs::read_to_string(old.path.join(MAIN)).unwrap())
        .map(|p| p.calls("reserve"))
        .unwrap();
    assert_eq!(source, [188]);
    let missing = Trial::open(
        "g7-echo1",
        "echo",
        "978ce9ff476b2d39044bfc10e73bf0291274bc617fa31486ad05aeb8e6ca9fdb",
    );
    let failure = missing.check(Variant::Production).unwrap_err();
    assert!(failure.message.contains("proven_valid_echo"), "{failure}");
}

#[test]
#[ignore = "requires retained one- and two-insertion G7 generated snapshots"]
fn archived_histories() {
    let old = Trial::open(STANDARD, "inventory", STANDARD_SEAL);
    let mut previous = old.check(Variant::Production).unwrap();
    let single = Trial::open(
        "g7-history4",
        "../out/input/g7-instances/projects/inventory0",
        "63c48db04e95826f721dc942158496490b8e08b224ae91410ff8651a91c8b1b9",
    );
    let receipt = single.check(Variant::Production).unwrap();
    assert_eq!(receipt.predecessors.len(), 1);
    receipt.check_history(&[&previous]).unwrap();
    assert!(receipt.check_history(&[]).is_err());
    assert!(receipt.check_history(&[&receipt]).is_err());
    previous.typed_sha256 = digest(b"unrelated");
    assert!(receipt.check_history(&[&previous]).is_err());
    println!(
        "g7-history4 prior inventory, instance {}",
        receipt.instance_sha256
    );
    let double = Trial::open(
        "g7-history3",
        "../out/input/g7-instances/projects/echo1",
        "2cb375635484275a005638f5172fd8d206533435ae0f504bf69a4610ac317ee1",
    );
    let result = double.check(Variant::Production).unwrap();
    assert_eq!(result.predecessors.len(), 2);
    assert_eq!(result.predecessors[0].inserted, "alpha");
    assert_eq!(result.predecessors[1].inserted, "zulu");
    assert!(result.check_history(&[&receipt]).is_err());
    println!("g7-history3 two steps, instance {}", result.instance_sha256);
    double.edit("proven_arguments_echo(a)", "true", Kind::Guard);
    double.edit(
        "let o = echo(&a);",
        "let o = echo(&changed);",
        Kind::Arguments,
    );
    for (file, before, after) in [
        (INSTANCE, r#""inserted":"alpha""#, r#""inserted":"echo""#),
        (
            INSTANCE,
            r#""proof":"g7-historical-1""#,
            r#""proof":"g7-historical-0""#,
        ),
        (
            SPEC,
            "g7-key-1 O1.key_echo = D.key_echo",
            "g7-key-1 O1.key_echo = D.key_zulu",
        ),
        (SPEC, "G.historical g7-embed-0", "G.historical g7-embed-1"),
        (
            SPEC,
            "g7-changes s = (g7-historical-0 s, g7-historical-1 s)",
            "g7-changes s = g7-historical-0 s",
        ),
        (
            "app/specs/G7Prior1.antt",
            "g7-local-echo init = record",
            "g7-local-changed init = record",
        ),
        (
            "app/proofs/Lib.antt",
            "known = specs.g7-changes _",
            "known = tt",
        ),
        (
            MAIN,
            "ensures extensions { specs.G7Changes result }",
            "ensures extensions { Unit }",
        ),
    ] {
        double.edit_file(file, before, after, Kind::Theorem);
    }
    double.check(Variant::Production).unwrap();
}
