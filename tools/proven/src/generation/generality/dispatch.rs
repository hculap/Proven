//! An executable branch must return the actual transition of the selected
//! endpoint, the declared constant, the technical marker, or the prescribed
//! pre-domain rejection. Subsequent lemmas interpret that result via G.Step.
use super::{model::Row, *};
pub(super) fn emit(project: &Project, parts: &mut Parts, trace: bool) {
    let state = project.ir().state.as_deref().unwrap_or("EmptyState");
    let inv = &project.registry.invariant;
    let (param, pass) = if trace {
        (", counters: &mut EntryCounts", ", counters")
    } else {
        ("", "")
    };
    let spec = &mut parts.spec;
    let rt = &mut parts.rt;
    writeln!(spec,"\nabbrev pub g7-stop : {state} → ProvenReply → ProvenStep\ng7-stop s e = record {{ after = s; commit = false; effect = e }}\n\nabbrev pub g7-miss : Bool → Bool → ProvenReply\ng7-miss get post = g7-cond (get || post) (Mismatch get post) MissingRoute").unwrap();
    writeln!(rt,"\n#[total]\nfn proven_stop(s: {state}, effect: ProvenReply) -> ProvenStep\n    ensures {{ result ≡ specs.g7-stop s effect }}\n{{\n    ProvenStep {{ after: s, commit: false, effect }}\n}}").unwrap();
    for row in Row::all(project) {
        let id = row.id;
        let mut matched = String::new();
        let (tag, post, actual) = match row.binding.kind {
            Kind::Constant => (
                format!("Constant_{id}"),
                format!("o ≡ g7-stop s (Returned_{id} g7-fixed-{id})"),
                format!("Constant_{id} => proven_stop(s, ProvenReply::Returned_{id}({id}()))"),
            ),
            Kind::Schema => (
                format!("Schema_{id}"),
                format!("o ≡ g7-stop s SchemaResult_{id}"),
                format!("Schema_{id} => proven_stop(s, ProvenReply::SchemaResult_{id})"),
            ),
            Kind::Handler => {
                writeln!(spec,"\nabbrev pub g7-edge-{id} : {state} → {} → ProvenReply → {state} → Bool → Type 0\ng7-edge-{id} s c (ResultOf e) t w = Edge_{id} s c e t w\ng7-edge-{id} s c _ t w = ⊥",row.candidate()).unwrap();
                let mut post = format!("g7-edge-{id} s c o.effect o.after o.commit");
                if !row.op.path.is_empty() {
                    let cs = format!("(G.collect D.entry_{id}.template p)");
                    post = format!(
                        "g7-cond {} ({post}) (o ≡ g7-stop s InvalidInput)",
                        row.source(&cs, "c")
                    );
                    let arg = if row.general { "&c" } else { "c" };
                    writeln!(matched,"            if !proven_capture_{id}_0(segments, {arg}) {{\n                return proven_stop(s, ProvenReply::InvalidInput);\n            }}").unwrap();
                }
                writeln!(matched,"            let t = dispatch(s, Command::Call_{id}(c){pass});\n            ProvenStep {{ after: t.after, commit: t.commit, effect: ProvenReply::ResultOf(t.effect) }}").unwrap();
                (
                    format!("(Endpoint (Call_{id} c))"),
                    post,
                    format!("Endpoint(Command::Call_{id}(c)) => {{\n{matched}        }}"),
                )
            }
        };
        writeln!(spec,"\nabbrev pub g7-applied-{id} : {state} → G.Segments → ProvenInput → ProvenStep → Type 0\ng7-applied-{id} s p {tag} o = {post}\ng7-applied-{id} s p _ o = o ≡ g7-stop s InvalidInput").unwrap();
        writeln!(rt,"\n#[total]\nfn proven_apply_{id}(s: {state}, segments: &[Vec<u8>], input: ProvenInput{param}) -> ProvenStep\n    requires stock {{ specs.{inv} s }}\n    ensures applied {{ specs.g7-applied-{id} s segments.now input result }}\n    ensures valid {{ specs.{inv} result.after }}\n{{\n    match input {{\n        ProvenInput::{actual},\n        _ => proven_stop(s, ProvenReply::InvalidInput),\n    }}\n}}").unwrap();
    }
    writeln!(spec,"\nabbrev pub g7-applied : {state} → G.Segments → ProvenKey → Bool → Bool → ProvenInput → ProvenStep → Type 0\ng7-applied s p NoBinding get post x o = o ≡ g7-stop s (g7-miss get post)").unwrap();
    writeln!(rt,"\n#[total]\nfn proven_apply(s: {state}, segments: &[Vec<u8>], scan: ProvenScan, input: ProvenInput{param}) -> ProvenStep\n    requires stock {{ specs.{inv} s }}\n    ensures applied {{ specs.g7-applied s segments.now scan.0 scan.1 scan.2 input result }}\n    ensures valid {{ specs.{inv} result.after }}\n{{\n    match scan.0 {{\n        ProvenKey::NoBinding => {{\n            let effect = if scan.1 | scan.2 {{ ProvenReply::Mismatch(scan.1, scan.2) }} else {{ ProvenReply::MissingRoute }};\n            proven_stop(s, effect)\n        }}").unwrap();
    for row in Row::all(project) {
        let id = row.id;
        writeln!(
            spec,
            "g7-applied s p At_{id} get post x o = g7-applied-{id} s p x o"
        )
        .unwrap();
        writeln!(
            rt,
            "        ProvenKey::At_{id} => proven_apply_{id}(s, segments, input{pass}),"
        )
        .unwrap();
    }
    writeln!(rt, "    }}\n}}").unwrap();
}

pub(super) fn entry(project: &Project, parts: &mut Parts, trace: bool) {
    let state = project.ir().state.as_deref().unwrap_or("EmptyState");
    let inv = &project.registry.invariant;
    let (param, pass) = if trace {
        (", counters: &mut EntryCounts", ", counters")
    } else {
        ("", "")
    };
    writeln!(parts.rt,"\n#[total]\npub fn proven_dispatch(s: {state}, method: &[u8], segments: &[Vec<u8>], input: ProvenInput{param}) -> ProvenStep\n    requires stock {{ specs.{inv} s }}\n    ensures valid {{ specs.{inv} result.after }}\n    ensures certified {{ specs.G7Receipt s method.now segments.now input result }}\n{{\n    let scan = proven_scan_0(method, segments);\n    proven_apply(s, segments, scan, input{pass})\n}}").unwrap();
    parts.proofs.push_str(r#"
pub proven_dispatch-returns-clause-certified {𝓁} : needs.proven_dispatch-returns-clause-certified-goal {𝓁}
proven_dispatch-returns-clause-certified known =
    let a = known.args in
    specs.g7-certified a.s a.method.now a.segments.now a.input _ _
        known.requires.stock known.proven_scan_0-scan.ensures.value known.proven_apply.ensures.applied
"#);
}
