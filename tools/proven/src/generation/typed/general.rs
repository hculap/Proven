//! Owned general-profile values move once into the effect. Each handler
//! borrows its complete input, so it cannot change the call recorded there.
use super::*;

impl Generation<'_, '_> {
    pub(super) fn general(&mut self) -> Checks<()> {
        if self.app.handlers().next().is_none() {
            self.imports();
            self.append_file("specs/Contract.antt", true)?;
            return self.append_file("specs/Witnesses.antt", true);
        }
        for ty in ["Command", "Effect", "Transition", "NoCall"] {
            self.import(ty)?;
        }
        let mut command = String::from("#[derive(Drop)]\npub enum Command {\n");
        let mut effect = String::from("#[derive(Drop)]\npub enum Effect {\n    NoCall,\n");
        for (op, b) in self.app.handlers() {
            let id = &op.operation_id;
            for ty in ["Args", "Call", "Ran"] {
                self.import(&format!("{ty}_{id}"))?;
            }
            writeln!(command, "    Call_{id}(Args_{id}),").unwrap();
            writeln!(effect, "    Ran_{id}(Args_{id}, {}),", b.result()).unwrap();
        }
        writeln!(self.rt, "{command}}}\n\n{effect}}}\n\n#[derive(Drop)]\npub struct Transition {{ pub after: {}, pub commit: bool, pub effect: Effect }}\n",self.state).unwrap();
        self.imports();
        self.append_file("specs/Contract.antt", true)?;
        for (op, b) in self.app.handlers() {
            self.handler(op, b)?;
            self.general_edge(op, b);
        }
        self.general_dispatch();
        self.preservation()?;
        self.append_file("specs/Witnesses.antt", true)
    }

    fn general_edge(&mut self, op: &Operation, b: &Binding) {
        let id = &op.operation_id;
        let s = &self.state;
        let (prefix, state) = if op.access == Access::None {
            (String::new(), "")
        } else {
            (format!("{s} → "), "s ")
        };
        let rule = product(
            b.clauses
                .iter()
                .filter(|c| !c.consequence)
                .map(Clause::expression),
        );
        writeln!(self.spec,
            "abbrev pub Rule_{id} : {prefix}Args_{id} → {} → Type 0\nRule_{id} {state}a result = {rule}\n",b.result()).unwrap();
        let same = if b.outcome.is_some() {
            writeln!(
                self.spec,
                "abbrev pub Commit_{id} : {} → Bool → Type 0\nCommit_{id} ({} _) w = w ≡ true",
                b.decision, b.success
            )
            .unwrap();
            for v in b.errors.values() {
                writeln!(self.spec, "Commit_{id} {v} w = w ≡ false").unwrap();
            }
            format!("(t ≡ result.next) × Commit_{id} result.decision w")
        } else {
            "(t ≡ s) × (w ≡ false)".into()
        };
        writeln!(self.spec,
            "abbrev pub Edge_{id} : {s} → Args_{id} → Effect → {s} → Bool → Type 0\nEdge_{id} s c NoCall t w = (ValidArgs_{id} c → ⊥) × (t ≡ s) × (w ≡ false)\nEdge_{id} s c (Ran_{id} a result) t w = ((a ≡ c) × ValidArgs_{id} a) × Rule_{id} {state}a result × {same}").unwrap();
        for other in self.others(op) {
            writeln!(self.spec, "Edge_{id} s c ({other}) t w = ⊥").unwrap();
        }
        self.spec.push('\n');
    }

    fn general_dispatch(&mut self) {
        let s = &self.state;
        let inv = &self.app.registry.invariant;
        let (extra, pass) = if self.trace {
            (", counters: &mut EntryCounts", ", counters")
        } else {
            ("", "")
        };
        writeln!(
            self.spec,
            "abbrev pub Step : {s} → Command → Transition → Type 0"
        )
        .unwrap();
        let header = format!(
            "#[total]\npub fn dispatch(s: {s}, cmd: Command{extra}) -> Transition\n    requires stock {{ specs.{inv} s }}\n    ensures step {{ specs.Step s cmd result }}\n    ensures valid {{ specs.{inv} result.after }}\n{{\n"
        );
        if self.trace {
            writeln!(self.adapters,"{}    let mut counts = empty_counts();\n    super::dispatch(s, cmd, &mut counts)\n}}\n",header.replace(extra,"")).unwrap();
        }
        self.rt.push_str(&header);
        self.rt.push_str("    match cmd {\n");
        for (op, b) in self.app.handlers() {
            let id = &op.operation_id;
            writeln!(
                self.spec,
                "Step s (Call_{id} c) o = Edge_{id} s c o.effect o.after o.commit"
            )
            .unwrap();
            writeln!(self.rt,"        Command::Call_{id}(a) => {{\n            if !proven_valid_{id}(&a) {{\n                return Transition {{ after: s, commit: false, effect: Effect::NoCall }};\n            }}").unwrap();
            let start = self.rt.len();
            let args = if op.access == Access::None {
                "&a"
            } else {
                "s, &a"
            };
            writeln!(self.rt, "            let o = {id}({args}{pass});").unwrap();
            let call = self.at(start);
            let (after, commit) = if b.outcome.is_some() {
                writeln!(self.rt,"            let commit = match &o.decision {{\n                {}::{}(_) => true,",b.decision,b.success).unwrap();
                for error in b.errors.values() {
                    writeln!(self.rt, "                {}::{error} => false,", b.decision).unwrap();
                }
                self.rt.push_str("            };\n");
                ("o.next", "commit")
            } else {
                ("s", "false")
            };
            writeln!(self.rt,"            Transition {{ after: {after}, commit: {commit}, effect: Effect::Ran_{id}(a, o) }}\n        }}").unwrap();
            self.bindings.get_mut(id).unwrap()["dispatch"] = json!({"call":call,"arguments":args,"after":after,"commit":commit,"edge":format!("Edge_{id}")});
        }
        self.rt.push_str("    }\n}\n\n");
        self.spec.push('\n');
    }
}
