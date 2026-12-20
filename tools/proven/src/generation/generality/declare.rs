use super::*;

pub(super) struct Definitions<'a> {
    project: &'a Project<'a>,
    names: Vec<&'a str>,
}

impl<'a> Definitions<'a> {
    pub(super) fn new(project: &'a Project<'a>) -> Self {
        let ir = project.ir();
        let mut names = ir
            .scalar
            .keys()
            .chain(ir.enums.keys())
            .chain(ir.model.keys())
            .map(String::as_str)
            .collect::<Vec<_>>();
        names.sort_unstable();
        Self { project, names }
    }

    fn named(&self, name: &str) -> String {
        if self.names.binary_search(&name).is_ok() {
            return format!("(G.named {} ty-{name})", bytes(name));
        }
        let atom = match name {
            "bool" => "boolean",
            "string" => "string256",
            other => other,
        };
        format!("(G.scalar G.{atom})")
    }

    fn shape(&self, term: &Shape) -> String {
        match term {
            Shape::Name(n) => self.named(n),
            Shape::Optional { optional } => format!("(G.optional {})", self.shape(optional)),
            Shape::List { list, max } => format!("(G.repeated {max} {})", self.shape(list)),
        }
    }

    fn object<'b>(
        &self,
        fields: impl DoubleEndedIterator<Item = (&'b String, &'b Shape)>,
    ) -> String {
        fields
            .rev()
            .fold("G.end-fields".to_string(), |tail, (name, value)| {
                format!("(G.field {} {} {tail})", bytes(name), self.shape(value))
            })
    }

    fn pattern(&self, o: &Operation) -> String {
        list(o.segments.iter().map(|s| match s {
            Segment::Literal(l) => format!("G.literal {}", bytes(l)),
            Segment::Parameter(k) => format!("G.parameter {} {}", bytes(k), self.shape(&o.path[k])),
        }))
    }

    fn parameters(
        &self,
        o: &'a Operation,
    ) -> impl DoubleEndedIterator<Item = (&'a String, &'a Shape)> {
        o.segments.iter().filter_map(|s| match s {
            Segment::Literal(_) => None,
            Segment::Parameter(n) => Some((n, &o.path[n])),
        })
    }

    fn signature(&self, o: &'a Operation) -> Checks<String> {
        let symbol = o
            .symbol
            .strip_prefix(&format!("{}::", self.project.catalogue.crate_name))
            .ok_or_else(|| bad("Unresolved G7 symbol namespace"))?;
        let mode = if o.technical {
            "technical"
        } else {
            match o.access {
                Access::None => "stateless",
                Access::Read => "reading",
                Access::Transition => "writing",
            }
        };
        Ok(format!(
            "record {{\n  symbol = {}; contract = {}; mode = G.{};\n  path-fields = {}; query = {};\n  body = {}; success = {}; errors = {};\n}}",
            bytes(symbol),
            bytes(o.contract.as_deref().unwrap_or_default()),
            mode,
            self.object(self.parameters(o)),
            self.object(o.query.iter()),
            o.body
                .as_deref()
                .map_or_else(|| "none".into(), |s| format!("some {}", self.named(s))),
            o.ok.as_deref()
                .map_or_else(|| "G.end-fields".into(), |s| self.named(s)),
            list(o.errors.iter().map(|(k, v)| format!("({}, {v})", bytes(k))))
        ))
    }

    fn refs<'b>(&'b self, term: &'b Shape) -> Option<&'b str> {
        match term {
            Shape::Name(n) => self.names.binary_search(&n.as_str()).is_ok().then_some(n),
            Shape::Optional { optional } => self.refs(optional),
            Shape::List { list, .. } => self.refs(list),
        }
    }

    fn known<'b>(&self, names: impl IntoIterator<Item = &'b str>) -> Checks<String> {
        let indices = names
            .into_iter()
            .map(|s| {
                self.names
                    .binary_search(&s)
                    .map(|pos| format!("({pos}, refl)"))
                    .map_err(|_| bad(format!("Unresolved G7 definition {s}")))
            })
            .collect::<Checks<Vec<_>>>()?;
        Ok(each(indices))
    }

    pub(super) fn order(&self) -> Checks<Vec<&'a str>> {
        let ir = self.project.ir();
        let mut order = Vec::new();
        let mut remaining = self.names.clone();
        while !remaining.is_empty() {
            let Some(pos) = remaining.iter().position(|name| {
                ir.model.get(*name).is_none_or(|fields| {
                    fields
                        .values()
                        .filter_map(|x| self.refs(x))
                        .all(|r| !remaining.contains(&r))
                })
            }) else {
                return Err(bad("Recursive G7 definitions cannot have finite shapes"));
            };
            order.push(remaining.remove(pos));
        }
        Ok(order)
    }

    fn declare(&self, out: &mut String) -> Checks<()> {
        let ir = self.project.ir();
        for name in self.order()? {
            let shape = if let Some(s) = ir.scalar.get(name) {
                format!("G.scalar (G.bounded32 {} {})", s.min, s.max)
            } else if let Some(options) = ir.enums.get(name) {
                format!(
                    "G.scalar (G.enumeration {})",
                    list(options.iter().map(|s| bytes(s)))
                )
            } else {
                self.object(ir.model[name].iter())
            };
            writeln!(out, "abbrev pub ty-{name} : G.Shape\nty-{name} = {shape}\n").unwrap();
        }
        Ok(())
    }

    fn table(&self, out: &mut String) -> Checks<()> {
        let ir = self.project.ir();
        let operator = &self.project.catalogue;
        let mode = match ir.profile {
            Profile::FlatV1 => "flat-v1",
            Profile::GeneralV1 => "general-v1",
        };
        let types = list(self.names.iter().map(|n| format!("({}, ty-{n})", bytes(n))));
        let contracts = list(operator.contracts.keys().map(|n| bytes(n)));
        let reserved = list(operator.reserved.iter().map(|n| bytes(n)));
        writeln!(out, "abbrev pub catalogue : G.Catalogue Key\ncatalogue = record {{\n  route = declaration; exports = signature; profile = G.{mode};\n  types = {types};\n  contracts = {contracts}; reserved = {reserved};\n}}\n").unwrap();
        let schemas = self
            .names
            .iter()
            .map(|n| {
                let fields = ir.model.get(*n).into_iter().flat_map(Fields::values);
                let known = self.known(fields.filter_map(|s| self.refs(s)))?;
                Ok(format!("(refl, {known})"))
            })
            .collect::<Checks<Vec<_>>>()?;
        writeln!(out,"pub globals : G.Globals catalogue\nglobals = record {{ symbols = refl; schemas = {} }}\n",each(schemas)).unwrap();
        writeln!(out, "pub resolved : (k : Key) → G.Resolved catalogue k").unwrap();
        for row in &ir.operations {
            let known = self.known(
                self.parameters(row)
                    .map(|(_, x)| x)
                    .chain(row.query.values())
                    .filter_map(|s| self.refs(s))
                    .chain(row.body.as_deref())
                    .chain(row.ok.as_deref()),
            )?;
            let clause = if let Some(c) = &row.contract {
                let index = operator
                    .contracts
                    .keys()
                    .position(|k| k == c)
                    .ok_or_else(|| bad(format!("Unknown contract {c}")))?;
                format!("({index}, refl)")
            } else {
                "tt".into()
            };
            writeln!(out,"resolved key_{} = record {{\n  grammar = refl; parameters = refl; symbol = refl; reference = refl;\n  known-types = {known}; clause = {clause};\n}}",row.operation_id).unwrap();
        }
        Ok(())
    }
}

fn separate(a: &[Segment], b: &[Segment]) -> Checks<String> {
    let Some((x, xs)) = a.split_first() else {
        return if b.is_empty() {
            Err(bad("Overlapping G7 templates"))
        } else {
            Ok("tt".into())
        };
    };
    let Some((y, ys)) = b.split_first() else {
        return Ok("tt".into());
    };
    match (x, y) {
        (Segment::Literal(u), Segment::Literal(v)) if u != v => {
            Ok(format!("inl (G.unequal {} {} refl)", bytes(u), bytes(v)))
        }
        (Segment::Literal(_), Segment::Literal(_)) => Ok(format!("inr ({})", separate(xs, ys)?)),
        _ => separate(xs, ys),
    }
}

fn compatible(
    out: &mut String,
    a: &Operation,
    b: &Operation,
    i: usize,
    j: usize,
) -> Checks<String> {
    let methods = if a.segments == b.segments && a.path == b.path && a.method != b.method {
        format!("inr (G.unequal G.{} G.{} refl, refl)", a.method, b.method)
    } else {
        format!("inl ({})", separate(&a.segments, &b.segments)?)
    };
    let name = format!("compatible-{i}-{j}");
    writeln!(out,"\npub {name} : G.Compatible catalogue key_{} key_{}\n{name} = record {{\n  fresh = G.unequal (G.normalize {}) (G.normalize {}) refl;\n  methods = {methods};\n}}",a.operation_id,b.operation_id, bytes(&a.operation_id),bytes(&b.operation_id)).unwrap();
    Ok(name)
}

pub(super) fn emit(project: &Project) -> Checks<String> {
    let name = &project.catalogue.crate_name;
    let mut out = format!(
        "-- G7 declaration and independent dispatch plan\nfrom std.List use List, [], ◌∷◌\nfrom std.Logic use inl, inr\nfrom std.Option use Option, some, none\nfrom std.Path use refl, ◌≡◌\nfrom std.Bool use Bool, cond, false, true, ◌&&◌, ◌||◌\nuse Rattle.{name}.specs.Generality as G\n\n"
    );
    let def = Definitions::new(project);
    def.declare(&mut out)?;
    let ops = &project.ir().operations;
    let ids = || ops.iter().map(|o| o.operation_id.as_str());
    writeln!(out, "pub data Key : Type 0 where").unwrap();
    for id in ids() {
        writeln!(out, "  key_{id} : Key").unwrap();
    }
    writeln!(out, "\nabbrev pub signature : Key → G.Signature").unwrap();
    for row in ops {
        writeln!(
            out,
            "signature key_{} = {}",
            row.operation_id,
            def.signature(row)?
        )
        .unwrap();
    }
    writeln!(out, "\nabbrev pub declaration : Key → G.Declaration").unwrap();
    for row in ops {
        writeln!(out,"declaration key_{} = record {{\n  operation = {}; method = G.{}; pattern = {};\n  signature = {};\n}}", row.operation_id, bytes(&row.operation_id),row.method,def.pattern(row),def.signature(row)?).unwrap();
    }
    writeln!(out).unwrap();
    def.table(&mut out)?;
    let mut legal = "globals".to_string();
    for (i, row) in ops.iter().enumerate().rev() {
        let proofs = (i + 1..ops.len())
            .map(|j| compatible(&mut out, row, &ops[j], i, j))
            .collect::<Checks<Vec<_>>>()?;
        legal = format!(
            "(resolved key_{}, {}, {legal})",
            row.operation_id,
            each(proofs)
        )
    }
    writeln!(out,"\nabbrev pub keys : List Key\nkeys = {}\n\npub legal : G.WellFormed catalogue keys\nlegal = {legal}\n",list(ids().map(|s|format!("key_{s}")))).unwrap();
    for row in ops {
        let id = &row.operation_id;
        writeln!(out,"abbrev pub entry_{id} : G.Binding Key\nentry_{id} = record {{\n  target = key_{id}; id = {}; verb = G.{}; template = {}; call = signature key_{id};\n}}\n\npub bound_{id} : G.Binds catalogue key_{id} entry_{id}\nbound_{id} = record {{ index = refl; name = refl; method = refl; path = refl; signature = refl }}\n",bytes(id),row.method,def.pattern(row)).unwrap();
    }
    writeln!(out,"abbrev pub plan : List (G.Binding Key)\nplan = {}\n\npub aligned : G.Aligned catalogue keys plan\naligned = {}",list(ids().map(|id|format!("entry_{id}"))),each(ids().map(|id|format!("bound_{id}")))).unwrap();
    out.push('\n');
    out.push_str(include_str!("selector.antt"));
    Ok(out)
}
