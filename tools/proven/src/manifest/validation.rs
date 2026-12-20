use super::{source::Input, *};
use serde_json::{Map, Value};

type Table = Map<String, Value>;

fn key(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.into()
    } else {
        format!("{parent}.{name}")
    }
}

impl Input {
    fn closed(&mut self, keys: &Table, parent: &str, allowed: &[&str]) {
        for k in keys.keys() {
            if !allowed.contains(&k.as_str()) {
                self.error(&key(parent, k), "DECL_UNKNOWN", format!("Unknown key {k}"));
            }
        }
    }

    fn table<'a>(
        &mut self,
        row: &'a Table,
        k: &str,
        parent: &str,
        required: bool,
    ) -> Option<&'a Table> {
        let obj = row.get(k).and_then(Value::as_object);
        if obj.is_none() && (required || row.contains_key(k)) {
            self.error(
                &key(parent, k),
                "DECL_TABLE",
                format!("Expected a table for {k}"),
            );
        }
        obj
    }

    fn text(&mut self, row: &Table, k: &str, parent: &str, required: bool) -> Option<String> {
        let s = row
            .get(k)
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty() && !s.chars().any(char::is_control));
        if s.is_none() && (required || row.contains_key(k)) {
            self.error(
                &key(parent, k),
                "DECL_TEXT",
                format!("Expected a nonempty string for {k}"),
            );
        }
        s.map(String::from)
    }

    fn number(&mut self, row: &Table, k: &str, parent: &str, limit: u32) -> Option<u32> {
        let n = row
            .get(k)
            .and_then(Value::as_u64)
            .filter(|x| *x <= limit as u64);
        if n.is_none() {
            self.error(
                &key(parent, k),
                "DECL_BOUND",
                format!("{k} must be an integer from 0 to {limit}"),
            );
        }
        n.map(|num| num as u32)
    }

    fn name(&mut self, id: &str, parent: &str, names: &mut BTreeMap<String, String>) {
        let location = key(parent, id);
        if !identifier(id) {
            self.error(
                &location,
                "DECL_IDENTIFIER",
                format!("Invalid or reserved identifier {id:?}"),
            );
        }
        if let Some(other) = names.insert(normalized(id), location.clone()) {
            let message = format!("{location} and {other} collide after normalization");
            self.error(&location, "DECL_COLLISION", &message);
            if self.sources.contains_key(&other) {
                self.error(&other, "DECL_COLLISION", message)
            }
        }
    }

    fn shape(&mut self, field: &str, v: &Value, profile: Profile, can_omit: bool) -> Option<Shape> {
        if let Some(s) = v.as_str() {
            return Some(Shape::Name(s.into()));
        }
        if profile == Profile::GeneralV1
            && let Some(map) = v.as_object()
        {
            if let Some(sub) = map.get("optional")
                && can_omit
            {
                self.closed(map, field, &["optional"]);
                return self
                    .shape(&key(field, "optional"), sub, profile, false)
                    .map(|s| Shape::Optional {
                        optional: Box::new(s),
                    });
            }
            if let Some(sub) = map.get("list") {
                self.closed(map, field, &["list", "max"]);
                let max = self.number(map, "max", field, 64)?;
                return self
                    .shape(&key(field, "list"), sub, profile, false)
                    .map(|s| Shape::List {
                        list: Box::new(s),
                        max: max as u8,
                    });
            }
        }
        self.error(
            field,
            "DECL_SHAPE",
            "Expected a permitted named type or field descriptor",
        );
        None
    }

    fn fields(&mut self, object: &Table, parent: &str, profile: Profile) -> Fields {
        let mut names = BTreeMap::new();
        let mut fields = Fields::new();
        for (f, v) in object {
            self.name(f, parent, &mut names);
            if let Some(shape) = self.shape(&key(parent, f), v, profile, true) {
                fields.insert(f.clone(), shape);
            }
        }
        fields
    }

    fn schemas(&mut self, root: &Table, ir: &mut Ir) {
        let mut names = if ir.profile == Profile::FlatV1 {
            vec!["bool", "u32"]
        } else {
            vec!["bool", "string", "u32", "i32", "u64", "i64"]
        }
        .into_iter()
        .map(|s| (normalized(s), s.to_string()))
        .collect();
        if let Some(definitions) = self.table(root, "scalar", "", false) {
            for id in definitions.keys() {
                self.name(id, "scalar", &mut names);
                let p = key("scalar", id);
                let Some(row) = self.table(definitions, id, "scalar", true) else {
                    continue;
                };
                self.closed(row, &p, &["base", "min", "max"]);
                let base = self.text(row, "base", &p, true);
                if base.as_deref() != Some("u32") {
                    self.error(
                        &key(&p, "base"),
                        "DECL_BASE",
                        "Only u32 admits named bounded subranges",
                    );
                }
                let min = self.number(row, "min", &p, u32::MAX);
                let max = self.number(row, "max", &p, u32::MAX);
                if let (Some(base), Some(min), Some(max)) = (base, min, max) {
                    if min > max {
                        self.error(
                            &p,
                            "DECL_EMPTY_RANGE",
                            "The lower bound exceeds the upper bound",
                        )
                    }
                    ir.scalar.insert(id.clone(), Scalar { base, min, max });
                }
            }
        }
        if let Some(definitions) = self.table(root, "enum", "", false) {
            if ir.profile != Profile::GeneralV1 {
                self.error("enum", "DECL_PROFILE", "This wire profile has no enums")
            }
            for (id, v) in definitions {
                self.name(id, "enum", &mut names);
                let items = v
                    .as_array()
                    .map(|xs| {
                        xs.iter()
                            .map(|s| s.as_str().map(String::from))
                            .collect::<Option<Vec<_>>>()
                            .unwrap_or_default()
                    })
                    .unwrap_or_default();
                if items.is_empty()
                    || items.iter().any(|s| s.len() > 256)
                    || items.iter().collect::<BTreeSet<_>>().len() != items.len()
                {
                    self.error(&key("enum",id),"DECL_ENUM","Use distinct enum strings up to 256 decoded UTF-8 bytes and supply at least one");
                }
                ir.enums.insert(id.clone(), items);
            }
        }
        if let Some(definitions) = self.table(root, "model", "", false) {
            for id in definitions.keys() {
                self.name(id, "model", &mut names);
                if let Some(row) = self.table(definitions, id, "model", true) {
                    ir.model
                        .insert(id.clone(), self.fields(row, &key("model", id), ir.profile));
                }
            }
        }
        if let Some(s) = &ir.state
            && (!identifier(s) || names.contains_key(&normalized(s)))
        {
            self.error(
                "state",
                "DECL_STATE",
                "State must be a distinct application type",
            )
        }
        for (id, fields) in &ir.model {
            for (name, shape) in fields {
                let field = format!("model.{id}.{name}");
                if let Err((code, why)) = ir.shape_check(shape, 1, false) {
                    self.error(&field, code, why);
                }
            }
        }
    }

    fn segments(&mut self, where_: &str, template: &str) -> Vec<Segment> {
        if template == "/" {
            return vec![];
        }
        let mut segments = vec![];
        let mut captures = BTreeSet::new();
        if let Some(path) = template.strip_prefix('/') {
            for part in path.split('/') {
                if let Some(id) = part.strip_prefix('{').and_then(|s| s.strip_suffix('}'))
                    && identifier(id)
                {
                    if !captures.insert(normalized(id)) {
                        self.error(
                            where_,
                            "DECL_CAPTURE",
                            "Repeated or colliding path parameter",
                        );
                    }
                    segments.push(Segment::Parameter(id.into()));
                } else if !part.is_empty()
                    && part
                        .bytes()
                        .all(|c| c.is_ascii_graphic() && !b"/?#%{}".contains(&c))
                {
                    segments.push(Segment::Literal(part.into()));
                } else {
                    self.error(
                        where_,
                        "DECL_SEGMENT",
                        format!("Invalid path segment {part:?}"),
                    );
                }
            }
        } else {
            self.error(
                where_,
                "DECL_PATH",
                "Expected an absolute origin-form path template",
            )
        }
        segments
    }

    fn route(&mut self, root: &Table, id: &str, catalog: &Catalogue, ir: &Ir) -> Option<Operation> {
        let p = key("route", id);
        let row = self.table(root, id, "route", true)?;
        self.closed(
            row,
            &p,
            &[
                "get", "post", "path", "query", "body", "ok", "errors", "access", "contract",
            ],
        );
        let verb = match (row.contains_key("get"), row.contains_key("post")) {
            (true, false) => "get",
            (false, true) => "post",
            (g, _) => {
                let location = if g {
                    key(&p, "get")
                } else {
                    row.keys()
                        .find(|k| {
                            !matches!(
                                k.as_str(),
                                "path" | "query" | "body" | "ok" | "errors" | "access" | "contract"
                            )
                        })
                        .map_or_else(|| p.clone(), |k| key(&p, k))
                };
                self.error(
                    &location,
                    "DECL_METHOD",
                    "Declare exactly one get or post key",
                );
                if g {
                    self.error(&key(&p, "post"), "DECL_METHOD", "Redundant method")
                }
                return None;
            }
        };
        let endpoint = key(&p, verb);
        let template = self.text(row, verb, &p, true)?;
        let segments = self.segments(&endpoint, &template);
        let mut parameters = |part: &str| {
            let loc = key(&p, part);
            let fields = self
                .table(row, part, &p, false)
                .map(|t| self.fields(t, &loc, ir.profile))
                .unwrap_or_default();
            for (name, t) in &fields {
                let location = key(&loc, name);
                if let Err((code, why)) = ir.shape_check(t, 1, true) {
                    self.error(&location, code, why);
                }
                if !matches!(t.required(),Shape::Name(n) if !ir.model.contains_key(n))
                    || (part == "path" && t.optional())
                {
                    self.error(&location,"DECL_PARAMETER","Path and query parameters require scalar types. Only query fields may be optional.");
                }
            }
            fields
        };
        let path = parameters("path");
        let query = parameters("query");
        let names = segments
            .iter()
            .filter_map(|s| {
                if let Segment::Parameter(id) = s {
                    Some(id)
                } else {
                    None
                }
            })
            .collect::<BTreeSet<_>>();
        if names != path.keys().collect() {
            self.error(
                &endpoint,
                "DECL_PATH_FIELDS",
                "The path and declared parameters differ",
            );
            if row.contains_key("path") {
                self.error(
                    &key(&p, "path"),
                    "DECL_PATH_FIELDS",
                    "Supply one type for each distinct path parameter",
                )
            }
        }
        let body = self.text(row, "body", &p, false);
        let mut occupied = BTreeSet::new();
        if body.is_some() {
            occupied.insert(String::from("r"));
        }
        if row.get("access").and_then(|v| v.as_str()) != Some("none") {
            occupied.insert(String::from("s"));
        }
        for (source, names) in [("path", &path), ("query", &query)] {
            for parameter in names.keys() {
                if !occupied.insert(normalized(parameter)) {
                    self.error(&key(&key(&p,source),parameter),"DECL_ARGUMENT","Use distinct parameter names across inputs and generated state and body arguments");
                }
            }
        }
        if let Some(b) = &body {
            let at = key(&p, "body");
            if verb != "post" {
                self.error(&at, "DECL_BODY", "Only POST can have a request body")
            }
            if let Some(model) = ir.model.get(b) {
                for (field, shape) in model {
                    if let Err((code, why)) = ir.shape_check(shape, 1, true) {
                        self.error(&format!("model.{b}.{field}"), code, why)
                    }
                }
            } else {
                self.error(&at, "DECL_MODEL", format!("Unknown body model {b}"))
            }
        }
        let ok = self.text(row, "ok", &p, true);
        if let Some(s) = &ok
            && !ir.model.contains_key(s)
        {
            self.error(
                &key(&p, "ok"),
                "DECL_MODEL",
                format!("Unknown success model {s}"),
            );
        }
        let access = match self.text(row, "access", &p, true).as_deref() {
            Some("read") => Access::Read,
            Some("transition") => Access::Transition,
            Some("none") => Access::None,
            _ => {
                self.error(
                    &key(&p, "access"),
                    "DECL_ACCESS",
                    "Choose none, read or transition",
                );
                Access::None
            }
        };
        if access != Access::None && ir.state.is_none() {
            self.error(
                &key(&p, "access"),
                "DECL_STATE",
                "A stateful operation needs a declared state",
            );
        }
        if access == Access::Transition && verb != "post" {
            self.error(
                &key(&p, "access"),
                "DECL_EFFECT",
                "Only POST can propose a new state",
            );
        }
        let contract = self.text(row, "contract", &p, access != Access::None);
        if let Some(name) = &contract
            && (!identifier(name) || catalog.contracts.get(name) != Some(&access))
        {
            self.error(
                &key(&p, "contract"),
                "DECL_CONTRACT",
                "Unknown contract or incompatible access mode",
            );
        }
        let mut errors = BTreeMap::new();
        if let Some(domain) = self.table(row, "errors", &p, false) {
            let mut used = BTreeMap::new();
            for (name, value) in domain {
                self.name(name, &key(&p, "errors"), &mut used);
                match value.as_u64().filter(|n| (400..=599).contains(n)) {
                    Some(status) => {
                        errors.insert(name.clone(), status as u16);
                    }
                    None => self.error(
                        &format!("{p}.errors.{name}"),
                        "DECL_STATUS",
                        "Use a domain error status in 400 to 599",
                    ),
                }
            }
        }
        let responses = responses(verb, ok.as_deref(), &errors);
        let mut claims = catalog.properties.get(id).cloned().unwrap_or_default();
        claims.sort();
        Some(Operation {
            operation_id: id.into(),
            method: verb.to_ascii_uppercase(),
            template,
            segments,
            path,
            query,
            body,
            ok,
            errors,
            responses,
            access,
            contract,
            symbol: format!("{}::{id}", catalog.crate_name),
            claims,
            technical: false,
        })
    }

    fn operations(&mut self, root: &Table, catalog: &Catalogue, ir: &mut Ir) {
        let mut names = catalog
            .reserved
            .iter()
            .map(|s| (normalized(s), format!("reserved.{s}")))
            .collect::<BTreeMap<_, _>>();
        names.insert("openapi".into(), "openapi".into());
        if let Some(routes) = self.table(root, "route", "", false) {
            for id in routes.keys() {
                self.name(id, "route", &mut names);
                if let Some(op) = self.route(routes, id, catalog, ir) {
                    ir.operations.push(op)
                }
            }
        }
        if let Some(template) = self.text(root, "openapi", "", true) {
            let segments = self.segments("openapi", &template);
            if segments.iter().any(|s| matches!(s, Segment::Parameter(_))) {
                self.error(
                    "openapi",
                    "DECL_SCHEMA_PATH",
                    "The schema endpoint requires a fixed path",
                );
            }
            ir.operations.push(Operation {
                operation_id: "openapi".into(),
                method: "GET".into(),
                template,
                segments,
                path: Fields::new(),
                query: Fields::new(),
                body: None,
                ok: None,
                errors: BTreeMap::new(),
                responses: responses("get", None, &BTreeMap::new()),
                access: Access::None,
                contract: None,
                symbol: format!("{}::openapi", catalog.crate_name),
                claims: Vec::new(),
                technical: true,
            });
        }
        ir.operations
            .sort_by(|x, y| x.operation_id.cmp(&y.operation_id));
        for (i, x) in ir.operations.iter().enumerate() {
            for y in &ir.operations[..i] {
                if overlap(x, y)
                    && (x.method == y.method || x.segments != y.segments || x.path != y.path)
                {
                    for op in [x, y] {
                        let loc = if op.technical {
                            "openapi".to_string()
                        } else {
                            format!(
                                "route.{}.{}",
                                op.operation_id,
                                op.method.to_ascii_lowercase()
                            )
                        };
                        self.error(
                            &loc,
                            "DECL_OVERLAP",
                            format!(
                                "Ambiguous routing between {} and {}",
                                x.operation_id, y.operation_id
                            ),
                        );
                    }
                }
            }
        }
    }
}

fn overlap(x: &Operation, y: &Operation) -> bool {
    x.segments.len()==y.segments.len() && x.segments.iter().zip(&y.segments).all(|(a,b)|{
        !matches!((a,b),(Segment::Literal(left),Segment::Literal(right)) if left!=right)
    })
}

pub fn responses(
    method: &str,
    model: Option<&str>,
    errors: &BTreeMap<String, u16>,
) -> BTreeMap<u16, Vec<String>> {
    let mut r = BTreeMap::from([
        (200, vec![model.unwrap_or("document").into()]),
        (400, vec!["bad_request".into()]),
        (422, vec!["invalid_input".into()]),
        (431, vec!["headers_too_large".into()]),
    ]);
    if method == "post" {
        r.get_mut(&400).unwrap().push("invalid_json_profile".into());
        for (status, code) in [
            (411, "length_required"),
            (413, "body_too_large"),
            (415, "unsupported_media_type"),
        ] {
            r.insert(status, vec![code.into()]);
        }
    }
    for (name, code) in errors {
        r.entry(*code).or_default().push(name.clone());
    }
    for variants in r.values_mut() {
        variants.sort();
        variants.dedup();
    }
    r
}

impl Ir {
    fn shape_check(&self, t: &Shape, depth: u8, input: bool) -> Result<(), (&'static str, String)> {
        if depth > 8 {
            return Err((
                "DECL_DEPTH",
                "Cyclic schema or more than 8 nested containers".into(),
            ));
        }
        let general = self.profile == Profile::GeneralV1;
        match t {
            Shape::List { list, .. } => self.shape_check(list, depth + 1, input),
            Shape::Optional { optional } => self.shape_check(optional, depth, input),
            Shape::Name(s)
                if self.scalar.contains_key(s)
                    || s == "u32"
                    || s == "bool" && (general || !input) =>
            {
                Ok(())
            }
            Shape::Name(s)
                if general
                    && (self.enums.contains_key(s)
                        || matches!(s.as_str(), "string" | "u64" | "i32" | "i64")) =>
            {
                Ok(())
            }
            Shape::Name(s) if general && self.model.contains_key(s) => {
                if depth >= 8 {
                    return Err((
                        "DECL_DEPTH",
                        "Cyclic schema or more than 8 nested containers".into(),
                    ));
                }
                for shape in self.model[s].values() {
                    self.shape_check(shape, depth + 1, input)?
                }
                Ok(())
            }
            Shape::Name(s) => Err((
                "DECL_REFERENCE",
                format!("Unknown or disallowed type {s} at this position"),
            )),
        }
    }
}

pub(super) fn parse(mut src: Input, catalog: &Catalogue) -> Result<Declaration, Vec<Diagnostic>> {
    let root = std::mem::take(&mut src.values);
    src.closed(
        &root,
        "",
        &[
            "format", "title", "version", "wire", "state", "openapi", "scalar", "enum", "model",
            "route",
        ],
    );
    let format = match catalog.profile {
        Profile::FlatV1 => 1,
        Profile::GeneralV1 => 2,
    };
    let wire = src.text(&root, "wire", "", true).unwrap_or_default();
    if root.get("format").and_then(Value::as_u64) != Some(format as u64) || catalog.format != format
    {
        src.error(
            "format",
            "DECL_FORMAT",
            "Unsupported format for the selected wire profile",
        );
    }
    if wire != catalog.wire || catalog.profile == Profile::GeneralV1 && wire != "general-v1" {
        src.error(
            "wire",
            "DECL_PROFILE",
            "Unsupported or unreviewed wire profile",
        );
    }
    if !identifier(&catalog.crate_name)
        || ["core", "std", "runtime"].contains(&catalog.crate_name.as_str())
    {
        src.errors.push(Diagnostic::policy(
            "CATALOGUE_CRATE",
            "Invalid project crate name",
        ));
    }
    let mut names = BTreeSet::new();
    for contract in catalog.contracts.keys() {
        if !identifier(contract) || !names.insert(normalized(contract)) {
            src.errors.push(Diagnostic::policy(
                "CATALOGUE_CONTRACT",
                "Invalid or colliding contract name",
            ));
        }
    }
    let mut ir = Ir {
        format,
        wire,
        profile: catalog.profile,
        title: src.text(&root, "title", "", true).unwrap_or_default(),
        version: src.text(&root, "version", "", true).unwrap_or_default(),
        state: src.text(&root, "state", "", false),
        model: BTreeMap::new(),
        scalar: BTreeMap::new(),
        enums: BTreeMap::new(),
        operations: Vec::new(),
    };
    src.schemas(&root, &mut ir);
    src.operations(&root, catalog, &mut ir);
    if src.errors.is_empty() {
        Ok(Declaration {
            ir,
            sources: src.sources,
        })
    } else {
        Err(src.errors)
    }
}
