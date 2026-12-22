//! Projection of an independently controlled review and a measured
//! snapshot. The dependency identity conservatively includes all protected
//! application definitions and imports, including files used indirectly.
use super::*;
use action::binding::{self, Route};
use ck::{Access, Digest, Label, Node, Role, World};

const NETWORKED: &str = "This machine has other network interfaces than loopback, which the policy of an installed SDK accepts. Every program that Proven starts listens only on 127.0.0.1.";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Claim {
    pub operation_id: String,
    pub property_id: String,
    pub symbol: String,
    pub clause: String,
    pub scope: String,
    pub source: String,
    pub anchor: String,
    pub explanation: String,
    pub proof: String,
    pub assumptions: Vec<String>,
    pub tests: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Assumption {
    pub id: String,
    pub owner: String,
    pub scope: String,
    pub rationale: String,
    pub control: String,
    pub revision: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Catalogue {
    pub properties: Vec<Claim>,
    pub assumptions: Vec<Assumption>,
    pub limitations: Vec<String>,
}

pub fn label(name: impl Into<String>) -> Checks<Label> {
    Label::new(name).map_err(tool)
}
pub fn hash<T: Serialize + ?Sized>(v: &T) -> Checks<Digest> {
    Ok(Digest::of(&serde_json::to_vec(v).map_err(tool)?))
}
pub fn pin(s: impl Into<String>) -> Checks<Digest> {
    Digest::parse(s).map_err(tool)
}
pub fn user_path(path: &str) -> Checks<Access> {
    relative(path)?;
    match path.split('/').collect::<Vec<_>>().as_slice() {
        ["bodies", name] if name.ends_with(".rt") => Ok(Access::Body),
        ["proofs", name] if name.ends_with(".antt") && !name.eq_ignore_ascii_case("Impls.antt") => {
            Ok(Access::Proof)
        }
        ["tests", "additional", name] if name.ends_with(".rt") => Ok(Access::Test),
        _ => Err(deny(
            "PROTECTED_PATH",
            format!("Protected input {path} is outside the editable scope"),
        )),
    }
}

impl Claim {
    pub fn key(&self) -> String {
        format!("property/{}/{}", self.operation_id, self.property_id)
    }

    pub fn formula(&self, ctx: &Context) -> Checks<interface::Contract> {
        let content = String::from_utf8(read(&ctx.plan.bundle, &self.source)?).map_err(tool)?;
        let mut matches = content.match_indices(&self.anchor);
        let location = matches.next().map(|(index, _)| index).ok_or_else(|| {
            deny(
                "CLAUSE_SOURCE",
                format!("Missing {} in {}", self.anchor, self.source),
            )
        })?;
        require(
            matches.next().is_none() && !self.anchor.is_empty(),
            "AMBIGUOUS_CLAUSE",
            self.key(),
        )?;
        let def_end = content[location..]
            .find("\n\n")
            .map_or(content.len(), |i| location + i);
        let formula = content[location..def_end].trim_end().to_owned();
        let authority = snapshot(&ctx.baseline, &[])?;
        let deps = authority
            .keys()
            .filter(|n| !ctx.rules.writable.contains(*n))
            .map(|n| format!("{}/{}", ctx.rules.baseline, n))
            .chain([
                ctx.rules.claims.clone(),
                "framework/specs/Generality.antt".to_owned(),
            ])
            .collect::<Vec<_>>();
        require(
            deps.iter().all(|d| ctx.plan.bundle_files.contains_key(d)),
            "MISSING_DEPENDENCY",
            self.key(),
        )?;
        Ok(interface::Contract {
            operation_id: self.operation_id.clone(),
            property_id: self.property_id.clone(),
            signature: format!("{} · {}", self.symbol, self.clause),
            sha256: digest(formula.as_bytes()),
            formula,
            dependencies: deps,
            assumptions: self.assumptions.clone(),
            source_span: Some(proven::diagnostic::Span::from_bytes(
                &self.source,
                &content,
                location..def_end,
            )),
        })
    }
}

impl Context {
    pub fn routes(&self, root: &Path) -> Checks<Vec<Route>> {
        binding::routes(
            &read(root, "api.toml")?,
            &read(root, "policy/catalogue.json")?,
            &read(root, "policy/bindings.json")?,
        )
        .map_err(|e| deny("ROUTE_BINDING", e.to_string()))
    }

    pub fn catalogue(&self) -> Checks<Catalogue> {
        let mut registry: Catalogue = data(&self.plan.bundle, &self.rules.claims)?;
        for assumption in &mut registry.assumptions {
            if assumption.revision == "@controller" {
                assumption.revision = self.plan.revision.clone();
            }
            if assumption.revision == "@guest" {
                assumption.revision = self.plan.image.clone();
            }
        }
        if self.networked {
            registry.limitations.push(NETWORKED.into());
        }
        let routes = self.routes(&self.baseline)?;
        let claims: BTreeSet<_> = routes
            .iter()
            .flat_map(|r| r.claims.iter().map(|p| (&r.operation_id, p)))
            .collect();
        let mut unique = BTreeSet::new();
        let ids = registry
            .assumptions
            .iter()
            .map(|a| &a.id)
            .collect::<BTreeSet<_>>();
        require(
            !ids.is_empty() && ids.len() == registry.assumptions.len(),
            "ASSUMPTIONS",
            "Missing or duplicate assumptions",
        )?;
        for c in &registry.properties {
            let pair = (&c.operation_id, &c.property_id);
            require(
                claims.contains(&pair)
                    && unique.insert(pair)
                    && !c.scope.is_empty()
                    && !c.explanation.is_empty()
                    && !c.proof.is_empty()
                    && !c.tests.is_empty()
                    && !c.assumptions.is_empty()
                    && c.assumptions.iter().all(|a| ids.contains(a)),
                "CLAIM_COVERAGE",
                format!("Invalid claim {}", c.key()),
            )?;
            c.formula(self)?;
        }
        require(
            claims == unique,
            "CLAIM_COVERAGE",
            "A required property is missing",
        )?;
        Ok(registry)
    }

    pub fn validate_review(&self) -> Checks<()> {
        let mut errors = Vec::new();
        for path in &self.rules.writable {
            if let Err(mut e) = user_path(path) {
                errors.append(&mut e);
            }
        }
        let names = self
            .checked
            .keys()
            .chain(self.plan.reviewed.keys())
            .chain(self.sources.keys())
            .collect::<BTreeSet<_>>();
        for path in names {
            let original = self.checked.get(path);
            let accepted = self.plan.reviewed.get(path);
            let actual = self.sources.get(path);
            let mut reason = None;
            if original != accepted && (!self.rules.writable.contains(path) || accepted.is_none()) {
                reason = Some("The external execution grant cannot alter the protected baseline");
            }
            if actual != accepted {
                reason = Some("Input was not part of the reviewed snapshot");
            }
            if let Some(message) = reason {
                let mut d = Diagnostic::policy("REVIEW_DRIFT", format!("{message}: {path}"));
                if self.unreviewed() {
                    d.suggested_action = "Run proven dev to see this source as an unverified preview. A proof needs a review of the project, or the reviewed files as they were.".into();
                }
                d.facts.extend([
                    format!("baseline {}", original.map_or("<absent>", String::as_str)),
                    format!("authorized {}", accepted.map_or("<absent>", String::as_str)),
                    format!("observed {}", actual.map_or("<absent>", String::as_str)),
                ]);
                if let Some(from) = original
                    .and_then(|hash| self.sources.iter().find(|(k, v)| *k != path && *v == hash))
                {
                    d.facts.push(format!("identical content at {}", from.0));
                }
                d.protected_dependencies.push(path.clone());
                d.permitted_edits
                    .extend(self.rules.writable.iter().cloned());
                errors.push(d);
            }
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        self.catalogue()?;
        Ok(())
    }

    pub fn world(&self, root: &Path, source: &Map) -> Checks<World> {
        let rules = &self.rules;
        let mut classes = BTreeMap::new();
        classes.insert(label("service")?, Some(Access::Execute));
        classes.insert(label("authority")?, Some(Access::Read));
        classes.insert(label("evidence")?, Some(Access::Execute));
        classes.insert(label("artifacts")?, Some(Access::Execute));
        let mut protected = Map::new();
        for (path, digest) in source {
            let mode = if rules.writable.contains(path) {
                user_path(path)?
            } else {
                protected.insert(path.clone(), digest.clone());
                Access::Read
            };
            classes.insert(label(format!("source/{path}"))?, Some(mode));
        }
        let dependencies = hash(&(&protected, &self.plan.bundle_files, &self.rules.parents))?;
        let routes = self.routes(root)?;
        let edges = hash(&(&routes, &dependencies))?;
        let trust = ck::Trust {
            project: label(&rules.project)?,
            profile: label(&rules.profile)?,
            policy: hash(&(&rules, &self.plan.bundle_files))?,
            specification: dependencies.clone(),
            permissions: hash(&(&classes, &self.plan.mcp))?,
            roots: hash(&(
                &self.plan.cli_sha256,
                &self.sdk.as_ref().map(|p| &p.1),
                digest(policy::LIBRARY),
            ))?,
            checker: self.checker.checker_identity().clone(),
            scheme: if rules.b15 {
                ck::Scheme::B15
            } else {
                ck::Scheme::Standalone
            },
            transport: ck::Transport::Native,
            overlay: if rules.added.is_empty() {
                ck::Overlay::Frozen
            } else {
                ck::Overlay::Approved
            },
        };
        let mut nodes = Vec::<Node>::new();
        let declaration = protected
            .get("api.toml")
            .ok_or_else(|| deny("DECLARATION", "Missing protected manifest"))?;
        for route in &routes {
            let id = &route.operation_id;
            let fields = hash(&(&route.template, &route.method, &route.binding, declaration))?;
            let effects = hash(&(&route.access, &route.binding))?;
            nodes.push(Node {
                key: label(format!("declaration/{id}"))?,
                role: Role::Structural,
                operation: label(id)?,
                formula: hash(&route.binding)?,
                target: label(&route.symbol)?,
                arguments: fields.clone(),
                edges: edges.clone(),
                source: pin(declaration.clone())?,
                effects: effects.clone(),
            });
            for name in ["U01", "U02", "U03"] {
                nodes.push(Node {
                    key: label(format!("dispatch/{id}/{name}"))?,
                    role: Role::Proof,
                    operation: label(id)?,
                    formula: hash(&(name, route, &dependencies))?,
                    target: label("proven_dispatch")?,
                    arguments: fields.clone(),
                    edges: edges.clone(),
                    source: pin(one(&self.plan.bundle, "framework/specs/Generality.antt")?)?,
                    effects: effects.clone(),
                });
            }
        }
        for claim in self.catalogue()?.properties {
            let c = claim.formula(self)?;
            let route = routes
                .iter()
                .find(|r| r.operation_id == claim.operation_id)
                .ok_or_else(|| deny("MISSING_ROUTE", claim.key()))?;
            nodes.push(Node {
                key: label(claim.key())?,
                operation: label(&claim.operation_id)?,
                role: Role::Proof,
                formula: hash(&(&claim, &c.sha256, &dependencies))?,
                target: label(&claim.symbol)?,
                arguments: hash(&(&route.method, &route.template, &route.binding))?,
                edges: edges.clone(),
                source: hash(&(
                    &claim.source,
                    one(&self.plan.bundle, &claim.source)?,
                    c.source_span,
                ))?,
                effects: hash(&(&route.access, &route.binding))?,
            });
        }
        let mut insertions = Vec::new();
        for id in &rules.added {
            let route = routes
                .iter()
                .find(|r| &r.operation_id == id)
                .ok_or_else(|| deny("EXTENSION_MISSING", id))?;
            let key = label(format!("extension/{id}"))?;
            let operation = label(id)?;
            insertions.push(ck::Insertion {
                index: nodes.len() as u64,
                key: key.clone(),
                operation: operation.clone(),
            });
            nodes.push(Node {
                key,
                role: Role::Insertion,
                operation,
                formula: hash(&("U04", route, &dependencies, &rules.parents))?,
                target: label("proven_dispatch")?,
                arguments: hash(route)?,
                edges: edges.clone(),
                source: pin(one(&self.plan.bundle, "framework/specs/Generality.antt")?)?,
                effects: hash(&(&route.access, &route.binding))?,
            });
        }
        Ok(World {
            trust,
            protected: nodes,
            classes,
            extra: rules.required.clone(),
            insertions,
        })
    }
}
