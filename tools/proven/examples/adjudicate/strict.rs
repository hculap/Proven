//! Verify a consumed strict record against its canonical typed image.
//! Source bytes are preauthenticated by the acquisition controller. No input
//! here can reactivate an archived grant, permission, receipt or nonce.
use super::{Result, ensure, json_line};
use proven::checker::*;
use serde_json::Value;

pub struct Prior {
    pub authority: Authority,
    pub proposal: Proposal,
    pub proof: ProofInputs,
    pub links: Links,
    pub build: Build,
    pub report: Assessment,
}

fn text(v: &Value) -> Result<&str> {
    Ok(v.as_str().ok_or("missing string")?)
}
fn number(v: &Value) -> Result<u64> {
    Ok(v.as_u64().ok_or("missing integer")?)
}
fn array(v: &Value) -> Result<&[Value]> {
    Ok(v.as_array().ok_or("expected array")?)
}
fn ident(v: &Value) -> Result<Label> {
    Ok(Label::new(text(v)?)?)
}
fn hash(v: &Value) -> Result<Digest> {
    Ok(Digest::parse(text(v)?)?)
}

fn role(v: &Value) -> Result<Role> {
    Ok(match text(v)? {
        "proof" => Role::Proof,
        "structural" => Role::Structural,
        "insertion" => Role::Insertion,
        _ => return Err("unreviewed role".into()),
    })
}

fn access(v: &Value) -> Result<Access> {
    Ok(match text(v)? {
        "read" => Access::Read,
        "execute" => Access::Execute,
        "body" => Access::Body,
        "proof" => Access::Proof,
        "test" => Access::Test,
        "approvedDeclaration" => Access::ApprovedDeclaration,
        _ => return Err("unrecognized object access".into()),
    })
}

fn node(v: &Value) -> Result<Node> {
    Ok(Node {
        key: ident(&v["key"])?,
        role: role(&v["role"])?,
        operation: ident(&v["operation"])?,
        formula: hash(&v["formula"])?,
        target: ident(&v["target"])?,
        arguments: hash(&v["arguments"])?,
        edges: hash(&v["edges"])?,
        source: hash(&v["source"])?,
        effects: hash(&v["effects"])?,
    })
}

fn world(data: &Value, checker: &Digest) -> Result<World> {
    let v = &data["trust"];
    let scheme = match text(&v["scheme"])? {
        "b15" => Scheme::B15,
        "standalone" => Scheme::Standalone,
        _ => return Err("unknown trusted scheme".into()),
    };
    let insertions = array(&data["insertions"])?
        .iter()
        .map(|r| {
            Ok(Insertion {
                index: number(&r["index"])?,
                key: ident(&r["key"])?,
                operation: ident(&r["operation"])?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let trust = Trust {
        project: ident(&v["project"])?,
        profile: ident(&v["profile"])?,
        policy: hash(&v["policy"])?,
        specification: hash(&v["specification"])?,
        permissions: hash(&v["permissions"])?,
        roots: hash(&v["roots"])?,
        checker: checker.clone(),
        scheme,
        transport: Transport::Native,
        overlay: if insertions.is_empty() {
            Overlay::Frozen
        } else {
            Overlay::Approved
        },
    };
    Ok(World {
        trust,
        insertions,
        protected: array(&data["protected"])?
            .iter()
            .map(node)
            .collect::<Result<_>>()?,
        classes: data["classes"]
            .as_object()
            .ok_or("object table")?
            .iter()
            .map(|(k, v)| Ok((Label::new(k)?, Some(access(v)?))))
            .collect::<Result<_>>()?,
        extra: array(&data["extra"])?
            .iter()
            .map(number)
            .collect::<Result<_>>()?,
    })
}

fn scope(v: &Value) -> Result<Scope> {
    Ok(Scope {
        project: ident(&v["project"])?,
        profile: ident(&v["profile"])?,
        inputs: hash(&v["inputs"])?,
        revision: ident(&v["revision"])?,
        run: ident(&v["run"])?,
    })
}

fn bound(v: &Value) -> Result<Bound> {
    let s = &v["seal"];
    let elf = hash(&s["elf"])?;
    Ok(Bound {
        scope: scope(&v["scope"])?,
        seal: Seal {
            verdict: hash(&s["verdict"])?,
            publication: hash(&s["publication"])?,
            verdict_bytes: elf.clone(),
            published_bytes: elf.clone(),
            elf,
        },
    })
}

impl Prior {
    pub fn invocation(&self) -> Invocation<'_> {
        Invocation {
            authority: &self.authority,
            proposal: &self.proposal,
            trusted: TrustedEvidence::Suite {
                proof: &self.proof,
                links: &self.links,
            },
            observed: Observations::Suite {
                build: &self.build,
                report: &self.report,
            },
        }
    }

    /// The caller authenticates the strict operator's sealed files first.
    /// Require exact equality with the unique encoding of a successful run.
    /// Failure, mixed, partial and unrecognized records are never normalized.
    pub fn project(raw: &[u8], checker: &Digest) -> Result<Self> {
        let r: Value = serde_json::from_slice(raw)?;
        let base = &r["authority"];
        let baseline = world(&base["baseline"], checker)?;
        let grant = baseline.trust.clone();
        let live = bound(&r["observed"]["report"]["live"])?;
        let rights = array(&base["rights"])?
            .iter()
            .map(|r| {
                let mode = access(&r["access"])?;
                ensure(
                    matches!(mode, Access::Read | Access::Execute),
                    "mutable strict right",
                )?;
                Ok(Effect {
                    target: ident(&r["target"])?,
                    access: mode,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let action = Action {
            caller: hash(&base["action"]["caller"])?,
            command: hash(&base["action"]["command"])?,
            primary: Label::new("service")?,
        };
        let proposal = Proposal {
            stage: Stage::Strict,
            action: action.clone(),
            scope: live.scope.clone(),
            effects: rights.clone(),
            measured: world(&r["proposal"]["measured"], checker)?,
        };
        let authority = Authority {
            baseline,
            grant,
            stage: Stage::Strict,
            action,
            live: live.scope.clone(),
            reviewed: Some(live.scope.clone()),
            active: true,
            isolated: true,
            rights,
        };
        let proof = ProofInputs {
            seal: live.seal.clone(),
            logs: r["trusted"]["proof"]["logs"]
                .as_object()
                .ok_or("proof log table")?
                .iter()
                .map(|(k, v)| Ok((Label::new(k)?, hash(v)?)))
                .collect::<Result<_>>()?,
        };
        let obligations = array(&r["observed"]["build"]["obligations"])?
            .iter()
            .map(|v| {
                let key = node(&v["node"])?;
                let status = match text(&v["status"])? {
                    "proved" => Status::Proved,
                    "structural" => Status::Structural,
                    _ => return Err("incomplete verification status".into()),
                };
                Ok(Evidence {
                    node: key,
                    bound: live.clone(),
                    status,
                    full: true,
                    executed: true,
                    production: true,
                    log: Some(hash(&v["log"])?),
                })
            })
            .collect::<Result<_>>()?;
        let build = Build {
            before: live.scope.clone(),
            after: live.scope.clone(),
            verdict: live.clone(),
            published: live.clone(),
            transport: Transport::Native,
            obligations,
        };
        let l = &r["trusted"]["links"];
        let subjects = match authority.grant.scheme {
            Scheme::Standalone => Subjects::Standalone,
            Scheme::B15 => Subjects::B15 {
                probe: Box::new(bound(&l["subjects"]["subjects"]["probe"])?),
            },
        };
        let links = Links {
            subjects,
            transcript: hash(&l["transcript"])?,
            traces: array(&l["traces"])?
                .iter()
                .map(|v| {
                    Ok(Trace {
                        key: number(&v["key"])?,
                        digest: hash(&v["digest"])?,
                    })
                })
                .collect::<Result<_>>()?,
        };
        let checks = array(&r["observed"]["report"]["checks"])?
            .iter()
            .map(|v| {
                let subject = bound(&v["subject"])?;
                Ok(Check {
                    key: number(&v["key"])?,
                    parent: live.clone(),
                    payload: subject.seal.elf.clone(),
                    subject,
                    passed: true,
                    full: true,
                    executed: true,
                    log: Some(hash(&v["log"])?),
                })
            })
            .collect::<Result<_>>()?;
        let report = Assessment {
            tested: live.seal.elf.clone(),
            transcript: Some(links.transcript.clone()),
            final_scope: live.scope.clone(),
            live,
            checks,
        };
        let prior = Self {
            authority,
            proposal,
            proof,
            links,
            build,
            report,
        };
        ensure(
            json_line(&prior.invocation())? == raw,
            "noncanonical or nonpassing strict evidence",
        )?;
        Ok(prior)
    }
}
