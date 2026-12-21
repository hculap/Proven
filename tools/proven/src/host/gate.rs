//! Project the reviewed object table and effective operation to the
//! independent, verified checker. Every successful use consumes its own
//! challenge after remeasurement. No receipt is ever an approval input.
use super::*;
use ck::{Access, Stage};
use model::{hash, label};

pub struct Use<'a> {
    pub command: &'a Request,
    pub step: &'a str,
    pub run: &'a str,
    pub generated: Option<&'a Map>,
    pub stage: Stage,
    pub trusted: ck::TrustedEvidence<'a>,
    pub observed: ck::Observations<'a>,
}

fn error(e: ck::Failure) -> Vec<Diagnostic> {
    let class = match e.kind {
        ck::Kind::Refused(ck::Reason::Build) => 4,
        ck::Kind::Refused(ck::Reason::Tests) => 5,
        ck::Kind::Transport | ck::Kind::Timeout | ck::Kind::Storage | ck::Kind::Protocol => 6,
        _ => 3,
    };
    let mut d = Diagnostic::error(
        class,
        "acceptance",
        "CHECKER_REJECTED",
        e.to_string(),
        "Inspect the authenticated checker transcript and input map. Obtain fresh evidence under the unchanged review policy.",
    );
    if let Some(id) = e.request {
        d.facts.push(format!("request {id}"));
    }
    d.facts.push(format!("kind {:?}", e.kind));
    vec![d]
}

impl Context {
    /// The refusal report also needs the current bytes when these differ.
    /// Any decision or use must call fresh() to enforce equality as well.
    pub(super) fn measure_sources(&self) -> Checks<Map> {
        if let Some(path) = &self.control_path {
            direct(path)?;
            require(
                file_digest(path).map_err(tool)? == self.authority,
                "GRANT_DRIFT",
                "External grant revoked or changed",
            )?;
        }
        require(
            policy::running_cli(&self.exe, self.custody.as_deref())? == self.plan.cli_sha256,
            "CLI_DRIFT",
            "Executable changed during command",
        )?;
        // For the exact sealed SDK bundle, check_bundle performs the
        // root, pin, full session and manifest path checks under its lock
        // before walking the inputs and validates custody again at exit.
        let sealed = policy::sealed_bundle(
            &self.plan.bundle,
            self.sdk.as_ref(),
            self.custody.as_deref(),
        );
        if sealed.is_none()
            && let Some((sdk, expected)) = &self.sdk
        {
            if let Some(session) = &self.custody {
                session
                    .verify(sdk, expected)
                    .map_err(|e| deny("SDK_DRIFT", e.to_string()))?;
            }
            if self.custody.as_ref().is_some_and(|s| s.is_sealed()) {
                // Session::verify above already authenticated the exact
                // manifest pin under the live measurement. Keep the path
                // and private-file rules on this observation as well.
                checked_file(sdk, integrity::MANIFEST)?;
            } else {
                require(
                    one(sdk, integrity::MANIFEST)? == *expected,
                    "SDK_DRIFT",
                    "SDK input lock changed",
                )?;
            }
        }
        policy::check_bundle(
            &self.plan.bundle,
            &self.plan.bundle_files,
            sealed,
            "Protected operator inputs changed",
        )?;
        inventory(&self.source_root, policy::APP_EXCLUDES)
    }
    pub fn fresh(&self) -> Checks<Map> {
        let current = self.measure_sources()?;
        require(
            current == self.sources,
            "INPUT_DRIFT",
            "Project changed during the operation",
        )?;
        Ok(current)
    }
    pub fn scope(&self, run: &str, files: &Map) -> Checks<ck::Scope> {
        Ok(ck::Scope {
            project: label(&self.rules.project)?,
            profile: label(&self.rules.profile)?,
            inputs: hash(files)?,
            revision: label(&self.plan.revision)?,
            run: label(run)?,
        })
    }

    fn views(&self, step: &Use<'_>) -> Checks<(ck::Authority, ck::Proposal)> {
        let r = step.command;
        let display = step.stage == Stage::Display;
        let op = r.command.name();
        let caller = match &r.client {
            interface::Client::Cli => "local-cli",
            interface::Client::Mcp {
                project_id,
                snapshot,
            } => {
                require(
                    *project_id == self.rules.project && *snapshot == self.source_id()?,
                    "MCP_SCOPE",
                    "Project or snapshot has changed",
                )?;
                let read = matches!(
                    r.command,
                    Command::Describe
                        | Command::Contracts { .. }
                        | Command::Goals { .. }
                        | Command::Explain { .. }
                        | Command::ReadReport { .. }
                );
                require(
                    read || self.plan.mcp.contains(op),
                    "CAPABILITY",
                    "The operator has not granted this action",
                )?;
                "local-mcp"
            }
        };
        let current = self.fresh()?;
        let proposal_scope = self.scope(step.run, &self.world_inputs(&current, step.generated)?)?;
        let reviewed_scope = self.scope(
            step.run,
            &self.world_inputs(&self.plan.reviewed, step.generated)?,
        )?;
        let baseline = self.world(&self.baseline, &self.plan.reviewed)?;
        let observed = self.world(&self.source_root, &current)?;
        let action = ck::Action {
            caller: hash(&(caller, &self.plan.cli_sha256, &self.invocation))?,
            command: hash(&(
                op,
                format!("{:?}", r.command),
                step.stage,
                step.step,
                &self.app,
                step.run,
                &self.authority,
            ))?,
            primary: label("service")?,
        };
        let mut rights = vec![
            ck::Effect {
                target: label("service")?,
                access: if display {
                    Access::Read
                } else {
                    Access::Execute
                },
            },
            ck::Effect {
                target: label("authority")?,
                access: Access::Read,
            },
        ];
        for path in self.plan.reviewed.keys() {
            rights.push(ck::Effect {
                target: label(format!("source/{path}"))?,
                access: Access::Read,
            });
        }
        for item in ["evidence", "artifacts"] {
            rights.push(ck::Effect {
                target: label(item)?,
                access: if display {
                    Access::Read
                } else {
                    Access::Execute
                },
            });
        }
        let mut effects = rights.clone();
        if step.stage == Stage::Authorize {
            for path in self
                .plan
                .reviewed
                .keys()
                .filter(|p| self.checked.get(*p) != self.plan.reviewed.get(*p))
            {
                rights.push(ck::Effect {
                    target: label(format!("source/{path}"))?,
                    access: model::user_path(path)?,
                });
            }
            for path in current
                .keys()
                .filter(|p| self.checked.get(*p) != current.get(*p))
            {
                effects.push(ck::Effect {
                    target: label(format!("source/{path}"))?,
                    access: model::user_path(path)?,
                });
            }
        }
        let proposal = ck::Proposal {
            stage: step.stage,
            action: action.clone(),
            scope: proposal_scope,
            effects,
            measured: observed,
        };
        let authority = ck::Authority {
            grant: baseline.trust.clone(),
            baseline,
            stage: step.stage,
            action,
            live: reviewed_scope.clone(),
            reviewed: Some(reviewed_scope),
            active: self.plan.active,
            isolated: policy::isolated(),
            rights,
        };
        Ok((authority, proposal))
    }

    pub fn decide(&self, step: Use<'_>, control: &Control) -> Checks<ck::Receipt> {
        control.check()?;
        let (authority, proposal) = self.views(&step)?;
        if step.stage != Stage::Display {
            require(
                authority.isolated,
                "ISOLATION",
                "Use an isolated x86-64-v3 Linux guest with only the loopback interface",
            )?;
        }
        let pending = self
            .checker
            .check(&ck::Invocation {
                authority: &authority,
                proposal: &proposal,
                trusted: step.trusted,
                observed: step.observed,
            })
            .map_err(error)?;
        control.check()?;
        let (fresh, actual) = self.views(&step)?;
        let result = pending
            .consume(&ck::Invocation {
                authority: &fresh,
                proposal: &actual,
                trusted: step.trusted,
                observed: step.observed,
            })
            .map_err(error)?;
        require(
            result.stage() == step.stage,
            "RECEIPT_SCOPE",
            "Checker returned an unrelated phase",
        )?;
        Ok(result)
    }

    pub fn authorize(
        &self,
        command: &Request,
        step: &str,
        run: &str,
        generated: Option<&Map>,
        control: &Control,
    ) -> Checks<ck::Receipt> {
        self.decide(
            Use {
                command,
                step,
                run,
                generated,
                stage: Stage::Authorize,
                trusted: ck::TrustedEvidence::Preflight,
                observed: ck::Observations::Preflight,
            },
            control,
        )
    }

    pub fn display(&self, command: &Request, run: &str, control: &Control) -> Checks<ck::Receipt> {
        self.decide(
            Use {
                command,
                step: "read",
                run,
                generated: None,
                stage: Stage::Display,
                trusted: ck::TrustedEvidence::Preflight,
                observed: ck::Observations::Preflight,
            },
            control,
        )
    }

    pub fn archive(&self, record: &Path, receipt: &ck::Receipt) -> Checks<String> {
        let id = receipt.request().to_string();
        let rel = format!("acceptance/{id}");
        let root = self.plan.private.join("checker/requests").join(&id);
        let files = snapshot(&root, &[])?;
        mkdirs(record, "acceptance")?;
        copy(&root, &record.join(&rel), &files)?;
        let file = format!("{rel}/receipt.json");
        json(record, &file, receipt)?;
        Ok(file)
    }
}
