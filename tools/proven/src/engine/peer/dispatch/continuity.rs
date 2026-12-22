//! Independently reconstruct the process state at the end of each Program.
//! The live peer and the subsequent receipt replay start with an empty set.
//! Rejected workers leave the chain, but their final trace remains its parent.
use super::super::lanes::{Idle, Offer, Stopped, Trace, When};
use super::{Journal, WORKER, bad, hash, lane, require};
use crate::integrity::{digest, is_digest};
use std::collections::{BTreeMap, BTreeSet};
use std::io;

#[derive(Clone, Default)]
pub(in crate::engine) struct Continuity {
    sessions: BTreeSet<String>,
    workers: BTreeMap<String, Last>,
    identities: BTreeSet<(u32, u64)>,
    nonces: BTreeSet<String>,
}

#[derive(Clone)]
struct Last {
    idle: Idle,
    offer: Offer,
    born: When,
    finished: When,
    stopped: bool,
}

fn after(before: &When, end: &When) -> bool {
    before.elapsed_ns < end.elapsed_ns && before.wall_ns <= end.wall_ns
}

fn valid_session(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            14 => b == b'4',
            19 => matches!(b, b'8' | b'9' | b'a' | b'b'),
            _ => b.is_ascii_digit() || matches!(b, b'a'..=b'f'),
        })
}

fn terminal(stopped: &Stopped, last: &Last, status: u8, message: &[u8]) -> io::Result<()> {
    require(
        stopped.identity == last.idle.identity
            && stopped.offer == last.offer
            && stopped.requests == last.offer.ticket
            && stopped.exit == status
            && stopped.stderr_bytes == message.len() as u64
            && stopped.stderr_sha256 == digest(message),
        "different worker retirement",
    )
}

impl Continuity {
    fn observe(&mut self, step: &Trace, stderr: &[u8], owner: u32, engine: &str) -> io::Result<()> {
        let o = &step.offer;
        let id = &step.entered.identity;
        let proc = &step.returned.process;
        let status = step.returned.exit;
        let last = self.workers.get(&o.role);
        require(
            is_digest(&step.nonce)
                && self.nonces.insert(step.nonce.clone())
                && (1..=7).contains(&o.ticket)
                && step.sandbox > 0
                && step.token == format!("{:02x}{:08x}{}", o.ticket, step.sandbox, step.nonce)
                && step.entered.answer == format!("504102{:02x}{}", o.ticket, step.nonce)
                && step.go == format!("504702{:02x}{}", o.ticket, step.nonce)
                && step.returned.answer
                    == format!(
                        "50{}02{:02x}{}",
                        if status == 0 { "56" } else { "46" },
                        o.ticket,
                        step.nonce
                    )
                && status <= 1
                && (status == 0 || !stderr.is_empty()),
            "invalid worker frames",
        )?;
        let timeline = [
            &step.born,
            &step.activated,
            &step.entered_at,
            &step.released,
            &step.returned_at,
            &step.finished,
        ];
        require(
            timeline.windows(2).all(|p| after(p[0], p[1]))
                && proc.start_ns == step.released.wall_ns
                && proc.stop_ns == step.returned_at.wall_ns
                && proc.elapsed_ns == step.returned_at.elapsed_ns - step.released.elapsed_ns,
            "different worker clocks",
        )?;
        require(
            is_digest(engine)
                && id.owner_pid == owner
                && id.owner_pid > 1
                && id.pid == proc.pid
                && id.pid > 1
                && id.thread > 1
                && ![id.pid, id.thread].contains(&owner)
                && id.thread != id.pid
                && id.start > 0
                && id.start == proc.start
                && id.device > 0
                && id.inode > 0
                && id.compiler_sha256 == engine
                && proc.compiler_sha256 == engine
                && proc.observed_image
                && proc.compiler == WORKER
                && id.argv_sha256 == o.argv_sha256
                && id.session == o.session
                && valid_session(&id.session)
                && o.argv_sha256 == hash(&step.argv)?
                && o.driver_argv_sha256 == hash(&step.driver_argv)?,
            "inconsistent worker identity",
        )?;
        require(
            step.previous_sha256.as_ref() == last.map(|l| &l.idle.last_sha256),
            "broken worker trace ancestry",
        )?;
        if let Some(active) = last.filter(|state| !state.stopped) {
            let mut expected = active.offer.clone();
            expected.ticket += 1;
            require(
                *o == expected
                    && *id == active.idle.identity
                    && active.born == step.born
                    && after(&active.finished, &step.activated),
                "worker substituted across active tickets",
            )?;
        } else {
            let generation = last.map_or(Some(1), |p| p.offer.generation.checked_add(1));
            require(
                o.ticket == 1
                    && Some(o.generation) == generation
                    && self.sessions.insert(o.session.clone())
                    && self.identities.insert((id.pid, id.start))
                    && last.is_none_or(|p| after(&p.finished, &step.born)),
                "worker restarted out of order or reused a retired identity",
            )?;
        }
        let stopped = status == 1 || o.ticket == 7 || step.empty_test;
        require(
            step.stopped.is_some() == stopped
                && (!step.empty_test || status == 0 && o.role.ends_with(".tests.theorem")),
            "unexplained worker retirement",
        )?;
        let current = Last {
            idle: Idle {
                identity: id.clone(),
                generation: o.generation,
                number: o.ticket,
                last_sha256: hash(step)?,
            },
            offer: o.clone(),
            born: step.born.clone(),
            finished: step.finished.clone(),
            stopped,
        };
        if let Some(end) = &step.stopped {
            if status == 0 {
                terminal(end, &current, 0, &[])?;
                require(
                    after(&step.returned_at, &end.stopped_at)
                        && after(&end.stopped_at, &step.finished),
                    "wrong retirement interval",
                )?;
            } else {
                terminal(end, &current, 1, stderr)?;
                require(
                    after(&step.released, &end.stopped_at)
                        && after(&end.stopped_at, &step.returned_at),
                    "wrong rejection interval",
                )?;
            }
        }
        self.workers.insert(o.role.clone(), current);
        Ok(())
    }

    fn live(&self) -> impl Iterator<Item = (&String, &Last)> {
        self.workers.iter().filter(|(_, l)| !l.stopped)
    }

    pub(super) fn roster(&self, reported: &BTreeMap<String, Idle>) -> io::Result<()> {
        let mut threads = BTreeSet::new();
        let mut pipes = BTreeSet::new();
        let mut fds = BTreeSet::new();
        require(
            reported.len() == self.live().count(),
            "different idle worker count",
        )?;
        for (role, current) in self.live() {
            let id = &current.idle.identity;
            require(
                reported.get(role) == Some(&current.idle)
                    && threads.insert(id.pid)
                    && threads.insert(id.thread)
                    && id.pipes.into_iter().all(|p| p > 0 && pipes.insert(p))
                    && id
                        .owner_fds
                        .into_iter()
                        .chain([id.pid_fd, id.proc_fd, id.idle_fd])
                        .all(|fd| fd > 2 && fds.insert(fd)),
                "changed idle worker or overlapping resources",
            )?;
        }
        Ok(())
    }

    /// The caller also checks each command bijectively against the execution
    /// log. This pass accounts for still-live workers even when a refusal
    /// prevented a downstream command from being scheduled.
    pub(in crate::engine) fn append(
        &mut self,
        journal: &Journal,
        project: &str,
        owner: u32,
        engine: &str,
    ) -> io::Result<()> {
        let mut next = self.clone();
        let mut visited = BTreeSet::new();
        for entry in journal.commands.values() {
            let req = &entry.request;
            match (lane(project, &req.argv)?, &entry.trace, &entry.result) {
                (Some(role), Some(trace), Some(frame)) => {
                    let stderr = frame.validate(req, &entry.grant)?;
                    require(
                        visited.insert(role.clone())
                            && trace.offer.role == role
                            && entry.grant.generation.as_ref() == Some(&trace.offer)
                            && entry.grant.entered.as_ref() == Some(&trace.entered)
                            && req.nonce == trace.nonce
                            && req.sandbox == trace.sandbox
                            && req.argv == trace.driver_argv
                            && frame.returned == trace.returned
                            && trace.returned.process == entry.completion.process
                            && trace.returned.exit == entry.completion.exit
                            && trace.inode == req.inode
                            && trace.device == req.device
                            && trace.activated.wall_ns >= entry.accepted_ns
                            && trace.returned_at.wall_ns <= entry.received_ns,
                        "different worker action or time boundary",
                    )?;
                    next.observe(trace, &stderr, owner, engine)?;
                }
                (None, None, None) => require(
                    entry.grant.generation.is_none() && entry.grant.entered.is_none(),
                    "batch command claims a worker",
                )?,
                _ => return Err(bad("ambiguous worker receipt")),
            }
        }
        next.roster(&journal.idle)?;
        *self = next;
        Ok(())
    }

    pub(super) fn retire(&mut self, stopped: &[Stopped]) -> io::Result<()> {
        require(
            stopped.len() == self.live().count(),
            "missing or extra retirement",
        )?;
        for (end, (_, last)) in stopped.iter().zip(self.live()) {
            terminal(end, last, 0, &[])?;
            require(
                after(&last.finished, &end.stopped_at),
                "out-of-order final retirement",
            )?;
        }
        for last in self.workers.values_mut() {
            last.stopped = true;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
