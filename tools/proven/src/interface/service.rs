//! Single active project operation, bounded input queue and cooperative
//! cancellation. Transport handling remains responsive during a build.
use super::{
    Control, Engine, Reply, timeout_error,
    tools::Call,
    wire::{Frame, Protocol, Response, malformed},
};
use crate::diagnostic::Diagnostic;
use serde_json::Value;
use std::collections::VecDeque;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::thread;
use std::time::{Duration, Instant};

const MAX_LINE: usize = 256 * 1024;
const MAX_CALLS: usize = 120;
const WINDOW: Duration = Duration::from_secs(60);

enum Event {
    Message(Vec<u8>),
    TooLong,
    Input(io::Result<()>),
    Limit(Duration),
    Done(Box<Reply>),
}

fn input(reader: &mut impl BufRead, queue: &SyncSender<Event>) -> io::Result<()> {
    let mut line = Vec::new();
    let mut overflow = false;
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            if overflow || !line.is_empty() {
                let _ = queue.send(Event::TooLong);
            }
            return Ok(());
        }
        let mark = chunk.iter().position(|byte| *byte == b'\n');
        let n = mark.unwrap_or(chunk.len());
        if n > MAX_LINE - line.len() {
            overflow = true;
        }
        if !overflow {
            line.extend_from_slice(&chunk[..n]);
        }
        reader.consume(n + usize::from(mark.is_some()));
        if mark.is_some() {
            let frame = if overflow {
                line.clear();
                Event::TooLong
            } else {
                Event::Message(std::mem::take(&mut line))
            };
            if queue.send(frame).is_err() {
                return Ok(());
            }
            overflow = false;
        }
    }
}

struct Pending {
    response: Response,
    name: &'static str,
    control: Control,
    suppressed: bool,
}

impl Pending {
    fn stop(&mut self) {
        self.suppressed = true;
        self.control.cancel();
    }

    fn emit(&self, reply: &Reply, out: &mut dyn Write) -> io::Result<()> {
        if self.suppressed {
            return Ok(());
        }
        send(
            &self
                .response
                .reply(self.name, reply, self.control.start.elapsed()),
            out,
        )
    }

    fn check(&mut self, out: &mut dyn Write) -> io::Result<()> {
        if !self.suppressed && self.control.remaining() == Some(Duration::ZERO) {
            self.emit(&Reply::failure(vec![timeout_error()]), out)?;
            self.stop();
        }
        Ok(())
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        self.stop();
    }
}

fn send(value: &Value, writer: &mut dyn Write) -> io::Result<()> {
    serde_json::to_writer(&mut *writer, value)?;
    writeln!(writer)?;
    writer.flush()
}

#[derive(Default)]
struct Quota {
    calls: VecDeque<Instant>,
}

impl Quota {
    fn take(&mut self, now: Instant) -> bool {
        while self
            .calls
            .front()
            .is_some_and(|start| now.duration_since(*start) >= WINDOW)
        {
            self.calls.pop_front();
        }
        if self.calls.len() >= MAX_CALLS {
            return false;
        }
        self.calls.push_back(now);
        true
    }
}

fn worker(
    engine: &mut impl Engine,
    app: &Path,
    tasks: Receiver<(Call, Control)>,
    events: SyncSender<Event>,
) {
    while let Ok((task, control)) = tasks.recv() {
        let result = task.execute(engine, app, control, |limit| {
            let _ = events.send(Event::Limit(limit));
        });
        if events.send(Event::Done(Box::new(result))).is_err() {
            break;
        }
    }
}

fn drive(
    events: Receiver<Event>,
    tasks: SyncSender<(Call, Control)>,
    writer: &mut dyn Write,
) -> io::Result<()> {
    let mut protocol = Protocol::default();
    let mut pending: Option<Pending> = None;
    let mut quota = Quota::default();
    loop {
        if let Some(active) = pending.as_mut() {
            active.check(writer)?;
        }
        let deadline = pending
            .as_ref()
            .filter(|p| !p.suppressed)
            .and_then(|p| p.control.remaining());
        let next = if let Some(limit) = deadline {
            match events.recv_timeout(limit) {
                Ok(event) => event,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(_) => return Err(io::Error::other("MCP event stream closed")),
            }
        } else {
            events
                .recv()
                .map_err(|_| io::Error::other("MCP event stream closed"))?
        };
        match next {
            Event::Input(result) => return result,
            Event::TooLong => send(&malformed(), writer)?,
            Event::Limit(timeout) => {
                if let Some(active) = pending.as_mut() {
                    active.control.timeout = Some(timeout);
                }
            }
            Event::Done(reply) => {
                if let Some(mut active) = pending.take() {
                    active.check(writer)?;
                    active.emit(&reply, writer)?;
                }
            }
            Event::Message(line) => {
                let id = pending
                    .as_ref()
                    .filter(|p| !p.suppressed)
                    .map(|p| &p.response.id);
                match protocol.receive(&line, id) {
                    Frame::Send(value) => send(&value, writer)?,
                    Frame::Ignore => {}
                    Frame::Cancel(id) => {
                        if let Some(active) = pending.as_mut()
                            && active.response.id == id
                        {
                            active.stop();
                        }
                    }
                    Frame::Call { response, task } => {
                        let name = task.command.name();
                        let denial = if !quota.take(Instant::now()) {
                            Some(("RATE_LIMIT", "The local request rate limit was reached."))
                        } else if pending.is_some() {
                            Some(("BUSY", "A project operation is already in progress."))
                        } else {
                            None
                        };
                        if let Some((code, message)) = denial {
                            let issue = Diagnostic::error(
                                6,
                                "interface",
                                code,
                                message,
                                "Wait for the current operation or rate window to finish.",
                            );
                            send(
                                &response.reply(name, &Reply::failure(vec![issue]), Duration::ZERO),
                                writer,
                            )?;
                            continue;
                        }
                        let control = Control::new(Some(task.timeout));
                        pending = Some(Pending {
                            response,
                            name,
                            control: control.clone(),
                            suppressed: false,
                        });
                        tasks
                            .send((task, control))
                            .map_err(|_| io::Error::other("MCP worker stopped"))?;
                    }
                }
            }
        }
    }
}

/// Serve one stdio client until EOF. Each invocation checks current host
/// permission. Closing the stream cancels any in-flight call. At most one
/// execution is active, including when a cancelled child is winding down.
pub fn serve(
    engine: &mut impl Engine,
    app: PathBuf,
    mut reader: impl BufRead + Send + 'static,
    writer: &mut dyn Write,
) -> io::Result<()> {
    let (sender, events) = mpsc::sync_channel(8);
    let ingress = sender.clone();
    thread::Builder::new()
        .name("proven-mcp-input".into())
        .spawn(move || {
            let result = input(&mut reader, &ingress);
            let _ = ingress.send(Event::Input(result));
        })?;
    thread::scope(|scope| {
        let (tasks, queue) = mpsc::sync_channel(1);
        thread::Builder::new()
            .name("proven-mcp-engine".into())
            .spawn_scoped(scope, || worker(engine, &app, queue, sender))?;
        drive(events, tasks, writer)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rolling_window_prevents_bursts_without_locking_out_later_calls() {
        let mut quota = Quota::default();
        let start = Instant::now();
        for _ in 0..MAX_CALLS {
            assert!(quota.take(start));
        }
        assert!(!quota.take(start + WINDOW - Duration::from_millis(1)));
        assert!(quota.take(start + WINDOW));
    }
}
