//! Reconstruct one pinned Bazel BEP progress stream. Producers may serialize
//! events in a different order than their explicit successor links. A start
//! announces node zero. Each node except the terminal one must announce the
//! next node. Readers still compare all returned bytes with the process log.
use super::{BTreeMap, check, io};
use serde::Deserialize;

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProgressId {
    #[serde(default)]
    opaque_count: usize,
}

#[derive(Deserialize)]
pub(crate) struct Progress {
    #[serde(default)]
    stderr: String,
    #[serde(default)]
    stdout: String,
}

#[derive(Default)]
pub(crate) struct Stream {
    started: bool,
    chunks: BTreeMap<usize, (Option<usize>, Progress)>,
}

impl Stream {
    pub(crate) fn observe(
        &mut self,
        started: bool,
        id: Option<ProgressId>,
        data: Option<Progress>,
        mut children: impl Iterator<Item = ProgressId>,
    ) -> io::Result<()> {
        let next = children.next().map(|id| id.opaque_count);
        check(children.next().is_none(), "multiple progress successors")?;
        match (started, id, data) {
            (true, None, None) => {
                check(!self.started && next == Some(0), "invalid progress root")?;
                self.started = true;
            }
            (false, Some(id), Some(data)) => {
                check(
                    self.chunks.insert(id.opaque_count, (next, data)).is_none(),
                    "duplicate progress event",
                )?;
            }
            (false, None, None) if next.is_none() => {}
            _ => return Err(super::bad("inconsistent progress event")),
        }
        Ok(())
    }

    /// Return the combined process bytes and the stdout projection.
    pub(crate) fn finish(self) -> io::Result<(String, String)> {
        let (combined, stdout, _) = self.projections()?;
        Ok((combined, stdout))
    }

    /// Keep terminal stderr independent of interspersed test stdout.
    pub(crate) fn projections(self) -> io::Result<(String, String, String)> {
        let count = self.chunks.len();
        let mut stderr = String::new();
        check(self.started && count > 0, "missing progress stream")?;
        let (mut combined, mut stdout) = (String::new(), String::new());
        for (index, (id, (next, chunk))) in self.chunks.into_iter().enumerate() {
            check(
                id == index && next == (index + 1 < count).then_some(index + 1),
                "broken progress chain",
            )?;
            stderr.push_str(&chunk.stderr);
            combined.push_str(&chunk.stderr);
            combined.push_str(&chunk.stdout);
            stdout.push_str(&chunk.stdout);
        }
        Ok((combined, stdout, stderr))
    }
}

/// Test-only reorder of two existing nonempty progress nodes. Content and
/// successor IDs remain unchanged, and the original file is never edited.
#[cfg(test)]
pub(super) fn exchanged(input: &str) -> String {
    let mut lines: Vec<_> = input.lines().collect();
    let mut ids = lines.iter().enumerate().filter_map(|(i, line)| {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        v["id"]["progress"]["opaqueCount"].as_u64().map(|n| (i, n))
    });
    let (a, _) = ids.find(|(_, n)| *n == 2).unwrap();
    let (b, _) = ids.find(|(_, n)| *n == 3).unwrap();
    lines.swap(a, b);
    lines.join("\n") + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;
    fn id(n: usize) -> ProgressId {
        ProgressId { opaque_count: n }
    }
    fn capture(nodes: &[(usize, Option<usize>)]) -> io::Result<(String, String)> {
        let mut stream = Stream::default();
        stream.observe(true, None, None, [id(0)].into_iter())?;
        for &(i, next) in nodes {
            let data = Progress {
                stderr: format!("E{i}"),
                stdout: format!("O{i}"),
            };
            stream.observe(false, Some(id(i)), Some(data), next.map(id).into_iter())?;
        }
        stream.finish()
    }

    #[test]
    fn require_one_complete_chain_including_empty_and_terminal_nodes() {
        let good = capture(&[(1, None), (0, Some(1))]).unwrap();
        assert_eq!(good, ("E0O0E1O1".into(), "O0O1".into()));
        for invalid in [
            &[][..],
            &[(1, None)],
            &[(0, Some(1))],
            &[(0, None), (0, None)],
            &[(0, Some(2)), (1, None)],
            &[(0, Some(1)), (2, None)],
            &[(0, None), (1, None)],
            &[(0, Some(1)), (1, Some(0))],
        ] {
            assert!(capture(invalid).is_err());
        }
        for children in [vec![], vec![id(1)], vec![id(0), id(1)]] {
            let mut stream = Stream::default();
            assert!(
                stream
                    .observe(true, None, None, children.into_iter())
                    .is_err()
            );
        }
        let mut stream = Stream::default();
        assert!(
            stream
                .observe(false, None, None, [id(0)].into_iter())
                .is_err()
        );
    }
}
