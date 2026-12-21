// This observer runs after all workers joined. Nothing below selects a task,
// changes a result, publishes anything or supplies a hit to any reader.
mod sdk_waves {
    use super::{ByHand, Entered, Holds, Loader, Map, Share};
    use antt_text::hash::Sha256;
    use std::{collections::VecDeque, sync::Arc, time::Instant};

    #[derive(Default)]
    struct Volume {
        count: usize,
        bytes: usize,
    }
    impl Volume {
        fn add(&mut self, n: usize) {
            self.count += 1;
            self.bytes += n;
        }
    }
    impl std::fmt::Display for Volume {
        fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(out, "{}/{}", self.count, self.bytes)
        }
    }

    // These are estimates of dependency availability, never cache grants.
    #[derive(Default)]
    struct Counts {
        all: Volume,
        def: Volume,
        old: Volume,
        closed: Volume,
        ready: Volume,
        ready_old: Volume,
        direct: Volume,
        file: usize,
        other: usize,
        missing: usize,
        prior: usize,
        forward: usize,
        blocked_file: usize,
        blocked_part: usize,
        loaded_adjacent: usize,
        earlier: usize,
    }

    type Address = (usize, u32);
    const INDEPENDENT: u8 = 1;
    const AVAILABLE: u8 = 2;
    const PREOPENED: u8 = 4;
    fn digest_of(key: (u8, usize, usize), module: &str, cluster: u32, bytes: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.bytes(b"proven.wave.sdk.input.v1");
        h.u64(key.0 as u64);
        h.u64(key.1 as u64);
        h.u64(key.2 as u64);
        h.bytes(module.as_bytes());
        h.u64(cluster as u64);
        h.bytes(bytes);
        h.finish().0
    }

    pub(super) struct Snapshot<'a> {
        pub(super) number: usize,
        pub(super) shares: &'a [Share],
        pub(super) needs: &'a [Vec<Address>],
        pub(super) incoming: &'a Map<usize, crate::carried::Tables>,
        pub(super) taken: &'a VecDeque<(usize, ByHand)>,
        pub(super) loader: &'a Loader,
        pub(super) table: &'a Entered,
        pub(super) by_statement: bool,
        pub(super) after: u128,
        pub(super) hands_ns: u128,
    }
    impl Snapshot<'_> {
        pub(super) fn observe(self) {
            if self.taken.is_empty() {
                return;
            }
            let start = Instant::now();
            let n = self.number;
            let good = self
                .taken
                .iter()
                .all(|(_, slot)| matches!(slot,Some(Ok(t)) if t.is_whole()));
            if !good {
                eprintln!("sdk-wave-v1 incomplete {n} hands_ns={}", self.hands_ns);
                return;
            }
            if self.needs.len() > 500_000 {
                eprintln!("sdk-wave-v1 bound {n} hands_ns={}", self.hands_ns);
                return;
            }
            let mut measure = Counts::default();
            let mut input = Sha256::new();
            let mut qualified = Sha256::new();
            let mut plan = Sha256::new();
            input.bytes(b"proven.wave.sdk.batch.v1");
            qualified.bytes(b"proven.wave.sdk.bound.v1");
            plan.bytes(b"proven.wave.sdk.available.v1");
            qualified.bytes(&self.after.to_le_bytes());
            qualified.u64(self.by_statement as u64);
            // 0,1,2 mark files, parts and measured parts. Dependencies of
            // items in an earlier demand are absent from 'needs', so use
            // the index too. Never infer an immutable owner from a path.
            let mut sites: Map<Address, (usize, u8)> = Map::default();
            let mut at = 0;
            for (k, items) in self.shares {
                let kind = self
                    .loader
                    .parts
                    .get(k)
                    .map_or(0, |p| if p.opened.measured.is_some() { 2 } else { 1 });
                for c in items {
                    assert!(sites.insert((*k, *c), (at, kind)).is_none());
                    at += 1;
                }
            }
            assert_eq!(at, self.needs.len());
            let mut status = vec![0u8; at];
            let mut i = 0;
            let mut accepted = self.taken.iter();
            for &(k, ref items) in self.shares {
                let Some(part) = self.loader.parts.get(&k) else {
                    assert_eq!(accepted.next().unwrap().0, k);
                    measure.file += items.len();
                    i += items.len();
                    continue;
                };
                let pair = &part.shelf.part;
                let module = &pair.1.module;
                let new = self.incoming.contains_key(&k);
                let mut allowed = None;
                let listed = self.table.listed(k);
                let ix = part.shelf.index();
                for &c in items {
                    assert_eq!(accepted.next().unwrap().0, k);
                    let pos = i;
                    i += 1;
                    let Some(owner) = part.opened.measured.as_ref() else {
                        measure.other += 1;
                        continue;
                    };
                    assert!(pair.0.3.as_ref().is_some_and(|id| Arc::ptr_eq(id, owner)));
                    let Ok(packet) = ix.cluster(c as usize) else {
                        eprintln!("sdk-wave-v1 changed {n} hands_ns={}", self.hands_ns);
                        return;
                    };
                    let key = owner.provenance_for_measurement(module);
                    let digest = digest_of(key, module, c, packet.all);
                    let bytes = packet.items.len();
                    input.bytes(&digest);
                    qualified.bytes(&digest);
                    qualified.u64(part.it.rank);
                    qualified.u64(ix.items_before(c as usize) as u64);
                    measure.all.add(bytes);
                    if !new {
                        measure.old.add(bytes)
                    }
                    let no_gaps = *allowed.get_or_insert_with(|| {
                        pair.1.refused.is_empty()
                            && pair.1.head().without_bodies("").is_ok_and(|v| v.is_empty())
                    });
                    if !no_gaps
                        || ix.holds(c as usize) != Holds::Definition
                        || bytes == 0
                        || packet.left_out
                    {
                        continue;
                    }
                    measure.def.add(bytes);
                    let Ok((here, outside)) = listed.needs(c, false) else {
                        eprintln!("sdk-wave-v1 no-index {n} hands_ns={}", self.hands_ns);
                        return;
                    };
                    let mut flags = INDEPENDENT | AVAILABLE | if new { 0 } else { PREOPENED };
                    let mut direct = true;
                    let starts = here.iter().map(|&j| Some((k, j)));
                    let others = outside.iter().map(|&name| {
                        let (origin, item) = listed.outside(name);
                        self.table.item(origin, &item)
                    });
                    for peer in starts.chain(others) {
                        let Some(peer) = peer else {
                            measure.missing += 1;
                            flags = 0;
                            direct = false;
                            continue;
                        };
                        if let Some(&(j, kind)) = sites.get(&peer) {
                            direct = false;
                            if j >= pos {
                                measure.forward += 1;
                                flags = 0;
                                continue;
                            }
                            if kind == 0 {
                                measure.blocked_file += 1
                            }
                            if kind == 1 {
                                measure.blocked_part += 1
                            }
                            flags &= status[j];
                        } else if self.table.has_entered(peer) {
                            measure.prior += 1;
                            flags &= !INDEPENDENT;
                        } else {
                            measure.missing += 1;
                            flags = 0;
                            direct = false;
                        }
                    }
                    // The native walk can add needs beyond the list. Retain all
                    // its constraints, never infer an available missing peer.
                    for &peer in &self.needs[pos] {
                        match sites.get(&peer) {
                            Some(&(j, _)) if j < pos => {
                                measure.earlier += 1;
                                flags &= status[j];
                                direct = false;
                            }
                            None if self.table.has_entered(peer) => {
                                measure.loaded_adjacent += 1;
                                flags &= !INDEPENDENT;
                            }
                            _ => {
                                flags = 0;
                                direct = false;
                            }
                        }
                    }
                    status[pos] = flags;
                    if flags & INDEPENDENT != 0 {
                        measure.closed.add(bytes)
                    }
                    if flags & AVAILABLE != 0 {
                        measure.ready.add(bytes);
                        plan.bytes(&digest);
                        plan.u64(part.it.rank);
                        plan.u64(ix.items_before(c as usize) as u64);
                    }
                    if flags & PREOPENED != 0 {
                        measure.ready_old.add(bytes)
                    }
                    if direct && flags & AVAILABLE != 0 {
                        measure.direct.add(bytes)
                    }
                }
            }
            assert_eq!(i, self.needs.len());
            assert!(accepted.next().is_none());
            let Counts {
                all,
                def,
                old,
                closed,
                ready,
                ready_old,
                direct,
                file,
                other,
                missing,
                prior,
                forward,
                blocked_file,
                blocked_part,
                loaded_adjacent,
                earlier,
            } = measure;
            let jobs = self.taken.len();
            let elapsed = start.elapsed().as_nanos();
            eprintln!(
                "sdk-wave-v1 ok {n} all={i} jobs={jobs} files={file} foreign={other} sdk={all} def={def} old={old} empty={closed} now={ready} open={ready_old} singles={direct} missing={missing} prior={prior} forward={forward} file_edges={blocked_file} other_edges={blocked_part} earlier={earlier} outside={loaded_adjacent} inputs={:?} bound={:?} plan={:?} hands_ns={} scan_ns={elapsed}",
                input.finish(),
                qualified.finish(),
                plan.finish(),
                self.hands_ns
            );
        }
    }
}
