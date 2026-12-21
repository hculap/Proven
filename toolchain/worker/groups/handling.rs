// A task is selected by the normal loader. Only an unambiguous immutable
// holder under a successful wire round can suggest a subgroup.
type LiveTask<'l> = (Task<'l>, usize, usize, Option<usize>);

fn member<'l>(job: &LiveTask<'l>) -> Option<crate::carried::ReadyMember<'l>> {
    match job {
        (Task::Cluster(open, part, rank, c), k, 1, None) => Some(crate::carried::ReadyMember {
            open,
            part,
            rank: *rank,
            c: *c,
            k: *k,
        }),
        _ => None,
    }
}

#[derive(Default)]
struct GroupTrace {
    n: std::sync::atomic::AtomicUsize,
    grouped: std::sync::atomic::AtomicUsize,
    bytes: std::sync::atomic::AtomicUsize,
    elapsed: std::sync::atomic::AtomicU64,
}

impl GroupTrace {
    fn accepted(&self, n: usize, bytes: usize, elapsed: std::time::Duration) {
        use std::sync::atomic::Ordering::Relaxed;
        self.n.fetch_add(1, Relaxed);
        self.grouped.fetch_add(n, Relaxed);
        self.bytes.fetch_add(bytes, Relaxed);
        self.elapsed.fetch_add(elapsed.as_nanos() as u64, Relaxed);
    }
    fn show(&self, count: usize, eligible: usize, elapsed: std::time::Duration, rejected: bool) {
        use std::sync::atomic::Ordering::Relaxed;
        eprintln!(
            "sdk-batch-v1 tasks={} eligible={} calls={} grouped={} bytes={} thread_ns={} wall_ns={} rejected={}",
            count,
            eligible,
            self.n.load(Relaxed),
            self.grouped.load(Relaxed),
            self.bytes.load(Relaxed),
            self.elapsed.load(Relaxed),
            elapsed.as_nanos(),
            u8::from(rejected)
        );
    }
}

// Pop only the already ready consecutive SDK peers in precedence order.
// Leftover work is kept for every other hand. A blocked successor can
// never enter this heap until all its predecessor counters reach zero.
fn same_front(
    heap: &mut std::collections::BinaryHeap<(u32, usize)>,
    left: &mut usize,
    first: usize,
    hints: &[bool],
    hands: usize,
    group: &mut Vec<usize>,
) {
    assert!(group.is_empty());
    if !hints[first] {
        return;
    }
    let width = antt_text::session::SDK_WIDTH;
    let reserve = hands.saturating_mul(2);
    while heap.len() > reserve && group.len() < width {
        let at = heap.peek().unwrap().1;
        if !hints[at] {
            break;
        }
        if group.is_empty() {
            group.push(first)
        }
        group.push(heap.pop().unwrap().1);
        *left = left.checked_sub(1).expect("excess SDK selection");
    }
}
