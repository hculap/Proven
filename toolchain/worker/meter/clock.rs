// Engineering instrumentation. These values do not enter the checker.
// Reports total thread wall time, including blocked time, with and without
// other named sections nested on that same thread. Workers can overlap.
use std::cell::Cell;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Instant;

static ENABLED: OnceLock<bool> = OnceLock::new();
fn enabled() -> bool {
    *ENABLED.get_or_init(|| std::env::var_os("PROVEN_PHASES").is_some())
}

thread_local! {
    static CHILDREN_NS: Cell<u64> = const { Cell::new(0) };
}

#[derive(Default)]
struct Count {
    entered: AtomicU64,
    inclusive: AtomicU64,
    exclusive: AtomicU64,
}

static COUNTS: [Count; NAMES.len()] = [const {
    Count {
        entered: AtomicU64::new(0),
        inclusive: AtomicU64::new(0),
        exclusive: AtomicU64::new(0),
    }
}; NAMES.len()];

pub(crate) struct Span {
    name: usize,
    before: u64,
    start: Instant,
}

#[inline]
pub(crate) fn begin(name: usize) -> Option<Span> {
    enabled().then(|| Span {
        name,
        before: CHILDREN_NS.with(|children| children.replace(0)),
        start: Instant::now(),
    })
}

impl Drop for Span {
    fn drop(&mut self) {
        let nanos = self.start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        let other = CHILDREN_NS.with(|kids| kids.replace(self.before.saturating_add(nanos)));
        let record = &COUNTS[self.name];
        record.entered.fetch_add(1, Relaxed);
        record.inclusive.fetch_add(nanos, Relaxed);
        record.exclusive.fetch_add(nanos.saturating_sub(other), Relaxed);
    }
}

pub(crate) struct End;
impl Drop for End {
    fn drop(&mut self) {
        if enabled() {
            use std::io::Write;
            let mut out = std::io::stderr().lock();
            for (name, count) in NAMES.iter().zip(COUNTS.iter()) {
                let calls = count.entered.load(Relaxed);
                if calls > 0 {
                    let _ = writeln!(
                        out,
                        "profile-v1 {name} {calls} {} {}",
                        count.inclusive.load(Relaxed),
                        count.exclusive.load(Relaxed)
                    );
                }
            }
        }
    }
}
