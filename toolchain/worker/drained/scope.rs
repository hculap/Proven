// Installed only in the separately identified ticket image. The report
// owns one scope across the kernel-thread join. Each scheduler callback owns
// another. Concurrent reports or callbacks keep the same cache.
static FOUND: Mutex<Option<Found>> = Mutex::new(None);
static SCOPES: Mutex<usize> = Mutex::new(0);

/// A lifetime for the ticket image's memory readings.
#[must_use]
pub struct MeterScope(());

/// Keep the existing memory budget and the meter's normal in-report reuse.
pub fn meter_scope() -> MeterScope {
    let mut scopes = SCOPES.lock().expect("poisoned meter scope");
    assert!(
        *scopes != 0 || matches!(FOUND.try_lock(), Ok(found) if found.is_none()),
        "unclean meter start"
    );
    *scopes = scopes.checked_add(1).expect("too many meter scopes");
    MeterScope(())
}

impl Drop for MeterScope {
    fn drop(&mut self) {
        let mut scopes = SCOPES.lock().unwrap_or_else(PoisonError::into_inner);
        *scopes = scopes.checked_sub(1).expect("unbalanced meter scope");
        if *scopes == 0 {
            // Hold SCOPES until the owning Arc has been released. A new
            // report cannot inherit a prior cgroup path or File. No raw FD.
            let previous = FOUND.lock().unwrap_or_else(PoisonError::into_inner).take();
            drop(previous);
        }
    }
}
