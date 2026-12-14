// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! The Tokio runtime that drives every fiber's guest.
//!
//! hyperlight-unikraft steps a guest as a future: it waits on Tokio for
//! the guest's host calls, timers and sockets, then enters the VM. Each
//! fiber's thread polls its own step with `block_on`, so the VM entries
//! stay on that thread, where the guest's interrupt handle reaches them.
//! One thread of the helper's own runs the runtime's I/O and time drivers,
//! which wake those steps, so one runtime serves every fiber, and a
//! sandbox the warm pool hands from one fiber's thread to another's keeps
//! its driver.
//!
//! A current-thread runtime on a thread started here, not a multi-thread
//! runtime: Tokio starts a multi-thread runtime's workers itself, and one
//! whose later worker fails to start can hang with the first running, so
//! CLONE would wait for good. Here the one thread either starts or is an
//! error.

use std::future::Future;
use std::sync::{Mutex, OnceLock, PoisonError};

use tokio::runtime::Handle;

static DRIVER: OnceLock<Handle> = OnceLock::new();
/// Held while the driver starts, so two fibers' threads never start two.
static STARTING: Mutex<()> = Mutex::new(());

/// Drive `future` to completion on the calling thread. Not to be called
/// from inside the runtime itself. Fails only when the driver cannot be
/// started (no threads or descriptors left), which the next call tries
/// again, so that fiber is answered with an error rather than left
/// unanswered.
pub fn block_on<F: Future>(future: F) -> std::io::Result<F::Output> {
    Ok(driver()?.block_on(future))
}

fn driver() -> std::io::Result<&'static Handle> {
    if let Some(handle) = DRIVER.get() {
        return Ok(handle);
    }
    let _starting = STARTING.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(handle) = DRIVER.get() {
        return Ok(handle);
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let handle = runtime.handle().clone();
    // A current-thread runtime's I/O and timers are driven only by the
    // thread in its own block_on; the fibers' Handle::block_on rely on
    // this one being there for the life of the process. If the thread
    // cannot start, the runtime is dropped with the closure.
    std::thread::Builder::new()
        .name("hluk-driver".into())
        .spawn(move || runtime.block_on(std::future::pending::<()>()))?;
    Ok(DRIVER.get_or_init(|| handle))
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    /// Timers fire for futures polled on threads other than the driver's,
    /// from many at once, as fibers' steps are.
    #[test]
    fn steps_on_other_threads_are_woken_by_the_driver() {
        let started = Instant::now();
        let threads: Vec<_> = (0..8)
            .map(|_| {
                std::thread::spawn(|| {
                    super::block_on(async { tokio::time::sleep(Duration::from_millis(20)).await })
                        .unwrap();
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}
