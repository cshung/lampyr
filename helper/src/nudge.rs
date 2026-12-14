// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! Waking a fiber's thread out of the wait in a guest step, so a KILL is
//! taken as soon as it arrives rather than when the step's deadline
//! passes.
//!
//! hyperlight-unikraft's step waits on Tokio (driver.rs) for the guest's
//! host calls, timers and sockets, and a signal does not end that wait.
//! The fiber's thread races its step against a nudge instead, and drops
//! the step when the nudge comes first. Dropping a step during its wait
//! poisons the sandbox, which suits a KILL, since the guest is never run
//! again; the warm pool's restore clears it.
//!
//! So only KILL nudges. A PARK keeps the guest, which a dropped step
//! would leave unusable, so it is not nudged and waits out the step
//! instead: one IDLE_STEP at most, well inside PARK_REACH.
//!
//! A nudge sent while the thread is not waiting is kept until it waits, so
//! none is lost, and many sent before it waits wake it once.

use tokio::sync::Notify;

/// A thread that can be woken while it waits in a step.
#[derive(Default)]
pub struct Nudge(Notify);

impl Nudge {
    /// Wake the thread out of its step's wait, now or as it next waits.
    pub fn nudge(&self) {
        self.0.notify_one();
    }

    /// Returns once nudged.
    pub async fn nudged(&self) {
        self.0.notified().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant};

    /// A thread waiting with a step's deadline far off is woken by a
    /// nudge, and one sent before it waits is not lost.
    #[test]
    fn a_nudge_ends_a_wait_and_is_kept_until_one() {
        let nudge = Arc::new(Nudge::default());
        let theirs = nudge.clone();
        let waiter = thread::spawn(move || {
            let started = Instant::now();
            let woke = crate::driver::block_on(async {
                tokio::select! {
                    () = theirs.nudged() => true,
                    () = tokio::time::sleep(Duration::from_secs(10)) => false,
                }
            })
            .unwrap();
            (woke, started.elapsed())
        });
        thread::sleep(Duration::from_millis(20));
        nudge.nudge();
        let (woke, took) = waiter.join().unwrap();
        assert!(woke, "the wait ran out");
        assert!(took < Duration::from_secs(2), "the wait took {took:?}");

        // Sent before anyone waits, and twice: the next wait ends at once,
        // and only that one.
        nudge.nudge();
        nudge.nudge();
        crate::driver::block_on(nudge.nudged()).unwrap();
        let again = crate::driver::block_on(async {
            tokio::select! {
                () = nudge.nudged() => true,
                () = tokio::time::sleep(Duration::from_millis(50)) => false,
            }
        })
        .unwrap();
        assert!(!again, "one wait took two nudges");
    }
}
