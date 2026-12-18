// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! Warm pre-restored sandboxes for fresh clones.
//!
//! When a serving clone ends cleanly on `KILL`, its [`AppSandbox`] is
//! restored in place to the pre-application template [`Snapshot`]
//! (`AppSandbox::restore`) instead of unmapping guest memory and destroying
//! the KVM VM. The next `CLONE` updates `/run/fiberd` and guest environment
//! variables (`PORT`, `LAMPYR_FIBER_ID`) and starts the application on the
//! already-restored VM, preserving full userspace RNG and state isolation.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use hyperlight_unikraft::hyperlight_host::hypervisor::InterruptHandle;
use hyperlight_unikraft::{AppSandbox, Snapshot};

use crate::log::log;
use crate::ports::Claim;
use crate::restores::{Restores, Slot};

/// Maximum pre-restored sandboxes retained when idle, bounding idle guest
/// memory while covering normal concurrent bursts.
pub const DEFAULT_MAX_IDLE: usize = 8;

/// Upper bound accepted by `--warm-pool` so a misconfigured template argument
/// cannot retain an unbounded number of idle guest mappings.
pub const MAX_WARM_POOL: usize = 64;

/// Idle time before a warm sandbox is dropped so its guest memory mapping
/// leaves the grant's cgroup once burst traffic subsides.
const IDLE_TTL: Duration = Duration::from_secs(15);

/// Background sweep cadence for idle expiry and cgroup memory pressure.
const REAP_INTERVAL: Duration = Duration::from_secs(1);

/// Maximum time `take_until` waits for an in-flight background reset before
/// falling back to a foreground cold restore.
const MAX_WARM_WAIT: Duration = Duration::from_millis(250);

/// Poll interval while `take_until` checks whether `KILL` arrived.
const CANCEL_POLL: Duration = Duration::from_millis(10);

/// Drain warm slots well below fiberd's DefaultPSIShed (10.0%) and
/// DefaultPSIPark (25.0%) watermarks so pooled VMs never cause shedding,
/// session parking, or grant yields.
const MAX_CGROUP_PSI_AVG10: f64 = 5.0;

/// RAII owner of one warm slot's `/run/fiberd` scratch directory so any
/// early error drop removes the directory after the sandbox unmounts.
pub struct WarmScratch(PathBuf);

impl WarmScratch {
    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

impl Drop for WarmScratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A pre-restored guest waiting at its pre-application snapshot boundary.
/// Field order ensures `sandbox` unmounts before `scratch` is deleted.
pub struct WarmSlot {
    pub sandbox: AppSandbox,
    pub base_snapshot: Arc<Snapshot>,
    pub port: Claim,
    pub scratch: WarmScratch,
}

#[cfg_attr(test, allow(clippy::large_enum_variant))]
enum ParkedPayload {
    Real(WarmSlot),
    #[cfg(test)]
    Test {
        port: u16,
        on_drop: Box<dyn FnOnce() + Send>,
    },
}

impl ParkedPayload {
    fn port(&self) -> u16 {
        match self {
            Self::Real(slot) => slot.port.port,
            #[cfg(test)]
            Self::Test { port, .. } => *port,
        }
    }

    fn into_warm_slot(self) -> Option<WarmSlot> {
        match self {
            Self::Real(slot) => Some(slot),
            #[cfg(test)]
            Self::Test { .. } => None,
        }
    }

    fn destroy(self) {
        match self {
            Self::Real(slot) => drop_slot(slot),
            #[cfg(test)]
            Self::Test { on_drop, .. } => on_drop(),
        }
    }
}

struct ParkedSlot {
    slot: ParkedPayload,
    parked_at: Instant,
}

struct ResetKillGate {
    evicted: AtomicBool,
    handle: Mutex<Option<Arc<dyn InterruptHandle>>>,
}

impl ResetKillGate {
    fn new(interrupt: Arc<dyn InterruptHandle>) -> Arc<Self> {
        Arc::new(Self {
            evicted: AtomicBool::new(false),
            handle: Mutex::new(Some(interrupt)),
        })
    }

    #[cfg(test)]
    fn empty_for_test() -> Arc<Self> {
        Arc::new(Self {
            evicted: AtomicBool::new(false),
            handle: Mutex::new(None),
        })
    }

    fn disarm(&self) {
        *self.handle.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn kill_now(&self) {
        self.evicted.store(true, Ordering::SeqCst);
        let guard = self.handle.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(h) = guard.as_ref() {
            h.kill();
        }
    }

    fn kill_async(self: &Arc<Self>) {
        self.evicted.store(true, Ordering::SeqCst);
        let gate = Arc::clone(self);
        if thread::Builder::new()
            .name("warm-preempt".into())
            .spawn(move || gate.kill_now())
            .is_err()
        {
            self.kill_now();
        }
    }
}

struct RestoringSlot {
    id: u64,
    port: u16,
    evicted: bool,
    gate: Arc<ResetKillGate>,
}

#[derive(Default)]
struct PoolState {
    closed: bool,
    idle: Vec<ParkedSlot>,
    restoring: Vec<RestoringSlot>,
    draining_ports: Vec<u16>,
    last_pressure_log: Option<Instant>,
    last_stats_log: Option<(Instant, WarmStats)>,
}

/// Pool of pre-restored sandboxes for one helper's template.
#[derive(Clone)]
pub struct WarmPool {
    inner: Arc<Inner>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WarmStats {
    pub hits: u64,
    pub misses: u64,
    pub ready: u64,
    pub pressure_skips: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WarmMetricsSnapshot {
    pub idle_slots: usize,
    pub restoring_slots: usize,
    pub draining_slots: usize,
    pub slot_limit: usize,
    pub hits: u64,
    pub misses: u64,
    pub ready: u64,
    pub pressure_skips: u64,
}

struct Inner {
    root: PathBuf,
    max_idle: usize,
    restores: Restores,
    next_id: AtomicU64,
    hits: AtomicU64,
    misses: AtomicU64,
    ready: AtomicU64,
    pressure_skips: AtomicU64,
    state: Mutex<PoolState>,
    wake: Condvar,
    reaper: Mutex<Option<JoinHandle<()>>>,
}

impl WarmPool {
    pub fn new(root: PathBuf, max_idle: usize, restores: Restores) -> Self {
        Self::new_with_spawner(root, max_idle, restores, |f| {
            thread::Builder::new().name("warm-reaper".into()).spawn(f)
        })
    }

    fn new_with_spawner(
        root: PathBuf,
        max_idle: usize,
        restores: Restores,
        spawn_reaper: impl FnOnce(Box<dyn FnOnce() + Send>) -> std::io::Result<JoinHandle<()>>,
    ) -> Self {
        let inner = Arc::new(Inner {
            root,
            max_idle,
            restores,
            next_id: AtomicU64::new(0),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            ready: AtomicU64::new(0),
            pressure_skips: AtomicU64::new(0),
            state: Mutex::new(PoolState::default()),
            wake: Condvar::new(),
            reaper: Mutex::new(None),
        });
        if max_idle > 0 {
            let bg = Arc::clone(&inner);
            match spawn_reaper(Box::new(move || reap_loop(bg))) {
                Ok(handle) => {
                    *inner.reaper.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
                }
                Err(err) => {
                    log!("helper: warm pool disabled: reaper thread failed: {err}");
                    inner.state.lock().unwrap_or_else(|e| e.into_inner()).closed = true;
                }
            }
        }
        Self { inner }
    }

    /// Allocate a dedicated `/run/fiberd` mount directory for a slot that
    /// may outlive one fiber incarnation.
    pub fn new_scratch_dir(&self) -> Result<WarmScratch> {
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let dir = self.inner.root.join(format!("slot-{id}"));
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("create warm slot directory {}", dir.display()))?;
        Ok(WarmScratch(dir))
    }

    pub fn stats(&self) -> WarmStats {
        WarmStats {
            hits: self.inner.hits.load(Ordering::Relaxed),
            misses: self.inner.misses.load(Ordering::Relaxed),
            ready: self.inner.ready.load(Ordering::Relaxed),
            pressure_skips: self.inner.pressure_skips.load(Ordering::Relaxed),
        }
    }

    pub fn metrics_snapshot(&self) -> WarmMetricsSnapshot {
        let (idle_slots, restoring_slots, draining_slots, closed) = {
            let state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            (
                state.idle.len(),
                state.restoring.len(),
                state.draining_ports.len(),
                state.closed,
            )
        };
        let stats = self.stats();
        WarmMetricsSnapshot {
            idle_slots,
            restoring_slots,
            draining_slots,
            slot_limit: if closed { 0 } else { self.inner.max_idle },
            hits: stats.hits,
            misses: stats.misses,
            ready: stats.ready,
            pressure_skips: stats.pressure_skips,
        }
    }

    pub fn record_hit(&self) {
        self.inner.hits.fetch_add(1, Ordering::Relaxed);
    }

    /// Take a pre-restored slot from the idle pool, waiting briefly if a
    /// background reset is already in flight while preserving at least half
    /// the remaining budget for cold restore and aborting on cancellation.
    pub fn take_until(&self, until: Instant, cancelled: impl Fn() -> bool) -> Option<WarmSlot> {
        let start = Instant::now();
        let budget = warm_wait_budget(start, until);
        let wait_cap = start + budget;
        let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if cancelled() {
                return None;
            }
            if let Some(parked) = state.idle.pop() {
                let port = parked.slot.port();
                if crate::ports::unbound(port) {
                    if let Some(slot) = parked.slot.into_warm_slot() {
                        return Some(slot);
                    }
                    continue;
                }
                state.draining_ports.push(port);
                drop(state);
                parked.slot.destroy();
                state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(pos) = state.draining_ports.iter().position(|&p| p == port) {
                    state.draining_ports.swap_remove(pos);
                }
                self.inner.wake.notify_all();
                continue;
            }
            let now = Instant::now();
            if state.closed || state.restoring.is_empty() || now >= wait_cap {
                self.inner.misses.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            let step = wait_cap.saturating_duration_since(now).min(CANCEL_POLL);
            let (guard, _) = self
                .inner
                .wake
                .wait_timeout(state, step)
                .unwrap_or_else(|e| e.into_inner());
            state = guard;
        }
    }

    /// Reserve a background reset entry and its foreground-yielding restore
    /// permit before `EXITED` is written on the control channel so an
    /// immediate `CLONE` neither races `try_background` nor sees an
    /// untracked port.
    pub fn reserve_restore(
        &self,
        port: u16,
        interrupt: Arc<dyn InterruptHandle>,
    ) -> Option<(u64, Slot)> {
        self.reserve_restore_with_gate(port, ResetKillGate::new(interrupt), cgroup_under_pressure())
    }

    fn reserve_restore_with_gate(
        &self,
        port: u16,
        gate: Arc<ResetKillGate>,
        under_pressure: bool,
    ) -> Option<(u64, Slot)> {
        if self.inner.max_idle == 0 {
            return None;
        }
        {
            let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.closed || state.idle.len() + state.restoring.len() >= self.inner.max_idle {
                return None;
            }
            if under_pressure {
                let skips = self.inner.pressure_skips.fetch_add(1, Ordering::Relaxed) + 1;
                let now = Instant::now();
                let should_log = state
                    .last_pressure_log
                    .is_none_or(|t| now.saturating_duration_since(t) >= IDLE_TTL);
                if should_log {
                    state.last_pressure_log = Some(now);
                    drop(state);
                    log!(
                        "helper: warm slot {port} skipped under memory pressure (pressure_skips={skips})"
                    );
                }
                return None;
            }
        }
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let preempt_gate = Arc::clone(&gate);
        let inner_weak = Arc::downgrade(&self.inner);
        let slot = self
            .inner
            .restores
            .try_background_preemptible(Arc::new(move || {
                preempt_gate.evicted.store(true, Ordering::SeqCst);
                if let Some(inner) = inner_weak.upgrade() {
                    let mut state = inner.state.lock().unwrap_or_else(|e| e.into_inner());
                    for r in &mut state.restoring {
                        if r.id == id {
                            r.evicted = true;
                        }
                    }
                    inner.wake.notify_all();
                }
                preempt_gate.kill_async();
            }))?;
        let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.closed || state.idle.len() + state.restoring.len() >= self.inner.max_idle {
            return None;
        }
        state.restoring.push(RestoringSlot {
            id,
            port,
            evicted: gate.evicted.load(Ordering::SeqCst),
            gate,
        });
        Some((id, slot))
    }

    /// Whether a reserved reset is still active (not closed or evicted).
    pub fn is_restore_active(&self, id: u64) -> bool {
        if cgroup_under_pressure() {
            return false;
        }
        let state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        !state.closed
            && state
                .restoring
                .iter()
                .any(|r| r.id == id && !r.evicted && !r.gate.evicted.load(Ordering::SeqCst))
    }

    /// Complete an in-flight background reset and either park `slot` in the
    /// idle pool or drop it before removing its `restoring` entry so
    /// `evict_port` and `clear` never wake before the port and scratch
    /// directory are released.
    pub fn finish_restore(&self, id: u64, slot: Option<WarmSlot>) {
        self.finish_restore_payload(id, slot.map(ParkedPayload::Real));
    }

    fn finish_restore_payload(&self, id: u64, slot: Option<ParkedPayload>) {
        let gate = {
            let state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            state
                .restoring
                .iter()
                .find(|r| r.id == id)
                .map(|r| Arc::clone(&r.gate))
        };
        if let Some(gate) = &gate {
            gate.disarm();
        }
        let under_pressure = slot.is_some() && cgroup_under_pressure();
        let overflow = {
            let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            let evicted = state
                .restoring
                .iter()
                .find(|r| r.id == id)
                .is_some_and(|r| r.evicted || r.gate.evicted.load(Ordering::SeqCst));
            match slot {
                Some(slot)
                    if !evicted
                        && !under_pressure
                        && !state.closed
                        && state.idle.len() < self.inner.max_idle =>
                {
                    if let Some(pos) = state.restoring.iter().position(|r| r.id == id) {
                        state.restoring.swap_remove(pos);
                    }
                    let parked_port = slot.port();
                    state.idle.push(ParkedSlot {
                        slot,
                        parked_at: Instant::now(),
                    });
                    let idle_len = state.idle.len();
                    let ready = self.inner.ready.fetch_add(1, Ordering::Relaxed) + 1;
                    let stats = WarmStats {
                        hits: self.inner.hits.load(Ordering::Relaxed),
                        misses: self.inner.misses.load(Ordering::Relaxed),
                        ready,
                        pressure_skips: self.inner.pressure_skips.load(Ordering::Relaxed),
                    };
                    let now = Instant::now();
                    let log_periodic = state.last_stats_log.is_none_or(|(last_at, last_stats)| {
                        now.saturating_duration_since(last_at) >= IDLE_TTL && last_stats != stats
                    });
                    if log_periodic {
                        state.last_stats_log = Some((now, stats));
                    }
                    self.inner.wake.notify_all();
                    drop(state);
                    if cgroup_check_ignored() || log_periodic {
                        log!(
                            "helper: warm slot {parked_port} ready (idle={idle_len}, ready={}, hits={}, misses={}, pressure_skips={})",
                            stats.ready,
                            stats.hits,
                            stats.misses,
                            stats.pressure_skips
                        );
                    }
                    return;
                }
                other => {
                    if let Some(pos) = state.restoring.iter().position(|r| r.id == id) {
                        state.restoring.swap_remove(pos);
                    }
                    if let Some(ref s) = other {
                        state.draining_ports.push(s.port());
                    } else {
                        self.inner.wake.notify_all();
                    }
                    other
                }
            }
        };
        if let Some(slot) = overflow {
            let mut log_drop = false;
            let mut skips = 0;
            let slot_port = slot.port();
            if under_pressure {
                skips = self.inner.pressure_skips.fetch_add(1, Ordering::Relaxed) + 1;
                let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
                let now = Instant::now();
                if state
                    .last_pressure_log
                    .is_none_or(|t| now.saturating_duration_since(t) >= IDLE_TTL)
                {
                    state.last_pressure_log = Some(now);
                    log_drop = true;
                }
            }
            if log_drop {
                log!(
                    "helper: warm slot {slot_port} dropped under memory pressure (pressure_skips={skips})"
                );
            }
            destroy_tracked(&self.inner, slot);
        }
    }

    /// Evict any idle, draining, or in-flight warm slot holding `port` so a
    /// parked fiber can reclaim its saved listener port on `RESUME`.
    pub fn evict_port(&self, port: u16) {
        let (dropped, gates, mut wait_needed) = {
            let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            let other_draining = state.draining_ports.contains(&port);
            let mut dropped = Vec::new();
            let mut i = 0;
            while i < state.idle.len() {
                if state.idle[i].slot.port() == port {
                    let slot = state.idle.swap_remove(i).slot;
                    state.draining_ports.push(port);
                    dropped.push(slot);
                } else {
                    i += 1;
                }
            }
            let mut gates = Vec::new();
            for r in &mut state.restoring {
                if r.port == port {
                    r.evicted = true;
                    gates.push(Arc::clone(&r.gate));
                }
            }
            let wait_needed = !gates.is_empty() || other_draining;
            (dropped, gates, wait_needed)
        };
        for gate in &gates {
            gate.kill_now();
        }
        for slot in dropped {
            destroy_tracked(&self.inner, slot);
            wait_needed = true;
        }
        if wait_needed {
            loop {
                let late_idle = {
                    let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
                    while state.restoring.iter().any(|r| r.port == port)
                        || state.draining_ports.contains(&port)
                    {
                        let active_gates: Vec<_> = state
                            .restoring
                            .iter()
                            .filter(|r| r.port == port)
                            .map(|r| Arc::clone(&r.gate))
                            .collect();
                        drop(state);
                        for gate in &active_gates {
                            gate.kill_now();
                        }
                        state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
                        if !state.restoring.iter().any(|r| r.port == port)
                            && !state.draining_ports.contains(&port)
                        {
                            break;
                        }
                        let (guard, _) = self
                            .inner
                            .wake
                            .wait_timeout(state, Duration::from_millis(10))
                            .unwrap_or_else(|e| e.into_inner());
                        state = guard;
                    }
                    let mut late = Vec::new();
                    let mut i = 0;
                    while i < state.idle.len() {
                        if state.idle[i].slot.port() == port {
                            let slot = state.idle.swap_remove(i).slot;
                            state.draining_ports.push(port);
                            late.push(slot);
                        } else {
                            i += 1;
                        }
                    }
                    late
                };
                if late_idle.is_empty() {
                    break;
                }
                for slot in late_idle {
                    destroy_tracked(&self.inner, slot);
                }
            }
        }
    }

    /// Evict one warm slot when the port range has no free ports left.
    pub fn evict_one(&self) -> bool {
        let target_port = {
            let state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            state
                .idle
                .last()
                .map(|p| p.slot.port())
                .or_else(|| {
                    state
                        .restoring
                        .iter()
                        .rev()
                        .find(|r| !r.evicted && !r.gate.evicted.load(Ordering::SeqCst))
                        .map(|r| r.port)
                })
                .or_else(|| state.restoring.last().map(|r| r.port))
                .or_else(|| state.draining_ports.last().copied())
        };
        if let Some(port) = target_port {
            self.evict_port(port);
            true
        } else {
            false
        }
    }

    #[cfg(test)]
    pub(crate) fn push_draining_for_test(&self, port: u16) {
        self.inner.state.lock().unwrap().draining_ports.push(port);
    }

    #[cfg(test)]
    pub(crate) fn finish_draining_for_test(&self, port: u16) {
        let mut state = self.inner.state.lock().unwrap();
        if let Some(pos) = state.draining_ports.iter().position(|&p| p == port) {
            state.draining_ports.swap_remove(pos);
        }
        self.inner.wake.notify_all();
    }

    /// Drop every idle sandbox on helper shutdown so scratch directories
    /// and ports are cleaned up deterministically.
    pub fn clear(&self) {
        let (drained, gates, mut wait_draining) = {
            let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            state.closed = true;
            let other_draining = !state.draining_ports.is_empty();
            let mut gates = Vec::new();
            for r in &mut state.restoring {
                r.evicted = true;
                gates.push(Arc::clone(&r.gate));
            }
            let drained = std::mem::take(&mut state.idle);
            for parked in &drained {
                state.draining_ports.push(parked.slot.port());
            }
            let wait_draining = !gates.is_empty() || other_draining;
            self.inner.wake.notify_all();
            (drained, gates, wait_draining)
        };
        for gate in &gates {
            gate.kill_now();
        }
        for parked in drained {
            destroy_tracked(&self.inner, parked.slot);
            wait_draining = true;
        }
        if wait_draining {
            loop {
                let late_idle = {
                    let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
                    while !state.restoring.is_empty() || !state.draining_ports.is_empty() {
                        let active_gates: Vec<_> = state
                            .restoring
                            .iter()
                            .map(|r| Arc::clone(&r.gate))
                            .collect();
                        drop(state);
                        for gate in &active_gates {
                            gate.kill_now();
                        }
                        state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
                        if state.restoring.is_empty() && state.draining_ports.is_empty() {
                            break;
                        }
                        let (guard, _) = self
                            .inner
                            .wake
                            .wait_timeout(state, Duration::from_millis(10))
                            .unwrap_or_else(|e| e.into_inner());
                        state = guard;
                    }
                    let late = std::mem::take(&mut state.idle);
                    for parked in &late {
                        state.draining_ports.push(parked.slot.port());
                    }
                    late
                };
                if late_idle.is_empty() {
                    break;
                }
                for parked in late_idle {
                    destroy_tracked(&self.inner, parked.slot);
                }
            }
        }
        let handle = self
            .inner
            .reaper
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(handle) = handle {
            let _ = handle.join();
        }
        let stats = self.stats();
        if stats.ready > 0 || stats.hits > 0 || stats.misses > 0 || stats.pressure_skips > 0 {
            log!(
                "helper: warm pool closed (hits={}, misses={}, ready={}, pressure_skips={})",
                stats.hits,
                stats.misses,
                stats.ready,
                stats.pressure_skips
            );
        }
    }
}

fn destroy_tracked(inner: &Inner, slot: ParkedPayload) {
    let port = slot.port();
    slot.destroy();
    let mut state = inner.state.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(pos) = state.draining_ports.iter().position(|&p| p == port) {
        state.draining_ports.swap_remove(pos);
    }
    inner.wake.notify_all();
}

fn warm_wait_budget(now: Instant, until: Instant) -> Duration {
    MAX_WARM_WAIT.min(until.saturating_duration_since(now) / 2)
}

fn reap_loop(inner: Arc<Inner>) {
    loop {
        let (expired, pressured) = {
            let mut state = inner.state.lock().unwrap_or_else(|e| e.into_inner());
            while !state.closed && state.idle.is_empty() {
                state = inner.wake.wait(state).unwrap_or_else(|e| e.into_inner());
            }
            if state.closed {
                return;
            }
            let (guard, _) = inner
                .wake
                .wait_timeout(state, REAP_INTERVAL)
                .unwrap_or_else(|e| e.into_inner());
            state = guard;
            if state.closed {
                return;
            }
            let (expired, pressured) = if cgroup_under_pressure() {
                (std::mem::take(&mut state.idle), true)
            } else {
                let now = Instant::now();
                let mut expired = Vec::new();
                let mut i = 0;
                while i < state.idle.len() {
                    if now.saturating_duration_since(state.idle[i].parked_at) >= IDLE_TTL {
                        expired.push(state.idle.swap_remove(i));
                    } else {
                        i += 1;
                    }
                }
                (expired, false)
            };
            for parked in &expired {
                state.draining_ports.push(parked.slot.port());
            }
            (expired, pressured)
        };
        if pressured && !expired.is_empty() {
            let skips = inner
                .pressure_skips
                .fetch_add(expired.len() as u64, Ordering::Relaxed)
                + expired.len() as u64;
            log!(
                "helper: warm pool drained {} idle slot(s) under memory pressure (pressure_skips={skips})",
                expired.len()
            );
        }
        for parked in expired {
            destroy_tracked(&inner, parked.slot);
        }
    }
}

const CGROUP_ROOT: &str = "/sys/fs/cgroup";

fn self_cgroup_dir() -> Option<&'static Path> {
    static DIR: OnceLock<Option<PathBuf>> = OnceLock::new();
    DIR.get_or_init(|| {
        let text = std::fs::read_to_string("/proc/self/cgroup").ok()?;
        for line in text.lines() {
            if let Some(rel) = line.strip_prefix("0::") {
                let trimmed = rel.trim().trim_start_matches('/');
                let candidate = if trimmed.is_empty() {
                    PathBuf::from(CGROUP_ROOT)
                } else {
                    Path::new(CGROUP_ROOT).join(trimmed)
                };
                if candidate.is_dir() {
                    return Some(candidate);
                }
            }
        }
        None
    })
    .as_deref()
}

/// Returns true when the helper's cgroup or any ancestor up to `/sys/fs/cgroup`
/// (such as fiberd's `<grant>` cgroup above `fibers/zygote`) has elevated
/// memory PSI or has consumed >=75% of its `memory.high` / `memory.max`
/// ceiling, ensuring warm VMs yield memory before fiberd's pressure ladder acts.
fn cgroup_check_ignored() -> bool {
    static IGNORE: OnceLock<bool> = OnceLock::new();
    *IGNORE.get_or_init(|| {
        std::env::var_os("LAMPYR_HELPER_WARM_IGNORE_CGROUP")
            .is_some_and(|v| v == "1" || v == "true")
    })
}

fn cgroup_under_pressure() -> bool {
    if cgroup_check_ignored() {
        return false;
    }
    let Some(leaf) = self_cgroup_dir() else {
        return false;
    };
    cgroup_tree_under_pressure(leaf, Path::new(CGROUP_ROOT))
}

fn cgroup_tree_under_pressure(leaf: &Path, root: &Path) -> bool {
    let mut current = Some(leaf);
    while let Some(dir) = current {
        if let Ok(psi) = std::fs::read_to_string(dir.join("memory.pressure"))
            && parse_some_avg10(&psi).is_some_and(|avg| avg >= MAX_CGROUP_PSI_AVG10)
        {
            return true;
        }
        let limit = ["memory.high", "memory.max"]
            .into_iter()
            .filter_map(|name| std::fs::read_to_string(dir.join(name)).ok())
            .filter_map(|raw| raw.trim().parse::<u128>().ok())
            .filter(|&v| v > 0)
            .min();
        if let Some(limit) = limit
            && let Some(working_set) = cgroup_working_set_bytes(dir)
            && working_set.saturating_mul(4) >= limit.saturating_mul(3)
        {
            return true;
        }
        if dir == root {
            break;
        }
        current = dir.parent();
    }
    false
}

/// Non-reclaimable working set in `dir`: `memory.current - inactive_file`
/// (matching kubelet's working-set definition) so snapshot file page cache
/// does not falsely trip the 75% ceiling before PSI rises.
fn cgroup_working_set_bytes(dir: &Path) -> Option<u128> {
    let cur = std::fs::read_to_string(dir.join("memory.current"))
        .ok()?
        .trim()
        .parse::<u128>()
        .ok()?;
    let inactive_file = std::fs::read_to_string(dir.join("memory.stat"))
        .ok()
        .and_then(|stat| parse_memory_stat_field(&stat, "inactive_file"))
        .unwrap_or(0);
    Some(cur.saturating_sub(inactive_file))
}

fn parse_memory_stat_field(stat: &str, key: &str) -> Option<u128> {
    for line in stat.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some(key) {
            return parts.next()?.parse::<u128>().ok();
        }
    }
    None
}

fn parse_some_avg10(psi: &str) -> Option<f64> {
    for line in psi.lines() {
        let Some(rest) = line.strip_prefix("some ") else {
            continue;
        };
        for field in rest.split_whitespace() {
            if let Some(val) = field.strip_prefix("avg10=") {
                return val.parse::<f64>().ok();
            }
        }
    }
    None
}

pub fn drop_slot(slot: WarmSlot) {
    drop(slot);
}

fn remove_if_exists(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// Replace `incarnation` and optional `payload` in `scratch` before a
/// pre-restored guest serves its next fiber.
pub fn write_incarnation(scratch: &Path, incarnation: &[u8], payload: &[u8]) -> Result<()> {
    std::fs::create_dir_all(scratch)?;
    let payload_path = scratch.join("payload");
    remove_if_exists(&payload_path).context("remove stale warm payload")?;
    std::fs::write(scratch.join("incarnation"), incarnation)?;
    if !payload.is_empty() {
        std::fs::write(payload_path, payload)?;
    }
    Ok(())
}

/// Remove incarnation artifacts from `scratch` while a slot sits idle.
pub fn clear_incarnation(scratch: &Path) -> Result<()> {
    remove_if_exists(&scratch.join("incarnation")).context("clear warm incarnation")?;
    remove_if_exists(&scratch.join("payload")).context("clear warm payload")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ancestor_grant_ceiling_triggers_pressure_when_zygote_leaf_is_max() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let grant = root.join("grant-1");
        let leaf = grant.join("fibers").join("zygote");
        std::fs::create_dir_all(&leaf).unwrap();

        // Leaf has unlimited memory.max ("max"), matching fiberd's zygote cgroup.
        std::fs::write(leaf.join("memory.max"), "max\n").unwrap();
        std::fs::write(leaf.join("memory.current"), "100\n").unwrap();

        // Grant ancestor holds memory.high = 1000 and current = 500 (50% < 75%).
        std::fs::write(grant.join("memory.high"), "1000\n").unwrap();
        std::fs::write(grant.join("memory.max"), "1200\n").unwrap();
        std::fs::write(grant.join("memory.current"), "500\n").unwrap();
        assert!(!cgroup_tree_under_pressure(&leaf, root));

        // Grant reaches 750 / 1000 (75% of memory.high): warm pool must yield.
        std::fs::write(grant.join("memory.current"), "750\n").unwrap();
        assert!(cgroup_tree_under_pressure(&leaf, root));
    }

    #[test]
    fn reclaimable_inactive_file_cache_does_not_trigger_cgroup_pressure() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let grant = root.join("grant-cache");
        let leaf = grant.join("fibers").join("zygote");
        std::fs::create_dir_all(&leaf).unwrap();

        std::fs::write(leaf.join("memory.max"), "max\n").unwrap();
        std::fs::write(leaf.join("memory.current"), "100\n").unwrap();

        // memory.current is 850 / 1000 (85%), but 450 is reclaimable inactive_file
        // page cache from unpacking the snapshot (working set = 400 < 750).
        std::fs::write(grant.join("memory.high"), "1000\n").unwrap();
        std::fs::write(grant.join("memory.current"), "850\n").unwrap();
        std::fs::write(grant.join("memory.stat"), "anon 400\ninactive_file 450\n").unwrap();
        assert!(
            !cgroup_tree_under_pressure(&leaf, root),
            "reclaimable inactive_file cache falsely triggered cgroup pressure"
        );

        // Once working set (900 - 140 = 760) reaches >=75% of 1000, pressure triggers.
        std::fs::write(grant.join("memory.current"), "900\n").unwrap();
        std::fs::write(grant.join("memory.stat"), "anon 760\ninactive_file 140\n").unwrap();
        assert!(cgroup_tree_under_pressure(&leaf, root));
    }

    #[test]
    fn pool_counts_misses_and_pressure_skips() {
        let tmp = tempfile::tempdir().unwrap();
        let pool = WarmPool::new(tmp.path().join("warm"), 8, Restores::new(2));
        assert!(
            pool.take_until(Instant::now() + Duration::from_millis(10), || false)
                .is_none()
        );
        assert_eq!(pool.stats().misses, 1);
        assert!(
            pool.reserve_restore_with_gate(19991, ResetKillGate::empty_for_test(), true)
                .is_none()
        );
        assert_eq!(pool.stats().pressure_skips, 1);
    }

    #[test]
    fn incarnation_cleanup_fails_closed_on_non_missing_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let scratch = tmp.path();

        clear_incarnation(scratch).unwrap();
        write_incarnation(scratch, b"{}", b"hello").unwrap();
        assert_eq!(std::fs::read(scratch.join("payload")).unwrap(), b"hello");

        write_incarnation(scratch, b"{}", b"").unwrap();
        assert!(!scratch.join("payload").exists());

        std::fs::create_dir(scratch.join("payload")).unwrap();
        assert!(write_incarnation(scratch, b"{}", b"").is_err());
        assert!(clear_incarnation(scratch).is_err());
    }

    #[test]
    fn pool_disables_itself_when_reaper_thread_cannot_start() {
        let tmp = tempfile::tempdir().unwrap();
        let pool = WarmPool::new_with_spawner(tmp.path().join("warm"), 8, Restores::new(2), |_f| {
            Err(std::io::Error::from_raw_os_error(libc::EAGAIN))
        });
        assert!(
            pool.inner.state.lock().unwrap().closed,
            "pool remained enabled after reaper thread failed to spawn"
        );
    }

    #[test]
    fn evict_one_waits_for_draining_port_release() {
        let tmp = tempfile::tempdir().unwrap();
        let pool = WarmPool::new(tmp.path().join("warm"), 8, Restores::new(2));
        let ports = crate::ports::Ports::new(19992..=19992).unwrap();
        let held = ports.claim_fresh().unwrap();
        pool.inner
            .state
            .lock()
            .unwrap()
            .draining_ports
            .push(held.port);

        let bg_pool = pool.clone();
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(25));
            drop(held);
            let mut state = bg_pool.inner.state.lock().unwrap();
            state.draining_ports.clear();
            bg_pool.inner.wake.notify_all();
        });

        assert!(
            pool.evict_one(),
            "evict_one ignored draining_ports and returned false"
        );
        assert!(
            ports.claim_fresh().is_ok(),
            "port was not free after evict_one returned"
        );
        releaser.join().unwrap();
        pool.clear();
    }

    #[test]
    fn take_until_falls_back_after_cap_when_reset_is_slow() {
        let tmp = tempfile::tempdir().unwrap();
        let pool = WarmPool::new(tmp.path().join("warm"), 8, Restores::new(2));
        pool.inner
            .state
            .lock()
            .unwrap()
            .restoring
            .push(RestoringSlot {
                id: 1,
                port: 19993,
                evicted: false,
                gate: ResetKillGate::empty_for_test(),
            });

        // A cancelled checkout returns on the first check without waiting.
        let checks = AtomicU64::new(0);
        assert!(
            pool.take_until(Instant::now() + Duration::from_secs(5), || {
                checks.fetch_add(1, Ordering::SeqCst);
                true
            })
            .is_none()
        );
        assert_eq!(checks.load(Ordering::SeqCst), 1);

        let t0 = Instant::now();
        assert_eq!(
            warm_wait_budget(t0, t0 + Duration::from_secs(5)),
            Duration::from_millis(250)
        );
        assert_eq!(
            warm_wait_budget(t0, t0 + Duration::from_millis(120)),
            Duration::from_millis(60)
        );

        // A slow in-flight reset yields None at MAX_WARM_WAIT (~250ms) rather
        // than consuming the full 5s foreground deadline.
        let started = Instant::now();
        assert!(
            pool.take_until(Instant::now() + Duration::from_secs(5), || false)
                .is_none()
        );
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(200) && elapsed < Duration::from_secs(1),
            "take_until waited {elapsed:?}, expected ~250ms cap"
        );

        pool.inner.state.lock().unwrap().restoring.clear();
        pool.clear();
    }

    #[test]
    fn evict_port_and_finish_restore_count_teardown_as_draining() {
        let tmp = tempfile::tempdir().unwrap();
        let pool = WarmPool::new(tmp.path().join("warm"), 8, Restores::new(2));

        // 1. evict_port on an idle slot must report draining_slots == 1 while
        // destroying the VM, and wait for concurrent callers without self-deadlock.
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        pool.inner.state.lock().unwrap().idle.push(ParkedSlot {
            slot: ParkedPayload::Test {
                port: 31001,
                on_drop: Box::new(move || {
                    let _ = entered_tx.send(());
                    let _ = release_rx.recv();
                }),
            },
            parked_at: Instant::now(),
        });

        let p1 = pool.clone();
        let evicter = std::thread::spawn(move || p1.evict_port(31001));
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        let snap_evict = pool.metrics_snapshot();
        assert_eq!(snap_evict.idle_slots, 0);
        assert_eq!(
            snap_evict.draining_slots, 1,
            "evict_port teardown must be counted in draining_slots"
        );
        let _ = release_tx.send(());
        evicter.join().unwrap();
        assert_eq!(pool.metrics_snapshot().draining_slots, 0);

        // 2. finish_restore on an evicted restore must transition restoring -> draining
        // while destroying the VM rather than leaving restoring_slots == 1.
        let gate = ResetKillGate::empty_for_test();
        let (id, _permit) = pool
            .reserve_restore_with_gate(31002, Arc::clone(&gate), false)
            .unwrap();
        gate.evicted.store(true, Ordering::SeqCst);

        let (fin_entered_tx, fin_entered_rx) = std::sync::mpsc::channel();
        let (fin_release_tx, fin_release_rx) = std::sync::mpsc::channel();
        let p2 = pool.clone();
        let finisher = std::thread::spawn(move || {
            p2.finish_restore_payload(
                id,
                Some(ParkedPayload::Test {
                    port: 31002,
                    on_drop: Box::new(move || {
                        let _ = fin_entered_tx.send(());
                        let _ = fin_release_rx.recv();
                    }),
                }),
            );
        });
        fin_entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        let snap_fin = pool.metrics_snapshot();
        assert_eq!(
            snap_fin.restoring_slots, 0,
            "evicted finish_restore teardown must not count as restoring"
        );
        assert_eq!(
            snap_fin.draining_slots, 1,
            "evicted finish_restore teardown must count as draining"
        );
        let _ = fin_release_tx.send(());
        finisher.join().unwrap();
        assert_eq!(pool.metrics_snapshot().draining_slots, 0);
        pool.clear();
    }
}
