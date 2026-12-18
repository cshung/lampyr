// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! fiberd's helper for Lampyr snapshots: fiberd's hack/hyperlight/PROTOCOL.md
//! over fd 3, with every fiber a hyperlight-unikraft micro-VM.
//!
//! One helper per warm template. Warm loads the template's hluk snapshot
//! once and reports READY with the facts its snapshots depend on. CLONE
//! restores a sandbox from it and starts the app, RESUME restores one from
//! a park, PARK writes the sandbox to disk, and KILL ends it.
//!
//!   lampyr-hluk-helper --template-dir <dir> [--max-restores N] [--warm-pool N]
//!                      [--metrics-listen ADDR] [--netns]
//!                                             (fd 3 = control)
//!   lampyr-hluk-helper --version              (the snapshot facts, then
//!                                              the template-dir capability)
//!
//! `--netns`, or LAMPYR_HELPER_NETNS=1, is for a Home several Revisions
//! share: it runs the guests in a network namespace of the helper's own
//! (netns.rs), confines the helper to its own files (confine.rs) and
//! refuses flags from the template.
//!
//! Flags take one or two dashes, and a value after `=` or as the next
//! argument.

mod bindings;
mod bridge;
mod confine;
mod driver;
mod facts;
mod fiber;
mod fleet;
mod handoff;
mod log;
mod metrics;
mod netns;
mod nudge;
mod ports;
mod protocol;
mod restores;
mod sock_diag;
mod template;
mod warm;

use std::ffi::OsString;
use std::fs::File;
use std::ops::RangeInclusive;
use std::os::fd::{FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use bindings::Bindings;

use fiber::{Cmd, Ctl, Endpoint, Origin, Spec};
use fleet::Fleet;
use handoff::{CtlFds, CtlReader};
use log::log;
use protocol::{Command, EndpointSpec};
use restores::Restores;
use template::Template;

struct Args {
    template_dir: PathBuf,
    /// The ports given with `--port-range`; see [`Args::port_range`].
    port_range: Option<RangeInclusive<u16>>,
    /// The grant's device engine, which warm refuses.
    engine: Option<String>,
    /// How many fibers restore at once.
    max_restores: usize,
    /// Maximum idle pre-restored sandboxes retained (`0` disables pooling).
    warm_pool: usize,
    /// Prometheus metrics listener (`:9090` by default; empty or `off` disables).
    metrics_listen: metrics::MetricsListen,
    /// Whether guests get a network namespace of the helper's own, and it
    /// is confined.
    netns: bool,
    /// The first flag the template gave: fiberd puts the template's
    /// arguments after `--template-dir`, the last of its own.
    template_flag: Option<String>,
}

impl Args {
    /// The ports guests listen on.
    fn port_range(&self) -> RangeInclusive<u16> {
        self.port_range.clone().unwrap_or(if self.netns {
            ports::NETNS_RANGE
        } else {
            ports::DEFAULT_RANGE
        })
    }
}

/// Splits a flag into its name and the value given with `=`, if any, as
/// fiberd spells flags: one or two dashes, then the name up to the first
/// `=`. So `-template-dir X`, `--template-dir X`, `-template-dir=X` and
/// `--template-dir=X` are one flag.
fn flag(arg: &str) -> Option<(&str, Option<&str>)> {
    let rest = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-'))?;
    let (name, value) = match rest.split_once('=') {
        Some((name, value)) => (name, Some(value)),
        None => (rest, None),
    };
    // `---x` and `-=x` name no flag.
    (!name.is_empty() && !name.starts_with('-')).then_some((name, value))
}

/// A flag's value: what followed its `=`, or else the next argument.
fn value(
    name: &str,
    inline: Option<&str>,
    rest: &mut impl Iterator<Item = String>,
    what: &str,
) -> Result<String> {
    match inline {
        Some(value) => Ok(value.to_owned()),
        None => rest
            .next()
            .with_context(|| format!("--{name} needs {what}")),
    }
}

fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Args> {
    let mut template_dir = None;
    let mut port_range = None;
    let mut engine = None;
    let mut max_restores = restores::default_limit();
    let mut warm_pool = warm::DEFAULT_MAX_IDLE;
    let mut metrics_listen = metrics::MetricsListen::Default;
    let mut netns = false;
    let mut template_flag = None;
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        let Some((name, inline)) = flag(&arg) else {
            bail!("unknown argument {arg}");
        };
        if template_dir.is_some() && template_flag.is_none() {
            template_flag = Some(name.to_owned());
        }
        match name {
            // A template's arguments follow fiberd's, and one of them may
            // be --version: answered as the query, it would end the warm
            // with no READY and a clean exit.
            "version" => {
                ensure!(inline.is_none(), "--version takes no value");
                bail!("--version must be the only argument");
            }
            "template-dir" => {
                template_dir = Some(PathBuf::from(value(name, inline, &mut it, "a path")?))
            }
            // The ports guests listen on, outside the kernel's ephemeral
            // range and fiberd's endpoint range.
            "port-range" => {
                let value = value(name, inline, &mut it, "LOW-HIGH")?;
                port_range = Some(ports::parse_range(&value)?);
            }
            // fiberd passes this for its own helper's guest binary. A
            // Lampyr template carries its guest kernel in the snapshot, so
            // it is noted and left unused.
            "guest" => {
                let value = value(name, inline, &mut it, "a path")?;
                log!("helper: ignoring --guest {value}: Lampyr templates do not use it");
            }
            // A grant's device engine. Lampyr fibers have no relay to one,
            // so warm refuses it rather than report READY for a grant whose
            // fibers could not reach their device.
            "engine" => {
                let value = value(name, inline, &mut it, "a path")?;
                engine = (!value.is_empty()).then_some(value);
            }
            // fiberd's hyperlight backend does not bound concurrent
            // restores, so the helper does (the restores module).
            "max-restores" => {
                let value = value(name, inline, &mut it, "a count")?;
                max_restores =
                    value.parse().ok().filter(|&n| n > 0).with_context(|| {
                        format!("--max-restores {value:?} is not a positive count")
                    })?;
            }
            "warm-pool" => {
                let value = value(name, inline, &mut it, "a count")?;
                warm_pool = value
                    .parse::<usize>()
                    .ok()
                    .filter(|&n| n <= warm::MAX_WARM_POOL)
                    .with_context(|| {
                        format!(
                            "--warm-pool {value:?} is not a count in 0..={}",
                            warm::MAX_WARM_POOL
                        )
                    })?;
            }
            "metrics-listen" => {
                let value = value(name, inline, &mut it, "[HOST]:PORT")?;
                metrics_listen = metrics::parse_listen(&value)?;
            }
            "netns" => {
                ensure!(inline.is_none(), "--netns takes no value");
                netns = true;
            }
            _ => bail!("unknown argument {arg}"),
        }
    }
    Ok(Args {
        template_dir: template_dir.context("--template-dir is required")?,
        port_range,
        engine,
        max_restores,
        warm_pool,
        metrics_listen,
        netns,
        template_flag,
    })
}

/// What warm refuses before it loads anything.
fn refuse(args: &Args) -> Result<()> {
    if let Some(engine) = &args.engine {
        bail!(
            "--engine {engine}: this helper's fibers cannot reach a device engine, so it does not run grants that have one"
        );
    }
    // The template is the tenant's, and on a shared Home the flags are
    // not: one could take the Pod's ports (--metrics-listen) or CPU
    // (--max-restores) from the others.
    if args.netns
        && let Some(flag) = &args.template_flag
    {
        bail!(
            "--{flag} after --template-dir is the template's, which sets no flags on a shared Home"
        );
    }
    if let Some(port) = args.metrics_listen.explicit_port()
        && args.port_range().contains(&port)
    {
        bail!(
            "--metrics-listen port {port} overlaps --port-range {}-{}",
            args.port_range().start(),
            args.port_range().end()
        );
    }
    Ok(())
}

/// Whether `args` asks for the version facts: `--version` and nothing
/// else, as fiberd asks at open.
fn version_query(args: &[String]) -> bool {
    matches!(args, [only] if flag(only) == Some(("version", None)))
}

/// The arguments as UTF-8, which every flag and value the helper takes
/// is. std::env::args would panic on one that is not; this fails the warm.
fn utf8(args: impl IntoIterator<Item = OsString>) -> Result<Vec<String>> {
    args.into_iter()
        .map(|arg| {
            arg.into_string()
                .map_err(|arg| anyhow!("argument {arg:?} is not UTF-8"))
        })
        .collect()
}

fn main() -> Result<()> {
    let args = utf8(std::env::args_os().skip(1))?;
    if version_query(&args) {
        println!("{}", facts::version());
        return Ok(());
    }
    let mut args = parse_args(args)?;
    let env = std::env::var_os(netns::ENV);
    let env = env
        .as_deref()
        .map(|v| {
            v.to_str()
                .with_context(|| format!("{} is not UTF-8", netns::ENV))
        })
        .transpose()?;
    args.netns |= netns::wanted(env)?;
    let port_range = args.port_range();
    // SAFETY: fiberd starts the helper with its end of the control
    // socketpair as fd 3, and nothing else in this process owns it.
    let ctl_file = unsafe { File::from_raw_fd(3) };
    let mut reader = CtlReader::new(OwnedFd::from(ctl_file.try_clone().context("fd 3")?));
    let ctl = Ctl::new(ctl_file);

    // Before anything starts a thread, which the namespace move needs, and
    // before the move, so the metrics listener stays in the Pod's network.
    let early = refuse(&args).and_then(|()| {
        let metrics = metrics::bind(args.metrics_listen, &port_range)?;
        if args.netns {
            netns::enter().context("run guests in a network namespace of their own")?;
            log!("helper: guests run in a network namespace of their own");
            let work = std::env::current_dir().context("find the working directory")?;
            let confined = confine::enter(&work, &args.template_dir, &port_range)
                .context("confine the helper")?;
            log!(
                "helper: confined by Landlock ABI {}; not covered: {}",
                confined.abi,
                confine::gaps(confined.abi)
            );
            return Ok((metrics, Some(confined)));
        }
        Ok((metrics, None))
    });
    // Before the snapshot is loaded, so no guest's output goes past it.
    let early = early.and_then(|(metrics, confined)| {
        let log = log::start().context("bound the log")?;
        Ok((metrics, (confined, log)))
    });
    let (early, _confined_and_log) = match early {
        Ok((metrics, kept)) => (Ok(metrics), Some(kept)),
        Err(e) => (Err(e), None),
    };
    let warm = early.and_then(|metrics| {
        let t = Template::load(&args.template_dir)?;
        // A binding's traffic leaves through the Pod's network, which a
        // namespace of the helper's own has no route to.
        if args.netns && !t.bindings.is_empty() {
            bail!(
                "the template has service bindings, which guests in a network namespace of their own cannot reach; run it on a Home of its own, without --netns or {}",
                netns::ENV
            );
        }
        let bindings = Bindings::new(&t.bindings, bindings::NAMESPACE, || {
            std::fs::read_to_string(bindings::POD_RESOLV_CONF).context("read the Pod's DNS")
        })?;
        let ports = ports::Ports::new(port_range)?;
        let snapshot =
            hyperlight_unikraft::load_snapshot(&t.snapshot).context("load the snapshot")?;
        let fibers_dir = std::env::current_dir()?.join("fibers");
        let _ = std::fs::remove_dir_all(&fibers_dir);
        let restores = Restores::new(args.max_restores);
        let warm_pool = (args.warm_pool > 0 && bindings.is_empty()).then(|| {
            warm::WarmPool::new(fibers_dir.join("warm"), args.warm_pool, restores.clone())
        });
        let metrics_server = match metrics
            .map(|listener| metrics::MetricsServer::serve(listener, warm_pool.clone()))
            .transpose()
        {
            Ok(server) => server,
            Err(err) => {
                if let Some(pool) = &warm_pool {
                    pool.clear();
                }
                return Err(err);
            }
        };
        Ok((
            t,
            Arc::new(bindings),
            ports,
            snapshot,
            fibers_dir,
            restores,
            warm_pool,
            metrics_server,
        ))
    });
    let (template, bindings, ports, snapshot, fibers_dir, restores, warm_pool, _metrics_server) =
        match warm {
            Ok(w) => w,
            Err(e) => {
                ctl.say(format!("ERROR warm {e:#}"));
                return Err(e);
            }
        };
    ctl.say(format!("READY {}", facts::line()));

    let mut fleet = Fleet::default();
    // fiberd times its first CLONE after READY, the probe, to size the
    // deadlines it gives the rest, so the probe never waits for a slot.
    let mut probe = true;
    let mut seq: u64 = 0;
    let mut buf = Vec::new();
    loop {
        // fiberd closed the channel: end every fiber and exit.
        let fds = match reader.read_line(&mut buf) {
            Ok(Some(fds)) => fds,
            Ok(None) | Err(_) => break,
        };
        // Forget fibers whose threads have ended on every command, not only
        // a CLONE or RESUME, so a grant that only parks and kills for a
        // while does not keep them.
        fleet.reap();
        // A line that is not text is refused, not repaired: a repaired path
        // would name another file.
        let Ok(line) = std::str::from_utf8(&buf) else {
            drop(fds);
            let lossy = String::from_utf8_lossy(&buf);
            log!(
                "helper: < (not UTF-8) {}",
                protocol::log_line(lossy.trim_end())
            );
            if let Some(fence) = Command::fence_of(lossy.trim_end()) {
                ctl.say(format!("ERROR {fence} the command is not UTF-8"));
            }
            continue;
        };
        let line = line.trim_end_matches(['\n', '\r']);
        if line.is_empty() {
            drop(fds);
            continue;
        }
        let arrived = Instant::now();
        // stderr is the grant's zygote.log: one line per command, so a
        // park that never comes back can be told from one that never
        // arrived.
        log!("helper: < {}", protocol::log_line(line));
        let command = match Command::parse(line) {
            Ok(c) => c,
            Err(e) => {
                drop(fds);
                if let Some(fence) = Command::fence_of(line) {
                    ctl.say(format!("ERROR {fence} {e:#}"));
                }
                continue;
            }
        };
        let (fence, endpoint_spec, kind, deadline, generation, origin, probing) = match command {
            Command::Clone {
                fence,
                endpoint,
                deadline,
                payload,
                incarnation,
            } => {
                let origin = Origin::Clone {
                    snapshot: snapshot.clone(),
                    command: template.command.clone(),
                    payload,
                };
                let probing = probe;
                (
                    fence,
                    endpoint,
                    "clone",
                    deadline,
                    incarnation.generation,
                    origin,
                    probing,
                )
            }
            Command::Resume {
                fence,
                dir,
                endpoint,
                deadline,
                incarnation,
            } => (
                fence,
                endpoint,
                "resume",
                deadline,
                incarnation.generation,
                Origin::Resume { dir },
                false,
            ),
            Command::Park { fence, dir, sync } => {
                if !matches!(fds, CtlFds::None) {
                    drop(fds);
                    ctl.say(format!("ERROR {fence} unexpected channel descriptor"));
                    continue;
                }
                match fleet.get(&fence) {
                    Some(f) if f.killing() => {
                        ctl.say(format!("ERROR {fence} the fiber is being killed"))
                    }
                    Some(f) if f.send(Cmd::Park { dir, sync }) => {}
                    _ => ctl.say(format!("ERROR {fence} unknown fiber")),
                }
                continue;
            }
            // The fiber stays tracked until its thread ends, and answers
            // EXITED itself, one waiting for a restore slot included, which
            // leaves the queue; a second KILL does nothing.
            Command::Kill { fence } => {
                if !matches!(fds, CtlFds::None) {
                    drop(fds);
                    log!("helper: {fence}: ignoring unexpected descriptor on KILL");
                }
                if let Some(f) = fleet.get(&fence) {
                    f.send(Cmd::Kill);
                }
                continue;
            }
        };
        let endpoint = match (endpoint_spec, fds) {
            (EndpointSpec::Direct(path), CtlFds::None) => Endpoint::Direct(path),
            (EndpointSpec::Direct(_), bad) => {
                drop(bad);
                ctl.say(format!("ERROR {fence} unexpected channel descriptor"));
                continue;
            }
            (EndpointSpec::Handoff, CtlFds::One(channel)) => Endpoint::Handoff { channel, kind },
            (EndpointSpec::Handoff, CtlFds::None) => {
                ctl.say(format!(
                    "ERROR {fence} handoff requires a channel descriptor"
                ));
                continue;
            }
            (EndpointSpec::Handoff, CtlFds::TooMany) => {
                ctl.say(format!(
                    "ERROR {fence} handoff expects exactly one channel descriptor"
                ));
                continue;
            }
        };
        if let Err(why) = fleet.admit(&fence, endpoint.direct_path()) {
            ctl.say(format!("ERROR {fence} {why}"));
            continue;
        }
        // Refused now rather than queued to miss its deadline.
        let until = deadline_from(arrived, deadline);
        let ticket = match restores.admit(until, probing) {
            Ok(ticket) => ticket,
            Err(why) => {
                ctl.say(format!("ERROR {fence} {why}"));
                continue;
            }
        };
        // Only a CLONE that restores is the probe: one refused above, say
        // for a fence already in use, leaves the next to time.
        probe &= !probing;
        seq += 1;
        let spec = Spec {
            bindings: bindings.clone(),
            ports: ports.clone(),
            warm: (!probing).then(|| warm_pool.clone()).flatten(),
            scratch: fibers_dir.join(seq.to_string()),
            fence: fence.clone(),
            endpoint,
            deadline,
            until,
            generation,
            origin,
        };
        // Nothing is claimed for the fiber until its thread runs, so one
        // that gets none leaves only its ERROR behind.
        match fiber::start(ctl.clone(), spec, ticket) {
            Ok(f) => fleet.insert(fence, f),
            Err(e) => ctl.say(format!("ERROR {fence} no thread for the fiber: {e}")),
        }
    }
    // End every fiber so each removes its endpoint and its directory, and
    // give them a moment to, since the process takes the rest with it.
    fleet.shutdown(SHUTDOWN_GRACE);
    drop(_metrics_server);
    if let Some(pool) = &warm_pool {
        pool.clear();
    }
    let _ = std::fs::remove_dir_all(&fibers_dir);
    Ok(())
}

/// When a deadline of `deadline` from `arrived` passes. fiberd's deadline
/// is any u64 of milliseconds, and one past the clock's range would panic,
/// so a deadline beyond a year, which no restore needs, is a year.
fn deadline_from(arrived: Instant, deadline: Duration) -> Instant {
    const YEAR: Duration = Duration::from_secs(365 * 24 * 3600);
    arrived + deadline.min(YEAR)
}

/// How long the fibers get to clean up after fiberd closes the channel.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

#[cfg(test)]
mod tests {
    use super::*;

    fn args(line: &str) -> Result<Args> {
        parse_args(line.split(' ').map(String::from))
    }

    #[test]
    fn an_engine_is_refused_at_warm_and_a_guest_is_ignored() {
        let with = args("--guest /g --template-dir /t --engine /run/engine.sock").unwrap();
        let err = refuse(&with).unwrap_err().to_string();
        assert!(err.starts_with("--engine /run/engine.sock: "), "{err}");
        let without = args("--guest /g --template-dir /t").unwrap();
        assert!(refuse(&without).is_ok());
        assert_eq!(without.max_restores, restores::default_limit());
        let empty = parse_args(["--template-dir", "/t", "--engine", ""].map(String::from)).unwrap();
        assert!(refuse(&empty).is_ok());
    }

    #[test]
    fn every_flag_takes_one_or_two_dashes_and_a_value_after_an_equals_or_a_space() {
        for dashes in ["-", "--"] {
            for line in [
                "{d}template-dir /t {d}port-range 20000-20009 {d}guest /g {d}engine /e {d}max-restores 3 {d}warm-pool 4 {d}metrics-listen 127.0.0.1:9100 {d}netns",
                "{d}template-dir=/t {d}port-range=20000-20009 {d}guest=/g {d}engine=/e {d}max-restores=3 {d}warm-pool=4 {d}metrics-listen=127.0.0.1:9100 {d}netns",
            ] {
                let line = line.replace("{d}", dashes);
                let parsed = args(&line).unwrap_or_else(|e| panic!("{line}: {e:#}"));
                assert_eq!(parsed.template_dir, PathBuf::from("/t"), "{line}");
                assert_eq!(parsed.port_range(), 20000..=20009, "{line}");
                assert_eq!(parsed.engine.as_deref(), Some("/e"), "{line}");
                assert_eq!(parsed.max_restores, 3, "{line}");
                assert_eq!(parsed.warm_pool, 4, "{line}");
                assert!(parsed.netns, "{line}");
                assert_eq!(
                    parsed.metrics_listen,
                    metrics::MetricsListen::Explicit("127.0.0.1:9100".parse().unwrap()),
                    "{line}"
                );
            }
        }
        let zero = args("--template-dir /t --warm-pool 0 --metrics-listen off").unwrap();
        assert_eq!(zero.warm_pool, 0);
        assert_eq!(zero.metrics_listen, metrics::MetricsListen::Disabled);
        assert!(!zero.netns, "the mode is off unless asked for");
        let overlap =
            args("--template-dir /t --port-range 9000-9100 --metrics-listen :9090").unwrap();
        assert!(refuse(&overlap).is_err());
    }

    #[test]
    fn a_template_s_flags_are_refused_on_a_shared_home_alone() {
        for flags in ["--metrics-listen :80", "--max-restores=999", "--netns"] {
            let mut theirs = args(&format!("--guest /g --template-dir /t {flags}")).unwrap();
            theirs.netns = false;
            assert!(refuse(&theirs).is_ok(), "{flags}");
            theirs.netns = true;
            let err = refuse(&theirs).unwrap_err().to_string();
            assert!(err.contains("is the template's"), "{flags}: {err}");
            let ours = args(&format!("{flags} --netns --template-dir /t")).unwrap();
            assert!(refuse(&ours).is_ok(), "{flags}");
        }
    }

    #[test]
    fn the_mode_has_a_port_range_of_its_own_unless_given_one() {
        for (flags, range) in [
            ("", ports::DEFAULT_RANGE),
            ("--netns ", ports::NETNS_RANGE),
            ("--netns --port-range 15000-15009 ", 15000..=15009),
        ] {
            let args = args(&format!("{flags}--template-dir /t")).unwrap();
            assert_eq!(args.port_range(), range, "{flags}");
        }
    }

    #[test]
    fn only_a_lone_version_flag_asks_for_the_version() {
        let words = |line: &str| line.split(' ').map(String::from).collect::<Vec<_>>();
        assert!(version_query(&words("--version")));
        assert!(version_query(&words("-version")));
        for line in [
            "--version=",
            "---version",
            "--template-dir /t --version",
            "--version --template-dir /t",
        ] {
            assert!(!version_query(&words(line)), "{line}");
        }
    }

    #[test]
    fn an_argument_that_is_not_utf8_is_refused() {
        use std::os::unix::ffi::OsStringExt;
        let ok = utf8(["--template-dir", "/t"].map(OsString::from)).unwrap();
        assert_eq!(ok, ["--template-dir", "/t"]);
        let bad = [
            OsString::from("--template-dir"),
            OsString::from_vec(vec![0xff]),
        ];
        let err = utf8(bad).unwrap_err().to_string();
        assert!(err.contains("is not UTF-8"), "{err}");
    }

    #[test]
    fn any_deadline_fiberd_can_write_has_an_end() {
        let now = Instant::now();
        let ms = |n: u64| Duration::from_millis(n);
        assert_eq!(deadline_from(now, ms(500)), now + ms(500));
        assert!(deadline_from(now, ms(u64::MAX)) > now + ms(500));
    }

    #[test]
    fn a_value_is_everything_after_the_first_equals() {
        let parsed = args("--template-dir=/t=1 -engine=").unwrap();
        assert_eq!(parsed.template_dir, PathBuf::from("/t=1"));
        assert_eq!(parsed.engine, None);
        // A value given as the next argument is taken whole, dashes and all.
        let parsed = args("-template-dir --engine").unwrap();
        assert_eq!(parsed.template_dir, PathBuf::from("--engine"));
    }

    #[test]
    fn malformed_and_unknown_flags_are_refused() {
        for (line, want) in [
            ("---template-dir /t", "unknown argument ---template-dir"),
            ("-=/t", "unknown argument -=/t"),
            ("-", "unknown argument -"),
            ("--", "unknown argument --"),
            ("template-dir /t", "unknown argument template-dir"),
            ("--template-dir /t --guests /g", "unknown argument --guests"),
            ("--template-dir", "--template-dir needs a path"),
            ("-port-range", "--port-range needs LOW-HIGH"),
            ("--version=1", "--version takes no value"),
            (
                "--template-dir /t --version",
                "--version must be the only argument",
            ),
            (
                "-version --template-dir /t",
                "--version must be the only argument",
            ),
            ("--template-dir /t guest", "unknown argument guest"),
            (
                "--template-dir /t --max-restores",
                "--max-restores needs a count",
            ),
            (
                "--template-dir /t --max-restores 0",
                "--max-restores \"0\" is not",
            ),
            (
                "--template-dir /t --max-restores=-1",
                "--max-restores \"-1\" is not",
            ),
            ("--template-dir /t --warm-pool", "--warm-pool needs a count"),
            (
                "--template-dir /t --warm-pool abc",
                "--warm-pool \"abc\" is not",
            ),
            (
                "--template-dir /t --warm-pool 65",
                "--warm-pool \"65\" is not",
            ),
            ("--template-dir /t --netns=1", "--netns takes no value"),
            ("--port-range 1-2", "--template-dir is required"),
        ] {
            let err = match args(line) {
                Ok(_) => panic!("{line}: parsed"),
                Err(e) => format!("{e:#}"),
            };
            assert!(err.starts_with(want), "{line}: {err}");
        }
    }
}
