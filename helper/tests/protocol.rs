// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! The helper driven as fiberd drives it: a socketpair on fd 3, one line
//! per command, against a real Lampyr template.
//!
//! A suite of its own, run by `just helper::test-kvm <template>
//! <incarnation-template>` rather than with the tests that need no
//! hypervisor. It needs KVM and two template directories `ly build` wrote:
//! a docs/examples app named by LAMPYR_HELPER_TEMPLATE, and the
//! tests/fixtures/incarnation handler (`just helper::incarnation-template`)
//! named by LAMPYR_HELPER_INCARNATION_TEMPLATE. It fails without them
//! rather than skipping:
//!
//!   LAMPYR_HELPER_TEMPLATE=<dir> LAMPYR_HELPER_INCARNATION_TEMPLATE=<dir> \
//!     cargo test --test protocol
//!
//! The netns_* tests also need unprivileged user namespaces, and
//! LAMPYR_HELPER_NETNS=1 runs every test's helper in that mode.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const SEED: &str = "5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed";
/// How long a test waits for the helper's next line.
const LINE_TIMEOUT: Duration = Duration::from_secs(60);

/// fiberd's state directory, as far as one grant, `g`, uses it.
struct State(tempfile::TempDir);

impl State {
    fn new() -> Self {
        let state = Self(tempfile::tempdir().unwrap());
        std::fs::create_dir_all(state.run()).unwrap();
        state
    }

    /// The grant's run directory, which the helper works in.
    fn run(&self) -> PathBuf {
        self.0.path().join("run/g")
    }
}

struct Helper {
    child: Child,
    ctl: UnixStream,
    lines: BufReader<UnixStream>,
    log: PathBuf,
    /// The highest W each fence has reported, whoever read the line.
    highest_w: BTreeMap<String, u64>,
    /// A W each fence's reports may not drop below while it is set,
    /// whoever reads them.
    w_floor: BTreeMap<String, u64>,
    state: State,
}

impl Helper {
    fn start(template: &Path) -> Self {
        Self::start_with(template, &[])
    }

    /// The helper with flags of its own.
    fn start_with(template: &Path, flags: &[&str]) -> Self {
        Self::start_with_env(template, flags, &[])
    }

    fn start_with_env(template: &Path, flags: &[&str], envs: &[(&str, &str)]) -> Self {
        Self::start_in(State::new(), template, flags, envs)
    }

    /// The helper in a run directory that may have been used before.
    fn start_in(state: State, template: &Path, flags: &[&str], envs: &[(&str, &str)]) -> Self {
        let log = state.run().join("zygote.log");
        let (ours, theirs) = UnixStream::pair().unwrap();
        let fd = theirs.as_raw_fd();
        // One file for both, as fiberd points them at the grant's zygote.log.
        let logf = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)
            .unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_lampyr-hluk-helper"));
        // What follows --template-dir would be the template's.
        command
            .args(flags)
            .arg("--template-dir")
            .arg(template)
            .envs(envs.iter().copied())
            .current_dir(state.run())
            .stdout(Stdio::from(logf.try_clone().unwrap()))
            .stderr(Stdio::from(logf));
        // SAFETY: dup2 is async-signal-safe, and fd 3 is what the helper
        // reads as its control channel, as fiberd hands it over.
        unsafe {
            command.pre_exec(move || {
                // dup2 onto itself keeps close-on-exec, so clear it then.
                let ok = if fd == 3 {
                    libc_fcntl(3, F_SETFD, 0) >= 0
                } else {
                    libc_dup2(fd, 3) >= 0
                };
                if !ok {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn().unwrap();
        drop(theirs);
        ours.set_read_timeout(Some(LINE_TIMEOUT)).unwrap();
        let lines = BufReader::new(ours.try_clone().unwrap());
        Helper {
            child,
            ctl: ours,
            lines,
            log,
            highest_w: BTreeMap::new(),
            w_floor: BTreeMap::new(),
            state,
        }
    }

    /// `name` in the grant's run directory, where fiberd has endpoints.
    fn at(&self, name: &str) -> PathBuf {
        self.state.run().join(name)
    }

    /// A directory to park into, where fiberd has them: beside `run`.
    fn park(&self, name: &str) -> PathBuf {
        let parks = self.state.0.path().join("deltas/g");
        std::fs::create_dir_all(&parks).unwrap();
        parks.join(name)
    }

    fn send(&mut self, line: &str) {
        writeln!(self.ctl, "{line}").unwrap();
    }

    fn send_with_fd(&mut self, line: &str, fd: std::os::fd::BorrowedFd<'_>) {
        use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};
        let bytes = format!("{line}\n");
        let iov = [std::io::IoSlice::new(bytes.as_bytes())];
        let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut cmsg = SendAncillaryBuffer::new(&mut space);
        let fds = [fd];
        assert!(cmsg.push(SendAncillaryMessage::ScmRights(&fds)));
        sendmsg(&self.ctl, &iov, &mut cmsg, SendFlags::empty()).unwrap();
    }

    fn line(&mut self) -> String {
        let mut line = String::new();
        self.lines.read_line(&mut line).unwrap();
        assert!(
            !line.is_empty(),
            "the helper closed its channel; log:\n{}",
            self.log()
        );
        let line = line.trim_end().to_string();
        self.track_w(&line);
        line
    }

    /// Note `line`'s W, if it is a W report, in `highest_w`, and check it
    /// against its fence's `w_floor`.
    fn track_w(&mut self, line: &str) {
        if let Some((fence, w)) = line.strip_prefix("W ").and_then(|w| w.split_once(' ')) {
            let w: u64 = w.parse().unwrap();
            if let Some(floor) = self.w_floor.get(fence) {
                assert!(w >= *floor, "W {fence} {w} is below its floor {floor}");
            }
            let highest = self.highest_w.entry(fence.to_string()).or_default();
            *highest = (*highest).max(w);
        }
    }

    /// The next line that is not a W report.
    fn reply(&mut self) -> String {
        loop {
            let line = self.line();
            if !line.starts_with("W ") {
                return line;
            }
        }
    }

    /// The fiber's W reports, read until one is at least `least`: that one.
    /// Anything else on the channel first, or a W below `floor`, fails the
    /// test.
    fn w_at_least(&mut self, fence: &str, floor: u64, least: u64) -> u64 {
        let prefix = format!("W {fence} ");
        loop {
            let line = self.line();
            let Some(w) = line.strip_prefix(&prefix) else {
                panic!("{line:?} before W {fence} reached {least}");
            };
            let w: u64 = w.parse().unwrap();
            assert!(w >= floor, "W {fence} {w} is below {floor}");
            if w >= least {
                return w;
            }
        }
    }

    /// The helper's next line, if it says one within `wait`.
    fn line_within(&mut self, wait: Duration) -> Option<String> {
        self.ctl.set_read_timeout(Some(wait)).unwrap();
        let mut line = String::new();
        let read = self.lines.read_line(&mut line);
        self.ctl.set_read_timeout(Some(LINE_TIMEOUT)).unwrap();
        match read {
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => None,
            Err(e) => panic!("{e}"),
            Ok(0) => panic!("the helper closed its channel; log:\n{}", self.log()),
            Ok(_) => {
                let line = line.trim_end().to_string();
                self.track_w(&line);
                Some(line)
            }
        }
    }

    fn log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

const F_SETFD: i32 = 2;

unsafe extern "C" {
    #[link_name = "dup2"]
    fn libc_dup2(old: i32, new: i32) -> i32;
    #[link_name = "fcntl"]
    fn libc_fcntl(fd: i32, cmd: i32, arg: i32) -> i32;
}

fn get(endpoint: &Path, path: &str) -> String {
    let mut s = UnixStream::connect(endpoint).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: fiber\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    s.read_to_string(&mut response).unwrap();
    response
}

/// Ask the app for `path` and check it answered that request itself: the
/// docs/examples apps greet from Hyperlight and echo the path.
fn assert_served(endpoint: &Path, path: &str) {
    let response = get(endpoint, path);
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("Hyperlight edge"), "{response}");
    assert!(response.contains(path), "{response}");
}

fn incarnation_template() -> PathBuf {
    PathBuf::from(
        std::env::var("LAMPYR_HELPER_INCARNATION_TEMPLATE").expect(
            "LAMPYR_HELPER_INCARNATION_TEMPLATE names the tests/fixtures/incarnation build",
        ),
    )
}

fn template() -> PathBuf {
    PathBuf::from(
        std::env::var("LAMPYR_HELPER_TEMPLATE")
            .expect("LAMPYR_HELPER_TEMPLATE names a ly build artifact"),
    )
}

/// What the incarnation fixture's guest reads from /run/fiberd.
fn incarnation_seen(endpoint: &Path) -> serde_json::Value {
    incarnation_seen_at(endpoint, "/")
}

fn incarnation_seen_at(endpoint: &Path, path: &str) -> serde_json::Value {
    let response = get(endpoint, path);
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    // The body is one JSON object, chunked or not.
    let body = response
        .find('{')
        .zip(response.rfind('}'))
        .map(|(start, end)| &response[start..=end])
        .unwrap_or_else(|| panic!("no JSON body: {response}"));
    serde_json::from_str(body).unwrap_or_else(|e| panic!("{e}: {body}"))
}

/// The port a park recorded for its guest.
fn parked_port(park: &Path) -> u16 {
    let note: serde_json::Value =
        serde_json::from_slice(&std::fs::read(park.join("lampyr-helper.json")).unwrap()).unwrap();
    note["port"].as_u64().unwrap() as u16
}

#[test]
fn a_resume_never_serves_another_listener() {
    let mut helper = Helper::start(&template());
    assert!(helper.line().starts_with("READY "));
    let a = helper.at("a");
    helper.send(&format!("CLONE g/1/1 {} 10000 - 1 {SEED}", a.display()));
    assert_eq!(helper.reply(), "CLONED g/1/1");

    // A sync park keeps the original, and its port, until KILL.
    let park = helper.park("park");
    std::fs::create_dir(&park).unwrap();
    helper.send(&format!("PARK g/1/1 {} 1", park.display()));
    assert!(helper.reply().starts_with("PARKED g/1/1 "));
    let b = helper.at("b");
    helper.send(&format!(
        "RESUME g/1/2 {} {} 10000 2 {SEED}",
        park.display(),
        b.display()
    ));
    let held = helper.reply();
    assert!(
        held.starts_with("ERROR g/1/2 ") && held.contains("another fiber"),
        "{held}"
    );
    helper.send("KILL g/1/1");
    assert_eq!(helper.reply(), "EXITED g/1/1 exit:137");

    // A port another process took is refused, not served.
    let port = parked_port(&park);
    let range = match std::env::var("LAMPYR_HELPER_NETNS").as_deref() {
        Ok("1") => 62000..=64999,
        _ => 10000..=19999,
    };
    assert!(range.contains(&port), "port {port} is not in {range:?}");
    let thief = Occupied::in_netns_of(helper.child.id(), port);
    helper.send(&format!(
        "RESUME g/1/3 {} {} 10000 2 {SEED}",
        park.display(),
        b.display()
    ));
    let taken = helper.reply();
    assert!(
        taken.starts_with("ERROR g/1/3 ") && taken.contains("taken"),
        "{taken}"
    );
    drop(thief);

    // Once the port is free the park resumes, and only once.
    helper.send(&format!(
        "RESUME g/1/4 {} {} 10000 2 {SEED}",
        park.display(),
        b.display()
    ));
    assert_eq!(helper.reply(), "CLONED g/1/4");
    assert_served(&b, "/once");
    let c = helper.at("c");
    helper.send(&format!(
        "RESUME g/1/5 {} {} 10000 2 {SEED}",
        park.display(),
        c.display()
    ));
    let twice = helper.reply();
    assert!(
        twice.starts_with("ERROR g/1/5 ") && twice.contains("already resumed"),
        "{twice}"
    );
    assert!(!c.exists(), "a refused resume bound its endpoint");
}

#[test]
fn a_fiber_killed_before_it_answers_never_serves() {
    let mut helper = Helper::start(&template());
    assert!(helper.line().starts_with("READY "));
    // fiberd gives up on a fiber at its deadline and KILLs it, which can
    // reach the helper before the fiber has answered.
    let a = helper.at("a");
    helper.send(&format!(
        "CLONE g/2/1 {} 10000 - 1 {SEED}\nKILL g/2/1",
        a.display()
    ));
    assert_eq!(helper.line(), "EXITED g/2/1 exit:137");
    assert!(!a.exists(), "a killed fiber bound its endpoint");
    // The helper carries on.
    let b = helper.at("b");
    helper.send(&format!("CLONE g/2/2 {} 10000 - 1 {SEED}", b.display()));
    assert_eq!(helper.reply(), "CLONED g/2/2");
    assert_served(&b, "/after");
}

#[test]
fn clone_serve_park_resume_kill() {
    let template = template();
    let mut helper = Helper::start(&template);

    let ready = helper.line();
    let version = Command::new(env!("CARGO_BIN_EXE_lampyr-hluk-helper"))
        .arg("--version")
        .output()
        .unwrap();
    // READY carries the facts alone: `--version`'s first line.
    let version = String::from_utf8(version.stdout).unwrap();
    assert_eq!(ready, format!("READY {}", version.lines().next().unwrap()));

    // Two clones serve side by side.
    let (a, b) = (helper.at("a"), helper.at("b"));
    helper.send(&format!("CLONE g/1/1 {} 10000 - 1 {SEED}", a.display()));
    assert_eq!(helper.line(), "CLONED g/1/1");
    // W is reported at least once after CLONED.
    assert!(helper.line().starts_with("W g/1/1 "));
    helper.send(&format!("CLONE g/1/2 {} 10000 - 1 {SEED}", b.display()));
    assert_eq!(helper.reply(), "CLONED g/1/2");
    assert_served(&a, "/first");
    assert_served(&b, "/second");

    // A park ends serving, and a resume serves again under a new fence.
    let park = helper.park("park");
    std::fs::create_dir(&park).unwrap();
    helper.send(&format!("PARK g/1/1 {} 0", park.display()));
    let parked = helper.reply();
    assert!(parked.starts_with("PARKED g/1/1 "), "{parked}");
    assert!(parked["PARKED g/1/1 ".len()..].parse::<u64>().unwrap() > 0);
    assert_eq!(helper.reply(), "EXITED g/1/1 exit:0");
    assert!(
        UnixStream::connect(&a).is_err(),
        "a parked fiber still serves"
    );

    let c = helper.at("c");
    helper.send(&format!(
        "RESUME g/1/3 {} {} 10000 2 {SEED}",
        park.display(),
        c.display()
    ));
    assert_eq!(helper.reply(), "CLONED g/1/3");
    assert_served(&c, "/resumed");

    helper.send("KILL g/1/2");
    assert_eq!(helper.reply(), "EXITED g/1/2 exit:137");
    helper.send("KILL g/1/3");
    assert_eq!(helper.reply(), "EXITED g/1/3 exit:137");

    // A command the helper cannot take is an ERROR for its fence.
    helper.send(&format!("PARK g/9/9 {} 1", park.display()));
    assert_eq!(helper.reply(), "ERROR g/9/9 unknown fiber");

    let log = helper.log();
    assert!(log.contains("seed:32B"), "{log}");
    assert!(!log.contains(SEED), "the seed reached the log");
}

/// A fiber reads who it is, and its payload, from a mount it cannot write;
/// and a resumed one reads its own incarnation, not its parked original's.
#[test]
fn a_fiber_reads_its_own_incarnation_and_payload() {
    let template =
        PathBuf::from(std::env::var("LAMPYR_HELPER_INCARNATION_TEMPLATE").expect(
            "LAMPYR_HELPER_INCARNATION_TEMPLATE names the tests/fixtures/incarnation build",
        ));
    // Constrain to one guest port so a warm pooled VM holds the sole port
    // across clones and must yield it when the parked fiber resumes; ignore
    // ambient CI host cgroup utilization so warm pooling is deterministic.
    let mut helper = Helper::start_with_env(
        &template,
        &["--port-range=19991-19991", "--metrics-listen=127.0.0.1:0"],
        &[("LAMPYR_HELPER_WARM_IGNORE_CGROUP", "1")],
    );
    assert!(helper.line().starts_with("READY "));
    let metrics_addr: std::net::SocketAddr = helper
        .log()
        .lines()
        .find_map(|line| line.strip_prefix("helper: metrics listening on "))
        .expect("helper did not log metrics address before READY")
        .parse()
        .unwrap();

    let a = helper.at("a");
    let payload = "hello, fiber";
    let hex: String = payload.bytes().map(|b| format!("{b:02x}")).collect();
    helper.send(&format!("CLONE g/7/1 {} 60000 {hex} 1 {SEED}", a.display()));
    assert_eq!(helper.reply(), "CLONED g/7/1");
    let seen = incarnation_seen(&a);
    assert_eq!(
        seen["incarnation"],
        serde_json::json!({"fence": "g/7/1", "generation": 1}),
        "{seen}"
    );
    assert_eq!(seen["payload"], payload, "{seen}");
    assert_eq!(
        seen["writable"], false,
        "the guest wrote its incarnation mount"
    );

    let park = helper.park("park");
    std::fs::create_dir(&park).unwrap();
    helper.send(&format!("PARK g/7/1 {} 0", park.display()));
    assert!(helper.reply().starts_with("PARKED g/7/1 "));
    assert_eq!(helper.reply(), "EXITED g/7/1 exit:0");

    // First non-probe CLONE (g/7/3) carries a payload and populates WarmPool
    // on KILL; g/7/4 then takes_until that recycled VM with `-` (no sleep)
    // and must reuse the single warm scratch slot with wiped payload.
    let c = helper.at("c");
    helper.send(&format!("CLONE g/7/3 {} 60000 {hex} 3 {SEED}", c.display()));
    assert_eq!(helper.reply(), "CLONED g/7/3");
    let g3_slots: Vec<PathBuf> = std::fs::read_dir(helper.at("fibers/warm"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(
        g3_slots.len(),
        1,
        "expected one warm scratch slot for g/7/3"
    );
    let seen_g3 = incarnation_seen_at(&c, "/?mutate=1");
    assert_eq!(
        seen_g3["incarnation"],
        serde_json::json!({"fence": "g/7/3", "generation": 3}),
        "{seen_g3}"
    );
    assert_eq!(seen_g3["fiber_id"], "g/7/3", "{seen_g3}");
    assert_eq!(seen_g3["payload"], payload, "{seen_g3}");
    assert_eq!(seen_g3["kept_len"], 1, "{seen_g3}");
    assert_eq!(seen_g3["tmp_dirty"], true, "{seen_g3}");
    let urandom_g3 = seen_g3["urandom"].as_str().unwrap().to_string();
    let py_rand_g3 = seen_g3["py_rand"].as_str().unwrap().to_string();
    helper.send("KILL g/7/3");
    assert_eq!(helper.reply(), "EXITED g/7/3 exit:137");

    // Synchronize deterministically on g/7/3's background warm reset parking
    // in the idle pool rather than racing the 250ms fallback cap on slow CI.
    let ready_deadline = std::time::Instant::now() + LINE_TIMEOUT;
    while !helper.log().contains("helper: warm slot 19991 ready") {
        assert!(
            std::time::Instant::now() < ready_deadline,
            "warm slot 19991 did not become ready; log:\n{}",
            helper.log()
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    let d = helper.at("d");
    let started = std::time::Instant::now();
    helper.send(&format!("CLONE g/7/4 {} 60000 - 4 {SEED}", d.display()));
    assert_eq!(helper.reply(), "CLONED g/7/4");
    let warm_clone_ms = started.elapsed().as_millis();
    eprintln!("warm pooled CLONE answered in {warm_clone_ms} ms");
    let g4_slots: Vec<PathBuf> = std::fs::read_dir(helper.at("fibers/warm"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(
        g4_slots, g3_slots,
        "expected g/7/4 to check out g/7/3's exact warm slot rather than cold-boot a new slot"
    );
    let seen = incarnation_seen(&d);
    assert_eq!(
        seen["incarnation"],
        serde_json::json!({"fence": "g/7/4", "generation": 4}),
        "recycled warm slot kept an earlier incarnation: {seen}"
    );
    assert_eq!(
        seen["fiber_id"], "g/7/4",
        "recycled warm slot kept an earlier LAMPYR_FIBER_ID: {seen}"
    );
    assert_eq!(
        seen["payload"],
        serde_json::Value::Null,
        "recycled warm slot leaked an earlier payload: {seen}"
    );
    assert_eq!(
        seen["kept_len"], 0,
        "recycled warm slot leaked guest memory mutations: {seen}"
    );
    assert_eq!(
        seen["tmp_dirty"], false,
        "recycled warm slot leaked /tmp mutations: {seen}"
    );
    let urandom_g4 = seen["urandom"].as_str().unwrap().to_string();
    let py_rand_g4 = seen["py_rand"].as_str().unwrap().to_string();
    assert_ne!(
        urandom_g4, urandom_g3,
        "recycled warm slot repeated guest kernel CSPRNG output"
    );
    assert_ne!(
        py_rand_g4, py_rand_g3,
        "recycled warm slot repeated guest userspace RNG output"
    );
    helper.send("KILL g/7/4");
    assert_eq!(helper.reply(), "EXITED g/7/4 exit:137");

    // Verify a second consecutive in-place warm restore on the exact same slot
    // also reseeds both kernel and userspace RNG independently of the first.
    let ready_deadline = std::time::Instant::now() + LINE_TIMEOUT;
    while helper
        .log()
        .matches("helper: warm slot 19991 ready")
        .count()
        < 2
    {
        assert!(
            std::time::Instant::now() < ready_deadline,
            "second warm reset on 19991 did not become ready; log:\n{}",
            helper.log()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let e = helper.at("e");
    helper.send(&format!("CLONE g/7/5 {} 60000 - 5 {SEED}", e.display()));
    assert_eq!(helper.reply(), "CLONED g/7/5");
    let g5_slots: Vec<PathBuf> = std::fs::read_dir(helper.at("fibers/warm"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(
        g5_slots, g3_slots,
        "expected g/7/5 to check out the same warm slot a second consecutive time"
    );
    let seen_g5 = incarnation_seen(&e);
    assert_eq!(
        seen_g5["fiber_id"], "g/7/5",
        "second recycled warm slot kept an earlier LAMPYR_FIBER_ID: {seen_g5}"
    );
    assert_ne!(
        seen_g5["urandom"].as_str().unwrap(),
        urandom_g4,
        "two successive in-place warm restores produced identical kernel CSPRNG output"
    );
    assert_ne!(
        seen_g5["py_rand"].as_str().unwrap(),
        py_rand_g4,
        "two successive in-place warm restores produced identical userspace RNG output"
    );
    helper.send("KILL g/7/5");
    assert_eq!(helper.reply(), "EXITED g/7/5 exit:137");

    let ready_deadline = std::time::Instant::now() + LINE_TIMEOUT;
    while helper
        .log()
        .matches("helper: warm slot 19991 ready")
        .count()
        < 3
    {
        assert!(
            std::time::Instant::now() < ready_deadline,
            "third warm reset on 19991 did not become ready; log:\n{}",
            helper.log()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut mconn = std::net::TcpStream::connect(metrics_addr).unwrap();
    std::io::Write::write_all(
        &mut mconn,
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .unwrap();
    let mut scraped = String::new();
    std::io::Read::read_to_string(&mut mconn, &mut scraped).unwrap();
    assert!(
        scraped.contains("lampyr_helper_warm_slots{state=\"idle\"} 1\n"),
        "{scraped}"
    );
    assert!(
        scraped.contains("lampyr_helper_warm_slot_limit 8\n"),
        "{scraped}"
    );
    assert!(
        scraped.contains("lampyr_helper_warm_pool_events_total{event=\"hit\"} 2\n"),
        "{scraped}"
    );
    assert!(
        scraped.contains("lampyr_helper_warm_pool_events_total{event=\"miss\"} 1\n"),
        "{scraped}"
    );
    assert!(
        scraped.contains("lampyr_helper_warm_pool_events_total{event=\"ready\"} 3\n"),
        "{scraped}"
    );

    // RESUME must evict the warm slot holding port 19991 so the parked
    // fiber reclaims its saved port on a single-port helper.
    let b = helper.at("b");
    helper.send(&format!(
        "RESUME g/7/2 {} {} 60000 2 {SEED}",
        park.display(),
        b.display()
    ));
    assert_eq!(helper.reply(), "CLONED g/7/2");
    let warm_entries_after_resume = std::fs::read_dir(helper.at("fibers/warm")).unwrap().count();
    assert_eq!(
        warm_entries_after_resume, 0,
        "expected RESUME to evict the warm slot holding its saved port"
    );
    let seen = incarnation_seen(&b);
    assert_eq!(
        seen["incarnation"],
        serde_json::json!({"fence": "g/7/2", "generation": 2}),
        "the resumed guest reads another incarnation: {seen}"
    );
    // A resume carries no payload, and its mount is its own.
    assert_eq!(seen["payload"], serde_json::Value::Null, "{seen}");
    assert_eq!(
        seen["writable"], false,
        "the guest wrote its incarnation mount"
    );

    helper.send("KILL g/7/2");
    assert_eq!(helper.reply(), "EXITED g/7/2 exit:137");
    drop(helper);

    // If another host process binds an idle warm slot's port while it sits in
    // WarmPool, checkout discards that slot and falls back to a free port.
    let mut two_port = Helper::start_with_env(
        &template,
        &["--port-range=19988-19989", "--warm-pool=1"],
        &[("LAMPYR_HELPER_WARM_IGNORE_CGROUP", "1")],
    );
    assert!(two_port.line().starts_with("READY "));
    // The helper's very first restore is `Restores`'s timing probe (`probe: true`),
    // which `main.rs` intentionally never recycles into `WarmPool`.
    let probe_ep = two_port.at("p2");
    two_port.send(&format!(
        "CLONE g/7/10 {} 60000 - 1 {SEED}",
        probe_ep.display()
    ));
    assert_eq!(two_port.reply(), "CLONED g/7/10");
    two_port.send("KILL g/7/10");
    assert_eq!(two_port.reply(), "EXITED g/7/10 exit:137");

    let warm1 = two_port.at("w1");
    two_port.send(&format!(
        "CLONE g/7/11 {} 60000 - 1 {SEED}",
        warm1.display()
    ));
    assert_eq!(two_port.reply(), "CLONED g/7/11");
    two_port.send("KILL g/7/11");
    assert_eq!(two_port.reply(), "EXITED g/7/11 exit:137");

    let ready_deadline = std::time::Instant::now() + LINE_TIMEOUT;
    let warm_port = loop {
        let log = two_port.log();
        if log.contains("helper: warm slot 19988 ready") {
            break 19988u16;
        }
        if log.contains("helper: warm slot 19989 ready") {
            break 19989u16;
        }
        assert!(
            std::time::Instant::now() < ready_deadline,
            "warm slot did not become ready; log:\n{log}"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    let before_slots: Vec<PathBuf> = std::fs::read_dir(two_port.at("fibers/warm"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(before_slots.len(), 1, "expected exactly 1 parked warm slot");

    let _occupied = Occupied::in_netns_of(two_port.child.id(), warm_port);
    let fallback_ep = two_port.at("w2");
    two_port.send(&format!(
        "CLONE g/7/12 {} 60000 - 2 {SEED}",
        fallback_ep.display()
    ));
    assert_eq!(two_port.reply(), "CLONED g/7/12");
    let running_slots: Vec<PathBuf> = std::fs::read_dir(two_port.at("fibers/warm"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert!(
        !before_slots[0].exists(),
        "occupied warm slot {:?} should have been discarded on checkout",
        before_slots[0]
    );
    assert_ne!(
        running_slots, before_slots,
        "fallback clone should have allocated a fresh scratch slot"
    );
    let seen_fb = incarnation_seen(&fallback_ep);
    assert_eq!(
        seen_fb["incarnation"],
        serde_json::json!({"fence": "g/7/12", "generation": 2}),
        "{seen_fb}"
    );
    two_port.send("KILL g/7/12");
    assert_eq!(two_port.reply(), "EXITED g/7/12 exit:137");
    let other_port = if warm_port == 19988 { 19989 } else { 19988 };
    let other_ready = format!("helper: warm slot {other_port} ready");
    let ready_deadline = std::time::Instant::now() + LINE_TIMEOUT;
    while !two_port.log().contains(&other_ready) {
        assert!(
            std::time::Instant::now() < ready_deadline,
            "fallback port {other_port} did not reset into warm pool; log:\n{}",
            two_port.log()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// W is what the fiber dirtied since the warm snapshot, from
/// hyperlight-unikraft's count: it grows as the app starts and as the
/// guest writes; a sync park that fails after its snapshot keeps what was
/// counted before it, and a resume starts from what its park recorded.
#[test]
fn w_is_what_the_fiber_dirtied() {
    let template =
        PathBuf::from(std::env::var("LAMPYR_HELPER_INCARNATION_TEMPLATE").expect(
            "LAMPYR_HELPER_INCARNATION_TEMPLATE names the tests/fixtures/incarnation build",
        ));
    let mut helper = Helper::start(&template);
    assert!(helper.line().starts_with("READY "));

    let a = helper.at("a");
    helper.send(&format!("CLONE g/8/1 {} 60000 - 1 {SEED}", a.display()));
    assert_eq!(helper.line(), "CLONED g/8/1");
    // The app started after the restore, which wrote memory.
    let started = helper.w_at_least("g/8/1", 0, 1);

    const DIRTY: u64 = 16 << 20;
    let response = get(&a, &format!("/?dirty={DIRTY}"));
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    // Not all of it: the guest may put some of it in memory it had dirtied
    // already, and freed.
    helper.w_at_least("g/8/1", started, started + DIRTY * 3 / 4);

    // A sync park whose snapshot is taken and then cannot be saved, since
    // its path is a file: the fiber serves again, and its W carries what
    // was counted before the snapshot restarted the count.
    let failed = helper.park("failed");
    std::fs::create_dir(&failed).unwrap();
    std::fs::write(failed.join("snapshot"), b"not a directory").unwrap();
    helper.send(&format!("PARK g/8/1 {} 1", failed.display()));
    let error = helper.reply();
    assert!(error.starts_with("ERROR g/8/1 park: "), "{error}");
    // From here until the fiber exits, every W it reports, whoever reads
    // it, must be at least what was counted before the failed park: the
    // highest W the test has read for it.
    let floor = helper.highest_w["g/8/1"];
    helper.w_floor.insert("g/8/1".into(), floor);
    let response = get(&a, "/");
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    // Waits for a W above what was counted before the failed park, so at
    // least one W after it is checked against the floor.
    helper.w_at_least("g/8/1", floor, floor + 1);

    let park = helper.park("park");
    std::fs::create_dir(&park).unwrap();
    helper.send(&format!("PARK g/8/1 {} 0", park.display()));
    assert!(helper.reply().starts_with("PARKED g/8/1 "));
    assert_eq!(helper.reply(), "EXITED g/8/1 exit:0");
    helper.w_floor.remove("g/8/1");

    let b = helper.at("b");
    helper.send(&format!(
        "RESUME g/8/2 {} {} 60000 2 {SEED}",
        park.display(),
        b.display()
    ));
    assert_eq!(helper.line(), "CLONED g/8/2");
    let resumed = helper.line();
    let resumed: u64 = resumed
        .strip_prefix("W g/8/2 ")
        .unwrap_or_else(|| panic!("{resumed:?} is not the resumed fiber's W"))
        .parse()
        .unwrap();
    // What the park recorded, at least the highest W reported before it,
    // then what was counted since the restore, but not the park's count
    // twice.
    let note: serde_json::Value =
        serde_json::from_slice(&std::fs::read(park.join("lampyr-helper.json")).unwrap()).unwrap();
    let dirtied = note["dirtied"].as_u64().unwrap();
    let reported = helper.highest_w["g/8/1"];
    assert!(
        dirtied >= reported,
        "the park recorded {dirtied}, below the {reported} reported before it"
    );
    assert!(
        (dirtied..dirtied + (4 << 20)).contains(&resumed),
        "the resumed fiber reports {resumed}, its park {dirtied}"
    );

    helper.send("KILL g/8/2");
    assert_eq!(helper.reply(), "EXITED g/8/2 exit:137");
}

/// A resume whose guest spins in its restore never answers, and KILL still
/// ends it. The park is taken while the app waits on a connection, which
/// is gone once the park is restored, so the app spins as it is restored.
#[test]
fn a_resume_that_spins_as_it_is_restored_is_killed() {
    let template =
        PathBuf::from(std::env::var("LAMPYR_HELPER_INCARNATION_TEMPLATE").expect(
            "LAMPYR_HELPER_INCARNATION_TEMPLATE names the tests/fixtures/incarnation build",
        ));
    let mut helper = Helper::start(&template);
    assert!(helper.line().starts_with("READY "));

    let a = helper.at("a");
    helper.send(&format!("CLONE g/9/1 {} 60000 - 1 {SEED}", a.display()));
    assert_eq!(helper.reply(), "CLONED g/9/1");
    // A body announced and held back: the app waits for it.
    let mut held = UnixStream::connect(&a).unwrap();
    write!(
        held,
        "POST /?spin=1 HTTP/1.1\r\nHost: fiber\r\nContent-Length: 8\r\n\r\n"
    )
    .unwrap();
    let started = std::time::Instant::now();
    while !helper
        .log()
        .contains("helper-fixture: waiting for the body")
    {
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "the app never waited for the body; log:\n{}",
            helper.log()
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    let park = helper.park("park");
    std::fs::create_dir(&park).unwrap();
    helper.send(&format!("PARK g/9/1 {} 0", park.display()));
    assert!(helper.reply().starts_with("PARKED g/9/1 "));
    assert_eq!(helper.reply(), "EXITED g/9/1 exit:0");
    drop(held);

    let b = helper.at("b");
    helper.send(&format!(
        "RESUME g/9/2 {} {} 60000 2 {SEED}",
        park.display(),
        b.display()
    ));
    // The restore does not come back.
    let early = helper.line_within(Duration::from_secs(3));
    assert_eq!(early, None, "the spinning resume answered");
    helper.send("KILL g/9/2");
    assert_eq!(helper.line(), "EXITED g/9/2 exit:137");

    // The helper carries on.
    let c = helper.at("c");
    helper.send(&format!("CLONE g/9/3 {} 60000 - 1 {SEED}", c.display()));
    assert_eq!(helper.reply(), "CLONED g/9/3");
    helper.send("KILL g/9/3");
    assert_eq!(helper.reply(), "EXITED g/9/3 exit:137");
}

/// With one restore slot, a CLONE whose deadline the restore ahead of it
/// cannot leave room for is refused at once, and one KILLed while it waits
/// for the slot exits before the restore ahead has answered. The probe,
/// the first CLONE after READY, sets the estimate the refusal uses.
#[test]
fn restores_wait_for_a_slot_and_hopeless_ones_are_refused() {
    let mut helper = Helper::start_with(&template(), &["--max-restores", "1"]);
    assert!(helper.line().starts_with("READY "));
    let run = helper.at("");
    let ep = |name: &str| run.join(name);
    helper.send(&format!(
        "CLONE g/8/1 {} 5000 - 1 {SEED}",
        ep("p").display()
    ));
    assert_eq!(helper.reply(), "CLONED g/8/1");
    helper.send(&format!(
        "CLONE g/8/2 {} 10000 - 1 {SEED}\n\
         CLONE g/8/3 {} 1 - 1 {SEED}\n\
         CLONE g/8/4 {} 60000 - 1 {SEED}\n\
         KILL g/8/4",
        ep("a").display(),
        ep("b").display(),
        ep("c").display(),
    ));
    let replies: Vec<String> = (0..3).map(|_| helper.reply()).collect();
    let at = |prefix: &str| {
        replies
            .iter()
            .position(|r| r.starts_with(prefix))
            .unwrap_or_else(|| panic!("no {prefix:?} in {replies:?}"))
    };
    assert!(
        replies[at("ERROR g/8/3 restores-busy: ")].contains("too many for the deadline"),
        "{replies:?}"
    );
    assert_eq!(replies[at("EXITED g/8/4")], "EXITED g/8/4 exit:137");
    assert!(
        at("EXITED g/8/4") < at("CLONED g/8/2"),
        "the KILLed CLONE was not waiting for the slot: {replies:?}"
    );
    assert!(!ep("b").exists() && !ep("c").exists());
    assert_served(&ep("a"), "/after-the-queue");
}

/// A PARK and a KILL sent together race, and the PARK is answered once
/// whichever way it goes, and the fiber ends as killed. A PARK taken
/// before the KILL is seen parks the fiber, and the KILL ends the parked
/// fiber. One still queued when the KILL arrives is refused, as the
/// KILL's nudge may have dropped the step, which poisons the sandbox,
/// and a park must not save a poisoned one: that is how it mostly goes,
/// since the fiber is idle and the nudge ends its step's wait. One still
/// queued when the step itself fails is answered as the fiber ends. Any
/// of the three is accepted, so the race never fails the test.
#[test]
fn a_park_sent_with_a_kill_is_answered_and_the_fiber_killed() {
    let mut helper = Helper::start(&template());
    assert!(helper.line().starts_with("READY "));
    for i in 1..=3 {
        let fence = format!("g/8/{i}");
        let ep = helper.at(&format!("f{i}"));
        helper.send(&format!("CLONE {fence} {} 10000 - 1 {SEED}", ep.display()));
        assert_eq!(helper.reply(), format!("CLONED {fence}"));
        assert_served(&ep, "/before-the-kill");
        let park = helper.park(&format!("park{i}"));
        std::fs::create_dir(&park).unwrap();
        // One write, so the KILL is right behind the PARK.
        helper.send(&format!("PARK {fence} {} 1\nKILL {fence}", park.display()));
        let answer = helper.reply();
        let parked = format!("PARKED {fence} ");
        let refused = format!("ERROR {fence} park: ");
        assert!(
            answer.starts_with(&parked) || answer.starts_with(&refused),
            "{answer}"
        );
        eprintln!("{answer}");
        assert_eq!(helper.reply(), format!("EXITED {fence} exit:137"));
    }
}

/// What idle fibers cost the host, and how soon an idle fiber takes PARK
/// and KILL, with LAMPYR_HELPER_IDLE_FIBERS fibers (50 by default). An
/// idle fiber's thread must wake well under the 100 times a second a
/// 10 ms step woke it, as it wakes about 4 times, and a KILL must not
/// wait out a whole step. CPU time is printed but not checked, as a
/// shared host makes it too noisy to.
#[test]
fn idle_fibers_cost() {
    let n: usize = std::env::var("LAMPYR_HELPER_IDLE_FIBERS")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(50);
    assert!(
        n >= 2,
        "LAMPYR_HELPER_IDLE_FIBERS={n}: one fiber is parked and the rest killed"
    );
    let mut helper = Helper::start(&template());
    assert!(helper.line().starts_with("READY "));
    let run = helper.at("");
    let ep = |i: usize| run.join(format!("f{i}"));
    for i in 0..n {
        helper.send(&format!(
            "CLONE g/7/{i} {} 60000 - 1 {SEED}",
            ep(i).display()
        ));
        assert_eq!(helper.reply(), format!("CLONED g/7/{i}"));
    }
    // The births' last W reports and restores settle first.
    std::thread::sleep(Duration::from_secs(2));
    let pid = helper.child.id();
    // The helper's CPU time in clock ticks, its live threads' context
    // switches, and which threads those are. CPU time counts threads that
    // have exited, and switches do not, so the threads are compared too.
    let usage = || {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        let fields: Vec<&str> = stat[stat.rfind(')').unwrap() + 2..].split(' ').collect();
        let ticks = fields[11].parse::<u64>().unwrap() + fields[12].parse::<u64>().unwrap();
        let mut switches = 0u64;
        let mut tasks = Vec::new();
        for task in std::fs::read_dir(format!("/proc/{pid}/task")).unwrap() {
            let task = task.unwrap();
            tasks.push(task.file_name());
            let status = std::fs::read_to_string(task.path().join("status")).unwrap_or_default();
            for line in status.lines() {
                if let Some(v) = line
                    .strip_prefix("voluntary_ctxt_switches:")
                    .or_else(|| line.strip_prefix("nonvoluntary_ctxt_switches:"))
                {
                    switches += v.trim().parse::<u64>().unwrap();
                }
            }
        }
        tasks.sort();
        (ticks, switches, tasks)
    };
    let window = Duration::from_secs(3);
    let (t0, s0, before) = usage();
    std::thread::sleep(window);
    let (t1, s1, after) = usage();
    assert_eq!(
        before, after,
        "threads came or went in the window, so the switches are not all counted"
    );
    // USER_HZ, which /proc counts CPU time in: 100 on most builds, but
    // set by the architecture, so the kernel is asked.
    // SAFETY: sysconf has no preconditions.
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64;
    assert!(hz > 0.0, "sysconf(_SC_CLK_TCK) failed");
    let switches = s1.saturating_sub(s0) as f64 / window.as_secs_f64();
    let per_fiber = switches / n as f64;
    println!(
        "{n} idle fibers: {:.3} CPUs, {switches:.0} context switches/s, \
         {per_fiber:.1} per fiber",
        (t1 - t0) as f64 / hz / window.as_secs_f64(),
    );
    // The helper's other threads switch too, and are counted against the
    // fibers, which only leaves the ceiling more room with more fibers.
    assert!(
        per_fiber < 20.0,
        "{per_fiber:.1} context switches a second per idle fiber, nearer \
         a 10 ms step's 100 than the 4 of a 250 ms one"
    );

    let park = helper.park("park");
    std::fs::create_dir(&park).unwrap();
    let started = std::time::Instant::now();
    helper.send(&format!("PARK g/7/0 {} 0", park.display()));
    let parked = helper.reply();
    let took = started.elapsed();
    assert!(parked.starts_with("PARKED g/7/0 "), "{parked}");
    assert_eq!(helper.reply(), "EXITED g/7/0 exit:0");
    println!("PARK of an idle fiber answered in {took:?}");
    // Without the nudge, a KILL waits for its fiber's 250 ms step to run
    // out, which comes at a different point in each fiber's step, so the
    // median would be near half a step. With it, the KILL is taken in
    // about 10 ms. The gap between KILLs keeps them from all landing at
    // one point in the fibers' steps.
    let mut kills = Vec::new();
    for i in 1..n.min(21) {
        std::thread::sleep(Duration::from_millis(37));
        let started = std::time::Instant::now();
        helper.send(&format!("KILL g/7/{i}"));
        assert_eq!(helper.reply(), format!("EXITED g/7/{i} exit:137"));
        kills.push(started.elapsed());
    }
    kills.sort();
    let (median, max) = (kills[kills.len() / 2], kills[kills.len() - 1]);
    println!(
        "KILL of an idle fiber: median {median:?}, max {max:?} over {}",
        kills.len()
    );
    assert!(
        median < Duration::from_millis(60),
        "a KILL of an idle fiber took a median {median:?} to be EXITED, as \
         if it waited out its 250 ms step rather than being woken"
    );
}

#[test]
fn handoff_clone_park_and_resume_over_fd3_channel() {
    let mut helper = Helper::start(&incarnation_template());
    let ready = helper.line();
    assert!(
        ready.starts_with("READY "),
        "got {ready:?}; log:\n{}",
        helper.log()
    );
    handoff_clone_park_and_resume(&mut helper);
}

/// A HANDOFF fiber cloned, served over TLS the helper terminates, parked
/// and resumed with a rotated caller pin, then killed, on `helper`, which
/// runs the incarnation template and has said READY.
fn handoff_clone_park_and_resume(helper: &mut Helper) {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use rustix::net::{
        AddressFamily, SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags,
        SocketType, sendmsg, socketpair,
    };
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
    use rustls::{
        CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, Error as TlsError,
        RootCertStore, SignatureScheme, StreamOwned, version,
    };
    use sha2::{Digest, Sha256};
    use std::io::IoSlice;
    use std::mem::MaybeUninit;
    use std::net::{Ipv4Addr, TcpListener, TcpStream};
    use std::os::fd::{AsFd, OwnedFd};
    use std::sync::Arc;

    const SRV_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINQD6zM8iFJGn22NK5MslQnHcJOU1t9VKSu7+vf4cWii\n-----END PRIVATE KEY-----\n";
    const SRV_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIBHjCB0aADAgECAgEBMAUGAytlcDAZMRcwFQYDVQQDEw5maWJlcmQgaGFuZG9m\nZjAgFw03MDAxMDEwMDAwMDBaGA85OTk5MTIzMTIzNTk1OVowGTEXMBUGA1UEAxMO\nZmliZXJkIGhhbmRvZmYwKjAFBgMrZXADIQCEtp1e7ah5iBc2kLLncicgG7nCkmzF\nZj2jTZSXHywyr6M8MDowDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUF\nBwMBMBMGA1UdEQQMMAqCCCouZmliZXJkMAUGAytlcANBAIfENGBQNWnqXbX6eu5L\nG8oqgNumhi/xlOzfQumTIaPiLKe6pt3+Yov+k9YMPXSovIAzTplgivuiI5bmQNcC\nJwo=\n-----END CERTIFICATE-----\n";
    const CALLER1_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIBZTCCAQqgAwIBAgIBAjAKBggqhkjOPQQDAjAUMRIwEAYDVQQDEwlmaWJlcmQt\nY2EwIBcNMjAwMTAxMDAwMDAwWhgPMjA5OTAxMDEwMDAwMDBaMBcxFTATBgNVBAMT\nDGZpYmVyLXJvdXRlcjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABG/tEdj0iZW9\n4VTDrzy1Iu/q69ZAIhNHvybmq3QkR7YFTeHJ18DcjkvTkHjE8SxKIPZagG9qDnHY\nRjRz4vmKp3ajSDBGMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcD\nAjAfBgNVHSMEGDAWgBRfognmSzL8XEgT5NoirU4H8tLQTDAKBggqhkjOPQQDAgNJ\nADBGAiEA2SbJ0zuuD28uTmcG43pvyli+pt02diytfNK9IWp3ntkCIQCZYHqI82hP\nvlUPVekui2VMmeJAgjdAlgJ8hB9AdxDKnA==\n-----END CERTIFICATE-----\n";
    const CALLER1_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgy8OAc5sqEO4OxXZc\njbwi4qI7+8ZGshdRL1qDdTiiwt+hRANCAARv7RHY9ImVveFUw688tSLv6uvWQCIT\nR78m5qt0JEe2BU3hydfA3I5L05B4xPEsSiD2WoBvag5x2EY0c+L5iqd2\n-----END PRIVATE KEY-----\n";
    const CALLER2_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIBazCCARKgAwIBAgIBAzAKBggqhkjOPQQDAjAUMRIwEAYDVQQDEwlmaWJlcmQt\nY2EwIBcNMjAwMTAxMDAwMDAwWhgPMjA5OTAxMDEwMDAwMDBaMB8xHTAbBgNVBAMT\nFG90aGVyLWNhbGxlci1zYW1lLWNhMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\nuJbHGBzoCtudtTwCpoH5CJ4texxifn1YtoKOfhBUe+fHrd2Ttp6CIw3JPQyVaVZ6\nwRyEeI0qnmd7a7aUOFOsq6NIMEYwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoG\nCCsGAQUFBwMCMB8GA1UdIwQYMBaAFF+iCeZLMvxcSBPk2iKtTgfy0tBMMAoGCCqG\nSM49BAMCA0cAMEQCIE0/osXJ2pRhMSD1KYjRThkgQ/2Tz5hNd7p+AKwKUMj+AiAw\nF3/y0cLj/DTUeBYzhjcpmqLWKYLH2XZh2gTaLZNSDg==\n-----END CERTIFICATE-----\n";
    const CALLER2_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQggRh3/9kB8IUZFTCW\nKbcF5jgVfeYB/FqlHRAzJFGwyWehRANCAAS4lscYHOgK2521PAKmgfkIni17HGJ+\nfVi2go5+EFR758et3ZO2noIjDck9DJVpVnrBHIR4jSqeZ3trtpQ4U6yr\n-----END PRIVATE KEY-----\n";

    #[derive(Debug)]
    struct PinnedSrvVerifier(Arc<dyn ServerCertVerifier>);
    impl ServerCertVerifier for PinnedSrvVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, TlsError> {
            let expected = CertificateDer::from_pem_slice(SRV_CERT_PEM.as_bytes()).unwrap();
            if end_entity.as_ref() != expected.as_ref() {
                return Err(TlsError::InvalidCertificate(
                    CertificateError::UnknownIssuer,
                ));
            }
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, TlsError> {
            self.0.verify_tls12_signature(message, cert, dss)
        }
        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, TlsError> {
            self.0.verify_tls13_signature(message, cert, dss)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.supported_verify_schemes()
        }
    }

    #[allow(deprecated)]
    let make_client_cfg = |cert_pem: &str, key_pem: &str| -> Arc<ClientConfig> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(SRV_CERT_PEM.as_bytes()).unwrap())
            .unwrap();
        let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            provider.clone(),
        )
        .build()
        .unwrap();
        let certs = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
        Arc::new(
            ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(PinnedSrvVerifier(inner)))
                .with_client_auth_cert(certs, key)
                .unwrap(),
        )
    };

    let x5t_of = |pem: &str| -> String {
        let der = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
        URL_SAFE_NO_PAD.encode(Sha256::digest(der.as_ref()))
    };

    let make_incarnation =
        |generation: &str, kind: &str, fence: &str, caller_pem: &str| -> Vec<u8> {
            let x5t = x5t_of(caller_pem);
            let mut out = vec![b'i'];
            for f in [
                generation,
                kind,
                fence,
                "handoff",
                "-",
                "-",
                SRV_KEY_PEM,
                SRV_CERT_PEM,
                &x5t,
                caller_pem,
                SEED,
            ] {
                out.extend_from_slice(f.as_bytes());
                out.push(0);
            }
            out
        };

    let send_channel = |ch: &OwnedFd, bytes: &[u8], fds: &[std::os::fd::BorrowedFd<'_>]| {
        let iov = [IoSlice::new(bytes)];
        if fds.is_empty() {
            let mut empty = SendAncillaryBuffer::default();
            sendmsg(ch, &iov, &mut empty, SendFlags::empty()).unwrap();
        } else {
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
            let mut cmsg = SendAncillaryBuffer::new(&mut space);
            assert!(cmsg.push(SendAncillaryMessage::ScmRights(fds)));
            sendmsg(ch, &iov, &mut cmsg, SendFlags::empty()).unwrap();
        }
    };

    let tls_get_json = |host_ch: &OwnedFd,
                        cfg: Arc<ClientConfig>,
                        path: &str|
     -> Result<serde_json::Value, String> {
        let ln = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = ln.local_addr().unwrap();
        let client_tcp = TcpStream::connect(addr).unwrap();
        client_tcp
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let (server_tcp, _) = ln.accept().unwrap();
        let server_fd = OwnedFd::from(server_tcp);
        send_channel(host_ch, b"c", &[server_fd.as_fd()]);
        drop(server_fd);

        let sni = ServerName::try_from("rk000000000000000000000001.fiberd").unwrap();
        let conn = ClientConnection::new(cfg, sni).unwrap();
        let mut tls = StreamOwned::new(conn, client_tcp);
        if let Err(e) = write!(
            tls,
            "GET {path} HTTP/1.1\r\nHost: fiber\r\nConnection: close\r\n\r\n"
        ) {
            return Err(e.to_string());
        }
        let mut response = String::new();
        if let Err(e) = tls.read_to_string(&mut response)
            && !response.starts_with("HTTP/1.1 200")
        {
            return Err(e.to_string());
        }
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        let body = response
            .find('{')
            .zip(response.rfind('}'))
            .map(|(start, end)| &response[start..=end])
            .unwrap_or_else(|| panic!("no JSON body: {response}"));
        Ok(serde_json::from_str(body).unwrap())
    };

    // 1. CLONE handoff over fd 3 with SCM_RIGHTS SEQPACKET channel + 'i' record.
    let (host_ch1, helper_ch1) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    let rec1 = make_incarnation("1", "clone", "g/10/1", CALLER1_CERT_PEM);
    send_channel(&host_ch1, &rec1, &[]);
    helper.send_with_fd(
        &format!("CLONE g/10/1 handoff 60000 - 1 {SEED}"),
        helper_ch1.as_fd(),
    );
    drop(helper_ch1);
    assert_eq!(helper.reply(), "CLONED g/10/1");

    let cfg1 = make_client_cfg(CALLER1_CERT_PEM, CALLER1_KEY_PEM);
    let cfg2 = make_client_cfg(CALLER2_CERT_PEM, CALLER2_KEY_PEM);

    let seen1 = tls_get_json(&host_ch1, cfg1.clone(), "/?mutate=1").unwrap();
    assert_eq!(
        seen1["incarnation"],
        serde_json::json!({"fence": "g/10/1", "generation": 1}),
        "{seen1}"
    );
    assert_eq!(seen1["fiber_id"], "g/10/1", "{seen1}");
    assert_eq!(seen1["kept_len"], 1, "{seen1}");
    assert!(
        tls_get_json(&host_ch1, cfg2.clone(), "/").is_err(),
        "stranger caller certificate succeeded against g/10/1"
    );

    // 2. PARK g/10/1 and close its initial channel.
    let park = helper.park("handoff-park");
    std::fs::create_dir(&park).unwrap();
    helper.send(&format!("PARK g/10/1 {} 0", park.display()));
    assert!(helper.reply().starts_with("PARKED g/10/1 "));
    // fiberd owns parks, so their files are its uid's in any namespace.
    let owner = |path: &Path| {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path).unwrap().uid()
    };
    assert_eq!(owner(&park.join("lampyr-helper.json")), owner(&park));
    assert_eq!(helper.reply(), "EXITED g/10/1 exit:0");
    drop(host_ch1);

    // 3. RESUME g/10/2 with a fresh SEQPACKET channel and rotated caller cert (CALLER2).
    let (host_ch2, helper_ch2) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    let rec2 = make_incarnation("2", "resume", "g/10/2", CALLER2_CERT_PEM);
    send_channel(&host_ch2, &rec2, &[]);
    helper.send_with_fd(
        &format!("RESUME g/10/2 {} handoff 60000 2 {SEED}", park.display()),
        helper_ch2.as_fd(),
    );
    drop(helper_ch2);
    assert_eq!(helper.reply(), "CLONED g/10/2");

    assert!(
        tls_get_json(&host_ch2, cfg1, "/").is_err(),
        "previous caller certificate succeeded after RESUME rebound caller pin"
    );
    let seen2 = tls_get_json(&host_ch2, cfg2, "/").unwrap();
    assert_eq!(
        seen2["incarnation"],
        serde_json::json!({"fence": "g/10/2", "generation": 2}),
        "{seen2}"
    );
    assert_eq!(seen2["fiber_id"], "g/10/1", "{seen2}");
    assert_eq!(
        seen2["kept_len"], 1,
        "resumed handoff guest lost in-memory state from before PARK: {seen2}"
    );

    helper.send("KILL g/10/2");
    assert_eq!(helper.reply(), "EXITED g/10/2 exit:137");
}

/// The network namespace a process is in.
fn netns_of(pid: u32) -> PathBuf {
    std::fs::read_link(format!("/proc/{pid}/ns/net")).unwrap()
}

/// The TCP ports in `range` something listens on in `pid`'s network
/// namespace, from its /proc/net tables, which are that namespace's.
fn listening_ports(pid: u32, range: std::ops::RangeInclusive<u16>) -> Vec<u16> {
    let mut ports = Vec::new();
    for table in ["tcp", "tcp6"] {
        let Ok(text) = std::fs::read_to_string(format!("/proc/{pid}/net/{table}")) else {
            continue;
        };
        for line in text.lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            // 0A is LISTEN.
            if f.get(3) != Some(&"0A") {
                continue;
            }
            let port = f[1].rsplit(':').next().unwrap();
            let port = u16::from_str_radix(port, 16).unwrap();
            if range.contains(&port) && !ports.contains(&port) {
                ports.push(port);
            }
        }
    }
    ports.sort_unstable();
    ports
}

/// A system call's result, or its errno.
fn check(rc: i32) -> std::io::Result<i32> {
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(rc)
}

/// `program`, which runs `act` in `pid`'s network namespace on a TCP
/// socket and `ip`:`port` before its exec, so an error there is spawn's.
/// For another namespace than the test's it joins `pid`'s user namespace
/// first, where the test, as its owner, has the capability to join it; a
/// process must have one thread for that, as a fork's child does.
fn in_netns_of(
    pid: u32,
    program: &str,
    (ip, port): ([u8; 4], u16),
    act: fn(i32, *const libc::sockaddr) -> std::io::Result<()>,
) -> Command {
    let namespaces = (netns_of(pid) != netns_of(std::process::id())).then(|| {
        let open = |ns| std::fs::File::open(format!("/proc/{pid}/ns/{ns}")).unwrap();
        (open("user"), open("net"))
    });
    let mut command = Command::new(program);
    // SAFETY: the child only makes system calls before it execs.
    unsafe {
        command.pre_exec(move || {
            if let Some((user, net)) = &namespaces {
                check(libc::setns(user.as_raw_fd(), libc::CLONE_NEWUSER))?;
                check(libc::setns(net.as_raw_fd(), libc::CLONE_NEWNET))?;
            }
            // Kept across the exec, for a listener to outlive it.
            let sock = check(libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0))?;
            let mut addr: libc::sockaddr_in = std::mem::zeroed();
            addr.sin_family = libc::AF_INET as libc::sa_family_t;
            addr.sin_port = port.to_be();
            addr.sin_addr.s_addr = u32::from_ne_bytes(ip);
            act(sock, (&raw const addr).cast())
        });
    }
    command
}

const ADDR_LEN: libc::socklen_t = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;

/// Connects to 127.0.0.1:`port` in `pid`'s network namespace.
fn connect_in_netns_of(pid: u32, port: u16) -> std::io::Result<()> {
    let connect = |sock, addr| {
        // SAFETY: `addr` is the sockaddr_in in_netns_of made.
        check(unsafe { libc::connect(sock, addr, ADDR_LEN) }).map(drop)
    };
    in_netns_of(pid, "true", ([127, 0, 0, 1], port), connect)
        .status()
        .map(|status| assert!(status.success(), "true failed: {status}"))
}

/// Another process listening on a port, until it is dropped.
struct Occupied(Child);

impl Occupied {
    /// One on 0.0.0.0:`port` in `pid`'s network namespace.
    fn in_netns_of(pid: u32, port: u16) -> Self {
        let listen = |sock, addr| {
            let on = 1i32;
            // SAFETY: `on` outlives the call, and `addr` is the
            // sockaddr_in in_netns_of made.
            unsafe {
                check(libc::setsockopt(
                    sock,
                    libc::SOL_SOCKET,
                    libc::SO_REUSEADDR,
                    (&raw const on).cast(),
                    4,
                ))?;
                check(libc::bind(sock, addr, ADDR_LEN))?;
                check(libc::listen(sock, 16)).map(drop)
            }
        };
        Self(
            in_netns_of(pid, "sleep", ([0, 0, 0, 0], port), listen)
                .arg("600")
                .spawn()
                .unwrap(),
        )
    }
}

impl Drop for Occupied {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A connection to 127.0.0.1:`port` from `pid`'s network namespace was
/// refused: nothing listens there.
fn assert_refused_in_netns_of(pid: u32, port: u16, who: &str) {
    match connect_in_netns_of(pid, port) {
        Err(e) if e.raw_os_error() == Some(libc::ECONNREFUSED) => {}
        other => panic!("port {port} from {who}'s network: {other:?}, not refused"),
    }
}

/// Two helpers in the network namespace mode, as two Revisions on one
/// Home: each serves its own fibers over DIRECT and HANDOFF, and neither
/// the Pod's network nor the other helper's reaches its guests' ports.
#[test]
fn netns_helpers_serve_and_cannot_reach_each_other() {
    let template = incarnation_template();
    // Disjoint ranges, so a port refused in B's network is not refused
    // only because B's guests hold it there. One asks with the flag, the
    // other with the environment.
    let (range_a, range_b) = (15000..=15009, 15010..=15019);
    let mut a = Helper::start_with(
        &template,
        &[
            "--port-range=15000-15009",
            "--metrics-listen=off",
            "--netns",
        ],
    );
    let mut b = Helper::start_with_env(
        &template,
        &["--port-range=15010-15019", "--metrics-listen=off"],
        &[("LAMPYR_HELPER_NETNS", "1")],
    );
    for (name, helper) in [("A", &mut a), ("B", &mut b)] {
        let ready = helper.line();
        assert!(
            ready.starts_with("READY "),
            "{name}: {ready:?}; log:\n{}",
            helper.log()
        );
        for said in [
            "guests run in a network namespace of their own",
            "confined by Landlock ABI ",
        ] {
            assert!(helper.log().contains(said), "{name}: {}", helper.log());
        }
    }
    let (pid_a, pid_b) = (a.child.id(), b.child.id());
    let me = netns_of(std::process::id());
    let (ns_a, ns_b) = (netns_of(pid_a), netns_of(pid_b));
    assert!(
        ns_a != me && ns_b != me && ns_a != ns_b,
        "test {me:?}, A {ns_a:?}, B {ns_b:?}"
    );

    for pid in [pid_a, pid_b] {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        for set in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
            assert!(
                status.contains(&format!("{set}:\t0000000000000000")),
                "{set} kept:\n{status}"
            );
        }
        assert!(status.contains("NoNewPrivs:\t1"), "{status}");
    }

    // Each serves over DIRECT, and over HANDOFF with a connection fiberd
    // accepted in the Pod's network.
    let (ep_a, ep_b) = (a.at("a"), b.at("b"));
    for (helper, ep) in [(&mut a, &ep_a), (&mut b, &ep_b)] {
        helper.send(&format!("CLONE g/1/1 {} 60000 - 1 {SEED}", ep.display()));
        assert_eq!(helper.reply(), "CLONED g/1/1", "log:\n{}", helper.log());
        let seen = incarnation_seen(ep);
        assert_eq!(seen["fiber_id"], "g/1/1", "{seen}");
        handoff_clone_park_and_resume(helper);
    }

    // The DIRECT fibers still serve, each on ports only its own network has.
    let ports_a = listening_ports(pid_a, range_a.clone());
    let ports_b = listening_ports(pid_b, range_b.clone());
    assert!(
        !ports_a.is_empty() && !ports_b.is_empty(),
        "{ports_a:?} {ports_b:?}"
    );
    assert!(
        listening_ports(std::process::id(), 15000..=15019).is_empty(),
        "a guest port is in the test's network"
    );
    for (pid, own, other, name) in [(pid_a, &ports_a, pid_b, "A"), (pid_b, &ports_b, pid_a, "B")] {
        for &port in own {
            // Its own network reaches it, so the refusals below are not
            // a failure to join a namespace.
            connect_in_netns_of(pid, port)
                .unwrap_or_else(|e| panic!("{name}'s port {port} from its own network: {e}"));
            match std::net::TcpStream::connect(("127.0.0.1", port)) {
                Err(e) if e.kind() == ErrorKind::ConnectionRefused => {}
                other => panic!("{name}'s port {port} from the test's network: {other:?}"),
            }
            assert_refused_in_netns_of(other, port, "the other helper");
        }
    }
    assert_eq!(incarnation_seen(&ep_a)["fiber_id"], "g/1/1");
    assert_eq!(incarnation_seen(&ep_b)["fiber_id"], "g/1/1");
}

/// A template with service bindings needs the Pod's network, so the mode
/// refuses it at warm rather than run fibers that cannot reach them.
#[test]
fn netns_refuses_a_template_with_bindings() {
    let dir = tempfile::tempdir().unwrap();
    let copy = dir.path().join("template");
    std::fs::create_dir(&copy).unwrap();
    // The template's files as they are, but for its metadata.
    for entry in std::fs::read_dir(template()).unwrap() {
        let entry = entry.unwrap();
        if entry.file_name() != "metadata.json" {
            std::os::unix::fs::symlink(entry.path(), copy.join(entry.file_name())).unwrap();
        }
    }
    let metadata = copy.join("metadata.json");
    let mut value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(template().join("metadata.json")).unwrap()).unwrap();
    value["project"]["bindings"] = serde_json::json!({"processor": "worker-processor"});
    std::fs::write(&metadata, serde_json::to_vec(&value).unwrap()).unwrap();

    let mut helper = Helper::start_with(&copy, &["--netns", "--metrics-listen=off"]);
    let line = helper.line();
    assert!(
        line.starts_with("ERROR warm ") && line.contains("service bindings"),
        "{line}"
    );
    // Without the mode, the same template warms.
    let mut plain = Helper::start_with_env(
        &copy,
        &["--metrics-listen=off"],
        &[("LAMPYR_HELPER_NETNS", "0")],
    );
    let ready = plain.line();
    assert!(
        ready.starts_with("READY "),
        "{ready}; log:\n{}",
        plain.log()
    );
}

/// The template is the tenant's, so on a shared Home its flags, which
/// fiberd puts after its own, are refused.
#[test]
fn netns_refuses_the_template_s_flags() {
    // The harness's own flags come first, so these name the template twice.
    let template = template();
    let dir = template.to_str().unwrap();
    let mut helper = Helper::start_with_env(
        &template,
        &["--template-dir", dir, "--metrics-listen=:9091"],
        &[("LAMPYR_HELPER_NETNS", "1")],
    );
    let line = helper.line();
    assert!(
        line.starts_with("ERROR warm --metrics-listen after --template-dir is the template's"),
        "{line}"
    );
}

/// A guest that prints without end fills neither the disk, however much
/// the log held before, nor the helper's time: it and its neighbour serve.
#[test]
fn a_guest_that_floods_the_log_is_capped_and_still_serves() {
    const MIB: usize = 1 << 20;
    // Past the burst and the room left.
    const FLOOD: usize = 24 * MIB;
    let state = State::new();
    let log = state.run().join("zygote.log");
    // Nearly full already, so the flood's burst takes it past its limit.
    std::fs::write(&log, "an earlier helper's line\n".repeat(15 * MIB / 25)).unwrap();
    let mut helper = Helper::start_in(
        state,
        &incarnation_template(),
        &["--metrics-listen=off"],
        &[],
    );
    assert!(helper.line().starts_with("READY "));
    let (a, b) = (helper.at("a"), helper.at("b"));
    for (fence, ep) in [("g/8/1", &a), ("g/8/2", &b)] {
        helper.send(&format!("CLONE {fence} {} 60000 - 1 {SEED}", ep.display()));
        assert_eq!(helper.reply(), format!("CLONED {fence}"));
    }

    let size = || std::fs::metadata(&log).unwrap().len();
    let mut largest = 0;
    let flood = std::thread::spawn({
        let a = a.clone();
        move || incarnation_seen_at(&a, &format!("/?print={}", FLOOD))
    });
    let started = std::time::Instant::now();
    let mut slowest = Duration::ZERO;
    while !flood.is_finished() {
        let asked = std::time::Instant::now();
        assert_eq!(incarnation_seen(&b)["fiber_id"], "g/8/2");
        slowest = slowest.max(asked.elapsed());
        largest = largest.max(size());
    }
    let took = started.elapsed();
    assert_eq!(flood.join().unwrap()["fiber_id"], "g/8/1");
    println!(
        "{FLOOD} bytes printed in {took:?}; log at most {largest} bytes; neighbour's slowest answer {slowest:?}"
    );
    assert!(largest <= 16 * MIB as u64, "the log grew to {largest}");

    // What a guest prints once there is room again is kept, and so is what
    // the helper says, whole.
    let flooded = std::time::Instant::now();
    let text = loop {
        incarnation_seen_at(&a, "/?print=0");
        std::thread::sleep(Duration::from_millis(200));
        let text = helper.log();
        if text.ends_with("\nhelper-fixture: printed\n") {
            break text;
        }
        assert!(
            flooded.elapsed() < LINE_TIMEOUT,
            "nothing kept after the flood"
        );
    };
    assert!(text.starts_with("helper: the log reached its limit"));
    // A busy host may print no faster than the log takes.
    if FLOOD as f64 > (8.0 + took.as_secs_f64()) * MIB as f64 {
        assert!(text.contains("\nhelper: dropped "));
    }
    assert!(size() <= 16 * MIB as u64);
    helper.send("KILL g/8/1");
    assert_eq!(helper.reply(), "EXITED g/8/1 exit:137");
    assert!(helper.log().contains("helper: < KILL g/8/1\n"));
}
