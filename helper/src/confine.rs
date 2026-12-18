// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! What this process may reach on a Home that several Revisions share, if
//! a guest escapes into it.
//!
//! Every helper on such a Home runs as fiberd's uid in fiberd's mount and
//! PID namespaces, beside the keys, grants and tokens fiberd holds and the
//! other Revisions' run directories. Its own network namespace (netns.rs)
//! hides none of them, so Landlock does, with no privilege needed. The
//! helper may then open only:
//!
//! - its working directory, `<state>/run/<grant>`, for scratch and
//!   endpoints, and `<state>/deltas/<grant>`, where fiberd has it park;
//! - the template, to read;
//! - /dev/kvm or /dev/mshv;
//! - its own /proc/<pid>, the ephemeral port range, the list of CPUs and
//!   /sys/fs/cgroup, to read. The last shows other grants' memory counters and process ids;
//!   it is one rule as the helper reads each cgroup above its own.
//!
//! Descriptors it was given (fd 3, the log, handed-off connections) keep
//! working: Landlock checks an open, not what is already open. It cannot
//! execute anything, nor trace a process outside the domain.
//!
//! What else is covered depends on the kernel ([`gaps`] says what is not):
//!
//! | ABI | Linux | adds |
//! |---|---|---|
//! | 1 | 5.13 | opening, making and removing files; ptrace |
//! | 2 | 5.19 | (moving files between directories, refused before) |
//! | 3 | 6.2 | truncate(2) by path |
//! | 4 | 6.7 | TCP binds and connects, by port, but not listen(2) without a bind |
//! | 5 | 6.10 | ioctls on device files |
//! | 6 | 6.12 | signals to processes outside the domain |
//! | 9 | 7.1 | connecting to unix sockets by path |
//!
//! Abstract unix sockets belong to a network namespace, so netns.rs covers
//! them on every kernel. No ABI covers chmod, chown, utimes, stat or flock.
//!
//! [`MIN_ABI`] is refused below, which fails the warm. Without ABI 3 an
//! escaped helper could empty another Revision's parks or fiberd's keys
//! and ledger by path. The gaps above it let it disturb its neighbours or
//! talk to their sockets but read and write none of their files, and
//! current node images have them (Ubuntu 24.04's 6.8 is ABI 4), so there
//! the helper logs them and runs. AppArmor can close them.

use std::fs::{File, OpenOptions};
use std::io;
use std::ops::RangeInclusive;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};

/// The oldest Landlock ABI the mode runs on.
const MIN_ABI: u32 = 3;

// linux/landlock.h, which libc does not have.
const EXECUTE: u64 = 1 << 0;
const WRITE_FILE: u64 = 1 << 1;
const READ_FILE: u64 = 1 << 2;
const READ_DIR: u64 = 1 << 3;
const REMOVE_DIR: u64 = 1 << 4;
const REMOVE_FILE: u64 = 1 << 5;
const MAKE_CHAR: u64 = 1 << 6;
const MAKE_DIR: u64 = 1 << 7;
const MAKE_REG: u64 = 1 << 8;
const MAKE_SOCK: u64 = 1 << 9;
const MAKE_FIFO: u64 = 1 << 10;
const MAKE_BLOCK: u64 = 1 << 11;
const MAKE_SYM: u64 = 1 << 12;
const REFER: u64 = 1 << 13;
const TRUNCATE: u64 = 1 << 14;
const IOCTL_DEV: u64 = 1 << 15;
const RESOLVE_UNIX: u64 = 1 << 16;
const BIND_TCP: u64 = 1 << 0;
const CONNECT_TCP: u64 = 1 << 1;
const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
const SCOPE_SIGNAL: u64 = 1 << 1;
const CREATE_RULESET_VERSION: u32 = 1;
const RULE_PATH_BENEATH: i32 = 1;
const RULE_NET_PORT: i32 = 2;

const READ: u64 = READ_FILE | READ_DIR;
/// What the helper does in the directories it writes to. No links: a
/// symlink could aim what fiberd or `ly logs` opens there elsewhere.
const WRITE: u64 = READ | WRITE_FILE | TRUNCATE | MAKE_REG | MAKE_DIR | REMOVE_FILE | REMOVE_DIR;

#[repr(C)]
#[derive(Debug, PartialEq)]
struct Ruleset {
    access_fs: u64,
    access_net: u64,
    scoped: u64,
}

impl Ruleset {
    /// Everything `abi` can refuse, so whatever no rule allows is.
    fn new(abi: u32) -> Self {
        let since = |from: u32, right: u64| if abi >= from { right } else { 0 };
        Ruleset {
            access_fs: EXECUTE
                | WRITE
                | MAKE_SOCK
                | MAKE_CHAR
                | MAKE_FIFO
                | MAKE_BLOCK
                | MAKE_SYM
                | REFER
                | since(5, IOCTL_DEV)
                | since(9, RESOLVE_UNIX),
            access_net: since(4, BIND_TCP | CONNECT_TCP),
            scoped: since(6, SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL),
        }
    }
}

#[repr(C, packed)]
struct PathBeneath {
    allowed: u64,
    parent: i32,
}

#[repr(C)]
struct NetPort {
    allowed: u64,
    port: u64,
}

/// The descriptors the rules were made from. A rule is on an inode, and
/// /proc makes a new one for a path once nothing holds the last, so these
/// are kept as long as the process runs.
pub struct Confined {
    pub abi: u32,
    _held: Vec<File>,
}

/// Confines this thread, and those it starts from now on, for good.
/// `work` is the helper's working directory, as fiberd lays it out.
pub fn enter(work: &Path, template: &Path, guest_ports: &RangeInclusive<u16>) -> Result<Confined> {
    let parks = parks_of(work)?;
    // fiberd makes it for the grant's first park, too late for a rule, and
    // from then on removes only what is in it.
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&parks)
        .with_context(|| format!("make {}", parks.display()))?;
    confine(
        supported()?,
        &[
            (work, WRITE | MAKE_SOCK),
            (&parks, WRITE),
            (template, READ),
            (Path::new("/proc/self"), READ),
        ],
        guest_ports,
    )
}

/// Where fiberd has the helper of `<state>/run/<grant>` park.
fn parks_of(work: &Path) -> Result<PathBuf> {
    let (Some(grant), Some(run)) = (work.file_name(), work.parent()) else {
        bail!("{} is not a grant's run directory", work.display());
    };
    ensure!(
        run.file_name().is_some_and(|name| name == "run"),
        "{} is not <state>/run/<grant>, so where its parks go is unknown",
        work.display()
    );
    Ok(run.with_file_name("deltas").join(grant))
}

/// This kernel's Landlock ABI, if it is one the mode runs on.
fn supported() -> Result<u32> {
    // SAFETY: asks for the version, with no ruleset.
    let abi = check(unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<Ruleset>(),
            0,
            CREATE_RULESET_VERSION,
        )
    })
    .context("ask for Landlock (is it built in, and in the kernel's lsm= list?)")?;
    let abi = abi as u32;
    ensure!(
        abi >= MIN_ABI,
        "Landlock ABI {abi} is older than {MIN_ABI} (Linux 6.2), which confining the helper needs"
    );
    Ok(abi)
}

fn confine(abi: u32, dirs: &[(&Path, u64)], guest_ports: &RangeInclusive<u16>) -> Result<Confined> {
    let ruleset = Ruleset::new(abi);
    // SAFETY: the kernel reads the struct, whose fields it does not know
    // are zero at `abi`.
    let fd = check(unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &ruleset,
            size_of::<Ruleset>(),
            0,
        )
    })
    .context("create a Landlock ruleset")?;
    // SAFETY: a new descriptor nothing else owns.
    let rules = unsafe { OwnedFd::from_raw_fd(fd as i32) };

    let mut held = Vec::new();
    let mut allow = |path: &Path, access: u64| -> Result<()> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH)
            .open(path)
            .with_context(|| format!("open {}", path.display()))?;
        let rule = PathBeneath {
            allowed: access & ruleset.access_fs,
            parent: file.as_raw_fd(),
        };
        add_rule(&rules, RULE_PATH_BENEATH, &rule)
            .with_context(|| format!("allow {}", path.display()))?;
        held.push(file);
        Ok(())
    };
    for (path, access) in dirs {
        allow(path, *access)?;
    }
    for (path, access) in [
        ("/dev/kvm", READ_FILE | WRITE_FILE | IOCTL_DEV),
        ("/dev/mshv", READ_FILE | WRITE_FILE | IOCTL_DEV),
        ("/proc/sys/net/ipv4/ip_local_port_range", READ_FILE),
        ("/sys/fs/cgroup", READ),
        // glibc counts the CPUs with it, to size malloc's arenas.
        ("/sys/devices/system/cpu/online", READ_FILE),
    ] {
        // Each host has one hypervisor, and the others are done without.
        if Path::new(path).exists() {
            allow(Path::new(path), access)?;
        }
    }
    // The helper listens and connects only on its guests' ports. Connections
    // fiberd handed it are the Pod's sockets: one disconnected could connect
    // again, or bind and listen, on the Pod's network, past the helper's own
    // namespace, and there take a port fiberd relays or another tenant's
    // callers. Landlock does not check listen(2), which without a bind takes
    // a port the kernel picks, so that stays open.
    if ruleset.access_net != 0 {
        for port in guest_ports.clone() {
            let rule = NetPort {
                allowed: ruleset.access_net,
                port: port.into(),
            };
            add_rule(&rules, RULE_NET_PORT, &rule)
                .with_context(|| format!("allow TCP port {port}"))?;
        }
    }

    // SAFETY: prctl with integer arguments. Landlock asks for it of a
    // process without CAP_SYS_ADMIN.
    check(unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) }.into())
        .context("set no_new_privs")?;
    // SAFETY: a ruleset descriptor and no flags.
    check(unsafe { libc::syscall(libc::SYS_landlock_restrict_self, rules.as_raw_fd(), 0) })
        .context("enforce the Landlock ruleset")?;
    Ok(Confined { abi, _held: held })
}

fn add_rule<T>(rules: &OwnedFd, kind: i32, rule: &T) -> io::Result<()> {
    // SAFETY: `rule` is the struct `kind` names, which the kernel reads.
    check(unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            rules.as_raw_fd(),
            kind,
            rule as *const T,
            0,
        )
    })
    .map(drop)
}

/// What an escaped helper may still do that Landlock covers on a later
/// kernel than one of `abi`, or on none.
pub fn gaps(abi: u32) -> String {
    let mut gaps = Vec::new();
    for (since, gap) in [
        (
            4,
            "connecting a handed-off TCP socket elsewhere, or listening on a port of choice",
        ),
        (5, "ioctls on devices it has open"),
        (6, "signals to fiberd and other helpers"),
        (9, "connecting to others' unix sockets by path"),
    ] {
        if abi < since {
            gaps.push(gap);
        }
    }
    gaps.push("listening with a handed-off TCP socket on a port the kernel picks");
    gaps.push("chmod and chown of fiberd's files");
    gaps.join(", ")
}

fn check(rc: i64) -> io::Result<i64> {
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(rc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::os::unix::net::{UnixListener, UnixStream};

    #[test]
    fn parks_are_beside_the_run_directory() {
        assert_eq!(
            parks_of(Path::new("/var/lib/fiberd/run/uid-1")).unwrap(),
            Path::new("/var/lib/fiberd/deltas/uid-1")
        );
        for other in ["/", "/run", "/srv/helper"] {
            assert!(parks_of(Path::new(other)).is_err(), "{other}");
        }
    }

    #[test]
    fn a_ruleset_asks_only_for_what_its_abi_has() {
        let all_fs = |bits: u32| (1u64 << bits) - 1;
        for (abi, fs, net, scoped) in [
            (3, 15, 0, 0),
            (4, 15, BIND_TCP | CONNECT_TCP, 0),
            (5, 16, BIND_TCP | CONNECT_TCP, 0),
            (6, 16, BIND_TCP | CONNECT_TCP, 3),
            (8, 16, BIND_TCP | CONNECT_TCP, 3),
            (9, 17, BIND_TCP | CONNECT_TCP, 3),
            (12, 17, BIND_TCP | CONNECT_TCP, 3),
        ] {
            let want = Ruleset {
                access_fs: all_fs(fs),
                access_net: net,
                scoped,
            };
            assert_eq!(Ruleset::new(abi), want, "ABI {abi}");
        }
        assert!(gaps(3).contains("signals"));
        assert!(!gaps(6).contains("signals"));
        assert!(gaps(8).contains("by path"));
        assert!(!gaps(9).contains("by path"));
    }

    /// Disconnects an accepted `socket`, which frees its port, and has it
    /// listen on `port`.
    fn rebind(socket: &TcpStream, port: u16) -> io::Result<()> {
        // SAFETY: zeroed is a valid sockaddr_in, of AF_UNSPEC.
        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let (fd, size) = (
            socket.as_raw_fd(),
            size_of::<libc::sockaddr_in>() as libc::socklen_t,
        );
        // SAFETY: a sockaddr_in and its size.
        check(unsafe { libc::connect(fd, (&raw const addr).cast(), size) }.into())?;
        addr.sin_family = libc::AF_INET as u16;
        addr.sin_port = port.to_be();
        // SAFETY: as above.
        check(unsafe { libc::bind(fd, (&raw const addr).cast(), size) }.into())?;
        // SAFETY: a socket and a number.
        check(unsafe { libc::listen(fd, 1) }.into()).map(drop)
    }

    /// Disconnects `socket` and connects it to `to`.
    fn reconnect(socket: &TcpStream, to: SocketAddr) -> io::Result<()> {
        // SAFETY: zeroed is a valid sockaddr_in, of AF_UNSPEC.
        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let connect = |addr: &libc::sockaddr_in| {
            // SAFETY: a sockaddr_in and its size.
            check(
                unsafe {
                    libc::connect(
                        socket.as_raw_fd(),
                        (&raw const *addr).cast(),
                        size_of::<libc::sockaddr_in>() as u32,
                    )
                }
                .into(),
            )
        };
        connect(&addr)?;
        addr.sin_family = libc::AF_INET as u16;
        addr.sin_port = to.port().to_be();
        addr.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
        connect(&addr).map(drop)
    }

    /// Landlock confines a thread and what it starts, so one thread here is
    /// the confined helper, and the rest of this process stays as it is.
    /// Where the kernel cannot, LAMPYR_HELPER_REQUIRE_NETNS, which CI sets,
    /// fails the test.
    #[test]
    fn a_confined_helper_keeps_its_own_files_and_loses_the_rest() {
        if let Err(e) = supported() {
            let required = std::env::var_os("LAMPYR_HELPER_REQUIRE_NETNS").is_some();
            assert!(!required, "{e:#}");
            return;
        }
        let state = tempfile::tempdir().unwrap();
        let at = |path: &str| state.path().join(path);
        for dir in ["run/a", "run/b", "deltas/b", "private", "template"] {
            fs::create_dir_all(at(dir)).unwrap();
        }
        let files = [
            "private/key",
            "run/b/zygote.log",
            "deltas/b/park",
            "template/t",
        ];
        for file in files {
            fs::write(at(file), "theirs").unwrap();
        }
        let _peer = UnixListener::bind(at("run/b/1.sock")).unwrap();
        let escaped = std::thread::scope(|s| s.spawn(|| try_to_escape(state.path())).join());
        if let Err(e) = escaped.unwrap() {
            panic!("{e:#}");
        }
        for file in files {
            assert_eq!(fs::read(at(file)).unwrap(), b"theirs", "{file}");
        }
    }

    /// Does, confined, what a guest that escaped into the helper would
    /// try, and what the helper itself does. The process that started this
    /// one is the peer: like another helper, of the same uid and outside
    /// the domain.
    fn try_to_escape(state: &Path) -> Result<()> {
        let at = |path: &str| state.join(path);
        let abi = supported()?;
        let peer_pid = std::os::unix::process::parent_id();
        let guest_listener = TcpListener::bind("127.0.0.1:0")?;
        let pod = TcpListener::bind("127.0.0.1:0")?;
        let (guest, pod_addr) = (guest_listener.local_addr()?, pod.local_addr()?);
        let handed_off = TcpStream::connect(pod_addr)?;
        // What fiberd passes is a connection it accepted, bound to no port
        // of its own once disconnected.
        let accepted = pod.accept()?.0;
        let free_port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
        let mut log = File::create(at("run/a/zygote.log"))?;

        let held = enter(
            &at("run/a"),
            &at("template"),
            &(guest.port()..=guest.port()),
        )?;
        let denied = |what: &str, got: io::Result<()>| match got {
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => Ok(()),
            other => bail!("{what}: {other:?}"),
        };
        let read = |path: &Path| fs::read(path).map(drop);
        denied("read a key", read(&at("private/key")))?;
        denied("read a peer's log", read(&at("run/b/zygote.log")))?;
        denied("read a peer's park", read(&at("deltas/b/park")))?;
        denied("list run", fs::read_dir(at("run")).map(drop))?;
        denied("list parks", fs::read_dir(at("deltas")).map(drop))?;
        denied("write a key", fs::write(at("private/key"), "mine"))?;
        let key = std::ffi::CString::new(at("private/key").to_str().unwrap()).unwrap();
        // SAFETY: a C string.
        let cut = check(unsafe { libc::truncate(key.as_ptr(), 0) }.into()).map(drop);
        denied("truncate a key", cut)?;
        denied("make a file", fs::write(at("run/b/new"), ""))?;
        denied("remove a park", fs::remove_file(at("deltas/b/park")))?;
        denied("write the template", fs::write(at("template/t"), ""))?;
        denied("read /etc", read(Path::new("/etc/passwd")))?;
        // SAFETY: a program and its arguments, NULL-terminated. Were it
        // run, /bin/false would fail the tests.
        let run = check(
            unsafe {
                let name = c"/bin/false".as_ptr();
                libc::execv(name, [name, std::ptr::null()].as_ptr())
            }
            .into(),
        );
        denied("execute", run.map(drop))?;
        denied(
            "make a symlink",
            std::os::unix::fs::symlink("/etc", at("run/a/link")),
        )?;
        let peer_proc = PathBuf::from(format!("/proc/{peer_pid}"));
        denied("read a peer's environ", read(&peer_proc.join("environ")))?;
        let root = PathBuf::from("/proc/self/root");
        let key = root.join(at("private/key").strip_prefix("/")?);
        denied("read a key through /proc/self/root", read(&key))?;
        if abi >= 4 {
            denied(
                "reconnect a handed-off socket",
                reconnect(&handed_off, pod_addr),
            )?;
            denied(
                "listen on a handed-off socket",
                rebind(&accepted, free_port),
            )?;
        }
        // SAFETY: signal 0 only asks whether it may be sent.
        let signal = unsafe { libc::kill(peer_pid as i32, 0) };
        let refused = io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
        ensure!(abi < 6 || signal < 0 && refused, "signalled a peer");
        let socket = UnixStream::connect(at("run/b/1.sock")).map(drop);
        if abi >= 9 {
            denied("connect to a peer's socket", socket)?;
        }

        // What the helper does itself.
        io::Write::write_all(&mut log, b"line\n")?;
        fs::create_dir_all(at("run/a/fibers/1"))?;
        fs::write(at("run/a/fibers/1/incarnation"), "{}")?;
        fs::remove_dir_all(at("run/a/fibers"))?;
        let endpoint = at("run/a/1.sock");
        let _listener = UnixListener::bind(&endpoint)?;
        UnixStream::connect(&endpoint)?;
        fs::remove_file(&endpoint)?;
        fs::create_dir(at("deltas/a/1-1"))?;
        fs::write(at("deltas/a/1-1/tmp"), "state")?;
        fs::rename(at("deltas/a/1-1/tmp"), at("deltas/a/1-1/blob"))?;
        ensure!(fs::read(at("deltas/a/1-1/blob"))? == b"state");
        fs::read(at("template/t"))?;
        TcpStream::connect(guest)?;
        fs::read_dir("/proc/self/fd")?;
        fs::read("/proc/self/net/tcp")?;
        fs::read("/proc/self/cgroup")?;
        fs::read("/proc/sys/net/ipv4/ip_local_port_range")?;
        // SAFETY: this process may signal itself.
        ensure!(unsafe { libc::kill(libc::getpid(), 0) } == 0);
        drop(held);
        Ok(())
    }
}
