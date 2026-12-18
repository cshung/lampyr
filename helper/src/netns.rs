// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! A network namespace of the helper's own, for a Home that several
//! Revisions share.
//!
//! A guest's sockets are host sockets of this process, so its guests live
//! in this process's network namespace. In the grant Pod's, every
//! Revision's guest ports are side by side on one loopback, and only
//! hyperlight-unikraft's network policy keeps a guest from them. In a
//! namespace of the helper's own the kernel does too: nothing outside it
//! reaches its guests, and they have no route out of it.
//!
//! fiberd starts the helper as uid 0 with no capabilities, so it cannot
//! make a network namespace in the Pod's user namespace. It makes a user
//! namespace with it, brings the new `lo` up with the CAP_NET_ADMIN it has
//! there, and drops every capability it got. It writes no uid or gid map:
//! since Linux 5.12 mapping the parent's uid 0, even to itself, needs
//! CAP_SETFCAP, which the helper lacks. Unmapped, its ids read as 65534,
//! but the kernel still checks and creates files with the real ones, so it
//! opens what it did before, and no id is there to change to.
//!
//! It must run while the process has one thread: the kernel refuses
//! CLONE_NEWUSER to a process with more. Threads started later inherit the
//! namespace, and sockets made before keep the one they were made in, as
//! the metrics listener does.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use anyhow::{Context, Result, bail};

/// The environment variable that asks for the mode, as `--netns` does.
pub const ENV: &str = "LAMPYR_HELPER_NETNS";

/// Whether `value`, the environment variable's, asks for the mode. Unset
/// or empty does not; anything but a plain yes or no is refused, so a typo
/// does not run a shared Home without its namespace.
pub fn wanted(value: Option<&str>) -> Result<bool> {
    match value {
        None | Some("" | "0" | "false") => Ok(false),
        Some("1" | "true") => Ok(true),
        Some(other) => bail!("{ENV}={other:?} is not 1, true, 0 or false"),
    }
}

/// Moves this process into a new user and network namespace with `lo` up,
/// and leaves it no capabilities. Any failure leaves the helper unfit to
/// run a shared Home, so the caller ends the warm.
pub fn enter() -> Result<()> {
    let release = kernel_release().context("read the kernel release")?;
    if !kernel_supported(&release) {
        bail!(
            "Linux {release} is older than 5.3, which a network namespace of the helper's own needs"
        );
    }
    // SAFETY: unshare takes flags only; on error nothing changed.
    if unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) } != 0 {
        return Err(io::Error::last_os_error()).context(
            "unshare a user and network namespace (are unprivileged user namespaces allowed?)",
        );
    }
    loopback_up().context("bring lo up (does AppArmor restrict unprivileged user namespaces?)")?;
    drop_capabilities().context("drop the user namespace's capabilities")?;
    Ok(())
}

fn kernel_release() -> io::Result<String> {
    // SAFETY: utsname is plain bytes, and uname fills it.
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    // SAFETY: `uts` is a valid utsname for uname to write.
    if unsafe { libc::uname(&mut uts) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: uname NUL-terminates release within its array.
    let release = unsafe { std::ffi::CStr::from_ptr(uts.release.as_ptr()) };
    Ok(release.to_string_lossy().into_owned())
}

/// Whether the kernel `release` is Linux 5.3 or later. Before 5.3 each
/// network namespace counted SO_COOKIE on its own, and the helper holds
/// sockets from the Pod's namespace too (the metrics listener, and
/// fiberd's handed-off connections), so a cookie sock_diag reports for a
/// guest's listener could also be one of those (ports.rs, SocketId). From
/// 5.3 the count is the host's, and a cookie names one socket.
fn kernel_supported(release: &str) -> bool {
    let mut parts = release
        .split(|c: char| !c.is_ascii_digit())
        .map(|n| n.parse::<u32>());
    match (parts.next(), parts.next()) {
        (Some(Ok(major)), Some(Ok(minor))) => (major, minor) >= (5, 3),
        _ => false,
    }
}

/// Sets IFF_UP on the namespace's `lo`, which a new network namespace has
/// down: guests listen on 127.0.0.1, and the helper bridges to them there.
fn loopback_up() -> io::Result<()> {
    // SAFETY: socket takes plain arguments; the descriptor is owned below.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh descriptor nothing else owns.
    let sock = unsafe { OwnedFd::from_raw_fd(fd) };
    let raw = sock.as_raw_fd();
    // SAFETY: ifreq is plain data, valid zeroed.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, src) in req.ifr_name.iter_mut().zip(b"lo\0") {
        *dst = *src as libc::c_char;
    }
    // SAFETY: SIOCGIFFLAGS reads into the ifreq it is given.
    if unsafe { libc::ioctl(raw, libc::SIOCGIFFLAGS, &mut req) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: SIOCGIFFLAGS filled the flags member of the union.
    unsafe { req.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short };
    // SAFETY: SIOCSIFFLAGS reads the ifreq it is given.
    if unsafe { libc::ioctl(raw, libc::SIOCSIFFLAGS, &req) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Leaves the process no capabilities in its new user namespace, where it
/// got them all: it needed CAP_NET_ADMIN for `lo`, and nothing since. The
/// bounding set goes too, so an execve as uid 0 could not take them back.
fn drop_capabilities() -> io::Result<()> {
    for cap in 0.. {
        // SAFETY: prctl with integer arguments.
        if unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) } != 0 {
            let err = io::Error::last_os_error();
            // Past the kernel's last capability.
            if err.raw_os_error() == Some(libc::EINVAL) && cap > 0 {
                break;
            }
            return Err(err);
        }
    }
    #[repr(C)]
    struct Header {
        version: u32,
        pid: libc::c_int,
    }
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    const VERSION_3: u32 = 0x2008_0522;
    let header = Header {
        version: VERSION_3,
        pid: 0,
    };
    let data = [Data::default(); 2];
    // SAFETY: capset reads a v3 header and two data structs.
    if unsafe { libc::syscall(libc::SYS_capset, &header, data.as_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn only_a_plain_yes_or_no_is_taken() {
        for off in [None, Some(""), Some("0"), Some("false")] {
            assert!(!wanted(off).unwrap(), "{off:?}");
        }
        for on in [Some("1"), Some("true")] {
            assert!(wanted(on).unwrap(), "{on:?}");
        }
        for bad in ["yes", "on", "TRUE", " 1"] {
            let err = wanted(Some(bad)).unwrap_err().to_string();
            assert!(err.starts_with(ENV), "{err}");
        }
    }

    #[test]
    fn linux_5_3_and_later_is_supported() {
        for ok in [
            "5.3.0",
            "5.15.0-1020-azure",
            "6.8.0",
            "7.0.0-1020-azure",
            "10.0",
        ] {
            assert!(kernel_supported(ok), "{ok}");
        }
        for old in [
            "5.2.21",
            "4.19.0-25-amd64",
            "3.10.0-1160.el7.x86_64",
            "",
            "x",
            "5",
        ] {
            assert!(!kernel_supported(old), "{old}");
        }
    }

    /// The whole move, in a child process so the test runner keeps its
    /// namespaces and threads. Where the host refuses unprivileged user
    /// namespaces (Docker's default seccomp profile refuses the unshare, and
    /// Ubuntu's AppArmor restriction the capability `lo` needs) it must say so; the
    /// helper then ends its warm, whatever namespace it was left in.
    #[test]
    fn enter_moves_a_single_threaded_process_or_says_why_not() {
        // SAFETY: the child makes system calls, allocates (glibc keeps
        // malloc usable in a fork's child) and exits with _exit.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork: {}", io::Error::last_os_error());
        if pid == 0 {
            let parent = std::os::unix::process::parent_id();
            let code = match enter() {
                Ok(()) => {
                    // Connecting to 127.0.0.1 needs lo up.
                    let lo_up = std::net::TcpListener::bind("127.0.0.1:0")
                        .and_then(|l| std::net::TcpStream::connect(l.local_addr()?))
                        .is_ok();
                    let other = fs::read_link("/proc/self/ns/net").ok()
                        != fs::read_link(format!("/proc/{parent}/ns/net")).ok();
                    let no_caps = fs::read_to_string("/proc/self/status")
                        .is_ok_and(|s| s.contains("CapEff:\t0000000000000000"));
                    if lo_up && other && no_caps { 0 } else { 2 }
                }
                Err(_) => 1,
            };
            // SAFETY: _exit ends the child without running the test
            // harness's code.
            unsafe { libc::_exit(code) };
        }
        let mut status = 0;
        // SAFETY: waits for the child forked above.
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status), "{status:#x}");
        let code = libc::WEXITSTATUS(status);
        assert!(
            matches!(code, 0 | 1),
            "enter succeeded without lo up, a namespace of its own and no capabilities"
        );
        eprintln!(
            "netns::enter in a child: {}",
            if code == 0 {
                "moved"
            } else {
                "refused by the host"
            }
        );
    }
}
