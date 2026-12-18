// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! Prometheus `/metrics` endpoint for warm VM pool telemetry.
//!
//! Runs a single bounded acceptor thread so scraping never competes with
//! sandbox restores or exhausts file descriptors.

use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use rustix::net::{AddressFamily, SocketFlags, SocketType, sockopt};

use crate::log::log;
use crate::warm::{WarmMetricsSnapshot, WarmPool};

/// Default Prometheus scrape port inside a Home Pod, matching fiber-router.
pub const DEFAULT_PORT: u16 = 9090;

const IO_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_REQUEST_BYTES: usize = 4096;
const ACCEPT_BACKOFF: Duration = Duration::from_millis(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetricsListen {
    Default,
    Disabled,
    Port(u16),
    Explicit(SocketAddr),
}

pub fn parse_listen(raw: &str) -> Result<MetricsListen> {
    if raw.is_empty() || raw == "off" {
        return Ok(MetricsListen::Disabled);
    }
    if let Some(port_str) = raw.strip_prefix(':') {
        let port: u16 = port_str
            .parse()
            .with_context(|| format!("--metrics-listen {raw:?} is not a valid [HOST]:PORT"))?;
        return Ok(MetricsListen::Port(port));
    }
    let addr: SocketAddr = raw
        .parse()
        .with_context(|| format!("--metrics-listen {raw:?} is not a valid [HOST]:PORT"))?;
    Ok(MetricsListen::Explicit(addr))
}

impl MetricsListen {
    pub fn explicit_port(self) -> Option<u16> {
        match self {
            Self::Port(port) if port != 0 => Some(port),
            Self::Explicit(addr) if addr.port() != 0 => Some(addr.port()),
            _ => None,
        }
    }
}

fn bind_dual_stack(port: u16) -> io::Result<TcpListener> {
    let sock = match rustix::net::socket_with(
        AddressFamily::INET6,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    ) {
        Ok(sock) => sock,
        Err(rustix::io::Errno::AFNOSUPPORT | rustix::io::Errno::PROTONOSUPPORT) => {
            return TcpListener::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)));
        }
        Err(err) => return Err(io::Error::from(err)),
    };
    let _ = sockopt::set_socket_reuseaddr(&sock, true);
    if let Err(err) = sockopt::set_ipv6_v6only(&sock, false) {
        if matches!(
            err,
            rustix::io::Errno::NOPROTOOPT
                | rustix::io::Errno::INVAL
                | rustix::io::Errno::AFNOSUPPORT
        ) {
            return TcpListener::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)));
        }
        return Err(io::Error::from(err));
    }
    rustix::net::bind(&sock, &SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)))
        .map_err(io::Error::from)?;
    rustix::net::listen(&sock, 128).map_err(io::Error::from)?;
    Ok(TcpListener::from(sock))
}

pub struct MetricsServer {
    local_addr: SocketAddr,
    wake_write: Option<OwnedFd>,
    handle: Option<JoinHandle<()>>,
}

/// Binds the listener `listen` asks for, or None when metrics are off or
/// the default port is unavailable. Apart from serving, so the helper can
/// bind it in the Pod's network namespace before it moves to its own
/// (netns.rs): a socket keeps the namespace it was made in.
pub fn bind(
    listen: MetricsListen,
    guest_ports: &std::ops::RangeInclusive<u16>,
) -> Result<Option<TcpListener>> {
    if let Some(port) = listen.explicit_port()
        && guest_ports.contains(&port)
    {
        bail!(
            "--metrics-listen port {port} overlaps --port-range {}-{}",
            guest_ports.start(),
            guest_ports.end()
        );
    }
    let listener = match listen {
        MetricsListen::Disabled => return Ok(None),
        MetricsListen::Default => {
            if guest_ports.contains(&DEFAULT_PORT) {
                return Ok(None);
            }
            // On a Home shared by several helpers only the first gets the
            // default port; the others need a --metrics-listen of their own.
            match bind_dual_stack(DEFAULT_PORT) {
                Ok(listener) => listener,
                Err(err) => {
                    log!(
                        "helper: metrics listener :{DEFAULT_PORT} unavailable ({err}); continuing"
                    );
                    return Ok(None);
                }
            }
        }
        MetricsListen::Port(port) => {
            bind_dual_stack(port).with_context(|| format!("bind metrics listener :{port}"))?
        }
        MetricsListen::Explicit(addr) => {
            TcpListener::bind(addr).with_context(|| format!("bind metrics listener {addr}"))?
        }
    };
    listener
        .set_nonblocking(true)
        .context("set metrics listener nonblocking")?;
    Ok(Some(listener))
}

impl MetricsServer {
    #[cfg(test)]
    pub fn start(
        listen: MetricsListen,
        guest_ports: &std::ops::RangeInclusive<u16>,
        pool: Option<WarmPool>,
    ) -> Result<Option<Self>> {
        bind(listen, guest_ports)?
            .map(|listener| Self::serve(listener, pool))
            .transpose()
    }

    /// Serves `listener`, which bind made, on a thread of its own.
    pub fn serve(listener: TcpListener, pool: Option<WarmPool>) -> Result<Self> {
        let local_addr = listener
            .local_addr()
            .context("read metrics listener address")?;
        log!("helper: metrics listening on {local_addr}");
        let (wake_read, wake_write) = wake_pipe().context("create metrics shutdown pipe")?;

        let handle = thread::Builder::new()
            .name("helper-metrics".into())
            .spawn(move || accept_loop(listener, wake_read, pool))
            .context("spawn metrics thread")?;

        Ok(Self {
            local_addr,
            wake_write: Some(wake_write),
            handle: Some(handle),
        })
    }

    #[cfg(test)]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    #[allow(dead_code)]
    pub fn port(&self) -> u16 {
        self.local_addr.port()
    }
}

impl Drop for MetricsServer {
    fn drop(&mut self) {
        drop(self.wake_write.take());
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn wake_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0; 2];
    // SAFETY: `fds` points to two valid `c_int` slots; `O_CLOEXEC | O_NONBLOCK`
    // ensures neither descriptor leaks across exec or blocks.
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `pipe2` initialized two fresh file descriptors owned solely here.
    unsafe { Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))) }
}

fn accept_loop(listener: TcpListener, wake_read: OwnedFd, pool: Option<WarmPool>) {
    loop {
        let mut poll_fds = [
            libc::pollfd {
                fd: listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: wake_read.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: `poll_fds` lives on the stack with two valid open descriptors.
        let rc = unsafe { libc::poll(poll_fds.as_mut_ptr(), poll_fds.len() as _, -1) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            thread::sleep(ACCEPT_BACKOFF);
            continue;
        }
        if poll_fds[1].revents != 0 {
            return;
        }
        if poll_fds[0].revents == 0 {
            continue;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                let snap = pool
                    .as_ref()
                    .map(WarmPool::metrics_snapshot)
                    .unwrap_or_default();
                let _ = serve_one(stream, snap);
            }
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(_) => {
                thread::sleep(ACCEPT_BACKOFF);
            }
        }
    }
}

fn serve_one(mut stream: TcpStream, snap: WarmMetricsSnapshot) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    let deadline = Instant::now() + IO_TIMEOUT;

    let mut req = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    let header_end = loop {
        if let Some(pos) = find_header_end(&req) {
            break Some(pos);
        }
        if req.len() >= MAX_REQUEST_BYTES {
            break None;
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "metrics request timed out",
            ));
        }
        stream.set_read_timeout(Some(rem))?;
        let max_read = (MAX_REQUEST_BYTES - req.len()).min(chunk.len());
        match stream.read(&mut chunk[..max_read]) {
            Ok(0) => return Ok(()),
            Ok(n) => req.extend_from_slice(&chunk[..n]),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    };
    let write_rem = deadline.saturating_duration_since(Instant::now());
    if write_rem.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "metrics request timed out",
        ));
    }
    stream.set_write_timeout(Some(write_rem))?;

    let Some(end) = header_end else {
        write_response(
            &mut stream,
            "431 Request Header Fields Too Large",
            &[],
            b"request headers too large\n",
            false,
        )?;
        let _ = stream.shutdown(Shutdown::Both);
        return Ok(());
    };

    let head = std::str::from_utf8(&req[..end]).unwrap_or("");
    let first_line = head.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let path = target.split('?').next().unwrap_or(target);

    if path != "/metrics" {
        write_response(
            &mut stream,
            "404 Not Found",
            &[],
            b"not found\n",
            method == "HEAD",
        )?;
    } else if method == "GET" || method == "HEAD" {
        let body = render_metrics(snap);
        write_response(
            &mut stream,
            "200 OK",
            &[("Content-Type", "text/plain; version=0.0.4; charset=utf-8")],
            body.as_bytes(),
            method == "HEAD",
        )?;
    } else {
        write_response(
            &mut stream,
            "405 Method Not Allowed",
            &[("Allow", "GET, HEAD")],
            b"method not allowed\n",
            false,
        )?;
    }
    let _ = stream.shutdown(Shutdown::Both);
    Ok(())
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .or_else(|| buf.windows(2).position(|w| w == b"\n\n"))
}

fn write_response(
    stream: &mut TcpStream,
    status: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    head_only: bool,
) -> io::Result<()> {
    let mut headers = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        let _ = write!(headers, "{k}: {v}\r\n");
    }
    headers.push_str("\r\n");
    let mut frame = Vec::with_capacity(headers.len() + if head_only { 0 } else { body.len() });
    frame.extend_from_slice(headers.as_bytes());
    if !head_only {
        frame.extend_from_slice(body);
    }
    stream.write_all(&frame)?;
    stream.flush()
}

pub fn render_metrics(snap: WarmMetricsSnapshot) -> String {
    let mut out = String::with_capacity(768);
    let _ = writeln!(
        out,
        "# HELP lampyr_helper_warm_slots Current warm VM pool sandboxes by state.\n\
         # TYPE lampyr_helper_warm_slots gauge\n\
         lampyr_helper_warm_slots{{state=\"idle\"}} {}\n\
         lampyr_helper_warm_slots{{state=\"restoring\"}} {}\n\
         lampyr_helper_warm_slots{{state=\"draining\"}} {}\n\
         # HELP lampyr_helper_warm_slot_limit Maximum idle sandboxes configured for the warm VM pool.\n\
         # TYPE lampyr_helper_warm_slot_limit gauge\n\
         lampyr_helper_warm_slot_limit {}\n\
         # HELP lampyr_helper_warm_pool_events_total Cumulative warm VM pool events by type.\n\
         # TYPE lampyr_helper_warm_pool_events_total counter\n\
         lampyr_helper_warm_pool_events_total{{event=\"hit\"}} {}\n\
         lampyr_helper_warm_pool_events_total{{event=\"miss\"}} {}\n\
         lampyr_helper_warm_pool_events_total{{event=\"ready\"}} {}\n\
         lampyr_helper_warm_pool_events_total{{event=\"pressure_skip\"}} {}",
        snap.idle_slots,
        snap.restoring_slots,
        snap.draining_slots,
        snap.slot_limit,
        snap.hits,
        snap.misses,
        snap.ready,
        snap.pressure_skips,
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn http_request(addr: SocketAddr, req: &[u8]) -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s.write_all(req).unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        resp
    }

    #[test]
    fn parse_listen_handles_disabled_shorthand_and_explicit_addresses() {
        assert_eq!(parse_listen("").unwrap(), MetricsListen::Disabled);
        assert_eq!(parse_listen("off").unwrap(), MetricsListen::Disabled);
        assert_eq!(parse_listen(":9090").unwrap(), MetricsListen::Port(9090));
        assert_eq!(
            parse_listen("127.0.0.1:0").unwrap(),
            MetricsListen::Explicit("127.0.0.1:0".parse().unwrap())
        );
        assert!(parse_listen("not-an-addr").is_err());
    }

    #[test]
    fn metrics_server_serves_prometheus_text_and_rejects_other_paths_and_methods() {
        let tmp = tempfile::tempdir().unwrap();
        let pool = WarmPool::new(
            tmp.path().join("warm"),
            6,
            crate::restores::Restores::new(2),
        );
        assert!(
            pool.take_until(std::time::Instant::now() + Duration::from_millis(5), || {
                false
            })
            .is_none()
        );
        pool.record_hit();

        let srv = MetricsServer::start(
            MetricsListen::Explicit("127.0.0.1:0".parse().unwrap()),
            &(10000..=19999),
            Some(pool.clone()),
        )
        .unwrap()
        .unwrap();
        let addr = srv.local_addr();

        let ok = http_request(addr, b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(ok.starts_with("HTTP/1.1 200 OK\r\n"), "{ok}");
        assert!(ok.contains("lampyr_helper_warm_slot_limit 6\n"), "{ok}");
        assert!(
            ok.contains("lampyr_helper_warm_pool_events_total{event=\"hit\"} 1\n"),
            "{ok}"
        );
        assert!(
            ok.contains("lampyr_helper_warm_pool_events_total{event=\"miss\"} 1\n"),
            "{ok}"
        );
        assert!(
            ok.contains("lampyr_helper_warm_slots{state=\"idle\"} 0\n"),
            "{ok}"
        );

        let head = http_request(addr, b"HEAD /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
        assert!(!head.contains("lampyr_helper_warm_slot_limit"), "{head}");

        let not_found = http_request(addr, b"GET /other HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(
            not_found.starts_with("HTTP/1.1 404 Not Found\r\n"),
            "{not_found}"
        );

        let bad_method = http_request(addr, b"POST /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(
            bad_method.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
            "{bad_method}"
        );

        drop(srv);
        pool.clear();
    }

    #[test]
    fn explicit_port_overlapping_guest_range_is_refused() {
        let err = MetricsServer::start(
            MetricsListen::Explicit("127.0.0.1:15000".parse().unwrap()),
            &(10000..=19999),
            None,
        )
        .err()
        .expect("overlapping port was accepted");
        assert!(err.to_string().contains("overlaps --port-range"), "{err}");
    }

    #[test]
    fn shutdown_exits_promptly_while_connections_remain_queued() {
        let srv = MetricsServer::start(
            MetricsListen::Explicit("127.0.0.1:0".parse().unwrap()),
            &(10000..=19999),
            None,
        )
        .unwrap()
        .unwrap();
        let addr = srv.local_addr();

        // Hold one in-flight client silent while queuing 8 more unread sockets
        // in the kernel accept backlog; Drop must exit after at most 1 IO_TIMEOUT
        // instead of draining all 8 queued slow connections.
        let mut conns = Vec::new();
        for _ in 0..9 {
            conns.push(TcpStream::connect(addr).unwrap());
        }
        let started = Instant::now();
        drop(srv);
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "Drop drained queued backlog instead of exiting after wake pipe: {:?}",
            started.elapsed()
        );
        drop(conns);
    }
}
