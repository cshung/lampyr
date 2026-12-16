// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! Host-terminated TLS 1.3 for fiberd `HANDOFF` endpoints.
//!
//! When a `CLONE` or `RESUME` names `handoff` as its endpoint, fiberd
//! attaches one end of a `SOCK_SEQPACKET` socketpair over `SCM_RIGHTS` on
//! the control socket (`fd 3`) and queues the fiber's `'i'` incarnation
//! record on that channel. Each caller connection routed by SNI on
//! fiberd's `:8485` listener is then passed as a TCP socket descriptor on
//! the `SOCK_SEQPACKET` channel.
//!
//! The helper terminates TLS 1.3 in host memory—verifying the caller's
//! bound `x5t#S256` leaf certificate and presenting the grant's derived
//! Ed25519 server certificate—and splices plaintext bytes to the guest's
//! loopback port so no TLS private key ever enters guest RAM or snapshots.

use std::collections::VecDeque;
use std::io::{self, IoSliceMut, Read, Write};
use std::mem::MaybeUninit;
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SocketFlags,
    SocketType, connect, recv, recvmsg, socket_with, sockopt,
};
use rustix::pipe::{PipeFlags, pipe_with};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::{CryptoProvider, verify_tls13_signature};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error as TlsError, ServerConfig,
    ServerConnection, SignatureScheme, version,
};
use sha2::{Digest, Sha256};

use crate::bridge::{MAX_SPLICES, Splices};
use crate::protocol::SEED_BYTES;

/// Maximum concurrent unauthenticated TLS handshakes per fiber. Kept
/// separate from `MAX_SPLICES` so stalled unauthenticated peers cannot
/// exhaust the authenticated caller's splice budget.
const MAX_HANDSHAKES: usize = 64;

/// Maximum control line length accepted on `fd 3` (`256 KiB` covers hex
/// payloads while bounding malformed unterminated input).
const MAX_CTL_LINE_BYTES: usize = 256 << 10;

/// Maximum size of one `'i'` channel record (`backend.RecordMax` in fiberd).
const RECORD_MAX: usize = 64 << 10;

/// Maximum fence length in a channel record (`backend.FenceMax - 1`).
const FENCE_MAX_LEN: usize = 127;

/// Number of NUL-terminated fields in an `'i'` incarnation record.
const INCARNATION_FIELDS: usize = 11;

/// Wall-clock budget for a caller's TLS 1.3 handshake (`_handoff.HANDSHAKE_TIMEOUT`).
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Wall-clock budget to finish draining queued TLS records to a stalled
/// caller after the guest closes its side of the connection.
const CIPHERTEXT_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Wait budget for reading the initial `'i'` packet on a handoff channel.
const RECORD_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum plaintext buffered toward the guest before pausing `read_tls`.
const MAX_TO_GUEST_BUF: usize = 64 << 10;

/// Descriptors received alongside a single control line on `fd 3`.
pub enum CtlFds {
    None,
    One(OwnedFd),
    TooMany,
}

/// Reads `\n`-terminated command lines from `fd 3` without reading past
/// line or `SCM_RIGHTS` boundaries.
pub struct CtlReader {
    fd: OwnedFd,
}

impl CtlReader {
    pub fn new(fd: OwnedFd) -> Self {
        Self { fd }
    }

    /// Reads the next line (including its trailing `\n` when present) and
    /// any descriptor attached via `SCM_RIGHTS`. Returns `Ok(None)` on EOF.
    pub fn read_line(&mut self, out: &mut Vec<u8>) -> io::Result<Option<CtlFds>> {
        out.clear();
        let mut attached: Option<OwnedFd> = None;
        let mut too_many = false;
        let mut peek_buf = [0u8; 4096];
        let mut chunk = [0u8; 4096];

        loop {
            let peek_n = loop {
                match recv(&self.fd, &mut peek_buf[..], RecvFlags::PEEK) {
                    Ok((n, _)) => break n,
                    Err(e) if e == rustix::io::Errno::INTR => continue,
                    Err(e) => return Err(io::Error::from(e)),
                }
            };
            if peek_n == 0 {
                if out.is_empty() {
                    return Ok(None);
                }
                return Ok(Some(finish_fds(attached, too_many)));
            }

            let want = match peek_buf[..peek_n].iter().position(|&b| b == b'\n') {
                Some(idx) => idx + 1,
                None => peek_n,
            };

            let mut cmsg_space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
            let mut cmsg_buf = RecvAncillaryBuffer::new(&mut cmsg_space);
            let msg = loop {
                let mut iov = [IoSliceMut::new(&mut chunk[..want])];
                match recvmsg(&self.fd, &mut iov, &mut cmsg_buf, RecvFlags::CMSG_CLOEXEC) {
                    Ok(msg) => break msg,
                    Err(e) if e == rustix::io::Errno::INTR => continue,
                    Err(e) => return Err(io::Error::from(e)),
                }
            };

            let truncated_cmsg = msg.flags.contains(ReturnFlags::CTRUNC);
            for cmsg in cmsg_buf.drain() {
                if let RecvAncillaryMessage::ScmRights(fds) = cmsg {
                    for fd in fds {
                        if !too_many && attached.is_none() {
                            attached = Some(fd);
                        } else {
                            too_many = true;
                            attached = None;
                            drop(fd);
                        }
                    }
                }
            }
            if truncated_cmsg {
                too_many = true;
                attached = None;
            }

            if msg.bytes == 0 {
                if out.is_empty() {
                    return Ok(None);
                }
                return Ok(Some(finish_fds(attached, too_many)));
            }

            if out.len().saturating_add(msg.bytes) > MAX_CTL_LINE_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "control line exceeds maximum length",
                ));
            }
            out.extend_from_slice(&chunk[..msg.bytes]);
            if out.ends_with(b"\n") {
                return Ok(Some(finish_fds(attached, too_many)));
            }
        }
    }
}

fn finish_fds(attached: Option<OwnedFd>, too_many: bool) -> CtlFds {
    if too_many {
        CtlFds::TooMany
    } else if let Some(fd) = attached {
        CtlFds::One(fd)
    } else {
        CtlFds::None
    }
}

/// Zeroes a byte buffer on drop so private key PEMs and seeds from `'i'`
/// channel records do not remain in heap memory.
struct ScrubBuf(Vec<u8>);

impl ScrubBuf {
    fn with_len(len: usize) -> Self {
        Self(vec![0u8; len])
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }

    fn slice(&self, len: usize) -> &[u8] {
        &self.0[..len]
    }
}

impl Drop for ScrubBuf {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&mut self.0);
    }
}

/// Verified handoff channel and TLS 1.3 server configuration for one fiber.
/// Dropping `HandoffEndpoint` signals final fiber termination to all active
/// splice workers, whereas dropping `HandoffBridge` stops only the accept
/// loop so a failed synchronous `PARK` preserves in-flight connections.
pub struct HandoffEndpoint {
    channel: Arc<OwnedFd>,
    tls_config: Arc<ServerConfig>,
    fiber_stop: Arc<AtomicBool>,
    fiber_wake_read: Arc<OwnedFd>,
    fiber_wake_write: Option<OwnedFd>,
}

impl Drop for HandoffEndpoint {
    fn drop(&mut self) {
        self.fiber_stop.store(true, Ordering::Release);
        drop(self.fiber_wake_write.take());
    }
}

/// Active handoff accept loop for a serving fiber. Dropping it stops
/// taking connections from `channel` without closing `channel` itself so a
/// failed synchronous `PARK` can resume serving on the same channel.
pub struct HandoffBridge {
    stop: Arc<AtomicBool>,
    wake_write: Option<OwnedFd>,
    accept_thread: Option<JoinHandle<()>>,
}

impl Drop for HandoffBridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        drop(self.wake_write.take());
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

/// Reads and validates the `'i'` incarnation record from `channel` and
/// constructs the fiber's `x5t#S256`-pinned TLS 1.3 `ServerConfig`.
pub fn open_channel(
    channel: OwnedFd,
    want_fence: &str,
    want_generation: u64,
    want_kind: &str,
    until: Instant,
    cancelled: impl Fn() -> bool,
) -> Result<Option<HandoffEndpoint>> {
    let deadline = until.min(Instant::now() + RECORD_READ_TIMEOUT);
    loop {
        if cancelled() {
            return Ok(None);
        }
        let now = Instant::now();
        if now >= deadline {
            bail!("timed out waiting for incarnation record on handoff channel");
        }
        let step = deadline
            .saturating_duration_since(now)
            .min(Duration::from_millis(25));
        if wait_readable(&channel, None, step)? {
            break;
        }
    }

    let mut raw = ScrubBuf::with_len(RECORD_MAX + 1);
    let mut cmsg_space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
    let mut cmsg_buf = RecvAncillaryBuffer::new(&mut cmsg_space);
    let msg = loop {
        let mut iov = [IoSliceMut::new(raw.as_mut_slice())];
        match recvmsg(
            &channel,
            &mut iov,
            &mut cmsg_buf,
            RecvFlags::CMSG_CLOEXEC | RecvFlags::DONTWAIT,
        ) {
            Ok(msg) => break msg,
            Err(e) if e == rustix::io::Errno::INTR => continue,
            Err(e) => return Err(io::Error::from(e)).context("read incarnation record"),
        }
    };
    let mut unexpected_fds = msg.flags.contains(ReturnFlags::CTRUNC);
    for cmsg in cmsg_buf.drain() {
        if let RecvAncillaryMessage::ScmRights(fds) = cmsg {
            unexpected_fds = true;
            for fd in fds {
                drop(fd);
            }
        }
    }
    ensure!(
        !unexpected_fds,
        "unexpected descriptor on incarnation record"
    );
    ensure!(
        !msg.flags.contains(ReturnFlags::TRUNC) && msg.bytes <= RECORD_MAX,
        "incarnation record exceeds {RECORD_MAX} bytes"
    );

    let tls_config =
        parse_incarnation_tls(raw.slice(msg.bytes), want_fence, want_generation, want_kind)?;
    let (fiber_wake_read, fiber_wake_write) =
        pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK).map_err(io::Error::from)?;
    Ok(Some(HandoffEndpoint {
        channel: Arc::new(channel),
        tls_config,
        fiber_stop: Arc::new(AtomicBool::new(false)),
        fiber_wake_read: Arc::new(fiber_wake_read),
        fiber_wake_write: Some(fiber_wake_write),
    }))
}

impl HandoffEndpoint {
    /// Starts taking handed-off caller sockets from `self.channel`,
    /// terminating TLS 1.3 and splicing plaintext to `guest`.
    pub fn bind(
        &self,
        guest: SocketAddr,
        splices: &Splices,
        verify: impl Fn() -> Option<u64> + Send + Sync + 'static,
    ) -> io::Result<HandoffBridge> {
        self.bind_with_timeouts(
            guest,
            splices,
            MAX_SPLICES,
            HANDSHAKE_TIMEOUT,
            CIPHERTEXT_DRAIN_TIMEOUT,
            verify,
        )
    }

    #[cfg(test)]
    fn bind_capped(
        &self,
        guest: SocketAddr,
        splices: &Splices,
        cap: usize,
        io_timeout: Duration,
        verify: impl Fn() -> Option<u64> + Send + Sync + 'static,
    ) -> io::Result<HandoffBridge> {
        self.bind_with_timeouts(guest, splices, cap, io_timeout, io_timeout, verify)
    }

    fn bind_with_timeouts(
        &self,
        guest: SocketAddr,
        splices: &Splices,
        cap: usize,
        handshake_timeout: Duration,
        drain_timeout: Duration,
        verify: impl Fn() -> Option<u64> + Send + Sync + 'static,
    ) -> io::Result<HandoffBridge> {
        let (wake_read, wake_write) =
            pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK).map_err(io::Error::from)?;
        let wake_read = Arc::new(wake_read);
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let fiber_stopped = self.fiber_stop.clone();
        let fiber_wake = self.fiber_wake_read.clone();
        let channel = self.channel.clone();
        let tls_config = self.tls_config.clone();
        let verify: Arc<dyn Fn() -> Option<u64> + Send + Sync> = Arc::new(verify);
        let splices = splices.clone();
        let handshakes = Arc::new(AtomicUsize::new(0));
        let accept_wake = wake_read.clone();

        let accept_thread = thread::Builder::new().spawn(move || {
            let mut refusing = false;
            let mut dummy = [0u8; 16];
            loop {
                if stopped.load(Ordering::Acquire) || fiber_stopped.load(Ordering::Acquire) {
                    break;
                }
                let mut fds = [
                    PollFd::new(&*channel, PollFlags::IN),
                    PollFd::new(&*accept_wake, PollFlags::IN),
                    PollFd::new(&*fiber_wake, PollFlags::IN),
                ];
                match poll(&mut fds, None) {
                    Ok(_) => {}
                    Err(e) if e == rustix::io::Errno::INTR => continue,
                    Err(_) => break,
                }
                if stopped.load(Ordering::Acquire)
                    || fiber_stopped.load(Ordering::Acquire)
                    || !fds[1].revents().is_empty()
                    || !fds[2].revents().is_empty()
                {
                    break;
                }
                if fds[0].revents().is_empty() {
                    continue;
                }

                let mut cmsg_space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
                let mut cmsg_buf = RecvAncillaryBuffer::new(&mut cmsg_space);
                let msg = {
                    let mut iov = [IoSliceMut::new(&mut dummy)];
                    match recvmsg(
                        &*channel,
                        &mut iov,
                        &mut cmsg_buf,
                        RecvFlags::CMSG_CLOEXEC | RecvFlags::DONTWAIT,
                    ) {
                        Ok(msg) => msg,
                        Err(e) if e == rustix::io::Errno::INTR || e == rustix::io::Errno::AGAIN => {
                            continue;
                        }
                        Err(_) => break,
                    }
                };

                let mut received = Vec::new();
                for cmsg in cmsg_buf.drain() {
                    if let RecvAncillaryMessage::ScmRights(passed) = cmsg {
                        received.extend(passed);
                    }
                }
                if msg.bytes == 0 && received.is_empty() {
                    // Peer closed the SEQPACKET channel.
                    break;
                }

                for raw_fd in received {
                    let conn = TcpStream::from(raw_fd);
                    let Some(hs_slot) = HandshakeGuard::take(&handshakes, MAX_HANDSHAKES) else {
                        let _ = conn.shutdown(Shutdown::Both);
                        if !refusing {
                            eprintln!(
                                "helper: closing handoff connections to port {}: {MAX_HANDSHAKES} handshakes in flight",
                                guest.port()
                            );
                        }
                        refusing = true;
                        continue;
                    };
                    refusing = false;
                    let tls_config = tls_config.clone();
                    let verify = verify.clone();
                    let stopped = stopped.clone();
                    let wake = accept_wake.clone();
                    let fiber_stopped = fiber_stopped.clone();
                    let fiber_wake = fiber_wake.clone();
                    let splices = splices.clone();
                    if let Err(e) = thread::Builder::new().spawn(move || {
                        serve_tls_conn(
                            conn,
                            tls_config,
                            guest,
                            &splices,
                            cap,
                            hs_slot,
                            &*verify,
                            &stopped,
                            &wake,
                            &fiber_stopped,
                            &fiber_wake,
                            handshake_timeout,
                            drain_timeout,
                        );
                    }) {
                        eprintln!(
                            "helper: closing a handoff connection to port {}: {e}",
                            guest.port()
                        );
                    }
                }
            }
        })?;

        Ok(HandoffBridge {
            stop,
            wake_write: Some(wake_write),
            accept_thread: Some(accept_thread),
        })
    }
}

fn parse_incarnation_tls(
    data: &[u8],
    want_fence: &str,
    want_generation: u64,
    want_kind: &str,
) -> Result<Arc<ServerConfig>> {
    ensure!(
        data.len() >= 2 && data[0] == b'i' && data.last() == Some(&0),
        "malformed channel record: not an incarnation record"
    );
    let parts: Vec<&[u8]> = data[1..data.len() - 1].split(|&b| b == 0).collect();
    ensure!(
        parts.len() == INCARNATION_FIELDS,
        "malformed channel record: {} fields, want {INCARNATION_FIELDS}",
        parts.len()
    );
    let mut fields = [""; INCARNATION_FIELDS];
    for (i, p) in parts.iter().enumerate() {
        ensure!(
            !p.is_empty(),
            "malformed channel record: field {i} is empty"
        );
        fields[i] = std::str::from_utf8(p)
            .with_context(|| format!("malformed channel record: field {i} is not UTF-8"))?;
    }

    let generation = parse_generation(fields[0])?;
    ensure!(
        generation == want_generation,
        "incarnation record generation {generation} != command generation {want_generation}"
    );
    ensure!(
        fields[1] == want_kind,
        "incarnation record kind {:?} != {want_kind:?}",
        fields[1]
    );
    ensure!(
        fields[2].len() <= FENCE_MAX_LEN,
        "incarnation record fence exceeds {FENCE_MAX_LEN} bytes"
    );
    ensure!(
        fields[2] == want_fence,
        "incarnation record fence {:?} != {want_fence:?}",
        fields[2]
    );
    ensure!(
        fields[3] == "handoff",
        "incarnation record endpoint {:?} != \"handoff\"",
        fields[3]
    );
    validate_hex_or_dash(fields[4]).context("incarnation record payload")?;
    let session = decode_hex_or_dash(fields[5]).context("incarnation record session")?;
    ensure!(
        !session.contains(&0),
        "malformed channel record: session holds a NUL"
    );

    let (key_pem, cert_pem, caller, caller_pem) = (fields[6], fields[7], fields[8], fields[9]);
    ensure!(
        key_pem != "-" && cert_pem != "-" && caller != "-" && caller_pem != "-",
        "incarnation record missing handoff identity fields"
    );

    let seed = decode_hex(fields[10]).context("incarnation record seed")?;
    ensure!(
        seed.0.len() == SEED_BYTES,
        "incarnation record seed is {} bytes, want {SEED_BYTES}",
        seed.0.len()
    );
    drop(seed);

    build_server_config(key_pem, cert_pem, caller, caller_pem)
}

fn parse_generation(s: &str) -> Result<u64> {
    ensure!(
        !s.is_empty() && !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit()),
        "malformed channel record: generation {s:?} is not positive decimal"
    );
    let n: u64 = s
        .parse()
        .with_context(|| format!("malformed channel record: generation {s:?}"))?;
    ensure!(n >= 1, "malformed channel record: generation {n} < 1");
    Ok(n)
}

fn validate_hex_or_dash(s: &str) -> Result<()> {
    if s == "-" {
        return Ok(());
    }
    ensure!(
        s.len().is_multiple_of(2) && s.bytes().all(|b| b.is_ascii_hexdigit()),
        "not even hex"
    );
    Ok(())
}

fn decode_hex_or_dash(s: &str) -> Result<Vec<u8>> {
    if s == "-" {
        return Ok(Vec::new());
    }
    decode_hex(s).map(|s| s.0.clone())
}

fn decode_hex(s: &str) -> Result<ScrubBuf> {
    ensure!(
        s.len().is_multiple_of(2) && s.bytes().all(|b| b.is_ascii_hexdigit()),
        "not even hex"
    );
    let mut out = ScrubBuf::with_len(s.len() / 2);
    for (i, dst) in out.as_mut_slice().iter_mut().enumerate() {
        *dst = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)
            .map_err(|_| anyhow!("invalid hex byte"))?;
    }
    Ok(out)
}

/// Computes RFC 8705 `x5t#S256` (base64url-no-pad SHA-256 over leaf DER).
pub fn x5t_s256(cert_der: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(cert_der))
}

/// Uses `ring` rather than `aws-lc-rs` so the helper builds without CMake
/// and links no symbols newer than Debian bookworm's glibc 2.36.
#[allow(deprecated)]
fn ring_crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn build_server_config(
    key_pem: &str,
    cert_pem: &str,
    caller: &str,
    caller_pem: &str,
) -> Result<Arc<ServerConfig>> {
    let caller_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(caller_pem.as_bytes())
            .collect::<std::result::Result<Vec<_>, _>>()
            .context("parse caller certificate PEM")?;
    ensure!(
        caller_certs.len() == 1,
        "caller PEM must hold exactly 1 certificate, got {}",
        caller_certs.len()
    );
    let caller_der = caller_certs.into_iter().next().unwrap();
    ensure!(
        x5t_s256(caller_der.as_ref()) == caller,
        "caller certificate does not match bound x5t#S256"
    );

    let server_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .collect::<std::result::Result<Vec<_>, _>>()
            .context("parse handoff server certificate PEM")?;
    ensure!(
        !server_certs.is_empty(),
        "handoff server certificate PEM holds no certificates"
    );

    let raw_key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .context("parse handoff private key PEM")?;

    let provider = ring_crypto_provider();
    let signing_key = load_signing_key(&provider, raw_key, server_certs[0].as_ref())?;
    let verifier = Arc::new(PinnedCallerVerifier {
        provider: provider.clone(),
        caller_der,
    });

    let resolver = Arc::new(FixedCertResolver(Arc::new(
        rustls::sign::CertifiedKey::new(server_certs, signing_key),
    )));
    let mut server_cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&version::TLS13])
        .context("select TLS 1.3")?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(resolver);
    server_cfg.send_tls13_tickets = 0;
    Ok(Arc::new(server_cfg))
}

/// Loads `raw_key`, upgrading Go's 48-byte RFC 8410 PKCS#8 v1 Ed25519 key
/// (which omits `[1] publicKey`) to 83-byte PKCS#8 v2 using the Ed25519
/// SPKI in `cert_der` when `ring` requires the public key alongside the seed.
fn load_signing_key(
    provider: &CryptoProvider,
    raw_key: PrivateKeyDer<'static>,
    cert_der: &[u8],
) -> Result<Arc<dyn rustls::sign::SigningKey>> {
    if let Ok(sk) = provider.key_provider.load_private_key(raw_key.clone_key()) {
        return Ok(sk);
    }
    if let PrivateKeyDer::Pkcs8(pkcs8) = &raw_key
        && let Some(mut v2) = upgrade_ed25519_pkcs8_v1(pkcs8.secret_pkcs8_der(), cert_der)
    {
        let res = provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                v2.as_mut_slice().to_vec(),
            )))
            .context("load upgraded Ed25519 PKCS#8 v2 private key");
        drop(v2);
        return res;
    }
    provider
        .key_provider
        .load_private_key(raw_key)
        .context("load handoff private key")
}

/// Go's `x509.MarshalPKCS8PrivateKey(ed25519.PrivateKey)` emits 48-byte
/// PKCS#8 v1 (`version = 0`, 32-byte seed, no `[1] publicKey`), whereas
/// `ring::signature::Ed25519KeyPair::from_pkcs8` requires 83-byte PKCS#8 v2
/// (`version = 1` + `[1] BIT STRING` 32-byte public key) and verifies the
/// seed derives that exact public key.
fn upgrade_ed25519_pkcs8_v1(pkcs8: &[u8], cert_der: &[u8]) -> Option<ScrubBuf> {
    const V1_PREFIX: [u8; 16] = [
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    const ED25519_SPKI_HEADER: [u8; 12] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    if pkcs8.len() != 48 || !pkcs8.starts_with(&V1_PREFIX) {
        return None;
    }
    let spki_pos = cert_der
        .windows(ED25519_SPKI_HEADER.len())
        .position(|w| w == ED25519_SPKI_HEADER)?;
    let pub_start = spki_pos + ED25519_SPKI_HEADER.len();
    let pubkey = cert_der.get(pub_start..pub_start + 32)?;

    let mut v2 = ScrubBuf::with_len(83);
    let dst = v2.as_mut_slice();
    dst[..16].copy_from_slice(&[
        0x30, 0x51, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ]);
    dst[16..48].copy_from_slice(&pkcs8[16..48]);
    dst[48..51].copy_from_slice(&[0x81, 0x21, 0x00]);
    dst[51..83].copy_from_slice(pubkey);
    Some(v2)
}

#[derive(Debug)]
struct FixedCertResolver(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for FixedCertResolver {
    fn resolve(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// Verifies exact leaf-DER equality with the bound `caller_der` certificate
/// (already checked against `x5t#S256`) and verifies the TLS 1.3
/// `CertificateVerify` signature without requiring the caller's CA root,
/// matching fiberd's `handoff.md` leaf-pin contract.
#[derive(Debug)]
struct PinnedCallerVerifier {
    provider: Arc<CryptoProvider>,
    caller_der: CertificateDer<'static>,
}

impl ClientCertVerifier for PinnedCallerVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        // Send an empty acceptable-CA list so Go and rustls clients always
        // present their configured leaf certificate regardless of issuer DN.
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, TlsError> {
        if end_entity.as_ref() != self.caller_der.as_ref() {
            return Err(TlsError::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ));
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General("TLS 1.2 is not permitted".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

struct HandshakeGuard(Arc<AtomicUsize>);

impl HandshakeGuard {
    fn take(active: &Arc<AtomicUsize>, cap: usize) -> Option<Self> {
        active
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < cap).then_some(n + 1)
            })
            .ok()
            .map(|_| Self(active.clone()))
    }
}

impl Drop for HandshakeGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[expect(clippy::too_many_arguments)]
fn serve_tls_conn(
    mut tls_sock: TcpStream,
    tls_config: Arc<ServerConfig>,
    guest: SocketAddr,
    splices: &Splices,
    splice_cap: usize,
    hs_guard: HandshakeGuard,
    verify: &(dyn Fn() -> Option<u64> + Send + Sync),
    stopped: &AtomicBool,
    wake: &OwnedFd,
    fiber_stopped: &AtomicBool,
    fiber_wake: &OwnedFd,
    handshake_timeout: Duration,
    drain_timeout: Duration,
) {
    let _ = tls_sock.set_nodelay(true);
    if tls_sock.set_nonblocking(true).is_err() {
        return;
    }
    let Ok(mut tls_conn) = ServerConnection::new(tls_config) else {
        return;
    };

    if !complete_handshake(
        &mut tls_sock,
        &mut tls_conn,
        stopped,
        wake,
        fiber_stopped,
        fiber_wake,
        handshake_timeout,
    ) {
        let _ = tls_sock.shutdown(Shutdown::Both);
        return;
    }
    drop(hs_guard);

    // Acquire one of the fiber's splice slots only after caller mTLS
    // authentication succeeds, so unauthenticated peers cannot starve it.
    let Some(_slot) = splices.take_slot(splice_cap) else {
        eprintln!(
            "helper: closing handoff connection to port {}: {splice_cap} are open",
            guest.port()
        );
        let _ = tls_sock.shutdown(Shutdown::Both);
        return;
    };

    let dropped = || {
        eprintln!(
            "helper: dropped a handoff connection: port {} is not this fiber's guest alone",
            guest.port()
        );
    };
    let Some(before) = verify() else {
        let _ = tls_sock.shutdown(Shutdown::Both);
        return dropped();
    };
    let Some(mut guest_sock) = connect_guest(
        guest,
        stopped,
        wake,
        fiber_stopped,
        fiber_wake,
        handshake_timeout,
    ) else {
        let _ = tls_sock.shutdown(Shutdown::Both);
        return;
    };
    if verify() != Some(before) {
        let _ = tls_sock.shutdown(Shutdown::Both);
        let _ = guest_sock.shutdown(Shutdown::Both);
        return dropped();
    }
    if stopped.load(Ordering::Acquire) || fiber_stopped.load(Ordering::Acquire) {
        let _ = tls_sock.shutdown(Shutdown::Both);
        let _ = guest_sock.shutdown(Shutdown::Both);
        return;
    }
    let _ = guest_sock.set_nodelay(true);

    match pump_tls_splice(
        &mut tls_sock,
        &mut tls_conn,
        &mut guest_sock,
        fiber_stopped,
        fiber_wake,
        drain_timeout,
    ) {
        SpliceOutcome::Clean => {
            let _ = tls_sock.shutdown(Shutdown::Both);
            let _ = guest_sock.shutdown(Shutdown::Both);
        }
        SpliceOutcome::ResetGuest => {
            let _ = tls_sock.shutdown(Shutdown::Both);
            let _ = rustix::net::sockopt::set_socket_linger(&guest_sock, Some(Duration::ZERO));
            drop(guest_sock);
        }
    }
}

fn connect_guest(
    guest: SocketAddr,
    stopped: &AtomicBool,
    wake: &OwnedFd,
    fiber_stopped: &AtomicBool,
    fiber_wake: &OwnedFd,
    timeout: Duration,
) -> Option<TcpStream> {
    if stopped.load(Ordering::Acquire) || fiber_stopped.load(Ordering::Acquire) {
        return None;
    }
    let family = match guest {
        SocketAddr::V4(_) => AddressFamily::INET,
        SocketAddr::V6(_) => AddressFamily::INET6,
    };
    let sock = socket_with(
        family,
        SocketType::STREAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )
    .ok()?;
    let deadline = Instant::now() + timeout;
    loop {
        match connect(&sock, &guest) {
            Ok(()) => return Some(TcpStream::from(sock)),
            Err(e) if e == rustix::io::Errno::INTR => continue,
            Err(e) if e == rustix::io::Errno::INPROGRESS => break,
            Err(_) => return None,
        }
    }
    loop {
        if stopped.load(Ordering::Acquire) || fiber_stopped.load(Ordering::Acquire) {
            return None;
        }
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        let rem = duration_to_timespec(deadline.saturating_duration_since(now));
        let mut fds = [
            PollFd::new(&sock, PollFlags::OUT),
            PollFd::new(wake, PollFlags::IN),
            PollFd::new(fiber_wake, PollFlags::IN),
        ];
        match poll(&mut fds, Some(&rem)) {
            Ok(0) => return None,
            Ok(_) => {
                if !fds[1].revents().is_empty()
                    || !fds[2].revents().is_empty()
                    || stopped.load(Ordering::Acquire)
                    || fiber_stopped.load(Ordering::Acquire)
                {
                    return None;
                }
                if !fds[0].revents().is_empty() {
                    return match sockopt::socket_error(&sock) {
                        Ok(Ok(())) => Some(TcpStream::from(sock)),
                        _ => None,
                    };
                }
            }
            Err(e) if e == rustix::io::Errno::INTR => continue,
            Err(_) => return None,
        }
    }
}

fn socket_outq(sock: &TcpStream) -> Option<usize> {
    let mut outq: libc::c_int = 0;
    let rc = unsafe { libc::ioctl(sock.as_raw_fd(), libc::TIOCOUTQ, &mut outq) };
    if rc == 0 && outq >= 0 {
        Some(outq as usize)
    } else {
        None
    }
}

fn complete_handshake(
    tls_sock: &mut TcpStream,
    tls_conn: &mut ServerConnection,
    stopped: &AtomicBool,
    wake: &OwnedFd,
    fiber_stopped: &AtomicBool,
    fiber_wake: &OwnedFd,
    timeout: Duration,
) -> bool {
    let deadline = Instant::now() + timeout;
    while tls_conn.is_handshaking() {
        if stopped.load(Ordering::Acquire) || fiber_stopped.load(Ordering::Acquire) {
            return false;
        }
        while tls_conn.wants_write() {
            match tls_conn.write_tls(tls_sock) {
                Ok(0) => return false,
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
        if !tls_conn.is_handshaking() {
            break;
        }
        if tls_conn.wants_read() {
            match tls_conn.read_tls(tls_sock) {
                Ok(0) => return false,
                Ok(_) => {
                    if tls_conn.process_new_packets().is_err() {
                        flush_tls_alert(tls_sock, tls_conn);
                        return false;
                    }
                    continue;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }

        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        let mut events = PollFlags::empty();
        if tls_conn.wants_read() {
            events |= PollFlags::IN;
        }
        if tls_conn.wants_write() {
            events |= PollFlags::OUT;
        }
        let rem = duration_to_timespec(deadline.saturating_duration_since(now));
        let mut fds = [
            PollFd::new(&*tls_sock, events),
            PollFd::new(wake, PollFlags::IN),
            PollFd::new(fiber_wake, PollFlags::IN),
        ];
        match poll(&mut fds, Some(&rem)) {
            Ok(0) => return false,
            Ok(_) => {
                if !fds[1].revents().is_empty()
                    || !fds[2].revents().is_empty()
                    || stopped.load(Ordering::Acquire)
                    || fiber_stopped.load(Ordering::Acquire)
                {
                    return false;
                }
            }
            Err(e) if e == rustix::io::Errno::INTR => continue,
            Err(_) => return false,
        }
    }
    // Flush final handshake flight (e.g. Finished) if still queued.
    while tls_conn.wants_write() {
        match tls_conn.write_tls(tls_sock) {
            Ok(0) => return false,
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let now = Instant::now();
                if now >= deadline {
                    return false;
                }
                let rem = duration_to_timespec(deadline.saturating_duration_since(now));
                let mut fds = [
                    PollFd::new(&*tls_sock, PollFlags::OUT),
                    PollFd::new(wake, PollFlags::IN),
                    PollFd::new(fiber_wake, PollFlags::IN),
                ];
                match poll(&mut fds, Some(&rem)) {
                    Ok(0) => return false,
                    Ok(_)
                        if !fds[1].revents().is_empty()
                            || !fds[2].revents().is_empty()
                            || stopped.load(Ordering::Acquire)
                            || fiber_stopped.load(Ordering::Acquire) =>
                    {
                        return false;
                    }
                    Ok(_) => {}
                    Err(e) if e == rustix::io::Errno::INTR => continue,
                    Err(_) => return false,
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
    true
}

fn flush_tls_alert(tls_sock: &mut TcpStream, tls_conn: &mut ServerConnection) {
    while tls_conn.wants_write() {
        match tls_conn.write_tls(tls_sock) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SpliceOutcome {
    Clean,
    ResetGuest,
}

#[derive(Default)]
struct PlaintextQueue {
    buf: VecDeque<u8>,
}

impl PlaintextQueue {
    fn with_capacity(cap: usize) -> Self {
        Self {
            buf: VecDeque::with_capacity(cap),
        }
    }

    fn len(&self) -> usize {
        self.buf.len()
    }

    fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    fn push(&mut self, data: &[u8]) {
        self.buf.extend(data);
    }

    fn front_slice(&self) -> &[u8] {
        let (a, b) = self.buf.as_slices();
        if !a.is_empty() { a } else { b }
    }

    fn consume(&mut self, n: usize) {
        self.buf.drain(..n);
    }

    #[cfg(test)]
    fn capacity(&self) -> usize {
        self.buf.capacity()
    }
}

/// Nonblocking full-duplex pump between a completed `ServerConnection` and
/// the guest's loopback `TcpStream`. Avoids mutex deadlocks on bidirectional
/// streams (SSE, WebSockets, HTTP/1.1 keep-alives), bounds post-EOF outbound
/// TLS draining against stalled callers, and cancels immediately when the
/// fiber's `HandoffEndpoint` drops.
fn pump_tls_splice(
    tls_sock: &mut TcpStream,
    tls_conn: &mut ServerConnection,
    guest_sock: &mut TcpStream,
    fiber_stopped: &AtomicBool,
    fiber_wake: &OwnedFd,
    drain_timeout: Duration,
) -> SpliceOutcome {
    let mut to_guest = PlaintextQueue::with_capacity(16 << 10);
    let mut scratch = [0u8; 16 << 10];
    let mut tls_rx_closed = false;
    let mut client_clean_eof = false;
    let mut client_truncated = false;
    let mut guest_write_shut = false;
    let mut guest_eof = false;
    let mut guest_hup = false;
    let mut close_notify_queued = false;
    let mut drain_deadline: Option<(Instant, Option<usize>)> = None;

    loop {
        if fiber_stopped.load(Ordering::Acquire) {
            return if guest_eof || guest_hup || guest_write_shut {
                SpliceOutcome::Clean
            } else {
                SpliceOutcome::ResetGuest
            };
        }
        let mut progressed = false;
        let client_done = client_clean_eof || client_truncated;
        let mut rustls_plaintext_drained = client_done;

        // 1. Drain any decrypted plaintext already in rustls into `to_guest`.
        while !client_clean_eof && !client_truncated && to_guest.len() < MAX_TO_GUEST_BUF {
            match tls_conn.reader().read(&mut scratch) {
                Ok(0) => {
                    client_clean_eof = true;
                    rustls_plaintext_drained = true;
                    progressed = true;
                    break;
                }
                Ok(n) => {
                    to_guest.push(&scratch[..n]);
                    progressed = true;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    rustls_plaintext_drained = true;
                    if tls_rx_closed {
                        client_truncated = true;
                        progressed = true;
                    }
                    break;
                }
                Err(_) => {
                    client_truncated = true;
                    rustls_plaintext_drained = true;
                    progressed = true;
                    break;
                }
            }
        }

        // 2. Write buffered plaintext toward `guest_sock`.
        while !to_guest.is_empty() {
            match guest_sock.write(to_guest.front_slice()) {
                Ok(0) => return SpliceOutcome::Clean,
                Ok(n) => {
                    to_guest.consume(n);
                    progressed = true;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return SpliceOutcome::Clean,
            }
        }
        if to_guest.is_empty() {
            if client_truncated {
                // Unclean client disconnect without TLS `close_notify`: reset
                // the guest socket rather than sending a graceful TCP FIN so
                // EOF-delimited uploads never appear complete.
                return SpliceOutcome::ResetGuest;
            }
            if client_clean_eof && !guest_write_shut {
                let _ = guest_sock.shutdown(Shutdown::Write);
                guest_write_shut = true;
                progressed = true;
            }
        }

        // 3. Flush encrypted TLS records toward `tls_sock`.
        while tls_conn.wants_write() {
            match tls_conn.write_tls(tls_sock) {
                Ok(0) => {
                    return if guest_write_shut || guest_eof || guest_hup {
                        SpliceOutcome::Clean
                    } else {
                        SpliceOutcome::ResetGuest
                    };
                }
                Ok(_) => {
                    progressed = true;
                    drain_deadline = None;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    return if guest_write_shut || guest_eof || guest_hup {
                        SpliceOutcome::Clean
                    } else {
                        SpliceOutcome::ResetGuest
                    };
                }
            }
        }

        // 4. Read plaintext response bytes from `guest_sock` when `tls_conn`
        //    is not backpressured on outbound writes.
        while !guest_eof && !tls_conn.wants_write() {
            match guest_sock.read(&mut scratch) {
                Ok(0) => {
                    guest_eof = true;
                    progressed = true;
                    break;
                }
                Ok(n) => {
                    if tls_conn.writer().write_all(&scratch[..n]).is_err() {
                        return SpliceOutcome::Clean;
                    }
                    progressed = true;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    // Guest reset or errored: abort without sending TLS
                    // `close_notify` so the caller sees truncation.
                    return SpliceOutcome::Clean;
                }
            }
        }

        if guest_eof && !close_notify_queued {
            tls_conn.send_close_notify();
            close_notify_queued = true;
            progressed = true;
        }

        // Flush any newly queued ciphertext / close_notify immediately.
        while tls_conn.wants_write() {
            match tls_conn.write_tls(tls_sock) {
                Ok(0) => {
                    return if guest_write_shut || guest_eof || guest_hup {
                        SpliceOutcome::Clean
                    } else {
                        SpliceOutcome::ResetGuest
                    };
                }
                Ok(_) => {
                    progressed = true;
                    drain_deadline = None;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    return if guest_write_shut || guest_eof || guest_hup {
                        SpliceOutcome::Clean
                    } else {
                        SpliceOutcome::ResetGuest
                    };
                }
            }
        }

        // Once the guest has closed and all outbound TLS records (including
        // close_notify) have flushed, close both sides without waiting on an
        // idle client—matching `bridge::splice`.
        if guest_eof && !tls_conn.wants_write() {
            return SpliceOutcome::Clean;
        }

        if (guest_eof || guest_hup) && tls_conn.wants_write() {
            let now = Instant::now();
            let cur_outq = socket_outq(tls_sock);
            let (dl, prev_outq) =
                *drain_deadline.get_or_insert_with(|| (now + drain_timeout, cur_outq));
            if now >= dl {
                if let (Some(cur), Some(prev)) = (cur_outq, prev_outq)
                    && cur < prev
                {
                    drain_deadline = Some((now + drain_timeout, Some(cur)));
                } else {
                    return SpliceOutcome::Clean;
                }
            }
        } else {
            drain_deadline = None;
        }

        // 5. Read inbound TLS records only when rustls's plaintext buffer is
        //    empty and `to_guest` has room, so rustls's internal buffer never
        //    overflows and half-closed uploads are drained completely.
        let can_read_tls = !client_clean_eof
            && !client_truncated
            && !tls_rx_closed
            && rustls_plaintext_drained
            && to_guest.len() < MAX_TO_GUEST_BUF;
        if can_read_tls {
            match tls_conn.read_tls(tls_sock) {
                Ok(0) => {
                    tls_rx_closed = true;
                    progressed = true;
                }
                Ok(_) => {
                    if tls_conn.process_new_packets().is_err() {
                        flush_tls_alert(tls_sock, tls_conn);
                        return SpliceOutcome::ResetGuest;
                    }
                    progressed = true;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    tls_rx_closed = true;
                    progressed = true;
                }
            }
        }

        if progressed {
            continue;
        }

        let mut tls_events = PollFlags::empty();
        if can_read_tls {
            tls_events |= PollFlags::IN;
        }
        if tls_conn.wants_write() {
            tls_events |= PollFlags::OUT;
        }
        let mut guest_events = PollFlags::empty();
        if !guest_eof && !tls_conn.wants_write() {
            guest_events |= PollFlags::IN;
        }
        if !guest_eof && !guest_hup {
            // Watch for peer half-close/reset even when outbound TLS
            // backpressure pauses `PollFlags::IN` reads from `guest_sock`.
            guest_events |= PollFlags::RDHUP;
        }
        if !to_guest.is_empty() {
            guest_events |= PollFlags::OUT;
        }
        if tls_events.is_empty() && (guest_events - PollFlags::RDHUP).is_empty() {
            return SpliceOutcome::Clean;
        }

        let poll_timeout = match drain_deadline {
            Some((dl, prev_outq)) => {
                let now = Instant::now();
                if now >= dl {
                    let cur_outq = socket_outq(tls_sock);
                    if let (Some(cur), Some(prev)) = (cur_outq, prev_outq)
                        && cur < prev
                    {
                        let next_dl = now + drain_timeout;
                        drain_deadline = Some((next_dl, Some(cur)));
                        Some(duration_to_timespec(drain_timeout))
                    } else {
                        return SpliceOutcome::Clean;
                    }
                } else {
                    Some(duration_to_timespec(dl.saturating_duration_since(now)))
                }
            }
            None => None,
        };
        let timeout_ref = poll_timeout.as_ref();

        let (wake_revents, guest_revents) = match (tls_events.is_empty(), guest_events.is_empty()) {
            (true, true) => return SpliceOutcome::Clean,
            (false, true) => {
                let mut fds = [
                    PollFd::new(&*tls_sock, tls_events),
                    PollFd::new(fiber_wake, PollFlags::IN),
                ];
                match poll(&mut fds, timeout_ref) {
                    Ok(0) => continue,
                    Ok(_) => (fds[1].revents(), PollFlags::empty()),
                    Err(e) if e == rustix::io::Errno::INTR => continue,
                    Err(_) => return SpliceOutcome::Clean,
                }
            }
            (true, false) => {
                let mut fds = [
                    PollFd::new(&*guest_sock, guest_events),
                    PollFd::new(fiber_wake, PollFlags::IN),
                ];
                match poll(&mut fds, timeout_ref) {
                    Ok(0) => continue,
                    Ok(_) => (fds[1].revents(), fds[0].revents()),
                    Err(e) if e == rustix::io::Errno::INTR => continue,
                    Err(_) => return SpliceOutcome::Clean,
                }
            }
            (false, false) => {
                let mut fds = [
                    PollFd::new(&*tls_sock, tls_events),
                    PollFd::new(&*guest_sock, guest_events),
                    PollFd::new(fiber_wake, PollFlags::IN),
                ];
                match poll(&mut fds, timeout_ref) {
                    Ok(0) => continue,
                    Ok(_) => (fds[2].revents(), fds[1].revents()),
                    Err(e) if e == rustix::io::Errno::INTR => continue,
                    Err(_) => return SpliceOutcome::Clean,
                }
            }
        };

        if !guest_revents
            .intersection(PollFlags::RDHUP | PollFlags::HUP | PollFlags::ERR)
            .is_empty()
        {
            guest_hup = true;
        }
        if !wake_revents.is_empty() || fiber_stopped.load(Ordering::Acquire) {
            return if guest_eof || guest_hup || guest_write_shut {
                SpliceOutcome::Clean
            } else {
                SpliceOutcome::ResetGuest
            };
        }
    }
}

fn wait_readable(fd: impl AsFd, wake: Option<&OwnedFd>, timeout: Duration) -> Result<bool> {
    let deadline = Instant::now() + timeout;
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Ok(false);
        }
        let rem = duration_to_timespec(deadline.saturating_duration_since(now));
        match wake {
            Some(w) => {
                let mut fds = [
                    PollFd::new(&fd, PollFlags::IN),
                    PollFd::new(w, PollFlags::IN),
                ];
                match poll(&mut fds, Some(&rem)) {
                    Ok(0) => return Ok(false),
                    Ok(_) => return Ok(fds[1].revents().is_empty() && !fds[0].revents().is_empty()),
                    Err(e) if e == rustix::io::Errno::INTR => continue,
                    Err(e) => return Err(io::Error::from(e).into()),
                }
            }
            None => {
                let mut fds = [PollFd::new(&fd, PollFlags::IN)];
                match poll(&mut fds, Some(&rem)) {
                    Ok(0) => return Ok(false),
                    Ok(_) => return Ok(!fds[0].revents().is_empty()),
                    Err(e) if e == rustix::io::Errno::INTR => continue,
                    Err(e) => return Err(io::Error::from(e).into()),
                }
            }
        }
    }
}

fn duration_to_timespec(d: Duration) -> Timespec {
    Timespec {
        tv_sec: i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: i64::from(d.subsec_nanos()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg, socketpair};
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
    use std::io::IoSlice;
    use std::net::{Ipv4Addr, TcpListener};

    const SEED_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    // Genuine `handoff.Derive()` output (48-byte PKCS#8 v1 Ed25519 key + `*.fiberd` cert).
    const SRV_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINQD6zM8iFJGn22NK5MslQnHcJOU1t9VKSu7+vf4cWii\n-----END PRIVATE KEY-----\n";
    const SRV_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIBHjCB0aADAgECAgEBMAUGAytlcDAZMRcwFQYDVQQDEw5maWJlcmQgaGFuZG9m\nZjAgFw03MDAxMDEwMDAwMDBaGA85OTk5MTIzMTIzNTk1OVowGTEXMBUGA1UEAxMO\nZmliZXJkIGhhbmRvZmYwKjAFBgMrZXADIQCEtp1e7ah5iBc2kLLncicgG7nCkmzF\nZj2jTZSXHywyr6M8MDowDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUF\nBwMBMBMGA1UdEQQMMAqCCCouZmliZXJkMAUGAytlcANBAIfENGBQNWnqXbX6eu5L\nG8oqgNumhi/xlOzfQumTIaPiLKe6pt3+Yov+k9YMPXSovIAzTplgivuiI5bmQNcC\nJwo=\n-----END CERTIFICATE-----\n";

    // CA-issued caller leaf (`Issuer: CN=fiberd-ca`, `Subject: CN=fiber-router`),
    // plus a stranger leaf signed by the SAME `fiberd-ca` (`CN=other-caller-same-ca`).
    const CALLER_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIBZTCCAQqgAwIBAgIBAjAKBggqhkjOPQQDAjAUMRIwEAYDVQQDEwlmaWJlcmQt\nY2EwIBcNMjAwMTAxMDAwMDAwWhgPMjA5OTAxMDEwMDAwMDBaMBcxFTATBgNVBAMT\nDGZpYmVyLXJvdXRlcjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABG/tEdj0iZW9\n4VTDrzy1Iu/q69ZAIhNHvybmq3QkR7YFTeHJ18DcjkvTkHjE8SxKIPZagG9qDnHY\nRjRz4vmKp3ajSDBGMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcD\nAjAfBgNVHSMEGDAWgBRfognmSzL8XEgT5NoirU4H8tLQTDAKBggqhkjOPQQDAgNJ\nADBGAiEA2SbJ0zuuD28uTmcG43pvyli+pt02diytfNK9IWp3ntkCIQCZYHqI82hP\nvlUPVekui2VMmeJAgjdAlgJ8hB9AdxDKnA==\n-----END CERTIFICATE-----\n";
    const CALLER_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgy8OAc5sqEO4OxXZc\njbwi4qI7+8ZGshdRL1qDdTiiwt+hRANCAARv7RHY9ImVveFUw688tSLv6uvWQCIT\nR78m5qt0JEe2BU3hydfA3I5L05B4xPEsSiD2WoBvag5x2EY0c+L5iqd2\n-----END PRIVATE KEY-----\n";

    fn caller_x5t() -> String {
        let der = CertificateDer::from_pem_slice(CALLER_CERT_PEM.as_bytes()).unwrap();
        let digest = Sha256::digest(der.as_ref());
        URL_SAFE_NO_PAD.encode(digest)
    }

    const STRANGER_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIBazCCARKgAwIBAgIBAzAKBggqhkjOPQQDAjAUMRIwEAYDVQQDEwlmaWJlcmQt\nY2EwIBcNMjAwMTAxMDAwMDAwWhgPMjA5OTAxMDEwMDAwMDBaMB8xHTAbBgNVBAMT\nFG90aGVyLWNhbGxlci1zYW1lLWNhMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\nuJbHGBzoCtudtTwCpoH5CJ4texxifn1YtoKOfhBUe+fHrd2Ttp6CIw3JPQyVaVZ6\nwRyEeI0qnmd7a7aUOFOsq6NIMEYwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoG\nCCsGAQUFBwMCMB8GA1UdIwQYMBaAFF+iCeZLMvxcSBPk2iKtTgfy0tBMMAoGCCqG\nSM49BAMCA0cAMEQCIE0/osXJ2pRhMSD1KYjRThkgQ/2Tz5hNd7p+AKwKUMj+AiAw\nF3/y0cLj/DTUeBYzhjcpmqLWKYLH2XZh2gTaLZNSDg==\n-----END CERTIFICATE-----\n";
    const STRANGER_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQggRh3/9kB8IUZFTCW\nKbcF5jgVfeYB/FqlHRAzJFGwyWehRANCAAS4lscYHOgK2521PAKmgfkIni17HGJ+\nfVi2go5+EFR758et3ZO2noIjDck9DJVpVnrBHIR4jSqeZ3trtpQ4U6yr\n-----END PRIVATE KEY-----\n";

    fn send_with_fds(sock: &OwnedFd, bytes: &[u8], fds: &[rustix::fd::BorrowedFd<'_>]) {
        if fds.is_empty() {
            let iov = [IoSlice::new(bytes)];
            let mut empty = SendAncillaryBuffer::default();
            sendmsg(sock, &iov, &mut empty, SendFlags::empty()).unwrap();
        } else {
            let iov = [IoSlice::new(bytes)];
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
            let mut cmsg = SendAncillaryBuffer::new(&mut space);
            assert!(cmsg.push(SendAncillaryMessage::ScmRights(fds)));
            sendmsg(sock, &iov, &mut cmsg, SendFlags::empty()).unwrap();
        }
    }

    fn make_incarnation_record(
        generation: &str,
        kind: &str,
        fence: &str,
        caller_x5t: &str,
        caller_pem: &str,
    ) -> Vec<u8> {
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
            caller_x5t,
            caller_pem,
            SEED_HEX,
        ] {
            out.extend_from_slice(f.as_bytes());
            out.push(0);
        }
        out
    }

    fn seqpacket_pair() -> (OwnedFd, OwnedFd) {
        socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap()
    }

    #[test]
    fn ctl_reader_preserves_line_and_scm_rights_boundaries() {
        let (tx, rx) = socketpair(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let (f1_a, f1_b) = seqpacket_pair();
        let (f2_a, f2_b) = seqpacket_pair();

        // Queue a handoff CLONE with fd1, a plain KILL without an fd, and a
        // second handoff CLONE with fd2 back-to-back before reading anything.
        send_with_fds(&tx, b"CLONE g/1/1 handoff 500 - 1 aa\n", &[f1_b.as_fd()]);
        send_with_fds(&tx, b"KILL g/1/1\n", &[]);
        send_with_fds(&tx, b"CLONE g/1/2 handoff 500 - 1 bb\n", &[f2_b.as_fd()]);
        drop(f1_b);
        drop(f2_b);

        // Also send a >4 KiB multi-chunk line with one fd attached to chunk 1,
        // and a line carrying two fds.
        let (f3_a, f3_b) = seqpacket_pair();
        let long_payload = "a".repeat(6000);
        send_with_fds(&tx, b"CLONE g/1/3 handoff 500 ", &[f3_b.as_fd()]);
        send_with_fds(&tx, long_payload.as_bytes(), &[]);
        send_with_fds(&tx, b" 1 cc\n", &[]);
        drop(f3_b);

        let (_f4_a, f4_b) = seqpacket_pair();
        let (_f5_a, f5_b) = seqpacket_pair();
        send_with_fds(
            &tx,
            b"CLONE g/1/4 handoff 500 - 1 dd\n",
            &[f4_b.as_fd(), f5_b.as_fd()],
        );
        drop(tx);

        let mut reader = CtlReader::new(rx);
        let mut buf = Vec::new();

        let fd1 = match reader.read_line(&mut buf).unwrap().unwrap() {
            CtlFds::One(fd) => fd,
            _ => panic!("expected one fd for g/1/1"),
        };
        assert_eq!(buf, b"CLONE g/1/1 handoff 500 - 1 aa\n");
        send_with_fds(&f1_a, b"ping-1", &[]);
        let mut check = [0u8; 16];
        let (n, _) = recv(&fd1, &mut check[..], RecvFlags::empty()).unwrap();
        assert_eq!(&check[..n], b"ping-1");

        assert!(matches!(
            reader.read_line(&mut buf).unwrap().unwrap(),
            CtlFds::None
        ));
        assert_eq!(buf, b"KILL g/1/1\n");

        let fd2 = match reader.read_line(&mut buf).unwrap().unwrap() {
            CtlFds::One(fd) => fd,
            _ => panic!("expected one fd for g/1/2"),
        };
        assert_eq!(buf, b"CLONE g/1/2 handoff 500 - 1 bb\n");
        send_with_fds(&f2_a, b"ping-2", &[]);
        let (n, _) = recv(&fd2, &mut check[..], RecvFlags::empty()).unwrap();
        assert_eq!(&check[..n], b"ping-2");

        let fd3 = match reader.read_line(&mut buf).unwrap().unwrap() {
            CtlFds::One(fd) => fd,
            _ => panic!("expected one fd across chunked line"),
        };
        assert!(buf.starts_with(b"CLONE g/1/3 handoff 500 "));
        assert!(buf.ends_with(b" 1 cc\n"));
        send_with_fds(&f3_a, b"ping-3", &[]);
        let (n, _) = recv(&fd3, &mut check[..], RecvFlags::empty()).unwrap();
        assert_eq!(&check[..n], b"ping-3");

        assert!(matches!(
            reader.read_line(&mut buf).unwrap().unwrap(),
            CtlFds::TooMany
        ));
        assert_eq!(buf, b"CLONE g/1/4 handoff 500 - 1 dd\n");

        assert!(reader.read_line(&mut buf).unwrap().is_none());
    }

    #[test]
    fn incarnation_record_validates_identity_and_caller_pin() {
        let x5t = caller_x5t();
        let ok = make_incarnation_record("1", "clone", "g/1/1", &x5t, CALLER_CERT_PEM);
        parse_incarnation_tls(&ok, "g/1/1", 1, "clone").unwrap();

        // Wrong fence, generation, kind, x5t#S256, or multi-cert PEM are refused.
        assert!(parse_incarnation_tls(&ok, "g/1/2", 1, "clone").is_err());
        assert!(parse_incarnation_tls(&ok, "g/1/1", 2, "clone").is_err());
        assert!(parse_incarnation_tls(&ok, "g/1/1", 1, "resume").is_err());

        let bad_pin = make_incarnation_record(
            "1",
            "clone",
            "g/1/1",
            "0000000000000000000000000000000000000000000",
            CALLER_CERT_PEM,
        );
        assert!(parse_incarnation_tls(&bad_pin, "g/1/1", 1, "clone").is_err());

        let two_certs = format!("{CALLER_CERT_PEM}{STRANGER_CERT_PEM}");
        let multi = make_incarnation_record("1", "clone", "g/1/1", &x5t, &two_certs);
        assert!(parse_incarnation_tls(&multi, "g/1/1", 1, "clone").is_err());
    }

    /// Server cert verifier matching `handoff.ClientConfig`: verifies the
    /// server's Ed25519 signature against `SRV_CERT_PEM` while permitting
    /// single-TLD `*.fiberd` SNI.
    #[derive(Debug)]
    struct HandoffServerVerifier(Arc<dyn ServerCertVerifier>);

    impl ServerCertVerifier for HandoffServerVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            ocsp_response: &[u8],
            now: UnixTime,
        ) -> std::result::Result<ServerCertVerified, TlsError> {
            let expected = CertificateDer::from_pem_slice(SRV_CERT_PEM.as_bytes()).unwrap();
            if end_entity.as_ref() != expected.as_ref() {
                return Err(TlsError::InvalidCertificate(
                    CertificateError::UnknownIssuer,
                ));
            }
            // Verify self-signature and validity window via WebPkiServerVerifier
            // on a concrete two-label name or check signature via inner.
            let _ = (intermediates, ocsp_response, now);
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
            self.0.verify_tls12_signature(message, cert, dss)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
            self.0.verify_tls13_signature(message, cert, dss)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.supported_verify_schemes()
        }
    }

    fn client_tls_config(cert_pem: Option<(&str, &str)>) -> Arc<ClientConfig> {
        let provider = ring_crypto_provider();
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
        let builder = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(HandoffServerVerifier(inner)));
        let cfg = match cert_pem {
            Some((cert, key)) => {
                let certs = vec![CertificateDer::from_pem_slice(cert.as_bytes()).unwrap()];
                let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap();
                builder.with_client_auth_cert(certs, key).unwrap()
            }
            None => builder.with_no_client_auth(),
        };
        Arc::new(cfg)
    }

    fn tcp_pair() -> (TcpStream, TcpStream) {
        let ln = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = ln.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (server, _) = ln.accept().unwrap();
        (client, server)
    }

    #[test]
    fn handoff_terminates_mtls_rejects_strangers_and_rebinds_after_sync_park() {
        // Mock guest HTTP/echo server that serves two keep-alive turns per connection.
        let guest_ln = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let guest_addr = guest_ln.local_addr().unwrap();
        thread::spawn(move || {
            for stream in guest_ln.incoming().flatten() {
                thread::spawn(move || {
                    let mut s = stream;
                    let mut buf = [0u8; 64];
                    while let Ok(n) = s.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        if &buf[..n] == b"bye" {
                            let _ = s.write_all(b"goodbye");
                            break;
                        }
                        let mut reply = b"guest:".to_vec();
                        reply.extend_from_slice(&buf[..n]);
                        if s.write_all(&reply).is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let (host_ch, helper_ch) = seqpacket_pair();
        let rec = make_incarnation_record("1", "clone", "g/1/1", &caller_x5t(), CALLER_CERT_PEM);
        send_with_fds(&host_ch, &rec, &[]);

        let endpoint = open_channel(
            helper_ch,
            "g/1/1",
            1,
            "clone",
            Instant::now() + Duration::from_secs(2),
            || false,
        )
        .unwrap()
        .unwrap();
        let splices = Splices::default();
        let bridge = endpoint
            .bind_capped(guest_addr, &splices, 8, Duration::from_millis(250), || {
                Some(1)
            })
            .unwrap();

        // 1. Stranger client certificate is rejected during handshake.
        {
            let (client_tcp, server_tcp) = tcp_pair();
            client_tcp
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let server_fd = OwnedFd::from(server_tcp);
            send_with_fds(&host_ch, b"c", &[server_fd.as_fd()]);
            drop(server_fd);

            let cfg = client_tls_config(Some((STRANGER_CERT_PEM, STRANGER_KEY_PEM)));
            let sni = ServerName::try_from("abc123.fiberd").unwrap();
            let conn = ClientConnection::new(cfg, sni).unwrap();
            let mut tls = StreamOwned::new(conn, client_tcp);
            let res = tls
                .write_all(b"hello")
                .and_then(|()| tls.flush())
                .and_then(|()| {
                    let mut out = [0u8; 16];
                    let n = tls.read(&mut out)?;
                    if n == 0 {
                        Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"))
                    } else {
                        Ok(())
                    }
                });
            assert!(res.is_err(), "stranger certificate must be rejected");
        }

        // 2. Stalled client that never sends ClientHello times out promptly.
        {
            let (mut client_tcp, server_tcp) = tcp_pair();
            client_tcp
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let server_fd = OwnedFd::from(server_tcp);
            send_with_fds(&host_ch, b"c", &[server_fd.as_fd()]);
            drop(server_fd);
            let mut out = [0u8; 8];
            let started = Instant::now();
            let n = client_tcp.read(&mut out).unwrap_or(0);
            assert_eq!(n, 0);
            assert!(started.elapsed() < Duration::from_secs(2));
        }

        // 3. Authorized caller succeeds over multiple keep-alive turns.
        let run_authorized_roundtrip = || {
            let (client_tcp, server_tcp) = tcp_pair();
            client_tcp
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let server_fd = OwnedFd::from(server_tcp);
            send_with_fds(&host_ch, b"c", &[server_fd.as_fd()]);
            drop(server_fd);

            let cfg = client_tls_config(Some((CALLER_CERT_PEM, CALLER_KEY_PEM)));
            let sni = ServerName::try_from("abc123.fiberd").unwrap();
            let conn = ClientConnection::new(cfg, sni).unwrap();
            let mut tls = StreamOwned::new(conn, client_tcp);

            tls.write_all(b"turn1").unwrap();
            tls.flush().unwrap();
            let mut reply = [0u8; 32];
            let n = tls.read(&mut reply).unwrap();
            assert_eq!(&reply[..n], b"guest:turn1");

            tls.write_all(b"bye").unwrap();
            tls.flush().unwrap();
            let n = tls.read(&mut reply).unwrap();
            assert_eq!(&reply[..n], b"goodbye");
        };
        run_authorized_roundtrip();

        // 4. Simulate a failed sync PARK: drop `bridge` without dropping
        //    `endpoint`, then rebind on the same SEQPACKET channel.
        drop(bridge);
        let rebound = endpoint
            .bind_capped(guest_addr, &splices, 8, Duration::from_millis(250), || {
                Some(1)
            })
            .unwrap();
        run_authorized_roundtrip();
        drop(rebound);
        drop(endpoint);
    }

    #[test]
    fn large_upload_half_close_drains_without_truncation_and_stalled_peers_spare_splices() {
        let guest_ln = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let guest_addr = guest_ln.local_addr().unwrap();
        const UPLOAD_BYTES: usize = 256 * 1024;
        thread::spawn(move || {
            for mut s in guest_ln.incoming().flatten() {
                thread::spawn(move || {
                    // Pause briefly so `to_guest` hits `MAX_TO_GUEST_BUF` while
                    // the client finishes uploading and half-closes.
                    thread::sleep(Duration::from_millis(40));
                    let mut got = Vec::new();
                    s.read_to_end(&mut got).unwrap();
                    let _ = s.write_all(format!("len={}", got.len()).as_bytes());
                });
            }
        });

        let (host_ch, helper_ch) = seqpacket_pair();
        let rec = make_incarnation_record("1", "clone", "g/1/1", &caller_x5t(), CALLER_CERT_PEM);
        send_with_fds(&host_ch, &rec, &[]);

        let endpoint = open_channel(
            helper_ch,
            "g/1/1",
            1,
            "clone",
            Instant::now() + Duration::from_secs(2),
            || false,
        )
        .unwrap()
        .unwrap();
        let splices = Splices::default();
        // Set splice cap = 1 while holding 2 stalled unauthenticated handshakes open!
        let bridge = endpoint
            .bind_capped(guest_addr, &splices, 1, Duration::from_millis(500), || {
                Some(1)
            })
            .unwrap();

        let (_stall1_c, stall1_s) = tcp_pair();
        let (_stall2_c, stall2_s) = tcp_pair();
        for s in [stall1_s, stall2_s] {
            let fd = OwnedFd::from(s);
            send_with_fds(&host_ch, b"c", &[fd.as_fd()]);
        }

        let (client_tcp, server_tcp) = tcp_pair();
        client_tcp
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let server_fd = OwnedFd::from(server_tcp);
        send_with_fds(&host_ch, b"c", &[server_fd.as_fd()]);
        drop(server_fd);

        let cfg = client_tls_config(Some((CALLER_CERT_PEM, CALLER_KEY_PEM)));
        let sni = ServerName::try_from("abc123.fiberd").unwrap();
        let conn = ClientConnection::new(cfg, sni).unwrap();
        let mut tls = StreamOwned::new(conn, client_tcp);

        let payload = vec![0x5au8; UPLOAD_BYTES];
        tls.write_all(&payload).unwrap();
        tls.conn.send_close_notify();
        tls.flush().unwrap();
        tls.sock.shutdown(Shutdown::Write).unwrap();

        let mut reply = Vec::new();
        tls.read_to_end(&mut reply).unwrap();
        assert_eq!(reply, format!("len={UPLOAD_BYTES}").as_bytes());

        drop(bridge);
        drop(endpoint);
    }

    #[test]
    fn abrupt_client_disconnect_without_close_notify_resets_guest_socket() {
        let guest_ln = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let guest_addr = guest_ln.local_addr().unwrap();
        let (res_tx, res_rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let (mut s, _) = guest_ln.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut got = Vec::new();
            let read_res = s.read_to_end(&mut got);
            let _ = res_tx.send((got, read_res));
        });

        let (host_ch, helper_ch) = seqpacket_pair();
        let rec = make_incarnation_record("1", "clone", "g/1/1", &caller_x5t(), CALLER_CERT_PEM);
        send_with_fds(&host_ch, &rec, &[]);

        let endpoint = open_channel(
            helper_ch,
            "g/1/1",
            1,
            "clone",
            Instant::now() + Duration::from_secs(2),
            || false,
        )
        .unwrap()
        .unwrap();
        let splices = Splices::default();
        let _bridge = endpoint
            .bind_capped(guest_addr, &splices, 4, Duration::from_millis(500), || {
                Some(1)
            })
            .unwrap();

        let (client_tcp, server_tcp) = tcp_pair();
        let server_fd = OwnedFd::from(server_tcp);
        send_with_fds(&host_ch, b"c", &[server_fd.as_fd()]);
        drop(server_fd);

        let cfg = client_tls_config(Some((CALLER_CERT_PEM, CALLER_KEY_PEM)));
        let sni = ServerName::try_from("abc123.fiberd").unwrap();
        let conn = ClientConnection::new(cfg, sni).unwrap();
        let mut tls = StreamOwned::new(conn, client_tcp);

        tls.write_all(b"partial-eof-delimited-upload").unwrap();
        tls.flush().unwrap();
        // Drop `tls` WITHOUT sending TLS `close_notify`: guest MUST observe an
        // I/O error (TCP RST), NOT a clean EOF (`Ok(_)`).
        drop(tls);

        let (_got, read_res) = res_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert!(
            read_res.is_err(),
            "guest saw clean EOF {:?} on truncated TLS stream without close_notify",
            read_res
        );
    }

    #[test]
    fn plaintext_queue_bounds_capacity_under_partial_drains() {
        let mut q = PlaintextQueue::with_capacity(16 << 10);
        let chunk = [0x42u8; 8 << 10];
        q.push(&chunk); // keep 8 KiB unconsumed so queue never hits empty
        for _ in 0..128 {
            q.push(&chunk);
            q.consume(chunk.len());
        }
        assert!(
            q.capacity() <= MAX_TO_GUEST_BUF * 2,
            "PlaintextQueue capacity grew to {} bytes (> {}) under partial drains",
            q.capacity(),
            MAX_TO_GUEST_BUF * 2
        );
    }

    #[test]
    fn duplex_client_reset_during_guest_response_resets_guest_socket() {
        let guest_ln = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let guest_addr = guest_ln.local_addr().unwrap();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (rst_tx, rst_rx) = std::sync::mpsc::channel();
        let (res_tx, res_rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let (mut s, _) = guest_ln.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            // Read the first upload chunk so `pump_tls_splice` parks in `poll`
            // waiting on `tls_sock` IN and `guest_sock` IN (`guest_eof == false`,
            // `guest_write_shut == false`).
            let mut first = [0u8; 7];
            s.read_exact(&mut first).unwrap();
            ready_tx.send(()).unwrap();
            rst_rx.recv_timeout(Duration::from_secs(3)).unwrap();
            // Emit response bytes and continue reading upload; either `write_all`
            // or `read_to_end` must observe the socket reset (`ECONNRESET`/`EPIPE`),
            // never both succeeding with a clean EOF.
            let mut rest = Vec::new();
            let io_res = s
                .write_all(&[b'R'; 32 << 10])
                .and_then(|()| s.read_to_end(&mut rest));
            let _ = res_tx.send(io_res);
        });

        let (host_ch, helper_ch) = seqpacket_pair();
        let rec = make_incarnation_record("1", "clone", "g/1/1", &caller_x5t(), CALLER_CERT_PEM);
        send_with_fds(&host_ch, &rec, &[]);

        let endpoint = open_channel(
            helper_ch,
            "g/1/1",
            1,
            "clone",
            Instant::now() + Duration::from_secs(2),
            || false,
        )
        .unwrap()
        .unwrap();
        let splices = Splices::default();
        let _bridge = endpoint
            .bind_capped(guest_addr, &splices, 4, Duration::from_millis(500), || {
                Some(1)
            })
            .unwrap();

        let (client_tcp, server_tcp) = tcp_pair();
        let server_fd = OwnedFd::from(server_tcp);
        send_with_fds(&host_ch, b"c", &[server_fd.as_fd()]);
        drop(server_fd);

        let cfg = client_tls_config(Some((CALLER_CERT_PEM, CALLER_KEY_PEM)));
        let sni = ServerName::try_from("abc123.fiberd").unwrap();
        let conn = ClientConnection::new(cfg, sni).unwrap();
        let mut tls = StreamOwned::new(conn, client_tcp);

        tls.write_all(b"chunk-1").unwrap();
        tls.flush().unwrap();
        ready_rx.recv_timeout(Duration::from_secs(3)).unwrap();

        // Reset client TCP socket while guest is about to emit response bytes
        // before upload EOF.
        rustix::net::sockopt::set_socket_linger(&tls.sock, Some(Duration::ZERO)).unwrap();
        drop(tls);
        rst_tx.send(()).unwrap();

        let read_res = res_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert!(
            read_res.is_err(),
            "guest saw clean EOF {:?} after duplex client reset during response flush",
            read_res
        );
    }

    #[test]
    fn stalled_caller_backpressured_guest_exit_releases_splice_slot() {
        let guest_ln = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let guest_addr = guest_ln.local_addr().unwrap();
        let (guest_closed_tx, guest_closed_rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let (mut s, _) = guest_ln.accept().unwrap();
            let _ = rustix::net::sockopt::set_socket_send_buffer_size(&s, 16 << 10);
            s.set_nonblocking(true).unwrap();
            let chunk = [b'Z'; 16 << 10];
            // Write until kernel buffer fills so helper has `tls_conn.wants_write() == true`
            // against the non-reading caller, then close the guest socket while
            // both `HandoffBridge` and `HandoffEndpoint` are still alive.
            for _ in 0..128 {
                if s.write(&chunk).is_err() {
                    break;
                }
            }
            drop(s);
            let _ = guest_closed_tx.send(());
        });

        let (host_ch, helper_ch) = seqpacket_pair();
        let rec = make_incarnation_record("1", "clone", "g/1/1", &caller_x5t(), CALLER_CERT_PEM);
        send_with_fds(&host_ch, &rec, &[]);

        let endpoint = open_channel(
            helper_ch,
            "g/1/1",
            1,
            "clone",
            Instant::now() + Duration::from_secs(2),
            || false,
        )
        .unwrap()
        .unwrap();
        let splices = Splices::default();
        let bridge = endpoint
            .bind_capped(guest_addr, &splices, 1, Duration::from_millis(150), || {
                Some(1)
            })
            .unwrap();

        let (client_tcp, server_tcp) = tcp_pair();
        let _ = rustix::net::sockopt::set_socket_recv_buffer_size(&client_tcp, 8 << 10);
        let _ = rustix::net::sockopt::set_socket_send_buffer_size(&server_tcp, 8 << 10);
        let server_fd = OwnedFd::from(server_tcp);
        send_with_fds(&host_ch, b"c", &[server_fd.as_fd()]);
        drop(server_fd);

        let cfg = client_tls_config(Some((CALLER_CERT_PEM, CALLER_KEY_PEM)));
        let sni = ServerName::try_from("abc123.fiberd").unwrap();
        let mut conn = ClientConnection::new(cfg, sni).unwrap();
        let mut client_sock = client_tcp;
        while conn.is_handshaking() {
            conn.complete_io(&mut client_sock).unwrap();
        }
        // Keep `client_sock`, `bridge`, and `endpoint` alive without reading
        // after the guest closes: `POLLRDHUP` + bounded drain deadline must
        // reclaim the splice slot on its own.
        guest_closed_rx
            .recv_timeout(Duration::from_secs(3))
            .unwrap();

        let deadline = Instant::now() + Duration::from_millis(750);
        let mut reclaimed = false;
        while Instant::now() < deadline {
            if let Some(_slot) = splices.take_slot(1) {
                reclaimed = true;
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        drop(client_sock);
        drop(bridge);
        drop(endpoint);
        assert!(
            reclaimed,
            "splice worker stayed blocked on non-reading caller after guest closed"
        );
    }

    #[test]
    fn bridge_drop_preserves_active_splice_until_endpoint_drops() {
        let guest_ln = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let guest_addr = guest_ln.local_addr().unwrap();
        let (established_tx, established_rx) = std::sync::mpsc::channel();
        let (hold_tx, hold_rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            // First connection: confirm splice is established, then echo across
            // a temporary `HandoffBridge` drop.
            let (mut s1, _) = guest_ln.accept().unwrap();
            let mut ready = [0u8; 1];
            s1.read_exact(&mut ready).unwrap();
            assert_eq!(&ready, b"r");
            let _ = established_tx.send(());
            let mut buf = [0u8; 4];
            s1.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"ping");
            s1.write_all(b"pong").unwrap();
            drop(s1);

            // Second connection: backpressure `tls_conn.wants_write()` and
            // keep the guest socket OPEN so only `drop(endpoint)` wakes it.
            let (mut s2, _) = guest_ln.accept().unwrap();
            let _ = rustix::net::sockopt::set_socket_send_buffer_size(&s2, 16 << 10);
            s2.set_nonblocking(true).unwrap();
            let chunk = [b'Q'; 16 << 10];
            for _ in 0..128 {
                if s2.write(&chunk).is_err() {
                    break;
                }
            }
            let _ = hold_tx.send(());
            // Hold `s2` open until test finishes.
            thread::sleep(Duration::from_secs(2));
            drop(s2);
        });

        let (host_ch, helper_ch) = seqpacket_pair();
        let rec = make_incarnation_record("1", "clone", "g/1/1", &caller_x5t(), CALLER_CERT_PEM);
        send_with_fds(&host_ch, &rec, &[]);

        let endpoint = open_channel(
            helper_ch,
            "g/1/1",
            1,
            "clone",
            Instant::now() + Duration::from_secs(2),
            || false,
        )
        .unwrap()
        .unwrap();
        let splices = Splices::default();
        // Use a long 30s drain timeout to prove `drop(endpoint)` cancels
        // immediately rather than waiting on a timer.
        let bridge1 = endpoint
            .bind_with_timeouts(
                guest_addr,
                &splices,
                1,
                Duration::from_secs(2),
                Duration::from_secs(30),
                || Some(1),
            )
            .unwrap();

        let (c1, s1) = tcp_pair();
        let s1_fd = OwnedFd::from(s1);
        send_with_fds(&host_ch, b"c", &[s1_fd.as_fd()]);
        drop(s1_fd);
        let cfg = client_tls_config(Some((CALLER_CERT_PEM, CALLER_KEY_PEM)));
        let sni = ServerName::try_from("abc123.fiberd").unwrap();
        let mut tls1 =
            StreamOwned::new(ClientConnection::new(cfg.clone(), sni.clone()).unwrap(), c1);
        tls1.write_all(b"r").unwrap();
        tls1.flush().unwrap();
        established_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        // Once the splice is established (`pump_tls_splice`), dropping `bridge1`
        // (simulating a failed synchronous `PARK`) must keep it open and usable.
        drop(bridge1);

        tls1.write_all(b"ping").unwrap();
        tls1.flush().unwrap();
        let mut pong = [0u8; 4];
        tls1.read_exact(&mut pong).unwrap();
        assert_eq!(&pong, b"pong");
        drop(tls1);

        // Rebind on the same `endpoint` and stall a non-reading caller while
        // the guest stays open; dropping `endpoint` must cancel immediately.
        let bridge2 = endpoint
            .bind_with_timeouts(
                guest_addr,
                &splices,
                1,
                Duration::from_secs(2),
                Duration::from_secs(30),
                || Some(1),
            )
            .unwrap();
        let (mut c2, s2) = tcp_pair();
        let _ = rustix::net::sockopt::set_socket_recv_buffer_size(&c2, 8 << 10);
        let _ = rustix::net::sockopt::set_socket_send_buffer_size(&s2, 8 << 10);
        let s2_fd = OwnedFd::from(s2);
        send_with_fds(&host_ch, b"c", &[s2_fd.as_fd()]);
        drop(s2_fd);
        let mut conn2 = ClientConnection::new(cfg, sni).unwrap();
        while conn2.is_handshaking() {
            conn2.complete_io(&mut c2).unwrap();
        }
        hold_rx.recv_timeout(Duration::from_secs(3)).unwrap();

        drop(bridge2);
        drop(endpoint);

        let deadline = Instant::now() + Duration::from_millis(400);
        let mut reclaimed = false;
        while Instant::now() < deadline {
            if let Some(_slot) = splices.take_slot(1) {
                reclaimed = true;
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        drop(c2);
        assert!(
            reclaimed,
            "dropping HandoffEndpoint did not immediately wake stalled backpressured splice"
        );
    }

    #[test]
    fn saturated_guest_backlog_cancels_and_times_out_promptly() {
        let ln_fd = rustix::net::socket_with(
            AddressFamily::INET,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        rustix::net::bind(&ln_fd, &SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        rustix::net::listen(&ln_fd, 0).unwrap();
        let ln = TcpListener::from(ln_fd);
        let guest_addr = ln.local_addr().unwrap();

        // Saturate the listener's accept/SYN queue without calling accept()
        // until a nonblocking connect reports EINPROGRESS/EAGAIN.
        let mut fillers = Vec::new();
        let mut saturated = false;
        for _ in 0..64 {
            let f = rustix::net::socket_with(
                AddressFamily::INET,
                SocketType::STREAM,
                SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
                None,
            )
            .unwrap();
            match rustix::net::connect(&f, &guest_addr) {
                Ok(()) => fillers.push(f),
                Err(e) if e == rustix::io::Errno::INPROGRESS || e == rustix::io::Errno::AGAIN => {
                    fillers.push(f);
                    saturated = true;
                    break;
                }
                Err(e) => panic!("unexpected filler connect error: {e:?}"),
            }
        }
        assert!(saturated, "failed to saturate loopback listener backlog");

        let (host_ch, helper_ch) = seqpacket_pair();
        let rec = make_incarnation_record("1", "clone", "g/1/1", &caller_x5t(), CALLER_CERT_PEM);
        send_with_fds(&host_ch, &rec, &[]);

        let endpoint = open_channel(
            helper_ch,
            "g/1/1",
            1,
            "clone",
            Instant::now() + Duration::from_secs(2),
            || false,
        )
        .unwrap()
        .unwrap();
        let splices = Splices::default();

        // 1. Bounded deadline reclaims splice slot even while bridge & endpoint stay alive.
        let bridge1 = endpoint
            .bind_capped(guest_addr, &splices, 1, Duration::from_millis(150), || {
                Some(1)
            })
            .unwrap();
        let (mut c1, s1) = tcp_pair();
        let s1_fd = OwnedFd::from(s1);
        send_with_fds(&host_ch, b"c", &[s1_fd.as_fd()]);
        drop(s1_fd);
        let cfg = client_tls_config(Some((CALLER_CERT_PEM, CALLER_KEY_PEM)));
        let sni = ServerName::try_from("abc123.fiberd").unwrap();
        let mut conn1 = ClientConnection::new(cfg.clone(), sni.clone()).unwrap();
        while conn1.is_handshaking() {
            conn1.complete_io(&mut c1).unwrap();
        }
        let wait_slot1 = Instant::now() + Duration::from_secs(2);
        while splices.take_slot(1).is_some() {
            assert!(
                Instant::now() < wait_slot1,
                "first worker never acquired splice slot"
            );
            thread::sleep(Duration::from_millis(2));
        }
        let deadline1 = Instant::now() + Duration::from_millis(750);
        let mut timed_out_reclaimed = false;
        while Instant::now() < deadline1 {
            if let Some(_slot) = splices.take_slot(1) {
                timed_out_reclaimed = true;
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        drop(c1);
        drop(bridge1);
        assert!(
            timed_out_reclaimed,
            "guest connect on full backlog ignored deadline and retained splice slot"
        );

        // 2. Dropping bridge/endpoint cancels in-flight guest connect immediately
        //    without waiting for a long 30s connect deadline.
        let bridge2 = endpoint
            .bind_with_timeouts(
                guest_addr,
                &splices,
                1,
                Duration::from_secs(30),
                Duration::from_secs(30),
                || Some(1),
            )
            .unwrap();
        let (mut c2, s2) = tcp_pair();
        let s2_fd = OwnedFd::from(s2);
        send_with_fds(&host_ch, b"c", &[s2_fd.as_fd()]);
        drop(s2_fd);
        let mut conn2 = ClientConnection::new(cfg, sni).unwrap();
        while conn2.is_handshaking() {
            conn2.complete_io(&mut c2).unwrap();
        }
        let wait_slot = Instant::now() + Duration::from_secs(2);
        while splices.take_slot(1).is_some() {
            assert!(
                Instant::now() < wait_slot,
                "second worker never acquired splice slot"
            );
            thread::sleep(Duration::from_millis(5));
        }
        drop(bridge2);
        drop(endpoint);

        let deadline2 = Instant::now() + Duration::from_millis(400);
        let mut cancel_reclaimed = false;
        while Instant::now() < deadline2 {
            if let Some(_slot) = splices.take_slot(1) {
                cancel_reclaimed = true;
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        drop(c2);
        drop(fillers);
        drop(ln);
        assert!(
            cancel_reclaimed,
            "dropping bridge/endpoint did not cancel blocked guest connect"
        );
    }
}
