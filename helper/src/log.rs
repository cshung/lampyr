// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! The grant's log, kept to a size.
//!
//! fiberd gives the helper one append-only file, the grant's zygote.log, as
//! stdout and stderr, and guests' output is echoed there. The file is on
//! the Pod's emptyDir, so without a bound one guest printing in a loop gets
//! the Pod evicted, with every Revision on its Home.
//!
//! The echo goes through hyperlight-unikraft to descriptors 1 and 2, so
//! those become a pipe here, and a thread copies it to the file:
//!
//! - at most [`RATE`] a second, [`BURST`] at once. Output past that is
//!   dropped, not waited for, so a guest that floods neither stalls the
//!   other fibers, which share the pipe, nor keeps the disk busy. How much
//!   was dropped is logged.
//! - in a file of at most [`MAX`]. One that would pass it is cut to its
//!   last [`KEEP`], in place, since the file is fiberd's and `ly logs`
//!   reads it by name.
//!
//! The helper's own lines go to the file directly ([`log!`]), so a flood
//! does not drop them.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::sync::Mutex;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// The most the log file holds.
const MAX: u64 = 16 << 20;
/// What is kept of one that reached MAX: more than the 7 MiB `ly logs`
/// reads, and half of MAX, so each byte is copied about once.
const KEEP: u64 = 8 << 20;
/// How much guest output is kept a second, and how much at once.
const RATE: f64 = (1 << 20) as f64;
const BURST: f64 = (8 << 20) as f64;
/// How often dropped output is told.
const TELL_EVERY: Duration = Duration::from_secs(1);

static SINK: Mutex<Option<Sink>> = Mutex::new(None);

/// Logs one line of the helper's own.
macro_rules! log {
    ($($arg:tt)*) => { $crate::log::line(format_args!($($arg)*)) };
}
pub(crate) use log;

pub fn line(args: fmt::Arguments<'_>) {
    match &mut *SINK.lock().unwrap_or_else(|e| e.into_inner()) {
        Some(sink) => sink.put(format!("{args}\n").as_bytes()),
        // Before start, after its guard is dropped, and in unit tests.
        None => eprintln!("{args}"),
    }
}

/// Bounds this process's stdout and stderr, as the file stderr is, until
/// the guard it returns is dropped.
pub fn start() -> io::Result<Guard> {
    let out = io::stdout().as_fd().try_clone_to_owned()?;
    let err = io::stderr().as_fd().try_clone_to_owned()?;
    let sink = Sink::new(File::from(err.try_clone()?), MAX, KEEP)?;
    let (read, write) = io::pipe()?;
    let pump = thread::Builder::new()
        .name("helper-log".into())
        .spawn(move || pump(read))?;
    *SINK.lock().unwrap_or_else(|e| e.into_inner()) = Some(sink);
    let guard = Guard {
        out,
        err,
        pump: Some(pump),
    };
    redirect(&write, 1)?;
    redirect(&write, 2)?;
    Ok(guard)
}

/// Makes descriptor `to` another of `from`'s.
fn redirect(from: &impl AsRawFd, to: i32) -> io::Result<()> {
    // SAFETY: dup2 replaces stdout or stderr, which stay open throughout.
    if unsafe { libc::dup2(from.as_raw_fd(), to) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Gives stdout and stderr back when dropped, once what is in the pipe is
/// written, so the error main returns is printed too.
pub struct Guard {
    out: OwnedFd,
    err: OwnedFd,
    pump: Option<JoinHandle<()>>,
}

impl Drop for Guard {
    fn drop(&mut self) {
        // 1 and 2 are the pipe's only write ends, so this ends the pump.
        if redirect(&self.out, 1).and(redirect(&self.err, 2)).is_ok()
            && let Some(pump) = self.pump.take()
        {
            let _ = pump.join();
        }
        SINK.lock().unwrap_or_else(|e| e.into_inner()).take();
    }
}

/// Copies the pipe to the log until its write ends close. It never stops
/// before, whatever the file does: an echo to a pipe nobody reads panics.
fn pump(mut pipe: io::PipeReader) {
    let mut limit = Limit::new(RATE, BURST, Instant::now());
    let mut buf = vec![0; 64 << 10];
    let mut told = Instant::now();
    loop {
        // Dropped output is told even if the guest then prints nothing.
        let ready = limit.dropped == 0 || readable(&pipe, TELL_EVERY);
        let n = match ready.then(|| pipe.read(&mut buf)) {
            Some(Ok(0)) => break,
            Some(Ok(n)) => n,
            Some(Err(e)) if e.kind() == io::ErrorKind::Interrupted => 0,
            Some(Err(_)) => break,
            None => 0,
        };
        let now = Instant::now();
        let kept = limit.take(&buf[..n], now);
        let tell = limit.dropped > 0 && now.duration_since(told) >= TELL_EVERY;
        if kept.is_empty() && !tell {
            continue;
        }
        let mut sink = SINK.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sink) = &mut *sink else { continue };
        if limit.resumed {
            sink.end_line();
        }
        sink.put(kept);
        if tell {
            told = now;
            sink.end_line();
            sink.put(limit.report().as_bytes());
        }
    }
    if limit.dropped > 0
        && let Some(sink) = &mut *SINK.lock().unwrap_or_else(|e| e.into_inner())
    {
        sink.end_line();
        sink.put(limit.report().as_bytes());
    }
}

/// Whether `pipe` has something to read, or has ended, within `wait`.
fn readable(pipe: &io::PipeReader, wait: Duration) -> bool {
    let mut fd = libc::pollfd {
        fd: pipe.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid pollfd.
    unsafe { libc::poll(&mut fd, 1, wait.as_millis() as i32) > 0 }
}

/// How much guest output is kept: a token bucket that drops whole lines
/// once it has dropped any, so what follows a gap starts a line.
struct Limit {
    rate: f64,
    burst: f64,
    tokens: f64,
    at: Instant,
    /// Dropped since the last report.
    dropped: usize,
    /// In a line whose start was dropped.
    dropping: bool,
    /// The last take was the first one kept after a drop.
    resumed: bool,
}

impl Limit {
    fn new(rate: f64, burst: f64, at: Instant) -> Self {
        Limit {
            rate,
            burst,
            tokens: burst,
            at,
            dropped: 0,
            dropping: false,
            resumed: false,
        }
    }

    /// The part of `bytes` to keep.
    fn take<'a>(&mut self, mut bytes: &'a [u8], now: Instant) -> &'a [u8] {
        let since = now.duration_since(self.at).as_secs_f64();
        self.tokens = (self.tokens + since * self.rate).min(self.burst);
        self.at = now;
        self.resumed = false;
        if self.dropping {
            let line = bytes.iter().position(|&b| b == b'\n').map(|i| i + 1);
            match line {
                Some(i) if (bytes.len() - i) as f64 <= self.tokens => {
                    self.dropped += i;
                    bytes = &bytes[i..];
                    self.dropping = false;
                    self.resumed = true;
                }
                _ => {
                    self.dropped += bytes.len();
                    return &[];
                }
            }
        }
        if bytes.len() as f64 > self.tokens {
            self.dropped += bytes.len();
            self.dropping = true;
            return &[];
        }
        self.tokens -= bytes.len() as f64;
        bytes
    }

    fn report(&mut self) -> String {
        let dropped = std::mem::take(&mut self.dropped);
        format!("helper: dropped {dropped} bytes of guest output, past the log's rate limit\n")
    }
}

/// The log file.
struct Sink {
    file: File,
    max: u64,
    keep: u64,
    /// Whether it is a file, whose size is bounded; by hand it may be a
    /// terminal or a pipe.
    regular: bool,
    last: u8,
}

impl Sink {
    fn new(file: File, max: u64, keep: u64) -> io::Result<Self> {
        let regular = file.metadata()?.is_file();
        Ok(Sink {
            file,
            max,
            keep,
            regular,
            last: b'\n',
        })
    }

    /// Writes `bytes`. A failure, as on a full disk, loses them: there is
    /// nowhere to report it.
    fn put(&mut self, bytes: &[u8]) {
        let Some(&last) = bytes.last() else { return };
        // Asked each time: an earlier helper of the grant may have left
        // the file with something in it, or still be writing to it.
        if self.regular
            && let Ok(meta) = self.file.metadata()
            && meta.len() + bytes.len() as u64 > self.max
        {
            let _ = self.cut(meta.len());
        }
        let _ = self.file.write_all(bytes);
        self.last = last;
    }

    /// Ends a line that was left open.
    fn end_line(&mut self) {
        if self.last != b'\n' {
            self.put(b"\n");
        }
    }

    /// Cuts the file, `len` long, to the whole lines in its last `keep`.
    fn cut(&mut self, len: u64) -> io::Result<()> {
        // fiberd opened it for writing only, so it is opened again to read.
        let mut tail = Vec::new();
        let path = format!("/proc/self/fd/{}", self.file.as_raw_fd());
        let read = OpenOptions::new().read(true).open(path).and_then(|mut f| {
            f.seek(SeekFrom::Start(len.saturating_sub(self.keep)))?;
            f.take(self.keep).read_to_end(&mut tail)
        });
        let start = tail.iter().position(|&b| b == b'\n').map_or(0, |i| i + 1);
        self.file.set_len(0)?;
        // For a file not opened to append, whose offset stays where it was.
        self.file.seek(SeekFrom::End(0))?;
        self.file
            .write_all(b"helper: the log reached its limit; older lines were dropped\n")?;
        self.file.write_all(&tail[start..])?;
        read.map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flood_is_dropped_by_whole_lines_and_then_kept_again() {
        let t0 = Instant::now();
        let mut limit = Limit::new(10.0, 10.0, t0);
        assert_eq!(limit.take(b"12345678", t0), b"12345678");
        // Two tokens are left: the rest of the line goes, and so does all
        // that follows until there is room again.
        assert_eq!(limit.take(b"9abc", t0), b"");
        assert_eq!(limit.take(b"def\ngh", t0 + Duration::from_millis(1)), b"gh");
        assert!(limit.resumed);
        assert_eq!(limit.dropped, 8);
        assert!(limit.report().contains("dropped 8 bytes"));
        assert_eq!(limit.dropped, 0);
        // Never more than the burst, however long it was quiet.
        let later = t0 + Duration::from_secs(100);
        assert_eq!(limit.take(b"0123456789\n", later), b"");
        assert_eq!(limit.take(b"\n0123456789", later), b"0123456789");
    }

    #[test]
    fn a_file_is_cut_to_its_last_whole_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("zygote.log");
        for append in [true, false] {
            let _ = std::fs::remove_file(&path);
            let file = OpenOptions::new()
                .create(true)
                .append(append)
                .write(true)
                .open(&path)
                .unwrap();
            let mut sink = Sink::new(file, 1000, 400).unwrap();
            for i in 0..1000 {
                sink.put(format!("line {i:04}\n").as_bytes());
                assert!(std::fs::metadata(&path).unwrap().len() <= 1000, "{append}");
            }
            let text = std::fs::read_to_string(&path).unwrap();
            let lines: Vec<&str> = text.lines().collect();
            assert!(lines[0].starts_with("helper: the log reached"), "{text}");
            assert!(lines.len() > 30, "{text}");
            // Whole, in order and up to the last one.
            for (line, i) in lines[1..].iter().rev().zip((0..1000).rev()) {
                assert_eq!(*line, format!("line {i:04}"), "{append}");
            }
        }
    }

    #[test]
    fn what_is_not_a_file_is_not_cut() {
        let (mut read, write) = io::pipe().unwrap();
        let mut sink = Sink::new(File::from(OwnedFd::from(write)), 4, 2).unwrap();
        sink.put(b"longer than the limit");
        sink.end_line();
        drop(sink);
        let mut text = String::new();
        read.read_to_string(&mut text).unwrap();
        assert_eq!(text, "longer than the limit\n");
    }
}
