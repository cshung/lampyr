// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};

use crate::host::Host;

pub const VERSION: &str = "0.22.1";
pub(crate) const RELEASE_COMMIT: &str = "84477315159eee670e576ed40a028ea9bf7b9253";
pub(crate) const UNIKRAFT_COMMIT: &str = "3d197bbaca5d28d85aaa9398b1a5bb52e3d49a13";
const RELEASE: &str =
    "https://github.com/hyperlight-dev/hyperlight-unikraft/releases/download/v0.22.1";
const KERNEL: &str = "https://raw.githubusercontent.com/hyperlight-dev/hyperlight-unikraft/84477315159eee670e576ed40a028ea9bf7b9253/kernel/elfloader_hyperlight-x86_64";

/// Full hashes of the kernels in the checksum-locked hyperlight-unikraft crate.
pub fn embedded_kernel_sha256(architecture: &str) -> Result<String> {
    let pins: serde_json::Value = serde_json::from_str(include_str!("embedded-kernels.json"))?;
    ensure!(
        pins["runtimeVersion"] == VERSION,
        "embedded provider kernel hashes need updating for runtime {VERSION}"
    );
    let hash = pins["kernels"][architecture]
        .as_str()
        .map(str::to_owned)
        .context("provider snapshot has no pinned embedded kernel for its architecture")?;
    ensure!(
        hash.len() == 64
            && hash
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "invalid pinned embedded provider kernel hash"
    );
    if architecture == std::env::consts::ARCH {
        ensure!(
            hyperlight_unikraft::SNAPSHOT_KEY.starts_with(&format!("k{}-c", &hash[..16])),
            "embedded provider kernel hash does not match the runtime snapshot key"
        );
    }
    Ok(hash)
}

struct Binary {
    target: &'static str,
    archive_hash: &'static str,
    binary_hash: &'static str,
}

const LINUX_AMD64: Binary = Binary {
    target: "x86_64-unknown-linux-musl",
    archive_hash: "f64f8d4667a1ed67a87b2b74b032908150adc99cb422494e0f7cdb3e851a217f",
    binary_hash: "61d6f5144ff925f9bd02b7bb30e9f3412332f81d155ea7a9c4eed11dbae48f01",
};

pub(crate) fn linux_binary_hash() -> &'static str {
    LINUX_AMD64.binary_hash
}

fn native() -> Result<Binary> {
    Ok(match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => LINUX_AMD64,
        ("linux", "aarch64") => Binary {
            target: "aarch64-unknown-linux-musl",
            archive_hash: "9b58d2df89e1f3b9b82f5b270714c792d8dbad8d69fe06dd35cf774bfa6e825b",
            binary_hash: "a8c8b86d50fff13ef8b8f5535b6d47dfd52fe70c05e5e0ce39dc4ce0683e535b",
        },
        ("macos", "aarch64") => Binary {
            target: "aarch64-apple-darwin",
            archive_hash: "c069f30ae8f8d5ef5f2b27afbb566804e362aaf71439f835938c8016097edb71",
            binary_hash: "b38ddf0b0f8510fe9655fc4879d7a82441c7649e6ff08dfbd1be94c1fdde86fb",
        },
        ("windows", "x86_64") => Binary {
            target: "x86_64-pc-windows-msvc",
            archive_hash: "2934a70e8e95d66cd5ebde409cbc8de0c3f5b1587ce1a218b3e957dab3ba1ec7",
            binary_hash: "271216b27aabb5e0166d02c357f7d0cb0f72a59ba3de5de29af32bcb25f9c782",
        },
        _ => bail!("Hyperlight {VERSION} is not published for this host platform"),
    })
}

pub fn native_path(root: &Path) -> PathBuf {
    root.join("build")
        .join(if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            "hluk"
        } else if cfg!(windows) {
            "hluk-native.exe"
        } else {
            "hluk-native"
        })
}

pub fn kubectl(host: &Host) -> Result<PathBuf> {
    static CACHED: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    if let Some(path) = CACHED.get() {
        return Ok(path.clone());
    }
    ensure!(
        cfg!(all(target_os = "linux", target_arch = "x86_64")),
        "automatic kubectl installation is available on Linux/amd64; install kubectl on this host"
    );
    let directory =
        crate::workspace::Directory::private(crate::platform::home_dir()?.join("tools"))?;
    let path = directory.root().join("kubectl-v1.35.8");
    let checksum = "874d5e72dbb819f43cff16bcd1e4f8bac5b7f2361fe1e55049b0a6c676fb0cbf";
    let lock = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(directory.root().join(".kubectl.lock"))?;
    lock.try_lock()
        .context("another command is preparing the Kubernetes client; retry when it finishes")?;
    if !matches(&path, checksum)? {
        host.step("Preparing the verified Kubernetes client", || {
            let asset = download(
                "https://dl.k8s.io/release/v1.35.8/bin/linux/amd64/kubectl",
                directory.root(),
                checksum,
                64 << 20,
                Duration::from_secs(120),
                host,
            )?;
            install(asset.reopen()?, &path, checksum)
        })?;
    }
    let _ = CACHED.set(path.clone());
    Ok(path)
}

pub fn setup(root: &Path, host: &Host) -> Result<()> {
    std::fs::create_dir_all(root.join("build"))?;
    install_binary(&LINUX_AMD64, &root.join("build/hluk"), host)?;
    let native = native()?;
    if native_path(root) != root.join("build/hluk") {
        install_binary(&native, &native_path(root), host)?;
    }
    let kernel = root.join("build/kernel");
    let kernel_hash = embedded_kernel_sha256("x86_64")?;
    if !matches(&kernel, &kernel_hash)? {
        let file = download(
            KERNEL,
            root.join("build").as_path(),
            &kernel_hash,
            128 << 20,
            Duration::from_secs(120),
            host,
        )?;
        install(file.reopen()?, &kernel, &kernel_hash)?;
    }
    Ok(())
}

/// Prepare the pinned base and return its Docker Buildx context assignment.
pub fn runtime_base(root: &Path, runtime: &str, platform: &str, host: &Host) -> Result<String> {
    let (driver, digest) = match runtime {
        "node" | "nodejs" => (
            "node",
            "84078a5cc24fbee5319329b1a69287b3f7465655d8dcfae15f976ef2896e307e",
        ),
        "python" => (
            "python",
            "c7ea84aeef5ca1022e2a799b2da38e2dbae5b36e3dbfb4778ad7eff0705e44e4",
        ),
        "go" => (
            "go",
            "446eda897516dc514cd26c2ae03a1a844fc253abb88112472449bb2518a71350",
        ),
        "rust" => (
            "rust",
            "90c793c792b2016e44115dc0c0aecaad3029f942e696d0a55a238899561d9229",
        ),
        "dotnet" | "dotnet-aot" => (
            "dotnet-aot",
            "5d5fe8cfb5a843637a23567dca4f654386d3d67d33c37ec3c7239b0fe420e6c8",
        ),
        _ => bail!("unsupported runtime {runtime:?}"),
    };
    let image = format!("ghcr.io/hyperlight-dev/hyperlight-unikraft/{driver}@sha256:{digest}");
    let mut inspect = host.command("docker")?;
    inspect.current_dir(root).args([
        "image",
        "inspect",
        "--format",
        "{{.Os}}/{{.Architecture}}",
        &image,
    ]);
    let output = host.output(&mut inspect)?;
    let missing = output.exit != 0
        && (output.stderr.contains("No such image") || output.stderr.contains("No such object"));
    if !missing {
        host.require_success(&inspect, &output)?;
    }
    if missing || output.stdout.trim() != platform {
        host.run(host.command("docker")?.current_dir(root).args([
            "pull",
            "--platform",
            platform,
            &image,
        ]))?;
    }
    Ok(format!(
        "hluk-{driver}-rootfs:latest=docker-image://{image}"
    ))
}

fn install_binary(asset: &Binary, destination: &Path, host: &Host) -> Result<()> {
    if matches(destination, asset.binary_hash)? {
        executable(destination)?;
        return Ok(());
    }
    let directory = destination
        .parent()
        .context("runtime asset directory is missing")?;
    let windows = asset.target.contains("windows");
    let extension = if windows { "zip" } else { "tar.gz" };
    let url = format!("{RELEASE}/hluk-v{VERSION}-{}.{extension}", asset.target);
    let archive = download(
        &url,
        directory,
        asset.archive_hash,
        128 << 20,
        Duration::from_secs(120),
        host,
    )?;
    if windows {
        let mut archive = zip::ZipArchive::new(archive.reopen()?)?;
        let mut entry = archive
            .by_name("hluk.exe")
            .context("release archive has no hluk.exe")?;
        ensure!(
            entry.is_file()
                && entry
                    .unix_mode()
                    .is_none_or(|mode| mode & 0o170000 != 0o120000),
            "release binary must be a regular file"
        );
        install(&mut entry, destination, asset.binary_hash)?;
    } else {
        let mut archive = tar::Archive::new(GzDecoder::new(archive.reopen()?));
        let mut found = false;
        for entry in archive.entries()? {
            let mut entry = entry?;
            if entry.path()?.as_ref() == Path::new("hluk") && entry.header().entry_type().is_file()
            {
                ensure!(!found, "release archive contains duplicate hluk binaries");
                install(&mut entry, destination, asset.binary_hash)?;
                found = true;
            }
        }
        ensure!(found, "release archive has no hluk binary");
    }
    Ok(())
}

pub(crate) fn download(
    url: &str,
    directory: &Path,
    expected: &str,
    maximum: u64,
    timeout: Duration,
    host: &Host,
) -> Result<tempfile::NamedTempFile> {
    ensure!(!host.cancellation.is_cancelled(), "download cancelled");
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .timeout_resolve(Some(Duration::from_secs(5)))
        .timeout_connect(Some(Duration::from_secs(10)))
        .timeout_recv_body(Some(Duration::from_secs(10)))
        .build()
        .into();
    crate::host::interruptible_http(&agent, host, || -> Result<tempfile::NamedTempFile> {
        let mut response = agent.get(url).call().context("download verified asset")?;
        let mut reader = response.body_mut().as_reader();
        let mut file = tempfile::NamedTempFile::new_in(directory)?;
        let mut digest = Sha256::new();
        let mut buffer = [0_u8; 64 * 1024];
        let mut count = 0_u64;
        loop {
            ensure!(!host.cancellation.is_cancelled(), "download cancelled");
            let size = reader.read(&mut buffer)?;
            if size == 0 {
                break;
            }
            count += size as u64;
            ensure!(count <= maximum, "asset download exceeds {maximum} bytes");
            digest.update(&buffer[..size]);
            file.write_all(&buffer[..size])?;
        }
        ensure!(
            hex(digest.finalize().as_slice()) == expected,
            "asset download checksum mismatch"
        );
        file.as_file().sync_all()?;
        Ok(file)
    })?
}

fn matches(path: &Path, expected: &str) -> Result<bool> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error).context("verify cached runtime asset"),
    };
    ensure!(
        file.metadata()?.is_file(),
        "runtime asset must be a regular file"
    );
    let mut digest = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    let mut total = 0_u64;
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        total += count as u64;
        if total > 64 << 20 {
            return Ok(false);
        }
        digest.update(&buffer[..count]);
    }
    Ok(hex(digest.finalize().as_slice()) == expected)
}

fn install(mut source: impl Read, destination: &Path, expected: &str) -> Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(
        destination
            .parent()
            .context("asset has no parent directory")?,
    )?;
    let mut digest = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    let mut total = 0_u64;
    loop {
        let count = source.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        total += count as u64;
        ensure!(total <= 64 << 20, "runtime asset exceeds 64 MiB");
        digest.update(&buffer[..count]);
        file.write_all(&buffer[..count])?;
    }
    ensure!(
        hex(digest.finalize().as_slice()) == expected,
        "runtime asset checksum mismatch"
    );
    file.as_file().sync_all()?;
    executable(file.path())?;
    file.persist(destination)
        .map_err(|error| error.error)
        .context("install verified runtime asset")?;
    Ok(())
}

fn executable(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;

    #[test]
    fn verified_download_obeys_the_callers_size_limit() {
        for maximum in [6, 7] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}/asset", listener.local_addr().unwrap());
            let server = std::thread::spawn(move || {
                let mut reader = BufReader::new(listener.accept().unwrap().0);
                loop {
                    let mut line = String::new();
                    assert!(reader.read_line(&mut line).unwrap() > 0);
                    if line == "\r\n" {
                        break;
                    }
                }
                reader
                    .get_mut()
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\npayload")
                    .unwrap();
            });
            let directory = tempfile::tempdir().unwrap();
            let host = Host {
                verbose: false,
                cancellation: Default::default(),
            };
            let result = download(
                &url,
                directory.path(),
                &hex(Sha256::digest(b"payload").as_slice()),
                maximum,
                Duration::from_secs(5),
                &host,
            );
            server.join().unwrap();
            if maximum == 7 {
                assert_eq!(std::fs::read(result.unwrap().path()).unwrap(), b"payload");
            } else {
                assert!(result.unwrap_err().to_string().contains("exceeds"));
                assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
            }
        }
    }
}
