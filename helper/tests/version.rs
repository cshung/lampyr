// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! The helper's `--version`, which needs no hypervisor and no template.

use std::process::Command;

/// The facts on the first line, then `template-dir` and `handoff`, for
/// every spelling of the flag.
#[test]
fn version_prints_four_facts_then_capabilities() {
    for flag in ["--version", "-version"] {
        let out = Command::new(env!("CARGO_BIN_EXE_lampyr-hluk-helper"))
            .arg(flag)
            .output()
            .unwrap();
        assert!(out.status.success(), "{flag}");
        let version = String::from_utf8(out.stdout).unwrap();
        let lines: Vec<&str> = version.split_inclusive('\n').collect();
        assert_eq!(lines.len(), 3, "{flag}: {version:?}");
        let facts: Vec<&str> = lines[0].trim_end_matches('\n').split(' ').collect();
        assert_eq!(facts.len(), 4, "{flag}: {version:?}");
        assert!(facts.iter().all(|f| !f.is_empty()), "{flag}: {version:?}");
        assert!(
            facts[0].starts_with(concat!(
                "lampyr-hluk-helper/",
                env!("CARGO_PKG_VERSION"),
                "+hluk-"
            )),
            "{flag}: {version:?}"
        );
        assert_eq!(lines[1], "template-dir\n", "{flag}: {version:?}");
        assert_eq!(lines[2], "handoff\n", "{flag}: {version:?}");
    }
}

/// fiberd asks for `--version` of a helper whose Home may ask for the
/// network namespace mode; the answer must not depend on it, nor make one.
#[test]
fn version_is_the_same_whatever_the_netns_mode() {
    let version = |env: Option<&str>| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_lampyr-hluk-helper"));
        command.arg("--version");
        match env {
            Some(value) => command.env("LAMPYR_HELPER_NETNS", value),
            None => command.env_remove("LAMPYR_HELPER_NETNS"),
        };
        let out = command.output().unwrap();
        assert!(out.status.success(), "{env:?}: {out:?}");
        assert!(out.stderr.is_empty(), "{env:?}: {out:?}");
        out.stdout
    };
    let plain = version(None);
    // A value the mode would refuse too: --version never reads it.
    for env in ["1", "true", "0", "bogus"] {
        assert_eq!(version(Some(env)), plain, "{env}");
    }
}
