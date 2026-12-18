// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! The network namespace mode up to the point where it needs a hypervisor:
//! the helper moves and confines itself, then fails its warm on a template
//! that is not there.

use std::process::Command;

/// Where the host refuses the mode (Docker's default seccomp profile does,
/// and Ubuntu's AppArmor restriction), the helper must say so and stop;
/// LAMPYR_HELPER_REQUIRE_NETNS, which CI sets, makes that a failure.
#[test]
fn the_helper_moves_and_confines_itself_or_says_why_not() {
    let state = tempfile::tempdir().unwrap();
    let work = state.path().join("run/g");
    std::fs::create_dir_all(&work).unwrap();
    // fd 3, where the helper answers, is the output.
    let out = Command::new("sh")
        .args(["-c", "exec \"$0\" \"$@\" 3>&1"])
        .arg(env!("CARGO_BIN_EXE_lampyr-hluk-helper"))
        .args(["--netns", "--metrics-listen=off", "--template-dir"])
        .arg(state.path())
        .env_remove("LAMPYR_HELPER_NETNS")
        .current_dir(&work)
        .output()
        .unwrap();
    let said = String::from_utf8(out.stdout).unwrap();
    let log = String::from_utf8(out.stderr).unwrap();
    assert!(!out.status.success(), "{said}{log}");
    let confined = log.contains("helper: confined by Landlock ABI ");
    if confined {
        assert!(said.starts_with("ERROR warm read "), "{said}{log}");
        assert!(state.path().join("deltas/g").is_dir());
        // What main returns is printed after the log is given back.
        assert!(log.contains("\nError: read "), "{log}");
    } else {
        assert!(
            said.starts_with("ERROR warm run guests in a network namespace of their own: ")
                || said.starts_with("ERROR warm confine the helper: "),
            "{said}{log}"
        );
    }
    assert!(
        confined || std::env::var_os("LAMPYR_HELPER_REQUIRE_NETNS").is_none(),
        "the host refused the mode: {said}"
    );
}
