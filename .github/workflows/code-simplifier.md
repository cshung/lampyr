---
name: Code Simplifier
description: Proposes one tested, behavior-preserving simplification to Lampyr in a draft pull request
on:
  schedule: daily
  workflow_dispatch:
  skip-if-match: 'is:pr is:open in:title "[code-simplifier]"'

engine: copilot
permissions:
  contents: read
  pull-requests: read
  issues: read
  copilot-requests: write

checkout:
  ref: main
  fetch-depth: 0
  pull-request: false

network:
  allowed: [defaults, github, go, rust, python, local]
sandbox:
  agent: awf
runtimes:
  python:
    version: "3.12"

steps:
  - uses: actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5 # v7.1.0
    with:
      go-version-file: go.mod
      cache: false
  - uses: extractions/setup-just@53165ef7e734c5c07cb06b3c8e7b647c5aa16db3 # v4.0.0
  - name: Set up CLI Rust toolchain
    uses: actions-rust-lang/setup-rust-toolchain@a188e68d0fd2bd36ad51dccb2b07ba6e75105f30 # v2.0.1
    with:
      rust-src-dir: cli
      cache: "false"
      matcher: "false"
      build-warnings: ""
  - name: Set up helper Rust toolchain
    uses: actions-rust-lang/setup-rust-toolchain@a188e68d0fd2bd36ad51dccb2b07ba6e75105f30 # v2.0.1
    with:
      rust-src-dir: helper
      cache: "false"
      matcher: "false"
      build-warnings: ""
  - name: Install Python test dependencies
    run: python3 -m pip install --require-hashes -r providers/test-requirements.txt

tools:
  github:
    toolsets: [default]
  edit:
  bash:
    - "git"
    - "just"
    - "go"
    - "gofmt"
    - "cargo"
    - "rustup"
    - "rustc"
    - "python3"
    - "find"
    - "grep"
    - "cat"
    - "head"
    - "tail"
    - "wc"
    - "date"
    - "pwd"
    - "ls"

safe-outputs:
  create-pull-request:
    title-prefix: "[code-simplifier] "
    labels: [refactoring, code-quality, automation]
    draft: true
    expires: 2d
    base-branch: main
    fallback-as-issue: false

timeout-minutes: 30
source: githubnext/agentics/workflows/code-simplifier.md@139fa09ef17cde4135e696ff8e7af09bc5ddfa6e
source-sha: "139fa09ef17cde4135e696ff8e7af09bc5ddfa6e"
---

# Lampyr Code Simplifier

Adapt the upstream Code Simplifier to make **one small, behavior-preserving
improvement in one Lampyr subsystem**, with directly related tests. Open a draft
PR with the improvement; do not stop at a report when a tested change is ready.
Prefer explicit, readable code over fewer lines.

## Select one improvement

Read `CONTRIBUTING.md`, applicable repository instructions, nearby code and tests,
and the relevant Justfile before editing. Start from the checked-out `main`.

Before branching, run `git rev-parse HEAD`, `git rev-parse origin/main`, and
`git status --porcelain`. The commit IDs must match and the working tree must be
clean. Otherwise, use `noop`; do not switch to or fetch the PR branch.

Use GitHub and git history to inspect code changed in the last 24 hours. Focus on
Go in `cmd/` and `internal/`, Rust in `cli/` and `helper/`, and Python in
`providers/` and `scripts/`. Look for needless branching, duplication, or a
confusing local abstraction. Check existing PRs to avoid duplicating work.

Preserve public APIs, CLI output and exit codes, provider contracts, concurrency
semantics, permission checks, and Fiber isolation. Do not add features, upgrade
dependencies, edit workflows or build configuration, modify generated or vendored
code, remove tests, or make formatting-only changes.

## Make and check the change

Create a branch named `code-simplifier/<short-description>` before editing.
Keep the diff within the selected subsystem and its directly related tests.
Retain existing behavior and add a focused regression test where needed.

Use the existing recipes for the touched code; do not run the whole CI suite:

| Area | Portable checks |
| --- | --- |
| Go commands and controllers | `just lint-go` and `just test-unit` |
| Rust CLI | `just cli::test` (includes lint and packaging checks) |
| Rust helper | `just helper::test` (includes lint) |
| Azure provider | `just azure::test-unit` |
| Kind or k3d provider | `just kind::test-unit` or `just k3d::test-unit` |
| Standalone Python scripts | The existing matching test in `scripts/tests/` |

Use the repository's formatter on touched files and run relevant checks before
and after editing. Honor `go.mod`, the Rust toolchain files, and locked dependency
versions. Never weaken a test or a check to make the change pass.

Do not run Docker builds, Kind/k3d clusters, KVM or macOS HVF tests, or live Azure
operations. Do not request cloud credentials, host access, or weaker sandboxing.
Leave those checks to the existing CI workflow. PRs created with the default
`GITHUB_TOKEN` do not start CI automatically; tell a maintainer to run CI on the
new PR branch. If the change cannot be meaningfully checked here, leave it
unchanged and explain the limitation.

## Open the draft PR

When a worthwhile simplification is implemented and its relevant checks pass,
make one non-merge commit with `git commit --signoff --no-gpg-sign`, using the
configured Git identity. Verify its `Signed-off-by:` trailer matches the commit
author and that its message has no `Co-authored-by:` trailers. Do not invent a
human author or add signing keys; the publishing job signs the final commit.

Then call `create_pull_request`. Run `git branch --show-current` and pass that
exact name as the required `branch` argument.

Keep the PR description short: explain why the result is simpler, give concrete
before/after evidence, and state which checks actually ran. Disclose checks left
to normal CI; never claim they passed. Do not add a "Validation" section, a long
change list, or a manual bot-attribution footer.

Do not push directly to `main`, merge, or enable auto-merge. If there are no
recent candidates, no useful simplification, or checks fail, use `noop` to explain
why no PR was opened. Do not manufacture a change just to produce a PR.
