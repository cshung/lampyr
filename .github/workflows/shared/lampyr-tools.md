---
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
---
