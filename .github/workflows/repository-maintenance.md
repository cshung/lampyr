---
name: Repository Maintenance
description: Proposes one verified Lampyr housekeeping improvement, or no change
on:
  schedule: daily
  workflow_dispatch:
  skip-if-match: 'is:pr is:open label:repository-maintenance'

engine: copilot
permissions:
  contents: read
  pull-requests: read
  issues: read
  copilot-requests: write

imports:
  - shared/lampyr-tools.md

safe-outputs:
  create-pull-request:
    title-prefix: "[repository-maintenance] "
    labels: [repository-maintenance, automation]
    draft: true
    max: 1
    base-branch: main
    fallback-as-issue: false

timeout-minutes: 30
source: githubnext/agentics/workflows/repo-assist.md@139fa09ef17cde4135e696ff8e7af09bc5ddfa6e
source-sha: "139fa09ef17cde4135e696ff8e7af09bc5ddfa6e"
---

# Lampyr Repository Maintenance

Find at most one small, worthwhile housekeeping improvement. A run with no
change is successful: use `noop` when the repository needs no useful fix, the
evidence is weak, or a proposed change cannot be checked. Never invent work,
open a generic status issue, or change files just to meet a quota.

Read `CONTRIBUTING.md`, applicable instructions, and the relevant Justfile.
Verify `git rev-parse HEAD` equals `git rev-parse origin/main` and
`git status --porcelain` is empty before branching. Otherwise use `noop`.

Look for stale first-party script/config references, inconsistent developer
tooling, or a small reproducibility or packaging maintenance defect in
`scripts/`, the Justfiles, or first-party configuration. Trace actual consumers
before declaring something unused. Check existing issues and recent PRs,
including closed proposals, to avoid duplicate or repeatedly rejected work.

Do not refactor application code, rewrite prose, upgrade dependencies, edit
`.github/`, release policy, generated/vendor files, or change runtime/security
contracts. Leave those tasks to the other workflows or a maintainer. Do not
triage, close, label, or answer other people's issues or PRs.

Create `repository-maintenance/<short-description>` from `main`. Make one
focused fix with meaningful automated regression tests. Run the existing
focused checks before and after the change; use the relevant Justfile recipes
and repository formatters, not the full CI suite. Never weaken a test.
If the fix cannot be demonstrated with a useful test, use `noop`.

Go checks are `just lint-go` and `just test-unit`; Rust checks are
`just cli::test` or `just helper::test`. Provider checks are
`just azure::test-unit`, `just kind::test-unit`, or `just k3d::test-unit`.
For scripts, run their matching tests under `scripts/tests/`.
Do not run Docker builds, clusters, KVM/HVF tests, or live Azure operations.
Do not request cloud credentials, host access, or weaker sandboxing.

Before calling `create_pull_request`, make one non-merge commit with
`git commit --signoff --no-gpg-sign`, using the configured identity. Verify
`Signed-off-by:` matches the author and there are no `Co-authored-by:` trailers.
The publishing job signs the final commit; do not add signing keys.
Pass the exact output of `git branch --show-current` as `branch`.

Keep the PR description short: why the fix is needed, concrete before/after
evidence, and checks actually run. Do not add a "Validation" section or manual
bot-attribution footer. Explain that `GITHUB_TOKEN` PRs do not start CI:
a maintainer must dispatch the existing CI workflow on the PR branch.
Never push directly to `main`, merge, or enable auto-merge.
