---
name: Documentation Unbloat
description: Makes one existing document clearer, more useful, and accurate for its reader
on:
  schedule: daily
  # Command trigger for /unbloat in PR comments
  slash_command:
    name: unbloat
    events: [pull_request_comment]

  # Manual trigger for testing
  workflow_dispatch:
  permissions:
    pull-requests: read
  steps:
    - id: check
      env:
        GH_TOKEN: ${{ github.token }}
      run: |
        MAX_OPEN_PRS=8
        if [[ "$GITHUB_EVENT_NAME" != "schedule" ]]; then exit 0; fi
        COUNT=$(gh pr list --repo ${{ github.repository }} --state open --search 'in:title "[docs]"' --json number --jq 'length')
        [[ "$COUNT" -lt "$MAX_OPEN_PRS" ]]
      # exits 0 if not scheduled or <MAX_OPEN_PRS open PRs, 1 if ≥MAX_OPEN_PRS

if: needs.pre_activation.outputs.check_result == 'success'
engine: copilot

# Minimal permissions - safe-outputs handles write operations
permissions:
  contents: read
  pull-requests: read
  issues: read
  copilot-requests: write

# Network access for documentation research
network:
  allowed:
    - defaults
    - github

# Sandbox configuration
sandbox:
  agent: awf

# Tools configuration
tools:
  cache-memory: true
  github:
    toolsets: [default]
  edit:
  bash:
    - "find * -name"
    - "wc -l *"
    - "grep -n *"
    - "git"
    - "cat *"
    - "head *"
    - "tail *"
    - "cd *"
    - "echo *"
    - "mkdir *"
    - "cp *"
    - "mv *"
    - "awk *"

# Safe outputs configuration
safe-outputs:
  create-pull-request:
    expires: 2d
    title-prefix: "[docs] "
    labels: [documentation, automation]
    draft: true
    protected-files: fallback-to-issue
  add-comment:
    max: 1
  messages:
    footer: "> Reviewed by [{workflow_name}]({run_url})"
    run-started: "Reviewing documentation for clarity and accuracy. [{workflow_name}]({run_url})"
    run-success: "Documentation review completed. [{workflow_name}]({run_url})"
    run-failure: "Documentation review {status}. [{workflow_name}]({run_url})"

# Timeout
timeout-minutes: 30
source: githubnext/agentics/workflows/unbloat-docs.md@139fa09ef17cde4135e696ff8e7af09bc5ddfa6e
source-sha: "139fa09ef17cde4135e696ff8e7af09bc5ddfa6e"
---

# Documentation Unbloat Workflow

Improve one existing document so a human can understand it and complete its task.
Check accuracy as well as clarity. Shorter is useful only when the document
becomes better.

## Context

- **Repository**: ${{ github.repository }}
- **Triggered by**: ${{ github.actor }}

## Your Task

Find a concrete reader problem and make a targeted improvement. Leave good
passages alone. There is no reduction quota, and adding a necessary explanation
can be an improvement. If there is no worthwhile improvement, use `noop`.

### 1. Check Cache Memory for Previous Cleanups

First, check the cache folder for notes about previous cleanups:
````bash
find /tmp/gh-aw/cache-memory/ -maxdepth 1 -ls
cat /tmp/gh-aw/cache-memory/cleaned-files.txt 2>/dev/null || echo "No previous cleanups found"
````

This will help you avoid re-cleaning files that were recently processed.

Slash-command runs cannot save this cache. Also use GitHub to check recent pull requests from this workflow (labels `documentation` and `automation`) and their changed files; avoid files in open PRs or recently merged cleanups.

### 2. Find Documentation Files

Never scan, select, or edit files under `docs/designs/` or `docs/adr/`,
including all subdirectories. Design documents and decision records are outside
this workflow's scope. This applies to scheduled, manual, and `/unbloat` runs;
PR changes, cache entries, and slash-command requests do not override it.

List tracked Markdown candidates with the excluded paths removed:
````bash
git ls-files -- '*.md' ':(exclude)docs/designs/**' ':(exclude)docs/adr/**'
````

Consider only eligible Markdown documentation from that list. Common locations include:
- `docs/` directory
- `README.md` files
- `.md` files in project root
- Any documentation subdirectories

**IMPORTANT**: Exclude these types of files:
- Auto-generated files (e.g., API references generated from code)
- Changelog files
- License files
- Code of conduct files
- **Files with `disable-agentic-editing: true` in frontmatter** - These files are protected from automated editing

Look for a concrete reader problem: an unclear purpose, a hard-to-follow
procedure, a stale command, or duplicated explanations.

{{#if ${{ github.event.issue.number }}}}
**Pull Request Context**: Since this workflow is running in the context of PR #${{ github.event.issue.number }}, prioritize reviewing the documentation files that were modified in this pull request. Use the GitHub API to get the list of changed files and focus on markdown files.
{{/if}}

### 3. Select ONE File to Improve

**IMPORTANT**: Work on only **ONE file at a time** to keep changes small and reviewable.

**NEVER select these types of files**:
- Files under `docs/designs/` or `docs/adr/`, even if modified in the triggering PR
- Auto-generated documentation
- Changelog or release notes
- License or legal files
- **Files with `disable-agentic-editing: true` in frontmatter** - These files are explicitly protected from automated editing

Before selecting a file, check its frontmatter to ensure it doesn't have `disable-agentic-editing: true`:
````bash
# Check if a file has disable-agentic-editing set to true
awk '
  NR == 1 { if ($0 !~ /^---[[:space:]]*$/) exit; next }
  /^(---|\.\.\.)[[:space:]]*$/ { exit }
  /^disable-agentic-editing:[[:space:]]*true([[:space:]]|$)/ { print }
' <filename>
# If this returns a match, SKIP this file - it's protected
````

Choose one eligible file with a reader problem you can substantiate. Prefer a
useful improvement over a large reduction in text; file size and bullet count
are not measures of documentation quality. Avoid recently cleaned files and
files already covered by an open cleanup PR.

### 4. Analyze the File

**First, verify the file is editable**: check its path before reading it.
Skip anything under `docs/designs/` or `docs/adr/`; then check the frontmatter:
````bash
# Check frontmatter for disable-agentic-editing flag
awk '
  NR == 1 { if ($0 !~ /^---[[:space:]]*$/) exit; next }
  /^(---|\.\.\.)[[:space:]]*$/ { exit }
  /^disable-agentic-editing:[[:space:]]*true([[:space:]]|$)/ { print }
' <filename>
````

If this command returns a match, **STOP** - the file is protected. Select a different file.

If no eligible documentation remains, use `noop` without making changes.

Once you've confirmed the file is editable, identify the intended reader, what
they need to accomplish, and what currently makes that difficult. Cross-check
claims and command syntax against the implementation and existing tests rather
than trusting existing prose. Reading an example or test is not evidence that
you executed it.

### 5. Improve the Document

Make two passes: organize the document, then edit each sentence. Adding headings
or moving dense paragraphs is not enough.

- **Lead with purpose.** Explain what this helps the reader do and why it matters.
  Remove development history, repeated introductions, and implementation details
  the reader does not need.
- **Give a complete path.** Show necessary prerequisites, commands in order, and
  how to recognize success. Prefer real repository commands and small, complete
  examples. Do not hide required steps to make an example shorter.
- **Separate optional detail.** Keep alternatives and implementation details out
  of the main procedure. Reuse existing sections rather than adding headings
  everywhere. Do not move essential warnings away from the actions they affect.
- **Make procedures scannable.** Use numbered steps and put procedural commands,
  including cleanup, in code blocks instead of paragraphs. Use tables for
  comparisons and small Mermaid diagrams when they explain a flow better than prose.
  Do not convert lists into prose merely to reduce bullets.
- **Edit sentences.** Use direct language. Split sentences that combine
  instructions, qualifications, and alternatives without dropping conditions
  or changing the order of operations.
- **Cut narration and duplication.** Do not explain every command's obvious
  purpose. Link to an existing authoritative explanation instead of repeating
  it, but do not replace required procedural steps with a trail of links.
- **Explain tests, not their machinery.** Test documentation should say what is
  tested, how to run it, and how to interpret the result, not inventory every
  fixture and assertion.

### 6. Check the Result as a Reader

Read the result as someone following the instructions. Is each action clear?
Keep what helps the reader choose, act, verify, or recover. Preserve necessary
setup, commands, conditions, persistent side effects, warnings, and recovery
steps, along with frontmatter metadata and precise terminology. Do not retain
every fact, explanation, or link merely because it is accurate.

Recheck rewritten commands and claims against the implementation. Correct
verified errors and replace examples or links proven stale. Do not invent
behavior or present unchecked commands as tested.

### 7. Create a Branch for Your Changes

Before making changes, create a new branch with a descriptive name:
````bash
git checkout -b docs/unbloat-<filename-without-extension>
````

For example, if you're cleaning `validation-timing.md`, create branch `docs/unbloat-validation-timing`.

**IMPORTANT**: Remember this exact branch name - you'll need it when creating the pull request!

### 8. Update Cache Memory

After improving the file, update the cache memory to track the cleanup:
````bash
echo "$(date -u +%Y-%m-%d) - Cleaned: <filename>" >> /tmp/gh-aw/cache-memory/cleaned-files.txt
````

This helps future runs avoid re-cleaning the same files.

### 9. Create Pull Request

After improving ONE file:
1. Verify your changes preserve all essential information
2. Update cache memory with the cleaned file
3. Create a pull request with your improvements
   - **IMPORTANT**: Run `git branch --show-current` and pass its output as the required `branch` parameter to the create_pull_request tool. Use the exact branch name you created earlier (NOT "main").
4. Briefly describe the reader problem fixed and why the document is now easier
   to use. Name the file and mention only checks actually performed. Do not use
   word-count reductions as evidence of improvement.

## Success Criteria

A successful change makes exactly **ONE** existing document clearer, more useful,
and accurate for its intended reader while preserving essential information and
the protections above. It may make the document longer. Verify links and
formatting where possible, and open a small, reviewable PR explaining the reader
problem fixed.

If no eligible document needs a worthwhile change, use `noop` without editing
files or opening a PR. Finding no useful improvement is a successful result.
