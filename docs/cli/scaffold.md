---
title: ly scaffold
---

# `ly scaffold`

Use `ly scaffold` to create a Workspace or a Lampyr Service from a template.
You own the generated Workspace or Service.

## Create a Workspace

```bash
build/ly scaffold workspace my-project
cd my-project
```

Lampyr creates this directory structure:

```text
my-project/
├── lampyr.workspace.yaml
├── services/
│   └── app/
├── infra/
└── k8s/
```

`app` is an editable Node.js service. `k8s/` holds copies of the shared Lampyr
platform manifests, which you own. `lampyr.workspace.yaml` sets
`ingress.services: [app]`; adding services keeps `app` as ingress until you
change that selection.

Providers own their provider-specific manifests, which Lampyr does not copy. A
Workspace can hold several Lampyr Services and several named infrastructure
installations.

## Create a service

Create a service inside the Workspace:

```bash
build/ly scaffold service hello-edge
build/ly scaffold service hello-python --runtime python
```

Lampyr creates `services/hello-edge/`:

```text
services/hello-edge/
├── handler.js
├── lampyr.yaml
├── Dockerfile
├── .gitignore
└── .lampyr-adapter/
    ├── adapter.json
    ├── server.js
    ├── types.js
    ├── types.d.ts
    ├── package.json
    ├── package-lock.json
    ├── Dockerfile.rootfs
    └── baseline/
```

You own the handler, `lampyr.yaml`, the final `Dockerfile`, and `.gitignore`.
`.lampyr-adapter/` holds editable runtime and build support, plus `baseline/`,
an unchanged copy of each generated adapter file. Commit it with the Service.

Handlers follow the [handler contract](../designs/handler-contract.md). The
handler file is `handler.js`, `handler.py`, `handler.go`, `handler.rs`, or
`Handler.cs`. Add `events:` to `lampyr.yaml` for provider delivery; direct
event calls work without it.

`.lampyr/` is temporary machine state that Git ignores; you can delete it.

`adapter.json` records the schema version, runtime, template version, guest
entrypoint, and a `sha256:` hash for each adapter file (paths are relative to
`.lampyr-adapter/`). You may edit `entrypoint` and `snapshotWarmup`; the
`pristine` object keeps the template's values for upgrades. The hashes cover
the service-name-rendered files in `baseline/`, not later edits.

Service names must be lowercase Kubernetes DNS labels of at most 43 characters,
because each Revision appends 13 characters and its CapacityGrant name is
limited to 56. `ly build` and `ly deploy` refuse longer names. Before creating
files, scaffolding checks for existing files and directories and never replaces
them.

Outside a Workspace, `hello-edge/` is created in the current directory. Placement
does not select the application model.

## Choose a runtime

Node.js is the default runtime. Select another with `--runtime python`, `go`,
`rust`, or `dotnet`, for example:

```bash
build/ly scaffold service hello-python --runtime python
```

Each template generates typed hooks, and its adapter processes the protocols.
Manifests declare `application.type: handler` and omit `command` and
`protocols`; the CLI reads the entrypoint from adapter metadata. The handler
source stays in the Service root.

Go and Rust handlers register required and optional hooks. .NET uses a required
handler interface plus optional event and WebSocket interfaces. Go, Rust, and
.NET handlers take the request body as a byte stream and return one. Use
explicit JSON, text, or byte helpers for finite bodies. The adapter keeps
repeated headers and does not buffer the body before calling the handler.

With `events:` set, `ly build` and `ly dev` require an event hook. Without it,
the Service still accepts direct CloudEvent requests, but a provider Event
Source cannot connect to it. `ly build` and `ly dev` compile or import handlers
in containers and check the packaged adapter before preparing a VM, so you do
not need the language toolchains on the host. These checks never change tracked
adapter source files.

## Create a Standalone Application

```bash
build/ly scaffold service inventory --runtime dotnet --standalone
```

`--standalone` creates a customer-owned listening process, not a different
deployment target. It supports Express (Node.js), FastAPI/Uvicorn (Python), Gin
(Go), Axum (Rust), and ASP.NET Core Minimal APIs (.NET). Each template contains
one JSON route, separate from server startup and port binding.

```yaml
application:
    type: standalone
    command: /app/Service
```

The command must listen on `0.0.0.0:$PORT`. Node.js and Python commands name
the script the runtime executes; compiled runtimes name the executable. All
generated files, including `Dockerfile.rootfs`, dependency manifests, and server
startup, are customer-owned. No `.lampyr-adapter/` is created or allowed.
`--upgrade` refuses standalone services without changing any files, and it
cannot be combined with `--standalone`.

Native runtime manifests must declare `application.type`. Forms without it,
including top-level `command` and `protocols`, are rejected, as are unknown
models, missing standalone commands, and handler commands alongside a standalone
server. HTTP, streaming, and WebSockets pass through without flags. An optional
`events:` block sets provider-managed delivery policy; Lampyr trusts the
customer's event endpoint rather than checking handler hooks. Templates do not
implement events, streaming, WebSockets, or middleware, and gRPC is deferred.

Standalone services use the ordinary lifecycle. Prebuilt OCI images and
arbitrary Kubernetes workloads are not standalone inputs.

## Upgrade an adapter explicitly

```bash
build/ly scaffold service hello-python --upgrade
```

The command resolves the service name as it does for creation: inside a
Workspace it selects `services/hello-python`; outside one, `./hello-python`. A
value containing `/` or starting with `.` is a path, such as
`build/ly scaffold service ./api --upgrade`. Build, dev, and deploy print this
path form in their upgrade hint.

The service's current runtime selects the template, so `--runtime` cannot be
combined with `--upgrade`. If the adapter came from a newer `ly` (a higher
`templateVersion`), the upgrade refuses to downgrade it; upgrade `ly` instead.
The upgrade imports no handler, starts no server, runs no Docker, and needs no
language SDK. It supports Handler Applications only; Standalone Applications
have no Runtime Adapter.

Lampyr runs a three-way libgit2 merge for each adapter file, using:

1. The tracked pristine file in `baseline/`.
2. The current editable file in the service.
3. The installed template rendered with the service name.

Clean merges install immediately and keep customer changes and file permissions,
including template-added or -deleted files. `entrypoint` and `snapshotWarmup`
merge by field: your edit is kept unless the template changed the same field,
in which case the upgrade stops before writing. To take the template's value,
set the field to it. To keep yours, set the same field under `pristine` to the
new template value, then rerun the upgrade.

Some conflicts need a manual resolution. These include a customer edit against
a template deletion (even a permissions-only edit) and different content added
at the same path. Untracked adapter files are kept unless they collide with a
template path. Lampyr never upgrades the handler, `lampyr.yaml`, the final
`Dockerfile`, or `.gitignore`.

### Review conflicts without writing

By default, the command shows a unified diff and exits with an error on
conflicts, without changing any byte in the service. Color follows the terminal
and `NO_COLOR`; override it with `--color always` or `--color never`.

### Write conflicts and resolve them

```bash
build/ly scaffold service hello-python --upgrade --write-conflicts
# The command exits with an error. Resolve the markers under .lampyr-adapter/.
# Delete a conflicted file if you want to keep the deletion.
build/ly scaffold service hello-python --upgrade
```

The first command writes diff3 markers, `pending.json`, and `pending-baseline/`
together, leaving `adapter.json` and `baseline/` unchanged. The second command
rejects unresolved markers. After you resolve them, it preserves your
resolution (including deletions), promotes the saved target to `baseline/` and
`adapter.json`, and removes the pending state.

The pending state pins the template version and file contents. If the installed
template changes first, Lampyr finalizes the pinned target and warns; run
another upgrade to use the newer template.

Cleanly merged files must still hold their merged content when you finish. If
you revert the adapter with version control, finishing stops rather than
recording the new template over the old files. To cancel, restore the adapter
files and delete `.lampyr-adapter/pending.json` and
`.lampyr-adapter/pending-baseline/`. `git restore` leaves these untracked files
behind.

Do not edit `adapter.json` while an upgrade is pending. Build, dev, deploy, and
`--upgrade` refuse until you restore or cancel it.

### Adapter warnings and errors

Build, dev, and deploy warn about modified or outdated adapters but continue.
They never rewrite adapter files, and differing hashes on editable source do not
indicate corrupt metadata. Corrupt metadata, changed pristine baselines, and
unfinished upgrades are errors for those commands. Status, logs, scale, and
delete read only `adapter.json`, the tracked files, their baselines, and any
pending upgrade state, so they work during a valid unfinished upgrade. Other
files under `.lampyr-adapter/`, such as `target/` or caches, do not affect them.
The file limits below apply to tracked files; only `--upgrade` reads the whole
directory.

Restore trusted metadata and baselines from version control before you build.
The hashes check the merge base, not authenticity, so changing both the metadata
and the baseline can hide damage.

### Upgrade file and system limits

The upgrade requires Linux, `/proc`, and a filesystem with atomic directory
exchange (`renameat2(RENAME_EXCHANGE)`). Lampyr stages and checks the adapter in
a temporary directory beside the service, syncs it, then swaps it in atomically.
It never updates metadata through per-file writes. Stop editors and build tools
that write to the adapter during an upgrade. Lampyr locks cooperating upgrades
and aborts or rolls back on unexpected changes; if rollback fails, the error
names the saved recovery directory.

Adapter entries must be real files or directories with relative UTF-8 paths.
Remove local build output from `.lampyr-adapter/` first. Paths cannot contain
traversal, backslashes, control characters, or reserved names. Symlinks and
special files are rejected, and each regular file must have one link.

| Item | Limit |
|---|---:|
| Metadata file | 256 KiB |
| Individual file | 4 MiB |
| Complete adapter tree | 64 MiB |
| Adapter entries | 2048 |
| Path length | 240 bytes |
| Path depth | 16 components |

Binary files merge when one side is unchanged. If both sides change one, the
upgrade exits without writing; reconcile it manually. File and directory
collisions are errors and are never overwritten.

## Canonical templates

Canonical templates live in `templates/services/<runtime>/`. Each
`manifest.json` marks `project/` files as user-owned, `adapter/` files as
adapter-owned, and `.lampyr/` as machine state. `standalone/manifest.json` marks
every `standalone/project/` file as user-owned. Files in `docs/examples` are
generated from templates, not template inputs; the build checks that they match.

Build by path:

```bash
build/ly build services/hello-edge
```

See [Lampyr Service architecture](../lampyr-service.md) for the request path and
runtime architecture.
