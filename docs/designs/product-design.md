---
title: Product design
description: Product and architecture decisions for Lampyr, as recorded in September 2026.
---

# Product Design: Lightweight Lampyr Services on Hyperlight

## Status

Design record, September 2026.

This document records the product and architecture decisions made while
turning the prototype in this repository into an open-source project. The
implementation has since moved on in places: a standalone `fiber-router`
replaced the custom Knative activator, and each CapacityGrant has its own
Fiberd home Pod rather than a shared node agent. The
[Lampyr Service overview](../lampyr-service.md) describes current behavior.
`docs/designs/project-plan.md` remains the broader exploratory plan.

## Product definition

Build a focused Lampyr Services platform that gives developers a serverless-like
experience on small, disposable Kubernetes clusters.

The platform runs ordinary applications in hardware-isolated Hyperlight
microVMs built on Unikraft runtimes and target-specific snapshots. Kubernetes
admits, places, and accounts for blocks of capacity, while short-lived microVMs
are created locally without a new Pod per request. A small CLI hides Kubernetes,
snapshot, and runtime details, supports familiar programming models rather than
a proprietary function API, and keeps escape hatches for custom OCI artifacts
and runtimes.

Hyperlight, Unikraft, Knative, fiberd, OCI images, and snapshots are
implementation components, not the developer-facing product model. The core is
independent of Knative, which is the first adapter.

## Beachhead scenario

The initial scenario is **small edge HTTP services**.

Typical user:

> A team has a small API or event handler that should run close to users. They
> want low idle cost, fast activation, familiar languages, straightforward
> operations, and no dependence on a proprietary functions programming model.

The initial platform must also establish the protocol foundations needed for:

- Short HTTP request-response.
- Streaming HTTP responses.
- WebSocket connections.
- Asynchronous event handlers.

All four protocol classes are v1 requirements.

## Product principles

### Keep the common path small

The intended workflow is:

```text
initialize
develop locally
deploy
observe
scale
```

Developers should not need to understand CPIO archives, snapshot layouts,
Knative activator internals, containerd configuration, or Grant placement.

### Use familiar application models

The normal HTTP contract (a server listening on `PORT`) is the portability
baseline. Optional language-specific function-handler adapters are convenience
layers, not the only supported model.

### Make policy immutable before activation

Request-time data may choose an admitted Service or session, but may not change
the image or snapshot, command, runtime, mounts, identity, privileges, network
policy, or resource shape. Executable configuration is fixed in an immutable
Revision before a Grant becomes ready.

### Scale execution to zero

When idle, active Hyperlight microVMs and function processes reach zero, and
function-specific Revision Pods are not required. Shared infrastructure may
remain: regional routing, Knative activators, the Grant directory, node runtime
agents, minimum ready Grant placements, and cached or memory-mapped snapshots.
This is function-instance scale-to-zero, not complete infrastructure
scale-to-zero.

### Keep services stateless

Services are stateless. Each Fiber serves one request or connection.

### Optimize the dominant layer

The measured prototype reduced the Hyperlight workload path enough that
Kubernetes Pod activation became the dominant cost. The design therefore moves
activation to an already-admitted node-local runtime instead of continuing to
optimize small restore phases while retaining per-request Pod creation.

## Developer-facing experience

## CLI

The CLI is the primary public interface.

Proposed command shape:

```text
ly scaffold service
ly dev
ly build
ly push
edge snapshot
ly deploy
ly status
ly logs
ly scale
ly delete
```

The CLI manages generated Kubernetes resources but does not require developers
to edit them.

## Project manifest

A small manifest is the source of truth.

Example:

```yaml
name: thumbnail-api
runtime: nodejs
command: node server.js

protocols:
  http: true
  streaming: true
  websocket: false
  events: false

resources:
  memory: 256Mi
  cpu: 250m
  maxConcurrency: 1

routes:
  - host: thumbnails.example.com

network:
  outbound:
    - storage.example.com:443

scaling:
  regionalWarmFloor: 1
  maxFibers: 100
```

The manifest defines product intent. The CLI translates it into:

- Service.
- Revision.
- Artifact build.
- Policy.
- Regional Grant.
- Route.
- Observability configuration.

## Escape hatches

The platform provides three levels:

```text
Supported template
  -> custom build and handler hooks
  -> custom OCI rootfs, snapshot, and entrypoint
```

Users may drop down without abandoning the platform's admission, routing,
identity, and capacity model.

## Runtime and language support

All runtimes supported by Hyperlight-Unikraft may ship in v1. Current template
support tiers and protocol coverage are defined in the
[runtime compatibility matrix](../runtime-compatibility.md).

Each runtime template publishes its support tier, supported local development
operating systems, production worker requirements, conformance status, protocol
support, recommended memory, known limitations, and upgrade compatibility.
Support tier does not imply support for every protocol.

The initial runtime catalog covers JavaScript and Node.js, Python, Go, and Rust,
plus other Hyperlight-Unikraft runtimes as their templates become available.

## Protocol contract

## HTTP

- One active HTTP request per fiber.
- Default timeout: Knative's default of 300 seconds (`timeoutSeconds`).
- Operators may lower the timeout.
- A platform hard maximum prevents unbounded fibers.
- Synchronous failures return to the caller; the platform does not silently
  replay a request after response bytes may have been sent.

## Streaming

- One streaming response per fiber.
- The fiber remains active until the stream closes, the client disconnects, or
  the duration cap expires.
- Default maximum duration: one hour.
- Backpressure must propagate from the client through the proxy to the guest.

## WebSockets

- One WebSocket connection per fiber.
- The fiber remains active for the connection lifetime.
- Default maximum duration: one hour.
- Ping, close, cancellation, and abnormal disconnect semantics must be tested.

## Events

- At-least-once delivery.
- The source is acknowledged only after handler success.
- Retry behavior is configurable per Service.
- Retry policy includes bounded exponential backoff and a terminal dead-letter
  destination.
- Exactly-once execution is not a v1 goal.

## Cancellation

On client disconnect or cancellation, the platform propagates cancellation to
the fiber, allows a short bounded drain, terminates the fiber if it has not
exited, and releases its port, cgroup, identity, and ledger entry.

## Overload

The platform fails fast when no capacity is available. It does not create an
unbounded activation queue, returns a clear overload response (with retry
guidance when useful), and does not fall back to per-instance Pod activation in v1.

## Domain model

## Project

A developer-owned source project and manifest: name, runtime template, build and
local development configuration, and target environments.

## Service

A stable logical application endpoint: identity, routes, traffic policy, protocol
contract, scaling policy, and tenant.

## Revision

An immutable executable version of a Service: OCI rootfs digest, snapshot digests
per target compatibility class, command and environment schema, runtime version,
resource shape, network and filesystem policy, identity policy, and protocol
settings. Runtime and snapshot upgrades always create a new Revision, which can
be canaried and rolled back.

## Policy

The admitted security and resource boundary for a Revision: tenant, service
identity policy, CPU, memory, PID, and fiber ceilings, network allowlists,
filesystem capabilities, mounts, duration limits, and audit class.

## Grant

A pre-approved regional block of capacity for one immutable Revision and one
tenant. It records the Revision and Policy references, regional capacity ceiling,
per-placement capacity, maximum fibers, minimum ready placements, expiry, lease
policy, and artifact references. A request may consume capacity from a Grant but
cannot reshape it.

## Grant placement

A regional Grant has one or more node placements. Each placement runs on one
selected node, has a node-local runtime agent, holds a verified snapshot,
advertises current capacity and health, and enforces a local fiber ceiling. The
Grant spans placements, but each placement remains a concrete failure and
resource boundary. For active Services, the platform keeps at least one ready
placement per failure zone.

## Fiber

A Fiber is one Hyperlight microVM incarnation created from a Revision snapshot,
identified by its Fiber ID, Grant, placement, Revision, fence, endpoint, lease
expiry, cgroup, identity, start time, and protocol class. A Fiber is not a
Kubernetes Pod.

## Fence

A fence uniquely identifies an incarnation as `grant / agent epoch / sequence`.
Credentials, endpoints, leases, and audit records are scoped to the exact fence,
and an agent epoch change invalidates earlier incarnations.

## Route

A platform-managed DNS and TLS endpoint mapped to a Service. Developers see a
platform domain; Knative, Kourier, Gateway API, or another implementation may
provide the routing underneath.

## Artifact

An immutable, content-addressed object: rootfs OCI image, Hyperlight snapshot,
runtime and compatibility metadata, and builder provenance.

## Control-plane architecture

The control plane is hybrid.

- **Cluster-local state** (Kubernetes CRDs and controllers) covers Service
  bindings, Revision deployment state, Grant placements, node runtime
  capabilities, local readiness, and cluster routes. The CLI hides these
  resources.
- **External multi-region state** covers tenant and project identity, global
  Service and Revision records, regional Grant intent, the artifact catalog,
  multi-region routing policy, billing and usage aggregation, and cross-region
  health.

## Grant directory

The activator uses a directory of ready Grant placements. Each entry records the
region, zone, node, endpoint, Revision, available fiber capacity, observed clone
latency, health, pressure, and lease expiry. Selection considers Revision match,
tenant and policy match, region and data policy, health, free capacity,
activation latency, and node pressure.

## Multi-region routing

The platform-managed domain chooses among regions that satisfy residency and
policy requirements, have ready Grant capacity, and are healthy. Selection then
optimizes for latency. If a selected regional placement fails, the activator
retries once on another ready placement, then fails fast.

## Data-plane architecture

## Request path

```mermaid
accTitle: Lampyr data-plane request path
accDescr: A client request follows the platform route to the shared activator, Grant directory, node runtime agent, verified snapshot, and Hyperlight microVM before returning to the client.
flowchart LR
    Client --> Edge[Platform route]
    Edge --> Activator[Shared activator]
    Activator --> Directory[Grant directory]
    Directory --> Agent[Node runtime agent]
    Agent --> Snapshot[Verified snapshot]
    Snapshot --> Fiber[Hyperlight microVM]
    Activator --> Fiber
    Fiber --> Activator
    Activator --> Client
```

## Activation sequence

1. Route resolves the Service and immutable Revision.
2. Activator queries its cached Grant directory and selects a healthy placement
   with capacity.
3. Node agent verifies the Grant, deadline, and capacity, reserves a fiber slot,
   and creates a child cgroup.
4. Node agent creates a Hyperlight microVM from the loaded snapshot, applies
   environment, identity, network, and filesystem policy, and binds a local endpoint.
5. Node agent returns the Fiber ID, fence, endpoint, and lease.
6. Activator proxies the request or connection. On completion, the agent
   releases the fiber and all associated resources.

## Snapshot model

Snapshots are target-specific. A compatibility class covers host architecture,
hypervisor backend, required CPU features, Hyperlight host ABI, Unikraft kernel
ABI, runtime and driver versions, and memory layout.

The same source, rootfs, command, and manifest are used everywhere, but CI
produces a content-addressed snapshot for each supported target class. Local
development uses native Hyperlight on Linux, macOS, or Windows with the snapshot
built for that local class. Production requires workers compatible with the
configured runtime backend and a snapshot built for that target's class.
Bit-identical artifacts are required within a compatibility class, not across
incompatible hypervisor backends.

## Artifact pipeline

Production snapshots are built in dedicated CI builders.

```mermaid
accTitle: Lampyr artifact pipeline
accDescr: Source is assembled into a root filesystem, warmed, captured as a snapshot, tested, recorded with provenance metadata, and published as OCI artifacts.
flowchart LR
    Source --> Rootfs[Build rootfs]
    Rootfs --> Warm[Boot and warm runtime]
    Warm --> Snapshot[Capture snapshot]
    Snapshot --> Test[Conformance and stress tests]
    Test --> Metadata[Record digests and provenance]
    Metadata --> Registry[Publish OCI artifacts]
```

Required metadata: source commit, builder identity, rootfs and snapshot digests,
runtime versions, compatibility class, test results, and builder provenance.
Nodes verify metadata and artifact digests before loading an artifact.

In the current implementation, each `fiberd` placement pulls immutable OCI
artifacts by digest into a pod-scoped `emptyDir`. The cache survives container
restarts within that Pod, but Pod replacement intentionally causes a verified
repull from the registry. This keeps correctness independent of host paths,
staging Pods, persistent volumes, and a second cache lifecycle.

A future optimization may let `fiberd` consume containerd's existing content
store and snapshot lifecycle, reusing already-downloaded OCI content and
containerd's garbage collection instead of a separate durable cache owned by
Lampyr.

## Node runtime

The target runtime is a resident process, not a new `hluk` CLI process per
request.

Fiber v2 provides the `CapacityGrant` protocol and typed miss responses, Grant
admission, leases, fences, ledger persistence, audit spooling, host endpoint
allocation, child cgroups, pressure handling, revocation, restart
reconciliation, and a backend interface for multiple execution mechanisms.

Lampyr's focused `hluk` backend implements that interface for prepared
Hyperlight-Unikraft snapshots. It starts one `hluk snapshot run` process per
Fiber; moving to an in-process reusable Hyperlight sandbox remains future work.
Readiness requires a TCP handshake and a listening socket owned by that guest
process before the clone deadline. A canceled clone kills and reaps its process
rather than publishing a ready Fiber.

## Capacity and autoscaling

## Warm floor

For an active Service, maintain at least one ready Grant placement in each
selected failure zone. A ready placement has an available runtime agent, a
verified and loaded snapshot, reserved capacity, and an active routing
registration. No function Fiber must remain active.

## Scale-out and scale-in

Scale Grant placements using request rate, activation latency, active fibers,
available fiber slots, CPU and memory pressure, snapshot working-set pressure,
and failure or rejection rate.

Scale in only when the placement has no active fibers, minimum zonal capacity
remains, artifacts can be reloaded within the service objective, and leases and
routing entries are drained.

## Accounting

Capacity is reserved and charged at the Grant level. Per-fiber usage is metered
for tenant allocation, cost reporting, pressure decisions, capacity planning,
and abuse detection. Tracked integrals include CPU time, memory-time, fiber
duration, requests and bytes, snapshot page faults, and activation count.

## Security model

## Tenant boundary

A Grant belongs to exactly one tenant and one immutable Revision. Cross-tenant
shared Grants are not allowed in v1.

## KVM access

Production uses Kubernetes DRA or a device plugin to provide KVM access to the
node runtime without a broadly privileged Pod.

## Resource isolation

Each Fiber receives a child cgroup with `memory.max`, CPU controls, `pids.max`,
and `memory.oom.group`. The Grant cgroup remains the aggregate hard ceiling.

## Network isolation

Network policy is layered: Kubernetes policy restricts the Grant placement,
Hyperlight per-fiber allowlists restrict outbound destinations, and the node
runtime allocates only approved listen ports.

## Filesystem isolation

Snapshots contain immutable guest data only. Host mounts are pre-admitted in the
Revision policy, Hyperlight filesystem capabilities are explicitly allowlisted,
and no Fiber may select an arbitrary host path at activation time.

## Identity

Snapshots contain no tokens, secrets, certificates, or inherited credentials.
After clone, the agent mints a short-lived per-fiber identity derived from the
Grant and bound to the exact fence and lease. Credential lifetime cannot exceed
the Fiber lease, and a restart epoch invalidates earlier credentials.

## Audit

Audit has two classes. Best-effort records append locally, acknowledge
activation, and ship asynchronously. Compliance records persist remotely before
activation is acknowledged. Each record includes tenant, Service and Revision,
Grant and placement, Fiber and fence, operation, result, resource usage, and
timestamps.

## Failure model

## Node or placement failure

The activator retries once against another ready placement. If no capacity is
available, the request fails fast. There is no automatic normal-Pod fallback in v1.

## Node-agent restart

On startup, the agent increments its epoch, loads the last local ledger snapshot,
lists runtime reality, matches live fibers to valid Grants and leases, adopts
valid fibers, reaps orphans and stale identities, and then publishes readiness.
Runtime reality wins over stale ledger data.

## External control-plane outage

Existing authenticated Grants keep operating. No new regional capacity may be
supplied, but existing placements may create fibers within current ceilings.
Leases and expiries remain enforced, audit is spooled locally within its
configured durability class, and requests fail fast once capacity is exhausted.

## Observability

## Required metrics

- **Activation:** request to Fiber endpoint, snapshot load, VM restore,
  application readiness, directory lookup, and agent admission.
- **Capacity:** ready placements, available fiber slots, active fibers,
  rejections, and pressure.
- **Reliability:** activation failures, leaked fibers, orphan cleanup, agent
  restart recovery, and route and directory staleness.
- **Economics:** idle memory per Grant placement, incremental memory per Fiber,
  CPU per activation, cost per million requests, and snapshot storage and transfer.

## Tracing

A trace spans edge route, activator, Grant selection, node admission, snapshot
clone, application, and release. Trace context must be injected after clone,
not baked into snapshots.

## Reliability and performance gates

## Performance

For cached production-compatible artifacts, p95 request-to-first-byte activation
must be below 250ms. Publish p50, p90, p95, and p99, measured under single-request
and activation-storm load. Report control-plane, agent, restore, and application
phases separately.

## Reliability

v1 must pass the 10,000-request stress test with no lost requests and no leaked
Fibers, plus agent restart reconciliation, node failure with alternate-placement
retry, network and filesystem policy tests, streaming and WebSocket disconnect
tests, and event retry and dead-letter tests.

Routine CI and publication use smoke gates instead: 100 sequential requests for
cached latency and 300 requests at concurrency 4 for reliability, with no lost
requests. Disruption checks cover agent restart, placement failure and recovery,
invalid-grant rejection, and serving during a Knative control-plane outage. CI
allows 15 seconds for placement to return HTTP 503. The dedicated
`just release-reliability-gate` (10,000-request stress workload) and
`just release-disruption-gate` (5-second placement deadline) runs are not
required for publication.

## Economics

Compare against normal Knative scale-to-zero and a representative managed-functions
baseline. Required evidence: idle cost, activation CPU, memory density, cost per
million requests, artifact storage and transfer, and the crossover point between
ready Grant capacity and full scale-to-zero.

## Delivery plan

- **Milestone 0 (prototype, completed):** Hyperlight-Unikraft Node.js service,
  Knative scale-to-zero, snapshot creation and restore, the hostsock reliability
  fix, the fiberd gateway, the fiberd-aware custom Knative activator, and measured
  direct and node-local activation.
- **Milestone 1 (initial release):** CLI, project manifest, native local
  development, one supported Kubernetes production environment, platform-managed
  domain and TLS, regional Grant and placement CRDs, the node runtime agent, all
  available Hyperlight-Unikraft runtime templates with published tiers, HTTP,
  streaming, WebSocket, and event contracts, and content-addressed target-specific
  snapshots.
  - Exit criteria: clean deployment from an empty supported environment, no manual
    node patching, immutable and reproducible artifacts, p95 activation below
    250ms, a CI smoke gate of 300 requests at concurrency 4 without loss, and a
    dedicated stress target of 10,000 requests without loss.
- **Milestone 2 (alpha):** resident in-process Hyperlight runtime, snapshot loaded
  once per placement, child cgroups, per-fiber identity and fencing, policy
  enforcement, artifact cache and reaper, zonal Grant placement and demand
  scaling, failure recovery, and a cost and density dashboard.
- **Milestone 3 (multi-region preview):** external multi-region control plane,
  regional Grant directory, latency and health routing, residency-aware placement,
  regional artifact distribution, immutable cluster replacement, and cross-region
  failure testing.

## Source and dependency strategy

The project is open source: runtime, control plane, CLI, templates, conformance
and stress tests, and the reference deployment. Dependencies are pinned Go and npm
modules and checksum-verified runtime release assets. Runtime releases declare
their source revision and checksums, dependency updates run conformance and
performance gates, upstream-equivalent fixes are preferred, and long-lived
divergence is tracked explicitly.

## v1 non-goals

Stateful databases, general-purpose Kubernetes replacement, arbitrary privileged
workloads, GPU workloads, cross-tenant shared Grants, unlimited long-running
services, exactly-once event processing, and Windows production workers.

