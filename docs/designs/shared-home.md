---
title: Shared Home
description: One fiberd Home that serves several Revisions, what separates them, and how to size it.
---

# Shared Home

By default every Revision has a Home, and so a Pod, of its own. A shared Home
is one Pod, run by the cluster's operator, that serves several Revisions, so a
cluster's Revisions are not limited by its Pods. It is off by default, and
takes Revisions that need no outbound network.

It does not make a compromised Home harmless. The Home and the helpers are
trusted, and what is kept apart is the guests of different Revisions.

Each Revision keeps its own:

- **Network.** Its helper, and so its guests, run in a network namespace that
  no other Revision's share.
- **Key.** In `HANDOFF` mode fiberd derives a grant's server key from the
  grant's UID, which on a shared Home is the CapacityGrant's. So each Revision
  has its own certificate, and keeps it when the Home's Pod is replaced. The
  master key is a Secret in the Home's namespace, which no tenant can read.
- **Files.** Landlock, and AppArmor where the node has it, keep a helper to its
  own grant's directories.

## How it works

`k8s/fiber-home.yaml` deploys one fiberd, `lampyr-home`, in a namespace of its
own, also `lampyr-home`. With `homeMode: shared` in `kube-system/lampyr-install`, each new Revision's
CapacityGrant names it in `spec.home` in place of a grant Pod:

```mermaid
flowchart LR
  SC[Serving controller] -->|CapacityGrant with spec.home| FC[fiberd-k8s-controller]
  FC -->|one signed grant per Revision| S[(Grants Secret)]
  S -->|watched by name| M[mirror-grants, a sidecar in the Home's Pod]
  M -->|a file per grant, in memory| F[fiberd in the shared Home]
  F --> A[Helper of Revision A, own network namespace]
  F --> B[Helper of Revision B, own network namespace]
  R[fiber-router] -->|which Pods hold this grant?| FC
  R -->|clone| F
  F -->|Watch: the grants it holds warm| R
  R -->|is this grant warm?| SC
  R -->|is this grant warm?| M
```

- **Grants.** The controller signs each CapacityGrant's grant with the
  CapacityGrant's UID and the Home's fixed node ID, and writes it into the
  grants Secret. fiberd admits every grant it finds in its grants directory.
  It pulls each grant's template by digest into a cache keyed by digest, opens
  the sealed snapshot into a directory of that warm's own, and starts a helper,
  cgroup and run directory per grant.
- **Delivery.** The Secret is not mounted: the kubelet takes up to two minutes
  to refresh a Secret volume. The Pod's `mirror-grants` sidecar, which is the
  `fiber-router` binary, watches that one Secret and writes each grant to the
  grants directory, a volume in memory, where fiberd looks every 2 seconds.
  Each write is one rename, so fiberd never reads part of a grant. A grant
  gone from the Secret is removed; if the Secret itself is gone, or the API
  server does not answer, the files stay. The sidecar's Role allows it `get`
  and `watch` on that Secret by name and nothing else.
- **Retry.** fiberd tries a delivered grant once. If the issuer or the
  registry does not answer then, it does not try again by itself. So the
  sidecar delivers a grant that is not warm again, after 5 seconds, then at
  intervals that double to a minute. A grant that is warm is delivered again
  every 10 minutes, in case fiberd could not verify its last renewal: the old
  lease keeps it warm, and would end with no other sign.
- **Readiness.** CapacityGrant `Ready` says the grant is in the Secret, not
  that the Home serves it. A Revision on a shared Home is Ready only while a
  Ready Pod of the Home holds its template warm. fiberd's `Watch` call says which
  grants it holds warm, but only to the caller each grant is bound to, which
  is the router's key. So the router follows every Pod the Home's headless
  Service lists, and answers for the serving controller and the sidecar at
  `/shared-home/warm` on its admin port. The serving controller reads from the
  Pods which are Ready, as callers are sent to no other. If the router cannot
  tell, as when it restarts or does not hear from a Ready Pod, a Revision keeps
  the state it had.
- **Replacing the Home.** fiberd calls its Pod ready after its first warm
  template. The sidecar has a readiness probe too, which holds a new Pod back
  until it holds warm every grant that another Pod does, so the old Pod serves
  until then. A grant that no Pod holds warm is not waited for: nothing is lost
  with it, and a Home whose only Pod was lost comes back with its first
  template. Nor is a Pod waited for that the router has not heard from for 15
  seconds. A grant that only the old Pod can warm holds the rollout up for 5
  minutes (`-ready-after`). After that the old Pod goes all the same. That
  Revision is then not Ready, and its requests fail, until a retry warms it;
  the sidecar's log names the grant. The alternative would let one broken
  template keep the Home from ever being updated. A new Pod that can warm
  nothing at all never takes over, as fiberd itself is then not ready.
- **Fixed once written.** fiberd refuses a grant delivered again under its UID
  with other limits. So an existing Revision keeps its Fiber limit, memory and
  endpoint mode when the installation's settings or its annotations change;
  deploy the Service again to apply them. Only the router's key, the Home's Pod
  labels and server name, and the template's registry are updated in place.
- **One template repository and one seal key.** fiberd takes one `-registry`
  and one `-delta-seal-key`, and a grant carries only a digest. So the Home
  pulls from the installation's `templateRepository`, as the registry
  mirrors map it, and the serving controller refuses a Revision whose
  template is elsewhere (`TemplateRepositoryUnsupported`).
- **Network.** `LAMPYR_HELPER_NETNS=1` makes each helper move itself into a
  user and network namespace of its own
  ([Hyperlight helper](hyperlight-helper.md)). No change to fiberd was
  needed. The namespace has no route out, so Fibers have no egress, and
  Revisions with service bindings are refused
  (`ServiceBindingsUnsupported`). The Pod refuses to start with a helper
  that does not know the mode.
- **Node requirements.** fiberd must remount its cgroup2 tree read-write,
  which the container runtime's default AppArmor profile denies. The helper
  needs an unprivileged user namespace, which the runtime's default seccomp
  profile denies, and which Ubuntu 23.10 and later strip of capabilities for
  an unconfined process. So the Home runs under a profile of its own,
  `k8s/apparmor/lampyr-home`, on nodes labelled
  `lampyr.dev/shared-home=true` once it is loaded there. The nodes also need
  Linux 6.2 or later with Landlock, or the helper refuses to start and no
  Revision becomes Ready. Ubuntu 22.04's 5.15 kernel is too old; Ubuntu 24.04
  (6.8) and Azure Linux 3 (6.6) are not.
- **Between a helper and the Home.** Every helper runs as fiberd's uid in
  fiberd's container. If a guest escaped into its helper, it would be beside
  the keys and the other Revisions' files. Two things stand in its way. The
  helper confines itself with Landlock to its own grant's directories, its
  template and the hypervisor, for reading and writing files. The profile has a
  child profile for helpers that allows only what one uses: it cannot read the
  keys, the tokens, the grants, the TLS key or fiberd's private directory, run a
  program, connect to fiberd's sockets, or signal another process, except with
  the one signal that briefly stops virtual CPUs. fiberd's `-fiber-hide` does
  nothing here: its Hyperlight backend ignores it.
- **A namespace of its own.** The Home's ServiceAccount has
  fiberd-k8s-controller's `fiberd-grant` role, with which fiberd sets its Pod's
  readiness condition. RBAC cannot name a Deployment's Pods, so the role may
  patch the status of any Pod in its namespace. Put nothing else in the
  Home's, and give tenants no access to it.
- **Epochs.** A Fiber's ID is its grant UID, fiberd's epoch and a sequence
  number, and a new Pod's epoch starts at 1. A CapacityGrant's UID outlives
  the Home's Pod, so an init container starts each Pod's epoch at the
  current time, and no two Pods give two Fibers one ID.
- **Moving a Revision.** A grant cannot move between Homes. Changing
  `homeMode` leaves existing Revisions where they are; deploy the Service
  again to move it.

Optional keys of `lampyr-install`, each with what `k8s/fiber-home.yaml`
deploys as its default:

| Key | Default |
|---|---|
| `homeMode` | `dedicated` |
| `sharedHomeNamespace` | `lampyr-home` |
| `sharedHomeNodeID` | `lampyr-home` |
| `sharedHomeGrantsSecret` | `lampyr-home-grants` |
| `sharedHomeName` (the Pods' `app.kubernetes.io/name`) | `lampyr-home` |
| `sharedHomeServerName` | `fiberd-<sharedHomeName>.<sharedHomeNamespace>.svc` |
| `sharedHomeMaxRevisions` | `10` |
| `sharedHomeMaxRevisionsPerService` | `5` |
| `sharedHomeParkBudget` | `3Gi` |

## Sizing the shared Home

Every Revision takes memory and disk from the others on the Home, so the
serving controller limits them. The limits and the Pod's resources in
`k8s/fiber-home.yaml` go together:

- **Memory.** `-grant-ceiling` gives each Revision's Fibers up to 1.5 GiB
  together. Ten Revisions and 1 GiB for fiberd fill the Pod's 16 GiB.
- **Disk.** A template takes about 300 MiB for Node.js; 1 GiB leaves room for a
  larger one, scratch, and the 16 MiB the helper keeps of its log. fiberd also
  parks a reuse Revision's sessions to disk when the Revision runs short of
  memory, up to 4 x its Fiber limit x its memory for each Fiber, which is 200
  GiB at 100 Fibers of 512 MiB. No fiberd flag bounds that. So the controller lowers a new reuse Revision's
  Fiber limit until it fits `sharedHomeParkBudget`: 6 Fibers of 128 MiB, or 1
  of 512 MiB. It refuses one whose memory is over a quarter of the budget.
  Revisions with fresh execution have no sessions and keep their limit. Ten
  Revisions of 1 GiB and 3 GiB fill the Pod's 40 GiB.
- **Revisions.** A Revision past a limit is not created. Its
  `ResourcesAvailable` condition is False with reason `SharedHomeFull` or
  `SharedHomeServiceLimit`, and it is created within 30 seconds of there being
  room, unless the Service has a later Revision, which then goes first. The
  Service's earlier Revisions go on serving.

To hold more Revisions, or give reuse Services more Fibers, raise the limit and
the Pod's resources together.

Knative keeps at least 20 Revisions of a Service that no Route names, for a
rollback. When a new Revision needs a place and there is none, the one longest
without a Route, and for at least 30 seconds, gives up its own: its
CapacityGrant is deleted, and its `ResourcesAvailable` is Unknown with reason
`SharedHomePlaceGivenUp`. A rollback to it waits for it to warm again, and
needs a place like any other. A new Revision that no Route names, as when the
Service's traffic is pinned, takes only a place that is free. A Service's
latest Ready Revision keeps its place without a Route, as a Route that goes
back to following the latest needs it Ready. So besides those, only Revisions that have
traffic, or never had any yet, can make the Home full.

The limits count the Revisions there are. fiberd frees nothing else until its
Pod is replaced:

- A deleted Revision's sealed template stays in the cache, about 100 MiB for
  Python and 10 MiB for Rust. Deploying the same image again adds nothing.
- The sessions it had parked stay too, up to its share of the park budget.

A Home deployed to often enough fills its 40 GiB this way, after a few hundred
different images, or ten or more deleted Revisions with full parks. The
kubelet then evicts the Pod. Every Revision is out of service until a new Pod
has started and warmed, about 15 seconds in a test, and every session is lost.
To avoid that, look now and then, and replace the Pod before it is full, which
interrupts no Revision though it ends the sessions:

```sh
kubectl -n lampyr-home exec deploy/lampyr-home -c fiberd -- du -sh /var/lib/fiberd
kubectl -n lampyr-home rollout restart deployment/lampyr-home
```

## Known limits

- A Revision needs the router twice: to serve it, and to become Ready. Without
  a router no new Revision becomes Ready, and the sidecar retries nothing.
- fiberd warms the grants one after another, so one slow template delays those
  behind it. A retry of a broken one does too, once a minute at most.
- Landlock and AppArmor are what separate a Revision's helper from the others.
  There is no separate uid for each. All helpers run under one AppArmor
  profile, written before any grant exists, so it cannot tell theirs apart.
  What Landlock leaves open between them stays open. Before Linux 7.1, an
  escaped helper can connect to another Revision's `DIRECT` endpoint. AppArmor
  cannot refuse that and still let a helper serve its own: it asks for the same
  access to a socket's path for both. `HANDOFF` Fibers have no such endpoint.
  On every kernel, it can change the mode of another Revision's run and parked
  files, though not then open them.
- On a node without AppArmor, such as Azure Linux, Landlock is alone. Before
  Linux 6.12, so on Azure Linux 3, an escaped helper can also end fiberd and
  every other helper. Before 7.1, it can connect to fiberd's admin socket too,
  which answers health checks. On every kernel, it can change the mode of
  fiberd's own files, which stops the Home. It still reads and writes no other
  file.
- A helper that escaped in `HANDOFF` mode can connect a connection fiberd
  handed it to another address, or listen with it. That reaches the Pod's
  network, past the helper's own namespace. From Linux 6.7, Landlock limits
  both to the guests' ports, 62000 to 64999, where no Kubernetes or node
  service is known to listen. It can still listen on a port the kernel picks,
  which no Landlock version covers. On Azure Linux 3 it is any port, the kubelet's
  10250 and the ports fiberd relays included. The Home's NetworkPolicy covers
  ingress only.
- An escaped helper can fill the Pod's emptyDir through the directories it may
  write. The kubelet then evicts the Home, which ends every Revision's Fibers
  until a new Pod serves.
- Only an operator can read logs, and `ly audit` refuses, as reading either
  takes access to the Home's Pod.
- Only one Revision's helper serves metrics: all of them try port 9090 of the
  one Pod, and the first gets it. The Home's NetworkPolicy does not admit a
  scraper either.
- fiberd limits clones for the whole Home, 200 a second, and a restart of
  the Home ends every Revision's Fibers. `ly scale` refuses a Revision on
  it: an operator sizes the Home through its Deployment.
- One replica. The router would send every Revision to the same one of
  several, so scale-out (#9) is separate work.
