---
title: ly scale
---

# `ly scale`

Change the maximum concurrent Fibers for the active Revision.

```bash
build/ly scale --max-fibers COUNT [--context CONTEXT] [directory]
```

Example:

```bash
build/ly scale --max-fibers 8 services/hello-edge
```

`--max-fibers` must be between 1 and 4096. `--context` defaults to
kubeconfig `current-context`.

`ly scale` sets the Revision's `autoscaling.knative.dev/max-scale`, from which
Lampyr rewrites the Revision's CapacityGrant. It then waits up to 4 minutes for
fiberd-k8s-controller to report the grant Ready with the new limit and finish
replacing its Pod.

- If the controller refuses the grant, or the current Deployment confirms the
  rollout failed, `ly scale` fails at once, without waiting out the 4 minutes,
  and restores the previous limit.
- If the 4 minutes pass first, `ly scale` times out and restores the previous
  limit.

## Sizing

All of a Revision's Fibers run in one home Pod on one node, so one Revision's
limit is bounded by what a single node can hold. The default is 100 Fibers.

| Fibers | Memory ceiling | Pod memory limit and request | Ephemeral storage | CPU request |
|---|---|---|---|---|
| Up to 100 | 1.5 GiB | 2 GiB | 2 GiB | 10m |
| Above 100 | 16 MiB per Fiber, at most 64 GiB | Ceiling plus 512 MiB | 2 GiB | 1 millicore per Fiber, at most 2 CPUs |

- The memory ceiling is what fiberd allows all of the home's Fibers together.
  fiberd-k8s-controller makes the Pod's memory limit its request, so the
  scheduler places the home only on a node with that much memory free.
- Ephemeral storage holds the zygote snapshot, fiberd's working space, and
  logs. It does not grow with the Fiber limit. A Node.js template's snapshot is
  about 260-295 MiB. The controller makes the 2 GiB limit the request too, so
  each home reserves 2 GiB of its node's allocatable ephemeral storage, used or
  not. A node fits at most its allocatable ephemeral storage divided by 2 GiB:
  about forty-six homes on a node with about 100 GB allocatable.
- The CPU figure is a request, not a limit. A home is not throttled, so it can
  use any free CPU on its node while it restores Fibers.

## Scheduling and rollout

A home that fits no node stays Pending, and the scheduler's event says which
resource is short. Scaling up raises the memory and CPU requests but not the
storage request, so the cause is usually memory or CPU, not disk:

- `Insufficient memory` or `Insufficient cpu`: lower `--max-fibers`, use nodes
  with more memory or CPU, or add nodes.
- `Insufficient ephemeral-storage`: every home reserves 2 GiB regardless of its
  Fiber limit, so give nodes larger disks or add nodes.

If no node fits the resized home for 30 seconds, `ly scale` fails with the
scheduler's message and restores the previous limit. On a cluster that
autoscales, adding a node can take longer than 30 seconds. Once the node is up,
run `ly scale` again.

A `ly scale` that changes the Fiber limit replaces the home Pod:

- Requests in flight on the old home are dropped.
- Requests that arrive before the new home is ready get 503. Clients should
  retry.
- A request that still finds the old home asks for the new one and clones
  there instead.

Set the limit with `--max-fibers`, not by editing the CapacityGrant. Lampyr
replaces the grant's whole spec the next time it changes it, and it no longer
keeps home arguments such as `-max-restores`.

## Requests and restores

Fresh HTTP and gRPC requests reach the home directly from Lampyr's agentgateway
ingress after its control sidecar acquires a Fiber endpoint. Reuse requests,
WebSocket upgrades, and mixed-protocol routes pass through the sidecar's local
proxy.

A home restores at most two Fibers per CPU, and never more than 16 at once. It
refuses a clone whose deadline cannot cover the restores ahead of it. Grant Pods
run stock fiberd, which does not bound restores, so Lampyr's helper enforces
this limit.

Request timing:

- fiber-router waits up to 3 seconds for a request's home, then up to 3 more
  for the home's clone. A request therefore waits about 6 seconds before
  fiber-router answers 503.
- A grant already at `--max-fibers` answers 503 with `Retry-After` at once. The
  request is not sent to another home.
- A home's clone rate limit allows up to 200 clones a second after a burst of
  200, and covers starts and attaches. It is not answered with an immediate 503.
  The request waits about the refusal's `Retry-After`, with jitter, and tries
  again within the clone's deadline. It gets 503 with `Retry-After` only if
  that deadline would pass first.
- A home whose helper is restoring too many Fibers to start another in time is
  waited out the same way, 250 ms to 1 s at a time.

On a small or busy node, a large burst of cold requests can miss those
deadlines, because restores compete for CPU.

## Optional: raise the router's acquire timeout

fiber-router's `-acquire-timeout` flag raises both the home wait and the clone
wait above, giving cold bursts more time before they get 503.

The patch below edits only the `router` container's arguments. It keeps the
router's existing flags and leaves the `agentgateway` container unchanged:

```bash
kubectl -n lampyr-system get deployment fiber-router -o json | jq '
  (.spec.template.spec.containers | map(.name) | index("router")) as $i |
  (reduce (.spec.template.spec.containers[$i].args // [])[] as $arg (
    {args: [], skip: false};
    if .skip then .skip = false
    elif ($arg | test("^--?acquire-timeout$")) then .skip = true
    elif ($arg | test("^--?acquire-timeout=")) then .
    else .args += [$arg] end
  ) | .args + ["-acquire-timeout=30s"]) as $args |
  [{op: "add", path: "/spec/template/spec/containers/\($i)/args", value: $args}]' |
  kubectl -n lampyr-system patch deployment fiber-router --type json --patch-file /dev/stdin
```

`ly cluster install` resets the router Deployment, so run the patch again after
a reinstall.
