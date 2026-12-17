# Router boundary tests

These tests use real guest apps in Kind with KVM. Every case runs with the
router's endpoint cache **on and off**.

## What they test

| Scenario | What it checks |
| --- | --- |
| Remove the grant | Idle keep-alive, stream, and WebSocket relays close; later requests return 503. |
| Kill the Fiber | The dead guest is not reused; a new instance restores the route. |
| Replace its endpoint with another app or revision | No original request reaches the replacement; the original route recovers without restarting its home. |
| Replace the Pod | Routing recovers with the correct app and revision. |
| Interrupt control traffic, one-way or both ways | Cached routing stops; restoring connectivity restores the route without a router or home restart. |
| Revoke the grant during control loss | Requests remain denied after revocation and control connectivity returns. |

Other apps and revisions must keep serving correct responses throughout the
crash, Pod replacement, and control-outage cases.
The diagram shows the endpoint-replacement case:

```mermaid
sequenceDiagram
    participant T as Test client
    participant R as Router
    participant A as Original Fiber
    participant B as Replacement Fiber
    T->>R: Original route
    R->>A: Relay request
    Note over A,B: Stop helper and rebind its old address to B
    T->>R: Original route again
    Note over R,B: No original request may reach B
    R-->>T: Correct original app or 503
    Note over R,A: Release old address and require route recovery
```

## Run

With the [Kind prerequisites](../../docs/cluster-kind.md) and prepared CI
cluster inputs:

```sh
LAMPYR_CLUSTER_INPUTS="$PWD/build/cluster-inputs" \
  just router_e2e::test-integration
```

This builds the fixtures, creates a disposable cluster, runs the suite, and
removes the cluster. CI runs it as the required `router-boundaries` shard.
Results are saved in `build/router-e2e-results/` and uploaded as CI artifacts.

For an existing disposable single-node cluster, see
`python3 tests/router-e2e/run.py --help`. The runner mutates grants and kills
helpers: never use production workloads or a shared cluster. It restores the
router configuration and healthy routes, not prior guest state.

Run the runner and probe unit tests without a cluster:

```sh
just router_e2e::test-unit
```
