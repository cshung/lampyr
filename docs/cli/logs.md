---
title: ly logs
---

# `ly logs`

Read recent structured application-handler logs for a Lampyr Service.

```bash
build/ly logs [--context CONTEXT] [--tail COUNT] [directory]
```

Example:

```bash
build/ly logs --tail 20 services/hello-edge
```

| Option | Default | Purpose |
|---|---:|---|
| `--context` | current-context | Exact kubeconfig context. |
| `--tail` | `20` | Maximum records to print from each grant Pod. |

Generated event-capable handlers emit one JSON record per event. The record
includes the CloudEvent identity and parsed event data, such as Blob URL,
content type, content length, and Blob type for Azure Blob-created events.
`ly logs` reads the last 5000 lines, at most 7 MiB, of the helper log in each
running grant Pod of the Service, `/var/lib/fiberd/run/<Pod UID>/zygote.log`,
where fiberd sends the helper's stdout and stderr, guests' output included,
and keeps the records the Service's handler wrote. The helper keeps at most
16 MiB of log, and drops guests' output past 1 MiB a second (8 MiB at once),
so a Service that prints more than that loses records.

## On the shared Home

For a Revision on the shared Home (`homeMode: shared`), only an operator can
use `ly logs`. It runs a command in the Home's Pod, and whoever may do that can
read everything there: the keys that open templates and sign certificates,
and the other Services' logs and grants. Do not give a tenant `pods/exec`, or
any other access, in the Home's namespace, `lampyr-home`. There is no way yet
for a tenant to read its own logs from a shared Home; an operator has to run
`ly logs` for them.
