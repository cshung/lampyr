---
title: ly doctor
---

# `ly doctor`

Check that this host can build and run Lampyr Services.

```bash
build/ly doctor
```

It reports the Lampyr runtime payload it would use and each prerequisite:

- **ly**: the running CLI version.
- **build**: the source commit embedded at build time and whether that build
  used a clean or dirty tracked worktree. Builds made outside the Lampyr Git
  checkout report the commit and state as `unknown`.
- **application**: when run in a service directory, validates the manifest and
  reports its application model and effective command. A standalone server is
  not started or hook-checked.
- **platform**: a repository checkout containing the current directory, or a
  payload installed under `LAMPYR_HOME` by [`ly setup`](setup.md).
- **docker** and **kubectl** on `PATH`.
- **buildx**: `docker buildx version` succeeds. Ubuntu's `docker.io` package
  omits it; install `docker-buildx` or use Docker's own packages. See
  [local requirements](../requirements.md).
- On Linux, read/write access to **`/dev/kvm`**. If the device exists but is unusable,
  join the group that owns it, or restore its group with
  `sudo chgrp kvm /dev/kvm` if a Kind cluster changed it.

Each line starts with `[ok]` or `[fail]`. A ready host prints `Ready.` as its last
line. `ly doctor` exits non-zero when a prerequisite is missing or a local service
manifest is invalid. Fix each `[fail]` line, then run it again.

It checks only this host; see [`ly cluster health`](cluster.md) for a cluster.
