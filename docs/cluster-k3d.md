---
title: k3d cluster guide
description: Install Lampyr on k3d and deploy every supported runtime example.
---

# k3d cluster guide

The k3d provider creates a local K3s cluster using Docker. Like Kind, it runs
inside a Hyperlight guest with explicit Docker authorization; host k3d and Go
are not needed for installation. The provider packages k3d **v5.9.0** and a
Docker client, and pins the K3s **v1.35.5-k3s1** node image by digest.

## Requirements

Use Linux/amd64 with Docker, writable `/dev/kvm`, and the
[local requirements](requirements.md). The provider mounts KVM into its nodes.
Lampyr's Fiberd image supplies the GNU userspace needed by HLUK; the K3s node
image does not need a separate Hyperlight runtime or glibc installation.

Traefik and ServiceLB are disabled so Lampyr's agentgateway ingress owns routing.
The Kubernetes API and HTTP/HTTPS ingress bind to dynamically allocated
loopback ports. The URL printed by `ly deploy` is local to this machine.

## Install from a checkout

A release's platform already includes fiberd-k8s-controller and the images its
grant Pods run. A checkout does not, so mirror them first, then build and
install once. The provider reads one `--provider-config` file and rejects a
changed registry port on reinstall, so choose your ports before the first
install.

### Prerequisites

- `gh` authenticated to github.com, plus `docker` with Buildx and `jq`. The
  mirror step reads the preview release and pushes images through Docker.
- A registry the k3d nodes can pull from, written here as `REGISTRY/lampyr`.

### Steps

1. Mirror the preview images. This writes `build/preview-kind.yaml` with the
   controller manifest, `grantImage`, `helperImage`, `fiberdImage`, and
   `routerImage`. See [Preview images](contributing.md#preview-images).

   ```bash
   repo_root="$PWD"
   just preview-mirror-images destination=REGISTRY/lampyr
   ```

2. Build `ly`, the k3d provider, the runtime images, and the Fiberd tools, then
   put `ly` on your `PATH`.

   ```bash
   just build-ly k3d::build cli::runtime-images template-tools
   export PATH="$repo_root/build:$PATH"
   ```

   `template-tools` extracts the Fiberd release tools that `ly build` and
   `ly deploy` run.

3. Copy the mirror file and set your ports in the copy. The defaults are a
   local registry on `127.0.0.1:5002` and dynamically assigned HTTP and HTTPS
   ports.

   ```bash
   cp "$repo_root/build/preview-kind.yaml" "$repo_root/build/k3d.yaml"
   ```

   Keep the copied lines, and add these keys:

   ```yaml
   # build/k3d.yaml
   registryPort: 5002   # any free port on 127.0.0.1
   httpPort: 0          # 0 assigns a free loopback port
   httpsPort: 0         # 0 assigns a free loopback port
   ```

   To fix the ingress ports, set them to values such as `httpPort: 18080` and
   `httpsPort: 18443`.

4. Create a Workspace, enter it, and install the platform:

   ```bash
   ly scaffold workspace k3d-demo
   cd k3d-demo
   ly cluster install --provider k3d --name lampyr-k3d \
     --provider-config "$repo_root/build/k3d.yaml" --allow-docker
   ```

   Cluster names must be DNS labels of at most 32 characters. Add `--eventing`
   to install the shared Knative Eventing substrate. Azure Event Grid
   infrastructure still requires the Azure provider.

5. Check that the platform is healthy:

   ```bash
   ly cluster health --context k3d-lampyr-k3d
   ```

   A healthy platform prints JSON that includes `"healthy":true`.

`just use-cluster-inputs` does not work for k3d. It serves built images from a
registry that only the Kind provider shares, so k3d nodes cannot pull them.

Installation never builds or publishes images. It imports the prebuilt runtime
images into K3s. The `fiberdImage` and `routerImage` lines in `build/k3d.yaml`
select the preview images instead of the ones `just cli::runtime-images` built.
Delete those lines to use the built images, or change them to select other
prepared images.

The provider creates an installation-owned `registry:2` container on the
registry port. It configures K3s to pull through that registry and records it
as the mirror that grant Pods use for fiberd templates. Unlike Kind, this
provider does not adopt a shared registry.

## Deploy the examples

All six [runtime examples](examples.md) are provider-neutral: Node.js, Python,
Go, Rust, and .NET use the same source and manifests on Kind and k3d.
There are no k3d-specific forks to keep synchronized.

Copy the example into the Workspace created above:

```bash
cp -R "$repo_root/docs/examples/hello-nodejs" services/hello-nodejs
```

In `lampyr.workspace.yaml`, explicitly expose the example:

```yaml
apiVersion: lampyr.dev/v1alpha1
kind: Workspace
ingress:
  services: [hello-nodejs]
```

Build and deploy using the default registry port:

```bash
ly build services/hello-nodejs
ly deploy --context k3d-lampyr-k3d \
  --image localhost:5002/hello-nodejs:v1 services/hello-nodejs
```

Substitute any example directory and image name from the runtime table. If
you changed `registryPort`, use that port in the image reference. `ly deploy`
pushes the built artifact automatically.

Use the printed URL and accept the local self-signed certificate:

```bash
curl -k https://hello-nodejs.default.localhost:PRINTED_PORT/test
```

## Customer-owned infrastructure

The provider scaffolds `infra/k3d/NAME/k3d-config.yaml`, a k3d v1alpha5
configuration. An initial `source` setting can supply custom YAML. After
initialization, edit the scaffolded file directly; reinstalls preserve it.
Keep the installation network, ownership labels, loopback API, the loopback
mapping of port 30443, disabled load balancer, and enabled image volume. k3d
requires its tools container and image volume during creation; the provider
checks these resources as well as the Kubernetes node containers.

Reinstalling reconciles Lampyr but does not silently replace a cluster or
apply topology/image/port changes. Explicitly delete and recreate the
installation to apply changed infrastructure. The exception is a cluster whose
creation failed: the next install replaces it, using the edited source.
Registry configuration is generated separately and never overwrites the
customer source.

## Remove Lampyr

Remove only the platform, retaining K3s and the local registry:

```bash
ly cluster uninstall --context k3d-lampyr-k3d
```

Remove the owned cluster, tools container, image volume, registry, and network:

```bash
ly cluster uninstall --provider k3d --name lampyr-k3d --delete-cluster
```

The provider refuses to adopt unrelated clusters or delete replaced
containers/volumes. These operations never delete other installations.

## Test k3d support

```bash
just k3d::test-unit
just k3d::test
just test-k3d-integration
```

The guest lifecycle test checks creation, connection, ownership, source
preservation, reinstall, and deletion without invoking host k3d. The
integration suite creates a disposable installation and runs all six committed
examples through build, push, deployment, HTTP activation, idle with no active
fibers, reactivation, and deletion. It also tests streaming, WebSockets, and event metadata where
supported, then verifies retained and full cluster uninstall.

For an independently created k3d cluster, the
[existing-context workflow](cli/cluster.md) also works. You must configure
KVM, registry reachability, and ingress on that cluster yourself.
