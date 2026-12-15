---
title: ly cluster
---

# `ly cluster`

Install, check, or remove Lampyr on any existing Kubernetes context. A provider
is optional: it only provisions infrastructure and returns a standard kubeconfig.
`ly` owns Kubernetes, platform installation, Eventing, source lifecycle, and
health; it contains no Kind, k3d, or Azure provisioning code.

From a checkout, put `ly` on your `PATH`, then create and enter a Workspace.
If you already have a Workspace, enter it instead of scaffolding another:

```bash
repo_root="$PWD"
export PATH="$repo_root/build:$PATH"
ly scaffold workspace cluster-demo
cd cluster-demo
```

```bash
ly cluster install --provider kind --name lampyr --allow-docker
ly cluster health
ly cluster uninstall --delete-cluster
```

Without `--provider`, commands use the existing kubeconfig context directly, with
no provider artifact, Docker, or hypervisor. Omit `--context` to use the current
context. Kubernetes authentication is unchanged, and provider-created contexts
embed validated credentials, so no Lampyr credential plugin is needed. A fresh
installation defaults to the preloaded platform images:

```yaml
# platform.yaml
fiberdImage: ghcr.io/hyperlight-dev/lampyr/fiberd:preview
routerImage: ghcr.io/hyperlight-dev/lampyr/fiber-router:preview
domain: services.example.com
```

```bash
ly cluster install --context customer
ly cluster health --context customer
ly cluster uninstall --context customer
```

The defaults above are public on GHCR; an offline cluster can preload them.
Local ingress uses NodePorts `30080` and `30443`. For a managed cluster, override
the images, ingress, domain, or HTTPS port with `--provider-config platform.yaml`.

Omit `--context` to use the current kubeconfig context.
Uninstall removes Lampyr, not the cluster. Context names are opaque: `ly` never infers a provider from a `kind-`, `k3d-`, or `aks-` prefix.

Only infrastructure provisioning and deletion use a provider. With
`--delete-cluster`, an omitted provider is read from the installation's
ConfigMap; clusters without a recorded provider cannot be deleted this way.

Run commands inside a Workspace or pass `--workspace`. With a provider, the source
is `infra/PROVIDER/NAME`, never the `--workspace` directory itself. Bootstrap
manifests come from the Workspace's customer-editable `k8s/` directory (copied by
`ly scaffold workspace`); Lampyr Home keeps the immutable runtime and provider
artifacts.

Existing installations stay bound to their original Workspace. If one used the
checkout root, manage it from the previous checkout revision that still has its
manifest. For a separate Workspace, use a new installation name; `--workspace`
never reassigns an existing installation. Keep the old installation state until
its resources have been cleaned up.

| Option | Purpose |
|---|---|
| `--provider ID` | External provider identity, not a built-in enumeration. |
| `--name NAME` | Installation name; defaults to `lampyr` with an explicit provider. |
| `--provider-config FILE` | JSON/YAML platform settings, plus opaque infrastructure settings when using a provider. |
| `--provider-artifact DIR` | Verified provider artifact override, saved for subsequent operations. |
| `--workspace DIR` | Workspace root; infrastructure is inferred as `infra/PROVIDER/NAME`. |
| `--context NAME` | Exact Kubernetes context. |
| `--allow-docker` | Grant the provider access to the Docker daemon. |
| `--approve-provider-manifests` | Apply provider-supplied Kubernetes manifests without prompting. |
| `--eventing` | Install the shared Knative Eventing substrate. |
| `--delete-cluster` | Ask the provider to delete infrastructure during uninstall. |
| `--non-interactive` | Do not permit interactive authentication. |
| `--verbose` | Include captured provider diagnostics. |

## Provider-owned configuration

See [provider authoring](../provider-authoring.md) for the artifact, protocol,
capability, packaging, and installation contract.

Kind owns ingress ports, an optional initial YAML `source`, prebuilt image loading,
and the local registry:

```yaml
# kind.yaml
httpPort: 18080
httpsPort: 18443
registryPort: 5002
```

```bash
ly cluster install --provider kind --provider-config kind.yaml --allow-docker
```

The provider scaffolds complete infrastructure into `infra/<provider>/<name>`
by default. After initialization, edit that customer-owned source directly;
the provider will not silently rewrite it from new defaults.

k3d accepts the same port and prebuilt-image settings, with a k3d v1alpha5
`source` rather than Kind YAML:

```bash
ly cluster install --provider k3d --allow-docker
```

It owns a dedicated registry rather than reusing a shared one. Select an
unused `registryPort` when running multiple local installations. See the
[k3d guide](../cluster-k3d.md) for KVM, node configuration, ownership, and examples.

Azure owns subscriptions, authentication, Bicep, AKS, workload identities, and
Event Grid infrastructure. It emits node preparation and integration manifests
for `ly` to apply:

```yaml
# azure.yaml
subscriptionId: 11111111-1111-1111-1111-111111111111
resourceGroupName: lampyr
location: westus3
nodeVmSize: Standard_D4s_v5
nodeCount: 1
authenticationMode: browser
fiberdImage: ghcr.io/hyperlight-dev/lampyr/fiberd:preview@sha256:FIBERD_DIGEST
routerImage: ghcr.io/hyperlight-dev/lampyr/fiber-router:preview@sha256:ROUTER_DIGEST
nodeSetupImage: ghcr.io/hyperlight-dev/lampyr/azure-node-setup:preview@sha256:NODE_SETUP_DIGEST
domain: services.example.com
eventGridControllerImage: ghcr.io/hyperlight-dev/lampyr/eventgrid-controller:preview@sha256:CONTROLLER_DIGEST
eventGridAdapterImage: ghcr.io/hyperlight-dev/lampyr/eventgrid-adapter:preview@sha256:ADAPTER_DIGEST
eventSources:
  blob-created:
    storageAccount: images
    container: uploads
# Anonymously pullable; see Fiberd templates below.
zygoteRegistries:
  - lampyrtemplates.azurecr.io/lampyr/fiberd-templates
```

```bash
ly cluster install --provider azure --eventing \
  --provider-config azure.yaml \
  --approve-provider-manifests
```

The Azure guest signs in with a dedicated per-installation cache; host `az login`
and Azure environment credentials are not reused. `authenticationMode` is
`browser` (default) or `deviceCode` for hosts that cannot reach the browser
callback. Non-AAD AKS returns embedded client-certificate credentials, which `ly`
validates and merges into the kubeconfig. On Unix hosts, the installation
directory and Azure CLI cache are set to `0700` before every use.

## fiberd-k8s-controller

`ly cluster install` installs cert-manager and its csi-driver unless the cluster
already has them, then fiberd-k8s-controller from `controllerManifest`. That
value is a local file (resolved against the `--provider-config` file) or an
`https://` URL applied as served. URLs are not digest-pinned, so use a file to
install a fixed manifest. `grantImage` and `helperImage` must be pinned by
`sha256` digest in a fully qualified repository (for example
`ghcr.io/team/fiberd@sha256:...`), because the GrantPolicy lists their
repositories. All three are checked before the provider creates anything.
Reinstall applies cert-manager only to a cluster without it, so Lampyr never
upgrades a cert-manager it installed.

Lampyr adds `runtimes.fiberd.io/hyperlight=true` only to namespace `default`.
The GrantPolicy permits only Hyperlight. It allows no runtime in a namespace
without a runtime label.

## Fiberd templates

`ly deploy` pushes each Revision's fiberd template to one repository per
installation. Grant Pods pull templates only from the repositories listed in
`zygoteRegistries`. `ly cluster install` chooses the repository as follows:

1. If `zygoteRegistries` admits a local registry mirror's in-cluster target,
   the repository is `lampyr/fiberd-templates` in that mirror. The host pushes
   through the mirror's key, and grant Pods pull from its target. This is the
   normal case on Kind and k3d, which the provider names as a mirror.
2. Otherwise, if `zygoteRegistries` is given, the repository is its first entry.
   If that entry is a local mirror's in-cluster target at a path rule 1 did not
   pick, the host pushes through the mirror's key at that path. Otherwise it
   pushes to the entry directly.
3. If `zygoteRegistries` is not given, a mirror qualifies only if it is local:
   its key is `localhost`, `127.0.0.1`, or `::1`, or it is plain HTTP and its key
   is not a public registry such as `docker.io`. The repository is then
   `lampyr/fiberd-templates` there, and `zygoteRegistries` defaults to it. Without
   exactly one such mirror (as on AKS), the install is refused until
   `zygoteRegistries` is given.

Each `zygoteRegistries` entry is a registry and path (for example
`myacr.azurecr.io/templates`) with no tag or digest. The registry must be
`localhost` or contain a dot or port, and the path must be lowercase. Invalid
entries are refused before anything is created. The list must admit the
repository as grant Pods reach it, and install is refused if it admits several
mirrors. `https://` (the default) is stripped from entries because the
GrantPolicy spells TLS registries without a scheme; use `http://` for plain HTTP.

Grant Pods pull templates anonymously, so the repository (including a directly
pushed one) must allow anonymous pulls. Templates are sealed to the cluster's
fleet key (private half: the `default/lampyr-fiberd-seal-key` Secret). Anyone who
can read Secrets in `default` can open them, and anyone who can reach the
repository can list and download them. `ly cluster uninstall` deletes the fleet
key with the services, so earlier templates cannot be opened again; the next
deploy after reinstall creates a new key.

The Azure Eventing ACR does not allow anonymous pulls, so AKS needs another
repository, such as a Standard ACR with anonymous pull enabled. Without
`zygoteRegistries`, `ly cluster install` refuses an AKS install before creating
anything.

On an existing cluster, the local registry is reached by different names from
the host and the cluster. Declare it as the one local registry mirror instead:

```yaml
# platform.yaml
registryMirrors:
  localhost:5002:
    registry: kind-registry:5000
    plainHttp: true
```

## Host capabilities

Artifacts declare only scoped files/state, cloud networking, authentication cache,
and Docker capabilities; there is no host command or platform callback. Kind,
k3d, and their Docker clients ship as PIE executables in guest images, so no host
Kind, k3d, or Go is needed. On Linux/amd64, `ly` downloads its pinned kubectl if
it is not on PATH.

A provider operation must declare the `docker` capability, and the user must
also pass `--allow-docker`. Docker access uses a short-lived, mutually
authenticated TLS bridge to the selected socket, restricted to an exact TCP
destination policy with per-operation credentials (set `DOCKER_HOST` for a
non-default socket). It is effectively host-root access, so trust providers
before granting it. Azure requests no Docker access.

Providers that declare `provider-manifests` are trusted like cluster operators:
`ly` applies their manifests with the selected context's credentials. It writes
`before.yaml`, `after.yaml`, and, on retained-cluster uninstall, `cleanup.yaml`,
then shows a resource summary and asks before applying each. Pass
`--approve-provider-manifests` to skip the prompts. The files are standard
Kubernetes YAML and can also be applied manually. Without `--provider`, a plan
stored in the cluster is never trusted implicitly: reinstall and retained
uninstall still show it and require the same prompt or flag.

Runtime images are built and published out of band. From a checkout,
`just cli::runtime-images` prepares the default local images before Kind or k3d
installation. Azure needs a published digest for `nodeSetupImage`, and Event
Grid also needs digests for `eventGridControllerImage` and
`eventGridAdapterImage`. Installation never builds or pushes images.

Providers may emit `before`, `after`, and retained-uninstall `cleanup` manifests
in their private runtime plan. `ly` applies them around shared bootstrap; the
Azure guest owns Event Grid manifests and source lifecycle. Kubeconfig
validation, profile merging, cluster UID checks, cancellation, and deadlines stay
host-enforced. The runtime plan and platform settings live in an
installation-owned Secret, so health, reinstall, and retained uninstall can be
retried. Event Grid source operations reopen the owning Azure installation and its
customer workspace.

Uninstall retains infrastructure unless `--delete-cluster` is given. Providers
verify ownership before destructive operations. Azure keeps its resource group
even when deleting AKS, so check for remaining billable resources. If Kubernetes
cleanup fails during full deletion, owned infrastructure is still removed, and
the error reports any external source resources that need manual cleanup.
