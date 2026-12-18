#!/usr/bin/env bash
# Two Revisions on one shared Home, in HANDOFF mode, on a Kind cluster.
#
# Not in CI yet. It needs, as the inputs fiberd-controller-inputs.sh reads,
# a fiberd-k8s-controller whose CapacityGrant has both spec.home and
# spec.endpointMode, and a helper with --netns. The fiberd and router images
# come from this checkout: just cli::runtime-images.
#
# Kind's containerd applies no AppArmor profile, so the Home's helpers run
# unconfined here, and the host must allow unprivileged user namespaces.
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
source "$repo_root/scripts/fiberd-controller-inputs.sh"
cluster=${LAMPYR_SHARED_HOME_CLUSTER:-lampyr-shared-home-ci}
registry=${LAMPYR_SHARED_HOME_REGISTRY:-lampyr-shared-home-ci-registry}
https_port=${LAMPYR_SHARED_HOME_HTTPS_PORT:-31443}
fiberd_image=${LAMPYR_SHARED_HOME_FIBERD_IMAGE:-ghcr.io/hyperlight-dev/lampyr/fiberd:preview}
router_image=${LAMPYR_SHARED_HOME_ROUTER_IMAGE:-ghcr.io/hyperlight-dev/lampyr/fiber-router:preview}
context="kind-$cluster"
node="$cluster-control-plane"
services=(hello-nodejs hello-python)
ly="$repo_root/build/ly"

fail() {
  echo "$*" >&2
  exit 1
}

[[ -r /dev/kvm && -w /dev/kvm ]] || fail "/dev/kvm must be readable and writable"
if [[ $(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0) != 0 ]]; then
  fail "this host restricts unprivileged user namespaces, so the Home's helpers cannot make their network namespaces inside Kind; for this test only, run: sudo sysctl kernel.apparmor_restrict_unprivileged_userns=0"
fi
if kind get clusters | grep -Fxq "$cluster"; then
  fail "Kind cluster $cluster already exists; refusing to replace it"
fi
if docker container inspect "$registry" >/dev/null 2>&1; then
  fail "Docker container $registry already exists; refusing to replace it"
fi
prepare_fiberd_template_tools "$repo_root"

project=$(mktemp -d /tmp/lampyr-shared-home-ci.XXXXXX)
export KUBECONFIG="$project/kubeconfig" LAMPYR_HOME="$project/data"
source "$repo_root/scripts/runtime-examples.sh"
cluster_created=false
registry_created=false

k() { kubectl --context "$context" "$@"; }

cleanup() {
  local status=$?
  if [[ $status -ne 0 && $cluster_created == true ]]; then
    k -n default get revisions.serving.knative.dev,capacitygrants -o yaml 2>&1 | tail -n 200 || true
    k -n lampyr-system get pods -o wide 2>&1 || true
    k -n lampyr-home get pods -o wide 2>&1 || true
    k -n lampyr-home describe pods -l app.kubernetes.io/name=lampyr-home 2>&1 | tail -n 60 || true
    k -n lampyr-home logs deployment/lampyr-home --all-containers --tail=100 2>&1 || true
    k -n lampyr-system logs deployment/fiber-router --all-containers --tail=100 2>&1 || true
    k -n fiberd-system logs deployment/fiberd-k8s-controller --tail=100 2>&1 || true
  fi
  if [[ $status -ne 0 && ${LAMPYR_CI_KEEP_FAILED_RESOURCES:-0} == 1 ]]; then
    echo "Keeping failed integration resources: cluster=$cluster registry=$registry project=$project" >&2
    return "$status"
  fi
  [[ $cluster_created == false ]] || kind delete cluster --name "$cluster" >/dev/null 2>&1 || status=1
  [[ $registry_created == false ]] || docker rm --force "$registry" >/dev/null 2>&1 || status=1
  rm -rf -- "$project"
  return "$status"
}
trap cleanup EXIT

"$ly" scaffold workspace "$project" >/dev/null
rm -r -- "$project/services/app"
for service in "${services[@]}"; do
  cp -a "$repo_root/docs/examples/$service" "$project/services/$service"
  rm -rf -- "$project/services/$service/.lampyr"
  sed -i 's/^    cpu: 250m$/    cpu: 10m/' "$project/services/$service/lampyr.yaml"
done
expose_workspace_services "$project"

cat >"$project/kind.yaml" <<EOF
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
containerdConfigPatches:
  - |
    [plugins.'io.containerd.cri.v1.images'.registry]
      config_path = '/etc/containerd/certs.d'
nodes:
  - role: control-plane
    image: kindest/node:v1.35.8@sha256:07b2536e30b803ed61d1677a79df6115f798ce64c80f9e22f6ed45afd09323c0
    extraMounts:
      - hostPath: /dev/kvm
        containerPath: /dev/kvm
        readOnly: true
    extraPortMappings:
      - containerPort: 30443
        hostPort: $https_port
        listenAddress: 127.0.0.1
        protocol: TCP
EOF
cluster_created=true
kind create cluster --name "$cluster" --config "$project/kind.yaml" --wait 180s

registry_created=true
docker run --detach --name "$registry" --network kind \
  --publish "127.0.0.1::5000" registry:2 >/dev/null
registry_port=$(docker container inspect \
  --format '{{(index (index .NetworkSettings.Ports "5000/tcp") 0).HostPort}}' "$registry")
docker exec "$node" mkdir -p "/etc/containerd/certs.d/localhost:$registry_port"
cat <<EOF | docker exec -i "$node" tee "/etc/containerd/certs.d/localhost:$registry_port/hosts.toml" >/dev/null
server = "http://$registry:5000"

[host."http://$registry:5000"]
  capabilities = ["pull", "resolve"]
EOF
cluster_input_images "localhost:$registry_port"
push_cluster_inputs "localhost:$registry_port"
mapfile -t images < <(jq -r '.[]' <<<"$controller_images")
kind load docker-image --name "$cluster" "$fiberd_image" "$router_image" "${images[@]}"

jq -n --arg fiberd "$fiberd_image" --arg router "$router_image" \
  --argjson port "$https_port" \
  --arg controllerManifest "$controller_manifest" \
  --arg grantImage "$grant_image" \
  --arg helperImage "$helper_image" \
  --arg source "localhost:$registry_port" \
  --arg target "$registry:5000" \
  '{fiberdImage:$fiberd,routerImage:$router,httpsPort:$port,
    controllerManifest:$controllerManifest,grantImage:$grantImage,
    helperImage:$helperImage,
    registryMirrors:{($source):{registry:$target,plainHttp:true}}}' \
  >"$project/platform.json"
"$ly" cluster install --context "$context" --workspace "$project" \
  --provider-config "$project/platform.json"

for field in home endpointMode; do
  k get crd capacitygrants.fiberd.io -o json |
    jq -e --arg field "$field" \
      'any(.spec.versions[]; .schema.openAPIV3Schema.properties.spec.properties | has($field))' >/dev/null ||
    fail "the installed fiberd-k8s-controller has no spec.$field; give a controller that has"
done

# The shared Home, as k8s/fiber-home.yaml says to install it.
k create namespace lampyr-home
"$repo_root/build/grant-issuer" keygen -alg A256GCM \
  -out "$project/handoff-key.json" -fleet-pub /dev/null >/dev/null
k -n lampyr-home create secret generic lampyr-handoff-key \
  --from-file=handoff-key.json="$project/handoff-key.json"
templates=$(k -n kube-system get configmap lampyr-install -o 'jsonpath={.data.templateRepository}')
templates=${templates#http://}
[[ $templates == "localhost:$registry_port/"* ]] ||
  fail "templateRepository $templates is not in the test registry"
k -n lampyr-home create configmap lampyr-home \
  --from-literal=templateRegistry="http://$registry:5000/${templates#*/}"
k label node "$node" lampyr.dev/shared-home=true
# Edited before it is applied: the kubelet here rejects a Pod that names an
# AppArmor profile, and the Deployment would make them without end.
k create --dry-run=client -o json -f "$repo_root/k8s/fiber-home.yaml" |
  jq --arg helper "$helper_image" --arg fiberd "$grant_image" --arg router "$router_image" '
    (if .kind == "List" then .items[] else . end)
    | if .kind == "Deployment" then .spec.template.spec |= (
        (.initContainers[] | select(.name == "fiberd-helper") | .image) = $helper
        | (.initContainers[] | select(.name == "prepare") | .image) = $fiberd
        | (.initContainers[] | select(.name == "mirror-grants") | .image) = $router
        | .containers[0].image = $fiberd
        | .containers[0].securityContext.appArmorProfile = {type: "Unconfined"})
      else . end' |
  k apply -f -
k -n kube-system patch configmap lampyr-install --type merge \
  --patch '{"data":{"homeMode":"shared","endpointMode":"handoff"}}'

copy_seal_key() {
  k -n default get secret lampyr-fiberd-seal-key -o json |
    jq '{apiVersion, kind, type, data, metadata: {name: .metadata.name}}' |
    k -n lampyr-home apply -f -
}

revisions=()
for service in "${services[@]}"; do
  directory="$project/services/$service"
  "$ly" build "$directory"
  # The first deploy makes the seal key and then waits for a Home that
  # cannot start without its copy, so copy it as soon as it is there.
  "$ly" deploy --context "$context" \
    --image "localhost:$registry_port/ci/$service:${GITHUB_SHA:-local}" "$directory" &
  deploy=$!
  if ! k -n lampyr-home get secret lampyr-fiberd-seal-key >/dev/null 2>&1; then
    for attempt in $(seq 180); do
      copy_seal_key >/dev/null 2>&1 && break
      ((attempt < 180)) || fail "ly deploy made no seal key"
      sleep 1
    done
    # The kubelet waits longer before each retry of a Pod whose Secret is
    # missing. A new Pod starts at once.
    k -n lampyr-home delete pods -l app.kubernetes.io/name=lampyr-home --wait=false
  fi
  wait "$deploy"
  revisions+=("$(k -n default get "service.serving.knative.dev/$service" \
    -o 'jsonpath={.status.latestReadyRevisionName}')")
done

# Both are served, each by its own app. A Revision is Ready once the Home
# holds its template warm; the retries are for the gateway's route.
for service in "${services[@]}"; do
  expected=
  for example in "${examples[@]}"; do
    [[ $example != "$service|"* ]] || expected=${example#*|}
  done
  [[ -n $expected ]] || fail "no expected response for $service"
  response=$(curl --fail --silent --show-error --insecure \
    --retry 10 --retry-all-errors --retry-delay 1 --retry-max-time 30 \
    "https://$service.default.localhost:$https_port/test")
  grep -Fq "$expected" <<<"$response" || fail "$service answered: $response"
done

# On one Home Pod, with no grant Pod of their own.
[[ $(k -n lampyr-home get pods -l app.kubernetes.io/name=lampyr-home -o json |
  jq '[.items[] | select(.metadata.deletionTimestamp == null)] | length') == 1 ]] ||
  fail "the shared Home does not run exactly one Pod"
[[ -z $(k -n default get pods -l lampyr.dev/home=true -o name) ]] ||
  fail "a Revision on the shared Home has a grant Pod of its own"
grants=$(k -n lampyr-home get secret lampyr-home-grants -o json | jq '.data | keys | sort')
wanted=$(k -n default get capacitygrants "${revisions[@]}" -o json |
  jq '[.items[].metadata.uid + ".jwt"] | sort')
[[ $grants == "$wanted" ]] || fail "the Home holds $grants, want $wanted"

# Each Revision has its own certificate. The gateway trusts, for each
# Revision's route, only the certificate that Revision's Fibers presented,
# and both were just served over it, so one certificate each in two files
# means the Home presented each its own.
router_uid=$(k -n lampyr-system get pods -l app=fiber-router -o json |
  jq -er '.items | map(select(.metadata.deletionTimestamp == null)) | .[0].metadata.uid')
handoff_tls="/var/lib/kubelet/pods/$router_uid/volumes/kubernetes.io~empty-dir/gateway-config/handoff-tls"
# The volume is in memory, mounted inside the node, where docker cp sees none.
copy_handoff_tls() {
  mkdir "$project/handoff-tls"
  docker exec "$node" tar -C "$handoff_tls" -cf - . | tar -C "$project/handoff-tls" -xf -
}
copy_handoff_tls
fingerprints=()
for root in "$project"/handoff-tls/grant-*.pem; do
  [[ $(grep -c 'BEGIN CERTIFICATE' "$root") == 1 ]] ||
    fail "$(basename "$root") trusts more than one certificate"
  fingerprints+=("$(openssl x509 -in "$root" -noout -fingerprint -sha256)")
done
[[ ${#fingerprints[@]} == "${#services[@]}" ]] ||
  fail "the gateway holds ${#fingerprints[@]} Revision certificates, want ${#services[@]}"
[[ $(printf '%s\n' "${fingerprints[@]}" | sort -u | wc -l) == "${#services[@]}" ]] ||
  fail "two Revisions present one certificate: ${fingerprints[*]}"

# Each Revision's helper has a network namespace apart from the Pod's. Only
# the node may read a helper's: the Home's container has no right to trace it.
# shellcheck disable=SC2016 # expands on the node
namespaces=$({
  docker exec "$node" sh -c '
    for process in /proc/[0-9]*; do
      [ "$(cat "$process/comm" 2>/dev/null)" != helper ] || readlink "$process/ns/net"
    done'
  k -n lampyr-home exec deployment/lampyr-home -c fiberd -- readlink /proc/1/ns/net
} | sort -u | wc -l)
[[ $namespaces == $((${#services[@]} + 1)) ]] ||
  fail "the Home and its ${#services[@]} helpers have $namespaces network namespaces"

# ly reads the shared Home, and leaves its size alone.
"$ly" logs --context "$context" "$project/services/${services[0]}"
if "$ly" scale --context "$context" --max-fibers 4 "$project/services/${services[0]}"; then
  fail "ly scale resized a Revision on the shared Home"
fi

# A replaced Home serves the same certificates, so the gateway reloads none.
before=$(printf '%s\n' "${fingerprints[@]}" | sort)
k -n lampyr-home rollout restart deployment/lampyr-home
k -n lampyr-home rollout status deployment/lampyr-home --timeout=300s
for service in "${services[@]}"; do
  curl --fail --silent --show-error --insecure --output /dev/null \
    --retry 90 --retry-all-errors --retry-delay 2 --retry-max-time 240 \
    "https://$service.default.localhost:$https_port/test"
done
rm -r -- "$project/handoff-tls"
copy_handoff_tls
after=$(for root in "$project"/handoff-tls/grant-*.pem; do
  openssl x509 -in "$root" -noout -fingerprint -sha256
done | sort)
[[ $before == "$after" ]] || fail "replacing the Home changed the Revisions' certificates"

echo "shared Home: ${#services[@]} Revisions served by one Pod, each with its own certificate"
