#!/usr/bin/env bash
set -euo pipefail

# Paid Azure integration test. It creates AKS ingress resources in an existing
# public DNS zone. It never creates or deletes that zone.

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
declare cluster_inputs controller_manifest grant_image helper_image
# shellcheck disable=SC1091
# shellcheck source=scripts/fiberd-controller-inputs.sh
source "$repo_root/scripts/fiberd-controller-inputs.sh"
[[ -z $cluster_inputs ]] || {
  echo "the Azure suite needs published controller inputs" >&2
  exit 1
}

subscription_id=${AZURE_SUBSCRIPTION_ID:?AZURE_SUBSCRIPTION_ID is required}
zone_id=${AZURE_DNS_ZONE_RESOURCE_ID:?AZURE_DNS_ZONE_RESOURCE_ID is required}
domain=${LAMPYR_E2E_DOMAIN:?LAMPYR_E2E_DOMAIN is required}
changed_domain=${LAMPYR_E2E_CHANGED_DOMAIN:?LAMPYR_E2E_CHANGED_DOMAIN is required}
email=${LAMPYR_E2E_ACME_EMAIL:?LAMPYR_E2E_ACME_EMAIL is required}
template_repository=${LAMPYR_E2E_TEMPLATE_REPOSITORY:?LAMPYR_E2E_TEMPLATE_REPOSITORY is required}
fiberd_image=${LAMPYR_E2E_FIBERD_IMAGE:?LAMPYR_E2E_FIBERD_IMAGE is required}
router_image=${LAMPYR_E2E_ROUTER_IMAGE:?LAMPYR_E2E_ROUTER_IMAGE is required}
node_setup_image=${LAMPYR_E2E_NODE_SETUP_IMAGE:?LAMPYR_E2E_NODE_SETUP_IMAGE is required}
service_image=${LAMPYR_E2E_SERVICE_IMAGE:?LAMPYR_E2E_SERVICE_IMAGE is required}
node_vm_size=${LAMPYR_E2E_NODE_VM_SIZE:-Standard_D4s_v5}
build_vendor=${LAMPYR_E2E_BUILD_VENDOR:-GenuineIntel}
authentication_mode=${LAMPYR_E2E_AUTHENTICATION_MODE:-browser}
keep_resources=${LAMPYR_E2E_KEEP_RESOURCES:-0}
case "$keep_resources" in
  0|1) ;;
  *)
    echo "LAMPYR_E2E_KEEP_RESOURCES must be 0 or 1" >&2
    exit 1
    ;;
esac
[[ $service_image != *@sha256:* ]] || {
  echo "LAMPYR_E2E_SERVICE_IMAGE must be a repository tag that the test can push" >&2
  exit 1
}
host_vendor=$(awk -F: '/vendor_id/{gsub(/ /, "", $2); print $2; exit}' /proc/cpuinfo)
if [[ $host_vendor != "$build_vendor" ]]; then
  echo "The selected AKS node expects $build_vendor artifacts but this host is $host_vendor." >&2
  echo "Use a matching build host or set LAMPYR_E2E_NODE_VM_SIZE and LAMPYR_E2E_BUILD_VENDOR." >&2
  exit 2
fi
location=${AZURE_LOCATION:-westus3}
suffix=${LAMPYR_E2E_SUFFIX:-$(date -u +%m%d%H%M%S)}
cluster="lampyr-ingress-$suffix"
resource_group="$cluster"
context="aks-$cluster"
project="$repo_root/.lampyr-azure-ingress-e2e.$suffix"
mkdir "$project"
export LAMPYR_HOME="$project/data"
export KUBECONFIG="$project/kubeconfig"
uninstalled=false
install_attempted=false
ingress_inventory=
sentinel_record="lampyr-e2e-$(printf '%s' "$suffix" | sha256sum | cut -c1-12)"
sentinel_ip=192.0.2.123
sentinel_owner="$cluster"
sentinel_created=false
sentinel_expected=
sentinel_etag=

zone_name=${zone_id##*/}
read -r zone_subscription zone_group < <(
  python3 - "$zone_id" <<'PY'
import re
import sys
match = re.fullmatch(
    r"/subscriptions/([^/]+)/resourceGroups/([^/]+)/providers/"
    r"Microsoft\.Network/dnsZones/([^/]+)",
    sys.argv[1],
    re.IGNORECASE,
)
if not match:
    raise SystemExit("AZURE_DNS_ZONE_RESOURCE_ID is invalid")
print(match.group(1), match.group(2))
PY
)
record_name() {
  python3 - "$1" "$zone_name" <<'PY'
import sys
domain, zone = sys.argv[1:]
if domain == zone:
    print("*")
elif domain.endswith("." + zone):
    print("*." + domain[:-(len(zone) + 1)])
else:
    raise SystemExit(f"{domain} is outside {zone}")
PY
}
old_record=$(record_name "$domain")
new_record=$(record_name "$changed_domain")
default_record() {
  if [[ $1 == "*" ]]; then
    echo "*.default"
  else
    echo "*.default.${1#*.}"
  fi
}

phase() {
  printf '\n[%s] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"
}

sentinel_record_json() {
  az network dns record-set a show \
    --subscription "$zone_subscription" \
    --resource-group "$zone_group" \
    --zone-name "$zone_name" \
    --name "$sentinel_record" -o json
}

sentinel_record_state() {
  sentinel_record_json |
    jq -cS '{aRecords:(.aRecords // []),metadata:(.metadata // {}),ttl:.ttl}'
}

assert_sentinel_unchanged() {
  local phase=$1 current
  current=$(sentinel_record_state)
  if [[ $current != "$sentinel_expected" ]]; then
    echo "unowned DNS sentinel changed during $phase" >&2
    exit 1
  fi
}

remove_sentinel_record() {
  local current current_owner current_etag
  current=$(sentinel_record_json) || return
  current_owner=$(jq -r '(.metadata // {})["lampyr-e2e-sentinel"] // ""' <<<"$current")
  current_etag=$(jq -r '.etag // ""' <<<"$current")
  if [[ $current_owner != "$sentinel_owner" ||
    $current_etag != "$sentinel_etag" ]]; then
    echo "refusing to delete changed DNS sentinel $sentinel_record.$zone_name" >&2
    return 1
  fi
  az network dns record-set a delete \
    --subscription "$zone_subscription" \
    --resource-group "$zone_group" \
    --zone-name "$zone_name" \
    --name "$sentinel_record" \
    --if-match "$sentinel_etag" --yes >/dev/null || return
  sentinel_created=false
}

cleanup() {
  status=$?
  trap - EXIT
  cleanup_succeeded=true
  remaining_resources=()
  cleanup_failed() {
    cleanup_succeeded=false
    status=1
  }
  installation_record="$LAMPYR_HOME/installations/azure/$cluster/host/installation.json"
  installation_id=
  if [[ -f $installation_record ]]; then
    installation_id=$(jq -er .id "$installation_record") || {
      cleanup_failed
      remaining_resources+=("installation state $installation_record")
      installation_id=
    }
  fi
  if [[ $uninstalled == false && -f $project/provider.json ]]; then
    if [[ -z $ingress_inventory ]]; then
      ingress_inventory=$(kubectl --context "$context" -n kube-system \
        get configmap lampyr-install \
        -o 'jsonpath={.data.ingress\.azure\.resources}' 2>/dev/null) ||
        ingress_inventory=
    fi
    if "$repo_root/build/ly" cluster uninstall \
      --provider azure \
      --provider-config "$project/provider.json" \
      --name "$cluster" \
      --workspace "$project" \
      --approve-provider-manifests >/dev/null; then
      uninstalled=true
    else
      cleanup_failed
      remaining_resources+=("Lampyr installation $cluster")
    fi
  fi
  if [[ -n $installation_id ]]; then
    if records=$(az network dns record-set a list \
        --subscription "$zone_subscription" \
        --resource-group "$zone_group" \
        --zone-name "$zone_name" -o json); then
      owned_records=$(jq -r --arg owner "$installation_id" \
        '.[] | select(.metadata["lampyr-installation-id"] == $owner) | [.name,.etag] | @tsv' \
        <<<"$records") || {
        cleanup_failed
        remaining_resources+=("owned DNS records in zone $zone_name")
        owned_records=
      }
      while IFS=$'\t' read -r record etag; do
        [[ -z $record ]] && continue
        if [[ -z $etag ]]; then
          cleanup_failed
          remaining_resources+=("DNS record $record.$zone_name")
          continue
        fi
        if ! az network dns record-set a delete \
          --subscription "$zone_subscription" \
          --resource-group "$zone_group" \
          --zone-name "$zone_name" \
          --name "$record" --if-match "$etag" --yes >/dev/null; then
          cleanup_failed
          remaining_resources+=("DNS record $record.$zone_name")
        fi
      done <<<"$owned_records"
    else
      cleanup_failed
      remaining_resources+=("owned DNS records in zone $zone_name")
    fi
    ingress_group="$cluster-ingress-${installation_id:0:10}"
    if ingress_exists=$(az group exists --subscription "$subscription_id" \
      --name "$ingress_group"); then
      if [[ $ingress_exists == true ]]; then
        ingress_cleanup_succeeded=true
        if ingress_group_json=$(az group show --subscription "$subscription_id" \
          --name "$ingress_group" -o json); then
          ingress_owner=$(jq -r '(.tags // {})["lampyr-installation-id"] // ""' \
            <<<"$ingress_group_json") || ingress_owner=
          if [[ $ingress_owner != "$installation_id" ]]; then
            cleanup_failed
            ingress_cleanup_succeeded=false
            remaining_resources+=(
              "resource group $ingress_group is not owned by installation $installation_id"
            )
          fi
        else
          cleanup_failed
          ingress_cleanup_succeeded=false
          remaining_resources+=("resource group $ingress_group ownership")
        fi
        if [[ $ingress_cleanup_succeeded == true ]]; then
          if az group delete --subscription "$subscription_id" --name "$ingress_group" \
            --yes --no-wait >/dev/null; then
            if ! az group wait --deleted --subscription "$subscription_id" \
              --resource-group "$ingress_group" --timeout 1800; then
              cleanup_failed
              remaining_resources+=("resource group $ingress_group")
            fi
          else
            cleanup_failed
            remaining_resources+=("resource group $ingress_group")
          fi
        else
          remaining_resources+=("resource group $ingress_group")
        fi
      fi
    else
      cleanup_failed
      remaining_resources+=("resource group $ingress_group")
    fi
  elif [[ $uninstalled == false && $install_attempted == true ]]; then
    cleanup_failed
    if [[ ! -f $installation_record ]]; then
      remaining_resources+=("installation state $installation_record")
    fi
    remaining_resources+=("resource group matching $cluster-ingress-*")
    remaining_resources+=("owned DNS records in zone $zone_name (installation id unavailable)")
    remaining_resources+=(
      "resource group $resource_group ownership (installation id unavailable)"
    )
  fi
  if [[ $install_attempted == true && -n $installation_id ]]; then
    if cluster_group_exists=$(az group exists --subscription "$subscription_id" \
      --name "$resource_group"); then
      if [[ $cluster_group_exists == true ]]; then
        if cluster_group_json=$(az group show --subscription "$subscription_id" \
          --name "$resource_group" -o json); then
          cluster_owner=$(jq -r '(.tags // {})["lampyr-installation-id"] // ""' \
            <<<"$cluster_group_json") || cluster_owner=
        else
          cluster_owner=
        fi
        if [[ $cluster_owner != "$installation_id" ]]; then
          cleanup_failed
          remaining_resources+=(
            "resource group $resource_group is not owned by installation $installation_id"
          )
        elif az group delete --subscription "$subscription_id" --name "$resource_group" \
          --yes --no-wait >/dev/null; then
          if ! az group wait --deleted --subscription "$subscription_id" \
            --resource-group "$resource_group" --timeout 1800; then
            cleanup_failed
            remaining_resources+=("resource group $resource_group")
          fi
        else
          cleanup_failed
          remaining_resources+=("resource group $resource_group")
        fi
      fi
    else
      cleanup_failed
      remaining_resources+=("resource group $resource_group")
    fi
  fi
  if [[ ${sentinel_created:-false} == true ]]; then
    if ! remove_sentinel_record; then
      cleanup_failed
      remaining_resources+=("unowned DNS sentinel $sentinel_record.$zone_name")
    fi
  fi
  if [[ $cleanup_succeeded == true ]]; then
    rm -rf "$project"
  else
    echo "retained Azure ingress test workspace: $project" >&2
    if ((${#remaining_resources[@]})); then
      printf 'cleanup still requires: %s\n' "${remaining_resources[@]}" >&2
    fi
  fi
  exit "$status"
}
trap cleanup EXIT

existing_sentinel=$(
  az network dns record-set a list \
    --subscription "$zone_subscription" \
    --resource-group "$zone_group" \
    --zone-name "$zone_name" -o json |
    jq -r --arg name "$sentinel_record" \
      '.[] | select(.name == $name) | .name'
)
if [[ -n $existing_sentinel ]]; then
  echo "unowned DNS sentinel already exists: $sentinel_record.$zone_name" >&2
  exit 1
fi
az network dns record-set a create \
  --subscription "$zone_subscription" \
  --resource-group "$zone_group" \
  --zone-name "$zone_name" \
  --name "$sentinel_record" \
  --ttl 300 \
  --if-none-match '*' \
  --metadata "lampyr-e2e-sentinel=$sentinel_owner" >/dev/null
sentinel_created=true
az network dns record-set a add-record \
  --subscription "$zone_subscription" \
  --resource-group "$zone_group" \
  --zone-name "$zone_name" \
  --record-set-name "$sentinel_record" \
  --ipv4-address "$sentinel_ip" >/dev/null
sentinel_json=$(sentinel_record_json)
sentinel_expected=$(
  jq -cS '{aRecords:(.aRecords // []),metadata:(.metadata // {}),ttl:.ttl}' \
    <<<"$sentinel_json"
)
sentinel_etag=$(jq -er .etag <<<"$sentinel_json")

phase "building Azure provider and CLI"
just --justfile "$repo_root/Justfile" build-ly azure::build
prepare_fiberd_template_tools "$repo_root"
"$repo_root/build/ly" scaffold workspace "$project" >/dev/null

jq -n \
  --arg subscription "$subscription_id" \
  --arg group "$resource_group" \
  --arg location "$location" \
  --arg domain "$domain" \
  --arg zone "$zone_id" \
  --arg email "$email" \
  --arg fiberd "$fiberd_image" \
  --arg router "$router_image" \
  --arg node_setup "$node_setup_image" \
  --arg node_vm_size "$node_vm_size" \
  --arg authentication_mode "$authentication_mode" \
  --arg controller_manifest "$controller_manifest" \
  --arg grant_image "$grant_image" \
  --arg helper_image "$helper_image" \
  --arg templates "$template_repository" \
  '{
    subscriptionId:$subscription,
    resourceGroupName:$group,
    location:$location,
    domain:$domain,
    ingress:{
      azureDnsZoneResourceId:$zone,
      tls:{mode:"acme",email:$email,issuer:"letsencrypt-prod"}
    },
    fiberdImage:$fiberd,
    routerImage:$router,
    nodeSetupImage:$node_setup,
    nodeVmSize:$node_vm_size,
    authenticationMode:$authentication_mode,
    managedEntra:true,
    controllerManifest:$controller_manifest,
    grantImage:$grant_image,
    helperImage:$helper_image,
    zygoteRegistries:[$templates]
  }' >"$project/provider.json"

phase "installing production ingress"
install_attempted=true
timeout 75m "$repo_root/build/ly" cluster install \
  --provider azure \
  --provider-config "$project/provider.json" \
  --workspace "$project" \
  --name "$cluster" \
  --approve-provider-manifests

service="readiness-${suffix,,}"
grep -Fqx 'name: app' "$project/services/app/lampyr.yaml"
grep -Fqx '  - app' "$project/lampyr.workspace.yaml"
sed -i "s/^name: app$/name: $service/" "$project/services/app/lampyr.yaml"
sed -i "s/^  - app$/  - $service/" "$project/lampyr.workspace.yaml"
"$repo_root/build/ly" build "$project/services/app"
"$repo_root/build/ly" push --image "$service_image" "$project/services/app"
"$repo_root/build/ly" deploy --context "$context" \
  --image "$service_image" "$project/services/app"

ready_certificate() {
  local hostname=$1
  local certificates=
  local certificate=
  for _ in $(seq 1 180); do
    certificates=$(kubectl --context "$context" -n default \
      get certificates.cert-manager.io --output json 2>/dev/null || true)
    [[ -n $certificates ]] || certificates='{"items":[]}'
    certificate=$(jq -ce --arg hostname "$hostname" '
      [.items[]?
        | select((.spec.dnsNames // []) | index($hostname))
        | select(any(.status.conditions[]?; .type == "Ready" and .status == "True"))]
      | if length == 1 then .[0] else empty end
    ' <<<"$certificates" 2>/dev/null || true)
    [[ -n $certificate ]] && break
    sleep 5
  done
  if [[ -z $certificate ]]; then
    echo "no ready exact-host Certificate was created for $hostname" >&2
    printf '%s\n' "$certificates" >&2
    return 1
  fi
  printf '%s\n' "$certificate"
}

certificate_serial() {
  local hostname=$1
  local certificate
  certificate=$(kubectl --context "$context" -n default \
    get certificates.cert-manager.io --output json |
    jq -ce --arg hostname "$hostname" '
      [.items[]?
        | select((.spec.dnsNames // []) | index($hostname))
        | select(any(.status.conditions[]?; .type == "Ready" and .status == "True"))]
      | if length == 1 then .[0] else empty end
    ')
  kubectl --context "$context" -n default get secret \
    "$(jq -r .spec.secretName <<<"$certificate")" \
    -o jsonpath='{.data.tls\.crt}' |
    base64 --decode |
    openssl x509 -noout -serial
}

endpoint_serial() {
  local hostname=$1
  timeout 15s openssl s_client \
    -connect "$hostname:443" \
    -servername "$hostname" </dev/null 2>/dev/null |
    openssl x509 -noout -serial
}

trusted_https() {
  local hostname=$1
  curl --fail --silent --show-error --max-time 30 \
    --retry 60 --retry-all-errors --retry-delay 5 --retry-max-time 600 \
    --output /dev/null "https://$hostname/"
}

phase "checking trusted TLS and wildcard DNS"
hostname="$service.default.$domain"
certificate=$(ready_certificate "$hostname")
certificate_name=$(jq -r .metadata.name <<<"$certificate")
secret_name=$(jq -r .spec.secretName <<<"$certificate")
kubectl --context "$context" -n default get secret "$secret_name" \
  -o 'jsonpath={.data.tls\.crt}' | base64 --decode >"$project/service.crt"
if openssl x509 -in "$project/service.crt" -noout -ext subjectAltName |
  grep -Fq 'DNS:*'; then
  echo "Certificate for $hostname contains a wildcard SAN" >&2
  exit 1
fi
openssl x509 -in "$project/service.crt" -noout -checkhost "$hostname" >/dev/null
trusted_https "$hostname"
ingress_inventory=$(kubectl --context "$context" -n kube-system get configmap lampyr-install \
  -o 'jsonpath={.data.ingress\.azure\.resources}')
ingress_group=$(jq -er .resourceGroup <<<"$ingress_inventory")
first_serial=$(certificate_serial "$hostname")

phase "forcing certificate reconciliation"
kubectl --context "$context" -n default delete secret "$secret_name"
for _ in $(seq 1 180); do
  serial=$(certificate_serial "$hostname" 2>/dev/null || true)
  if [[ -n $serial && $serial != "$first_serial" ]]; then
    break
  fi
  sleep 5
done
[[ -n ${serial:-} && $serial != "$first_serial" ]]
for _ in $(seq 1 180); do
  served_serial=$(endpoint_serial "$hostname" 2>/dev/null || true)
  [[ $served_serial == "$serial" ]] && break
  sleep 5
done
[[ ${served_serial:-} == "$serial" ]]
trusted_https "$hostname"
"$repo_root/build/ly" cluster health --provider azure --name "$cluster" --context "$context"

phase "changing the Knative domain"
jq --arg domain "$changed_domain" '.domain=$domain' \
  "$project/provider.json" >"$project/provider.changed.json"
mv "$project/provider.changed.json" "$project/provider.json"
secret_preserved=true
timeout 30m "$repo_root/build/ly" cluster install \
  --provider azure \
  --provider-config "$project/provider.json" \
  --workspace "$project" \
  --name "$cluster" \
  --approve-provider-manifests &
install_pid=$!
while kill -0 "$install_pid" 2>/dev/null; do
  if ! kubectl --context "$context" -n default get secret "$secret_name" \
    --output name >/dev/null 2>&1; then
    secret_preserved=false
  fi
  sleep 5
done
wait "$install_pid"
[[ $secret_preserved == true ]]
changed_hostname="$service.default.$changed_domain"
changed_certificate=$(ready_certificate "$changed_hostname")
certificate_name=$(jq -r .metadata.name <<<"$changed_certificate")
changed_secret=$(jq -r .spec.secretName <<<"$changed_certificate")
kubectl --context "$context" -n default get secret "$changed_secret" \
  -o 'jsonpath={.data.tls\.crt}' | base64 --decode >"$project/changed-service.crt"
if openssl x509 -in "$project/changed-service.crt" -noout -ext subjectAltName |
  grep -Fq 'DNS:*'; then
  echo "Certificate for $changed_hostname contains a wildcard SAN" >&2
  exit 1
fi
openssl x509 -in "$project/changed-service.crt" -noout \
  -checkhost "$changed_hostname" >/dev/null
changed_serial=$(certificate_serial "$changed_hostname")
[[ $changed_serial != "$serial" ]]
records_after_change=$(az network dns record-set a list \
  --subscription "$zone_subscription" \
  --resource-group "$zone_group" \
  --zone-name "$zone_name" \
  --query '[].name' -o tsv)
for retired in "$old_record" "$(default_record "$old_record")"; do
  if [[ $retired != "$new_record" &&
    $retired != "$(default_record "$new_record")" ]]; then
    if grep -Fqx "$retired" <<<"$records_after_change"; then
      echo "retired DNS record remains after domain change: $retired" >&2
      exit 1
    fi
  fi
done
trusted_https "$changed_hostname"
assert_sentinel_unchanged "domain reconciliation"

if [[ $keep_resources == 1 ]]; then
  remove_sentinel_record
  trap - EXIT
  phase "Azure ingress integration succeeded; retaining resources"
  printf 'workspace %s\ncluster %s\ncontext %s\nurl https://%s/\n' \
    "$project" "$cluster" "$context" "$changed_hostname"
  exit 0
fi

phase "uninstalling and checking owned cleanup"
"$repo_root/build/ly" delete --context "$context" "$project/services/app"
certificate_remaining=
for _ in $(seq 1 60); do
  certificate_remaining=$(kubectl --context "$context" -n default get \
    "certificates.cert-manager.io/$certificate_name" \
    --ignore-not-found --output name)
  if [[ -z $certificate_remaining ]]; then
    break
  fi
  sleep 5
done
if [[ -n $certificate_remaining ]]; then
  echo "Service Certificate remains after deleting the Knative Service" >&2
  exit 1
fi
secret_remaining=
for _ in $(seq 1 60); do
  secret_remaining=
  for secret in "$secret_name" "$changed_secret"; do
    current=$(kubectl --context "$context" -n default get "secret/$secret" \
      --ignore-not-found --output name)
    [[ -z $current ]] || secret_remaining+="$current "
  done
  [[ -n $secret_remaining ]] || break
  sleep 5
done
if [[ -n $secret_remaining ]]; then
  echo "Service TLS Secret remains after deleting the Knative Service: $secret_remaining" >&2
  exit 1
fi
"$repo_root/build/ly" cluster uninstall \
  --provider azure \
  --provider-config "$project/provider.json" \
  --name "$cluster" \
  --context "$context" \
  --approve-provider-manifests
uninstalled=true
az resource show --ids "$zone_id" >/dev/null
remaining_records=$(az network dns record-set a list \
  --subscription "$zone_subscription" \
  --resource-group "$zone_group" \
  --zone-name "$zone_name" \
  --query '[].name' -o tsv)
for record in "$old_record" "$(default_record "$old_record")" \
  "$new_record" "$(default_record "$new_record")"; do
  if grep -Fqx "$record" <<<"$remaining_records"; then
    echo "owned DNS record remains: $record" >&2
    exit 1
  fi
done
assert_sentinel_unchanged "uninstall"
remove_sentinel_record
if [[ $(az group exists --subscription "$subscription_id" \
  --name "$ingress_group") != false ]]; then
  echo "owned ingress resource group remains: $ingress_group" >&2
  exit 1
fi
kubectl --context "$context" get namespace kube-system >/dev/null
certificate_crd=$(
  kubectl --context "$context" get crd/certificates.cert-manager.io \
    --ignore-not-found --output name
)
if [[ -n $certificate_crd ]]; then
  remaining_tls_resources=$(
    kubectl --context "$context" get \
      clusterissuers.cert-manager.io/letsencrypt-prod \
      --ignore-not-found -o name
  )
  if [[ -n $remaining_tls_resources ]]; then
    echo "owned ingress Issuer remains after uninstall" >&2
    exit 1
  fi
else
  cert_manager_namespace=$(
    kubectl --context "$context" get namespace/cert-manager \
      --ignore-not-found --output name
  )
fi
if [[ -n ${cert_manager_namespace:-} ]]; then
  echo "cert-manager namespace remains without its Certificate CRD" >&2
  exit 1
fi
phase "Azure ingress integration succeeded"
