// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

package servingrevision

import (
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"

	"github.com/hyperlight-dev/lampyr/internal/fiberdintegration"
)

type homeResources struct {
	deployment appsv1.Deployment
	grants     corev1.Secret
	policy     networkingv1.NetworkPolicy
	service    corev1.Service
	mirrorRole rbacv1.Role
	podsRole   rbacv1.Role
}

// homeManifest decodes k8s/fiber-home.yaml, refusing fields Kubernetes
// does not know.
func homeManifest(t *testing.T) (resources homeResources) {
	t.Helper()
	manifest, err := os.Open("../../k8s/fiber-home.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer manifest.Close()
	decoder := utilyaml.NewYAMLOrJSONDecoder(manifest, 4096)
	for {
		var resource unstructured.Unstructured
		if err := decoder.Decode(&resource); errors.Is(err, io.EOF) {
			return resources
		} else if err != nil {
			t.Fatal(err)
		}
		var typed any
		switch resource.GetKind() {
		case "Deployment":
			typed = &resources.deployment
		case "Secret":
			typed = &resources.grants
		case "NetworkPolicy":
			typed = &resources.policy
		case "Service":
			typed = &resources.service
		case "Role":
			switch resource.GetName() {
			case "lampyr-home-mirror-grants":
				typed = &resources.mirrorRole
			case "lampyr-home-pods":
				typed = &resources.podsRole
			default:
				continue
			}
		default:
			continue
		}
		if err := runtime.DefaultUnstructuredConverter.FromUnstructuredWithValidation(resource.Object, typed, true); err != nil {
			t.Fatalf("%s %s: %v", resource.GetKind(), resource.GetName(), err)
		}
	}
}

// k8s/fiber-home.yaml deploys the Home that homeMode: shared points every
// grant at when no coordinate is set, so the two must name the same things.
func TestHomeManifestMatchesTheDefaultCoordinates(t *testing.T) {
	home, err := parseSharedHome(map[string]string{"homeMode": "shared"})
	if err != nil {
		t.Fatal(err)
	}
	manifest := homeManifest(t)
	deployment, grants, policy, service, mirrorRole := manifest.deployment, manifest.grants, manifest.policy, manifest.service, manifest.mirrorRole

	secret := home["grantsSecret"].(map[string]any)
	if grants.Name != secret["name"] || grants.Namespace != secret["namespace"] || len(grants.Data)+len(grants.StringData) != 0 {
		t.Errorf("grants Secret = %s/%s, want an empty %v", grants.Namespace, grants.Name, secret)
	}
	if grants.Labels["fiberd.io/shared-home"] != "true" || grants.Annotations["fiberd.io/node-id"] != home["nodeID"] ||
		grants.Annotations["fiberd.io/allowed-namespaces"] != "default" {
		t.Errorf("grants Secret does not opt in: labels %v, annotations %v", grants.Labels, grants.Annotations)
	}

	if deployment.Namespace != secret["namespace"] {
		t.Errorf("Home runs in %s, its grants Secret is in %s", deployment.Namespace, secret["namespace"])
	}
	selector := map[string]string{}
	for key, value := range home["podSelector"].(map[string]any) {
		selector[key] = value.(string)
	}
	if !reflect.DeepEqual(deployment.Spec.Template.Labels, selector) || !reflect.DeepEqual(policy.Spec.PodSelector.MatchLabels, selector) {
		t.Errorf("Home's Pod labels %v and NetworkPolicy %v, want %v", deployment.Spec.Template.Labels, policy.Spec.PodSelector.MatchLabels, selector)
	}
	if from := policy.Spec.Ingress[0].From; len(from) != 1 || from[0].NamespaceSelector == nil ||
		from[0].NamespaceSelector.MatchLabels[corev1.LabelMetadataName] != systemNamespace ||
		from[0].PodSelector.MatchLabels["app"] != "fiber-router" {
		t.Errorf("NetworkPolicy admits %+v, not the router alone", from)
	}
	pod := deployment.Spec.Template.Spec
	fiberd := pod.Containers[0]
	if !slices.Contains(fiberd.Args, "-node-id="+home["nodeID"].(string)) {
		t.Errorf("Home's node ID is not %v: %v", home["nodeID"], fiberd.Args)
	}
	router, err := os.ReadFile("../../cmd/fiber-router/main.go")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(fiberd.Args, func(arg string) bool {
		issuer, found := strings.CutPrefix(arg, "-issuer=")
		return found && strings.Contains(string(router), `"`+issuer+`"`)
	}) {
		t.Errorf("Home's issuer is not the router's: %v", fiberd.Args)
	}
	if !slices.Contains(fiberd.Env, corev1.EnvVar{Name: "LAMPYR_HELPER_NETNS", Value: "1"}) {
		t.Error("Home's helpers do not get a network namespace each")
	}
	pins, err := os.ReadFile("../../upstream/pins.env")
	if err != nil {
		t.Fatal(err)
	}
	if pod.InitContainers[1].Name != "prepare" || len(pod.InitContainers) != 3 {
		t.Fatalf("init containers changed: %v", pod.InitContainers)
	}
	for _, container := range []corev1.Container{pod.InitContainers[1], fiberd} {
		if !strings.Contains(string(pins), "FIBERD_IMAGE="+container.Image+"\n") {
			t.Errorf("container %s runs %s, not the pinned fiberd", container.Name, container.Image)
		}
	}
	for _, volume := range pod.Volumes {
		switch volume.Name {
		case "fiberd-grants":
			if volume.EmptyDir == nil || volume.EmptyDir.Medium != corev1.StorageMediumMemory {
				t.Errorf("grants volume = %+v, want memory the mirror writes", volume.VolumeSource)
			}
		case "fiberd-tls":
			names := volume.CSI.VolumeAttributes["csi.cert-manager.io/dns-names"]
			if want := home["serverName"].(string); names != want+","+want+".cluster.local" {
				t.Errorf("Home's certificate names %s, want %s", names, want)
			}
		}
	}

	// The router finds the Home's Pods by the name their certificate has.
	if name := service.Name + "." + service.Namespace + ".svc"; name != home["serverName"] || name != fiberdintegration.DefaultSharedHome {
		t.Errorf("Service %s does not carry the server name %v the router follows", name, home["serverName"])
	}
	if service.Spec.ClusterIP != corev1.ClusterIPNone || !service.Spec.PublishNotReadyAddresses || !reflect.DeepEqual(service.Spec.Selector, selector) {
		t.Errorf("Service does not list every Pod of the Home: %+v", service.Spec)
	}

	mirror := pod.InitContainers[2]
	grantsRef := deployment.Namespace + "/" + grants.Name
	dir := ""
	for _, arg := range mirror.Args {
		if value, found := strings.CutPrefix(arg, "-dir="); found {
			dir = value
		}
	}
	if !slices.Contains(mirror.Args, "-secret="+grantsRef) || !slices.Contains(mirror.Args, "-home="+home["serverName"].(string)) ||
		!slices.Contains(fiberd.Args, "-grants-dir="+dir) {
		t.Errorf("mirror-grants %v does not deliver %s to fiberd %v", mirror.Args, grantsRef, fiberd.Args)
	}
	if mirror.RestartPolicy == nil || *mirror.RestartPolicy != corev1.ContainerRestartPolicyAlways {
		t.Error("mirror-grants is not a sidecar, so the Pod waits for it to end")
	}
	if probe := mirror.ReadinessProbe; probe == nil || probe.HTTPGet == nil || probe.HTTPGet.Path != "/readyz" ||
		probe.HTTPGet.Port.String() != mirror.Ports[0].Name || !slices.Contains(mirror.Args, fmt.Sprintf("-listen=:%d", mirror.Ports[0].ContainerPort)) {
		t.Errorf("a new Home does not wait for its grants to be warm: %+v", probe)
	}
	security := mirror.SecurityContext
	if *security.AllowPrivilegeEscalation || !*security.ReadOnlyRootFilesystem || len(security.Capabilities.Add) != 0 ||
		!slices.Equal(security.Capabilities.Drop, []corev1.Capability{"ALL"}) || *security.RunAsUser != 0 {
		t.Errorf("mirror-grants runs as %+v", security)
	}
	if rules := mirrorRole.Rules; len(rules) != 1 || !reflect.DeepEqual(rules[0], rbacv1.PolicyRule{
		APIGroups: []string{""}, Resources: []string{"secrets"}, ResourceNames: []string{grants.Name}, Verbs: []string{"get", "watch"},
	}) {
		t.Errorf("mirror-grants may %+v, want to read the one Secret", rules)
	}
	if rules := manifest.podsRole.Rules; len(rules) != 1 || !reflect.DeepEqual(rules[0], rbacv1.PolicyRule{
		APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"list"},
	}) {
		t.Errorf("the serving controller may %+v, want to list the Home's Pods", rules)
	}
}

// The default limits on Revisions and parked sessions must fit the Pod's own.
func TestSharedHomeDefaultsFitItsManifest(t *testing.T) {
	pod := homeManifest(t).deployment.Spec.Template.Spec
	fiberd := pod.Containers[0]
	ceiling := int64(0)
	for _, arg := range fiberd.Args {
		if value, found := strings.CutPrefix(arg, "-grant-ceiling="); found {
			ceiling, _ = strconv.ParseInt(value, 10, 64)
		}
	}
	const fiberdMemory = int64(1) << 30
	memory := fiberd.Resources.Limits.Memory().Value()
	if ceiling == 0 || defaultSharedHomeMaxRevisions*ceiling+fiberdMemory > memory {
		t.Errorf("%d Revisions of %d bytes and fiberd do not fit %d bytes of memory", defaultSharedHomeMaxRevisions, ceiling, memory)
	}
	// The pulled template and the snapshot opened from it: about 300 MiB
	// each for Node.js, with room for a larger one, its log and scratch.
	const template = int64(1) << 30
	disk := fiberd.Resources.Limits.StorageEphemeral().Value()
	if need := defaultSharedHomeMaxRevisions * (template + defaultSharedHomeParkBudget); need > disk {
		t.Errorf("%d Revisions need %d bytes of disk, the Home has %d", defaultSharedHomeMaxRevisions, need, disk)
	}
}

// The AppArmor profile confines the helper by its path, so a helper anywhere
// else would run as fiberd does, beside its keys.
func TestAppArmorProfileConfinesTheHelper(t *testing.T) {
	profile, err := os.ReadFile("../../k8s/apparmor/lampyr-home")
	if err != nil {
		t.Fatal(err)
	}
	fiberd := homeManifest(t).deployment.Spec.Template.Spec.Containers[0]
	if name := *fiberd.SecurityContext.AppArmorProfile.LocalhostProfile; !strings.Contains(string(profile), "\nprofile "+name+" ") {
		t.Errorf("the Home runs under %s, which the file does not define", name)
	}
	for _, arg := range fiberd.Args {
		if helper, found := strings.CutPrefix(arg, "-hyperlight-helper="); found {
			// /var/run is a link to /run, and the kernel matches the target.
			for _, path := range []string{helper, strings.TrimPrefix(helper, "/var")} {
				if !strings.Contains(string(profile), "\n  "+path+" cx -> helper,\n") {
					t.Errorf("the profile does not confine %s", path)
				}
			}
			return
		}
	}
	t.Fatal("the Home names no helper")
}
