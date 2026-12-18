// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

package servingrevision

import (
	"context"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/cache"
	"knative.dev/pkg/controller"
	"knative.dev/pkg/logging"
	servingv1 "knative.dev/serving/pkg/apis/serving/v1"
	servinglisters "knative.dev/serving/pkg/client/listers/serving/v1"

	"github.com/hyperlight-dev/lampyr/internal/project"
	"github.com/hyperlight-dev/lampyr/internal/sharedhome"
)

func sharedRevision(annotations map[string]string) *servingv1.Revision {
	concurrency := int64(1)
	revision := &servingv1.Revision{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "demo-00001",
			Namespace: "default",
			UID:       "revision-uid",
			Labels: map[string]string{
				"serving.knative.dev/service":       "demo",
				"serving.knative.dev/configuration": "demo",
			},
			Annotations: map[string]string{templateAnnotation: "registry.example/app@sha256:" + digest},
		},
		Spec: servingv1.RevisionSpec{
			ContainerConcurrency: &concurrency,
			PodSpec: corev1.PodSpec{Containers: []corev1.Container{{
				Name:  "user-container",
				Image: "registry.example/app@sha256:" + digest,
			}}},
		},
	}
	for key, value := range annotations {
		revision.Annotations[key] = value
	}
	return revision
}

// sharedReconciler runs against an installation with extra lampyr-install
// data, and returns the fakes so a test can see what was read and written.
func sharedReconciler(t *testing.T, data map[string]string, objects ...runtime.Object) (*Reconciler, *fake.Clientset, *dynamicfake.FakeDynamicClient) {
	t.Helper()
	install := map[string]string{"grantImage": "fiberd", "helperImage": "helper", "templateRepository": "registry.example/app"}
	for key, value := range data {
		install[key] = value
	}
	kube := fake.NewSimpleClientset(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "lampyr-install", Namespace: "kube-system"},
		Data:       install,
	}, routerCertificate(t, newKey(t)), homePod("10.0.0.1", corev1.ConditionTrue))
	ctx := context.Background()
	impl := controller.NewContext(ctx, nopReconciler{}, controller.ControllerOptions{Logger: logging.FromContext(ctx)})
	t.Cleanup(impl.WorkQueue().ShutDown)
	dynamic := grantsClient(objects...)
	return &Reconciler{kube: kube, impl: impl, dynamic: dynamic, warmGrants: warmEverywhere, revisions: revisionLister(t), configurations: configurationLister(t)}, kube, dynamic
}

func revisionLister(t *testing.T, revisions ...*servingv1.Revision) servinglisters.RevisionLister {
	t.Helper()
	indexer := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc})
	for _, revision := range revisions {
		if err := indexer.Add(revision); err != nil {
			t.Fatal(err)
		}
	}
	return servinglisters.NewRevisionLister(indexer)
}

func configurationLister(t *testing.T, configurations ...*servingv1.Configuration) servinglisters.ConfigurationLister {
	t.Helper()
	indexer := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc})
	for _, configuration := range configurations {
		if err := indexer.Add(configuration); err != nil {
			t.Fatal(err)
		}
	}
	return servinglisters.NewConfigurationLister(indexer)
}

// homePod is a Pod of the shared Home at address.
func homePod(address string, ready corev1.ConditionStatus) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "home-" + address, Namespace: "lampyr-home", Labels: map[string]string{"app.kubernetes.io/name": "lampyr-home"}},
		Status:     corev1.PodStatus{PodIP: address, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: ready}}},
	}
}

func warmEverywhere(_ context.Context, _ string, uids ...string) (sharedhome.Warm, error) {
	return sharedhome.Warm{Homes: map[string][]string{"10.0.0.1": uids}}, nil
}

func sharedGrant(t *testing.T, reconciler *Reconciler, revision *servingv1.Revision) *unstructured.Unstructured {
	t.Helper()
	home, err := reconciler.homeConfiguration(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	spec, err := validateRevision(revision)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := desiredCapacityGrant(revision, spec, home)
	if err != nil {
		t.Fatal(err)
	}
	return grant
}

func TestSharedHomeGrantNamesTheHomeInsteadOfAPod(t *testing.T) {
	reconciler, _, _ := sharedReconciler(t, map[string]string{"homeMode": "shared", "endpointMode": "handoff", "handoffKeySecret": "tenant-key"})
	grant := sharedGrant(t, reconciler, sharedRevision(nil))
	spec := grant.Object["spec"].(map[string]any)
	want := map[string]any{
		"nodeID":       "lampyr-home",
		"grantsSecret": map[string]any{"namespace": "lampyr-home", "name": "lampyr-home-grants"},
		"podSelector":  map[string]any{"app.kubernetes.io/name": "lampyr-home"},
		"serverName":   "fiberd-lampyr-home.lampyr-home.svc",
	}
	if !reflect.DeepEqual(spec["home"], want) {
		t.Errorf("spec.home = %v, want %v", spec["home"], want)
	}
	for _, key := range []string{"podTemplate", "helperImage", "handoffKeySecretName"} {
		if _, found := spec[key]; found {
			t.Errorf("shared grant sets spec.%s, which belongs to the Home's own Deployment", key)
		}
	}
	dedicated := sharedGrant(t, mustReconciler(t, map[string]string{"endpointMode": "handoff"}), sharedRevision(nil)).Object["spec"].(map[string]any)
	for _, key := range []string{"zygote", "fibers", "writeBudget", "callerThumbprint", "runtime", "endpointMode"} {
		if key == "callerThumbprint" {
			if spec[key] == "" || spec[key] == nil {
				t.Errorf("shared grant has no spec.%s", key)
			}
			continue
		}
		if !reflect.DeepEqual(spec[key], dedicated[key]) {
			t.Errorf("spec.%s = %v, want the dedicated grant's %v", key, spec[key], dedicated[key])
		}
	}
}

func mustReconciler(t *testing.T, data map[string]string) *Reconciler {
	t.Helper()
	reconciler, _, _ := sharedReconciler(t, data)
	return reconciler
}

// homeMode dedicated, the default, writes exactly the grant it wrote
// before shared Homes existed.
func TestDedicatedHomeModeWritesTheSameGrant(t *testing.T) {
	revision := sharedRevision(map[string]string{bindingsAnnotation: "processor"})
	key := newKey(t)
	grants := make([]*unstructured.Unstructured, 0, 2)
	for _, mode := range []string{"", "dedicated"} {
		kube := fake.NewSimpleClientset(&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: "lampyr-install", Namespace: "kube-system"},
			Data:       map[string]string{"grantImage": "fiberd", "helperImage": "helper", "homeMode": mode},
		}, routerCertificate(t, key))
		grants = append(grants, sharedGrant(t, &Reconciler{kube: kube}, revision))
	}
	if !reflect.DeepEqual(grants[0], grants[1]) {
		t.Fatalf("homeMode dedicated wrote %v, want %v", grants[1], grants[0])
	}
	if _, found, _ := unstructured.NestedFieldNoCopy(grants[0].Object, "spec", "home"); found {
		t.Fatal("a dedicated grant names a shared Home")
	}
	if _, found, _ := unstructured.NestedMap(grants[0].Object, "spec", "podTemplate"); !found {
		t.Fatal("a dedicated grant has no podTemplate")
	}
}

func TestSharedHomeCoordinatesAreConfigurableAndChecked(t *testing.T) {
	reconciler, _, _ := sharedReconciler(t, map[string]string{
		"homeMode": "shared", "sharedHomeNamespace": "homes", "sharedHomeNodeID": "home-a",
		"sharedHomeGrantsSecret": "home-a-grants", "sharedHomeName": "home-a",
	})
	home, err := reconciler.homeConfiguration(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"nodeID":       "home-a",
		"grantsSecret": map[string]any{"namespace": "homes", "name": "home-a-grants"},
		"podSelector":  map[string]any{"app.kubernetes.io/name": "home-a"},
		"serverName":   "fiberd-home-a.homes.svc",
	}
	if !reflect.DeepEqual(home.shared, want) {
		t.Fatalf("shared Home = %v, want %v", home.shared, want)
	}
	for _, data := range []map[string]string{
		{"homeMode": "pooled"},
		{"homeMode": "shared", "sharedHomeNamespace": "Not A Namespace"},
		{"homeMode": "shared", "sharedHomeGrantsSecret": "bad/name"},
		{"homeMode": "shared", "sharedHomeName": "bad name"},
		{"homeMode": "shared", "sharedHomeServerName": "bad name"},
	} {
		if _, err := mustReconciler(t, data).homeConfiguration(context.Background()); err == nil {
			t.Errorf("installation metadata %v was accepted", data)
		}
	}
}

// A Revision with service bindings is refused on a shared Home, before any
// grant is written, and a dedicated Home still serves it.
func TestSharedHomeRejectsServiceBindings(t *testing.T) {
	annotations := map[string]string{bindingsAnnotation: "processor, store"}
	revision := sharedRevision(annotations)
	reconciler, _, dynamic := sharedReconciler(t, map[string]string{"homeMode": "shared"})
	if err := reconciler.ReconcileKind(context.Background(), revision); err != nil {
		t.Fatal(err)
	}
	condition := revision.Status.GetCondition(servingv1.RevisionConditionResourcesAvailable)
	if condition == nil || condition.Status != corev1.ConditionFalse || condition.Reason != "ServiceBindingsUnsupported" ||
		!strings.Contains(condition.Message, "processor, store") {
		t.Fatalf("ResourcesAvailable = %+v, want the bindings refused by name", condition)
	}
	for _, action := range dynamic.Actions() {
		if action.GetVerb() != "get" {
			t.Fatalf("refused Revision wrote a CapacityGrant: %v", action)
		}
	}

	dedicated := sharedRevision(annotations)
	reconciler, _, dynamic = sharedReconciler(t, nil)
	if err := reconciler.ReconcileKind(context.Background(), dedicated); err != nil {
		t.Fatal(err)
	}
	created := false
	for _, action := range dynamic.Actions() {
		created = created || action.GetVerb() == "create"
	}
	if !created {
		t.Fatalf("dedicated Revision with bindings wrote no grant: %+v", dedicated.Status.Conditions)
	}

	if _, err := validateRevision(sharedRevision(map[string]string{bindingsAnnotation: "Not-A-Name"})); err == nil {
		t.Fatal("an invalid binding name was accepted")
	}
}

// Nothing reconciles a refused Revision when the installation changes, so it
// looks again by itself and is created once the installation would take it.
func TestRefusedRevisionIsTriedAgain(t *testing.T) {
	for _, test := range []struct {
		name, reason  string
		annotations   map[string]string
		before, after map[string]string
	}{
		{"bindings", "ServiceBindingsUnsupported", map[string]string{bindingsAnnotation: "processor"},
			map[string]string{"homeMode": "shared"}, map[string]string{"homeMode": "dedicated"}},
		{"template", "TemplateRepositoryUnsupported", nil,
			map[string]string{"homeMode": "shared", "templateRepository": "registry.example/other"},
			map[string]string{"templateRepository": "registry.example/app"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			revision := sharedRevision(test.annotations)
			reconciler, kube, dynamic := sharedReconciler(t, test.before)
			core, logs := observer.New(zap.DebugLevel)
			reconciler.impl = controller.NewContext(context.Background(), nopReconciler{}, controller.ControllerOptions{Logger: zap.New(core).Sugar()})
			t.Cleanup(reconciler.impl.WorkQueue().ShutDown)
			if err := reconciler.ReconcileKind(context.Background(), revision); err != nil {
				t.Fatal(err)
			}
			if condition := revision.Status.GetCondition(servingv1.RevisionConditionResourcesAvailable); condition.Reason != test.reason {
				t.Fatalf("ResourcesAvailable = %+v, want %s", condition, test.reason)
			}
			if logs.FilterMessageSnippet("(delay: "+readyResync.String()).Len() != 1 {
				t.Fatalf("Revision was not queued again: %v", logs.All())
			}
			config, err := kube.CoreV1().ConfigMaps("kube-system").Get(context.Background(), "lampyr-install", metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			maps.Copy(config.Data, test.after)
			if _, err := kube.CoreV1().ConfigMaps("kube-system").Update(context.Background(), config, metav1.UpdateOptions{}); err != nil {
				t.Fatal(err)
			}
			if err := reconciler.ReconcileKind(context.Background(), revision); err != nil {
				t.Fatal(err)
			}
			if !createdGrant(dynamic) {
				t.Fatalf("Revision is still refused: %+v", revision.Status.Conditions)
			}
		})
	}
}

func createdGrant(dynamic *dynamicfake.FakeDynamicClient) bool {
	return slices.ContainsFunc(dynamic.Actions(), func(action clienttesting.Action) bool { return action.GetVerb() == "create" })
}

// A grant written to the Home's Secret is not served yet: the Revision is
// Ready once a Ready Pod of the Home holds it warm, and only for as long as
// one does, since callers are sent to no other. When
// the router cannot tell, the Revision stays what it was.
func TestSharedRevisionIsReadyOnlyWhileTheHomeServesIt(t *testing.T) {
	revision := sharedRevision(nil)
	reconciler, kube, _ := sharedReconciler(t, map[string]string{"homeMode": "shared"})
	for address, ready := range map[string]corev1.ConditionStatus{"10.0.0.2": corev1.ConditionTrue, "10.0.0.3": corev1.ConditionFalse} {
		if err := kube.Tracker().Add(homePod(address, ready)); err != nil {
			t.Fatal(err)
		}
	}
	leaving := homePod("10.0.0.4", corev1.ConditionTrue)
	leaving.DeletionTimestamp = &metav1.Time{Time: time.Now()}
	leaving.Finalizers = []string{"test"}
	if err := kube.Tracker().Add(leaving); err != nil {
		t.Fatal(err)
	}
	grant := sharedGrant(t, reconciler, revision)
	grant.SetGeneration(1)
	grant.SetUID("grant-uid")
	grant.Object["status"] = map[string]any{"observedGeneration": int64(1), "conditions": []any{
		map[string]any{"type": "Ready", "status": "True", "reason": "HomeGrantWritten"}}}
	reconciler.dynamic = grantsClient(grant)
	unknown := errors.New("connection refused")
	here, cold := []string{"grant-uid"}, []string{}
	for _, step := range []struct {
		name    string
		homes   map[string][]string
		unheard []string
		err     error
		ready   bool
	}{
		{"the router cannot tell of a new Revision", nil, nil, unknown, false},
		{"no Pod", map[string][]string{}, nil, nil, false},
		{"warming", map[string][]string{"10.0.0.1": cold}, nil, nil, false},
		{"warm on a Pod that is not Ready", map[string][]string{"10.0.0.3": here}, nil, nil, false},
		{"warm on a Pod that is being deleted", map[string][]string{"10.0.0.4": here}, nil, nil, false},
		{"a new Revision, and a Pod that is not heard from", map[string][]string{}, []string{"10.0.0.1"}, nil, false},
		{"warm", map[string][]string{"10.0.0.1": here}, nil, nil, true},
		{"the router cannot tell of a served Revision", nil, nil, unknown, true},
		{"its Pod is not heard from", map[string][]string{"10.0.0.3": cold}, []string{"10.0.0.1"}, nil, true},
		{"warm on the old Pod of a rollout", map[string][]string{"10.0.0.1": here, "10.0.0.2": cold}, nil, nil, true},
		{"the Home lost it", map[string][]string{"10.0.0.2": cold}, nil, nil, false},
		{"the router cannot tell of one that was lost", nil, nil, unknown, false},
		{"warm again", map[string][]string{"10.0.0.2": here}, nil, nil, true},
		{"its Pod is dead", map[string][]string{"10.0.0.2": cold}, []string{"10.0.0.3"}, nil, false},
	} {
		reconciler.warmGrants = func(_ context.Context, serverName string, uids ...string) (sharedhome.Warm, error) {
			if serverName != "fiberd-lampyr-home.lampyr-home.svc" || !slices.Equal(uids, []string{"grant-uid"}) {
				t.Errorf("asked about %v on %s", uids, serverName)
			}
			return sharedhome.Warm{Homes: step.homes, Unheard: step.unheard}, step.err
		}
		if err := reconciler.ReconcileKind(context.Background(), revision); err != nil {
			t.Fatal(err)
		}
		if revision.IsReady() != step.ready {
			t.Fatalf("%s: ready = %v, want %v: %+v", step.name, revision.IsReady(), step.ready, revision.Status.Conditions)
		}
		condition := revision.Status.GetCondition(servingv1.RevisionConditionResourcesAvailable)
		if !step.ready && (condition.Status != corev1.ConditionUnknown || condition.Message == "") {
			t.Fatalf("%s: ResourcesAvailable = %+v, want a wait that says for what", step.name, condition)
		}
	}
}

// With the Home serving, a shared grant is ready from its own conditions; no
// Deployment or Pod of its own is read, as the controller runs none for it.
func TestSharedGrantReadinessReadsItsConditionsAlone(t *testing.T) {
	for _, test := range []struct {
		name       string
		observed   int64
		conditions []any
		reason     string
	}{
		{"ready", 1, []any{map[string]any{"type": "Ready", "status": "True", "reason": "HomeGrantWritten"}}, ""},
		{"stale status", 0, []any{map[string]any{"type": "Ready", "status": "True"}}, "CapacityGrantPending"},
		{"not written yet", 1, []any{map[string]any{"type": "Ready", "status": "False", "reason": "Pending", "message": "grant not written"}}, "CapacityGrantPending"},
		{"refused", 1, []any{map[string]any{"type": "Ready", "status": "False", "reason": "Forbidden", "message": "namespace not allowed"}}, "CapacityGrantFailed"},
		{"not opted in", 1, []any{map[string]any{"type": "Ready", "status": "False", "reason": "HomeNotAllowed"}}, "CapacityGrantFailed"},
		{"no grants Secret", 1, []any{map[string]any{"type": "Ready", "status": "False", "reason": "HomeNotFound"}}, "CapacityGrantFailed"},
		{"full grants Secret", 1, []any{map[string]any{"type": "Ready", "status": "False", "reason": "HomeNotWritable"}}, "CapacityGrantFailed"},
	} {
		t.Run(test.name, func(t *testing.T) {
			revision := sharedRevision(nil)
			reconciler, _, _ := sharedReconciler(t, map[string]string{"homeMode": "shared"})
			grant := sharedGrant(t, reconciler, revision)
			grant.SetGeneration(1)
			grant.Object["status"] = map[string]any{"observedGeneration": test.observed, "conditions": test.conditions}
			reconciler.dynamic = grantsClient(grant)
			kube := reconciler.kube.(*fake.Clientset)
			kube.ClearActions()
			if err := reconciler.ReconcileKind(context.Background(), revision); err != nil {
				t.Fatal(err)
			}
			for _, action := range kube.Actions() {
				if action.GetResource().Resource == "deployments" || action.GetResource().Resource == "pods" && action.GetNamespace() != "lampyr-home" {
					t.Errorf("shared grant read %s", action.GetResource().Resource)
				}
			}
			if test.reason == "" {
				if !revision.IsReady() {
					t.Fatalf("Revision is not ready: %+v", revision.Status.Conditions)
				}
				return
			}
			condition := revision.Status.GetCondition(servingv1.RevisionConditionResourcesAvailable)
			if condition == nil || condition.Reason != test.reason {
				t.Fatalf("ResourcesAvailable = %+v, want %s", condition, test.reason)
			}
		})
	}
}

// spec.home is immutable, so a Revision deployed before homeMode changed
// keeps its grant, and goes on serving, whichever way the mode changed.
func TestChangingHomeModeKeepsExistingGrants(t *testing.T) {
	for _, test := range []struct{ before, after string }{{"dedicated", "shared"}, {"shared", "dedicated"}} {
		t.Run(test.before+" to "+test.after, func(t *testing.T) {
			annotations := map[string]string{}
			if test.before == "dedicated" {
				annotations[bindingsAnnotation] = "processor"
			}
			revision := sharedRevision(annotations)
			reconciler, kube, _ := sharedReconciler(t, map[string]string{"homeMode": test.before})
			grant := sharedGrant(t, reconciler, revision)
			grant.SetGeneration(1)
			grant.Object["status"] = map[string]any{"observedGeneration": int64(1), "conditions": []any{
				map[string]any{"type": "Ready", "status": "True"},
				map[string]any{"type": "Progressing", "status": "True", "reason": "NewReplicaSetAvailable"},
			}}
			if _, err := kube.AppsV1().Deployments("default").Create(context.Background(), &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{Name: "fiberd-demo-00001", Namespace: "default"},
				Status:     appsv1.DeploymentStatus{Replicas: 1, UpdatedReplicas: 1, AvailableReplicas: 1},
			}, metav1.CreateOptions{}); err != nil {
				t.Fatal(err)
			}
			install, err := kube.CoreV1().ConfigMaps("kube-system").Get(context.Background(), "lampyr-install", metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			install.Data["homeMode"] = test.after
			if _, err := kube.CoreV1().ConfigMaps("kube-system").Update(context.Background(), install, metav1.UpdateOptions{}); err != nil {
				t.Fatal(err)
			}
			dynamic := grantsClient(grant)
			reconciler.dynamic = dynamic
			if err := reconciler.ReconcileKind(context.Background(), revision); err != nil {
				t.Fatal(err)
			}
			if !revision.IsReady() {
				t.Fatalf("Revision stopped serving after homeMode changed: %+v", revision.Status.Conditions)
			}
			for _, action := range dynamic.Actions() {
				if action.GetVerb() != "get" {
					t.Fatalf("existing grant was changed: %v", action)
				}
			}
		})
	}
}

// fiberd refuses a grant delivered again under its UID with other claims, so
// neither the installation's settings nor the Revision's annotations may
// change them once the grant is written.
func TestSharedGrantKeepsItsFixedFields(t *testing.T) {
	for _, test := range []struct {
		name          string
		before, after map[string]string
		annotations   map[string]string
		memory        string
	}{
		{name: "endpointMode to handoff", after: map[string]string{"endpointMode": "handoff"}},
		{name: "endpointMode to direct", before: map[string]string{"endpointMode": "handoff"}, after: map[string]string{"endpointMode": "direct"}},
		{name: "max-scale", annotations: map[string]string{"autoscaling.knative.dev/max-scale": "7"}},
		{name: "the Revision's endpoint mode", annotations: map[string]string{endpointModeAnnotation: "handoff"}},
		{name: "memory", memory: "64Mi"},
	} {
		t.Run(test.name, func(t *testing.T) {
			revision := sharedRevision(nil)
			install := func(extra map[string]string) map[string]string {
				data := map[string]string{"homeMode": "shared"}
				maps.Copy(data, extra)
				return data
			}
			reconciler, kube, _ := sharedReconciler(t, install(test.before))
			grant := sharedGrant(t, reconciler, revision)
			grant.SetGeneration(1)
			grant.Object["status"] = map[string]any{"observedGeneration": int64(1), "conditions": []any{
				map[string]any{"type": "Ready", "status": "True"}}}
			wrote := grant.DeepCopy()
			config, err := kube.CoreV1().ConfigMaps("kube-system").Get(context.Background(), "lampyr-install", metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			maps.Copy(config.Data, test.after)
			if _, err := kube.CoreV1().ConfigMaps("kube-system").Update(context.Background(), config, metav1.UpdateOptions{}); err != nil {
				t.Fatal(err)
			}
			maps.Copy(revision.Annotations, test.annotations)
			if test.memory != "" {
				revision.Spec.Containers[0].Resources.Requests = corev1.ResourceList{corev1.ResourceMemory: resource.MustParse(test.memory)}
			}
			if reflect.DeepEqual(sharedGrant(t, reconciler, revision).Object["spec"], wrote.Object["spec"]) {
				t.Fatal("the change does not reach a new grant, so this tests nothing")
			}
			dynamic := grantsClient(grant)
			reconciler.dynamic = dynamic
			if err := reconciler.ReconcileKind(context.Background(), revision); err != nil {
				t.Fatal(err)
			}
			if !revision.IsReady() {
				t.Fatalf("Revision stopped serving: %+v", revision.Status.Conditions)
			}
			for _, action := range dynamic.Actions() {
				if action.GetVerb() == "update" {
					t.Fatalf("grant was changed: %v", action)
				}
			}

			// With a new router key as well, that alone changes.
			if err := kube.Tracker().Update(corev1.SchemeGroupVersion.WithResource("secrets"), routerCertificate(t, newKey(t)), systemNamespace); err != nil {
				t.Fatal(err)
			}
			if err := reconciler.ReconcileKind(context.Background(), revision); err != nil {
				t.Fatal(err)
			}
			updated, err := dynamic.Resource(capacityGrantResource).Namespace("default").Get(context.Background(), revision.Name, metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			spec := updated.Object["spec"].(map[string]any)
			if spec["callerThumbprint"] == wrote.Object["spec"].(map[string]any)["callerThumbprint"] {
				t.Fatal("grant kept the router's old key")
			}
			spec["callerThumbprint"] = wrote.Object["spec"].(map[string]any)["callerThumbprint"]
			if !reflect.DeepEqual(spec, wrote.Object["spec"]) {
				t.Fatalf("spec = %v, want %v with only the router's key changed", spec, wrote.Object["spec"])
			}
			// And once: the next pass has nothing to write.
			dynamic.ClearActions()
			if err := reconciler.ReconcileKind(context.Background(), revision); err != nil {
				t.Fatal(err)
			}
			for _, action := range dynamic.Actions() {
				if action.GetVerb() == "update" {
					t.Fatal("grant is updated on every pass")
				}
			}
		})
	}
}

// The Home's Pod labels and server name are not immutable, so a grant of
// the same Home takes new ones, where one of another Home is left alone.
func TestGrantTakesItsHomesNewServerName(t *testing.T) {
	revision := sharedRevision(nil)
	reconciler, _, _ := sharedReconciler(t, map[string]string{"homeMode": "shared"})
	grant := sharedGrant(t, reconciler, revision)
	reconciler, _, _ = sharedReconciler(t, map[string]string{"homeMode": "shared", "sharedHomeServerName": "home.example"}, grant)
	if err := reconciler.ReconcileKind(context.Background(), revision); err != nil {
		t.Fatal(err)
	}
	updated, err := reconciler.dynamic.Resource(capacityGrantResource).Namespace("default").
		Get(context.Background(), revision.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if name, _, _ := unstructured.NestedString(updated.Object, "spec", "home", "serverName"); name != "home.example" {
		t.Fatalf("spec.home.serverName = %q, want the new one", name)
	}
}

// A shared Home pulls every template from one repository, so a Revision
// whose template is elsewhere is refused before a grant is written. Both
// names go through the registry mirrors first.
func TestSharedHomeRejectsATemplateInAnotherRepository(t *testing.T) {
	const mirrors = `{"registry.example":{"registry":"mirror:5000","plainHttp":true}}`
	for _, test := range []struct {
		name, mode, repository, mirrors string
		refused                         string
	}{
		{"same repository", "shared", "registry.example/app", "", ""},
		{"same plain-HTTP repository", "shared", "http://registry.example/app", "", ""},
		{"same repository through a mirror", "shared", "registry.example/app", mirrors, ""},
		{"the mirror's own name", "shared", "mirror:5000/app", mirrors, "http://mirror:5000/app"},
		{"another repository", "shared", "registry.example/templates", "", "registry.example/app"},
		{"dedicated", "dedicated", "registry.example/templates", "", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("FIBERD_REGISTRY_MIRRORS", test.mirrors)
			revision := sharedRevision(nil)
			reconciler, _, dynamic := sharedReconciler(t, map[string]string{"homeMode": test.mode, "templateRepository": test.repository})
			if err := reconciler.ReconcileKind(context.Background(), revision); err != nil {
				t.Fatal(err)
			}
			created := slices.ContainsFunc(dynamic.Actions(), func(action clienttesting.Action) bool { return action.GetVerb() == "create" })
			if created == (test.refused != "") {
				t.Fatalf("grant created = %v: %+v", created, revision.Status.Conditions)
			}
			if test.refused == "" {
				return
			}
			condition := revision.Status.GetCondition(servingv1.RevisionConditionResourcesAvailable)
			if condition == nil || condition.Status != corev1.ConditionFalse || condition.Reason != "TemplateRepositoryUnsupported" ||
				!strings.Contains(condition.Message, "is in "+test.refused+",") {
				t.Fatalf("ResourcesAvailable = %+v, want the repository %s refused", condition, test.refused)
			}
		})
	}

	// Without one the controller cannot tell, so no Revision is created.
	if _, err := mustReconciler(t, map[string]string{"homeMode": "shared", "templateRepository": ""}).homeConfiguration(context.Background()); err == nil {
		t.Error("homeMode shared without a templateRepository was accepted")
	}
}

// grantsClient is a fake API holding objects that can list CapacityGrants.
func grantsClient(objects ...runtime.Object) *dynamicfake.FakeDynamicClient {
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{capacityGrantResource: "CapacityGrantList", revisionResource: "RevisionList"}, objects...)
}

// A Home takes so many Revisions, and so many of one Service. The next is
// refused, says why, and is served once there is room.
func TestSharedHomeRefusesRevisionsPastItsLimits(t *testing.T) {
	limits := map[string]string{"homeMode": "shared", "sharedHomeMaxRevisions": "3", "sharedHomeMaxRevisionsPerService": "2"}
	source, _, _ := sharedReconciler(t, limits)
	held := func(name, namespace, service string, change func(spec map[string]any)) *unstructured.Unstructured {
		revision := sharedRevision(nil)
		revision.Name, revision.Labels["serving.knative.dev/service"] = name, service
		grant := sharedGrant(t, source, revision)
		grant.SetNamespace(namespace)
		if change != nil {
			change(grant.Object["spec"].(map[string]any))
		}
		return grant
	}
	otherHome := func(spec map[string]any) { spec["home"].(map[string]any)["nodeID"] = "another" }
	ownPod := func(spec map[string]any) { delete(spec, "home") }
	for _, test := range []struct {
		name   string
		held   []runtime.Object
		reason string
	}{
		{"an empty Home", nil, ""},
		{"room for one more", []runtime.Object{held("demo-0", "default", "demo", nil), held("a", "default", "other", nil)}, ""},
		{"the Service's share", []runtime.Object{held("demo-0", "default", "demo", nil), held("demo-1", "default", "demo", nil)}, "SharedHomeServiceLimit"},
		{"a Service of that name elsewhere", []runtime.Object{held("demo-0", "tenant", "demo", nil), held("demo-1", "tenant", "demo", nil)}, ""},
		{"full", []runtime.Object{held("a", "default", "a", nil), held("b", "tenant", "b", nil), held("c", "default", "c", nil)}, "SharedHomeFull"},
		{"grants of other Homes", []runtime.Object{held("demo-0", "default", "demo", otherHome), held("demo-1", "default", "demo", ownPod), held("c", "default", "c", ownPod)}, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			revision := sharedRevision(nil)
			reconciler, _, dynamic := sharedReconciler(t, limits, test.held...)
			if err := reconciler.ReconcileKind(context.Background(), revision); err != nil {
				t.Fatal(err)
			}
			if createdGrant(dynamic) != (test.reason == "") {
				t.Fatalf("grant created = %v: %+v", createdGrant(dynamic), revision.Status.Conditions)
			}
			if test.reason == "" {
				return
			}
			condition := revision.Status.GetCondition(servingv1.RevisionConditionResourcesAvailable)
			if condition.Status != corev1.ConditionFalse || condition.Reason != test.reason || !strings.Contains(condition.Message, "delete") {
				t.Fatalf("ResourcesAvailable = %+v, want %s and what to do", condition, test.reason)
			}
			if err := dynamic.Tracker().Delete(capacityGrantResource, "default", test.held[0].(*unstructured.Unstructured).GetName()); err != nil {
				t.Fatal(err)
			}
			if err := reconciler.ReconcileKind(context.Background(), revision); err != nil {
				t.Fatal(err)
			}
			if !createdGrant(dynamic) {
				t.Fatalf("Revision is still refused with room on the Home: %+v", revision.Status.Conditions)
			}
		})
	}

	// Two Revisions at once for the last place.
	reconciler, _, dynamic := sharedReconciler(t, limits, held("a", "default", "a", nil), held("b", "default", "b", nil))
	var placing sync.WaitGroup
	for _, name := range []string{"one", "two", "three", "four"} {
		revision := sharedRevision(nil)
		revision.Name, revision.UID, revision.Labels["serving.knative.dev/service"] = name, types.UID(name), name
		placing.Go(func() {
			if err := reconciler.ReconcileKind(context.Background(), revision); err != nil {
				t.Error(err)
			}
		})
	}
	placing.Wait()
	grants, err := dynamic.Resource(capacityGrantResource).List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(grants.Items) != 3 {
		t.Fatalf("the Home has %d Revisions, want its 3", len(grants.Items))
	}

	for _, data := range []map[string]string{
		{"homeMode": "shared", "sharedHomeMaxRevisions": "0"},
		{"homeMode": "shared", "sharedHomeMaxRevisionsPerService": "many"},
		{"homeMode": "shared", "sharedHomeParkBudget": "-1Gi"},
	} {
		if _, err := mustReconciler(t, data).homeConfiguration(context.Background()); err == nil {
			t.Errorf("installation metadata %v was accepted", data)
		}
	}
}

// A Revision no Route names any more gives its place to one that needs it,
// the longest without a Route first, stops being Ready before it does, and
// takes none back by itself.
func TestUnroutedRevisionGivesUpItsPlace(t *testing.T) {
	limits := map[string]string{"homeMode": "shared", "sharedHomeMaxRevisions": "4", "sharedHomeMaxRevisionsPerService": "2"}
	source, _, _ := sharedReconciler(t, limits)
	const justNow = 1000
	start := time.Now().Add(-justNow * time.Hour)
	type held struct {
		name, service string
		state         servingv1.RoutingState
		hour          int
		leaving       time.Duration
	}
	const active, reserve, pending = servingv1.RoutingStateActive, servingv1.RoutingStateReserve, servingv1.RoutingStatePending
	for _, test := range []struct {
		name   string
		held   []held
		evicts string
		reason string
	}{
		{"its own Service's", []held{{"demo-1", "demo", active, 0, 0}, {"demo-0", "demo", reserve, 5, 0}, {"a", "a", reserve, 1, 0}}, "demo-0", "SharedHomeMakingRoom"},
		{"the longest unrouted", []held{{"a", "a", reserve, 3, 0}, {"b", "b", reserve, 1, 0}, {"c", "c", reserve, 2, 0}, {"d", "d", active, 0, 0}}, "b", "SharedHomeMakingRoom"},
		{"one at a time", []held{{"a", "a", reserve, 3, 0}, {"b", "b", reserve, 1, time.Second}, {"c", "c", active, 2, 0}, {"d", "d", active, 0, 0}}, "", "SharedHomeMakingRoom"},
		{"none where one is stuck", []held{{"a", "a", reserve, 3, 0}, {"b", "b", reserve, 1, time.Hour}, {"c", "c", active, 2, 0}, {"d", "d", active, 0, 0}}, "", "SharedHomeFull"},
		{"none with requests to finish", []held{{"a", "a", reserve, justNow, 0}, {"b", "b", active, 1, 0}, {"c", "c", active, 2, 0}, {"d", "d", active, 0, 0}}, "", "SharedHomeMakingRoom"},
		{"none with traffic or yet to have it", []held{{"a", "a", active, 0, 0}, {"b", "b", pending, 0, 0}, {"c", "c", active, 0, 0}, {"d", "d", pending, 0, 0}}, "", "SharedHomeFull"},
		{"none while there is room", []held{{"demo-0", "demo", reserve, 0, 0}, {"a", "a", reserve, 0, 0}}, "", "CapacityGrantPending"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var grants []runtime.Object
			var revisions []*servingv1.Revision
			for _, held := range test.held {
				revision := sharedRevision(nil)
				revision.Name, revision.UID, revision.Labels["serving.knative.dev/service"] = held.name, types.UID(held.name), held.service
				revision.SetRoutingState(held.state, start.Add(time.Duration(held.hour)*time.Hour))
				grant := sharedGrant(t, source, revision)
				if held.leaving != 0 {
					grant.SetDeletionTimestamp(&metav1.Time{Time: time.Now().Add(-held.leaving)})
					grant.SetFinalizers([]string{"fiberd.io/home"})
				}
				revision.Status.InitializeConditions()
				revision.Status.MarkResourcesAvailableTrue()
				grants, revisions = append(grants, grant, liveRevision(t, revision)), append(revisions, revision)
			}
			reconciler, _, dynamic := sharedReconciler(t, limits, grants...)
			reconciler.revisions = revisionLister(t, revisions...)
			revision := sharedRevision(nil)
			if err := reconciler.ReconcileKind(context.Background(), revision); err != nil {
				t.Fatal(err)
			}
			if condition := revision.Status.GetCondition(servingv1.RevisionConditionResourcesAvailable); condition.Reason != test.reason {
				t.Fatalf("ResourcesAvailable = %+v, want %s", condition, test.reason)
			}
			var deleted string
			var marked bool
			for _, action := range dynamic.Actions() {
				switch action := action.(type) {
				case clienttesting.DeleteAction:
					deleted += action.GetName()
					if !marked {
						t.Error("the grant was deleted while its Revision was Ready")
					}
				case clienttesting.UpdateAction:
					marked = action.GetSubresource() == "status"
				}
			}
			if deleted != test.evicts {
				t.Fatalf("deleted %q, want %q", deleted, test.evicts)
			}
			if test.evicts == "" {
				return
			}
			if err := reconciler.ReconcileKind(context.Background(), revision); err != nil || !createdGrant(dynamic) {
				t.Fatalf("no place after one was given up: %v, %+v", err, revision.Status.Conditions)
			}

			// The one that left waits for a Route, though there is room again,
			// and whatever its conditions say by then.
			at := slices.IndexFunc(revisions, func(revision *servingv1.Revision) bool { return revision.Name == test.evicts })
			left := revisions[at].DeepCopy()
			left.Status.MarkResourcesAvailableTrue()
			reconciler, _, dynamic = sharedReconciler(t, limits)
			if err := reconciler.ReconcileKind(context.Background(), left); err != nil || createdGrant(dynamic) {
				t.Fatalf("an unrouted Revision took a place: %v", err)
			}
			if condition := left.Status.GetCondition(servingv1.RevisionConditionResourcesAvailable); !condition.IsUnknown() || condition.Reason != "SharedHomePlaceGivenUp" {
				t.Fatalf("ResourcesAvailable = %+v, want SharedHomePlaceGivenUp", condition)
			}
			left.Status.MarkResourcesAvailableUnknown("InstallationNotReady", "")
			if err := reconciler.ReconcileKind(context.Background(), left); err != nil || createdGrant(dynamic) {
				t.Fatalf("an unrouted Revision took a place once its reason changed: %v", err)
			}
			left.SetRoutingState(active, start)
			if err := reconciler.ReconcileKind(context.Background(), left); err != nil || !createdGrant(dynamic) {
				t.Fatalf("a rollback got no place: %v, %+v", err, left.Status.Conditions)
			}
		})
	}
}

// A Route that goes back to following the latest Revision is given the latest
// Ready one, and none names that until it is Ready. So it keeps its place,
// also while it is not Ready because the Home restarts.
func TestLatestReadyRevisionKeepsItsPlace(t *testing.T) {
	limits := map[string]string{"homeMode": "shared", "sharedHomeMaxRevisions": "2"}
	source, _, _ := sharedReconciler(t, limits)
	made := func(name string, unrouted time.Duration) *servingv1.Revision {
		revision := sharedRevision(nil)
		revision.Name, revision.UID = name, types.UID(name)
		revision.Labels["serving.knative.dev/service"], revision.Labels["serving.knative.dev/configuration"] = "a", "a"
		revision.SetRoutingState(servingv1.RoutingStateReserve, time.Now().Add(-unrouted))
		revision.Status.InitializeConditions()
		return revision
	}
	latestReady, other := made("a-1", 2*time.Hour), made("a-2", time.Hour)
	configuration := &servingv1.Configuration{ObjectMeta: metav1.ObjectMeta{Name: "a", Namespace: "default"}}
	configuration.Status.LatestReadyRevisionName = latestReady.Name
	reconciler, _, dynamic := sharedReconciler(t, limits,
		sharedGrant(t, source, latestReady), sharedGrant(t, source, other), liveRevision(t, latestReady), liveRevision(t, other))
	reconciler.revisions = revisionLister(t, latestReady, other)
	reconciler.configurations = configurationLister(t, configuration)
	if err := reconciler.ReconcileKind(context.Background(), sharedRevision(nil)); err != nil {
		t.Fatal(err)
	}
	grants := dynamic.Resource(capacityGrantResource).Namespace("default")
	if _, err := grants.Get(context.Background(), other.Name, metav1.GetOptions{}); err == nil {
		t.Error("the other Revision kept its place")
	}
	if _, err := grants.Get(context.Background(), latestReady.Name, metav1.GetOptions{}); err != nil {
		t.Errorf("the latest Ready Revision lost its place: %v", err)
	}
}

// Knative makes a Revision active even if its Service's Route is pinned to
// another, and reserve moments later. Until then none gives up a place for it.
func TestNewRevisionSettlesBeforeAnotherGivesUpItsPlace(t *testing.T) {
	limits := map[string]string{"homeMode": "shared", "sharedHomeMaxRevisions": "1"}
	source, _, _ := sharedReconciler(t, limits)
	other := sharedRevision(nil)
	other.Name, other.UID = "other", "other"
	other.SetRoutingState(servingv1.RoutingStateReserve, time.Now().Add(-time.Hour))
	for age, evicts := range map[time.Duration]bool{0: false, time.Minute: true} {
		reconciler, _, dynamic := sharedReconciler(t, limits, sharedGrant(t, source, other), liveRevision(t, other))
		reconciler.revisions = revisionLister(t, other)
		revision := sharedRevision(nil)
		revision.CreationTimestamp = metav1.NewTime(time.Now().Add(-age))
		revision.SetRoutingState(servingv1.RoutingStateActive, time.Now())
		if err := reconciler.ReconcileKind(context.Background(), revision); err != nil {
			t.Fatal(err)
		}
		if condition := revision.Status.GetCondition(servingv1.RevisionConditionResourcesAvailable); condition.Reason != "SharedHomeMakingRoom" {
			t.Errorf("age %v: ResourcesAvailable = %+v", age, condition)
		}
		deleted := slices.ContainsFunc(dynamic.Actions(), func(action clienttesting.Action) bool { return action.GetVerb() == "delete" })
		if deleted != evicts {
			t.Errorf("age %v: the other gave up its place = %v, want %v", age, deleted, evicts)
		}
	}
}

// A latest Ready Revision that lost its grant some other way gets one again,
// though no Route names it: a Route that follows the latest needs it Ready.
func TestLatestReadyRevisionGetsItsGrantBack(t *testing.T) {
	reconciler, _, dynamic := sharedReconciler(t, map[string]string{"homeMode": "shared"})
	revision := sharedRevision(nil)
	revision.SetRoutingState(servingv1.RoutingStateReserve, time.Now().Add(-time.Hour))
	revision.Status.InitializeConditions()
	revision.Status.MarkResourcesAvailableTrue()
	configuration := &servingv1.Configuration{ObjectMeta: metav1.ObjectMeta{Name: revision.Labels["serving.knative.dev/configuration"], Namespace: "default"}}
	configuration.Status.LatestReadyRevisionName = revision.Name
	reconciler.configurations = configurationLister(t, configuration)
	if err := reconciler.ReconcileKind(context.Background(), revision); err != nil || !createdGrant(dynamic) {
		t.Fatalf("no grant: %v, %+v", err, revision.Status.Conditions)
	}
}

// liveRevision is revision as the API server holds it.
func liveRevision(t *testing.T, revision *servingv1.Revision) *unstructured.Unstructured {
	t.Helper()
	content, err := runtime.DefaultUnstructuredConverter.ToUnstructured(revision)
	if err != nil {
		t.Fatal(err)
	}
	object := &unstructured.Unstructured{Object: content}
	object.SetGroupVersionKind(servingv1.SchemeGroupVersion.WithKind("Revision"))
	return object
}

// A Revision is not Ready from when its grant starts to go: a Route that
// names it again must not send it traffic.
func TestRevisionWhoseGrantIsGoingIsNotReady(t *testing.T) {
	limits := map[string]string{"homeMode": "shared"}
	source, _, _ := sharedReconciler(t, limits)
	revision := sharedRevision(nil)
	revision.SetRoutingState(servingv1.RoutingStateActive, time.Now())
	revision.Status.InitializeConditions()
	revision.Status.MarkResourcesAvailableTrue()
	revision.Status.MarkContainerHealthyTrue()
	grant := sharedGrant(t, source, revision)
	grant.SetDeletionTimestamp(&metav1.Time{Time: time.Now()})
	grant.SetFinalizers([]string{"fiberd.io/home"})
	for _, mode := range []string{"shared", "dedicated"} {
		revision := revision.DeepCopy()
		reconciler, _, _ := sharedReconciler(t, map[string]string{"homeMode": mode}, grant.DeepCopy())
		if err := reconciler.ReconcileKind(context.Background(), revision); err != nil {
			t.Fatal(err)
		}
		if revision.IsReady() {
			t.Errorf("homeMode %s: Ready while its grant is deleted: %+v", mode, revision.Status.Conditions)
		}
	}
}

// A Revision deployed while its Service's traffic is pinned to another has no
// Route from the start. It takes a free place, and no other Revision's.
func TestNewUnroutedRevisionTakesOnlyAFreePlace(t *testing.T) {
	limits := map[string]string{"homeMode": "shared", "sharedHomeMaxRevisions": "1"}
	source, _, _ := sharedReconciler(t, limits)
	other := sharedRevision(nil)
	other.Name, other.UID = "other", "other"
	other.SetRoutingState(servingv1.RoutingStateReserve, time.Now().Add(-time.Hour))
	for _, full := range []bool{false, true} {
		var grants []runtime.Object
		if full {
			grants = append(grants, sharedGrant(t, source, other))
		}
		reconciler, _, dynamic := sharedReconciler(t, limits, grants...)
		reconciler.revisions = revisionLister(t, other)
		revision := sharedRevision(nil)
		revision.SetRoutingState(servingv1.RoutingStateReserve, time.Now())
		if err := reconciler.ReconcileKind(context.Background(), revision); err != nil {
			t.Fatal(err)
		}
		if createdGrant(dynamic) == full {
			t.Errorf("full = %v: grant created = %v", full, !full)
		}
		for _, action := range dynamic.Actions() {
			if action.GetVerb() == "delete" {
				t.Error("it took another Revision's place")
			}
		}
	}
}

// Of a Service's refused Revisions, only the latest takes a place that frees.
func TestRefusedRevisionLeavesThePlaceToALaterOne(t *testing.T) {
	made := func(name, generation string) *servingv1.Revision {
		revision := sharedRevision(nil)
		revision.Name, revision.UID = name, types.UID(name)
		revision.Labels["serving.knative.dev/configuration"] = "demo"
		revision.Labels["serving.knative.dev/configurationGeneration"] = generation
		revision.SetRoutingState(servingv1.RoutingStatePending, time.Now())
		revision.Status.InitializeConditions()
		revision.Status.MarkResourcesAvailableFalse("SharedHomeFull", "full")
		return revision
	}
	earlier, latest := made("demo-9", "9"), made("demo-10", "10")
	for revision, want := range map[*servingv1.Revision]bool{earlier: false, latest: true} {
		reconciler, _, dynamic := sharedReconciler(t, map[string]string{"homeMode": "shared"})
		reconciler.revisions = revisionLister(t, earlier.DeepCopy(), latest.DeepCopy())
		if err := reconciler.ReconcileKind(context.Background(), revision); err != nil {
			t.Fatal(err)
		}
		if createdGrant(dynamic) != want {
			t.Errorf("%s: grant created = %v, want %v", revision.Name, !want, want)
		}
	}
}

// fiberd keeps up to 4 x fibers x writeBudget of parked sessions, so on a
// shared Home the Fiber limit of a Revision that has sessions gives way.
func TestSharedReuseRevisionIsBoundByTheParkBudget(t *testing.T) {
	for _, test := range []struct {
		name, mode, execution, memory, scale string
		fibers                               int64
	}{
		{"reuse", "shared", project.ExecutionReuse, "128Mi", "100", 6},
		{"reuse under the budget", "shared", project.ExecutionReuse, "64Mi", "5", 5},
		{"reuse at the most memory", "shared", project.ExecutionReuse, "768Mi", "100", 1},
		{"reuse past it", "shared", project.ExecutionReuse, "769Mi", "100", 0},
		{"fresh has no sessions", "shared", project.ExecutionFresh, "512Mi", "100", 100},
		{"a Home of its own", "dedicated", project.ExecutionReuse, "512Mi", "100", 100},
	} {
		t.Run(test.name, func(t *testing.T) {
			revision := sharedRevision(map[string]string{
				"lampyr.dev/execution-mode": test.execution, "autoscaling.knative.dev/max-scale": test.scale,
			})
			if test.execution == project.ExecutionReuse {
				revision.Annotations["lampyr.dev/idle-timeout"] = "5m"
			}
			revision.Spec.Containers[0].Resources.Requests = corev1.ResourceList{corev1.ResourceMemory: resource.MustParse(test.memory)}
			reconciler, _, dynamic := sharedReconciler(t, map[string]string{"homeMode": test.mode})
			if err := reconciler.ReconcileKind(context.Background(), revision); err != nil {
				t.Fatal(err)
			}
			if test.fibers == 0 {
				condition := revision.Status.GetCondition(servingv1.RevisionConditionResourcesAvailable)
				if createdGrant(dynamic) || !strings.Contains(condition.Message, "at most 768Mi") {
					t.Fatalf("ResourcesAvailable = %+v, want the memory refused", condition)
				}
				return
			}
			grant, err := dynamic.Resource(capacityGrantResource).Namespace("default").Get(context.Background(), revision.Name, metav1.GetOptions{})
			if err != nil {
				t.Fatalf("%v: %+v", err, revision.Status.Conditions)
			}
			spec := grant.Object["spec"].(map[string]any)
			if fibers, _, _ := unstructured.NestedInt64(spec, "fibers", "max"); fibers != test.fibers {
				t.Fatalf("fibers.max = %d, want %d", fibers, test.fibers)
			}
			if digest, err := grantSpecDigest(spec); err != nil || digest != grant.GetAnnotations()[grantSpecAnnotation] {
				t.Fatalf("the spec's digest is %s, not the %s recorded: %v", digest, grant.GetAnnotations()[grantSpecAnnotation], err)
			}
		})
	}
}
