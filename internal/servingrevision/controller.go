// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

package servingrevision

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Azure/fiberd/pkg/tlsconf"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/hyperlight-dev/lampyr/internal/project"
	"github.com/hyperlight-dev/lampyr/internal/sharedhome"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	kvalidation "k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"knative.dev/networking/pkg/apis/networking"
	"knative.dev/pkg/client/injection/kube/client"
	"knative.dev/pkg/configmap"
	"knative.dev/pkg/controller"
	dynamicclient "knative.dev/pkg/injection/clients/dynamicclient"
	"knative.dev/pkg/kmap"
	"knative.dev/pkg/logging"
	"knative.dev/pkg/reconciler"
	"knative.dev/serving/pkg/apis/autoscaling"
	"knative.dev/serving/pkg/apis/serving"
	servingv1 "knative.dev/serving/pkg/apis/serving/v1"
	asconfig "knative.dev/serving/pkg/autoscaler/config"
	"knative.dev/serving/pkg/autoscaler/config/autoscalerconfig"
	configurationinformer "knative.dev/serving/pkg/client/injection/informers/serving/v1/configuration"
	revisioninformer "knative.dev/serving/pkg/client/injection/informers/serving/v1/revision"
	revisionreconciler "knative.dev/serving/pkg/client/injection/reconciler/serving/v1/revision"
	servinglisters "knative.dev/serving/pkg/client/listers/serving/v1"
)

const (
	controllerAgentName    = "lampyr-revision-controller"
	systemNamespace        = "lampyr-system"
	routerService          = "fiber-router.lampyr-system.svc.cluster.local"
	routerH2CService       = "fiber-router-h2c.lampyr-system.svc.cluster.local"
	defaultMaxFibers       = 100
	templateAnnotation     = "lampyr.dev/fiberd-template"
	endpointModeAnnotation = "lampyr.dev/endpoint-mode"
	grantSpecAnnotation    = "lampyr.dev/grant-spec"
	// bindingsAnnotation lists the names of a Revision's service bindings,
	// which ly deploy writes so the controller can see them: they are
	// otherwise only in the sealed template, which it does not open.
	bindingsAnnotation = "lampyr.dev/service-bindings"
	// homeModeShared is the installation's homeMode that serves every
	// Revision from one platform-owned shared Home instead of a grant Pod
	// of its own.
	homeModeShared = "shared"
	// The shared Home's defaults, which k8s/fiber-home.yaml deploys.
	defaultSharedHomeNamespace    = "lampyr-home"
	defaultSharedHomeName         = "lampyr-home"
	defaultSharedHomeGrantsSecret = "lampyr-home-grants"
	// How much of the shared Home one Revision, and one Service's Revisions,
	// may take. They fit the limits k8s/fiber-home.yaml gives its Pod, and
	// TestSharedHomeDefaultsFitItsManifest holds them to that:
	// each Revision's Fibers may use 1.5 GiB of memory (-grant-ceiling), and
	// its template and parked sessions use disk.
	defaultSharedHomeMaxRevisions        = 10
	defaultSharedHomeMaxServiceRevisions = 5
	defaultSharedHomeParkBudget          = int64(3) << 30
	// parkedPerFiber is how many write budgets of parked sessions fiberd
	// lets a grant keep on disk for each Fiber it may run. It has no flag.
	parkedPerFiber = 4
	// Why a new Revision has no place on the shared Home.
	reasonSharedHomeFull         = "SharedHomeFull"
	reasonSharedHomeServiceLimit = "SharedHomeServiceLimit"
	// Why a Revision that had a place on the shared Home has none now.
	reasonSharedHomePlaceGivenUp = "SharedHomePlaceGivenUp"
	// drainTime is how long a Revision keeps its place on the shared Home
	// after its last Route, for the requests it still has to finish.
	drainTime = 30 * time.Second
	// settleTime is how long a new Revision waits before another gives up its
	// place for it. Knative makes a Revision active whenever its Service has a
	// Route, and only then finds that the Route is pinned to another.
	settleTime = 3 * time.Second
	// leavingTime is how long a deleted grant may take to go. Past it,
	// fiberd-k8s-controller is not removing grants, nor then adding any, so
	// no other Revision gives up its place.
	leavingTime = time.Minute
	// placeGivenUpAnnotation, in a Revision's status, says that it gave up its
	// place on the shared Home. Its conditions may come to say something else.
	placeGivenUpAnnotation = "lampyr.dev/shared-home-place-given-up"
	// sharedHomeNameLabel is the label the shared Home's Pods carry, and
	// so the one its CapacityGrants select them by.
	sharedHomeNameLabel = "app.kubernetes.io/name"
	// fiberdPodConditionZygoteReady is the readiness-gate condition fiberd
	// patches onto a grant Pod once its first template is warm.
	fiberdPodConditionZygoteReady = corev1.PodConditionType("fiberd.io/zygote-ready")
	// unverifiedGrantLogMinAge avoids reading logs while a fresh Pod is still
	// within fiberd's 5s initial JWKS fetch window.
	unverifiedGrantLogMinAge        = 4 * time.Second
	unverifiedGrantLogBytes         = int64(64 << 10)
	unverifiedGrantInspectTimeout   = 5 * time.Second
	unverifiedGrantRecoveryCooldown = 15 * time.Second
	maxUnverifiedGrantRecoveries    = 3
	// sealKeySecret holds the fleet seal key that opens the sealed
	// templates ly deploy pushes; ly creates it beside the grant Pods.
	sealKeySecret = "lampyr-fiberd-seal-key"
	// routerCertSecret is where cert-manager keeps the fiber-router's
	// client certificate, whose key every grant is bound to.
	routerCertSecret = "fiber-router-tls"
	// maxGrantName is fiberd-k8s-controller's limit, so that the
	// fiberd-<name> Service it creates fits a DNS label.
	maxGrantName = 56
	// grantDeploymentPrefix names the Deployment fiberd-k8s-controller
	// runs a grant's Pods from: fiberd-<grant>.
	grantDeploymentPrefix = "fiberd-"
	// defaultGrantCeiling is the memory.high fiberd sets on all of a grant's
	// Fibers together, for up to defaultMaxFibers of them.
	defaultGrantCeiling = int64(1536) << 20
	// perFiberHomeMemory sizes the ceiling per allowed Fiber above
	// defaultMaxFibers. A busy Node.js Fiber measured about 12-13 MiB of RSS.
	perFiberHomeMemory = int64(16) << 20
	// maxGrantCeiling caps the ceiling, whatever max-scale asks for.
	maxGrantCeiling = int64(64) << 30
	// homeMemoryHeadroom is the Pod limit above the ceiling, for fiberd.
	homeMemoryHeadroom = int64(512) << 20
	// homeEphemeralStorage is the ephemeral-storage a grant Pod reserves.
	// A home's on-disk footprint is dominated by its one zygote snapshot
	// (measured ~260-295 MiB for a Node.js template across live homes),
	// with grants on tmpfs and per-Fiber scratch and deltas negligible (no
	// retained deltas even on mature homes) — so the cost is per-template,
	// not per-Fiber. 2 GiB is about 7x the measured footprint, leaving room
	// for a larger template, a transient restore and logs, and it replaces
	// a fixed 10 GiB that made every home reserve a large slice of a node
	// it never used (lampyr#50). The controller copies the limit to the
	// request, so this is what the Pod reserves from the scheduler. Revisit
	// if a parking workload is found to retain per-Fiber snapshots on disk.
	homeEphemeralStorage = int64(2) << 30
	// defaultHomeCPU is a grant Pod's CPU request up to defaultMaxFibers,
	// and maxHomeCPU caps the request above it (homeCPURequest).
	defaultHomeCPU = "10m"
	maxHomeCPU     = 2000
	readyResync    = 30 * time.Second
)

// bindingName is the form of a project's binding names, as
// internal/project checks them.
var bindingName = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

var capacityGrantResource = schema.GroupVersionResource{
	Group: "fiberd.io", Version: "v1alpha1", Resource: "capacitygrants",
}

var revisionResource = servingv1.SchemeGroupVersion.WithResource("revisions")

type grantRecoveryState struct {
	count  int
	lastAt time.Time
}

type Reconciler struct {
	kube    kubernetes.Interface
	dynamic dynamic.Interface
	impl    *controller.Impl
	now     func() time.Time
	podLogs func(ctx context.Context, namespace, name string) (string, error)

	// warmGrants asks which of the grants uids the shared Home with that
	// server name serves.
	warmGrants func(ctx context.Context, serverName string, uids ...string) (sharedhome.Warm, error)

	revisions      servinglisters.RevisionLister
	configurations servinglisters.ConfigurationLister

	// placing is held while a shared Home's grants are counted and one more
	// is created.
	placing sync.Mutex

	recoveryMu      sync.Mutex
	grantRecoveries map[types.UID]grantRecoveryState
}

type autoscalerConfigKey struct{}

var defaultAutoscalerConfig = func() *autoscalerconfig.Config {
	config, err := asconfig.NewConfigFromMap(nil)
	if err != nil {
		panic(err)
	}
	return config
}()

// DefaultAutoscalerConfig returns Knative's default autoscaler configuration.
func DefaultAutoscalerConfig() *autoscalerconfig.Config {
	return defaultAutoscalerConfig.DeepCopy()
}

type autoscalerStore struct {
	*configmap.UntypedStore
}

func (store *autoscalerStore) ToContext(ctx context.Context) context.Context {
	config, _ := store.UntypedLoad(asconfig.ConfigName).(*autoscalerconfig.Config)
	if config == nil {
		config = defaultAutoscalerConfig
	}
	return context.WithValue(ctx, autoscalerConfigKey{}, config.DeepCopy())
}

func autoscalerConfigFromContext(ctx context.Context) *autoscalerconfig.Config {
	if config, ok := ctx.Value(autoscalerConfigKey{}).(*autoscalerconfig.Config); ok && config != nil {
		return config
	}
	return defaultAutoscalerConfig
}

func NewController(ctx context.Context, watcher configmap.Watcher) *controller.Impl {
	revisionInformer := revisioninformer.Get(ctx)
	r := &Reconciler{
		kube:           client.Get(ctx),
		dynamic:        dynamicclient.Get(ctx),
		warmGrants:     sharedhome.Router{URL: sharedhome.DefaultRouterURL}.Warm,
		revisions:      revisionInformer.Lister(),
		configurations: configurationinformer.Get(ctx).Lister(),
	}
	impl := revisionreconciler.NewImpl(ctx, r, func(impl *controller.Impl) controller.Options {
		store := &autoscalerStore{configmap.NewUntypedStore(
			"lampyr autoscaler",
			logging.FromContext(ctx).Named("config-store"),
			configmap.Constructors{
				asconfig.ConfigName: asconfig.NewConfigFromConfigMap,
			},
			func(string, interface{}) {
				impl.GlobalResync(revisionInformer.Informer())
			},
		)}
		store.WatchConfigs(watcher)
		return controller.Options{AgentName: controllerAgentName, ConfigStore: store}
	})
	r.impl = impl
	revisionInformer.Informer().AddEventHandler(controller.HandleAll(impl.Enqueue))
	return impl
}

func (r *Reconciler) ReconcileKind(ctx context.Context, revision *servingv1.Revision) reconciler.Event {
	revision.Status.InitializeConditions()
	spec, err := validateRevisionWithConfig(revision, autoscalerConfigFromContext(ctx))
	if err != nil {
		revision.Status.MarkResourcesAvailableFalse("UnsupportedRevision", err.Error())
		revision.Status.MarkContainerHealthyFalse("UnsupportedRevision", err.Error())
		revision.Status.MarkActiveFalse("UnsupportedRevision", err.Error())
		return nil
	}

	if err := r.reconcileBackendService(ctx, revision, spec.protocol); err != nil {
		revision.Status.MarkResourcesAvailableFalse("BackendServiceFailed", err.Error())
		return fmt.Errorf("reconcile Revision backend Service: %w", err)
	}

	home, err := r.homeConfiguration(ctx)
	if err != nil {
		revision.Status.MarkResourcesAvailableUnknown("InstallationNotReady", err.Error())
		r.enqueueAfter(revision, time.Second)
		return nil
	}
	grant, err := desiredCapacityGrant(revision, spec, home)
	if err != nil {
		revision.Status.MarkResourcesAvailableFalse("UnsupportedRevision", err.Error())
		return nil
	}
	grants := r.dynamic.Resource(capacityGrantResource).Namespace(revision.Namespace)
	current, err := grants.Get(ctx, revision.Name, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		if refuseBindings(revision, spec, home) || refuseTemplate(revision, grant, home) {
			// The installation's homeMode and templateRepository decide
			// these, and nothing else reconciles the Revision when they
			// change.
			r.enqueueAfter(revision, readyResync)
			return nil
		}
		if home.shared != nil {
			if hadPlace(revision) && revision.GetRoutingState() == servingv1.RoutingStateReserve && !r.latestReady(revision) {
				// A Route that names it again makes it active, which
				// reconciles it.
				markPlaceGivenUp(&revision.Status)
				return nil
			}
			if wasRefusedPlace(revision) && r.superseded(revision) {
				// Its place goes to the Service's latest. It stays refused,
				// and looks again in case that one is deleted.
				r.enqueueAfter(revision, readyResync)
				return nil
			}
			if err := boundParkedSessions(grant, spec, home); err != nil {
				revision.Status.MarkResourcesAvailableFalse("UnsupportedRevision", err.Error())
				r.enqueueAfter(revision, readyResync)
				return nil
			}
			// Held until the grant exists, so two new Revisions are not both
			// given the Home's last place.
			r.placing.Lock()
			defer r.placing.Unlock()
			retry, err := r.findPlace(ctx, revision, home)
			if err != nil {
				revision.Status.MarkResourcesAvailableUnknown("CapacityGrantReadFailed", err.Error())
				return fmt.Errorf("find a place on the shared Home: %w", err)
			}
			if retry != 0 {
				r.enqueueAfter(revision, retry)
				return nil
			}
		}
		if _, err := grants.Create(ctx, grant, metav1.CreateOptions{}); err != nil {
			revision.Status.MarkResourcesAvailableFalse("CapacityGrantCreateFailed", err.Error())
			return fmt.Errorf("create CapacityGrant: %w", err)
		}
		delete(revision.Status.Annotations, placeGivenUpAnnotation)
		revision.Status.MarkResourcesAvailableUnknown("CapacityGrantPending", "CapacityGrant is being admitted")
		revision.Status.MarkContainerHealthyUnknown("ArtifactPending", "Fiberd is preparing the snapshot artifact")
		revision.Status.MarkActiveUnknown("CapacityPending", "Fiber capacity is not ready")
		r.enqueueAfter(revision, time.Second)
		return nil
	case err != nil:
		revision.Status.MarkResourcesAvailableUnknown("CapacityGrantReadFailed", err.Error())
		return fmt.Errorf("read CapacityGrant: %w", err)
	}

	if grantHome(current) != nil && current.GetDeletionTimestamp() != nil {
		// It gave up its place. If a Route names it again by now, it gets a
		// new grant once this one is gone.
		markPlaceGivenUp(&revision.Status)
		r.enqueueAfter(revision, time.Second)
		return nil
	}

	// A grant cannot move between Homes, so it keeps the one it was created
	// with when the installation's homeMode, or the shared Home's node ID or
	// grants Secret, changes. New Revisions take the new ones; a running one
	// goes on serving.
	if kept := grantHome(current); !sameHome(kept, home.shared) {
		home.shared = kept
		if grant, err = desiredCapacityGrant(revision, spec, home); err != nil {
			revision.Status.MarkResourcesAvailableFalse("UnsupportedRevision", err.Error())
			return nil
		}
	}
	if refuseBindings(revision, spec, home) {
		r.enqueueAfter(revision, readyResync)
		return nil
	}
	if err := ensureGrantIdentity(current, grant); err != nil {
		revision.Status.MarkResourcesAvailableFalse("ImmutableGrantConflict", err.Error())
		return nil
	}
	if home.shared != nil {
		if err := keepFixedFields(current, grant); err != nil {
			return fmt.Errorf("read CapacityGrant: %w", err)
		}
	}
	// The controller rolls a new grant Pod for any spec change, so Lampyr
	// only replaces the spec it wrote and leaves the rollout to it.
	if current.GetAnnotations()[grantSpecAnnotation] != grant.GetAnnotations()[grantSpecAnnotation] {
		updated := current.DeepCopy()
		updated.Object["spec"] = grant.Object["spec"]
		annotations := updated.GetAnnotations()
		if annotations == nil {
			annotations = map[string]string{}
		}
		annotations[grantSpecAnnotation] = grant.GetAnnotations()[grantSpecAnnotation]
		updated.SetAnnotations(annotations)
		if _, err := grants.Update(ctx, updated, metav1.UpdateOptions{}); err != nil {
			revision.Status.MarkResourcesAvailableUnknown("CapacityGrantUpdateFailed", err.Error())
			return fmt.Errorf("update CapacityGrant: %w", err)
		}
		revision.Status.MarkResourcesAvailableUnknown("CapacityGrantUpdating", "CapacityGrant is rolling out")
		revision.Status.MarkActiveUnknown("CapacityPending", "Fiber capacity is being renewed")
		r.enqueueAfter(revision, time.Second)
		return nil
	}
	if home.shared != nil {
		// A shared Home is Lampyr's own Deployment, not one the controller
		// runs for this grant, so there is no rollout to read and no grant
		// Pod of this Revision to restart.
		ready, failed, message := sharedGrantReadiness(current)
		if ready {
			ready, message = r.sharedHomeServes(ctx, revision, current)
		}
		switch {
		case failed:
			revision.Status.MarkResourcesAvailableFalse("CapacityGrantFailed", message)
			revision.Status.MarkActiveFalse("CapacityGrantFailed", message)
			r.enqueueAfter(revision, readyResync)
		case !ready:
			revision.Status.MarkResourcesAvailableUnknown("CapacityGrantPending", message)
			revision.Status.MarkContainerHealthyUnknown("ArtifactPending", message)
			revision.Status.MarkActiveUnknown("CapacityPending", message)
			r.enqueueAfter(revision, time.Second)
		default:
			r.markRevisionReady(revision, spec)
		}
		return nil
	}
	deployment, err := r.kube.AppsV1().Deployments(revision.Namespace).Get(ctx, grantDeploymentPrefix+revision.Name, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		deployment = nil
	case err != nil:
		revision.Status.MarkResourcesAvailableUnknown("CapacityGrantReadFailed", err.Error())
		return fmt.Errorf("read CapacityGrant Deployment: %w", err)
	}
	ready, failed, progressExceeded, message := capacityGrantReadiness(current, deployment)
	if failed {
		if progressExceeded {
			if err := r.recoverUnverifiedGrantPods(ctx, current, deployment); err != nil {
				logging.FromContext(ctx).Warnw("Failed to inspect unready CapacityGrant Pods", "error", err)
			}
		}
		revision.Status.MarkResourcesAvailableFalse("CapacityGrantFailed", message)
		revision.Status.MarkActiveFalse("CapacityGrantFailed", message)
		r.enqueueAfter(revision, readyResync)
		return nil
	}
	if !ready {
		if err := r.recoverUnverifiedGrantPods(ctx, current, deployment); err != nil {
			logging.FromContext(ctx).Warnw("Failed to inspect unready CapacityGrant Pods", "error", err)
		}
		revision.Status.MarkResourcesAvailableUnknown("CapacityGrantPending", message)
		revision.Status.MarkContainerHealthyUnknown("ArtifactPending", message)
		revision.Status.MarkActiveUnknown("CapacityPending", message)
		r.enqueueAfter(revision, time.Second)
		return nil
	}
	r.clearGrantRecovery(current.GetUID())
	r.markRevisionReady(revision, spec)
	return nil
}

func (r *Reconciler) markRevisionReady(revision *servingv1.Revision, spec revisionSpec) {
	revision.Status.ContainerStatuses = []servingv1.ContainerStatus{{
		Name:        spec.container.Name,
		ImageDigest: spec.containerImage,
	}}
	revision.Status.MarkResourcesAvailableTrue()
	revision.Status.MarkContainerHealthyTrue()
	revision.Status.MarkActiveTrue()
	r.enqueueAfter(revision, readyResync)
}

// enqueueAfter reconciles revision again after delay. A Reconciler built
// without a controller, as in tests, only reconciles when it is called.
func (r *Reconciler) enqueueAfter(revision *servingv1.Revision, delay time.Duration) {
	if r.impl != nil {
		r.impl.EnqueueAfter(revision, delay)
	}
}

// capacityGrantReadiness reads the controller's conditions for the spec
// Lampyr wrote last. Ready alone is not enough: grant Pods hold the
// hypervisor device, so the controller replaces them with the Recreate
// strategy, and a Ready reported before the old Pod went describes that
// Pod, which serves the old spec, such as an old caller thumbprint. The
// new ReplicaSet must be available too. A rollout the Deployment gave up
// on is a failure, not a wait.
//
// The conditions alone can still be stale. The controller computes a
// pass's status from the Deployment as it found it before that pass
// applied the spec, so the pass that first observes a new spec reports the
// old Pod's finished rollout under the new generation. The controller
// patches that status only after the apply, and deployment is read after
// grant, so deployment already holds the new template: its own rollout,
// read as kubectl rollout status does, says whether the new Pod serves.
func capacityGrantReadiness(grant *unstructured.Unstructured, deployment *appsv1.Deployment) (ready, failed, progressExceeded bool, message string) {
	found, current := grantConditions(grant)
	if !current {
		return false, false, false, "CapacityGrant status is not current"
	}
	progressing := found["Progressing"]
	if progressing["status"] == "False" {
		exceeded := progressing["reason"] == "ProgressDeadlineExceeded"
		return false, true, exceeded, "CapacityGrant rollout failed: " + describeCondition(progressing)
	}
	if ready, failed, message := grantReady(found); !ready {
		return false, failed, false, message
	}
	if progressing["reason"] != "NewReplicaSetAvailable" {
		return false, false, false, "CapacityGrant is rolling out: " + describeCondition(progressing)
	}
	if deployment == nil {
		return false, false, false, "CapacityGrant Deployment does not exist yet"
	}
	if !deploymentRolledOut(deployment) {
		return false, false, false, "CapacityGrant Deployment is rolling out its current template"
	}
	return true, false, false, ""
}

// sharedHomeServes reports whether a Pod of the shared Home holds grant
// warm and is Ready, as callers are only sent to Ready Pods, and if not, why.
// The grant's own conditions do not say: they end at the grants Secret. When
// that cannot be told, a Revision that was served is taken to be still, so a
// router that restarts does not turn every Revision unready, and one that was
// not yet goes on waiting.
func (r *Reconciler) sharedHomeServes(ctx context.Context, revision *servingv1.Revision, grant *unstructured.Unstructured) (bool, string) {
	serverName, _, _ := unstructured.NestedString(grant.Object, "spec", "home", "serverName")
	uid := string(grant.GetUID())
	unknown := func(err error) (bool, string) {
		served := revision.Status.GetCondition(servingv1.RevisionConditionResourcesAvailable).IsTrue()
		return served, "waiting to hear whether the shared Home serves this Revision: " + err.Error()
	}
	warm, err := r.warmGrants(ctx, serverName, uid)
	if err != nil {
		return unknown(err)
	}
	ready, err := r.readyHomePods(ctx, grant)
	if err != nil {
		return unknown(err)
	}
	for address, uids := range warm.Homes {
		if ready[address] && slices.Contains(uids, uid) {
			return true, ""
		}
	}
	for _, address := range warm.Unheard {
		if ready[address] {
			return unknown(fmt.Errorf("the fiber-router does not hear from %s", address))
		}
	}
	if warm.Anywhere(uid) {
		return false, "the shared Home has warmed this Revision's template, but its Pod is not ready"
	}
	return false, "the shared Home is warming this Revision's template"
}

// readyHomePods returns the addresses of the Pods, of the Home that grant
// names, that fiberd-k8s-controller sends callers to: Ready, and not being
// deleted.
func (r *Reconciler) readyHomePods(ctx context.Context, grant *unstructured.Unstructured) (map[string]bool, error) {
	namespace, _, _ := unstructured.NestedString(grant.Object, "spec", "home", "grantsSecret", "namespace")
	selector, _, err := unstructured.NestedStringMap(grant.Object, "spec", "home", "podSelector")
	if err != nil || namespace == "" || len(selector) == 0 {
		return nil, errors.New("the CapacityGrant does not say which Pods are the shared Home's")
	}
	pods, err := r.kube.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{LabelSelector: labels.SelectorFromSet(selector).String()})
	if err != nil {
		return nil, fmt.Errorf("list the shared Home's Pods: %w", err)
	}
	ready := map[string]bool{}
	for _, pod := range pods.Items {
		for _, condition := range pod.Status.Conditions {
			if pod.DeletionTimestamp == nil && condition.Type == corev1.PodReady && condition.Status == corev1.ConditionTrue {
				ready[pod.Status.PodIP] = true
			}
		}
	}
	return ready, nil
}

// sharedGrantReadiness reads a shared-Home grant's conditions. The
// controller runs nothing for it, so Ready for the current generation is
// all there is, and means only that the grant is in the Home's grants
// Secret.
func sharedGrantReadiness(grant *unstructured.Unstructured) (ready, failed bool, message string) {
	found, current := grantConditions(grant)
	if !current {
		return false, false, "CapacityGrant status is not current"
	}
	return grantReady(found)
}

// grantConditions returns grant's conditions by type, and whether its
// status describes its current generation.
func grantConditions(grant *unstructured.Unstructured) (map[string]map[string]any, bool) {
	observed, _, _ := unstructured.NestedInt64(grant.Object, "status", "observedGeneration")
	if observed != grant.GetGeneration() {
		return nil, false
	}
	conditions, _, _ := unstructured.NestedSlice(grant.Object, "status", "conditions")
	found := map[string]map[string]any{}
	for _, value := range conditions {
		if condition, ok := value.(map[string]any); ok {
			if kind, ok := condition["type"].(string); ok {
				found[kind] = condition
			}
		}
	}
	return found, true
}

// grantReady reads the Ready condition of found.
func grantReady(found map[string]map[string]any) (ready, failed bool, message string) {
	if found["Ready"]["status"] == "True" {
		return true, false, ""
	}
	// These reasons block the controller from applying the spec, and no
	// rollout ends them: InvalidSpec lasts until the spec changes,
	// Forbidden and the conflicts until a RoleBinding is added or
	// another owner's object goes, and the Home reasons until the shared
	// Home's grants Secret takes the grant, which the controller looks for
	// again every minute. So they are failures, not waits, though the
	// Revision is read again every readyResync and recovers once the
	// block clears.
	switch found["Ready"]["reason"] {
	case "InvalidSpec", "Forbidden", "DeploymentConflict", "ServiceConflict",
		"HomeNotFound", "HomeNotAllowed", "HomeNotWritable":
		return false, true, "CapacityGrant is blocked: " + describeCondition(found["Ready"])
	}
	return false, false, "CapacityGrant is not ready: " + describeCondition(found["Ready"])
}

func describeCondition(condition map[string]any) string {
	if message, _ := condition["message"].(string); message != "" {
		return message
	}
	reason, _ := condition["reason"].(string)
	return reason
}

// grantHome is grant's spec.home, or nil for a grant with a Pod of its own.
func grantHome(grant *unstructured.Unstructured) map[string]any {
	home, _, _ := unstructured.NestedMap(grant.Object, "spec", "home")
	return home
}

// sameHome reports whether two spec.home values name one Home. Its Pods'
// labels and server name may change in place; the rest is immutable.
func sameHome(a, b map[string]any) bool {
	return (a == nil) == (b == nil) && a["nodeID"] == b["nodeID"] &&
		equality.Semantic.DeepEqual(a["grantsSecret"], b["grantsSecret"])
}

// keepFixedFields makes a shared-Home grant's desired spec the one it has,
// but for what may change under it: the router's key, the Home's Pod labels
// and server name, and where the Home finds the template. fiberd refuses a
// grant delivered again under the same UID with any other claim changed, and
// the CapacityGrant refuses most such changes, so an installation's new
// endpointMode, or a Revision's new max-scale, would otherwise end a Revision
// that serves. They apply to the Revisions created after them.
func keepFixedFields(current, desired *unstructured.Unstructured) error {
	spec, _, err := unstructured.NestedMap(current.Object, "spec")
	if err != nil {
		return err
	}
	for _, path := range [][]string{
		{"callerThumbprint"},
		{"home", "podSelector"},
		{"home", "serverName"},
		{"zygote", "registry"},
	} {
		value, _, err := unstructured.NestedFieldCopy(desired.Object, append([]string{"spec"}, path...)...)
		if err != nil {
			return err
		}
		if err := unstructured.SetNestedField(spec, value, path...); err != nil {
			return err
		}
	}
	// The annotation is a digest of the whole spec Lampyr would write, which
	// for this grant is the one it has when nothing above changed.
	digest := current.GetAnnotations()[grantSpecAnnotation]
	if !equality.Semantic.DeepEqual(spec, current.Object["spec"]) {
		if digest, err = grantSpecDigest(spec); err != nil {
			return err
		}
	}
	desired.Object["spec"] = spec
	annotations := desired.GetAnnotations()
	annotations[grantSpecAnnotation] = digest
	desired.SetAnnotations(annotations)
	return nil
}

func grantSpecDigest(spec map[string]any) (string, error) {
	encoded, err := json.Marshal(spec)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(encoded)), nil
}

// refuseBindings marks a Revision with service bindings unsupported when
// its grant is on a shared Home, and reports whether it did. A shared
// Home's Fibers run without egress until a trusted egress adapter enforces
// bindings per Revision, so a Revision that needs one would only fail every
// request.
func refuseBindings(revision *servingv1.Revision, spec revisionSpec, home homeConfig) bool {
	if home.shared == nil || len(spec.bindings) == 0 {
		return false
	}
	message := fmt.Sprintf("service bindings (%s) are not supported on a shared Home; remove them from the Service or install Lampyr with homeMode dedicated",
		strings.Join(spec.bindings, ", "))
	revision.Status.MarkResourcesAvailableFalse("ServiceBindingsUnsupported", message)
	revision.Status.MarkContainerHealthyFalse("ServiceBindingsUnsupported", message)
	revision.Status.MarkActiveFalse("ServiceBindingsUnsupported", message)
	return true
}

// refuseTemplate marks a new Revision unsupported when its template is not
// in the shared Home's repository, and reports whether it did. A Home pulls
// every template from its one -registry by the digest the grant carries, so
// such a Revision would be admitted and then fail every clone.
func refuseTemplate(revision *servingv1.Revision, grant *unstructured.Unstructured, home homeConfig) bool {
	registry, _, _ := unstructured.NestedString(grant.Object, "spec", "zygote", "registry")
	if home.shared == nil || registry == home.sharedRegistry {
		return false
	}
	message := fmt.Sprintf("the template is in %s, but the shared Home pulls templates only from %s; deploy the Service again with ly deploy",
		registry, home.sharedRegistry)
	revision.Status.MarkResourcesAvailableFalse("TemplateRepositoryUnsupported", message)
	revision.Status.MarkContainerHealthyFalse("TemplateRepositoryUnsupported", message)
	revision.Status.MarkActiveFalse("TemplateRepositoryUnsupported", message)
	return true
}

// findPlace returns 0 where the shared Home has room for a new Revision, and
// otherwise marks the Revision and returns when to look again. Every Revision
// on a Home takes memory and disk from the others there, so a Home, and a
// Service on it, may have only so many. Knative keeps Revisions no Route names
// for a rollback, and those give up their places, longest without a Route
// first. Only Revisions with traffic, or yet to have any, make a Home full. A
// new Revision no Route names, as when its Service's traffic is pinned to
// another, takes a place that is free and no other's.
func (r *Reconciler) findPlace(ctx context.Context, revision *servingv1.Revision, home homeConfig) (time.Duration, error) {
	// Across namespaces: the Home is one, whoever its grants belong to.
	all := r.dynamic.Resource(capacityGrantResource)
	grants, err := all.List(ctx, metav1.ListOptions{})
	if err != nil {
		return 0, err
	}
	service := revision.Labels[serving.ServiceLabelKey]
	var held, ofService []*unstructured.Unstructured
	for i := range grants.Items {
		grant := &grants.Items[i]
		if kept := grantHome(grant); kept == nil || !sameHome(kept, home.shared) {
			continue
		}
		held = append(held, grant)
		if grant.GetNamespace() == revision.Namespace && grant.GetLabels()[serving.ServiceLabelKey] == service {
			ofService = append(ofService, grant)
		}
	}
	var reason, message string
	among := held
	switch {
	case int64(len(ofService)) >= home.sharedMaxServiceRevisions:
		among = ofService
		reason = reasonSharedHomeServiceLimit
		message = fmt.Sprintf("Service %s already has %d Revisions in use on the shared Home, the most it may (sharedHomeMaxRevisionsPerService); route to fewer, or delete those it does not need",
			service, len(ofService))
	case int64(len(held)) >= home.sharedMaxRevisions:
		reason = reasonSharedHomeFull
		message = fmt.Sprintf("the shared Home already has %d Revisions in use, the most it may (sharedHomeMaxRevisions); delete unused Services, or have the operator size the Home for more",
			len(held))
	default:
		return 0, nil
	}

	leaving, idle, grant := r.idlest(among, held)
	switch {
	case idle == nil || revision.GetRoutingState() == servingv1.RoutingStateReserve:
	case time.Since(revision.CreationTimestamp.Time) < settleTime:
		leaving = true
	default:
		if err := r.takePlace(ctx, idle, grant); err != nil {
			return 0, err
		}
		logging.FromContext(ctx).Infow("An unrouted Revision gives up its place on the shared Home",
			"revision", idle.Namespace+"/"+idle.Name, "for", revision.Namespace+"/"+revision.Name)
		leaving = true
	}
	if leaving {
		revision.Status.MarkResourcesAvailableUnknown("SharedHomeMakingRoom", "a Revision without traffic is giving up its place on the shared Home")
		return time.Second, nil
	}
	revision.Status.MarkResourcesAvailableFalse(reason, message)
	revision.Status.MarkContainerHealthyFalse(reason, message)
	revision.Status.MarkActiveFalse(reason, message)
	return readyResync, nil
}

// idlest returns the Revision that has gone without a Route the longest, of
// those that hold the grants in among, and its grant. leaving is whether to
// wait for one instead: a grant is being deleted, or every unrouted Revision
// lost its Route so recently that it may have requests to finish. While a
// grant on the Home, of those in onHome, is stuck in deletion, it returns
// none. A grant whose Revision cannot be read keeps its place, and so does its
// Configuration's latest Ready Revision: a Route that goes back to following
// the latest is given that one, but not before it is Ready.
func (r *Reconciler) idlest(among, onHome []*unstructured.Unstructured) (leaving bool, idle *servingv1.Revision, held *unstructured.Unstructured) {
	for _, grant := range onHome {
		if deleted := grant.GetDeletionTimestamp(); deleted != nil && time.Since(deleted.Time) >= leavingTime {
			return false, nil, nil
		}
	}
	var draining bool
	for _, grant := range among {
		if grant.GetDeletionTimestamp() != nil {
			leaving = true
			continue
		}
		// A grant has its Revision's name.
		revision, err := r.revisions.Revisions(grant.GetNamespace()).Get(grant.GetName())
		if err != nil || revision.GetRoutingState() != servingv1.RoutingStateReserve || r.latestReady(revision) {
			continue
		}
		at := revision.GetRoutingStateModified()
		if time.Since(at) < drainTime {
			draining = true
			continue
		}
		if idle == nil || at.Before(idle.GetRoutingStateModified()) {
			idle, held = revision, grant
		}
	}
	if leaving {
		return true, nil, nil
	}
	return idle == nil && draining, idle, held
}

// takePlace deletes the grant of idle, a Revision no Route names. A Route
// sends traffic to any Revision that is Ready, so idle stops being Ready
// first. That write fails if idle has changed since it was read, as it has
// if a Route names it again.
func (r *Reconciler) takePlace(ctx context.Context, idle *servingv1.Revision, grant *unstructured.Unstructured) error {
	idle = idle.DeepCopy()
	markPlaceGivenUp(&idle.Status)
	content, err := runtime.DefaultUnstructuredConverter.ToUnstructured(idle)
	if err != nil {
		return err
	}
	object := &unstructured.Unstructured{Object: content}
	object.SetGroupVersionKind(servingv1.SchemeGroupVersion.WithKind("Revision"))
	if _, err := r.dynamic.Resource(revisionResource).Namespace(idle.Namespace).UpdateStatus(ctx, object, metav1.UpdateOptions{}); err != nil {
		return fmt.Errorf("mark Revision %s as without a place: %w", idle.Name, err)
	}
	uid := grant.GetUID()
	err = r.dynamic.Resource(capacityGrantResource).Namespace(grant.GetNamespace()).Delete(ctx, grant.GetName(),
		metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &uid}})
	if err != nil && !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
		return err
	}
	// If it was reconciled between the two writes, it is marked Ready again.
	r.enqueueAfter(idle, 0)
	return nil
}

// wasRefusedPlace reports whether the shared Home had no place for revision
// when it last looked.
func wasRefusedPlace(revision *servingv1.Revision) bool {
	condition := revision.Status.GetCondition(servingv1.RevisionConditionResourcesAvailable)
	return condition != nil && condition.IsFalse() &&
		(condition.Reason == reasonSharedHomeFull || condition.Reason == reasonSharedHomeServiceLimit)
}

// superseded reports whether revision waits for a Route and its
// Configuration has made a later Revision since.
func (r *Reconciler) superseded(revision *servingv1.Revision) bool {
	generation, err := strconv.ParseInt(revision.Labels[serving.ConfigurationGenerationLabelKey], 10, 64)
	if err != nil || revision.GetRoutingState() == servingv1.RoutingStateActive {
		return false
	}
	siblings, err := r.revisions.Revisions(revision.Namespace).List(labels.SelectorFromSet(labels.Set{
		serving.ConfigurationLabelKey: revision.Labels[serving.ConfigurationLabelKey],
	}))
	if err != nil {
		return false
	}
	return slices.ContainsFunc(siblings, func(sibling *servingv1.Revision) bool {
		later, err := strconv.ParseInt(sibling.Labels[serving.ConfigurationGenerationLabelKey], 10, 64)
		return err == nil && later > generation
	})
}

// latestReady reports whether revision is the one a Route that follows its
// Configuration's latest is given. Knative keeps naming it when it stops being
// Ready, as all do while the Home restarts. It is taken to be where the
// Configuration cannot be read.
func (r *Reconciler) latestReady(revision *servingv1.Revision) bool {
	configuration, err := r.configurations.Configurations(revision.Namespace).Get(revision.Labels[serving.ConfigurationLabelKey])
	if apierrors.IsNotFound(err) {
		return false
	}
	return err != nil || configuration.Status.LatestReadyRevisionName == revision.Name
}

// hadPlace reports whether revision, which has no grant, had one before: it
// gave its place up, or its status still says it has one.
func hadPlace(revision *servingv1.Revision) bool {
	condition := revision.Status.GetCondition(servingv1.RevisionConditionResourcesAvailable)
	_, givenUp := revision.Status.Annotations[placeGivenUpAnnotation]
	return givenUp || condition != nil && condition.IsTrue()
}

// markPlaceGivenUp marks a Revision that gave up its place. It is Unknown,
// not failed: a Route may name it again.
func markPlaceGivenUp(status *servingv1.RevisionStatus) {
	const message = "no Route named the Revision, so it gave up its place on the shared Home; it gets one again when a Route does"
	if status.Annotations == nil {
		status.Annotations = map[string]string{}
	}
	status.Annotations[placeGivenUpAnnotation] = "true"
	status.MarkResourcesAvailableUnknown(reasonSharedHomePlaceGivenUp, message)
	status.MarkContainerHealthyUnknown(reasonSharedHomePlaceGivenUp, message)
	status.MarkActiveUnknown(reasonSharedHomePlaceGivenUp, message)
}

// boundParkedSessions lowers a new shared grant's Fiber limit until the
// sessions fiberd may park for it fit the installation's budget. fiberd parks
// a session to the Home's disk when its grant runs short of memory, and keeps
// up to parkedPerFiber write budgets of them for each Fiber the grant may
// run; past the Pod's ephemeral-storage limit the kubelet evicts the Home,
// and every Revision with it. Only a reuse Revision has sessions. A fresh
// one's Fibers are ended instead, so it keeps its limit.
func boundParkedSessions(grant *unstructured.Unstructured, spec revisionSpec, home homeConfig) error {
	if spec.execution.Mode != project.ExecutionReuse {
		return nil
	}
	memory, err := resource.ParseQuantity(spec.memory)
	if err != nil {
		return err
	}
	fibers := home.sharedParkBudget / parkedPerFiber / memory.Value()
	if fibers < 1 {
		most := resource.NewQuantity(home.sharedParkBudget/parkedPerFiber, resource.BinarySI)
		return fmt.Errorf("a reuse Service on the shared Home may have at most %s of memory for each Fiber (a quarter of sharedHomeParkBudget), not %s", most, memory.String())
	}
	if fibers >= spec.maxFibers {
		return nil
	}
	if err := unstructured.SetNestedField(grant.Object, fibers, "spec", "fibers", "max"); err != nil {
		return err
	}
	digest, err := grantSpecDigest(grant.Object["spec"].(map[string]any))
	if err != nil {
		return err
	}
	annotations := grant.GetAnnotations()
	annotations[grantSpecAnnotation] = digest
	grant.SetAnnotations(annotations)
	return nil
}

// deploymentRolledOut reports whether deployment runs its current template
// on every replica and keeps no Pod of an older one.
func deploymentRolledOut(deployment *appsv1.Deployment) bool {
	replicas := int32(1)
	if deployment.Spec.Replicas != nil {
		replicas = *deployment.Spec.Replicas
	}
	status := deployment.Status
	return status.ObservedGeneration == deployment.Generation &&
		status.UpdatedReplicas == replicas &&
		status.Replicas == replicas &&
		status.AvailableReplicas >= replicas
}

// recoverUnverifiedGrantPods restarts a grant Pod wedged by fiberd v0.4.0's
// startup JWKS race, where a transient 5s discovery/JWKS timeout drops the
// one-shot initial GrantAdded event before any template warms and leaves the
// Pod's readiness gate unset until its 30m lease renewal.
func (r *Reconciler) recoverUnverifiedGrantPods(
	ctx context.Context,
	grant *unstructured.Unstructured,
	deployment *appsv1.Deployment,
) error {
	if r.kube == nil || grant == nil || deployment == nil || deployment.Spec.Selector == nil {
		return nil
	}
	if !metav1.IsControlledBy(deployment, grant) {
		return nil
	}
	now := time.Now()
	if r.now != nil {
		now = r.now()
	}
	if !r.canAttemptGrantRecovery(grant.GetUID(), now) {
		return nil
	}
	selector, err := metav1.LabelSelectorAsSelector(deployment.Spec.Selector)
	if err != nil || selector.Empty() {
		return err
	}
	inspectCtx, cancel := context.WithTimeout(ctx, unverifiedGrantInspectTimeout)
	defer cancel()
	pods, err := r.kube.CoreV1().Pods(grant.GetNamespace()).List(inspectCtx, metav1.ListOptions{
		LabelSelector: selector.String(),
	})
	if err != nil {
		return err
	}
	grantUID := string(grant.GetUID())
	replicaSets := map[string]*appsv1.ReplicaSet{}
	var firstErr error
	recordErr := func(err error) {
		if firstErr == nil {
			firstErr = err
		}
	}
	for i := range pods.Items {
		if !r.canAttemptGrantRecovery(grant.GetUID(), now) {
			break
		}
		pod := &pods.Items[i]
		state, ok := unverifiedRunningFiberd(pod, grantUID)
		if !ok {
			continue
		}
		if !state.startedAt.IsZero() && now.Sub(state.startedAt) < unverifiedGrantLogMinAge {
			continue
		}
		owned, err := r.podControlledByDeployment(inspectCtx, pod, deployment, replicaSets)
		if err != nil {
			recordErr(err)
			continue
		}
		if !owned {
			continue
		}
		readLogs := r.podLogs
		if readLogs == nil {
			readLogs = r.readFiberdPodLogs
		}
		logs, err := readLogs(inspectCtx, pod.Namespace, pod.Name)
		if err != nil {
			if !apierrors.IsNotFound(err) && !apierrors.IsBadRequest(err) {
				recordErr(fmt.Errorf("read fiberd logs for Pod %s/%s: %w", pod.Namespace, pod.Name, err))
			}
			continue
		}
		if !isWedgedBeforeInitialJWKSLoad(logs, unverifiedGrantLogBytes) {
			continue
		}
		refreshed, err := r.kube.CoreV1().Pods(pod.Namespace).Get(inspectCtx, pod.Name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			recordErr(fmt.Errorf("re-read Pod %s/%s before recovery: %w", pod.Namespace, pod.Name, err))
			continue
		}
		refreshedState, stillUnverified := unverifiedRunningFiberd(refreshed, grantUID)
		if !stillUnverified || refreshed.UID != pod.UID ||
			refreshedState.containerID != state.containerID ||
			refreshedState.restartCount != state.restartCount {
			continue
		}
		refreshedDeployment, err := r.kube.AppsV1().Deployments(grant.GetNamespace()).Get(inspectCtx, deployment.Name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			recordErr(fmt.Errorf("re-read Deployment %s/%s before recovery: %w", grant.GetNamespace(), deployment.Name, err))
			continue
		}
		if refreshedDeployment.UID != deployment.UID || !metav1.IsControlledBy(refreshedDeployment, grant) {
			continue
		}
		owned, err = r.podControlledByDeployment(inspectCtx, refreshed, refreshedDeployment, nil)
		if err != nil {
			recordErr(err)
			continue
		}
		if !owned {
			continue
		}
		uid := refreshed.UID
		resourceVersion := refreshed.ResourceVersion
		logging.FromContext(ctx).Infow(
			"Restarting grant Pod wedged before initial JWKS load",
			"pod", refreshed.Name,
			"grant", grant.GetName(),
		)
		if err := r.kube.CoreV1().Pods(refreshed.Namespace).Delete(inspectCtx, refreshed.Name, metav1.DeleteOptions{
			Preconditions: &metav1.Preconditions{
				UID:             &uid,
				ResourceVersion: &resourceVersion,
			},
		}); err != nil {
			if !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
				recordErr(err)
			}
			continue
		}
		r.recordGrantRecovery(grant.GetUID(), now)
	}
	return firstErr
}

func (r *Reconciler) podControlledByDeployment(
	ctx context.Context,
	pod *corev1.Pod,
	deployment *appsv1.Deployment,
	cache map[string]*appsv1.ReplicaSet,
) (bool, error) {
	ref := metav1.GetControllerOf(pod)
	if ref == nil || ref.Kind != "ReplicaSet" || !strings.HasPrefix(ref.APIVersion, "apps/") {
		return false, nil
	}
	var rs *appsv1.ReplicaSet
	if cache != nil {
		rs = cache[ref.Name]
	}
	if rs == nil {
		fetched, err := r.kube.AppsV1().ReplicaSets(pod.Namespace).Get(ctx, ref.Name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		if err != nil {
			return false, fmt.Errorf("read ReplicaSet %s/%s: %w", pod.Namespace, ref.Name, err)
		}
		rs = fetched
		if cache != nil {
			cache[ref.Name] = rs
		}
	}
	return rs.UID == ref.UID && metav1.IsControlledBy(rs, deployment), nil
}

func (r *Reconciler) canAttemptGrantRecovery(grantUID types.UID, now time.Time) bool {
	if grantUID == "" {
		return true
	}
	r.recoveryMu.Lock()
	defer r.recoveryMu.Unlock()
	state, exists := r.grantRecoveries[grantUID]
	if !exists {
		return true
	}
	return state.count < maxUnverifiedGrantRecoveries &&
		now.Sub(state.lastAt) >= unverifiedGrantRecoveryCooldown
}

func (r *Reconciler) recordGrantRecovery(grantUID types.UID, now time.Time) {
	if grantUID == "" {
		return
	}
	r.recoveryMu.Lock()
	defer r.recoveryMu.Unlock()
	if r.grantRecoveries == nil {
		r.grantRecoveries = map[types.UID]grantRecoveryState{}
	}
	if len(r.grantRecoveries) >= 1024 {
		for uid, state := range r.grantRecoveries {
			if now.Sub(state.lastAt) > time.Hour {
				delete(r.grantRecoveries, uid)
			}
		}
	}
	state := r.grantRecoveries[grantUID]
	state.count++
	state.lastAt = now
	r.grantRecoveries[grantUID] = state
}

func (r *Reconciler) clearGrantRecovery(grantUID types.UID) {
	if grantUID == "" {
		return
	}
	r.recoveryMu.Lock()
	defer r.recoveryMu.Unlock()
	delete(r.grantRecoveries, grantUID)
}

func (r *Reconciler) readFiberdPodLogs(ctx context.Context, namespace, name string) (string, error) {
	limitBytes := unverifiedGrantLogBytes
	raw, err := r.kube.CoreV1().Pods(namespace).GetLogs(name, &corev1.PodLogOptions{
		Container:  "fiberd",
		LimitBytes: &limitBytes,
	}).DoRaw(ctx)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

type fiberdContainerInstance struct {
	containerID  string
	restartCount int32
	startedAt    time.Time
}

// unverifiedRunningFiberd matches only brand-new grant Pods whose readiness
// gate has never been set. Pods that previously warmed a template keep
// PodConditionZygoteReady across in-place fiberd restarts (where Clone
// self-admits OwnGrant) and intentional grant revocations.
func unverifiedRunningFiberd(pod *corev1.Pod, grantUID string) (fiberdContainerInstance, bool) {
	if pod.DeletionTimestamp != nil || pod.Status.Phase != corev1.PodRunning {
		return fiberdContainerInstance{}, false
	}
	if pod.Labels["app.kubernetes.io/managed-by"] != "fiberd-k8s-controller" {
		return fiberdContainerInstance{}, false
	}
	if grantUID != "" && pod.Labels["fiberd.io/grant-uid"] != grantUID {
		return fiberdContainerInstance{}, false
	}
	if hasPodCondition(pod.Status.Conditions, fiberdPodConditionZygoteReady) {
		return fiberdContainerInstance{}, false
	}
	for i := range pod.Status.ContainerStatuses {
		status := &pod.Status.ContainerStatuses[i]
		if status.Name == "fiberd" && status.State.Running != nil {
			return fiberdContainerInstance{
				containerID:  status.ContainerID,
				restartCount: status.RestartCount,
				startedAt:    status.State.Running.StartedAt.Time,
			}, true
		}
	}
	return fiberdContainerInstance{}, false
}

func hasPodCondition(conditions []corev1.PodCondition, target corev1.PodConditionType) bool {
	for i := range conditions {
		if conditions[i].Type == target {
			return true
		}
	}
	return false
}

func isWedgedBeforeInitialJWKSLoad(logs string, limitBytes int64) bool {
	if limitBytes > 0 && int64(len(logs)) >= limitBytes {
		return false
	}
	if !strings.HasSuffix(logs, "\n") {
		return false
	}
	return strings.Contains(logs, "a delivered grant did not verify:") &&
		strings.Contains(logs, "grant: key set never loaded") &&
		!strings.Contains(logs, "pulling template") &&
		!strings.Contains(logs, "template ready")
}

type revisionSpec struct {
	container         corev1.Container
	containerImage    string
	template          name.Digest
	protocol          networking.ProtocolType
	concurrency       int64
	concurrencyTarget float64
	maxFibers         int64
	memory            string
	execution         project.ExecutionPolicy
	endpointMode      string
	timeout           time.Duration
	// bindings are the names of the Revision's service bindings.
	bindings []string
}

// ResolveConcurrencyTarget applies Knative's hard concurrency limit, soft
// target, and target-utilization settings.
func ResolveConcurrencyTarget(
	annotations map[string]string,
	concurrency int64,
	config *autoscalerconfig.Config,
) (float64, error) {
	total := config.ContainerConcurrencyTargetDefault
	if concurrency != 0 {
		total = float64(concurrency)
	}
	if key, value, ok := autoscaling.TargetAnnotation.Get(annotations); ok {
		target, err := strconv.ParseFloat(value, 64)
		if err != nil || math.IsNaN(target) || math.IsInf(target, 0) || target < autoscaling.TargetMin {
			return 0, fmt.Errorf("%s must be at least %g", key, autoscaling.TargetMin)
		}
		total = target
		if concurrency != 0 {
			total = min(total, float64(concurrency))
		}
	}
	utilization := config.ContainerConcurrencyTargetFraction
	if key, value, ok := autoscaling.TargetUtilizationPercentageAnnotation.Get(annotations); ok {
		percentage, err := strconv.ParseFloat(value, 64)
		if err != nil || math.IsNaN(percentage) || math.IsInf(percentage, 0) ||
			percentage < 1 || percentage > 100 {
			return 0, fmt.Errorf("%s must be in 1..100", key)
		}
		utilization = percentage / 100
	}
	return math.Max(autoscaling.TargetMin, total*utilization), nil
}

func validateRevision(revision *servingv1.Revision) (revisionSpec, error) {
	return validateRevisionWithConfig(revision, defaultAutoscalerConfig)
}

func validateRevisionWithConfig(
	revision *servingv1.Revision,
	autoscalerConfig *autoscalerconfig.Config,
) (revisionSpec, error) {
	if revision.Namespace != "default" {
		return revisionSpec{}, fmt.Errorf("Lampyr currently supports Knative Revisions only in namespace default")
	}
	if len(revision.Spec.Containers) != 1 {
		return revisionSpec{}, fmt.Errorf("exactly one container is required")
	}
	if len(revision.Spec.InitContainers) != 0 || len(revision.Spec.Volumes) != 0 {
		return revisionSpec{}, fmt.Errorf("init containers and volumes are not supported")
	}
	container := revision.Spec.Containers[0]
	if revision.Spec.ServiceAccountName != "" ||
		revision.Spec.RuntimeClassName != nil ||
		revision.Spec.SecurityContext != nil ||
		container.SecurityContext != nil {
		return revisionSpec{}, fmt.Errorf("service-account, runtime-class and security-context overrides are not supported")
	}
	if len(container.Command) != 0 ||
		len(container.Args) != 0 ||
		len(container.Env) != 0 ||
		len(container.EnvFrom) != 0 ||
		container.WorkingDir != "" {
		return revisionSpec{}, fmt.Errorf("container command, args, environment and working-directory overrides are not supported")
	}
	if container.LivenessProbe != nil ||
		container.StartupProbe != nil ||
		!isDefaultReadinessProbe(container.ReadinessProbe) {
		return revisionSpec{}, fmt.Errorf("custom readiness, liveness and startup probes are not supported")
	}
	responseStartTimeout := revision.Spec.ResponseStartTimeoutSeconds != nil &&
		*revision.Spec.ResponseStartTimeoutSeconds != 0
	idleTimeout := revision.Spec.IdleTimeoutSeconds != nil &&
		*revision.Spec.IdleTimeoutSeconds != 0
	if responseStartTimeout || idleTimeout {
		return revisionSpec{}, fmt.Errorf("response-start and idle timeout overrides are not supported")
	}
	for resourceName, quantity := range container.Resources.Requests {
		if resourceName != corev1.ResourceMemory && !quantity.IsZero() {
			return revisionSpec{}, fmt.Errorf("only a memory resource request is supported")
		}
	}
	for _, quantity := range container.Resources.Limits {
		if !quantity.IsZero() {
			return revisionSpec{}, fmt.Errorf("container resource limits are not supported")
		}
	}
	if _, err := name.NewDigest(container.Image, name.StrictValidation); err != nil {
		return revisionSpec{}, fmt.Errorf("container image must be immutable and digest-pinned: %w", err)
	}
	if len(revision.Name) > maxGrantName {
		return revisionSpec{}, fmt.Errorf("Revision names longer than %d characters cannot name a CapacityGrant", maxGrantName)
	}
	template, err := name.NewDigest(strings.TrimSpace(revision.Annotations[templateAnnotation]), name.StrictValidation)
	if err != nil {
		return revisionSpec{}, fmt.Errorf("%s must name a digest-pinned fiberd template; rebuild with ly build where the platform has its helper: %w", templateAnnotation, err)
	}
	if class := revision.Annotations[autoscaling.ClassAnnotationKey]; class != "" {
		return revisionSpec{}, fmt.Errorf("autoscaler class %q is not supported", class)
	}
	if metric := revision.Annotations[autoscaling.MetricAnnotationKey]; metric != "" &&
		metric != autoscaling.Concurrency {
		return revisionSpec{}, fmt.Errorf("autoscaling metric %q is not supported", metric)
	}
	minScale, _, err := scale(revision.Annotations, autoscaling.MinScaleAnnotation, 0)
	if err != nil {
		return revisionSpec{}, err
	}
	maxScale, maxScaleSet, err := scale(
		revision.Annotations,
		autoscaling.MaxScaleAnnotation,
		defaultMaxFibers,
	)
	if err != nil {
		return revisionSpec{}, err
	}
	if maxScaleSet && maxScale == 0 {
		return revisionSpec{}, fmt.Errorf("maxScale=0 (unlimited) is not supported")
	}
	if minScale != 0 {
		return revisionSpec{}, fmt.Errorf("minScale must be 0 until reserved Fiber capacity is supported")
	}
	execution := project.ExecutionPolicy{
		Mode:        revision.Annotations["lampyr.dev/execution-mode"],
		IdleTimeout: revision.Annotations["lampyr.dev/idle-timeout"],
	}
	if execution.Mode == "" {
		execution.Mode = project.ExecutionFresh
	}
	effective, err := (project.Manifest{Execution: &execution}).EffectiveExecution()
	if err != nil {
		return revisionSpec{}, err
	}
	endpointMode, err := parseEndpointMode(revision.Annotations[endpointModeAnnotation])
	if err != nil {
		return revisionSpec{}, fmt.Errorf("%s: %w", endpointModeAnnotation, err)
	}
	bindings, err := parseBindings(revision.Annotations[bindingsAnnotation])
	if err != nil {
		return revisionSpec{}, fmt.Errorf("%s: %w", bindingsAnnotation, err)
	}
	concurrency := revision.Spec.GetContainerConcurrency()
	if concurrency < 0 {
		return revisionSpec{}, fmt.Errorf("containerConcurrency must be non-negative")
	}
	if effective.Mode == project.ExecutionFresh && concurrency != 1 {
		return revisionSpec{}, fmt.Errorf("containerConcurrency must be 1")
	}
	concurrencyTarget, err := ResolveConcurrencyTarget(
		revision.Annotations,
		concurrency,
		autoscalerConfig,
	)
	if err != nil {
		return revisionSpec{}, err
	}
	timeoutSeconds := int64(300)
	if revision.Spec.TimeoutSeconds != nil {
		timeoutSeconds = *revision.Spec.TimeoutSeconds
	}
	if timeoutSeconds <= 0 {
		return revisionSpec{}, fmt.Errorf("timeoutSeconds must be positive")
	}
	memory := "512Mi"
	if quantity := container.Resources.Requests.Memory(); quantity != nil && !quantity.IsZero() {
		memory = strconv.FormatInt(quantity.Value(), 10)
	}
	return revisionSpec{
		container:         container,
		containerImage:    container.Image,
		template:          template,
		protocol:          revision.GetProtocol(),
		concurrency:       concurrency,
		concurrencyTarget: concurrencyTarget,
		maxFibers:         maxScale,
		memory:            memory,
		execution:         effective,
		endpointMode:      endpointMode,
		timeout:           time.Duration(timeoutSeconds) * time.Second,
		bindings:          bindings,
	}, nil
}

// parseBindings reads the comma-separated binding names ly deploy writes.
func parseBindings(raw string) ([]string, error) {
	var names []string
	for _, name := range strings.Split(raw, ",") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if !bindingName.MatchString(name) {
			return nil, fmt.Errorf("invalid service binding name %q", name)
		}
		names = append(names, name)
	}
	return names, nil
}

func parseEndpointMode(raw string) (string, error) {
	mode := strings.TrimSpace(raw)
	switch mode {
	case "", "direct", "handoff":
		return mode, nil
	default:
		return "", fmt.Errorf("unsupported endpoint mode %q (want direct or handoff)", mode)
	}
}

func isDefaultReadinessProbe(probe *corev1.Probe) bool {
	if probe == nil {
		return true
	}
	return probe.TCPSocket != nil &&
		probe.TCPSocket.Port == intstr.FromInt(0) &&
		probe.HTTPGet == nil &&
		probe.Exec == nil &&
		probe.GRPC == nil &&
		probe.InitialDelaySeconds == 0 &&
		probe.TimeoutSeconds == 0 &&
		probe.PeriodSeconds == 0 &&
		probe.SuccessThreshold == 1 &&
		probe.FailureThreshold == 0 &&
		probe.TerminationGracePeriodSeconds == nil
}

func scale(
	annotations map[string]string,
	keys kmap.KeyPriority,
	fallback int64,
) (int64, bool, error) {
	key, value, found := keys.Get(annotations)
	if !found {
		return fallback, false, nil
	}
	parsed, err := strconv.ParseInt(value, 10, 32)
	if err != nil || parsed < 0 {
		return 0, true, fmt.Errorf("%s must be a non-negative integer", key)
	}
	return parsed, true, nil
}

type homePodMetadata struct {
	Labels      map[string]string
	Annotations map[string]string
}

// homeConfig is what every grant Pod of this installation shares.
type homeConfig struct {
	grantImage       string
	helperImage      string
	endpointMode     string
	handoffKeySecret string
	// callerThumbprint names the router's key, the only caller a grant
	// Pod serves.
	callerThumbprint string
	metadata         homePodMetadata
	mirrors          map[string]registryMirror
	// shared, when set, is the spec.home of every grant: the shared Home
	// that serves it instead of a grant Pod of its own.
	shared map[string]any
	// sharedRegistry is the one repository the shared Home pulls templates
	// from, as the cluster reaches it.
	sharedRegistry string
	sharedHomeLimits
}

// sharedHomeLimits is how much of the shared Home new Revisions may take.
type sharedHomeLimits struct {
	sharedMaxRevisions, sharedMaxServiceRevisions int64
	// sharedParkBudget is the bytes of parked sessions one Revision may keep.
	sharedParkBudget int64
}

type registryMirror struct {
	Registry  string `json:"registry"`
	PlainHTTP bool   `json:"plainHttp"`
}

func (r *Reconciler) homeConfiguration(ctx context.Context) (homeConfig, error) {
	installation, err := r.kube.CoreV1().ConfigMaps("kube-system").
		Get(ctx, "lampyr-install", metav1.GetOptions{})
	if err != nil {
		return homeConfig{}, fmt.Errorf("read Lampyr installation metadata: %w", err)
	}
	config := homeConfig{
		grantImage:  strings.TrimSpace(installation.Data["grantImage"]),
		helperImage: strings.TrimSpace(installation.Data["helperImage"]),
	}
	if config.grantImage == "" || config.helperImage == "" {
		return homeConfig{}, fmt.Errorf("Lampyr installation metadata has no grantImage or helperImage")
	}
	if config.endpointMode, err = parseEndpointMode(installation.Data["endpointMode"]); err != nil {
		return homeConfig{}, fmt.Errorf("Lampyr installation metadata endpointMode: %w", err)
	}
	if secret := strings.TrimSpace(installation.Data["handoffKeySecret"]); secret != "" {
		if errs := kvalidation.IsDNS1123Subdomain(secret); len(errs) != 0 {
			return homeConfig{}, fmt.Errorf("invalid Lampyr installation metadata handoffKeySecret %q: %s", secret, strings.Join(errs, ", "))
		}
		config.handoffKeySecret = secret
	}
	if config.metadata, err = parseHomePodMetadata(installation.Data["homePodMetadata"]); err != nil {
		return homeConfig{}, err
	}
	if config.shared, err = parseSharedHome(installation.Data); err != nil {
		return homeConfig{}, err
	}
	// cert-manager issues the router's certificate after install applies
	// it, so a missing one is waited for like the rest of the installation.
	certificate, err := r.kube.CoreV1().Secrets(systemNamespace).Get(ctx, routerCertSecret, metav1.GetOptions{})
	if err != nil {
		return homeConfig{}, fmt.Errorf("read the fiber-router's certificate: %w", err)
	}
	if config.callerThumbprint, err = certificateThumbprint(certificate.Data[corev1.TLSCertKey]); err != nil {
		return homeConfig{}, fmt.Errorf("the fiber-router's certificate: %w", err)
	}
	if raw := strings.TrimSpace(os.Getenv("FIBERD_REGISTRY_MIRRORS")); raw != "" {
		if err := json.Unmarshal([]byte(raw), &config.mirrors); err != nil {
			return homeConfig{}, fmt.Errorf("decode FIBERD_REGISTRY_MIRRORS: %w", err)
		}
	}
	if config.shared != nil {
		if config.sharedHomeLimits, err = parseSharedHomeLimits(installation.Data); err != nil {
			return homeConfig{}, err
		}
		// Where ly deploy pushes every template, which a template reference
		// names without the scheme.
		recorded := strings.TrimPrefix(strings.TrimSpace(installation.Data["templateRepository"]), "http://")
		repository, err := name.NewRepository(recorded, name.StrictValidation)
		if err != nil {
			return homeConfig{}, fmt.Errorf("Lampyr installation metadata homeMode shared needs a templateRepository: %w", err)
		}
		if config.sharedRegistry, err = zygoteRegistry(repository, config.mirrors); err != nil {
			return homeConfig{}, err
		}
	}
	return config, nil
}

// parseSharedHome reads the installation's homeMode and, for a shared
// Home, its coordinates, each defaulting to what k8s/fiber-home.yaml
// deploys. An empty or dedicated homeMode gives every Revision a grant Pod
// of its own, as before shared Homes existed. The default server name has
// the form fiberd-k8s-controller's fiberd-ca-pods policy holds a home's
// certificate to: fiberd-<name>.<namespace>.svc.
func parseSharedHome(data map[string]string) (map[string]any, error) {
	switch mode := strings.TrimSpace(data["homeMode"]); mode {
	case "", "dedicated":
		return nil, nil
	case homeModeShared:
	default:
		return nil, fmt.Errorf("Lampyr installation metadata homeMode %q is not dedicated or shared", mode)
	}
	value := func(key, fallback string) string {
		if v := strings.TrimSpace(data[key]); v != "" {
			return v
		}
		return fallback
	}
	namespace := value("sharedHomeNamespace", defaultSharedHomeNamespace)
	nodeID := value("sharedHomeNodeID", defaultSharedHomeName)
	secret := value("sharedHomeGrantsSecret", defaultSharedHomeGrantsSecret)
	name := value("sharedHomeName", defaultSharedHomeName)
	serverName := value("sharedHomeServerName", "fiberd-"+name+"."+namespace+".svc")
	for _, field := range []struct {
		key, value string
		errs       []string
	}{
		{"sharedHomeNamespace", namespace, kvalidation.IsDNS1123Label(namespace)},
		{"sharedHomeNodeID", nodeID, kvalidation.IsDNS1123Subdomain(nodeID)},
		{"sharedHomeGrantsSecret", secret, kvalidation.IsDNS1123Subdomain(secret)},
		{"sharedHomeName", name, kvalidation.IsValidLabelValue(name)},
		{"sharedHomeServerName", serverName, kvalidation.IsDNS1123Subdomain(serverName)},
	} {
		if len(field.errs) != 0 {
			return nil, fmt.Errorf("invalid Lampyr installation metadata %s %q: %s", field.key, field.value, strings.Join(field.errs, ", "))
		}
	}
	return map[string]any{
		"nodeID":       nodeID,
		"grantsSecret": map[string]any{"namespace": namespace, "name": secret},
		"podSelector":  map[string]any{sharedHomeNameLabel: name},
		// The name the Home's certificate carries, which the router checks
		// whichever Pod address it dials.
		"serverName": serverName,
	}, nil
}

// parseSharedHomeLimits reads the installation's limits on the shared Home.
func parseSharedHomeLimits(data map[string]string) (sharedHomeLimits, error) {
	limits := sharedHomeLimits{
		sharedMaxRevisions:        defaultSharedHomeMaxRevisions,
		sharedMaxServiceRevisions: defaultSharedHomeMaxServiceRevisions,
		sharedParkBudget:          defaultSharedHomeParkBudget,
	}
	for key, limit := range map[string]*int64{
		"sharedHomeMaxRevisions":           &limits.sharedMaxRevisions,
		"sharedHomeMaxRevisionsPerService": &limits.sharedMaxServiceRevisions,
		"sharedHomeParkBudget":             &limits.sharedParkBudget,
	} {
		raw := strings.TrimSpace(data[key])
		if raw == "" {
			continue
		}
		quantity, err := resource.ParseQuantity(raw)
		if err != nil || quantity.Value() < 1 {
			return sharedHomeLimits{}, fmt.Errorf("invalid Lampyr installation metadata %s %q: want a positive quantity", key, raw)
		}
		*limit = quantity.Value()
	}
	return limits, nil
}

// certificateThumbprint is fiberd's tlsconf.ThumbprintFile over PEM: the
// RFC 7638 thumbprint of the first certificate's public key, which fiberd
// compares with a grant's cnf jkt. A renewal over the same key keeps it.
func certificateThumbprint(data []byte) (string, error) {
	for {
		var block *pem.Block
		if block, data = pem.Decode(data); block == nil {
			return "", fmt.Errorf("holds no PEM certificate")
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return "", err
		}
		return tlsconf.Thumbprint(certificate)
	}
}

// zygoteRegistry is where grant Pods pull the template from. ly deploy
// records the registry it pushed to, which for a local registry is an
// address only the host can reach, so a mirror maps it to the one the
// cluster reaches.
func zygoteRegistry(repository name.Repository, mirrors map[string]registryMirror) (string, error) {
	registry := repository.RegistryStr()
	mirror, found := mirrors[registry]
	if !found {
		return repository.Name(), nil
	}
	if strings.TrimSpace(mirror.Registry) == "" {
		return "", fmt.Errorf("registry mirror for %s is empty", registry)
	}
	address := mirror.Registry + "/" + repository.RepositoryStr()
	if mirror.PlainHTTP {
		address = "http://" + address
	}
	return address, nil
}

func parseHomePodMetadata(raw string) (homePodMetadata, error) {
	metadata := homePodMetadata{
		Labels:      map[string]string{},
		Annotations: map[string]string{},
	}
	if strings.TrimSpace(raw) == "" {
		return metadata, nil
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &document); err != nil {
		return homePodMetadata{}, fmt.Errorf("decode homePodMetadata: %w", err)
	}
	for field, encoded := range document {
		var entries map[string]string
		if field != "labels" && field != "annotations" {
			return homePodMetadata{}, fmt.Errorf("homePodMetadata supports only labels and annotations")
		}
		if err := json.Unmarshal(encoded, &entries); err != nil {
			return homePodMetadata{}, fmt.Errorf("decode homePodMetadata %s: %w", field, err)
		}
		for key, value := range entries {
			if errors := kvalidation.IsQualifiedName(key); len(errors) != 0 {
				return homePodMetadata{}, fmt.Errorf("invalid home Pod metadata key %q: %s", key, strings.Join(errors, ", "))
			}
			if len(value) > 4096 || strings.ContainsRune(value, '\x00') {
				return homePodMetadata{}, fmt.Errorf("invalid home Pod metadata value for %q", key)
			}
			if isControllerReservedKey(key) {
				return homePodMetadata{}, fmt.Errorf("homePodMetadata %s key %q is reserved by fiberd-k8s-controller, which would refuse every grant", field, key)
			}
			if field == "labels" {
				if errors := kvalidation.IsValidLabelValue(value); len(errors) != 0 {
					return homePodMetadata{}, fmt.Errorf("invalid home Pod label %q: %s", key, strings.Join(errors, ", "))
				}
				if isReservedHomeLabel(key) {
					return homePodMetadata{}, fmt.Errorf("homePodMetadata cannot override label %q", key)
				}
				metadata.Labels[key] = value
			} else {
				metadata.Annotations[key] = value
			}
		}
	}
	return metadata, nil
}

// controllerReservedKeyPrefixes are the grant Pod label and annotation key
// prefixes fiberd-k8s-controller refuses as InvalidSpec, from its
// podtemplate.reservedKeyPrefixes; it refuses keys under a fiberd.io
// subdomain too.
var controllerReservedKeyPrefixes = []string{
	"fiberd.io/",
	"container.apparmor.security.beta.kubernetes.io/",
	"seccomp.security.alpha.kubernetes.io/",
	"container.seccomp.security.alpha.kubernetes.io/",
	"k8s.v1.cni.cncf.io/",
	"cni.projectcalico.org/",
	"io.kubernetes.cri-o.",
	"dev.gvisor.",
	"io.katacontainers.",
}

func isControllerReservedKey(key string) bool {
	return strings.Contains(key, ".fiberd.io/") ||
		slices.ContainsFunc(controllerReservedKeyPrefixes, func(prefix string) bool { return strings.HasPrefix(key, prefix) })
}

func isReservedHomeLabel(key string) bool {
	switch key {
	case "app",
		"lampyr.dev/home",
		"edge.lampyr.dev/service",
		"serving.knative.dev/revision",
		"serving.knative.dev/service":
		return true
	default:
		return false
	}
}

func (r *Reconciler) reconcileBackendService(
	ctx context.Context,
	revision *servingv1.Revision,
	protocol networking.ProtocolType,
) error {
	portName := networking.ServicePortName(protocol)
	appProtocol := networking.AppProtocol(protocol)
	port := int32(networking.ServicePort(protocol))
	router := routerService
	if protocol == networking.ProtocolH2C {
		router = routerH2CService
	}
	desired := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      revision.Name,
			Namespace: revision.Namespace,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "lampyr",
				"serving.knative.dev/revision": revision.Name,
			},
			OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(
				revision,
				servingv1.SchemeGroupVersion.WithKind("Revision"),
			)},
		},
		Spec: corev1.ServiceSpec{
			Type:         corev1.ServiceTypeExternalName,
			ExternalName: router,
			Ports: []corev1.ServicePort{{
				Name:        portName,
				AppProtocol: appProtocol,
				Port:        port,
				TargetPort:  intstr.FromInt(int(port)),
				Protocol:    corev1.ProtocolTCP,
			}},
		},
	}
	services := r.kube.CoreV1().Services(revision.Namespace)
	current, err := services.Get(ctx, revision.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		_, err = services.Create(ctx, desired, metav1.CreateOptions{})
		return err
	}
	if err != nil {
		return err
	}
	if !metav1.IsControlledBy(current, revision) {
		return fmt.Errorf("Service %s/%s is not controlled by the current Revision", revision.Namespace, revision.Name)
	}
	if current.Spec.Type != desired.Spec.Type ||
		current.Spec.ExternalName != desired.Spec.ExternalName ||
		len(current.Spec.Ports) != 1 ||
		current.Spec.Ports[0].Name != desired.Spec.Ports[0].Name ||
		current.Spec.Ports[0].Port != desired.Spec.Ports[0].Port {
		updated := current.DeepCopy()
		updated.Spec.Type = desired.Spec.Type
		updated.Spec.ExternalName = desired.Spec.ExternalName
		updated.Spec.Ports = desired.Spec.Ports
		_, err := services.Update(ctx, updated, metav1.UpdateOptions{})
		return err
	}
	return nil
}

func desiredCapacityGrant(
	revision *servingv1.Revision,
	spec revisionSpec,
	home homeConfig,
) (*unstructured.Unstructured, error) {
	registry, err := zygoteRegistry(spec.template.Context(), home.mirrors)
	if err != nil {
		return nil, err
	}
	labels := map[string]any{
		"app.kubernetes.io/managed-by":      "lampyr",
		"serving.knative.dev/revision":      revision.Name,
		"serving.knative.dev/service":       revision.Labels["serving.knative.dev/service"],
		"serving.knative.dev/configuration": revision.Labels["serving.knative.dev/configuration"],
	}
	podLabels := map[string]any{
		"lampyr.dev/home":              "true",
		"serving.knative.dev/revision": revision.Name,
		"serving.knative.dev/service":  revision.Labels["serving.knative.dev/service"],
	}
	for key, value := range home.metadata.Labels {
		podLabels[key] = value
	}
	podAnnotations := map[string]any{}
	for key, value := range home.metadata.Annotations {
		podAnnotations[key] = value
	}
	ceiling := homeMemoryCeiling(spec.maxFibers)
	limits := map[string]any{
		"memory":                    "2Gi",
		"ephemeral-storage":         strconv.FormatInt(homeEphemeralStorage, 10),
		"hyperlight.dev/hypervisor": int64(1),
	}
	// A grant of up to defaultMaxFibers keeps the default memory ceiling.
	if ceiling != defaultGrantCeiling {
		limits["memory"] = strconv.FormatInt(ceiling+homeMemoryHeadroom, 10)
	}
	grantSpec := map[string]any{
		"zygote": map[string]any{
			"digest":            spec.template.DigestStr(),
			"registry":          registry,
			"sealKeySecretName": sealKeySecret,
		},
		"fibers":           map[string]any{"max": spec.maxFibers},
		"writeBudget":      spec.memory,
		"callerThumbprint": home.callerThumbprint,
		"runtime":          "hyperlight",
		"helperImage":      home.helperImage,
		"podTemplate": map[string]any{
			"metadata": map[string]any{"labels": podLabels, "annotations": podAnnotations},
			"spec": map[string]any{
				"nodeSelector": map[string]any{
					"kubernetes.io/os":   "linux",
					"kubernetes.io/arch": "amd64",
				},
				"containers": []any{map[string]any{
					"name":  "fiberd",
					"image": home.grantImage,
					"args":  []any{"-grant-ceiling=" + strconv.FormatInt(ceiling, 10)},
					// The controller copies limits to requests, so these
					// are what the grant Pod reserves. The hypervisor
					// resource lands the Pod on a node with /dev/kvm. CPU
					// is a request alone, so the Pod is never throttled.
					"resources": map[string]any{
						"limits":   limits,
						"requests": map[string]any{"cpu": homeCPURequest(spec.maxFibers)},
					},
				}},
			},
		},
	}
	endpointMode := home.endpointMode
	if spec.endpointMode != "" {
		endpointMode = spec.endpointMode
	}
	if endpointMode == "handoff" {
		grantSpec["endpointMode"] = "handoff"
		if home.handoffKeySecret != "" {
			grantSpec["handoffKeySecretName"] = home.handoffKeySecret
		}
	}
	if home.shared != nil {
		// The shared Home's Deployment is Lampyr's own, so it, not the
		// grant, sets the Pod, the helper and the handoff master key (a
		// Secret beside the Home, which tenants cannot read). The CRD
		// refuses the first two beside spec.home.
		delete(grantSpec, "podTemplate")
		delete(grantSpec, "helperImage")
		delete(grantSpec, "handoffKeySecretName")
		grantSpec["home"] = runtime.DeepCopyJSONValue(home.shared)
	}
	digest, err := grantSpecDigest(grantSpec)
	if err != nil {
		return nil, err
	}
	owner, _ := json.Marshal(metav1.NewControllerRef(
		revision,
		servingv1.SchemeGroupVersion.WithKind("Revision"),
	))
	var ownerReference map[string]any
	_ = json.Unmarshal(owner, &ownerReference)
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "fiberd.io/v1alpha1",
		"kind":       "CapacityGrant",
		"metadata": map[string]any{
			"name":      revision.Name,
			"namespace": revision.Namespace,
			"labels":    labels,
			"annotations": map[string]any{
				"lampyr.dev/container-image": spec.containerImage,
				grantSpecAnnotation:          digest,
			},
			"ownerReferences": []any{ownerReference},
		},
		"spec": grantSpec,
	}}, nil
}

// homeCPURequest is the CPU a grant Pod asks the scheduler for, as the
// old home did: 10m up to defaultMaxFibers, then a millicore per allowed
// Fiber, at most two CPUs, which keeps CPU for the Pod's own probes when
// many Fibers restore at once. It is a request with no limit, so the Pod
// may use every CPU the node has free: a cap throttles restores, which
// every cold request waits for, and a two-CPU cap made a burst of 1,000
// cold requests three times slower. The controller makes a grant Pod's
// memory limit its request, but leaves a CPU request without a limit
// alone (Azure/fiberd-k8s-controller#39).
func homeCPURequest(fibers int64) string {
	if fibers <= defaultMaxFibers {
		return defaultHomeCPU
	}
	return strconv.FormatInt(min(fibers, maxHomeCPU), 10) + "m"
}

// homeMemoryCeiling is the memory ceiling for a grant that may run fibers
// Fibers: 1.5 GiB up to defaultMaxFibers, then 16 MiB per Fiber, at most
// maxGrantCeiling. The controller makes the grant Pod's memory limit its
// request too, so the scheduler places it only where that memory is free.
func homeMemoryCeiling(fibers int64) int64 {
	if fibers <= defaultMaxFibers {
		return defaultGrantCeiling
	}
	return min(maxGrantCeiling, fibers*perFiberHomeMemory)
}

func ensureGrantIdentity(
	current *unstructured.Unstructured,
	desired *unstructured.Unstructured,
) error {
	currentOwner := metav1.GetControllerOf(current)
	desiredOwner := metav1.GetControllerOf(desired)
	if currentOwner == nil ||
		desiredOwner == nil ||
		currentOwner.APIVersion != desiredOwner.APIVersion ||
		currentOwner.Kind != desiredOwner.Kind ||
		currentOwner.Name != desiredOwner.Name ||
		currentOwner.UID != desiredOwner.UID {
		return fmt.Errorf("CapacityGrant is not controlled by the current Revision")
	}
	currentDigest, _, _ := unstructured.NestedString(current.Object, "spec", "zygote", "digest")
	desiredDigest, _, _ := unstructured.NestedString(desired.Object, "spec", "zygote", "digest")
	if currentDigest != desiredDigest {
		return fmt.Errorf("CapacityGrant already serves template %q, want %q", currentDigest, desiredDigest)
	}
	return nil
}

func (r *Reconciler) FinalizeKind(context.Context, *servingv1.Revision) reconciler.Event {
	// Retain Finalizer implementation so Knative clears revisions.serving.knative.dev
	// finalizers written by earlier installations without touching ConfigMaps.
	return nil
}
