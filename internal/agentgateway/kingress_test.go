// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

package agentgateway

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/hyperlight-dev/lampyr/internal/fiberdintegration"
	"github.com/hyperlight-dev/lampyr/internal/project"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/types/known/structpb"
	"gopkg.in/yaml.v3"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"
	"knative.dev/networking/pkg/apis/networking"
	netv1alpha1 "knative.dev/networking/pkg/apis/networking/v1alpha1"
	servingv1 "knative.dev/serving/pkg/apis/serving/v1"
)

func generateTestCert(t *testing.T, host string) ([]byte, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func TestControllerSyncMarksKIngressReadyAndWritesConfig(t *testing.T) {
	router, _ := setupTestRouter(t, project.ExecutionReuse, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))

	ing := &netv1alpha1.Ingress{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "networking.internal.knative.dev/v1alpha1",
			Kind:       "Ingress",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:       "hello",
			Namespace:  "default",
			Generation: 3,
			Annotations: map[string]string{
				networking.IngressClassAnnotationKey: IngressClass,
			},
		},
		Spec: netv1alpha1.IngressSpec{
			Rules: []netv1alpha1.IngressRule{{
				Hosts:      []string{"hello.default.localhost"},
				Visibility: netv1alpha1.IngressVisibilityExternalIP,
				HTTP: &netv1alpha1.HTTPIngressRuleValue{
					Paths: []netv1alpha1.HTTPIngressPath{{
						Splits: []netv1alpha1.IngressBackendSplit{{
							IngressBackend: netv1alpha1.IngressBackend{
								ServiceNamespace: "default",
								ServiceName:      "hello-00001",
								ServicePort:      intstr.FromInt(80),
							},
							Percent: 100,
						}},
					}},
				},
			}},
		},
	}
	ingMap, err := runtime.DefaultUnstructuredConverter.ToUnstructured(ing)
	if err != nil {
		t.Fatal(err)
	}

	fakeAPI := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme(), &unstructured.Unstructured{Object: ingMap})

	readySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz/ready" || strings.HasPrefix(r.URL.Path, "/__lampyr_config_gen/") {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(readySrv.Close)

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	ctrl := &Controller{
		API:                fakeAPI,
		Router:             router,
		Table:              NewTable(),
		ConfigPath:         cfgPath,
		CertsDir:           filepath.Join(dir, "certs"),
		ReadinessURL:       readySrv.URL + "/healthz/ready",
		GenerationProbeURL: readySrv.URL,
	}
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatalf("Sync failed: %v", err)
	}

	cfgData, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read written config: %v", err)
	}
	if !strings.Contains(string(cfgData), "hello.default.localhost") || !strings.Contains(string(cfgData), "127.0.0.1:18081") {
		t.Fatalf("unexpected generated config:\n%s", cfgData)
	}

	updatedRaw, err := fakeAPI.Resource(kingressGVR).Namespace("default").Get(context.Background(), "hello", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var updated netv1alpha1.Ingress
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(updatedRaw.Object, &updated); err != nil {
		t.Fatal(err)
	}
	if !updated.Status.GetCondition(netv1alpha1.IngressConditionReady).IsTrue() || updated.Status.ObservedGeneration != 3 {
		t.Fatalf("KIngress status was not marked Ready: %+v", updated.Status)
	}
}

func TestTLSSecretIsolationPermissionsAndPruning(t *testing.T) {
	router, _ := setupTestRouter(t, project.ExecutionReuse, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))

	certPEM, keyPEM := generateTestCert(t, "secure.default.localhost")
	sameNSSecret := &corev1.Secret{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Name: "app-tls", Namespace: "default"},
		Data:       map[string][]byte{corev1.TLSCertKey: certPEM, corev1.TLSPrivateKeyKey: keyPEM},
	}
	systemSecret := &corev1.Secret{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Name: "fiber-router-tls", Namespace: "lampyr-system"},
		Data:       map[string][]byte{corev1.TLSCertKey: certPEM, corev1.TLSPrivateKeyKey: keyPEM},
	}

	crossNSIng := &netv1alpha1.Ingress{
		TypeMeta:   metav1.TypeMeta{APIVersion: "networking.internal.knative.dev/v1alpha1", Kind: "Ingress"},
		ObjectMeta: metav1.ObjectMeta{Name: "cross-ns", Namespace: "default", Generation: 1, Annotations: map[string]string{networking.IngressClassAnnotationKey: IngressClass}},
		Spec: netv1alpha1.IngressSpec{
			TLS: []netv1alpha1.IngressTLS{{
				Hosts:           []string{"stolen.default.localhost"},
				SecretNamespace: "lampyr-system",
				SecretName:      "fiber-router-tls",
			}},
			Rules: []netv1alpha1.IngressRule{{
				Hosts:      []string{"stolen.default.localhost"},
				Visibility: netv1alpha1.IngressVisibilityExternalIP,
				HTTP: &netv1alpha1.HTTPIngressRuleValue{
					Paths: []netv1alpha1.HTTPIngressPath{{
						Splits: []netv1alpha1.IngressBackendSplit{{
							IngressBackend: netv1alpha1.IngressBackend{ServiceNamespace: "default", ServiceName: "hello-00001", ServicePort: intstr.FromInt(80)},
							Percent:        100,
						}},
					}},
				},
			}},
		},
	}
	validIng := &netv1alpha1.Ingress{
		TypeMeta:   metav1.TypeMeta{APIVersion: "networking.internal.knative.dev/v1alpha1", Kind: "Ingress"},
		ObjectMeta: metav1.ObjectMeta{Name: "valid-tls", Namespace: "default", Generation: 1, Annotations: map[string]string{networking.IngressClassAnnotationKey: IngressClass}},
		Spec: netv1alpha1.IngressSpec{
			HTTPOption: netv1alpha1.HTTPOptionRedirected,
			TLS: []netv1alpha1.IngressTLS{{
				Hosts:      []string{"secure.default.localhost"},
				SecretName: "app-tls",
			}},
			Rules: []netv1alpha1.IngressRule{{
				Hosts:      []string{"secure.default.localhost"},
				Visibility: netv1alpha1.IngressVisibilityExternalIP,
				HTTP: &netv1alpha1.HTTPIngressRuleValue{
					Paths: []netv1alpha1.HTTPIngressPath{{
						Splits: []netv1alpha1.IngressBackendSplit{{
							IngressBackend: netv1alpha1.IngressBackend{ServiceNamespace: "default", ServiceName: "hello-00001", ServicePort: intstr.FromInt(80)},
							Percent:        100,
						}},
					}},
				},
			}},
		},
	}

	toUnstr := func(obj any) *unstructured.Unstructured {
		m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
		if err != nil {
			t.Fatal(err)
		}
		return &unstructured.Unstructured{Object: m}
	}

	fakeAPI := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
		runtime.NewScheme(),
		map[schema.GroupVersionResource]string{
			kingressGVR: "IngressList",
			secretGVR:   "SecretList",
		},
		toUnstr(sameNSSecret),
		toUnstr(systemSecret),
		toUnstr(crossNSIng),
		toUnstr(validIng),
	)

	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/__lampyr_config_gen/") {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(probeSrv.Close)

	dir := t.TempDir()
	certsDir := filepath.Join(dir, "certs")
	ctrl := &Controller{
		API:                fakeAPI,
		Router:             router,
		Table:              NewTable(),
		ConfigPath:         filepath.Join(dir, "config.yaml"),
		CertsDir:           certsDir,
		GenerationProbeURL: probeSrv.URL,
	}
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatalf("Sync failed: %v", err)
	}

	// Cross-namespace TLS reference must be rejected (Ready=False).
	crossRaw, err := fakeAPI.Resource(kingressGVR).Namespace("default").Get(context.Background(), "cross-ns", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var updatedCross netv1alpha1.Ingress
	_ = runtime.DefaultUnstructuredConverter.FromUnstructured(crossRaw.Object, &updatedCross)
	if updatedCross.Status.GetCondition(netv1alpha1.IngressConditionReady).IsTrue() {
		t.Fatalf("cross-namespace TLS KIngress was erroneously marked Ready: %+v", updatedCross.Status)
	}

	// Valid same-namespace TLS secret must materialize tls.key with mode 0600.
	keyPath := filepath.Join(certsDir, certDirKey("default", "app-tls", certPEM, keyPEM), "tls.key")
	keyInfo, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat materialized tls.key: %v", err)
	}
	if keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("tls.key mode = %o, want 0600", keyInfo.Mode().Perm())
	}

	// Deleting valid-tls KIngress must prune its materialized secret directory.
	if err := fakeAPI.Resource(kingressGVR).Namespace("default").Delete(context.Background(), "valid-tls", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		t.Fatalf("expected deleted KIngress TLS key %s to be pruned, stat err=%v", keyPath, err)
	}
}

func TestControllerSyncRevisionsFromKubernetesWithoutRoutesDir(t *testing.T) {
	fc := &fakeFiberClient{endpoint: "10.244.0.10:30001"}
	router, err := fiberdintegration.NewRouter(fakeHomeResolver{client: fc}, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = router.Close() })

	zero := int64(0)
	timeoutSec := int64(45)
	rev := &servingv1.Revision{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "serving.knative.dev/v1",
			Kind:       "Revision",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "app-00001",
			Namespace: "default",
			UID:       "uid-1",
			Labels: map[string]string{
				"serving.knative.dev/routingState": "active",
			},
			Annotations: map[string]string{
				"lampyr.dev/fiberd-template": "reg.example/app@sha256:" + strings.Repeat("a", 64),
				"lampyr.dev/execution-mode":  project.ExecutionReuse,
				"lampyr.dev/idle-timeout":    "60s",
			},
		},
		Spec: servingv1.RevisionSpec{
			ContainerConcurrency: &zero,
			TimeoutSeconds:       &timeoutSec,
			PodSpec: corev1.PodSpec{
				Containers: []corev1.Container{{
					Name:  "user-container",
					Ports: []corev1.ContainerPort{{Name: "h2c", ContainerPort: 8080}},
				}},
			},
		},
	}
	rev.Status.InitializeConditions()

	ing := &netv1alpha1.Ingress{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "networking.internal.knative.dev/v1alpha1",
			Kind:       "Ingress",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:       "app",
			Namespace:  "default",
			Generation: 1,
			Annotations: map[string]string{
				networking.IngressClassAnnotationKey: IngressClass,
			},
		},
		Spec: netv1alpha1.IngressSpec{
			Rules: []netv1alpha1.IngressRule{{
				Hosts:      []string{"app.default.localhost"},
				Visibility: netv1alpha1.IngressVisibilityExternalIP,
				HTTP: &netv1alpha1.HTTPIngressRuleValue{
					Paths: []netv1alpha1.HTTPIngressPath{{
						Splits: []netv1alpha1.IngressBackendSplit{{
							IngressBackend: netv1alpha1.IngressBackend{
								ServiceNamespace: "default",
								ServiceName:      "app-00001",
								ServicePort:      intstr.FromInt(80),
							},
							Percent: 100,
						}},
					}},
				},
			}},
		},
	}

	revMap, err := runtime.DefaultUnstructuredConverter.ToUnstructured(rev)
	if err != nil {
		t.Fatal(err)
	}
	ingMap, err := runtime.DefaultUnstructuredConverter.ToUnstructured(ing)
	if err != nil {
		t.Fatal(err)
	}

	fakeAPI := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
		runtime.NewScheme(),
		map[schema.GroupVersionResource]string{
			revisionGVR: "RevisionList",
			kingressGVR: "IngressList",
			secretGVR:   "SecretList",
		},
		&unstructured.Unstructured{Object: revMap},
		&unstructured.Unstructured{Object: ingMap},
	)

	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/__lampyr_config_gen/") {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(probeSrv.Close)

	dir := t.TempDir()
	ctrl := &Controller{
		API:                fakeAPI,
		Router:             router,
		Table:              NewTable(),
		SyncRevisions:      true,
		ConfigPath:         filepath.Join(dir, "config.yaml"),
		CertsDir:           filepath.Join(dir, "certs"),
		GenerationProbeURL: probeSrv.URL,
	}

	probe := router.ProbeHandler()
	preReady := httptest.NewRecorder()
	probe.ServeHTTP(preReady, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if preReady.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz before initial Sync = %d, want 503", preReady.Code)
	}

	// 1. Revision not Ready yet: KIngress stays unready and Router rejects traffic.
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatalf("Sync before Revision Ready: %v", err)
	}
	postReady := httptest.NewRecorder()
	probe.ServeHTTP(postReady, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if postReady.Code != http.StatusOK {
		t.Fatalf("/readyz after initial Sync = %d, want 200", postReady.Code)
	}
	if _, fail := router.BeginAcquisition(context.Background(), "default", "app-00001", http.MethodGet, "/"); fail == nil {
		t.Fatal("unready Revision should not be routable yet")
	}
	ingRaw, err := fakeAPI.Resource(kingressGVR).Namespace("default").Get(context.Background(), "app", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var curIng netv1alpha1.Ingress
	_ = runtime.DefaultUnstructuredConverter.FromUnstructured(ingRaw.Object, &curIng)
	if curIng.Status.GetCondition(netv1alpha1.IngressConditionReady).IsTrue() {
		t.Fatal("KIngress became Ready before its target Revision was Ready")
	}

	// 2. Revision becomes Ready: Sync loads RevisionRoute into Router and marks KIngress Ready.
	rev.Status.MarkResourcesAvailableTrue()
	rev.Status.MarkContainerHealthyTrue()
	rev.Status.MarkActiveTrue()
	readyRevMap, err := runtime.DefaultUnstructuredConverter.ToUnstructured(rev)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fakeAPI.Resource(revisionGVR).Namespace("default").Update(context.Background(), &unstructured.Unstructured{Object: readyRevMap}, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatalf("Sync after Revision Ready: %v", err)
	}
	lease, fail := router.BeginAcquisition(context.Background(), "default", "app-00001", http.MethodGet, "/")
	if fail != nil {
		t.Fatalf("BeginAcquisition after Revision Ready failed: %+v", fail)
	}
	if !lease.AllowConcurrent || lease.Timeout != 45*time.Second {
		t.Fatalf("unexpected synced Lease settings: AllowConcurrent=%v Timeout=%s", lease.AllowConcurrent, lease.Timeout)
	}
	lease.Finish(http.StatusOK, fiberdintegration.LeaseOK)

	ingRaw, err = fakeAPI.Resource(kingressGVR).Namespace("default").Get(context.Background(), "app", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	curIng = netv1alpha1.Ingress{}
	_ = runtime.DefaultUnstructuredConverter.FromUnstructured(ingRaw.Object, &curIng)
	if !curIng.Status.GetCondition(netv1alpha1.IngressConditionReady).IsTrue() {
		t.Fatalf("KIngress was not marked Ready once Revision became Ready: %+v", curIng.Status)
	}
	renderedCfg, err := os.ReadFile(filepath.Join(dir, "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(renderedCfg), "127.0.0.1:18081") {
		t.Fatalf("expected reuse Revision route to forward through local proxy:\n%s", renderedCfg)
	}

	// 2b. Recreated Revision with a new UID while unready does NOT inherit readiness.
	recreated := rev.DeepCopy()
	recreated.UID = "uid-2"
	recreated.Status = servingv1.RevisionStatus{}
	recreated.Status.InitializeConditions()
	recreatedMap, err := runtime.DefaultUnstructuredConverter.ToUnstructured(recreated)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fakeAPI.Resource(revisionGVR).Namespace("default").Update(context.Background(), &unstructured.Unstructured{Object: recreatedMap}, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, fail := router.BeginAcquisition(context.Background(), "default", "app-00001", http.MethodGet, "/"); fail == nil {
		t.Fatal("recreated unready Revision with new UID inherited previous readiness")
	}
	ingRaw, err = fakeAPI.Resource(kingressGVR).Namespace("default").Get(context.Background(), "app", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	curIng = netv1alpha1.Ingress{}
	_ = runtime.DefaultUnstructuredConverter.FromUnstructured(ingRaw.Object, &curIng)
	if curIng.Status.GetCondition(netv1alpha1.IngressConditionReady).IsTrue() {
		t.Fatalf("KIngress remained Ready=True after target Revision became unready: %+v", curIng.Status)
	}

	// 3. Revision deleted: Sync removes it from Router.
	if err := fakeAPI.Resource(revisionGVR).Namespace("default").Delete(context.Background(), "app-00001", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(router.Revisions()) != 0 {
		t.Fatalf("deleted Revision remained in Router: %+v", router.Revisions())
	}
}

func TestControllerBootstrapVersionUnackedGenerationsAndPortH2C(t *testing.T) {
	// 1. RevisionRoute.Version() must ignore runtime-only UID and H2C so
	// servingrevision's /readyz?...&version=... handshake matches.
	canonical := fiberdintegration.RevisionRoute{
		Kind:      "revision",
		Namespace: "default",
		Revision:  "app-00001",
		Execution: project.ExecutionPolicy{Mode: project.ExecutionFresh},
		Timeout:   "300s",
		Routed:    true,
	}
	withRuntimeMeta := canonical
	withRuntimeMeta.UID = "uid-xyz"
	withRuntimeMeta.H2C = true
	if withRuntimeMeta.Version() != canonical.Version() {
		t.Fatalf("RevisionRoute.Version() changed with UID/H2C: got %s vs canonical %s", withRuntimeMeta.Version(), canonical.Version())
	}

	// 2. Empty GenerationProbeURL fails closed.
	fc := &fakeFiberClient{endpoint: "10.244.0.10:30001"}
	router, err := fiberdintegration.NewRouter(fakeHomeResolver{client: fc}, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = router.Close() })

	emptyProbeCtrl := &Controller{
		API:           dynamicfake.NewSimpleDynamicClient(runtime.NewScheme()),
		Router:        router,
		Table:         NewTable(),
		SyncRevisions: true,
		ConfigPath:    filepath.Join(t.TempDir(), "config.yaml"),
		CertsDir:      filepath.Join(t.TempDir(), "certs"),
	}
	if err := emptyProbeCtrl.Sync(context.Background()); err == nil {
		t.Fatal("Sync succeeded with empty GenerationProbeURL, want fail-closed error")
	}

	// 3. Revision with ResourcesAvailable=Unknown(RouterMetadataPending) installs
	// its projection in Router (breaking bootstrap cycle via /readyz?...&version=...)
	// while keeping KIngress pending until Revision becomes Ready=True.
	one := int64(1)
	bootRev := &servingv1.Revision{
		TypeMeta: metav1.TypeMeta{APIVersion: "serving.knative.dev/v1", Kind: "Revision"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "boot-00001",
			Namespace: "default",
			UID:       "boot-uid",
			Labels:    map[string]string{"serving.knative.dev/routingState": "active"},
			Annotations: map[string]string{
				"lampyr.dev/fiberd-template": "reg.example/app@sha256:" + strings.Repeat("b", 64),
				"lampyr.dev/execution-mode":  project.ExecutionFresh,
			},
		},
		Spec: servingv1.RevisionSpec{
			ContainerConcurrency: &one,
			PodSpec: corev1.PodSpec{
				Containers: []corev1.Container{{
					Name:  "user-container",
					Ports: []corev1.ContainerPort{{Name: "h2c", ContainerPort: 8080}},
				}},
			},
		},
	}
	bootRev.Status.InitializeConditions()
	bootRev.Status.MarkResourcesAvailableUnknown("RouterMetadataPending", "waiting for router")

	svcHTTP2 := &corev1.Service{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Service"},
		ObjectMeta: metav1.ObjectMeta{Name: "ext-grpc", Namespace: "default"},
		Spec: corev1.ServiceSpec{
			Ports: []corev1.ServicePort{{Name: networking.ServicePortNameH2C, Port: 9000}},
		},
	}
	bootIng := &netv1alpha1.Ingress{
		TypeMeta: metav1.TypeMeta{APIVersion: "networking.internal.knative.dev/v1alpha1", Kind: "Ingress"},
		ObjectMeta: metav1.ObjectMeta{
			Name:        "boot-ing",
			Namespace:   "default",
			Generation:  1,
			Annotations: map[string]string{networking.IngressClassAnnotationKey: IngressClass},
		},
		Spec: netv1alpha1.IngressSpec{
			Rules: []netv1alpha1.IngressRule{{
				Hosts:      []string{"boot.default.localhost"},
				Visibility: netv1alpha1.IngressVisibilityExternalIP,
				HTTP: &netv1alpha1.HTTPIngressRuleValue{
					Paths: []netv1alpha1.HTTPIngressPath{{
						Splits: []netv1alpha1.IngressBackendSplit{
							{
								IngressBackend: netv1alpha1.IngressBackend{
									ServiceNamespace: "default",
									ServiceName:      "boot-00001",
									ServicePort:      intstr.FromInt(80),
								},
								Percent: 50,
							},
							{
								IngressBackend: netv1alpha1.IngressBackend{
									ServiceNamespace: "default",
									ServiceName:      "ext-grpc",
									ServicePort:      intstr.FromString(networking.ServicePortNameH2C),
								},
								Percent: 50,
							},
						},
					}},
				},
			}},
		},
	}

	toU := func(obj any) *unstructured.Unstructured {
		m, uerr := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
		if uerr != nil {
			t.Fatal(uerr)
		}
		return &unstructured.Unstructured{Object: m}
	}
	fakeAPI := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
		runtime.NewScheme(),
		map[schema.GroupVersionResource]string{
			revisionGVR: "RevisionList",
			kingressGVR: "IngressList",
			secretGVR:   "SecretList",
			serviceGVR:  "ServiceList",
		},
		toU(bootRev), toU(svcHTTP2), toU(bootIng),
	)

	var rejectProbe bool
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rejectProbe {
			http.Error(w, "probe hold", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(probeSrv.Close)

	dir := t.TempDir()
	certsDir := filepath.Join(dir, "certs")
	table := NewTable()
	ctrl := &Controller{
		API:                fakeAPI,
		Router:             router,
		Table:              table,
		SyncRevisions:      true,
		ConfigPath:         filepath.Join(dir, "config.yaml"),
		CertsDir:           certsDir,
		GenerationProbeURL: probeSrv.URL,
	}
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatalf("Sync with RouterMetadataPending failed: %v", err)
	}
	expectedVer := (fiberdintegration.RevisionRoute{
		Kind:      "revision",
		Namespace: "default",
		Revision:  "boot-00001",
		Execution: project.ExecutionPolicy{Mode: project.ExecutionFresh},
		Timeout:   "5m0s",
		Routed:    true,
	}).Version()
	verRec := httptest.NewRecorder()
	router.ProbeHandler().ServeHTTP(verRec, httptest.NewRequest(http.MethodGet, "/readyz?namespace=default&revision=boot-00001&version="+expectedVer, nil))
	if verRec.Code != http.StatusOK {
		t.Fatalf("/readyz version check during RouterMetadataPending = %d %s, want 200", verRec.Code, verRec.Body.String())
	}
	// While still RouterMetadataPending (never Ready=True yet), traffic admission must fail closed with 503.
	if _, fail := router.BeginAcquisition(context.Background(), "default", "boot-00001", http.MethodGet, "/"); fail == nil || fail.Status != http.StatusServiceUnavailable {
		t.Fatalf("BeginAcquisition during RouterMetadataPending = %+v, want 503 failure", fail)
	}
	// Run a second Sync while Revision is still only RouterMetadataPending:
	// KIngress must remain unready rather than treating Router's installed route
	// as previouslyReady.
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatalf("second Sync with RouterMetadataPending failed: %v", err)
	}
	bootIngRaw, err := fakeAPI.Resource(kingressGVR).Namespace("default").Get(context.Background(), "boot-ing", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var curBootIng netv1alpha1.Ingress
	_ = runtime.DefaultUnstructuredConverter.FromUnstructured(bootIngRaw.Object, &curBootIng)
	if curBootIng.Status.GetCondition(netv1alpha1.IngressConditionReady).IsTrue() {
		t.Fatalf("boot-ing marked Ready while Revision remained RouterMetadataPending: %+v", curBootIng.Status)
	}
	// Verify ext-grpc ServicePortNameH2C ("http2") was detected as H2C.
	var foundSvcH2C bool
	for _, r := range ctrl.liveRules {
		for _, sp := range r.Splits {
			if sp.ServiceHost == "ext-grpc.default.svc.cluster.local:9000" && sp.H2C {
				foundSvcH2C = true
			}
		}
	}
	if !foundSvcH2C {
		t.Fatalf("expected ext-grpc split using ServicePortNameH2C (%q) to set H2C=true: %+v", networking.ServicePortNameH2C, ctrl.liveRules)
	}

	// 4. Written-but-unacknowledged generation B retains its TLS cert and route
	// across a later Sync C whose write or probe has not yet succeeded.
	certPEM, keyPEM := generateTestCert(t, "b.default.localhost")
	tlsSecB := &corev1.Secret{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Name: "tls-b", Namespace: "default"},
		Data:       map[string][]byte{corev1.TLSCertKey: certPEM, corev1.TLSPrivateKeyKey: keyPEM},
	}
	ingB := bootIng.DeepCopy()
	ingB.Name = "ing-b"
	ingB.Spec.TLS = []netv1alpha1.IngressTLS{{
		Hosts:           []string{"b.default.localhost"},
		SecretName:      "tls-b",
		SecretNamespace: "default",
	}}
	if _, err := fakeAPI.Resource(secretGVR).Namespace("default").Create(context.Background(), toU(tlsSecB), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := fakeAPI.Resource(kingressGVR).Namespace("default").Create(context.Background(), toU(ingB), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	rejectProbe = true
	bCtx, cancelB := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancelB()
	if err := ctrl.Sync(bCtx); err == nil {
		t.Fatal("expected Sync B to time out on generation probe")
	}
	bCertPath := filepath.Join(certsDir, certDirKey("default", "tls-b", certPEM, keyPEM), "tls.key")
	if _, err := os.Stat(bCertPath); err != nil {
		t.Fatalf("unacknowledged generation B cert missing: %v", err)
	}
	// Delete ing-b for generation C while probe still fails: B's cert must STILL be retained!
	if err := fakeAPI.Resource(kingressGVR).Namespace("default").Delete(context.Background(), "ing-b", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	cCtx, cancelC := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancelC()
	if err := ctrl.Sync(cCtx); err == nil {
		t.Fatal("expected Sync C to time out on generation probe")
	}
	if _, err := os.Stat(bCertPath); err != nil {
		t.Fatalf("unacknowledged generation B cert was prematurely pruned during unacknowledged Sync C: %v", err)
	}
	// Once C's probe succeeds, B's cert is retired cleanly.
	rejectProbe = false
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatalf("Sync C after probe recovery failed: %v", err)
	}
	if _, err := os.Stat(bCertPath); !os.IsNotExist(err) {
		t.Fatalf("expected generation B cert to be pruned once C became active, err=%v", err)
	}

	// Mark boot-00001 Ready=True, sync, then delete boot-00001 directly: it must
	// remain staged during an unacknowledged sync and be removed once acknowledged.
	bootRev.Status.MarkResourcesAvailableTrue()
	bootRev.Status.MarkContainerHealthyTrue()
	bootRev.Status.MarkActiveTrue()
	if _, err := fakeAPI.Resource(revisionGVR).Namespace("default").Update(context.Background(), toU(bootRev), metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := fakeAPI.Resource(revisionGVR).Namespace("default").Delete(context.Background(), "boot-00001", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	rejectProbe = true
	delHoldCtx, cancelDelHold := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancelDelHold()
	if err := ctrl.Sync(delHoldCtx); err == nil {
		t.Fatal("expected unacknowledged delete Sync to time out")
	}
	// While delete generation is unacknowledged, boot-00001 remains staged for in-flight traffic.
	if l, fail := router.BeginAcquisition(context.Background(), "default", "boot-00001", http.MethodGet, "/"); fail != nil {
		t.Fatalf("expected staged Revision during unacknowledged delete Sync, got %+v", fail)
	} else {
		l.Finish(http.StatusOK, fiberdintegration.LeaseOK)
	}
	rejectProbe = false
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, fail := router.BeginAcquisition(context.Background(), "default", "boot-00001", http.MethodGet, "/"); fail == nil {
		t.Fatal("deleted Ready Revision survived acknowledged Sync")
	}

	// 5. SyncRevisions=false preserves split H2C hint from KIngress ServicePort
	// when projected lampyr-routes omits RevisionRoute.H2C.
	projRoutesDir := t.TempDir()
	rawProj, err := json.Marshal(canonical)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projRoutesDir, "revision-default_app-00001.json"), rawProj, 0o644); err != nil {
		t.Fatal(err)
	}
	projRouter, err := fiberdintegration.NewRouter(fakeHomeResolver{client: fc}, projRoutesDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = projRouter.Close() })
	projIng := &netv1alpha1.Ingress{
		TypeMeta: metav1.TypeMeta{APIVersion: "networking.internal.knative.dev/v1alpha1", Kind: "Ingress"},
		ObjectMeta: metav1.ObjectMeta{
			Name:        "proj-h2c",
			Namespace:   "default",
			Annotations: map[string]string{networking.IngressClassAnnotationKey: IngressClass},
		},
		Spec: netv1alpha1.IngressSpec{
			Rules: []netv1alpha1.IngressRule{{
				Hosts:      []string{"proj.default.localhost"},
				Visibility: netv1alpha1.IngressVisibilityExternalIP,
				HTTP: &netv1alpha1.HTTPIngressRuleValue{
					Paths: []netv1alpha1.HTTPIngressPath{{
						Splits: []netv1alpha1.IngressBackendSplit{{
							IngressBackend: netv1alpha1.IngressBackend{
								ServiceNamespace: "default",
								ServiceName:      "app-00001",
								ServicePort:      intstr.FromString(networking.ServicePortNameH2C),
							},
							Percent: 100,
						}},
					}},
				},
			}},
		},
	}
	projCtrl := &Controller{
		API:                dynamicfake.NewSimpleDynamicClient(runtime.NewScheme(), toU(projIng)),
		Router:             projRouter,
		Table:              NewTable(),
		SyncRevisions:      false,
		ConfigPath:         filepath.Join(t.TempDir(), "config.yaml"),
		CertsDir:           filepath.Join(t.TempDir(), "certs"),
		GenerationProbeURL: probeSrv.URL,
	}
	if err := projCtrl.Sync(context.Background()); err != nil {
		t.Fatalf("projCtrl.Sync failed: %v", err)
	}
	var foundProjH2C bool
	for _, r := range projCtrl.liveRules {
		if len(r.Hostnames) == 1 && r.Hostnames[0] == "proj.default.localhost" && r.H2C && len(r.Splits) == 1 && r.Splits[0].H2C {
			foundProjH2C = true
		}
	}
	if !foundProjH2C {
		t.Fatalf("SyncRevisions=false dropped split H2C hint: %+v", projCtrl.liveRules)
	}
}

func TestControllerUsesAutoscalerConfigForReuseTarget(t *testing.T) {
	zero := int64(0)
	revision := &servingv1.Revision{
		TypeMeta: metav1.TypeMeta{APIVersion: "serving.knative.dev/v1", Kind: "Revision"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "reuse-target-00001",
			Namespace: "default",
			UID:       "reuse-target-uid",
			Annotations: map[string]string{
				"lampyr.dev/fiberd-template": "reg.example/app@sha256:" + strings.Repeat("c", 64),
				"lampyr.dev/execution-mode":  project.ExecutionReuse,
			},
		},
		Spec: servingv1.RevisionSpec{
			ContainerConcurrency: &zero,
			PodSpec: corev1.PodSpec{Containers: []corev1.Container{{
				Name: "user-container",
			}}},
		},
	}
	config := &corev1.ConfigMap{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "ConfigMap"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "config-autoscaler",
			Namespace: "knative-serving",
		},
		Data: map[string]string{
			"container-concurrency-target-default":    "200",
			"container-concurrency-target-percentage": "50",
		},
	}
	toU := func(obj any) *unstructured.Unstructured {
		m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
		if err != nil {
			t.Fatal(err)
		}
		return &unstructured.Unstructured{Object: m}
	}
	configMapGVR := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "configmaps"}
	api := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
		runtime.NewScheme(),
		map[schema.GroupVersionResource]string{
			revisionGVR:  "RevisionList",
			configMapGVR: "ConfigMapList",
		},
		toU(revision),
		toU(config),
	)
	controller := &Controller{API: api}
	snapshot, err := controller.buildClusterRevisions(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	route := snapshot.routes["default/reuse-target-00001"]
	if route.TargetConcurrency == nil || *route.TargetConcurrency != 100 {
		t.Fatalf("TargetConcurrency = %v, want 100 from config-autoscaler", route.TargetConcurrency)
	}

	manifest, err := os.ReadFile("../../k8s/fiber-router.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"kind: Role\nmetadata:\n  name: lampyr-gateway-autoscaler-config\n  namespace: knative-serving",
		"resources: [configmaps]\n    resourceNames: [config-autoscaler]\n    verbs: [get]",
		"kind: RoleBinding\nmetadata:\n  name: lampyr-gateway-autoscaler-config\n  namespace: knative-serving",
		"name: fiber-router\n    namespace: lampyr-system",
	} {
		if !strings.Contains(string(manifest), required) {
			t.Fatalf("fiber-router manifest lacks autoscaler RBAC %q", required)
		}
	}
}

func TestControllerNeverRestoresSupersededRevisionUID(t *testing.T) {
	fc := &fakeFiberClient{endpoint: "10.244.0.10:30001"}
	router, err := fiberdintegration.NewRouter(fakeHomeResolver{client: fc}, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = router.Close() })

	one := int64(1)
	revisionA := &servingv1.Revision{
		TypeMeta: metav1.TypeMeta{APIVersion: "serving.knative.dev/v1", Kind: "Revision"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "recreated-00001",
			Namespace: "default",
			UID:       "uid-a",
			Labels:    map[string]string{"serving.knative.dev/routingState": "active"},
			Annotations: map[string]string{
				"lampyr.dev/fiberd-template": "reg.example/app@sha256:" + strings.Repeat("d", 64),
				"lampyr.dev/execution-mode":  project.ExecutionFresh,
			},
		},
		Spec: servingv1.RevisionSpec{
			ContainerConcurrency: &one,
			PodSpec: corev1.PodSpec{Containers: []corev1.Container{{
				Name: "user-container",
			}}},
		},
	}
	revisionA.Status.InitializeConditions()
	revisionA.Status.MarkResourcesAvailableTrue()
	revisionA.Status.MarkContainerHealthyTrue()
	revisionA.Status.MarkActiveTrue()
	toU := func(obj any) *unstructured.Unstructured {
		m, convErr := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
		if convErr != nil {
			t.Fatal(convErr)
		}
		return &unstructured.Unstructured{Object: m}
	}
	api := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
		runtime.NewScheme(),
		map[schema.GroupVersionResource]string{
			revisionGVR: "RevisionList",
			kingressGVR: "IngressList",
		},
		toU(revisionA),
	)
	var rejectProbe bool
	probe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if rejectProbe {
			http.Error(w, "hold", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(probe.Close)
	controller := &Controller{
		API:                api,
		Router:             router,
		Table:              NewTable(),
		SyncRevisions:      true,
		ConfigPath:         filepath.Join(t.TempDir(), "config.yaml"),
		CertsDir:           filepath.Join(t.TempDir(), "certs"),
		GenerationProbeURL: probe.URL,
		ProbeWaitTimeout:   30 * time.Millisecond,
	}
	if err := controller.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}

	revisionB := revisionA.DeepCopy()
	revisionB.UID = "uid-b"
	revisionB.Status = servingv1.RevisionStatus{}
	revisionB.Status.InitializeConditions()
	if _, err := api.Resource(revisionGVR).Namespace("default").Update(
		context.Background(),
		toU(revisionB),
		metav1.UpdateOptions{},
	); err != nil {
		t.Fatal(err)
	}
	rejectProbe = true
	controller.lastReadyGen = "force-replacement-probe"
	if err := controller.Sync(context.Background()); err == nil {
		t.Fatal("replacement generation unexpectedly acknowledged")
	}
	if err := api.Resource(revisionGVR).Namespace("default").Delete(
		context.Background(),
		"recreated-00001",
		metav1.DeleteOptions{},
	); err != nil {
		t.Fatal(err)
	}
	if err := controller.Sync(context.Background()); err == nil {
		t.Fatal("delete generation unexpectedly acknowledged")
	}
	if restored, ok := router.Revisions()["default/recreated-00001"]; ok && restored.UID == "uid-a" {
		t.Fatalf("superseded UID A was restored after UID B disappeared: %+v", restored)
	}
}

func TestControllerPrunesRevisionUIDHistoryAfterConfirmedGeneration(t *testing.T) {
	fc := &fakeFiberClient{endpoint: "10.244.0.10:30001"}
	router, err := fiberdintegration.NewRouter(fakeHomeResolver{client: fc}, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = router.Close() })

	one := int64(1)
	newRevision := func(name, uid string) *unstructured.Unstructured {
		rev := &servingv1.Revision{
			TypeMeta: metav1.TypeMeta{APIVersion: "serving.knative.dev/v1", Kind: "Revision"},
			ObjectMeta: metav1.ObjectMeta{
				Name:      name,
				Namespace: "default",
				Labels:    map[string]string{"serving.knative.dev/routingState": "active"},
				Annotations: map[string]string{
					"lampyr.dev/fiberd-template": "reg.example/app@sha256:" + strings.Repeat("d", 64),
					"lampyr.dev/execution-mode":  project.ExecutionFresh,
				},
			},
			Spec: servingv1.RevisionSpec{
				ContainerConcurrency: &one,
				PodSpec: corev1.PodSpec{Containers: []corev1.Container{{
					Name: "user-container",
				}}},
			},
		}
		rev.Status.InitializeConditions()
		rev.Status.MarkResourcesAvailableTrue()
		rev.Status.MarkContainerHealthyTrue()
		rev.Status.MarkActiveTrue()
		m, convErr := runtime.DefaultUnstructuredConverter.ToUnstructured(rev)
		if convErr != nil {
			t.Fatal(convErr)
		}
		obj := &unstructured.Unstructured{Object: m}
		obj.Object["metadata"].(map[string]any)["uid"] = uid
		return obj
	}
	api := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
		runtime.NewScheme(),
		map[schema.GroupVersionResource]string{
			revisionGVR: "RevisionList",
			kingressGVR: "IngressList",
		},
		newRevision("gone-00001", "uid-gone"),
		newRevision("kept-00001", "uid-kept"),
	)
	var rejectProbe bool
	probe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if rejectProbe {
			http.Error(w, "hold", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(probe.Close)
	controller := &Controller{
		API:                api,
		Router:             router,
		Table:              NewTable(),
		SyncRevisions:      true,
		ConfigPath:         filepath.Join(t.TempDir(), "config.yaml"),
		CertsDir:           filepath.Join(t.TempDir(), "certs"),
		GenerationProbeURL: probe.URL,
		ProbeWaitTimeout:   30 * time.Millisecond,
	}
	if err := controller.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := controller.latestRevisionUIDs; len(got) != 2 || got["default/gone-00001"] != "uid-gone" || got["default/kept-00001"] != "uid-kept" {
		t.Fatalf("confirmed history = %v, want both live Revisions", got)
	}

	if err := api.Resource(revisionGVR).Namespace("default").Delete(
		context.Background(),
		"gone-00001",
		metav1.DeleteOptions{},
	); err != nil {
		t.Fatal(err)
	}
	rejectProbe = true
	if err := controller.Sync(context.Background()); err == nil {
		t.Fatal("deletion generation unexpectedly acknowledged")
	}
	if _, ok := controller.latestRevisionUIDs["default/gone-00001"]; !ok {
		t.Fatal("unconfirmed generation pruned UID history; superseded UIDs must be retained while a probe fails")
	}

	rejectProbe = false
	if err := controller.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok := controller.latestRevisionUIDs["default/gone-00001"]; ok {
		t.Fatalf("UID history retained deleted Revision after confirmed generation: %v", controller.latestRevisionUIDs)
	}
	if got := controller.latestRevisionUIDs["default/kept-00001"]; got != "uid-kept" {
		t.Fatalf("UID history for live Revision = %q, want uid-kept", got)
	}
}

func TestControllerFollowUpReviewFixes(t *testing.T) {
	fc := &fakeFiberClient{endpoint: "10.244.0.10:30001"}
	router, err := fiberdintegration.NewRouter(fakeHomeResolver{client: fc}, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = router.Close() })

	toU := func(obj any) *unstructured.Unstructured {
		m, uerr := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
		if uerr != nil {
			t.Fatal(uerr)
		}
		return &unstructured.Unstructured{Object: m}
	}

	// 1. Pre-existing cert directory on disk before first successful probe must NOT be pruned.
	dir := t.TempDir()
	certsDir := filepath.Join(dir, "certs")
	preRestartCert := filepath.Join(certsDir, "tls-pre-restart", "tls.key")
	if err := os.MkdirAll(filepath.Dir(preRestartCert), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(preRestartCert, []byte("old-key"), 0o600); err != nil {
		t.Fatal(err)
	}

	var allowProbe bool
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !allowProbe {
			http.Error(w, "hold", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(probeSrv.Close)

	one := int64(1)
	rev := &servingv1.Revision{
		TypeMeta: metav1.TypeMeta{APIVersion: "serving.knative.dev/v1", Kind: "Revision"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "rev-1",
			Namespace: "default",
			UID:       "uid-1",
			Labels:    map[string]string{"serving.knative.dev/routingState": "active"},
			Annotations: map[string]string{
				"lampyr.dev/fiberd-template": "reg.example/app@sha256:" + strings.Repeat("c", 64),
				"lampyr.dev/execution-mode":  project.ExecutionFresh,
			},
		},
		Spec: servingv1.RevisionSpec{ContainerConcurrency: &one},
	}
	rev.Status.InitializeConditions()
	rev.Status.MarkResourcesAvailableTrue()
	rev.Status.MarkContainerHealthyTrue()
	rev.Status.MarkActiveTrue()

	svc81 := &corev1.Service{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Service"},
		ObjectMeta: metav1.ObjectMeta{Name: "http-svc-81", Namespace: "default"},
		Spec: corev1.ServiceSpec{
			Ports: []corev1.ServicePort{{Name: "http", Port: 81}},
		},
	}
	svcNumericH2C := &corev1.Service{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Service"},
		ObjectMeta: metav1.ObjectMeta{Name: "grpc-numeric", Namespace: "default"},
		Spec: corev1.ServiceSpec{
			Ports: []corev1.ServicePort{{Name: networking.ServicePortNameH2C, Port: 9000}},
		},
	}
	ing := &netv1alpha1.Ingress{
		TypeMeta: metav1.TypeMeta{APIVersion: "networking.internal.knative.dev/v1alpha1", Kind: "Ingress"},
		ObjectMeta: metav1.ObjectMeta{
			Name:        "app-ing",
			Namespace:   "default",
			Generation:  1,
			Annotations: map[string]string{networking.IngressClassAnnotationKey: IngressClass},
		},
		Spec: netv1alpha1.IngressSpec{
			Rules: []netv1alpha1.IngressRule{{
				Hosts:      []string{"app.default.localhost"},
				Visibility: netv1alpha1.IngressVisibilityExternalIP,
				HTTP: &netv1alpha1.HTTPIngressRuleValue{
					Paths: []netv1alpha1.HTTPIngressPath{
						{
							Path: "/rev",
							Splits: []netv1alpha1.IngressBackendSplit{
								{
									IngressBackend: netv1alpha1.IngressBackend{
										ServiceNamespace: "default",
										ServiceName:      "rev-1",
										ServicePort:      intstr.FromInt(80),
									},
									Percent: 100,
								},
								{
									// 0% split with unresolved named port must be ignored!
									IngressBackend: netv1alpha1.IngressBackend{
										ServiceNamespace: "default",
										ServiceName:      "missing-zero-svc",
										ServicePort:      intstr.FromString("unresolved-port"),
									},
									Percent: 0,
								},
							},
						},
						{
							Path: "/svc",
							Splits: []netv1alpha1.IngressBackendSplit{
								{
									IngressBackend: netv1alpha1.IngressBackend{
										ServiceNamespace: "default",
										ServiceName:      "http-svc-81",
										ServicePort:      intstr.FromInt(81),
									},
									Percent: 50,
								},
								{
									IngressBackend: netv1alpha1.IngressBackend{
										ServiceNamespace: "default",
										ServiceName:      "grpc-numeric",
										ServicePort:      intstr.FromInt(9000),
									},
									Percent: 50,
								},
							},
						},
					},
				},
			}},
		},
	}

	fakeAPI := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
		runtime.NewScheme(),
		map[schema.GroupVersionResource]string{
			revisionGVR: "RevisionList",
			kingressGVR: "IngressList",
			secretGVR:   "SecretList",
			serviceGVR:  "ServiceList",
		},
		toU(rev), toU(svc81), toU(svcNumericH2C), toU(ing),
	)

	ctrl := &Controller{
		API:                fakeAPI,
		Router:             router,
		Table:              NewTable(),
		SyncRevisions:      true,
		ConfigPath:         filepath.Join(dir, "config.yaml"),
		CertsDir:           certsDir,
		GenerationProbeURL: probeSrv.URL,
	}

	holdCtx, cancelHold := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancelHold()
	if err := ctrl.Sync(holdCtx); err == nil {
		t.Fatal("expected initial Sync to time out while probe holds")
	}
	if _, err := os.Stat(preRestartCert); err != nil {
		t.Fatalf("pre-restart TLS cert was deleted before first confirmed probe: %v", err)
	}

	allowProbe = true
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatalf("Sync after probe allowed failed: %v", err)
	}
	if _, err := os.Stat(preRestartCert); !os.IsNotExist(err) {
		t.Fatalf("expected pre-restart TLS cert to be pruned after first confirmed probe, err=%v", err)
	}

	// Verify /rev path survived despite 0% unresolved split and KIngress became Ready!
	ingRaw, err := fakeAPI.Resource(kingressGVR).Namespace("default").Get(context.Background(), "app-ing", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var curIng netv1alpha1.Ingress
	_ = runtime.DefaultUnstructuredConverter.FromUnstructured(ingRaw.Object, &curIng)
	if !curIng.Status.GetCondition(netv1alpha1.IngressConditionReady).IsTrue() {
		t.Fatalf("app-ing not Ready (0%% split blocked readiness): %+v", curIng.Status)
	}

	// Verify http-svc-81 has H2C=false while grpc-numeric:9000 has H2C=true.
	var saw81H1, saw9000H2C bool
	for _, r := range ctrl.liveRules {
		if r.PathPrefix == "/svc" {
			for _, sp := range r.Splits {
				if sp.ServiceHost == "http-svc-81.default.svc.cluster.local:81" && !sp.H2C {
					saw81H1 = true
				}
				if sp.ServiceHost == "grpc-numeric.default.svc.cluster.local:9000" && sp.H2C {
					saw9000H2C = true
				}
			}
		}
	}
	if !saw81H1 || !saw9000H2C {
		t.Fatalf("unexpected Service H2C detection (saw81H1=%v saw9000H2C=%v): %+v", saw81H1, saw9000H2C, ctrl.liveRules)
	}

	// 2. Previously-Ready Revision reporting CapacityGrantFailed (ResourcesAvailable=False)
	// must stop admitting traffic and mark KIngress unready.
	rev.Status.MarkResourcesAvailableFalse("CapacityGrantFailed", "grant failed")
	if _, err := fakeAPI.Resource(revisionGVR).Namespace("default").Update(context.Background(), toU(rev), metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, fail := router.BeginAcquisition(context.Background(), "default", "rev-1", http.MethodGet, "/"); fail == nil {
		t.Fatal("failed Revision (CapacityGrantFailed) remained routable via previouslyReady")
	}
}

func TestControllerClusterLocalTLSIsolation(t *testing.T) {
	router, _ := setupTestRouter(t, project.ExecutionReuse, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(probeSrv.Close)

	privCert, privKey := generateTestCert(t, "priv.default.svc.cluster.local")
	defCert, defKey := generateTestCert(t, "*.default.example.com")
	dir := t.TempDir()
	defCertPath := filepath.Join(dir, "default.crt")
	defKeyPath := filepath.Join(dir, "default.key")
	if err := os.WriteFile(defCertPath, defCert, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(defKeyPath, defKey, 0o600); err != nil {
		t.Fatal(err)
	}

	privSecret := &corev1.Secret{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Name: "priv-tls", Namespace: "default"},
		Data: map[string][]byte{
			corev1.TLSCertKey:       privCert,
			corev1.TLSPrivateKeyKey: privKey,
		},
	}
	privIng := &netv1alpha1.Ingress{
		TypeMeta: metav1.TypeMeta{APIVersion: "networking.internal.knative.dev/v1alpha1", Kind: "Ingress"},
		ObjectMeta: metav1.ObjectMeta{
			Name:       "priv-ing",
			Namespace:  "default",
			Generation: 1,
			Annotations: map[string]string{
				networking.IngressClassAnnotationKey: IngressClass,
			},
		},
		Spec: netv1alpha1.IngressSpec{
			TLS: []netv1alpha1.IngressTLS{{
				// Omitted Hosts on a mixed public/private Ingress: must infer ONLY
				// priv.default.svc.cluster.local from the certificate SAN, never pub-mixed.default.example.com!
				SecretName: "priv-tls",
			}},
			Rules: []netv1alpha1.IngressRule{
				{
					Hosts:      []string{"pub-mixed.default.example.com"},
					Visibility: netv1alpha1.IngressVisibilityExternalIP,
					HTTP: &netv1alpha1.HTTPIngressRuleValue{
						Paths: []netv1alpha1.HTTPIngressPath{{
							Splits: []netv1alpha1.IngressBackendSplit{{
								IngressBackend: netv1alpha1.IngressBackend{
									ServiceNamespace: "default",
									ServiceName:      "hello-00001",
									ServicePort:      intstr.FromInt(80),
								},
								Percent: 100,
							}},
						}},
					},
				},
				{
					Hosts:      []string{"*.svc.cluster.local"},
					Visibility: netv1alpha1.IngressVisibilityClusterLocal,
					HTTP: &netv1alpha1.HTTPIngressRuleValue{
						Paths: []netv1alpha1.HTTPIngressPath{{
							Splits: []netv1alpha1.IngressBackendSplit{{
								IngressBackend: netv1alpha1.IngressBackend{
									ServiceNamespace: "default",
									ServiceName:      "hello-00001",
									ServicePort:      intstr.FromInt(80),
								},
								Percent: 100,
							}},
						}},
					},
				},
			},
		},
	}

	toU := func(obj any) *unstructured.Unstructured {
		m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
		if err != nil {
			t.Fatal(err)
		}
		return &unstructured.Unstructured{Object: m}
	}

	fakeAPI := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
		runtime.NewScheme(),
		map[schema.GroupVersionResource]string{
			revisionGVR: "RevisionList",
			kingressGVR: "IngressList",
			secretGVR:   "SecretList",
			serviceGVR:  "ServiceList",
		},
		toU(privSecret), toU(privIng),
	)

	fakeNow := time.Now()
	cfgPath := filepath.Join(dir, "config.yaml")
	ctrl := &Controller{
		API:                fakeAPI,
		Router:             router,
		Table:              NewTable(),
		ConfigPath:         cfgPath,
		CertsDir:           filepath.Join(dir, "certs"),
		DefaultCert:        defCertPath,
		DefaultKey:         defKeyPath,
		GenerationProbeURL: probeSrv.URL,
		Now:                func() time.Time { return fakeNow },
	}

	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	cfgBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(cfgBytes, &doc); err != nil {
		t.Fatal(err)
	}
	extHTTPS := doc["gateways"].(map[string]any)["external-https"].(map[string]any)
	if listeners, ok := extHTTPS["listeners"].([]any); ok {
		for _, raw := range listeners {
			h := raw.(map[string]any)["hostname"]
			if h == "priv.default.svc.cluster.local" || h == "*.svc.cluster.local" {
				t.Fatalf("ClusterLocal SNI cert leaked onto external-https (%v):\n%s", h, cfgBytes)
			}
		}
	}
	intHTTPS := doc["gateways"].(map[string]any)["internal-https"].(map[string]any)
	sawExactPrivSNI := false
	for _, raw := range intHTTPS["listeners"].([]any) {
		h := raw.(map[string]any)["hostname"]
		if h == "*.svc.cluster.local" {
			t.Fatalf("single-host certificate widened into wildcard SNI listener *.svc.cluster.local:\n%s", cfgBytes)
		}
		if h == "priv.default.svc.cluster.local" {
			sawExactPrivSNI = true
		}
	}
	if !sawExactPrivSNI {
		t.Fatalf("expected narrower SNI listener priv.default.svc.cluster.local on internal-https:\n%s", cfgBytes)
	}

	// Public catch-all rule (omitted Hosts) must publish unclaimed named TLS cert on external-https,
	// while still keeping explicit ClusterLocal rule hosts InternalOnly!
	catchAllIng := &netv1alpha1.Ingress{
		Spec: netv1alpha1.IngressSpec{
			Rules: []netv1alpha1.IngressRule{
				{Visibility: netv1alpha1.IngressVisibilityExternalIP},
				{Hosts: []string{"*.svc.cluster.local"}, Visibility: netv1alpha1.IngressVisibilityClusterLocal},
			},
		},
	}
	if sniHostIsInternalOnly(catchAllIng, "custom.example.com") {
		t.Fatal("public catch-all rule treated unclaimed named TLS host as InternalOnly")
	}
	if !sniHostIsInternalOnly(catchAllIng, "priv.default.svc.cluster.local") {
		t.Fatal("public catch-all rule exposed explicit ClusterLocal TLS host")
	}

}

func TestWave3KingressProbeHostAliasH2CEmptyHeaderOrderAndExpandedHosts(t *testing.T) {
	router, _ := setupTestRouter(t, project.ExecutionFresh, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(probeSrv.Close)

	// Revision backend ExternalName Service uses fiber-router-h2c (SyncRevisions=false omits rev.H2C in route JSON!).
	h2cRevSvc := &corev1.Service{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Service"},
		ObjectMeta: metav1.ObjectMeta{Name: "hello-00001", Namespace: "default"},
		Spec: corev1.ServiceSpec{
			Type:         corev1.ServiceTypeExternalName,
			ExternalName: "fiber-router-h2c.lampyr-system.svc.cluster.local",
			Ports: []corev1.ServicePort{{
				Name: networking.ServicePortNameH2C,
				Port: 81,
			}},
		},
	}

	makeOrderedIngress := func(specialFirst bool) *netv1alpha1.Ingress {
		specialPath := netv1alpha1.HTTPIngressPath{
			Path: "/special",
			Headers: map[string]netv1alpha1.HeaderMatch{
				"X-Empty-Guard": {Exact: ""},
			},
			Splits: []netv1alpha1.IngressBackendSplit{{
				IngressBackend: netv1alpha1.IngressBackend{
					ServiceNamespace: "default",
					ServiceName:      "hello-00001",
					ServicePort:      intstr.FromInt(81),
				},
				Percent: 100,
			}},
		}
		rootPath := netv1alpha1.HTTPIngressPath{
			Path: "/",
			Splits: []netv1alpha1.IngressBackendSplit{{
				IngressBackend: netv1alpha1.IngressBackend{
					ServiceNamespace: "default",
					ServiceName:      "hello-00001",
					ServicePort:      intstr.FromInt(81),
				},
				Percent: 100,
			}},
		}
		paths := []netv1alpha1.HTTPIngressPath{rootPath, specialPath}
		if specialFirst {
			paths = []netv1alpha1.HTTPIngressPath{specialPath, rootPath}
		}
		return &netv1alpha1.Ingress{
			TypeMeta: metav1.TypeMeta{APIVersion: "networking.internal.knative.dev/v1alpha1", Kind: "Ingress"},
			ObjectMeta: metav1.ObjectMeta{
				Name:      "ordered-ing",
				Namespace: "default",
				Annotations: map[string]string{
					networking.IngressClassAnnotationKey: IngressClass,
				},
			},
			Spec: netv1alpha1.IngressSpec{
				Rules: []netv1alpha1.IngressRule{{
					Hosts: []string{
						"hello.default.svc.cluster.local",
						ConfigProbeHost,
						"*.internal",
					},
					Visibility: netv1alpha1.IngressVisibilityClusterLocal,
					HTTP:       &netv1alpha1.HTTPIngressRuleValue{Paths: paths},
				}},
			},
		}
	}

	toU := func(obj any) *unstructured.Unstructured {
		m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
		if err != nil {
			t.Fatal(err)
		}
		return &unstructured.Unstructured{Object: m}
	}

	fakeAPI := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
		runtime.NewScheme(),
		map[schema.GroupVersionResource]string{
			revisionGVR: "RevisionList",
			kingressGVR: "IngressList",
			secretGVR:   "SecretList",
			serviceGVR:  "ServiceList",
		},
		toU(h2cRevSvc), toU(makeOrderedIngress(true)),
	)

	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	ctrl := &Controller{
		API:                fakeAPI,
		Router:             router,
		Table:              NewTable(),
		SyncRevisions:      false,
		ConfigPath:         cfgPath,
		GenerationProbeURL: probeSrv.URL,
	}
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	cfgFirst, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Exact ConfigProbeHost must never be accepted onto user KIngress rules, while *.internal stays allowed
	// (shadowed for ConfigProbeHost itself by RenderConfig's exact-host lampyr-config-probe-reject route).
	for _, r := range ctrl.liveRules {
		for _, h := range r.Hostnames {
			if strings.EqualFold(h, ConfigProbeHost) {
				t.Fatalf("reserved probe host %q leaked into user route %+v", h, r)
			}
		}
	}

	// 2. Knative ExpandedHosts must expand hello.default.svc.cluster.local to hello.default and hello.default.svc.
	var specialRule *RouteRule
	var aliasRule *RouteRule
	for i := range ctrl.liveRules {
		r := &ctrl.liveRules[i]
		if r.PathPrefix == "/special" {
			specialRule = r
		}
		if strings.HasPrefix(r.ID, "lampyr-rev-") {
			aliasRule = r
		}
	}
	if specialRule == nil {
		t.Fatalf("missing /special rule: %+v", ctrl.liveRules)
	}
	for _, wantHost := range []string{"hello.default", "hello.default.svc", "hello.default.svc.cluster.local"} {
		if !strings.Contains(strings.Join(specialRule.Hostnames, ","), wantHost) {
			t.Fatalf("ExpandedHosts missing %q in %v", wantHost, specialRule.Hostnames)
		}
	}

	// 3. Empty exact header match ("") must be preserved.
	if v, ok := specialRule.Headers["X-Empty-Guard"]; !ok || v != "" {
		t.Fatalf("empty exact header match dropped: headers=%#v", specialRule.Headers)
	}

	// 4. Synthetic Revision alias with SyncRevisions=false must detect H2C from backend Service.
	if aliasRule == nil || !aliasRule.H2C || !aliasRule.Splits[0].H2C {
		t.Fatalf("synthetic Revision alias failed to detect H2C with SyncRevisions=false: %+v", aliasRule)
	}

	// 5. Swapping path order (/ before /special) must produce distinct rendered config!
	if _, err := fakeAPI.Resource(kingressGVR).Namespace("default").Update(context.Background(), toU(makeOrderedIngress(false)), metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	cfgSecond, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(cfgFirst) == string(cfgSecond) {
		t.Fatalf("swapping Ingress path order produced identical config:\n%s", cfgFirst)
	}
}

func TestWave5RedirectTLSGuardOmittedHostsAndProjectedNonLampyrRevision(t *testing.T) {
	router, _ := setupTestRouter(t, project.ExecutionFresh, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(probeSrv.Close)

	// 1. Redirected external Ingress with no TLS cert available.
	redirIng := &netv1alpha1.Ingress{
		TypeMeta: metav1.TypeMeta{APIVersion: "networking.internal.knative.dev/v1alpha1", Kind: "Ingress"},
		ObjectMeta: metav1.ObjectMeta{
			Name:       "redir-no-tls",
			Namespace:  "default",
			Generation: 1,
			Annotations: map[string]string{
				networking.IngressClassAnnotationKey: IngressClass,
			},
		},
		Spec: netv1alpha1.IngressSpec{
			HTTPOption: netv1alpha1.HTTPOptionRedirected,
			Rules: []netv1alpha1.IngressRule{{
				Hosts:      []string{"secure.default.example.com"},
				Visibility: netv1alpha1.IngressVisibilityExternalIP,
				HTTP: &netv1alpha1.HTTPIngressRuleValue{
					Paths: []netv1alpha1.HTTPIngressPath{{
						Splits: []netv1alpha1.IngressBackendSplit{{
							IngressBackend: netv1alpha1.IngressBackend{
								ServiceNamespace: "default",
								ServiceName:      "hello-00001",
								ServicePort:      intstr.FromInt(80),
							},
							Percent: 100,
						}},
					}},
				},
			}},
		},
	}

	// 2 & 3. Omitted Hosts on Rule 0 before exact Host on Rule 1, AND ordinary non-Lampyr Knative Revision in SyncRevisions=false mode!
	vanillaRev := &servingv1.Revision{
		TypeMeta:   metav1.TypeMeta{APIVersion: "serving.knative.dev/v1", Kind: "Revision"},
		ObjectMeta: metav1.ObjectMeta{Name: "vanilla-00001", Namespace: "default"},
	}
	vanillaSvc := &corev1.Service{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Service"},
		ObjectMeta: metav1.ObjectMeta{Name: "vanilla-00001", Namespace: "default"},
		Spec: corev1.ServiceSpec{
			Type:  corev1.ServiceTypeClusterIP,
			Ports: []corev1.ServicePort{{Name: "http", Port: 80, Protocol: corev1.ProtocolTCP}},
		},
	}
	catchAllIng := &netv1alpha1.Ingress{
		TypeMeta: metav1.TypeMeta{APIVersion: "networking.internal.knative.dev/v1alpha1", Kind: "Ingress"},
		ObjectMeta: metav1.ObjectMeta{
			Name:       "catchall-first",
			Namespace:  "default",
			Generation: 1,
			Annotations: map[string]string{
				networking.IngressClassAnnotationKey: IngressClass,
			},
		},
		Spec: netv1alpha1.IngressSpec{
			Rules: []netv1alpha1.IngressRule{
				{
					// Omitted Hosts: catch-all rule declared BEFORE api.example.com!
					Visibility: netv1alpha1.IngressVisibilityExternalIP,
					HTTP: &netv1alpha1.HTTPIngressRuleValue{
						Paths: []netv1alpha1.HTTPIngressPath{{
							Splits: []netv1alpha1.IngressBackendSplit{{
								IngressBackend: netv1alpha1.IngressBackend{
									ServiceNamespace: "default",
									ServiceName:      "vanilla-00001",
									ServicePort:      intstr.FromInt(80),
								},
								AppendHeaders: map[string]string{
									"Knative-Serving-Namespace": "default",
									"Knative-Serving-Revision":  "vanilla-00001",
								},
								Percent: 100,
							}},
						}},
					},
				},
				{
					Hosts:      []string{"api.example.com"},
					Visibility: netv1alpha1.IngressVisibilityExternalIP,
					HTTP: &netv1alpha1.HTTPIngressRuleValue{
						Paths: []netv1alpha1.HTTPIngressPath{{
							Splits: []netv1alpha1.IngressBackendSplit{{
								IngressBackend: netv1alpha1.IngressBackend{
									ServiceNamespace: "default",
									ServiceName:      "hello-00001",
									ServicePort:      intstr.FromInt(80),
								},
								Percent: 100,
							}},
						}},
					},
				},
			},
		},
	}

	toU := func(obj any) *unstructured.Unstructured {
		m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
		if err != nil {
			t.Fatal(err)
		}
		return &unstructured.Unstructured{Object: m}
	}

	fakeAPI := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
		runtime.NewScheme(),
		map[schema.GroupVersionResource]string{
			revisionGVR: "RevisionList",
			kingressGVR: "IngressList",
			secretGVR:   "SecretList",
			serviceGVR:  "ServiceList",
		},
		toU(redirIng), toU(vanillaRev), toU(vanillaSvc), toU(catchAllIng),
	)

	ctrl := &Controller{
		API:                fakeAPI,
		Router:             router,
		Table:              NewTable(),
		SyncRevisions:      false,
		ConfigPath:         filepath.Join(t.TempDir(), "config.yaml"),
		GenerationProbeURL: probeSrv.URL,
	}
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}

	// 1. redir-no-tls must stay NotReady (TLSNotReady) until TLS exists!
	gotRedir, err := fakeAPI.Resource(kingressGVR).Namespace("default").Get(context.Background(), "redir-no-tls", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var curRedir netv1alpha1.Ingress
	_ = runtime.DefaultUnstructuredConverter.FromUnstructured(gotRedir.Object, &curRedir)
	if curRedir.Status.GetCondition(netv1alpha1.IngressConditionReady).IsTrue() {
		t.Fatalf("redirected Ingress marked Ready without any external TLS certificate: %+v", curRedir.Status)
	}

	// 2 & 3. catchall-first must resolve vanilla-00001 as ServiceHost, be Ready=True, and expand Rule 0 Hostnames to ["*", "api.example.com"]!
	gotCatchAll, err := fakeAPI.Resource(kingressGVR).Namespace("default").Get(context.Background(), "catchall-first", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var curCatchAll netv1alpha1.Ingress
	_ = runtime.DefaultUnstructuredConverter.FromUnstructured(gotCatchAll.Object, &curCatchAll)
	if !curCatchAll.Status.GetCondition(netv1alpha1.IngressConditionReady).IsTrue() {
		t.Fatalf("catchall-first targeting ordinary non-Lampyr Revision stayed pending: %+v", curCatchAll.Status)
	}
	var sawCatchAllExpanded bool
	for _, r := range ctrl.liveRules {
		if len(r.Splits) == 1 && r.Splits[0].ServiceHost == "vanilla-00001.default.svc.cluster.local:80" {
			if slices.Contains(r.Hostnames, "*") && slices.Contains(r.Hostnames, "api.example.com") {
				sawCatchAllExpanded = true
			}
		}
	}
	if !sawCatchAllExpanded {
		t.Fatalf("expected omitted-Hosts Rule 0 to normalize to [*, api.example.com] and resolve vanilla ServiceHost: %+v", ctrl.liveRules)
	}

	// 4. Table.Stage rollback (e.g. WriteAtomic failure) must preserve retired entries during grace window.
	tbl := NewTable()
	ruleA := RouteRule{ID: "route-a", PathPrefix: "/a"}
	ruleB := RouteRule{ID: "route-b", PathPrefix: "/b"}
	tbl.Replace([]RouteRule{ruleA})
	tbl.Replace([]RouteRule{ruleB}) // retires route-a
	tbl.Stage([]RouteRule{ruleB}, []RouteRule{ruleA})
	tbl.Stage([]RouteRule{ruleB}, nil) // simulated WriteAtomic rollback
	if _, ok := tbl.Lookup("route-a"); !ok {
		t.Fatal("Table.Stage rollback erased route-a from retired grace cache")
	}

	// 5. Explicit Hosts: ["*"] on an external rule must still keep explicit ClusterLocal TLS hosts InternalOnly!
	starCatchAllIng := &netv1alpha1.Ingress{
		Spec: netv1alpha1.IngressSpec{
			Rules: []netv1alpha1.IngressRule{
				{Hosts: []string{"*"}, Visibility: netv1alpha1.IngressVisibilityExternalIP},
				{Hosts: []string{"*.svc.cluster.local"}, Visibility: netv1alpha1.IngressVisibilityClusterLocal},
			},
		},
	}
	if !sniHostIsInternalOnly(starCatchAllIng, "priv.default.svc.cluster.local") {
		t.Fatal("external Hosts: [*] rule exposed explicit ClusterLocal TLS certificate")
	}

	// 6. Non-ACME sibling path /.well-known/acme-challenge-admin must NOT bypass HTTPRedirect!
	acmeLookalike := redirIng.DeepCopy()
	acmeLookalike.Name = "acme-lookalike"
	acmeLookalike.Spec.Rules[0].HTTP.Paths[0].Path = "/.well-known/acme-challenge-admin"
	rulesOut, _, _ := ctrl.extractIngressRules(context.Background(), acmeLookalike, router.Revisions(), nil, nil, nil)
	if len(rulesOut) != 1 || !rulesOut[0].HTTPRedirect {
		t.Fatalf("/.well-known/acme-challenge-admin bypassed HTTPRedirect: %+v", rulesOut)
	}
}

func TestWave8ExplicitTLSHostMismatchProbeTimeoutAndNumericServicePortValidation(t *testing.T) {
	router, _ := setupTestRouter(t, project.ExecutionFresh, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(probeSrv.Close)

	// 1. Secret valid only for b.example.com paired with explicit Hosts: [a.example.com] must fail with TLSNotReady!
	bCert, bKey := generateTestCert(t, "b.example.com")
	bSecret := &corev1.Secret{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Name: "b-tls", Namespace: "default"},
		Data:       map[string][]byte{corev1.TLSCertKey: bCert, corev1.TLSPrivateKeyKey: bKey},
	}
	mismatchIng := &netv1alpha1.Ingress{
		TypeMeta:   metav1.TypeMeta{APIVersion: "networking.internal.knative.dev/v1alpha1", Kind: "Ingress"},
		ObjectMeta: metav1.ObjectMeta{Name: "mismatch-tls", Namespace: "default", Generation: 1, Annotations: map[string]string{networking.IngressClassAnnotationKey: IngressClass}},
		Spec: netv1alpha1.IngressSpec{
			HTTPOption: netv1alpha1.HTTPOptionRedirected,
			TLS:        []netv1alpha1.IngressTLS{{Hosts: []string{"a.example.com"}, SecretName: "b-tls"}},
			Rules: []netv1alpha1.IngressRule{{
				Hosts:      []string{"a.example.com"},
				Visibility: netv1alpha1.IngressVisibilityExternalIP,
				HTTP: &netv1alpha1.HTTPIngressRuleValue{
					Paths: []netv1alpha1.HTTPIngressPath{{
						Splits: []netv1alpha1.IngressBackendSplit{{
							IngressBackend: netv1alpha1.IngressBackend{ServiceNamespace: "default", ServiceName: "hello-00001", ServicePort: intstr.FromInt(80)},
							Percent:        100,
						}},
					}},
				},
			}},
		},
	}

	// 2 & 3. Missing numeric-port Service AND wrong-port Service (port 8080 on Service exposing only TCP 80 / UDP 8080) must NOT mark Ready!
	port80OnlySvc := &corev1.Service{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Service"},
		ObjectMeta: metav1.ObjectMeta{Name: "svc-only-80", Namespace: "default"},
		Spec: corev1.ServiceSpec{
			Type: corev1.ServiceTypeClusterIP,
			Ports: []corev1.ServicePort{
				{Name: "http", Port: 80, Protocol: corev1.ProtocolTCP},
				{Name: "udp", Port: 8080, Protocol: corev1.ProtocolUDP},
			},
		},
	}
	missingSvcIng := &netv1alpha1.Ingress{
		TypeMeta:   metav1.TypeMeta{APIVersion: "networking.internal.knative.dev/v1alpha1", Kind: "Ingress"},
		ObjectMeta: metav1.ObjectMeta{Name: "missing-svc", Namespace: "default", Generation: 1, Annotations: map[string]string{networking.IngressClassAnnotationKey: IngressClass}},
		Spec: netv1alpha1.IngressSpec{
			Rules: []netv1alpha1.IngressRule{{
				Hosts:      []string{"missing.default.svc.cluster.local"},
				Visibility: netv1alpha1.IngressVisibilityClusterLocal,
				HTTP: &netv1alpha1.HTTPIngressRuleValue{
					Paths: []netv1alpha1.HTTPIngressPath{{
						Splits: []netv1alpha1.IngressBackendSplit{{
							IngressBackend: netv1alpha1.IngressBackend{ServiceNamespace: "default", ServiceName: "does-not-exist", ServicePort: intstr.FromInt(80)},
							Percent:        100,
						}},
					}},
				},
			}},
		},
	}
	wrongPortIng := &netv1alpha1.Ingress{
		TypeMeta:   metav1.TypeMeta{APIVersion: "networking.internal.knative.dev/v1alpha1", Kind: "Ingress"},
		ObjectMeta: metav1.ObjectMeta{Name: "wrong-port-svc", Namespace: "default", Generation: 1, Annotations: map[string]string{networking.IngressClassAnnotationKey: IngressClass}},
		Spec: netv1alpha1.IngressSpec{
			Rules: []netv1alpha1.IngressRule{{
				Hosts:      []string{"wrongport.default.svc.cluster.local"},
				Visibility: netv1alpha1.IngressVisibilityClusterLocal,
				HTTP: &netv1alpha1.HTTPIngressRuleValue{
					Paths: []netv1alpha1.HTTPIngressPath{{
						Splits: []netv1alpha1.IngressBackendSplit{{
							IngressBackend: netv1alpha1.IngressBackend{ServiceNamespace: "default", ServiceName: "svc-only-80", ServicePort: intstr.FromInt(8080)},
							Percent:        100,
						}},
					}},
				},
			}},
		},
	}

	toU := func(obj any) *unstructured.Unstructured {
		m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
		if err != nil {
			t.Fatal(err)
		}
		return &unstructured.Unstructured{Object: m}
	}

	fakeAPI := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
		runtime.NewScheme(),
		map[schema.GroupVersionResource]string{
			revisionGVR: "RevisionList",
			kingressGVR: "IngressList",
			secretGVR:   "SecretList",
			serviceGVR:  "ServiceList",
		},
		toU(bSecret), toU(mismatchIng), toU(port80OnlySvc), toU(missingSvcIng), toU(wrongPortIng),
	)

	dir := t.TempDir()
	ctrl := &Controller{
		API:                fakeAPI,
		Router:             router,
		Table:              NewTable(),
		SyncRevisions:      false,
		ConfigPath:         filepath.Join(dir, "config.yaml"),
		CertsDir:           filepath.Join(dir, "certs"),
		GenerationProbeURL: probeSrv.URL,
	}
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}

	for _, ingName := range []string{"mismatch-tls", "missing-svc", "wrong-port-svc"} {
		got, err := fakeAPI.Resource(kingressGVR).Namespace("default").Get(context.Background(), ingName, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		var cur netv1alpha1.Ingress
		_ = runtime.DefaultUnstructuredConverter.FromUnstructured(got.Object, &cur)
		if cur.Status.GetCondition(netv1alpha1.IngressConditionReady).IsTrue() {
			t.Fatalf("Ingress %s unexpectedly marked Ready: %+v", ingName, cur.Status)
		}
	}

	// 4. Hung probe listener with zero-timeout HTTPClient must still return promptly at ProbeWaitTimeout.
	hungUnblock := make(chan struct{})
	t.Cleanup(func() { close(hungUnblock) })
	hungSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-hungUnblock:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(hungSrv.Close)

	hungCtrl := &Controller{
		API:                fakeAPI,
		Router:             router,
		Table:              NewTable(),
		ConfigPath:         filepath.Join(dir, "config-hung.yaml"),
		CertsDir:           filepath.Join(dir, "certs"),
		GenerationProbeURL: hungSrv.URL,
		ProbeWaitTimeout:   80 * time.Millisecond,
		HTTPClient:         &http.Client{}, // Timeout == 0!
	}
	syncDone := make(chan error, 1)
	go func() { syncDone <- hungCtrl.Sync(context.Background()) }()
	select {
	case sErr := <-syncDone:
		if sErr == nil {
			t.Fatal("expected Sync against hung probe listener to fail")
		}
	case <-time.After(600 * time.Millisecond):
		t.Fatal("waitAgentgatewayReady hung past ProbeWaitTimeout when HTTPClient.Timeout == 0")
	}

	// 5. DefaultCert covering *.example.com must NOT mark a redirected Ingress for custom.example.net Ready!
	defCert, defKey := generateTestCert(t, "*.example.com")
	defCertFile := filepath.Join(dir, "def.crt")
	defKeyFile := filepath.Join(dir, "def.key")
	if err := os.WriteFile(defCertFile, defCert, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(defKeyFile, defKey, 0o600); err != nil {
		t.Fatal(err)
	}
	unmatchedDefIng := &netv1alpha1.Ingress{
		TypeMeta:   metav1.TypeMeta{APIVersion: "networking.internal.knative.dev/v1alpha1", Kind: "Ingress"},
		ObjectMeta: metav1.ObjectMeta{Name: "redir-unmatched-default", Namespace: "default", Generation: 1, Annotations: map[string]string{networking.IngressClassAnnotationKey: IngressClass}},
		Spec: netv1alpha1.IngressSpec{
			HTTPOption: netv1alpha1.HTTPOptionRedirected,
			Rules: []netv1alpha1.IngressRule{{
				Hosts:      []string{"custom.example.net"},
				Visibility: netv1alpha1.IngressVisibilityExternalIP,
				HTTP: &netv1alpha1.HTTPIngressRuleValue{
					Paths: []netv1alpha1.HTTPIngressPath{{
						Splits: []netv1alpha1.IngressBackendSplit{{
							IngressBackend: netv1alpha1.IngressBackend{ServiceNamespace: "default", ServiceName: "hello-00001", ServicePort: intstr.FromInt(80)},
							Percent:        100,
						}},
					}},
				},
			}},
		},
	}
	matchedDefIng := unmatchedDefIng.DeepCopy()
	matchedDefIng.Name = "redir-matched-default"
	matchedDefIng.Spec.Rules[0].Hosts = []string{"app.example.com"}
	if _, err := fakeAPI.Resource(kingressGVR).Namespace("default").Create(context.Background(), toU(unmatchedDefIng), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := fakeAPI.Resource(kingressGVR).Namespace("default").Create(context.Background(), toU(matchedDefIng), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	ctrl.DefaultCert = defCertFile
	ctrl.DefaultKey = defKeyFile
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	gotUnmatched, err := fakeAPI.Resource(kingressGVR).Namespace("default").Get(context.Background(), "redir-unmatched-default", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var curUnmatched netv1alpha1.Ingress
	_ = runtime.DefaultUnstructuredConverter.FromUnstructured(gotUnmatched.Object, &curUnmatched)
	if curUnmatched.Status.GetCondition(netv1alpha1.IngressConditionReady).IsTrue() {
		t.Fatalf("redir-unmatched-default marked Ready under *.example.com default cert: %+v", curUnmatched.Status)
	}
	gotMatched, err := fakeAPI.Resource(kingressGVR).Namespace("default").Get(context.Background(), "redir-matched-default", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var curMatched netv1alpha1.Ingress
	_ = runtime.DefaultUnstructuredConverter.FromUnstructured(gotMatched.Object, &curMatched)
	if !curMatched.Status.GetCondition(netv1alpha1.IngressConditionReady).IsTrue() {
		t.Fatalf("redir-matched-default should be Ready under *.example.com default cert: %+v", curMatched.Status)
	}
}

func generateCustomTestCert(t *testing.T, cn string, sans []string) ([]byte, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     sans,
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func TestWave11CNOnlyCertUnresolvedPathShadowingAndSANlessSecret(t *testing.T) {
	gotSANs := usableCertDNSNames([]string{"ok.example.com", "*.ok.example.com", "127.0.0.1", "::1", "padded.example.com ", "foo*.example.com", "-bad.example.com", "*"})
	if !slices.Equal(gotSANs, []string{"ok.example.com", "*.ok.example.com"}) {
		t.Fatalf("usableCertDNSNames = %v, want [ok.example.com *.ok.example.com]", gotSANs)
	}

	router, _ := setupTestRouter(t, project.ExecutionFresh, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(probeSrv.Close)

	dir := t.TempDir()
	certsDir := filepath.Join(dir, "certs")

	// 1. CN-only default certificate (no DNS SANs) must NOT count as TLS coverage for redirected Ingress.
	cnDefCert, cnDefKey := generateCustomTestCert(t, "app.example.com", nil)
	cnDefCertPath := filepath.Join(dir, "cn-default.crt")
	cnDefKeyPath := filepath.Join(dir, "cn-default.key")
	if err := os.WriteFile(cnDefCertPath, cnDefCert, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cnDefKeyPath, cnDefKey, 0o600); err != nil {
		t.Fatal(err)
	}

	redirCNDefaultIng := &netv1alpha1.Ingress{
		TypeMeta:   metav1.TypeMeta{APIVersion: "networking.internal.knative.dev/v1alpha1", Kind: "Ingress"},
		ObjectMeta: metav1.ObjectMeta{Name: "redir-cn-default", Namespace: "default", Generation: 1, Annotations: map[string]string{networking.IngressClassAnnotationKey: IngressClass}},
		Spec: netv1alpha1.IngressSpec{
			HTTPOption: netv1alpha1.HTTPOptionRedirected,
			Rules: []netv1alpha1.IngressRule{{
				Hosts:      []string{"app.example.com"},
				Visibility: netv1alpha1.IngressVisibilityExternalIP,
				HTTP: &netv1alpha1.HTTPIngressRuleValue{
					Paths: []netv1alpha1.HTTPIngressPath{{
						Splits: []netv1alpha1.IngressBackendSplit{{
							IngressBackend: netv1alpha1.IngressBackend{ServiceNamespace: "default", ServiceName: "hello-00001", ServicePort: intstr.FromInt(80)},
							Percent:        100,
						}},
					}},
				},
			}},
		},
	}

	// 2. TLS Secrets without usable DNS SANs (CN-only or completely unnamed) must be rejected BEFORE materializing
	// and must never mark an Ingress Ready via CommonName or rule-host fallback.
	cnOnlyCert, cnOnlyKey := generateCustomTestCert(t, "cn-secret.example.com", nil)
	cnOnlySecret := &corev1.Secret{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Name: "cn-only-tls", Namespace: "default"},
		Data:       map[string][]byte{corev1.TLSCertKey: cnOnlyCert, corev1.TLSPrivateKeyKey: cnOnlyKey},
	}
	unnamedCert, unnamedKey := generateCustomTestCert(t, "", nil)
	unnamedSecret := &corev1.Secret{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Name: "unnamed-tls", Namespace: "default"},
		Data:       map[string][]byte{corev1.TLSCertKey: unnamedCert, corev1.TLSPrivateKeyKey: unnamedKey},
	}
	malformedCert, malformedKey := generateCustomTestCert(t, "", []string{"foo*.example.com", "-bad.example.com", "padded.example.com ", "127.0.0.1"})
	malformedSecret := &corev1.Secret{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Name: "malformed-tls", Namespace: "default"},
		Data:       map[string][]byte{corev1.TLSCertKey: malformedCert, corev1.TLSPrivateKeyKey: malformedKey},
	}
	shortCert, shortKey := generateCustomTestCert(t, "", []string{"short.default.svc"})
	shortSecret := &corev1.Secret{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Name: "short-svc-tls", Namespace: "default"},
		Data:       map[string][]byte{corev1.TLSCertKey: shortCert, corev1.TLSPrivateKeyKey: shortKey},
	}

	cnSecretIng := &netv1alpha1.Ingress{
		TypeMeta:   metav1.TypeMeta{APIVersion: "networking.internal.knative.dev/v1alpha1", Kind: "Ingress"},
		ObjectMeta: metav1.ObjectMeta{Name: "cn-secret-ing", Namespace: "default", Generation: 1, Annotations: map[string]string{networking.IngressClassAnnotationKey: IngressClass}},
		Spec: netv1alpha1.IngressSpec{
			HTTPOption: netv1alpha1.HTTPOptionRedirected,
			TLS:        []netv1alpha1.IngressTLS{{SecretName: "cn-only-tls"}},
			Rules: []netv1alpha1.IngressRule{{
				Hosts:      []string{"cn-secret.example.com"},
				Visibility: netv1alpha1.IngressVisibilityExternalIP,
				HTTP: &netv1alpha1.HTTPIngressRuleValue{
					Paths: []netv1alpha1.HTTPIngressPath{{
						Splits: []netv1alpha1.IngressBackendSplit{{
							IngressBackend: netv1alpha1.IngressBackend{ServiceNamespace: "default", ServiceName: "hello-00001", ServicePort: intstr.FromInt(80)},
							Percent:        100,
						}},
					}},
				},
			}},
		},
	}
	unnamedSecretIng := cnSecretIng.DeepCopy()
	unnamedSecretIng.Name = "unnamed-secret-ing"
	unnamedSecretIng.Spec.TLS = []netv1alpha1.IngressTLS{{SecretName: "unnamed-tls"}}
	unnamedSecretIng.Spec.Rules[0].Hosts = []string{"rulehost.example.com"}

	malformedSecretIng := cnSecretIng.DeepCopy()
	malformedSecretIng.Name = "malformed-secret-ing"
	malformedSecretIng.Spec.TLS = []netv1alpha1.IngressTLS{{SecretName: "malformed-tls"}}
	malformedSecretIng.Spec.Rules[0].Hosts = []string{"padded.example.com"}

	shortSvcIng := &netv1alpha1.Ingress{
		TypeMeta:   metav1.TypeMeta{APIVersion: "networking.internal.knative.dev/v1alpha1", Kind: "Ingress"},
		ObjectMeta: metav1.ObjectMeta{Name: "short-svc-ing", Namespace: "default", Generation: 1, Annotations: map[string]string{networking.IngressClassAnnotationKey: IngressClass}},
		Spec: netv1alpha1.IngressSpec{
			TLS: []netv1alpha1.IngressTLS{{SecretName: "short-svc-tls"}},
			Rules: []netv1alpha1.IngressRule{{
				Hosts:      []string{"short.default.svc.cluster.local"},
				Visibility: netv1alpha1.IngressVisibilityClusterLocal,
				HTTP: &netv1alpha1.HTTPIngressRuleValue{
					Paths: []netv1alpha1.HTTPIngressPath{{
						Splits: []netv1alpha1.IngressBackendSplit{{
							IngressBackend: netv1alpha1.IngressBackend{ServiceNamespace: "default", ServiceName: "hello-00001", ServicePort: intstr.FromInt(80)},
							Percent:        100,
						}},
					}},
				},
			}},
		},
	}

	// 3. Unresolved earlier path (/private -> missing-auth-svc) before healthy fallback (/ -> public-svc)
	// must emit a rejecting route for /private so /private never falls through to public-svc!
	publicSvc := &corev1.Service{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Service"},
		ObjectMeta: metav1.ObjectMeta{Name: "public-svc", Namespace: "default"},
		Spec: corev1.ServiceSpec{
			Type:  corev1.ServiceTypeClusterIP,
			Ports: []corev1.ServicePort{{Name: "http", Port: 80, Protocol: corev1.ProtocolTCP}},
		},
	}
	shadowIng := &netv1alpha1.Ingress{
		TypeMeta:   metav1.TypeMeta{APIVersion: "networking.internal.knative.dev/v1alpha1", Kind: "Ingress"},
		ObjectMeta: metav1.ObjectMeta{Name: "shadow-ing", Namespace: "default", Generation: 1, Annotations: map[string]string{networking.IngressClassAnnotationKey: IngressClass}},
		Spec: netv1alpha1.IngressSpec{
			Rules: []netv1alpha1.IngressRule{{
				Hosts:      []string{"shadow.default.svc.cluster.local"},
				Visibility: netv1alpha1.IngressVisibilityClusterLocal,
				HTTP: &netv1alpha1.HTTPIngressRuleValue{
					Paths: []netv1alpha1.HTTPIngressPath{
						{
							Path: "/private",
							Splits: []netv1alpha1.IngressBackendSplit{{
								IngressBackend: netv1alpha1.IngressBackend{ServiceNamespace: "default", ServiceName: "missing-auth-svc", ServicePort: intstr.FromInt(80)},
								Percent:        100,
							}},
						},
						{
							Path: "/",
							Splits: []netv1alpha1.IngressBackendSplit{{
								IngressBackend: netv1alpha1.IngressBackend{ServiceNamespace: "default", ServiceName: "public-svc", ServicePort: intstr.FromInt(80)},
								Percent:        100,
							}},
						},
					},
				},
			}},
		},
	}

	toU := func(obj any) *unstructured.Unstructured {
		m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
		if err != nil {
			t.Fatal(err)
		}
		return &unstructured.Unstructured{Object: m}
	}

	fakeAPI := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
		runtime.NewScheme(),
		map[schema.GroupVersionResource]string{
			revisionGVR: "RevisionList",
			kingressGVR: "IngressList",
			secretGVR:   "SecretList",
			serviceGVR:  "ServiceList",
		},
		toU(redirCNDefaultIng),
		toU(cnOnlySecret), toU(unnamedSecret), toU(malformedSecret), toU(shortSecret),
		toU(cnSecretIng), toU(unnamedSecretIng), toU(malformedSecretIng), toU(shortSvcIng),
		toU(publicSvc), toU(shadowIng),
	)

	tbl := NewTable()
	cfgPath := filepath.Join(dir, "config.yaml")
	ctrl := &Controller{
		API:                fakeAPI,
		Router:             router,
		Table:              tbl,
		SyncRevisions:      false,
		ConfigPath:         cfgPath,
		CertsDir:           certsDir,
		DefaultCert:        cnDefCertPath,
		DefaultKey:         cnDefKeyPath,
		GenerationProbeURL: probeSrv.URL,
	}
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}

	for _, ingName := range []string{"redir-cn-default", "cn-secret-ing", "unnamed-secret-ing", "malformed-secret-ing", "shadow-ing"} {
		got, err := fakeAPI.Resource(kingressGVR).Namespace("default").Get(context.Background(), ingName, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		var cur netv1alpha1.Ingress
		_ = runtime.DefaultUnstructuredConverter.FromUnstructured(got.Object, &cur)
		if cur.Status.GetCondition(netv1alpha1.IngressConditionReady).IsTrue() {
			t.Fatalf("Ingress %s unexpectedly marked Ready: %+v", ingName, cur.Status)
		}
	}

	cnKeyPath := filepath.Join(certsDir, certDirKey("default", "cn-only-tls", cnOnlyCert, cnOnlyKey), "tls.key")
	if _, err := os.Stat(cnKeyPath); !os.IsNotExist(err) {
		t.Fatalf("CN-only TLS secret was materialized at %s (stat err=%v)", cnKeyPath, err)
	}
	unnamedKeyPath := filepath.Join(certsDir, certDirKey("default", "unnamed-tls", unnamedCert, unnamedKey), "tls.key")
	if _, err := os.Stat(unnamedKeyPath); !os.IsNotExist(err) {
		t.Fatalf("SAN-less TLS secret was materialized at %s (stat err=%v)", unnamedKeyPath, err)
	}
	malformedKeyPath := filepath.Join(certsDir, certDirKey("default", "malformed-tls", malformedCert, malformedKey), "tls.key")
	if _, err := os.Stat(malformedKeyPath); !os.IsNotExist(err) {
		t.Fatalf("malformed-SAN TLS secret was materialized at %s (stat err=%v)", malformedKeyPath, err)
	}
	gotShort, err := fakeAPI.Resource(kingressGVR).Namespace("default").Get(context.Background(), "short-svc-ing", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var curShort netv1alpha1.Ingress
	_ = runtime.DefaultUnstructuredConverter.FromUnstructured(gotShort.Object, &curShort)
	if !curShort.Status.GetCondition(netv1alpha1.IngressConditionReady).IsTrue() {
		t.Fatalf("short-svc-ing with cert covering expanded alias short.default.svc failed: %+v", curShort.Status)
	}

	var privRuleID, rootRuleID string
	var privOrder, rootOrder int
	for _, r := range ctrl.liveRules {
		if r.Group != "default/shadow-ing" {
			continue
		}
		switch r.PathPrefix {
		case "/private":
			privRuleID = r.ID
			privOrder = r.Order
			if len(r.Splits) != 0 {
				t.Fatalf("expected /private rejecting rule to have 0 splits, got %+v", r.Splits)
			}
		case "/":
			rootRuleID = r.ID
			rootOrder = r.Order
		}
	}
	if privRuleID == "" || rootRuleID == "" || privOrder >= rootOrder {
		t.Fatalf("expected /private rejecting rule ordered before / rule, got priv=(%q,%d) root=(%q,%d) rules=%+v",
			privRuleID, privOrder, rootRuleID, rootOrder, ctrl.liveRules)
	}
	cfgBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cfgBytes), `^(?s:/private.*)`) {
		t.Fatalf("rendered config missing /private rejecting regex:\n%s", cfgBytes)
	}

	// Verify ExtProcServer rejects the normal HTTP/H2C path for /private with 503.
	epLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	epGRPC := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(epGRPC, &ExtProcServer{Router: router, Table: tbl})
	go func() { _ = epGRPC.Serve(epLis) }()
	t.Cleanup(epGRPC.Stop)

	epConn, err := grpc.NewClient(epLis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = epConn.Close() })
	epStream, err := extprocv3.NewExternalProcessorClient(epConn).Process(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	routeMeta, _ := structpb.NewStruct(map[string]any{"id": privRuleID})
	if err := epStream.Send(&extprocv3.ProcessingRequest{
		MetadataContext: &corev3.Metadata{
			FilterMetadata: map[string]*structpb.Struct{"lampyr.route": routeMeta},
		},
		Request: &extprocv3.ProcessingRequest_RequestHeaders{
			RequestHeaders: &extprocv3.HttpHeaders{
				Headers: &corev3.HeaderMap{
					Headers: []*corev3.HeaderValue{
						{Key: ":method", Value: "GET"},
						{Key: ":path", Value: "/private/secret"},
					},
				},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	epReply, err := epStream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if epReply.GetImmediateResponse().GetStatus().GetCode() != 503 {
		t.Fatalf("ExtProcServer /private status = %v, want 503: %+v", epReply.GetImmediateResponse().GetStatus(), epReply)
	}

	wsSrv := httptest.NewServer(&WebSocketHandler{Router: router, Table: tbl})
	t.Cleanup(wsSrv.Close)
	privReq, _ := http.NewRequest(http.MethodGet, wsSrv.URL+"/private/secret", nil)
	privReq.Host = "shadow.default.svc.cluster.local"
	privReq.Header.Set("X-Lampyr-Route-Id", "ordered:"+privRuleID+","+rootRuleID)
	privResp, err := http.DefaultClient.Do(privReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = privResp.Body.Close()
	if privResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("unresolved /private request returned %d, want 503", privResp.StatusCode)
	}
}

func TestWave12DefaultCertRotationAndBareACMEPrefixRedirect(t *testing.T) {
	router, _ := setupTestRouter(t, project.ExecutionFresh, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))

	var probeFail atomic.Bool
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if probeFail.Load() {
			http.Error(w, "not reloaded yet", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(probeSrv.Close)

	dir := t.TempDir()
	certsDir := filepath.Join(dir, "certs")
	defCertPath := filepath.Join(dir, "default.crt")
	defKeyPath := filepath.Join(dir, "default.key")

	cert1, key1 := generateTestCert(t, "*.old.example.com")
	if err := os.WriteFile(defCertPath, cert1, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(defKeyPath, key1, 0o600); err != nil {
		t.Fatal(err)
	}

	redirNewIng := &netv1alpha1.Ingress{
		TypeMeta:   metav1.TypeMeta{APIVersion: "networking.internal.knative.dev/v1alpha1", Kind: "Ingress"},
		ObjectMeta: metav1.ObjectMeta{Name: "redir-new-domain", Namespace: "default", Generation: 1, Annotations: map[string]string{networking.IngressClassAnnotationKey: IngressClass}},
		Spec: netv1alpha1.IngressSpec{
			HTTPOption: netv1alpha1.HTTPOptionRedirected,
			Rules: []netv1alpha1.IngressRule{{
				Hosts:      []string{"app.new.example.com"},
				Visibility: netv1alpha1.IngressVisibilityExternalIP,
				HTTP: &netv1alpha1.HTTPIngressRuleValue{
					Paths: []netv1alpha1.HTTPIngressPath{{
						Splits: []netv1alpha1.IngressBackendSplit{{
							IngressBackend: netv1alpha1.IngressBackend{ServiceNamespace: "default", ServiceName: "hello-00001", ServicePort: intstr.FromInt(80)},
							Percent:        100,
						}},
					}},
				},
			}},
		},
	}

	toU := func(obj any) *unstructured.Unstructured {
		m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
		if err != nil {
			t.Fatal(err)
		}
		return &unstructured.Unstructured{Object: m}
	}

	fakeAPI := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
		runtime.NewScheme(),
		map[schema.GroupVersionResource]string{
			revisionGVR: "RevisionList",
			kingressGVR: "IngressList",
			secretGVR:   "SecretList",
			serviceGVR:  "ServiceList",
		},
		toU(redirNewIng),
	)

	ctrl := &Controller{
		API:                fakeAPI,
		Router:             router,
		Table:              NewTable(),
		ConfigPath:         filepath.Join(dir, "config.yaml"),
		CertsDir:           certsDir,
		DefaultCert:        defCertPath,
		DefaultKey:         defKeyPath,
		GenerationProbeURL: probeSrv.URL,
		ProbeWaitTimeout:   60 * time.Millisecond,
	}

	// 1. Bare /.well-known/acme-challenge (without trailing slash) must NOT bypass HTTPRedirect,
	// whereas /.well-known/acme-challenge/ (with trailing slash) DOES bypass HTTPRedirect!
	bareACME := redirNewIng.DeepCopy()
	bareACME.Spec.Rules[0].HTTP.Paths[0].Path = "/.well-known/acme-challenge"
	bareRules, _, _ := ctrl.extractIngressRules(context.Background(), bareACME, router.Revisions(), nil, nil, nil)
	if len(bareRules) != 1 || !bareRules[0].HTTPRedirect {
		t.Fatalf("bare /.well-known/acme-challenge bypassed HTTPRedirect: %+v", bareRules)
	}
	slashedACME := redirNewIng.DeepCopy()
	slashedACME.Spec.Rules[0].HTTP.Paths[0].Path = "/.well-known/acme-challenge/"
	slashedRules, _, _ := ctrl.extractIngressRules(context.Background(), slashedACME, router.Revisions(), nil, nil, nil)
	if len(slashedRules) != 1 || slashedRules[0].HTTPRedirect {
		t.Fatalf("slashed /.well-known/acme-challenge/ did not bypass HTTPRedirect: %+v", slashedRules)
	}

	// 2. Initial Sync with *.old.example.com leaves redir-new-domain NotReady.
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	oldMatKey := filepath.Join(certsDir, certDirKey("_default", "default", cert1, key1), "tls.key")
	if _, err := os.Stat(oldMatKey); err != nil {
		t.Fatalf("expected initial default cert materialized at content-addressed path %s: %v", oldMatKey, err)
	}

	// Rotate default cert in-place to *.new.example.com while probe fails:
	// Sync must NOT skip probe, redir-new-domain must remain NotReady, and old cert dir must be retained!
	cert2, key2 := generateTestCert(t, "*.new.example.com")
	if err := os.WriteFile(defCertPath, cert2, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(defKeyPath, key2, 0o600); err != nil {
		t.Fatal(err)
	}
	probeFail.Store(true)
	if err := ctrl.Sync(context.Background()); err == nil {
		t.Fatal("expected Sync to probe new generation and fail while agentgateway has not reloaded rotated default cert")
	}
	gotPending, err := fakeAPI.Resource(kingressGVR).Namespace("default").Get(context.Background(), "redir-new-domain", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var curPending netv1alpha1.Ingress
	_ = runtime.DefaultUnstructuredConverter.FromUnstructured(gotPending.Object, &curPending)
	if curPending.Status.GetCondition(netv1alpha1.IngressConditionReady).IsTrue() {
		t.Fatalf("redir-new-domain marked Ready before agentgateway acknowledged rotated default cert: %+v", curPending.Status)
	}
	if _, err := os.Stat(oldMatKey); err != nil {
		t.Fatalf("old content-addressed default cert was pruned before new generation was acknowledged: %v", err)
	}

	// Once probe succeeds, redir-new-domain becomes Ready and old default cert dir is pruned!
	probeFail.Store(false)
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	gotReady, err := fakeAPI.Resource(kingressGVR).Namespace("default").Get(context.Background(), "redir-new-domain", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var curReady netv1alpha1.Ingress
	_ = runtime.DefaultUnstructuredConverter.FromUnstructured(gotReady.Object, &curReady)
	if !curReady.Status.GetCondition(netv1alpha1.IngressConditionReady).IsTrue() {
		t.Fatalf("redir-new-domain stayed NotReady after rotated default cert generation was acknowledged: %+v", curReady.Status)
	}
	if _, err := os.Stat(oldMatKey); !os.IsNotExist(err) {
		t.Fatalf("expected superseded default cert %s to be pruned after acknowledgement, err=%v", oldMatKey, err)
	}

	// 3. Removing one source file mid-rotation retains the confirmed content-addressed pair and keeps HTTPS online.
	newMatKey := filepath.Join(certsDir, certDirKey("_default", "default", cert2, key2), "tls.key")
	if err := os.Remove(defKeyPath); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatalf("expected Sync to retain confirmed default TLS when one source file is temporarily missing: %v", err)
	}
	if _, err := os.Stat(newMatKey); err != nil {
		t.Fatalf("confirmed default TLS key %s was pruned when source file temporarily disappeared: %v", newMatKey, err)
	}

	// 4. With CertsDir unset, pruning uses .lampyr-certs and never deletes an adjacent user-managed certs/tls-prod directory.
	noCertsDir := t.TempDir()
	userManagedKey := filepath.Join(noCertsDir, "certs", "tls-prod", "tls.key")
	if err := os.MkdirAll(filepath.Dir(userManagedKey), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(userManagedKey, key2, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(noCertsDir, "certs", "tls-prod", "tls.crt"), cert2, 0o644); err != nil {
		t.Fatal(err)
	}
	noCertsCtrl := &Controller{
		API:                fakeAPI,
		Router:             router,
		Table:              NewTable(),
		ConfigPath:         filepath.Join(noCertsDir, "config.yaml"),
		DefaultCert:        filepath.Join(noCertsDir, "certs", "tls-prod", "tls.crt"),
		DefaultKey:         userManagedKey,
		GenerationProbeURL: probeSrv.URL,
	}
	if err := noCertsCtrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(userManagedKey); err != nil {
		t.Fatalf("user-managed certs/tls-prod/tls.key was deleted when CertsDir was unset: %v", err)
	}
}

func generateTimedTestCert(t *testing.T, sans []string, notBefore, notAfter time.Time) ([]byte, []byte) {
	return generateTimedTestCertWithEKU(
		t,
		sans,
		notBefore,
		notAfter,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	)
}

func generateTimedTestCertWithEKU(
	t *testing.T,
	sans []string,
	notBefore, notAfter time.Time,
	extKeyUsage []x509.ExtKeyUsage,
) ([]byte, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     sans,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  extKeyUsage,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func TestParseAndCheckCertChainRequiresServerAuthentication(t *testing.T) {
	now := time.Now()
	for _, test := range []struct {
		name    string
		usage   []x509.ExtKeyUsage
		wantErr bool
	}{
		{name: "absent EKU"},
		{name: "any EKU", usage: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}},
		{name: "server auth", usage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
		{name: "client auth only", usage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			certPEM, _ := generateTimedTestCertWithEKU(
				t,
				[]string{"app.example.com"},
				now.Add(-time.Minute),
				now.Add(time.Hour),
				test.usage,
			)
			block, _ := pem.Decode(certPEM)
			if block == nil {
				t.Fatal("decode test certificate")
			}
			_, err, valid := parseAndCheckCertChain([][]byte{block.Bytes}, now)
			if (err != nil) != test.wantErr {
				t.Fatalf("parseAndCheckCertChain error = %v, wantErr %v", err, test.wantErr)
			}
			if test.wantErr && valid {
				t.Fatal("certificate with incompatible EKU reported valid")
			}
		})
	}
}

func TestWave13CatchAllMultiSANTLSAndExpiredOrFutureCerts(t *testing.T) {
	router, _ := setupTestRouter(t, project.ExecutionFresh, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(probeSrv.Close)

	now := time.Now()
	dir := t.TempDir()
	certsDir := filepath.Join(dir, "certs")

	// 1. Omitted TLS Hosts + cert covering [a.example.com, b.example.com] + catch-all rule + exact a.example.com rule
	// must emit SNI listeners for BOTH a.example.com and b.example.com!
	abCert, abKey := generateTimedTestCert(t, []string{"a.example.com", "b.example.com"}, now.Add(-time.Minute), now.Add(time.Hour))
	abSecret := &corev1.Secret{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Name: "ab-tls", Namespace: "default"},
		Data:       map[string][]byte{corev1.TLSCertKey: abCert, corev1.TLSPrivateKeyKey: abKey},
	}
	catchAllPlusExactIng := &netv1alpha1.Ingress{
		TypeMeta:   metav1.TypeMeta{APIVersion: "networking.internal.knative.dev/v1alpha1", Kind: "Ingress"},
		ObjectMeta: metav1.ObjectMeta{Name: "catchall-ab", Namespace: "default", Generation: 1, Annotations: map[string]string{networking.IngressClassAnnotationKey: IngressClass}},
		Spec: netv1alpha1.IngressSpec{
			TLS: []netv1alpha1.IngressTLS{{SecretName: "ab-tls"}},
			Rules: []netv1alpha1.IngressRule{
				{
					Visibility: netv1alpha1.IngressVisibilityExternalIP,
					HTTP: &netv1alpha1.HTTPIngressRuleValue{
						Paths: []netv1alpha1.HTTPIngressPath{{
							Splits: []netv1alpha1.IngressBackendSplit{{
								IngressBackend: netv1alpha1.IngressBackend{ServiceNamespace: "default", ServiceName: "hello-00001", ServicePort: intstr.FromInt(80)},
								Percent:        100,
							}},
						}},
					},
				},
				{
					Hosts:      []string{"a.example.com"},
					Visibility: netv1alpha1.IngressVisibilityExternalIP,
					HTTP: &netv1alpha1.HTTPIngressRuleValue{
						Paths: []netv1alpha1.HTTPIngressPath{{
							Splits: []netv1alpha1.IngressBackendSplit{{
								IngressBackend: netv1alpha1.IngressBackend{ServiceNamespace: "default", ServiceName: "hello-00001", ServicePort: intstr.FromInt(80)},
								Percent:        100,
							}},
						}},
					},
				},
			},
		},
	}

	// 2. Expired and not-yet-valid TLS Secrets must be rejected BEFORE materializing,
	// and an expired DefaultCert must NOT count as TLS coverage for redirected Ingresses!
	expiredCert, expiredKey := generateTimedTestCert(t, []string{"expired.example.com"}, now.Add(-2*time.Hour), now.Add(-time.Minute))
	expiredSecret := &corev1.Secret{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Name: "expired-tls", Namespace: "default"},
		Data:       map[string][]byte{corev1.TLSCertKey: expiredCert, corev1.TLSPrivateKeyKey: expiredKey},
	}
	futureCert, futureKey := generateTimedTestCert(t, []string{"future.example.com"}, now.Add(time.Hour), now.Add(2*time.Hour))
	futureSecret := &corev1.Secret{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Name: "future-tls", Namespace: "default"},
		Data:       map[string][]byte{corev1.TLSCertKey: futureCert, corev1.TLSPrivateKeyKey: futureKey},
	}
	expiredIng := &netv1alpha1.Ingress{
		TypeMeta:   metav1.TypeMeta{APIVersion: "networking.internal.knative.dev/v1alpha1", Kind: "Ingress"},
		ObjectMeta: metav1.ObjectMeta{Name: "expired-ing", Namespace: "default", Generation: 1, Annotations: map[string]string{networking.IngressClassAnnotationKey: IngressClass}},
		Spec: netv1alpha1.IngressSpec{
			HTTPOption: netv1alpha1.HTTPOptionRedirected,
			TLS:        []netv1alpha1.IngressTLS{{SecretName: "expired-tls"}},
			Rules: []netv1alpha1.IngressRule{{
				Hosts:      []string{"expired.example.com"},
				Visibility: netv1alpha1.IngressVisibilityExternalIP,
				HTTP: &netv1alpha1.HTTPIngressRuleValue{
					Paths: []netv1alpha1.HTTPIngressPath{{
						Splits: []netv1alpha1.IngressBackendSplit{{
							IngressBackend: netv1alpha1.IngressBackend{ServiceNamespace: "default", ServiceName: "hello-00001", ServicePort: intstr.FromInt(80)},
							Percent:        100,
						}},
					}},
				},
			}},
		},
	}
	futureIng := expiredIng.DeepCopy()
	futureIng.Name = "future-ing"
	futureIng.Spec.TLS = []netv1alpha1.IngressTLS{{SecretName: "future-tls"}}
	futureIng.Spec.Rules[0].Hosts = []string{"future.example.com"}

	expDefCert, expDefKey := generateTimedTestCert(t, []string{"*.def.example.com"}, now.Add(-2*time.Hour), now.Add(-time.Minute))
	expDefCertPath := filepath.Join(dir, "exp-def.crt")
	expDefKeyPath := filepath.Join(dir, "exp-def.key")
	if err := os.WriteFile(expDefCertPath, expDefCert, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(expDefKeyPath, expDefKey, 0o600); err != nil {
		t.Fatal(err)
	}
	redirDefExpiredIng := expiredIng.DeepCopy()
	redirDefExpiredIng.Name = "redir-def-expired"
	redirDefExpiredIng.Spec.TLS = nil
	redirDefExpiredIng.Spec.Rules[0].Hosts = []string{"app.def.example.com"}

	toU := func(obj any) *unstructured.Unstructured {
		m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
		if err != nil {
			t.Fatal(err)
		}
		return &unstructured.Unstructured{Object: m}
	}

	fakeAPI := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
		runtime.NewScheme(),
		map[schema.GroupVersionResource]string{
			revisionGVR: "RevisionList",
			kingressGVR: "IngressList",
			secretGVR:   "SecretList",
			serviceGVR:  "ServiceList",
		},
		toU(abSecret), toU(catchAllPlusExactIng),
		toU(expiredSecret), toU(futureSecret),
		toU(expiredIng), toU(futureIng), toU(redirDefExpiredIng),
	)

	cfgPath := filepath.Join(dir, "config.yaml")
	ctrl := &Controller{
		API:                fakeAPI,
		Router:             router,
		Table:              NewTable(),
		ConfigPath:         cfgPath,
		CertsDir:           certsDir,
		DefaultCert:        expDefCertPath,
		DefaultKey:         expDefKeyPath,
		GenerationProbeURL: probeSrv.URL,
		Now:                func() time.Time { return now },
	}
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}

	cfgBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(cfgBytes, &doc); err != nil {
		t.Fatal(err)
	}
	sawA, sawB := false, false
	for _, raw := range doc["gateways"].(map[string]any)["external-https"].(map[string]any)["listeners"].([]any) {
		switch raw.(map[string]any)["hostname"] {
		case "a.example.com":
			sawA = true
		case "b.example.com":
			sawB = true
		}
	}
	if !sawA || !sawB {
		t.Fatalf("expected external-https SNI listeners for both a.example.com (%v) and b.example.com (%v):\n%s", sawA, sawB, cfgBytes)
	}

	for _, host := range []string{"expired.example.com", "future.example.com"} {
		var rejecting bool
		for _, rule := range ctrl.liveRules {
			if slices.Contains(rule.Hostnames, host) && len(rule.Splits) == 0 && !rule.HTTPRedirect {
				rejecting = true
				break
			}
		}
		if !rejecting {
			t.Fatalf("TLS-unavailable host %s has no fail-closed rejecting rule: %+v", host, ctrl.liveRules)
		}
	}

	for _, ingName := range []string{"expired-ing", "future-ing", "redir-def-expired"} {
		got, err := fakeAPI.Resource(kingressGVR).Namespace("default").Get(context.Background(), ingName, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		var cur netv1alpha1.Ingress
		_ = runtime.DefaultUnstructuredConverter.FromUnstructured(got.Object, &cur)
		if cur.Status.GetCondition(netv1alpha1.IngressConditionReady).IsTrue() {
			t.Fatalf("Ingress %s unexpectedly marked Ready with expired/not-yet-valid cert: %+v", ingName, cur.Status)
		}
	}

	expKeyPath := filepath.Join(certsDir, certDirKey("default", "expired-tls", expiredCert, expiredKey), "tls.key")
	if _, err := os.Stat(expKeyPath); !os.IsNotExist(err) {
		t.Fatalf("expired TLS secret was materialized at %s (stat err=%v)", expKeyPath, err)
	}
	futKeyPath := filepath.Join(certsDir, certDirKey("default", "future-tls", futureCert, futureKey), "tls.key")
	if _, err := os.Stat(futKeyPath); !os.IsNotExist(err) {
		t.Fatalf("not-yet-valid TLS secret was materialized at %s (stat err=%v)", futKeyPath, err)
	}

	// 3. Valid DefaultCert marks redir-def-expired Ready, and once time passes NotAfter without replacement,
	// Sync clears defaultCertHosts so redir-def-expired transitions back to NotReady!
	validDefCert, validDefKey := generateTimedTestCert(t, []string{"*.def.example.com"}, now.Add(-time.Minute), now.Add(10*time.Minute))
	if err := os.WriteFile(expDefCertPath, validDefCert, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(expDefKeyPath, validDefKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	gotValidDef, err := fakeAPI.Resource(kingressGVR).Namespace("default").Get(context.Background(), "redir-def-expired", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var curValidDef netv1alpha1.Ingress
	_ = runtime.DefaultUnstructuredConverter.FromUnstructured(gotValidDef.Object, &curValidDef)
	if !curValidDef.Status.GetCondition(netv1alpha1.IngressConditionReady).IsTrue() {
		t.Fatalf("redir-def-expired should be Ready while DefaultCert is within validity window: %+v", curValidDef.Status)
	}

	now = now.Add(20 * time.Minute)
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	gotAfterExp, err := fakeAPI.Resource(kingressGVR).Namespace("default").Get(context.Background(), "redir-def-expired", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var curAfterExp netv1alpha1.Ingress
	_ = runtime.DefaultUnstructuredConverter.FromUnstructured(gotAfterExp.Object, &curAfterExp)
	if curAfterExp.Status.GetCondition(netv1alpha1.IngressConditionReady).IsTrue() {
		t.Fatalf("redir-def-expired remained Ready after DefaultCert expired: %+v", curAfterExp.Status)
	}

	// 4. Incomplete source rotation (missing key) + expired confirmed default cert must NOT wedge Sync,
	// and must keep redir-def-expired NotReady!
	validDefCert2, validDefKey2 := generateTimedTestCert(t, []string{"*.def.example.com"}, now.Add(-time.Minute), now.Add(5*time.Minute))
	if err := os.WriteFile(expDefCertPath, validDefCert2, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(expDefKeyPath, validDefKey2, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(expDefKeyPath); err != nil {
		t.Fatal(err)
	}
	now = now.Add(10 * time.Minute)
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatalf("Sync failed when confirmed default cert expired during missing-key rotation: %v", err)
	}
	gotMissingExp, err := fakeAPI.Resource(kingressGVR).Namespace("default").Get(context.Background(), "redir-def-expired", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var curMissingExp netv1alpha1.Ingress
	_ = runtime.DefaultUnstructuredConverter.FromUnstructured(gotMissingExp.Object, &curMissingExp)
	if curMissingExp.Status.GetCondition(netv1alpha1.IngressConditionReady).IsTrue() {
		t.Fatalf("redir-def-expired stayed Ready when confirmed default cert expired during incomplete rotation: %+v", curMissingExp.Status)
	}

	// 5. Mixed-visibility wildcard SAN (*.mix.example.com) with public *, public a.mix.example.com,
	// and ClusterLocal b.mix.example.com must expose a.mix.example.com on external-https while keeping
	// *.mix.example.com and b.mix.example.com InternalOnly!
	mixCert, mixKey := generateTimedTestCert(t, []string{"*.mix.example.com"}, now.Add(-time.Minute), now.Add(time.Hour))
	mixSecret := &corev1.Secret{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Name: "mix-wc-tls", Namespace: "default"},
		Data:       map[string][]byte{corev1.TLSCertKey: mixCert, corev1.TLSPrivateKeyKey: mixKey},
	}
	mixIng := &netv1alpha1.Ingress{
		TypeMeta:   metav1.TypeMeta{APIVersion: "networking.internal.knative.dev/v1alpha1", Kind: "Ingress"},
		ObjectMeta: metav1.ObjectMeta{Name: "mix-wc-ing", Namespace: "default", Generation: 1, Annotations: map[string]string{networking.IngressClassAnnotationKey: IngressClass}},
		Spec: netv1alpha1.IngressSpec{
			TLS: []netv1alpha1.IngressTLS{{SecretName: "mix-wc-tls"}},
			Rules: []netv1alpha1.IngressRule{
				{
					Visibility: netv1alpha1.IngressVisibilityExternalIP,
					HTTP: &netv1alpha1.HTTPIngressRuleValue{
						Paths: []netv1alpha1.HTTPIngressPath{{
							Splits: []netv1alpha1.IngressBackendSplit{{
								IngressBackend: netv1alpha1.IngressBackend{ServiceNamespace: "default", ServiceName: "hello-00001", ServicePort: intstr.FromInt(80)},
								Percent:        100,
							}},
						}},
					},
				},
				{
					Hosts:      []string{"a.mix.example.com"},
					Visibility: netv1alpha1.IngressVisibilityExternalIP,
					HTTP: &netv1alpha1.HTTPIngressRuleValue{
						Paths: []netv1alpha1.HTTPIngressPath{{
							Splits: []netv1alpha1.IngressBackendSplit{{
								IngressBackend: netv1alpha1.IngressBackend{ServiceNamespace: "default", ServiceName: "hello-00001", ServicePort: intstr.FromInt(80)},
								Percent:        100,
							}},
						}},
					},
				},
				{
					Hosts:      []string{"b.mix.example.com"},
					Visibility: netv1alpha1.IngressVisibilityClusterLocal,
					HTTP: &netv1alpha1.HTTPIngressRuleValue{
						Paths: []netv1alpha1.HTTPIngressPath{{
							Splits: []netv1alpha1.IngressBackendSplit{{
								IngressBackend: netv1alpha1.IngressBackend{ServiceNamespace: "default", ServiceName: "hello-00001", ServicePort: intstr.FromInt(80)},
								Percent:        100,
							}},
						}},
					},
				},
			},
		},
	}
	if _, err := fakeAPI.Resource(secretGVR).Namespace("default").Create(context.Background(), toU(mixSecret), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := fakeAPI.Resource(kingressGVR).Namespace("default").Create(context.Background(), toU(mixIng), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	mixCfgBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var mixDoc map[string]any
	if err := yaml.Unmarshal(mixCfgBytes, &mixDoc); err != nil {
		t.Fatal(err)
	}
	sawExtMixA := false
	for _, raw := range mixDoc["gateways"].(map[string]any)["external-https"].(map[string]any)["listeners"].([]any) {
		h := raw.(map[string]any)["hostname"]
		if h == "*.mix.example.com" || h == "b.mix.example.com" {
			t.Fatalf("ClusterLocal-overlapping wildcard/host leaked onto external-https (%v):\n%s", h, mixCfgBytes)
		}
		if h == "a.mix.example.com" {
			sawExtMixA = true
		}
	}
	if !sawExtMixA {
		t.Fatalf("expected external-https listener for public exact host a.mix.example.com:\n%s", mixCfgBytes)
	}

	// 6. Hostless ClusterLocal catch-all + public exact a.privcatch.example.com + wildcard cert *.privcatch.example.com
	// must publish a.privcatch.example.com on external-https while keeping *.privcatch.example.com on internal-https only!
	privCatchCert, privCatchKey := generateTimedTestCert(t, []string{"*.privcatch.example.com"}, now.Add(-time.Minute), now.Add(time.Hour))
	privCatchSecret := &corev1.Secret{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Name: "privcatch-tls", Namespace: "default"},
		Data:       map[string][]byte{corev1.TLSCertKey: privCatchCert, corev1.TLSPrivateKeyKey: privCatchKey},
	}
	privCatchIng := &netv1alpha1.Ingress{
		TypeMeta:   metav1.TypeMeta{APIVersion: "networking.internal.knative.dev/v1alpha1", Kind: "Ingress"},
		ObjectMeta: metav1.ObjectMeta{Name: "privcatch-ing", Namespace: "default", Generation: 1, Annotations: map[string]string{networking.IngressClassAnnotationKey: IngressClass}},
		Spec: netv1alpha1.IngressSpec{
			TLS: []netv1alpha1.IngressTLS{{SecretName: "privcatch-tls"}},
			Rules: []netv1alpha1.IngressRule{
				{
					Visibility: netv1alpha1.IngressVisibilityClusterLocal,
					HTTP: &netv1alpha1.HTTPIngressRuleValue{
						Paths: []netv1alpha1.HTTPIngressPath{{
							Splits: []netv1alpha1.IngressBackendSplit{{
								IngressBackend: netv1alpha1.IngressBackend{ServiceNamespace: "default", ServiceName: "hello-00001", ServicePort: intstr.FromInt(80)},
								Percent:        100,
							}},
						}},
					},
				},
				{
					Hosts:      []string{"a.privcatch.example.com"},
					Visibility: netv1alpha1.IngressVisibilityExternalIP,
					HTTP: &netv1alpha1.HTTPIngressRuleValue{
						Paths: []netv1alpha1.HTTPIngressPath{{
							Splits: []netv1alpha1.IngressBackendSplit{{
								IngressBackend: netv1alpha1.IngressBackend{ServiceNamespace: "default", ServiceName: "hello-00001", ServicePort: intstr.FromInt(80)},
								Percent:        100,
							}},
						}},
					},
				},
			},
		},
	}
	if _, err := fakeAPI.Resource(secretGVR).Namespace("default").Create(context.Background(), toU(privCatchSecret), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := fakeAPI.Resource(kingressGVR).Namespace("default").Create(context.Background(), toU(privCatchIng), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	pcCfgBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var pcDoc map[string]any
	if err := yaml.Unmarshal(pcCfgBytes, &pcDoc); err != nil {
		t.Fatal(err)
	}
	sawExtPCA, sawIntPCWild := false, false
	for _, raw := range pcDoc["gateways"].(map[string]any)["external-https"].(map[string]any)["listeners"].([]any) {
		h := raw.(map[string]any)["hostname"]
		if h == "*.privcatch.example.com" {
			t.Fatalf("ClusterLocal catch-all wildcard *.privcatch.example.com leaked onto external-https:\n%s", pcCfgBytes)
		}
		if h == "a.privcatch.example.com" {
			sawExtPCA = true
		}
	}
	for _, raw := range pcDoc["gateways"].(map[string]any)["internal-https"].(map[string]any)["listeners"].([]any) {
		if raw.(map[string]any)["hostname"] == "*.privcatch.example.com" {
			sawIntPCWild = true
		}
	}
	if !sawExtPCA || !sawIntPCWild {
		t.Fatalf("expected a.privcatch.example.com on external-https (%v) and *.privcatch.example.com on internal-https (%v):\n%s", sawExtPCA, sawIntPCWild, pcCfgBytes)
	}

	// 7. Nested wildcard: public *.app.nested.example.com + ClusterLocal *.nested.example.com + SAN *.app.nested.example.com
	// must render *.app.nested.example.com on external-https!
	nestedCert, nestedKey := generateTimedTestCert(t, []string{"*.app.nested.example.com"}, now.Add(-time.Minute), now.Add(time.Hour))
	nestedSecret := &corev1.Secret{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Name: "nested-tls", Namespace: "default"},
		Data:       map[string][]byte{corev1.TLSCertKey: nestedCert, corev1.TLSPrivateKeyKey: nestedKey},
	}
	nestedIng := &netv1alpha1.Ingress{
		TypeMeta:   metav1.TypeMeta{APIVersion: "networking.internal.knative.dev/v1alpha1", Kind: "Ingress"},
		ObjectMeta: metav1.ObjectMeta{Name: "nested-ing", Namespace: "default", Generation: 1, Annotations: map[string]string{networking.IngressClassAnnotationKey: IngressClass}},
		Spec: netv1alpha1.IngressSpec{
			TLS: []netv1alpha1.IngressTLS{{SecretName: "nested-tls"}},
			Rules: []netv1alpha1.IngressRule{
				{
					Hosts:      []string{"*.app.nested.example.com"},
					Visibility: netv1alpha1.IngressVisibilityExternalIP,
					HTTP: &netv1alpha1.HTTPIngressRuleValue{
						Paths: []netv1alpha1.HTTPIngressPath{{
							Splits: []netv1alpha1.IngressBackendSplit{{
								IngressBackend: netv1alpha1.IngressBackend{ServiceNamespace: "default", ServiceName: "hello-00001", ServicePort: intstr.FromInt(80)},
								Percent:        100,
							}},
						}},
					},
				},
				{
					Hosts:      []string{"*.nested.example.com"},
					Visibility: netv1alpha1.IngressVisibilityClusterLocal,
					HTTP: &netv1alpha1.HTTPIngressRuleValue{
						Paths: []netv1alpha1.HTTPIngressPath{{
							Splits: []netv1alpha1.IngressBackendSplit{{
								IngressBackend: netv1alpha1.IngressBackend{ServiceNamespace: "default", ServiceName: "hello-00001", ServicePort: intstr.FromInt(80)},
								Percent:        100,
							}},
						}},
					},
				},
			},
		},
	}
	if _, err := fakeAPI.Resource(secretGVR).Namespace("default").Create(context.Background(), toU(nestedSecret), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := fakeAPI.Resource(kingressGVR).Namespace("default").Create(context.Background(), toU(nestedIng), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	nestedBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var nestedDoc map[string]any
	if err := yaml.Unmarshal(nestedBytes, &nestedDoc); err != nil {
		t.Fatal(err)
	}
	sawExtNested := false
	for _, raw := range nestedDoc["gateways"].(map[string]any)["external-https"].(map[string]any)["listeners"].([]any) {
		if raw.(map[string]any)["hostname"] == "*.app.nested.example.com" {
			sawExtNested = true
		}
	}
	if !sawExtNested {
		t.Fatalf("expected explicitly covered nested wildcard *.app.nested.example.com on external-https:\n%s", nestedBytes)
	}

	// 8. Explicit wildcard spec.tls[].hosts: ["*.explicitwc.example.com"] with exact public rule app.explicitwc.example.com
	// and NO DefaultCert must emit app.explicitwc.example.com on external-https and mark Ready=True!
	expWCCert, expWCKey := generateTimedTestCert(t, []string{"*.explicitwc.example.com"}, now.Add(-time.Minute), now.Add(time.Hour))
	expWCSecret := &corev1.Secret{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Name: "expwc-tls", Namespace: "default"},
		Data:       map[string][]byte{corev1.TLSCertKey: expWCCert, corev1.TLSPrivateKeyKey: expWCKey},
	}
	expWCIng := &netv1alpha1.Ingress{
		TypeMeta:   metav1.TypeMeta{APIVersion: "networking.internal.knative.dev/v1alpha1", Kind: "Ingress"},
		ObjectMeta: metav1.ObjectMeta{Name: "expwc-ing", Namespace: "default", Generation: 1, Annotations: map[string]string{networking.IngressClassAnnotationKey: IngressClass}},
		Spec: netv1alpha1.IngressSpec{
			HTTPOption: netv1alpha1.HTTPOptionRedirected,
			TLS:        []netv1alpha1.IngressTLS{{Hosts: []string{"*.explicitwc.example.com"}, SecretName: "expwc-tls"}},
			Rules: []netv1alpha1.IngressRule{{
				Hosts:      []string{"app.explicitwc.example.com"},
				Visibility: netv1alpha1.IngressVisibilityExternalIP,
				HTTP: &netv1alpha1.HTTPIngressRuleValue{
					Paths: []netv1alpha1.HTTPIngressPath{{
						Splits: []netv1alpha1.IngressBackendSplit{{
							IngressBackend: netv1alpha1.IngressBackend{ServiceNamespace: "default", ServiceName: "hello-00001", ServicePort: intstr.FromInt(80)},
							Percent:        100,
						}},
					}},
				},
			}},
		},
	}
	if _, err := fakeAPI.Resource(secretGVR).Namespace("default").Create(context.Background(), toU(expWCSecret), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := fakeAPI.Resource(kingressGVR).Namespace("default").Create(context.Background(), toU(expWCIng), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	noDefCfgPath := filepath.Join(dir, "config-nodef.yaml")
	noDefCtrl := &Controller{
		API:                fakeAPI,
		Router:             router,
		Table:              NewTable(),
		ConfigPath:         noDefCfgPath,
		CertsDir:           certsDir,
		GenerationProbeURL: probeSrv.URL,
		Now:                func() time.Time { return now },
	}
	if err := noDefCtrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	gotExpWC, err := fakeAPI.Resource(kingressGVR).Namespace("default").Get(context.Background(), "expwc-ing", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var curExpWC netv1alpha1.Ingress
	_ = runtime.DefaultUnstructuredConverter.FromUnstructured(gotExpWC.Object, &curExpWC)
	if !curExpWC.Status.GetCondition(netv1alpha1.IngressConditionReady).IsTrue() {
		t.Fatalf("expwc-ing with explicit wildcard TLS host and exact public rule stayed NotReady: %+v", curExpWC.Status)
	}

	// 9. When TLS[0] has wildcard *.explicitwc.example.com (expwc-tls) and TLS[1] has exact app.explicitwc.example.com (exact-app-tls),
	// only exact-app-tls may bind the exact app.explicitwc.example.com SNI listener!
	exactAppCert, exactAppKey := generateTimedTestCert(t, []string{"app.explicitwc.example.com"}, now.Add(-time.Minute), now.Add(time.Hour))
	exactAppSecret := &corev1.Secret{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Name: "exact-app-tls", Namespace: "default"},
		Data:       map[string][]byte{corev1.TLSCertKey: exactAppCert, corev1.TLSPrivateKeyKey: exactAppKey},
	}
	expWCIng.Spec.TLS = []netv1alpha1.IngressTLS{
		{Hosts: []string{"*.explicitwc.example.com"}, SecretName: "expwc-tls"},
		{Hosts: []string{"app.explicitwc.example.com"}, SecretName: "exact-app-tls"},
	}
	expWCIng.Generation = 2
	if _, err := fakeAPI.Resource(secretGVR).Namespace("default").Create(context.Background(), toU(exactAppSecret), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := fakeAPI.Resource(kingressGVR).Namespace("default").Update(context.Background(), toU(expWCIng), metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := noDefCtrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	twoSecBytes, err := os.ReadFile(noDefCfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var twoSecDoc map[string]any
	if err := yaml.Unmarshal(twoSecBytes, &twoSecDoc); err != nil {
		t.Fatal(err)
	}
	wantExactDir := certDirKey("default", "exact-app-tls", exactAppCert, exactAppKey)
	appListenerCount := 0
	for _, raw := range twoSecDoc["gateways"].(map[string]any)["external-https"].(map[string]any)["listeners"].([]any) {
		lm := raw.(map[string]any)
		if lm["hostname"] == "app.explicitwc.example.com" {
			appListenerCount++
			certFile, _ := lm["tls"].(map[string]any)["cert"].(string)
			if !strings.Contains(certFile, wantExactDir) {
				t.Fatalf("app.explicitwc.example.com bound to wrong cert %q, want dir %s:\n%s", certFile, wantExactDir, twoSecBytes)
			}
		}
	}
	if appListenerCount != 1 {
		t.Fatalf("external-https listener count for app.explicitwc.example.com = %d, want 1:\n%s", appListenerCount, twoSecBytes)
	}
}

func TestControllerCapacityGrantModeCacheAndForbiddenRecovery(t *testing.T) {
	fc := &fakeFiberClient{endpoint: "10.244.0.10:8485"}
	router, err := fiberdintegration.NewRouter(fakeHomeResolver{client: fc}, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = router.Close() })

	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(probeSrv.Close)

	one := int64(1)
	makeUnannotatedRev := func(name, uid string) *servingv1.Revision {
		r := &servingv1.Revision{
			TypeMeta: metav1.TypeMeta{APIVersion: "serving.knative.dev/v1", Kind: "Revision"},
			ObjectMeta: metav1.ObjectMeta{
				Name:      name,
				Namespace: "default",
				UID:       types.UID("types-" + uid),
				Labels:    map[string]string{"serving.knative.dev/routingState": "active"},
				Annotations: map[string]string{
					"lampyr.dev/fiberd-template": "reg.example/app@sha256:" + strings.Repeat("e", 64),
					"lampyr.dev/execution-mode":  project.ExecutionFresh,
				},
			},
			Spec: servingv1.RevisionSpec{
				ContainerConcurrency: &one,
				PodSpec:              corev1.PodSpec{Containers: []corev1.Container{{Name: "user-container"}}},
			},
		}
		r.Status.InitializeConditions()
		r.Status.MarkResourcesAvailableTrue()
		r.Status.MarkContainerHealthyTrue()
		r.Status.MarkActiveTrue()
		return r
	}
	toU := func(obj any) *unstructured.Unstructured {
		m, convErr := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
		if convErr != nil {
			t.Fatal(convErr)
		}
		return &unstructured.Unstructured{Object: m}
	}

	revHandoff := makeUnannotatedRev("handoff-00001", "1")
	revDirect := makeUnannotatedRev("direct-00001", "2")
	fakeAPI := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
		runtime.NewScheme(),
		map[schema.GroupVersionResource]string{
			revisionGVR:      "RevisionList",
			kingressGVR:      "IngressList",
			capacityGrantGVR: "CapacityGrantList",
		},
		toU(revHandoff),
	)

	var getCalls atomic.Int64
	var denyForbidden atomic.Bool
	denyForbidden.Store(true)
	fakeAPI.PrependReactor("get", "capacitygrants", func(action k8stesting.Action) (bool, runtime.Object, error) {
		getCalls.Add(1)
		getAct := action.(k8stesting.GetAction)
		if denyForbidden.Load() {
			return true, nil, apierrors.NewForbidden(capacityGrantGVR.GroupResource(), getAct.GetName(), nil)
		}
		mode := "direct"
		if getAct.GetName() == "handoff-00001" {
			mode = "handoff"
		}
		return true, &unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "fiberd.io/v1alpha1",
				"kind":       "CapacityGrant",
				"metadata": map[string]any{
					"name":      getAct.GetName(),
					"namespace": getAct.GetNamespace(),
				},
				"spec": map[string]any{
					"endpointMode": mode,
				},
			},
		}, nil
	})

	now := time.Unix(1_700_000_000, 0)
	ctrl := &Controller{
		API:                fakeAPI,
		Router:             router,
		Table:              NewTable(),
		SyncRevisions:      true,
		ConfigPath:         filepath.Join(t.TempDir(), "config.yaml"),
		CertsDir:           filepath.Join(t.TempDir(), "certs"),
		GenerationProbeURL: probeSrv.URL,
		Now:                func() time.Time { return now },
	}

	// 1. Initial Forbidden lookup suppresses immediate retry during backoff window,
	//    then recovers once permissions are repaired and backoff expires.
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := getCalls.Load(); got != 1 {
		t.Fatalf("initial CapacityGrant Get count = %d, want 1", got)
	}
	if router.Revisions()["default/handoff-00001"].Handoff {
		t.Fatal("expected Handoff=false while CapacityGrant Get is Forbidden")
	}

	denyForbidden.Store(false)
	now = now.Add(5 * time.Second)
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := getCalls.Load(); got != 1 {
		t.Fatalf("CapacityGrant Get count during Forbidden backoff = %d, want 1", got)
	}

	now = now.Add(30 * time.Second)
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := getCalls.Load(); got != 2 {
		t.Fatalf("CapacityGrant Get count after Forbidden backoff expiry = %d, want 2", got)
	}
	if !router.Revisions()["default/handoff-00001"].Handoff {
		t.Fatal("Forbidden grant lookup never recovered after permissions were repaired")
	}

	// 2. Adding an unannotated direct-mode Revision fetches its CapacityGrant once
	//    and serves BOTH unchanged Revisions from bounded cache across 2s Sync loops.
	if _, err := fakeAPI.Resource(revisionGVR).Namespace("default").Create(context.Background(), toU(revDirect), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := getCalls.Load(); got != 3 {
		t.Fatalf("CapacityGrant Get count after adding direct-00001 = %d, want 3", got)
	}
	for range 3 {
		now = now.Add(2 * time.Second)
		if err := ctrl.Sync(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if got := getCalls.Load(); got != 3 {
		t.Fatalf("repeated 2s Sync calls performed %d CapacityGrant Gets, want cached 3", got)
	}

	// 3. Advancing past cache TTL revalidates both Revisions cleanly.
	now = now.Add(20 * time.Second)
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := getCalls.Load(); got != 5 {
		t.Fatalf("CapacityGrant Get count after cache TTL expiry = %d, want 5", got)
	}
}

