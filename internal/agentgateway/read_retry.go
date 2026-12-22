// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

package agentgateway

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"

	"github.com/Azure/fiberd/pkg/handoff"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"github.com/hyperlight-dev/lampyr/internal/fiberdintegration"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

const readRetryPrecondition = `(request.method == "GET" || request.method == "HEAD")` +
	` && default(request.headers["upgrade"], "") == ""` +
	` && default(request.headers["transfer-encoding"], "") == ""` +
	` && default(request.headers["content-length"], "0") == "0"` +
	` && !default(request.headers["accept"], "").matches("(?i)text/event-stream")` +
	` && !default(request.headers["content-type"], "").matches("(?i)^application/grpc")`

func readRetryPolicy(addr string, timeout time.Duration) map[string]any {
	const first = `default(request.headers["x-retry-attempt"], "0") == "0"`
	// The stock two-second extAuthz timeout can cut a resume short.
	// Lease.Reverify still enforces the original acquisition deadline.
	if timeout <= 0 {
		timeout = fiberdintegration.DefaultAcquireTimeout + time.Second
	}
	return map[string]any{
		"host":                  addr,
		"failureMode":           map[string]int{"denyWithStatus": http.StatusBadGateway},
		"policies":              map[string]any{"http": map[string]string{"requestTimeout": timeout.String()}},
		"includeRequestHeaders": []string{"x-retry-attempt"},
		"protocol": map[string]any{"grpc": map[string]any{"metadata": map[string]string{
			"lampyr": `{"lease":default(extproc.lease, ""), "attempt":default(request.headers["x-retry-attempt"], "0")}`,
		}}},
		// Only the empty first-attempt response is shared. A retry must
		// consult the specific lease held by the original ext_proc stream.
		"cache": map[string]any{
			"key":        []string{first + ` ? "first" : "retry:" + default(extproc.lease, "")`},
			"ttl":        first + ` ? duration("30s") : duration("0s")`,
			"maxEntries": 16,
		},
	}
}

// Register serves both request processing and retry resolution on the same
// local gRPC listener. A reference is meaningful only in this router.
func (s *ExtProcServer) Register(server grpc.ServiceRegistrar) {
	extprocv3.RegisterExternalProcessorServer(server, s)
	authv3.RegisterAuthorizationServer(server, s)
}

type pendingRead struct {
	lease    *fiberdintegration.Lease
	revision string
	tls      matchedHandoffTLS
	deadline time.Time
}

func (s *ExtProcServer) handoffTarget(key, endpoint string, deadline time.Time) (string, error) {
	ip, port, err := net.SplitHostPort(endpoint)
	if err != nil || ip == "" || port == "" || key == "" {
		return "", errors.New("invalid handoff endpoint")
	}
	if err := s.HandoffDNS.Register(key, ip, deadline); err != nil {
		return "", err
	}
	return key + handoff.Suffix + ":" + port, nil
}

func denyRead(code int, body, retryAfter string) *authv3.CheckResponse {
	denied := &authv3.DeniedHttpResponse{Status: &typev3.HttpStatus{Code: typev3.StatusCode(code)}, Body: body}
	if retryAfter != "" {
		denied.Headers = append(denied.Headers, headerOption("retry-after", retryAfter))
	}
	return &authv3.CheckResponse{
		Status:       status.New(codes.Unavailable, "handoff retry refused").Proto(),
		HttpResponse: &authv3.CheckResponse_DeniedResponse{DeniedResponse: denied},
	}
}

// Check runs on a backend attempt, not on an HTTP status returned by the
// guest. Only the gateway's second attempt can consume a pending read.
func (s *ExtProcServer) Check(ctx context.Context, req *authv3.CheckRequest) (*authv3.CheckResponse, error) {
	meta := req.GetAttributes().GetMetadataContext().GetFilterMetadata()["lampyr"].GetFields()
	allow := &authv3.CheckResponse{HttpResponse: &authv3.CheckResponse_OkResponse{OkResponse: &authv3.OkHttpResponse{}}}
	switch meta["attempt"].GetStringValue() {
	case "0":
		return allow, nil
	case "1":
	default:
		return denyRead(http.StatusBadGateway, "invalid handoff attempt\n", ""), nil
	}
	value, ok := s.reads.LoadAndDelete(meta["lease"].GetStringValue())
	if !ok {
		return denyRead(http.StatusBadGateway, "handoff retry unavailable\n", ""), nil
	}
	read := value.(pendingRead)
	lease := read.lease
	if !time.Now().Before(read.deadline) || lease.Context().Err() != nil {
		return denyRead(http.StatusGatewayTimeout, "handoff request ended\n", ""), nil
	}
	if !s.HandoffTLS.MatchesRevisionUID(read.revision, lease.RevisionUID) {
		return denyRead(http.StatusServiceUnavailable, "Revision rollout in progress\n", "1"), nil
	}
	ctx, cancel := context.WithDeadline(ctx, read.deadline)
	defer cancel()
	fiber, failure := lease.ReverifyAfterFailure(ctx)
	if failure != nil {
		return denyRead(failure.Status, failure.Body, failure.RetryAfter), nil
	}
	// A disconnect doesn't prove that the handler stopped. With a hard
	// limit of one, only a different incarnation can take the retry.
	if !lease.AllowConcurrent && fiber.RoutingKey == lease.RoutingKey {
		lease.Finish(http.StatusBadGateway, fiberdintegration.LeaseDestroySlot)
		return denyRead(http.StatusBadGateway, "upstream connection failed\n", ""), nil
	}
	// The retry still uses the original route's TLS configuration. Never
	// substitute a target trusted only by a newer gateway generation.
	serverOK, callerOK := s.HandoffTLS.matchedGenerationCovers(read.tls, fiber.ServerPubCertPEM, fiber.CallerCert)
	if !fiber.IsHandoff() || !serverOK || !callerOK || fiber.CallerCert == nil || len(fiber.CallerCert.Certificate) == 0 ||
		!s.HandoffTLS.MatchesRevisionUID(read.revision, lease.RevisionUID) {
		if !serverOK {
			s.HandoffTLS.TriggerEnsureRevisionUIDTrustedAsync(read.revision, lease.RevisionUID, fiber.ServerPubCertPEM)
		}
		if !callerOK {
			s.HandoffTLS.TriggerSyncClientCertAsync()
		}
		// A local denial has no upstream response for ext_proc. Preserve
		// the resumed session rather than treating EOF as a dead Fiber.
		lease.Finish(http.StatusServiceUnavailable, fiberdintegration.LeaseOK)
		return denyRead(http.StatusServiceUnavailable, "handoff TLS reload in progress\n", "1"), nil
	}
	if ctx.Err() != nil || lease.Context().Err() != nil {
		return denyRead(http.StatusGatewayTimeout, "handoff request ended\n", ""), nil
	}
	target, err := s.handoffTarget(fiber.RoutingKey, fiber.EndpointHostPort, read.deadline)
	if err != nil {
		return denyRead(http.StatusBadGateway, "invalid handoff endpoint\n", ""), nil
	}
	allow.DynamicMetadata = &structpb.Struct{Fields: map[string]*structpb.Value{
		"newTarget": structpb.NewStringValue(target),
	}}
	return allow, nil
}
