// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

package agentgateway

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	filterextprocv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"github.com/hyperlight-dev/lampyr/internal/fiberdintegration"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	grpccodes "google.golang.org/grpc/codes"
	grpcstatus "google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

// ExtProcServer implements Envoy's ExternalProcessor gRPC service for
// agentgateway, acquiring a Fiber endpoint before upstream dial and releasing
// or returning the Fiber slot when the HTTP response or stream ends.
type ExtProcServer struct {
	extprocv3.UnimplementedExternalProcessorServer
	authv3.UnimplementedAuthorizationServer
	reads      sync.Map // opaque request reference -> pendingRead, only while ext_proc holds the lease
	Router     *fiberdintegration.Router
	Table      *Table
	HandoffDNS *HandoffDNS
	HandoffTLS *HandoffTLSStore
	BaseCtx    context.Context
}

func headerVal(hv *corev3.HeaderValue) string {
	if len(hv.RawValue) > 0 {
		return string(hv.RawValue)
	}
	return hv.Value
}

func headerOption(key, value string) *corev3.HeaderValueOption {
	return &corev3.HeaderValueOption{
		Header: &corev3.HeaderValue{
			Key:      strings.ToLower(key),
			RawValue: []byte(value),
		},
		AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
	}
}

func extractRouteMetaString(req *extprocv3.ProcessingRequest, key string) string {
	meta := req.GetMetadataContext()
	if meta == nil {
		return ""
	}
	ns, ok := meta.FilterMetadata["lampyr.route"]
	if !ok || ns == nil {
		return ""
	}
	field, ok := ns.Fields[key]
	if !ok || field == nil {
		return ""
	}
	return field.GetStringValue()
}

func extractRouteID(req *extprocv3.ProcessingRequest) string {
	return extractRouteMetaString(req, "id")
}

func extractRouteTLSGen(req *extprocv3.ProcessingRequest) string {
	return extractRouteMetaString(req, "tlsGen")
}

func immediateError(status int, body, retryAfter string, extra ...*corev3.HeaderValueOption) *extprocv3.ProcessingResponse {
	setHeaders := []*corev3.HeaderValueOption{
		headerOption("content-type", "text/plain; charset=utf-8"),
		headerOption("x-content-type-options", "nosniff"),
	}
	if retryAfter != "" {
		setHeaders = append(setHeaders, headerOption("retry-after", retryAfter))
	}
	setHeaders = append(setHeaders, extra...)
	return &extprocv3.ProcessingResponse{
		Response: &extprocv3.ProcessingResponse_ImmediateResponse{
			ImmediateResponse: &extprocv3.ImmediateResponse{
				Status:  &typev3.HttpStatus{Code: typev3.StatusCode(status)},
				Headers: &extprocv3.HeaderMutation{SetHeaders: setHeaders},
				Body:    []byte(body),
			},
		},
	}
}

func sortedHeaderKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

type extProcRecv struct {
	msg *extprocv3.ProcessingRequest
	err error
}

type extProcSendReq struct {
	resp *extprocv3.ProcessingResponse
	done chan error
}

type extProcSender struct {
	ch   chan extProcSendReq
	stop chan struct{}
}

func newExtProcSender(stream extprocv3.ExternalProcessor_ProcessServer) *extProcSender {
	s := &extProcSender{
		ch:   make(chan extProcSendReq),
		stop: make(chan struct{}),
	}
	go func() {
		for {
			select {
			case req := <-s.ch:
				req.done <- stream.Send(req.resp)
			case <-s.stop:
				return
			}
		}
	}()
	return s
}

var errExtProcSendTimeout = errors.New("ext_proc send timed out")

func (s *extProcSender) send(reqCtx context.Context, deadlineC <-chan time.Time, resp *extprocv3.ProcessingResponse) error {
	done := make(chan error, 1)
	select {
	case s.ch <- extProcSendReq{resp: resp, done: done}:
	case <-deadlineC:
		return errExtProcSendTimeout
	case <-reqCtx.Done():
		return reqCtx.Err()
	}
	select {
	case err := <-done:
		return err
	case <-deadlineC:
		return errExtProcSendTimeout
	case <-reqCtx.Done():
		return reqCtx.Err()
	}
}

func cancelOutcome(lease *fiberdintegration.Lease) fiberdintegration.LeaseOutcome {
	if lease.AllowConcurrent {
		return fiberdintegration.LeaseClientCanceled
	}
	return fiberdintegration.LeaseDestroySlot
}

func (s *ExtProcServer) Process(stream extprocv3.ExternalProcessor_ProcessServer) error {
	reqCtx := stream.Context()
	if s.BaseCtx != nil {
		merged, cancel := context.WithCancel(reqCtx)
		stop := context.AfterFunc(s.BaseCtx, cancel)
		defer func() {
			stop()
			cancel()
		}()
		reqCtx = merged
	}

	type firstMsg struct {
		req *extprocv3.ProcessingRequest
		err error
	}
	firstCh := make(chan firstMsg, 1)
	go func() {
		r, rErr := stream.Recv()
		firstCh <- firstMsg{req: r, err: rErr}
	}()
	var first *extprocv3.ProcessingRequest
	select {
	case <-reqCtx.Done():
		return reqCtx.Err()
	case m := <-firstCh:
		if m.err != nil {
			if errors.Is(m.err, io.EOF) {
				return nil
			}
			return m.err
		}
		first = m.req
	}
	reqHeaders := first.GetRequestHeaders()
	if reqHeaders == nil {
		return nil
	}

	if s.Table == nil || s.Router == nil {
		return stream.Send(immediateError(http.StatusServiceUnavailable, "Knative Route is not ready\n", ""))
	}

	var method, path, origHost string
	retryPolicy := extractRouteMetaString(first, "retryRead")
	retryRead := retryPolicy == "1" && reqHeaders.GetEndOfStream()
	inTrace := propagation.MapCarrier{}
	if hm := reqHeaders.GetHeaders(); hm != nil {
		for _, hv := range hm.Headers {
			k := strings.ToLower(hv.Key)
			v := headerVal(hv)
			switch k {
			case ":method":
				method = v
			case ":path":
				path = v
			case "k-original-host":
				origHost = v
			default:
				if k == "upgrade" || k == "transfer-encoding" ||
					(k == "content-length" && v != "0") ||
					(k == "accept" && strings.Contains(strings.ToLower(v), "text/event-stream")) ||
					(k == "content-type" && strings.HasPrefix(strings.ToLower(v), "application/grpc")) {
					retryRead = false
				}
				if !strings.HasPrefix(k, ":") {
					inTrace[k] = v
				}
			}
		}
	}
	retryRead = retryRead && (method == http.MethodGet || method == http.MethodHead)
	if method == "" {
		method = http.MethodGet
	}
	if path == "" {
		path = "/"
	}
	traceCtx := otel.GetTextMapPropagator().Extract(reqCtx, inTrace)

	routeID := extractRouteID(first)
	matchedTLSGen := extractRouteTLSGen(first)
	matchedTLS := s.HandoffTLS.matchedGeneration(matchedTLSGen)
	if routeID == "" {
		return stream.Send(immediateError(http.StatusBadRequest, "invalid Knative Route selection\n", ""))
	}
	rule, ok := s.Table.Lookup(routeID)
	if !ok {
		return stream.Send(immediateError(http.StatusServiceUnavailable, "Knative Route is not ready\n", ""))
	}
	split, ok := rule.SelectSplit()
	if !ok {
		return stream.Send(immediateError(http.StatusServiceUnavailable, "Knative Route has no traffic split\n", ""))
	}
	if split.Namespace == "" || split.Revision == "" {
		return stream.Send(immediateError(http.StatusBadRequest, "invalid Knative Revision selection\n", ""))
	}

	var routeDeadline time.Time
	if rule.Timeout > 0 {
		routeDeadline = time.Now().Add(rule.Timeout)
	}

	retryRead = retryRead && split.Handoff && split.Reuse && matchedTLSGen != "" &&
		s.HandoffTLS != nil && s.HandoffDNS != nil
	acqCtx := fiberdintegration.WithRouteTimeout(traceCtx, rule.Timeout)
	acquireOnce := func() (*fiberdintegration.Lease, *fiberdintegration.AcquireFailure) {
		if retryRead {
			return s.Router.BeginAcquisition(acqCtx, split.Namespace, split.Revision, method, path)
		}
		return s.Router.BeginUpgradeAcquisition(acqCtx, split.Namespace, split.Revision, method, path)
	}
	lease, failure := acquireOnce()
	if failure != nil {
		return stream.Send(immediateError(failure.Status, failure.Body, failure.RetryAfter))
	}
	if lease.IsHandoff() && s.HandoffTLS != nil {
		if !s.HandoffTLS.MatchesDiskClientLeaf(lease.CallerCert) {
			if matchedTLSGen == "" {
				_ = s.HandoffTLS.SyncClientCert(reqCtx)
			} else {
				s.HandoffTLS.TriggerSyncClientCertAsync()
			}
		}
		if !(matchedTLSGen != "" && matchedTLS.coversCaller(lease.CallerCert)) &&
			!s.HandoffTLS.MatchesConfirmedClientLeaf(lease.CallerCert) &&
			!s.HandoffTLS.MatchesDiskClientLeaf(lease.CallerCert) {
			if lease.EvictForRotation() {
				lease, failure = acquireOnce()
				if failure != nil {
					return stream.Send(immediateError(failure.Status, failure.Body, failure.RetryAfter))
				}
			} else {
				s.HandoffTLS.DeferRevisionDirectTLS(split.Namespace + "/" + split.Revision)
				return stream.Send(immediateError(http.StatusServiceUnavailable, "gateway handoff TLS rotation draining active stream\n", "1"))
			}
		}
	}

	effectiveDeadline := lease.Deadline
	if !routeDeadline.IsZero() && routeDeadline.Before(effectiveDeadline) {
		effectiveDeadline = routeDeadline
	}

	recordedStatus := http.StatusBadGateway
	outcome := fiberdintegration.LeaseUpstreamFailed
	defer func() {
		lease.Finish(recordedStatus, outcome)
	}()

	if lease.IsHandoff() != split.Handoff {
		recordedStatus = http.StatusServiceUnavailable
		outcome = fiberdintegration.LeaseDestroySlot
		return stream.Send(immediateError(http.StatusServiceUnavailable, "Revision endpoint mode rollout in progress\n", "1"))
	}

	fiberTarget := lease.EndpointHostPort
	if lease.IsHandoff() {
		serverPubCertPEM := lease.ServerPubCertPEM
		var err error
		fiberTarget, err = s.handoffTarget(lease.RoutingKey, lease.EndpointHostPort, effectiveDeadline)
		if err != nil {
			recordedStatus = http.StatusBadGateway
			outcome = fiberdintegration.LeaseDestroySlot
			return stream.Send(immediateError(http.StatusBadGateway, "Fiberd returned an invalid handoff endpoint\n", ""))
		}
		if s.HandoffTLS != nil {
			splitKey := split.Namespace + "/" + split.Revision
			if !s.HandoffTLS.MatchesRevisionUID(splitKey, lease.RevisionUID) {
				recordedStatus = http.StatusServiceUnavailable
				outcome = fiberdintegration.LeaseDestroySlot
				return stream.Send(immediateError(http.StatusServiceUnavailable, "Knative Revision rollout in progress\n", "1"))
			}
			var pubCertConfirmed, callerConfirmed bool
			if matchedTLSGen != "" {
				pubCertConfirmed, callerConfirmed = s.HandoffTLS.matchedGenerationCovers(matchedTLS, serverPubCertPEM, lease.CallerCert)
			} else {
				pubCertConfirmed = s.HandoffTLS.GenerationCoversPubCert("", splitKey, serverPubCertPEM)
				callerConfirmed = s.HandoffTLS.GenerationCoversCallerCert("", lease.CallerCert)
			}
			if !pubCertConfirmed || !callerConfirmed {
				if matchedTLSGen != "" {
					if !pubCertConfirmed && serverPubCertPEM != "" {
						s.HandoffTLS.TriggerEnsureRevisionUIDTrustedAsync(splitKey, lease.RevisionUID, serverPubCertPEM)
					}
					if !callerConfirmed || !s.HandoffTLS.MatchesDiskClientLeaf(lease.CallerCert) {
						s.HandoffTLS.TriggerSyncClientCertAsync()
					}
					recordedStatus = http.StatusServiceUnavailable
					if split.Reuse {
						outcome = fiberdintegration.LeaseOK
					} else {
						outcome = fiberdintegration.LeaseDestroySlot
					}
					return stream.Send(immediateError(http.StatusServiceUnavailable, "gateway handoff TLS reload in progress\n", "1"))
				}
				if !callerConfirmed {
					if syncErr := s.HandoffTLS.SyncClientCert(reqCtx); syncErr != nil {
						recordedStatus = http.StatusServiceUnavailable
						return stream.Send(immediateError(http.StatusServiceUnavailable, "gateway handoff client TLS sync pending\n", "1"))
					}
				}
				if !pubCertConfirmed {
					if serverPubCertPEM == "" {
						recordedStatus = http.StatusServiceUnavailable
						return stream.Send(immediateError(http.StatusServiceUnavailable, "gateway handoff TLS public certificate unavailable\n", "1"))
					}
					if tlsErr := s.HandoffTLS.EnsureRevisionUIDTrusted(reqCtx, splitKey, lease.RevisionUID, serverPubCertPEM); tlsErr != nil {
						if reqCtx.Err() != nil {
							recordedStatus = 499
							outcome = cancelOutcome(lease)
							return reqCtx.Err()
						}
						recordedStatus = http.StatusServiceUnavailable
						return stream.Send(immediateError(http.StatusServiceUnavailable, "gateway handoff TLS trust reload pending\n", "1"))
					}
				}
			}
		}
	}

	sender := newExtProcSender(stream)
	defer close(sender.stop)
	deadlineTimer := time.NewTimer(max(time.Until(effectiveDeadline), 0))
	defer deadlineTimer.Stop()

	dynMeta := &structpb.Struct{
		Fields: map[string]*structpb.Value{
			"fiberTarget": structpb.NewStringValue(fiberTarget),
		},
	}
	cachedRead := retryRead && lease.Cached()
	if cachedRead {
		ref := rand.Text()
		s.reads.Store(ref, pendingRead{
			lease: lease, revision: split.Namespace + "/" + split.Revision,
			tls: matchedTLS, deadline: effectiveDeadline,
		})
		defer s.reads.Delete(ref)
		dynMeta.Fields["lease"] = structpb.NewStringValue(ref)
	}

	var setReq []*corev3.HeaderValueOption
	for _, k := range sortedHeaderKeys(rule.Append) {
		v := rule.Append[k]
		lk := strings.ToLower(k)
		if lk == "knative-serving-namespace" || lk == "knative-serving-revision" || lk == "k-original-host" || lk == "x-lampyr-route-id" {
			if lk == "k-original-host" {
				origHost = v
			}
			continue
		}
		setReq = append(setReq, headerOption(k, v))
	}
	for _, k := range sortedHeaderKeys(split.AppendHeaders) {
		v := split.AppendHeaders[k]
		lk := strings.ToLower(k)
		if lk == "knative-serving-namespace" || lk == "knative-serving-revision" || lk == "k-original-host" || lk == "x-lampyr-route-id" {
			if lk == "k-original-host" {
				origHost = v
			}
			continue
		}
		setReq = append(setReq, headerOption(k, v))
	}
	if origHost != "" {
		setReq = append(setReq,
			headerOption(":authority", origHost),
			headerOption("x-forwarded-host", origHost),
		)
	}
	outTrace := propagation.MapCarrier{}
	otel.GetTextMapPropagator().Inject(lease.Context(), outTrace)
	for _, k := range sortedHeaderKeys(outTrace) {
		setReq = append(setReq, headerOption(k, outTrace[k]))
	}

	reqMutation := &extprocv3.HeaderMutation{
		RemoveHeaders: []string{
			"knative-serving-namespace",
			"knative-serving-revision",
			"k-original-host",
			"x-lampyr-route-id",
		},
		SetHeaders: setReq,
	}
	if retryPolicy != "" {
		// Only agentgateway may set the attempt number, after ext_proc.
		reqMutation.RemoveHeaders = append(reqMutation.RemoveHeaders, "x-retry-attempt")
		reqMutation.SetHeaders = slices.DeleteFunc(setReq, func(h *corev3.HeaderValueOption) bool {
			return h.Header.Key == "x-retry-attempt"
		})
	}

	if err := sender.send(reqCtx, deadlineTimer.C, &extprocv3.ProcessingResponse{
		DynamicMetadata: dynMeta,
		Response: &extprocv3.ProcessingResponse_RequestHeaders{
			RequestHeaders: &extprocv3.HeadersResponse{
				Response: &extprocv3.CommonResponse{
					HeaderMutation: reqMutation,
				},
			},
		},
	}); err != nil {
		if errors.Is(err, errExtProcSendTimeout) || !time.Now().Before(effectiveDeadline) {
			recordedStatus = http.StatusGatewayTimeout
			if lease.AllowConcurrent {
				outcome = fiberdintegration.LeaseUpstreamFailed
			} else {
				outcome = fiberdintegration.LeaseDestroySlot
			}
			if errors.Is(err, errExtProcSendTimeout) {
				return grpcstatus.Error(grpccodes.DeadlineExceeded, "revision timeout exceeded")
			}
		} else if reqCtx.Err() != nil {
			recordedStatus = 499
			outcome = cancelOutcome(lease)
		}
		return err
	}

	return s.awaitResponse(stream, sender, reqCtx, lease, effectiveDeadline, deadlineTimer, cachedRead, &recordedStatus, &outcome)
}

func cloneHeaders(lease *fiberdintegration.Lease) []*corev3.HeaderValueOption {
	kind, ms := lease.CloneResult()
	return []*corev3.HeaderValueOption{
		headerOption("x-fiberd-clone-ms", strconv.FormatInt(ms, 10)),
		headerOption("x-fiberd-clone", kind),
	}
}

func (s *ExtProcServer) awaitResponse(
	stream extprocv3.ExternalProcessor_ProcessServer,
	sender *extProcSender,
	reqCtx context.Context,
	lease *fiberdintegration.Lease,
	effectiveDeadline time.Time,
	deadlineTimer *time.Timer,
	cachedRead bool,
	recordedStatus *int,
	outcome *fiberdintegration.LeaseOutcome,
) error {
	recvCh := make(chan extProcRecv, 1)
	stopRecv := make(chan struct{})
	defer close(stopRecv)
	go func() {
		for {
			m, rerr := stream.Recv()
			select {
			case recvCh <- extProcRecv{msg: m, err: rerr}:
			case <-stopRecv:
				return
			}
			if rerr != nil {
				return
			}
		}
	}()

	timeoutOutcome := fiberdintegration.LeaseDestroySlot
	if cachedRead && lease.AllowConcurrent {
		timeoutOutcome = fiberdintegration.LeaseInvalidateEndpoint
	} else if lease.AllowConcurrent {
		timeoutOutcome = fiberdintegration.LeaseUpstreamFailed
	}

	for {
		var msg *extprocv3.ProcessingRequest
		select {
		case <-deadlineTimer.C:
			*recordedStatus = http.StatusGatewayTimeout
			*outcome = timeoutOutcome
			shortTimer := time.NewTimer(100 * time.Millisecond)
			_ = sender.send(reqCtx, shortTimer.C, immediateError(
				http.StatusGatewayTimeout,
				"the Revision's timeout passed before its Fiber answered\n",
				"",
				cloneHeaders(lease)...,
			))
			shortTimer.Stop()
			return grpcstatus.Error(grpccodes.DeadlineExceeded, "revision timeout exceeded")
		case <-reqCtx.Done():
			if !time.Now().Before(effectiveDeadline) {
				*recordedStatus = http.StatusGatewayTimeout
				*outcome = timeoutOutcome
			} else {
				*recordedStatus = 499
				*outcome = cancelOutcome(lease)
			}
			return reqCtx.Err()
		case res := <-recvCh:
			if res.err != nil {
				if !time.Now().Before(effectiveDeadline) {
					*recordedStatus = http.StatusGatewayTimeout
					*outcome = timeoutOutcome
				} else if reqCtx.Err() != nil {
					*recordedStatus = 499
					*outcome = cancelOutcome(lease)
				} else if !lease.AllowConcurrent {
					*recordedStatus = http.StatusBadGateway
					*outcome = fiberdintegration.LeaseDestroySlot
				} else if cachedRead {
					*recordedStatus = http.StatusBadGateway
					*outcome = fiberdintegration.LeaseInvalidateEndpoint
				} else if errors.Is(res.err, io.EOF) && !lease.Cached() {
					*recordedStatus = 499
					*outcome = fiberdintegration.LeaseClientCanceled
				} else {
					*recordedStatus = http.StatusBadGateway
					*outcome = fiberdintegration.LeaseUpstreamFailed
				}
				return nil
			}
			msg = res.msg
		}
		respHeaders := msg.GetResponseHeaders()
		if respHeaders == nil {
			continue
		}

		status := http.StatusOK
		if hm := respHeaders.GetHeaders(); hm != nil {
			for _, hv := range hm.Headers {
				if strings.EqualFold(hv.Key, ":status") {
					if parsed, parseErr := strconv.Atoi(headerVal(hv)); parseErr == nil {
						status = parsed
					}
				}
			}
		}

		*recordedStatus = status
		respMutation := &extprocv3.HeaderMutation{
			SetHeaders: cloneHeaders(lease),
		}

		if respHeaders.GetEndOfStream() {
			err := sender.send(reqCtx, deadlineTimer.C, &extprocv3.ProcessingResponse{
				Response: &extprocv3.ProcessingResponse_ResponseHeaders{
					ResponseHeaders: &extprocv3.HeadersResponse{
						Response: &extprocv3.CommonResponse{
							HeaderMutation: respMutation,
						},
					},
				},
			})
			if err != nil {
				if errors.Is(err, errExtProcSendTimeout) || !time.Now().Before(effectiveDeadline) {
					*recordedStatus = http.StatusGatewayTimeout
					*outcome = timeoutOutcome
					if errors.Is(err, errExtProcSendTimeout) {
						return grpcstatus.Error(grpccodes.DeadlineExceeded, "revision timeout exceeded")
					}
				} else if reqCtx.Err() != nil {
					*recordedStatus = 499
					*outcome = cancelOutcome(lease)
				} else {
					*outcome = fiberdintegration.LeaseUpstreamFailed
				}
				return err
			}
			*outcome = fiberdintegration.LeaseOK
			return nil
		}

		if err := sender.send(reqCtx, deadlineTimer.C, &extprocv3.ProcessingResponse{
			ModeOverride: &filterextprocv3.ProcessingMode{
				ResponseBodyMode:    filterextprocv3.ProcessingMode_FULL_DUPLEX_STREAMED,
				RequestTrailerMode:  filterextprocv3.ProcessingMode_SKIP,
				ResponseTrailerMode: filterextprocv3.ProcessingMode_SEND,
			},
			Response: &extprocv3.ProcessingResponse_ResponseHeaders{
				ResponseHeaders: &extprocv3.HeadersResponse{
					Response: &extprocv3.CommonResponse{
						HeaderMutation: respMutation,
					},
				},
			},
		}); err != nil {
			if errors.Is(err, errExtProcSendTimeout) || !time.Now().Before(effectiveDeadline) {
				*recordedStatus = http.StatusGatewayTimeout
				*outcome = timeoutOutcome
				if errors.Is(err, errExtProcSendTimeout) {
					return grpcstatus.Error(grpccodes.DeadlineExceeded, "revision timeout exceeded")
				}
			} else if reqCtx.Err() != nil {
				*recordedStatus = 499
				*outcome = cancelOutcome(lease)
			} else {
				*outcome = fiberdintegration.LeaseUpstreamFailed
			}
			return err
		}

		return s.drainStreamedBodyWithChan(sender, reqCtx, lease, effectiveDeadline, deadlineTimer, recvCh, recordedStatus, outcome)
	}
}

func (s *ExtProcServer) drainStreamedBodyWithChan(
	sender *extProcSender,
	reqCtx context.Context,
	lease *fiberdintegration.Lease,
	effectiveDeadline time.Time,
	deadlineTimer *time.Timer,
	recvCh <-chan extProcRecv,
	recordedStatus *int,
	outcome *fiberdintegration.LeaseOutcome,
) error {
	timeoutOutcome := fiberdintegration.LeaseDestroySlot
	if lease.AllowConcurrent {
		timeoutOutcome = fiberdintegration.LeaseUpstreamFailed
	}
	for {
		var chunkMsg *extprocv3.ProcessingRequest
		select {
		case <-deadlineTimer.C:
			*recordedStatus = http.StatusGatewayTimeout
			*outcome = timeoutOutcome
			return grpcstatus.Error(grpccodes.DeadlineExceeded, "revision timeout exceeded")
		case <-reqCtx.Done():
			if !time.Now().Before(effectiveDeadline) {
				*recordedStatus = http.StatusGatewayTimeout
				*outcome = timeoutOutcome
			} else {
				*recordedStatus = 499
				*outcome = cancelOutcome(lease)
			}
			return reqCtx.Err()
		case res := <-recvCh:
			if res.err != nil {
				if !time.Now().Before(effectiveDeadline) {
					*recordedStatus = http.StatusGatewayTimeout
					*outcome = timeoutOutcome
				} else if reqCtx.Err() != nil {
					*recordedStatus = 499
					*outcome = cancelOutcome(lease)
				} else if !lease.AllowConcurrent {
					*recordedStatus = http.StatusBadGateway
					*outcome = fiberdintegration.LeaseDestroySlot
				} else if errors.Is(res.err, io.EOF) {
					*recordedStatus = 499
					*outcome = fiberdintegration.LeaseClientCanceled
				} else {
					*recordedStatus = http.StatusBadGateway
					*outcome = fiberdintegration.LeaseUpstreamFailed
				}
				return nil
			}
			chunkMsg = res.msg
		}
		if body := chunkMsg.GetResponseBody(); body != nil {
			eos := body.EndOfStream
			if sendErr := sender.send(reqCtx, deadlineTimer.C, &extprocv3.ProcessingResponse{
				Response: &extprocv3.ProcessingResponse_ResponseBody{
					ResponseBody: &extprocv3.BodyResponse{
						Response: &extprocv3.CommonResponse{
							BodyMutation: &extprocv3.BodyMutation{
								Mutation: &extprocv3.BodyMutation_StreamedResponse{
									StreamedResponse: &extprocv3.StreamedBodyResponse{
										Body:        body.Body,
										EndOfStream: eos,
									},
								},
							},
						},
					},
				},
			}); sendErr != nil {
				if errors.Is(sendErr, errExtProcSendTimeout) || !time.Now().Before(effectiveDeadline) {
					*recordedStatus = http.StatusGatewayTimeout
					*outcome = timeoutOutcome
					if errors.Is(sendErr, errExtProcSendTimeout) {
						return grpcstatus.Error(grpccodes.DeadlineExceeded, "revision timeout exceeded")
					}
				} else if reqCtx.Err() != nil {
					*recordedStatus = 499
					*outcome = cancelOutcome(lease)
				} else {
					*outcome = fiberdintegration.LeaseUpstreamFailed
				}
				return sendErr
			}
			if eos {
				*outcome = fiberdintegration.LeaseOK
				return nil
			}
		} else if trailers := chunkMsg.GetResponseTrailers(); trailers != nil {
			if sendErr := sender.send(reqCtx, deadlineTimer.C, &extprocv3.ProcessingResponse{
				Response: &extprocv3.ProcessingResponse_ResponseTrailers{
					ResponseTrailers: &extprocv3.TrailersResponse{},
				},
			}); sendErr != nil {
				if errors.Is(sendErr, errExtProcSendTimeout) || !time.Now().Before(effectiveDeadline) {
					*recordedStatus = http.StatusGatewayTimeout
					*outcome = timeoutOutcome
					if errors.Is(sendErr, errExtProcSendTimeout) {
						return grpcstatus.Error(grpccodes.DeadlineExceeded, "revision timeout exceeded")
					}
				} else if reqCtx.Err() != nil {
					*recordedStatus = 499
					*outcome = cancelOutcome(lease)
				} else {
					*outcome = fiberdintegration.LeaseUpstreamFailed
				}
				return sendErr
			}
			*outcome = fiberdintegration.LeaseOK
			return nil
		}
	}
}
