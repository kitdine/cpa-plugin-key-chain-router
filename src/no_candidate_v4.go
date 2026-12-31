package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// noCandidateFailureV4 is generated only for zero attempts or when every
// attempt was rejected by CPA before credential selection.
// CPA v8 supports structured errors on both RPC envelopes and stream close.
// request_scoped avoids cooling an unrelated outer/synthetic credential.
type noCandidateFailureV4 struct {
	detail envelopeError
}

func (e *noCandidateFailureV4) Error() string   { return e.detail.Message }
func (e *noCandidateFailureV4) StatusCode() int { return e.detail.HTTPStatus }

func skipReasonStringsV4(skips []candidateSkipV4) []string {
	var reasons []string
	for _, skip := range skips {
		if skip.Reason != "" {
			reasons = append(reasons, skip.Reason)
		}
	}
	return reasons
}

func terminalSkipReasonsV4(p *Policy, r *PolicyRule, skips []candidateSkipV4) []string {
	reasons := skipReasonStringsV4(skips)
	if r == nil {
		return reasons
	}
	for _, c := range r.Candidates {
		if c == nil {
			continue
		}
		name := strings.TrimSpace(c.Name)
		if name == "" {
			name = c.ID
		}
		if !c.Enabled {
			reasons = append(reasons, fmt.Sprintf("候选 %s 已在 KCR Rule 中停用，跳过", name))
		} else if p != nil && !candidateAllowedByClientAffinityV1(p, c) {
			reasons = append(reasons, fmt.Sprintf("候选 %s 不符合 Client Affinity，跳过", name))
		}
	}
	return reasons
}

func noCandidateErrorV4(ev *RoutingEvent, ranked []*PolicyCandidate, skips []candidateSkipV4, preDispatchFailures int, lastErr error) error {
	// Do not relabel failures after an attempted upstream execution, where
	// delivery/replay safety is unknown.
	if len(ev.Attempts) != 0 && preDispatchFailures != len(ev.Attempts) {
		if lastErr != nil {
			return lastErr
		}
		return errors.New("没有可用候选")
	}
	ev.Status = http.StatusServiceUnavailable
	detail := envelopeError{Code: "request_scoped", Message: "没有可用候选", HTTPStatus: http.StatusServiceUnavailable}
	// Retain the original trusted selector error text for existing clients.
	if len(ev.Attempts) > 0 && lastErr != nil {
		detail.Message = lastErr.Error()
	}
	// A Retry-After is only a conservative hint to the first scheduled probe,
	// not a guarantee the probe succeeds. If any route's recovery is unknown
	// (e.g. a probe is in flight), omit the hint rather than fabricate one.
	if len(ev.Attempts) == 0 && len(ranked) > 0 && len(skips) == len(ranked) {
		var earliest time.Time
		for _, skip := range skips {
			if skip.NextProbeAt.IsZero() {
				earliest = time.Time{}
				break
			}
			if earliest.IsZero() || skip.NextProbeAt.Before(earliest) {
				earliest = skip.NextProbeAt
			}
		}
		if remaining := time.Until(earliest); !earliest.IsZero() && remaining > 0 {
			detail.RetryAfterSeconds = int((remaining-1)/time.Second + 1)
		}
	}
	if len(ev.TerminalSkipReasons) == 0 && len(ev.Attempts) == 0 {
		ev.TerminalSkipReasons = []string{"没有符合规则的候选"}
	}
	return &noCandidateFailureV4{detail: detail}
}

func executorErrorEnvelopeV4(err error) []byte {
	var failure *noCandidateFailureV4
	if errors.As(err, &failure) {
		raw, _ := json.Marshal(envelope{OK: false, Error: &failure.detail})
		return raw
	}
	return errorEnvelope("executor_error", err.Error())
}

func closeExecutorOutputV4(id string, err error) error {
	var failure *noCandidateFailureV4
	if errors.As(err, &failure) {
		_, closeErr := callHost(methodHostStreamClose, map[string]any{
			"stream_id": id, "error": failure.Error(), "error_detail": failure.detail,
		})
		return closeErr
	}
	return closeOutputStream(id, err.Error())
}
