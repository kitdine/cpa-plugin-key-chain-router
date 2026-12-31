package main

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"time"
)

func runNonStreamPolicyV4(trace string, p *Policy, r *PolicyRule, ranked []*PolicyCandidate, source, clientModel string, body []byte, headers http.Header, query url.Values, alt, callbackID string, started time.Time) (hostModelExecutionResponse, RoutingEvent, error) {
	event := RoutingEvent{TraceID: trace, At: nowV4(), Decision: decisionHandled, PolicyName: p.Name, KeyFingerprint: p.KeyFingerprint, KeyHint: p.KeyHint, RuleID: r.ID, RuleName: r.Name, Strategy: r.Strategy, Model: clientModel, Stream: false, ruleSnapshot: cloneRuleV4(r)}
	attempted := map[string]bool{}
	currentPriority := math.MaxInt
	nextAction := failNext
	var lastErr error
	var terminalSkips []candidateSkipV4
	preDispatchFailures := 0
	policyStopped := false
	max := r.Failover.MaxAttempts
	if max <= 0 { max = len(ranked) + 1 }
	for len(event.Attempts) < max {
		c, probe, healthSkips := nextHealthyCandidateWithDetailsV4(p, r, ranked, attempted, nextAction, currentPriority)
		nextAction = failNext
		if c == nil { terminalSkips = healthSkips; break }
		event.healthSkips = append(event.healthSkips, skipReasonStringsV4(healthSkips))
		attempted[c.ID] = true
		currentPriority = c.Priority
		resp, ar, err := executeCandidateV4(c, source, clientModel, body, headers, query, alt, callbackID, false)
		event.Attempts = append(event.Attempts, ar)
		if ar.preDispatchUnavailable { preDispatchFailures++ }
		if err == nil && resp.StatusCode >= 200 && resp.StatusCode < 400 {
			recordCandidateSuccessV4(p, r, c, probe)
			event.Final, event.Provider, event.AuthIndex = c.Name, c.Provider, c.AuthIndex
			event.Status, event.Success = resp.StatusCode, true
			event.DurationMs = time.Since(started).Milliseconds()
			return resp, event, nil
		}
		if err != nil { lastErr = err } else { lastErr = fmt.Errorf("upstream status %d", resp.StatusCode) }
		recordCandidateExecutionFailureV8(p, r, c, ar.Status, err, resp.Headers, probe)
		action := failureActionV4(r.Failover, ar.Status, err)
		if action == failCPADefault { return executeCPADefaultV4(event, source, clientModel, body, headers, query, alt, callbackID, started) }
		if action == failStop { policyStopped = true; break }
		nextAction = action
	}
	event.TerminalSkipReasons = terminalSkipReasonsV4(p, r, terminalSkips)
	if r.Failover.Exhausted == failCPADefault { return executeCPADefaultV4(event, source, clientModel, body, headers, query, alt, callbackID, started) }
	if lastErr == nil || (!policyStopped && preDispatchFailures > 0 && preDispatchFailures == len(event.Attempts)) {
		lastErr = noCandidateErrorV4(&event, ranked, terminalSkips, preDispatchFailures, lastErr)
	}
	event.Success = false
	event.DurationMs = time.Since(started).Milliseconds()
	event.Reason = "candidates_exhausted"
	event.Error = lastErr.Error()
	return hostModelExecutionResponse{}, event, lastErr
}

func nextCandidateV4(ranked []*PolicyCandidate, attempted map[string]bool, action string, currentPriority int) *PolicyCandidate {
	if action == failNextPriority {
		for _, c := range ranked { if !attempted[c.ID] && c.Priority < currentPriority { return c } }
		return nil
	}
	if action == failSamePriorityFirst {
		for _, c := range ranked { if !attempted[c.ID] && c.Priority == currentPriority { return c } }
		for _, c := range ranked { if !attempted[c.ID] && c.Priority < currentPriority { return c } }
		return nil
	}
	for _, c := range ranked { if !attempted[c.ID] { return c } }
	return nil
}

func moveCandidateFirstV4(xs []*PolicyCandidate, id string) []*PolicyCandidate {
	out := make([]*PolicyCandidate, 0, len(xs))
	for _, c := range xs { if c.ID == id { out = append(out, c); break } }
	for _, c := range xs { if c.ID != id { out = append(out, c) } }
	return out
}

func executeCandidateV4(c *PolicyCandidate, source, clientModel string, body []byte, headers http.Header, query url.Values, alt, callbackID string, stream bool) (hostModelExecutionResponse, attemptResult, error) {
	model, _ := candidateScopedModelV10(c, clientModel)
	started := time.Now()
	h := cloneHeader(headers)
	h.Del(ticketHeader)
	ticket := ""
	authID, err := liveIDForCandidateV10(c)
	if err != nil {
		err = fmt.Errorf("%w: exact auth pin: %w", errKCRAuthResolution, err)
	} else if authID == "" {
		err = errSchedulerTicketIssue
	} else {
		// Bind the scheduler ownership ticket to the exact same live Auth.ID that
		// is passed to CPA's request-scoped host execution pin. This preserves the
		// existing fail-closed ownership check while avoiding a second identity
		// resolution that could drift across a concurrent credential reload.
		ticket = issueExecutionTicketV8(directLiveIdentityPrefixV10+authID, c.Provider)
		if ticket == "" { err = errSchedulerTicketIssue } else { h.Set(ticketHeader, ticket) }
	}
	method := methodHostModelExecute
	if stream { method = methodHostModelExecuteStream }
	var raw json.RawMessage
	if err == nil {
		raw, err = callHost(method, map[string]any{"entry_protocol": source, "exit_protocol": source, "model": model, "stream": stream, "body": rewriteBodyModel(body, model), "headers": h, "query": query, "alt": alt, "host_callback_id": callbackID, "forced_provider": c.Provider, "auth_id": authID})
	}
	claimed := finishExecutionTicket(ticket)
	ar := attemptResult{Candidate: c.Name, Provider: c.Provider, AuthIndex: c.AuthIndex, Model: model, Duration: time.Since(started)}
	ar.DurationMs = ar.Duration.Milliseconds()
	ar.preDispatchUnavailable = ticket != "" && !claimed && isNativeExactPinSelectionError(err)
	if ticket != "" && !claimed && !isNativeExactPinSelectionError(err) {
		if stream && len(raw) > 0 {
			var leaked hostModelStreamResponse
			if json.Unmarshal(raw, &leaked) == nil && leaked.StreamID != "" { _ = closeHostStream(leaked.StreamID) }
		}
		err = errSchedulerTicketUnclaimed
	}
	if err != nil {
		ar.Error, ar.Status = err.Error(), statusFromError(err)
		return hostModelExecutionResponse{}, ar, err
	}
	if stream { return hostModelExecutionResponse{Body: raw}, ar, nil }
	var resp hostModelExecutionResponse
	if e := json.Unmarshal(raw, &resp); e != nil { ar.Error = e.Error(); return resp, ar, e }
	ar.Status = resp.StatusCode
	return resp, ar, nil
}

func executeCPADefaultV4(event RoutingEvent, source, clientModel string, body []byte, headers http.Header, query url.Values, alt, callbackID string, started time.Time) (hostModelExecutionResponse, RoutingEvent, error) {
	h := cloneHeader(headers); h.Del(ticketHeader)
	t := time.Now()
	raw, err := callHost(methodHostModelExecute, map[string]any{"entry_protocol": source, "exit_protocol": source, "model": clientModel, "stream": false, "body": rewriteBodyModel(body, clientModel), "headers": h, "query": query, "alt": alt, "host_callback_id": callbackID})
	ar := attemptResult{Candidate: "CPA Default", Model: clientModel, Duration: time.Since(t)}
	ar.DurationMs = ar.Duration.Milliseconds()
	event.Decision, event.Reason = decisionFallbackToCPA, "policy_fallback_to_cpa"
	event.Attempts = append(event.Attempts, ar)
	event.DurationMs = time.Since(started).Milliseconds()
	if err != nil {
		ar.Error, ar.Status = err.Error(), statusFromError(err)
		event.Attempts[len(event.Attempts)-1] = ar
		event.Success, event.Error = false, err.Error()
		return hostModelExecutionResponse{}, event, err
	}
	var resp hostModelExecutionResponse
	if e := json.Unmarshal(raw, &resp); e != nil { event.Success, event.Error = false, e.Error(); return resp, event, e }
	event.Attempts[len(event.Attempts)-1].Status = resp.StatusCode
	event.Status, event.Final = resp.StatusCode, "CPA Default"
	event.Success = resp.StatusCode >= 200 && resp.StatusCode < 400
	return resp, event, nil
}

func failureActionV4(f FailoverPolicy, status int, err error) string {
	if err == errSchedulerTicketUnclaimed || err == errSchedulerTicketIssue { return failStop }
	f = normalizeFailover(f)
	if status == 0 && err != nil { return f.Network }
	switch status {
	case 401, 403: return f.Unauthorized
	case 408: return f.Timeout
	case 409: return f.Conflict
	case 429: return f.RateLimit
	}
	if status >= 500 && status <= 599 { return f.ServerError }
	return f.Other
}
