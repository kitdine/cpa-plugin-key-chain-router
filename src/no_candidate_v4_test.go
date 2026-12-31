package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNoCandidateExhaustionRecordsEveryTerminalSkip(t *testing.T) {
	resetIssue13Health(t)
	p, r, ranked := issue13Fixture()
	p.ClientAffinity = clientAffinityOff
	for _, c := range ranked {
		recordCandidateFailureV4(p, r, c, 503, nil, nil)
	}
	_, ev, err := runNonStreamPolicyV4("zero", p, r, ranked, "openai", "model", nil, nil, nil, "", "", time.Now())
	if ev.Status != http.StatusServiceUnavailable || ev.Success || len(ev.Attempts) != 0 || len(ev.TerminalSkipReasons) != 2 {
		t.Fatalf("unexpected zero-attempt result: %+v err=%v", ev, err)
	}
	for i, name := range []string{"A", "B"} {
		if !strings.Contains(ev.TerminalSkipReasons[i], "候选 "+name) || !strings.Contains(ev.TerminalSkipReasons[i], "OPEN") {
			t.Fatalf("skip %d = %q", i, ev.TerminalSkipReasons[i])
		}
	}
	var env envelope
	if e := json.Unmarshal(executorErrorEnvelopeV4(err), &env); e != nil {
		t.Fatal(e)
	}
	if env.OK || env.Error == nil || env.Error.Code != "request_scoped" || env.Error.HTTPStatus != 503 || env.Error.RetryAfterSeconds <= 0 || env.Error.RetryAfterSeconds > 30 {
		t.Fatalf("invalid structured 503: %+v", env.Error)
	}
	enrichRoutingSelectionReasonsV6(&ev)
	if len(ev.SelectionReasons) != 0 {
		t.Fatal("skips must not manufacture attempts")
	}
	if !strings.Contains(eventSearchTextV6(ev), "OPEN") {
		t.Fatal("terminal skips not searchable")
	}
	cfg := defaultObservability()
	sink, e := newSQLiteSinkV4(filepath.Join(t.TempDir(), "events.db"), cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer sink.close()
	if e = sink.insert(ev); e != nil {
		t.Fatal(e)
	}
	out, e := querySQLiteEventsV62(sink.db, url.Values{"q": {"OPEN"}, "status": {"5xx"}}, cfg)
	if e != nil {
		t.Fatal(e)
	}
	stored := out["events"].([]RoutingEvent)
	if len(stored) != 1 || len(stored[0].TerminalSkipReasons) != 2 || len(stored[0].Attempts) != 0 || stored[0].Status != 503 {
		t.Fatalf("terminal reasons/status lost across persistence: %+v", stored)
	}
}

func TestNoCandidateUnknownProbeDurationOmitsRetryAfter(t *testing.T) {
	resetIssue13Health(t)
	p, r, ranked := issue13Fixture()
	p.ClientAffinity = clientAffinityOff
	for _, c := range ranked {
		recordCandidateFailureV4(p, r, c, 503, nil, nil)
	}
	key := candidateHealthKeyV4(p, r, ranked[0])
	v4Runtime.Lock()
	v4Runtime.health[key].NextProbeAt = time.Now().Add(-time.Second)
	v4Runtime.Unlock()
	if _, probe := nextHealthyCandidateV4(p, r, ranked, map[string]bool{}, failNext, 1000); !probe {
		t.Fatal("expected probe lease")
	}
	_, ev, err := runNonStreamPolicyV4("probe", p, r, ranked, "openai", "model", nil, nil, nil, "", "", time.Now())
	var failure *noCandidateFailureV4
	if !errors.As(err, &failure) || failure.detail.RetryAfterSeconds != 0 || len(ev.Attempts) != 0 || len(ev.TerminalSkipReasons) != 2 || !strings.Contains(ev.TerminalSkipReasons[0], "恢复探测正在执行") {
		t.Fatalf("unexpected probe result: %+v %v", ev, err)
	}
}

func TestOnlyProvenPreDispatchFailuresGetStructuredExhaustion(t *testing.T) {
	ev := RoutingEvent{Attempts: []attemptResult{{Status: 503}, {Status: 503}}}
	err := noCandidateErrorV4(&ev, nil, nil, 1, errors.New("ambiguous"))
	var failure *noCandidateFailureV4
	if errors.As(err, &failure) || ev.Status != 0 {
		t.Fatal("ambiguous execution relabeled as pre-dispatch")
	}
	err = noCandidateErrorV4(&ev, nil, nil, 2, errors.New("host selection error"))
	if !errors.As(err, &failure) || ev.Status != 503 || failure.detail.RetryAfterSeconds != 0 || failure.detail.Message != "host selection error" {
		t.Fatal("proven pre-dispatch failures did not return 503")
	}
}

func TestTerminalSkipReasonsConfigurationAndSearch(t *testing.T) {
	p := &Policy{ClientAffinity: clientAffinityStrict, ClientType: "claude"}
	r := &PolicyRule{Candidates: []*PolicyCandidate{
		{ID: "OFF", Name: "OFF", Enabled: false},
		{ID: "WRONG", Name: "WRONG", Enabled: true, ResourceKind: "API", Provider: "codex"},
	}}
	got := terminalSkipReasonsV4(p, r, nil)
	if len(got) != 2 || !strings.Contains(got[0], "停用") || !strings.Contains(got[1], "Client Affinity") {
		t.Fatalf("got %v", got)
	}
}

func TestExactModelRegistrationAndDiagnosticReasons(t *testing.T) {
	entries := []hostAuthModelsEntryV4{
		{ID: "codex-id", Provider: "codex", Models: []string{"gpt-6-luna"}},
		{ID: "claude-id", Provider: "claude", Models: []string{"claude-sonnet-5-5"}},
		{ID: "other-id", Provider: "claude", Models: []string{"claude-haiku-5-5"}},
	}
	for _, c := range []struct {
		provider, id, model string
		known, reg          bool
	}{
		{"codex", "codex-id", "gpt-6-luna", true, true},
		{"claude", "claude-id", "claude-haiku-5-5", true, false},
		{"claude", "missing", "claude-haiku-5-5", false, false},
		{"codex", "codex-id", "gpt-6-luna(high)", false, false},
		{"codex", "claude-id", "claude-sonnet-5-5", false, false},
	} {
		known, reg := diagnosticModelRegistrationV4(entries, c.provider, c.id, c.model)
		if known != c.known || reg != c.reg {
			t.Fatalf("%+v = %v,%v", c, known, reg)
		}
	}
	if got := candidateDiagnosticReasonsV4(cpaCredentialDiagnosticV10{RuntimeKnown: true, Disabled: true}, false, true, true); len(got) != 1 || !strings.Contains(got[0], "禁用") {
		t.Fatalf("disabled: %v", got)
	}
	if got := candidateDiagnosticReasonsV4(cpaCredentialDiagnosticV10{RuntimeKnown: true}, false, true, false); len(got) != 1 || !strings.Contains(got[0], "未在") {
		t.Fatalf("model missing: %v", got)
	}
	if got := candidateDiagnosticReasonsV4(cpaCredentialDiagnosticV10{}, false, false, false); len(got) != 0 {
		t.Fatalf("unknown must not become definitely unavailable: %v", got)
	}
}

func TestDiagnosticPreviewDoesNotAdvanceWeightedOrRoundRobinState(t *testing.T) {
	for _, strategy := range []string{strategyRoundRobin, strategyWeightedRR, strategyPriorityWeighted} {
		t.Run(strategy, func(t *testing.T) {
			p := &Policy{KeyFingerprint: "diagnose-preview-" + strategy, ClientAffinity: clientAffinityOff}
			r := &PolicyRule{ID: "preview", Strategy: strategy, Candidates: []*PolicyCandidate{
				{ID: "A", Enabled: true, Priority: 130, Weight: 1},
				{ID: "B", Enabled: true, Priority: 130, Weight: 1},
			}}
			first := rankCandidatesWithPreviewV4(p, r, nil, nil, true)[0].ID
			if second := rankCandidatesWithPreviewV4(p, r, nil, nil, true)[0].ID; second != first {
				t.Fatalf("preview advanced %s: %s to %s", strategy, first, second)
			}
			if actual := rankCandidatesV4(p, r, nil, nil)[0].ID; actual != first {
				t.Fatalf("preview changed actual first selection: %s to %s", first, actual)
			}
			if next := rankCandidatesV4(p, r, nil, nil)[0].ID; next == first {
				t.Fatal("actual selection stopped advancing")
			}
		})
	}
}
