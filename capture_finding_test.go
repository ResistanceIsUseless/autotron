package autotron

import (
	"strings"
	"sync"
	"testing"
)

// captureLogger collects Warn calls so tests can assert that
// malformed specs / bad regexes are surfaced rather than silently
// dropped. Matches the tiny interface planCaptureFindings expects.
type captureLogger struct {
	mu   sync.Mutex
	msgs []string
}

func (c *captureLogger) Warn(msg string, args ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.msgs = append(c.msgs, msg)
}

func (c *captureLogger) contains(sub string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, m := range c.msgs {
		if strings.Contains(m, sub) {
			return true
		}
	}
	return false
}

func TestCaptureFindingIDDeterministic(t *testing.T) {
	a := captureFindingID("Example.COM ", "step1", "sig_alg", "sha1")
	b := captureFindingID("example.com", "step1", "sig_alg", "sha1")
	if a != b {
		t.Fatalf("expected target case/whitespace normalized: %q vs %q", a, b)
	}
	if !strings.HasPrefix(a, "capfind-") {
		t.Fatalf("expected capfind- prefix, got %q", a)
	}
	if len(a) != len("capfind-")+16 {
		t.Fatalf("expected 16 hex chars after prefix, got %q (len=%d)", a, len(a))
	}

	c := captureFindingID("example.com", "step1", "sig_alg", "sha256")
	if a == c {
		t.Fatal("different value should produce different ID")
	}
	d := captureFindingID("example.com", "step2", "sig_alg", "sha1")
	if a == d {
		t.Fatal("different stepID should produce different ID")
	}
}

func TestRenderCaptureFindingTitle(t *testing.T) {
	cases := []struct {
		name     string
		tmpl     string
		want     string
		wantSub  string
		ftype    string
		capture  string
		value    string
		target   string
	}{
		{
			name:    "empty template falls back to type+value",
			tmpl:    "",
			ftype:   "saml-weak-signing",
			value:   "sha1",
			want:    "saml-weak-signing: sha1",
		},
		{
			name:    "full template expansion",
			tmpl:    "{{.Capture}}={{.Value}} on {{.Target}}",
			capture: "sig_alg",
			value:   "sha1",
			target:  "idp.example.com",
			want:    "sig_alg=sha1 on idp.example.com",
		},
		{
			name:  "bad template falls back",
			tmpl:  "{{.NotAField",
			ftype: "x",
			value: "v",
			want:  "x: v",
		},
		{
			name:  "template that produces empty string falls back",
			tmpl:  "{{.Missing}}",
			ftype: "x",
			value: "v",
			want:  "x: v",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := renderCaptureFindingTitle(tc.tmpl, tc.capture, tc.value, tc.target, tc.ftype)
			if tc.want != "" && got != tc.want {
				t.Fatalf("got %q want %q", got, tc.want)
			}
			if tc.wantSub != "" && !strings.Contains(got, tc.wantSub) {
				t.Fatalf("got %q want substring %q", got, tc.wantSub)
			}
		})
	}
}

func TestPlanCaptureFindings_BasicEmission(t *testing.T) {
	step := Step{
		ID:   "saml-meta",
		Tool: "http",
		CaptureFindings: map[string]CaptureFinding{
			"sig_alg": {
				Type:        "saml-weak-signing",
				Severity:    "high",
				Title:       "Weak SAML signature algorithm: {{.Value}}",
				WhenMatches: "sha1|md5",
				CWE:         []string{"CWE-327"},
			},
			"idp_version": {
				Type:     "saml-idp-version-disclosure",
				Severity: "info",
			},
		},
	}
	captured := map[string]string{
		"sig_alg":     "sha1",
		"idp_version": "Shibboleth IdP 4.2.1",
	}

	decisions := planCaptureFindings(step, captured, "idp.example.com", "scan-123", nil)

	if len(decisions) != 2 {
		t.Fatalf("expected 2 decisions, got %d", len(decisions))
	}

	// Sorted by capture name -> idp_version comes before sig_alg.
	if decisions[0].Capture != "idp_version" || decisions[1].Capture != "sig_alg" {
		t.Fatalf("expected sorted order, got %s, %s", decisions[0].Capture, decisions[1].Capture)
	}

	sig := decisions[1].Finding
	if sig.Type != "saml-weak-signing" {
		t.Errorf("type: %q", sig.Type)
	}
	if sig.Severity != "high" {
		t.Errorf("severity: %q", sig.Severity)
	}
	if sig.Confidence != "tentative" {
		t.Errorf("default confidence should be tentative, got %q", sig.Confidence)
	}
	if sig.Tool != "http" {
		t.Errorf("tool: %q", sig.Tool)
	}
	if len(sig.CWE) != 1 || sig.CWE[0] != "CWE-327" {
		t.Errorf("cwe: %v", sig.CWE)
	}
	if sig.Title != "Weak SAML signature algorithm: sha1" {
		t.Errorf("title: %q", sig.Title)
	}
	if sig.Evidence["capture"] != "sig_alg" || sig.Evidence["value"] != "sha1" {
		t.Errorf("evidence: %+v", sig.Evidence)
	}
	if sig.Evidence["chain"] != "scan-123" {
		t.Errorf("evidence.chain: %v", sig.Evidence["chain"])
	}
	if sig.Evidence["source"] != "capture_findings" {
		t.Errorf("evidence.source: %v", sig.Evidence["source"])
	}
	if !strings.HasPrefix(sig.ID, "capfind-") {
		t.Errorf("id: %q", sig.ID)
	}
	if sig.FirstSeen.IsZero() || sig.LastSeen.IsZero() {
		t.Error("timestamps not set")
	}
}

func TestPlanCaptureFindings_WhenMatchesFilter(t *testing.T) {
	step := Step{
		ID: "saml-meta",
		CaptureFindings: map[string]CaptureFinding{
			"sig_alg": {
				Type:        "saml-weak-signing",
				Severity:    "high",
				WhenMatches: "sha1|md5",
			},
		},
	}
	// Strong algo should NOT emit.
	captured := map[string]string{"sig_alg": "sha256"}
	if got := planCaptureFindings(step, captured, "t", "s", nil); len(got) != 0 {
		t.Fatalf("expected 0 decisions for sha256, got %d", len(got))
	}
	// Weak algo SHOULD emit.
	captured = map[string]string{"sig_alg": "sha1"}
	if got := planCaptureFindings(step, captured, "t", "s", nil); len(got) != 1 {
		t.Fatalf("expected 1 decision for sha1, got %d", len(got))
	}
}

func TestPlanCaptureFindings_SkipsEmptyCaptureSilently(t *testing.T) {
	step := Step{
		ID: "x",
		CaptureFindings: map[string]CaptureFinding{
			"never_fired": {Type: "t", Severity: "low"},
		},
	}
	log := &captureLogger{}
	got := planCaptureFindings(step, map[string]string{}, "tgt", "s", log)
	if len(got) != 0 {
		t.Fatalf("expected 0 decisions, got %d", len(got))
	}
	if len(log.msgs) != 0 {
		t.Fatalf("expected no warnings for unfired capture, got: %v", log.msgs)
	}
}

func TestPlanCaptureFindings_RejectsIncompleteSpec(t *testing.T) {
	step := Step{
		ID: "x",
		CaptureFindings: map[string]CaptureFinding{
			"no_type":     {Severity: "high"},
			"no_severity": {Type: "t"},
			"ok":          {Type: "t", Severity: "low"},
		},
	}
	captured := map[string]string{"no_type": "v1", "no_severity": "v2", "ok": "v3"}
	log := &captureLogger{}
	got := planCaptureFindings(step, captured, "tgt", "s", log)
	if len(got) != 1 || got[0].Capture != "ok" {
		t.Fatalf("expected only 'ok' to survive, got %+v", got)
	}
	if !log.contains("incomplete spec") {
		t.Fatalf("expected warning about incomplete spec, got: %v", log.msgs)
	}
}

func TestPlanCaptureFindings_BadWhenMatchesRegex(t *testing.T) {
	step := Step{
		ID: "x",
		CaptureFindings: map[string]CaptureFinding{
			"k": {Type: "t", Severity: "low", WhenMatches: "[unclosed"},
		},
	}
	captured := map[string]string{"k": "anything"}
	log := &captureLogger{}
	got := planCaptureFindings(step, captured, "tgt", "s", log)
	if len(got) != 0 {
		t.Fatalf("expected 0 decisions, got %d", len(got))
	}
	if !log.contains("bad when_matches") {
		t.Fatalf("expected warning about bad regex, got: %v", log.msgs)
	}
}

func TestPlanCaptureFindings_RespectsExplicitConfidence(t *testing.T) {
	step := Step{
		ID: "x",
		CaptureFindings: map[string]CaptureFinding{
			"k": {Type: "t", Severity: "low", Confidence: "confirmed"},
		},
	}
	captured := map[string]string{"k": "v"}
	got := planCaptureFindings(step, captured, "tgt", "s", nil)
	if len(got) != 1 {
		t.Fatalf("expected 1 decision, got %d", len(got))
	}
	if got[0].Finding.Confidence != "confirmed" {
		t.Fatalf("confidence: %q", got[0].Finding.Confidence)
	}
}

func TestPlanCaptureFindings_NilOrEmptyInputs(t *testing.T) {
	if got := planCaptureFindings(Step{}, nil, "t", "s", nil); got != nil {
		t.Fatalf("expected nil for empty step, got %+v", got)
	}
	step := Step{CaptureFindings: map[string]CaptureFinding{"k": {Type: "t", Severity: "low"}}}
	if got := planCaptureFindings(step, nil, "t", "s", nil); got != nil {
		t.Fatalf("expected nil for nil captured map, got %+v", got)
	}
}

func TestPlanCaptureFindings_DeterministicOrder(t *testing.T) {
	// Run twice with the same input; sorted-by-capture-name output
	// must be identical. Guards against accidentally introducing a
	// map-iteration order dependency.
	step := Step{
		ID: "x",
		CaptureFindings: map[string]CaptureFinding{
			"zeta":    {Type: "t", Severity: "low"},
			"alpha":   {Type: "t", Severity: "low"},
			"mu":      {Type: "t", Severity: "low"},
			"bravo":   {Type: "t", Severity: "low"},
			"charlie": {Type: "t", Severity: "low"},
		},
	}
	captured := map[string]string{
		"zeta": "1", "alpha": "1", "mu": "1", "bravo": "1", "charlie": "1",
	}
	want := []string{"alpha", "bravo", "charlie", "mu", "zeta"}
	for run := 0; run < 5; run++ {
		got := planCaptureFindings(step, captured, "t", "s", nil)
		if len(got) != len(want) {
			t.Fatalf("run %d: len=%d", run, len(got))
		}
		for i, w := range want {
			if got[i].Capture != w {
				t.Fatalf("run %d: pos %d got %s want %s", run, i, got[i].Capture, w)
			}
		}
	}
}
