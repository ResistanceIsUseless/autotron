package parsers

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/resistanceisuseless/autotron/graph"
)

// secretScannerParser handles secret scanning tools: trufflehog, gitleaks, jsluice.
//
// Formats handled:
//   - trufflehog JSON (--json): one JSON object per line with DetectorName, Raw, Source
//   - gitleaks JSON (--report-format json): array of objects with rule, match, file
//   - jsluice secrets: one JSON object per line with kind, data, filename, severity
//
// Emits: Finding nodes rooted on the trigger URL/JSFile. All raw secret
// values are redacted to first-4 + "****" before persistence — the full
// secret stays in the audit log (operator-local) but never enters Neo4j,
// which gets queried by Discord and copied into reports.
type secretScannerParser struct{}

func init() {
	Register(&secretScannerParser{})
}

func (p *secretScannerParser) Name() string { return "secret_scanner" }

// trufflehogResult represents a single trufflehog JSON line.
type trufflehogResult struct {
	DetectorName string `json:"DetectorName"`
	DecoderName  string `json:"DecoderName"`
	Verified     bool   `json:"Verified"`
	Raw          string `json:"Raw"`
	RawV2        string `json:"RawV2"`
	SourceID     int    `json:"SourceID"`
	SourceName   string `json:"SourceName"`
	SourceType   int    `json:"SourceType"`
	// Extra metadata (varies by detector).
	ExtraData map[string]any `json:"ExtraData"`
}

// gitleaksResult represents a single gitleaks finding.
type gitleaksResult struct {
	RuleID      string `json:"RuleID"`
	Description string `json:"Description"`
	Match       string `json:"Match"`
	Secret      string `json:"Secret"`
	File        string `json:"File"`
	StartLine   int    `json:"StartLine"`
	EndLine     int    `json:"EndLine"`
	Commit      string `json:"Commit"`
	Author      string `json:"Author"`
	Email       string `json:"Email"`
	Date        string `json:"Date"`
	Fingerprint string `json:"Fingerprint"`
}

// jsluiceResult represents a single jsluice `secrets` JSONL line.
//
// jsluice's output schema (as of v0.x): kind names the secret type
// ("AWSAccessKey", "githubKey", "stripeKey", etc.), data carries the
// matched values (key, secret), filename is the source URL or path,
// severity is the tool's own assignment (low/medium/high). We extract
// a redacted preview (first-4 + "****") from data.key — never persist
// the raw value.
type jsluiceResult struct {
	Kind     string         `json:"kind"`
	Data     map[string]any `json:"data"`
	Filename string         `json:"filename"`
	Severity string         `json:"severity"`
	// Note: jsluice also emits a `context` field with surrounding JS
	// — potentially huge and may itself contain secrets. We
	// deliberately don't propagate it to the graph.
}

func (p *secretScannerParser) Parse(ctx context.Context, trigger graph.Node, stdout io.Reader, stderr io.Reader) (Result, error) {
	var result Result
	now := time.Now().UTC()

	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 0, 1024*1024), 1024*1024)

	var lines []string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			lines = append(lines, line)
		}
	}
	if err := scanner.Err(); err != nil {
		return result, err
	}

	if len(lines) == 0 {
		return result, nil
	}

	// Detect format: trufflehog emits JSONL (one object per line with DetectorName),
	// gitleaks emits a JSON array.
	fullOutput := strings.Join(lines, "\n")

	// Try gitleaks array format first.
	if strings.HasPrefix(strings.TrimSpace(fullOutput), "[") {
		p.parseGitleaks(fullOutput, trigger, &result, now)
		return result, nil
	}

	// Try trufflehog JSONL / jsluice JSONL. Both emit one JSON
	// object per line; we dispatch per-line based on which schema
	// fields are present.
	for i, line := range lines {
		if !strings.HasPrefix(line, "{") {
			continue
		}

		// jsluice has a `kind` field; trufflehog has `DetectorName`.
		// Try jsluice first — `kind` is shorter and present on every
		// jsluice line, while trufflehog's `DetectorName` collisions
		// with arbitrary user JSON are also unlikely. We unmarshal
		// into both structs (cheap) and pick whichever populated.
		var jsRec jsluiceResult
		if err := json.Unmarshal([]byte(line), &jsRec); err == nil && jsRec.Kind != "" {
			f := jsluiceToFinding(jsRec, trigger, now, i)
			if f.ID != "" {
				result.Findings = append(result.Findings, f)
			}
			continue
		}

		var rec trufflehogResult
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}
		if rec.DetectorName == "" {
			continue
		}

		severity := "high"
		confidence := "tentative"
		if rec.Verified {
			severity = "critical"
			confidence = "confirmed"
		}

		evidence := map[string]any{
			"detector":    rec.DetectorName,
			"source_name": rec.SourceName,
		}
		if rec.DecoderName != "" {
			evidence["decoder"] = rec.DecoderName
		}
		if rec.ExtraData != nil {
			evidence["extra"] = rec.ExtraData
		}
		// Redact raw value — store truncated indicator only.
		if rec.Raw != "" {
			evidence["raw_length"] = len(rec.Raw)
			if len(rec.Raw) > 8 {
				evidence["raw_prefix"] = rec.Raw[:4] + "****"
			}
		}

		findingID := fmt.Sprintf("trufflehog-%s-%s-%d", rec.DetectorName, hashKey(trigger.PrimaryKey), i)
		result.Findings = append(result.Findings, graph.Finding{
			ID:         findingID,
			Type:       fmt.Sprintf("secret-%s", strings.ToLower(rec.DetectorName)),
			Title:      fmt.Sprintf("Secret detected: %s", rec.DetectorName),
			Severity:   severity,
			Confidence: confidence,
			Tool:       "trufflehog",
			Evidence:   evidence,
			FirstSeen:  now,
			LastSeen:   now,
		})
	}

	return result, nil
}

func (p *secretScannerParser) parseGitleaks(data string, trigger graph.Node, result *Result, now time.Time) {
	var findings []gitleaksResult
	if err := json.Unmarshal([]byte(data), &findings); err != nil {
		return
	}

	for i, f := range findings {
		if f.RuleID == "" {
			continue
		}

		evidence := map[string]any{
			"rule_id": f.RuleID,
			"file":    f.File,
			"line":    f.StartLine,
		}
		if f.Commit != "" {
			evidence["commit"] = f.Commit
		}
		if f.Fingerprint != "" {
			evidence["fingerprint"] = f.Fingerprint
		}
		// Redact the actual secret.
		if f.Secret != "" {
			evidence["secret_length"] = len(f.Secret)
			if len(f.Secret) > 8 {
				evidence["secret_prefix"] = f.Secret[:4] + "****"
			}
		}

		findingID := fmt.Sprintf("gitleaks-%s-%s-%d", f.RuleID, hashKey(trigger.PrimaryKey), i)
		result.Findings = append(result.Findings, graph.Finding{
			ID:         findingID,
			Type:       fmt.Sprintf("secret-%s", strings.ToLower(f.RuleID)),
			Title:      fmt.Sprintf("Secret detected: %s", f.Description),
			Severity:   "high",
			Confidence: "firm",
			Tool:       "gitleaks",
			Evidence:   evidence,
			FirstSeen:  now,
			LastSeen:   now,
		})
	}
}

// hashKey returns a short hash of a string for use in finding IDs.
// Uses a simple FNV-like approach for deterministic, short IDs.
func hashKey(s string) string {
	h := uint32(2166136261) // FNV-1a offset basis
	for i := 0; i < len(s); i++ {
		h ^= uint32(s[i])
		h *= 16777619 // FNV-1a prime
	}
	return fmt.Sprintf("%08x", h)
}

// jsluiceToFinding converts a single jsluice `secrets` record into a
// graph.Finding with the raw secret redacted. Returns a zero-value
// Finding (empty ID) when the record has no usable secret material —
// callers should skip those.
func jsluiceToFinding(rec jsluiceResult, trigger graph.Node, now time.Time, idx int) graph.Finding {
	if rec.Kind == "" {
		return graph.Finding{}
	}

	severity := strings.ToLower(strings.TrimSpace(rec.Severity))
	if severity == "" {
		// jsluice doesn't always populate severity. Default to "high"
		// for AWS/GCP/Azure access keys (high-impact when verified),
		// "medium" otherwise. Not perfect but better than dropping
		// the finding for missing severity.
		switch strings.ToLower(rec.Kind) {
		case "awsaccesskey", "gcpserviceaccount", "azurestorageaccount":
			severity = "high"
		default:
			severity = "medium"
		}
	}

	evidence := map[string]any{
		"kind": rec.Kind,
	}
	if rec.Filename != "" {
		evidence["filename"] = rec.Filename
	}

	// Redact the secret value: extract it from rec.Data without
	// persisting the raw bytes. Common jsluice keys: "key" (most
	// types), "secret" (AWS), "token" (slack/github), "value"
	// (generic). We probe in priority order and emit only a 4-char
	// prefix + asterisk indicator.
	var rawValue string
	for _, k := range []string{"key", "token", "secret", "value", "match"} {
		if v, ok := rec.Data[k]; ok {
			if s, ok := v.(string); ok && s != "" {
				rawValue = s
				break
			}
		}
	}
	if rawValue != "" {
		evidence["raw_length"] = len(rawValue)
		if len(rawValue) > 8 {
			evidence["raw_prefix"] = rawValue[:4] + "****"
		} else {
			evidence["raw_prefix"] = "****"
		}
	}

	// Dedup ID: stable across re-runs for the same (kind, filename,
	// secret-prefix) tuple. Including the prefix prevents collisions
	// when one JS file leaks two keys of the same kind.
	prefixForID := ""
	if len(rawValue) >= 4 {
		prefixForID = rawValue[:4]
	}
	dedupKey := rec.Kind + "|" + rec.Filename + "|" + prefixForID
	findingID := fmt.Sprintf("jsluice-%s-%s", strings.ToLower(rec.Kind), hashKey(dedupKey))

	return graph.Finding{
		ID:         findingID,
		Type:       fmt.Sprintf("secret-%s", strings.ToLower(rec.Kind)),
		Title:      fmt.Sprintf("Secret detected in JS: %s", rec.Kind),
		Severity:   severity,
		Confidence: "tentative", // jsluice doesn't verify against the issuer
		Tool:       "jsluice",
		Evidence:   evidence,
		FirstSeen:  now,
		LastSeen:   now,
	}
}
