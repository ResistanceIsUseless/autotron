package parsers

import "testing"

func TestTechnologyID_NormalizesCaseAndWhitespace(t *testing.T) {
	got := technologyID("  Nginx  ", "  1.25.4 ")
	want := "nginx|1.25.4"
	if got != want {
		t.Fatalf("technologyID mismatch: got %q want %q", got, want)
	}
}

func TestEndpointID_DefaultsMethod(t *testing.T) {
	got := endpointID("https://example.com", "", "/api")
	want := "https://example.com|GET|/api"
	if got != want {
		t.Fatalf("endpointID mismatch: got %q want %q", got, want)
	}
}

func TestFormID_Stable(t *testing.T) {
	got := formID("https://example.com", "/submit")
	want := "https://example.com|/submit"
	if got != want {
		t.Fatalf("formID mismatch: got %q want %q", got, want)
	}
}

func TestJSFileID_DefaultUnknownHash(t *testing.T) {
	got := jsFileID("https://example.com/app.js", "")
	want := "https://example.com/app.js|unknown"
	if got != want {
		t.Fatalf("jsFileID mismatch: got %q want %q", got, want)
	}
}

func TestCompositeIDsEscapeDelimiters(t *testing.T) {
	tests := []struct {
		name  string
		left  string
		right string
	}{
		{
			name:  "technology",
			left:  technologyID("vendor|product", "1"),
			right: technologyID("vendor", "product|1"),
		},
		{
			name:  "endpoint",
			left:  endpointID("https://example.com|api", "GET", "/v1"),
			right: endpointID("https://example.com", "GET", "api|/v1"),
		},
		{
			name:  "form",
			left:  formID("https://example.com|app", "/submit"),
			right: formID("https://example.com", "app|/submit"),
		},
		{
			name:  "jsfile",
			left:  jsFileID("https://example.com|app.js", "sha"),
			right: jsFileID("https://example.com", "app.js|sha"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.left == tt.right {
				t.Fatalf("distinct natural keys collided: %q", tt.left)
			}
		})
	}
}

func TestJSFileIDFromURLMatchesUnknownHashKey(t *testing.T) {
	url := "https://example.com/app.js"
	if got, want := jsFileIDFromURL(url), jsFileID(url, ""); got != want {
		t.Fatalf("JSFile key mismatch: got %q want %q", got, want)
	}
}
