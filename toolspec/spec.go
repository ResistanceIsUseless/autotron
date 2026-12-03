// Package toolspec is the single source of truth for every external tool the
// system wraps: how to INVOKE it (Binary + BuildArgs + Parser) and how to
// INSTALL it (InstallSpec, pinned version). autotron, fieldkit-mcp, and
// zoidberg all consume this Registry so a tool is defined exactly once.
//
// Design intent (see TOOL_LAYER_UNIFICATION.md + TOOL_INSTALL_CONSOLIDATION.md):
//   - autotron.Runner.RunTool(ctx, name, target, params) builds a one-step chain
//     from the spec — scope, audit, PATH resolution, and parsing come for free.
//   - fieldkit-mcp handlers keep their typed MCP schema + JSON shaping and
//     delegate execution to the spec.
//   - `autotron tools install` / `autotron doctor` read InstallSpec.
//
// NOTE: Parser names below must match the registered parsers in
// autotron/internal/parsers/register. Where a tool's parser isn't obvious the
// value is marked TODO — confirm against the register before wiring persistence.
// Version pins are EXAMPLES — set them to the versions your chains/parsers were
// written against, then bump deliberately (one PR per bump). The test in
// spec_test.go fails if any Go/pip tool is left unpinned.
package toolspec

import "fmt"

// BuildArgsFunc turns a target + typed params into argv for the binary.
// It is the ONE place that knows a tool's flags. Keep it pure (no exec).
type BuildArgsFunc func(target string, params map[string]any) ([]string, error)

// InstallSpec says how to install a tool and at what pinned version.
// Exactly one of GoPackage / PipPackage / SystemPkg is set.
type InstallSpec struct {
	GoPackage  string   // e.g. "github.com/projectdiscovery/subfinder/v2/cmd/subfinder"
	PipPackage string   // e.g. "theHarvester"
	SystemPkg  string   // e.g. "nmap" (apt/brew package name)
	Version    string   // PINNED. Mandatory for Go/pip (enforced by test). "" ok for SystemPkg.
	Private    bool     // tolerate install failure (GOPRIVATE repos like reposentry)
	VersionCmd []string // how `doctor` reads the installed version, e.g. ["-version"]
	VersionRe  string   // regex capturing the version from VersionCmd output
}

// ExtraSpec describes a non-binary asset required by one or more repos.
type ExtraSpec struct {
	Name           string
	GitURL         string
	DestinationEnv string
	DefaultPath    string
	SystemPkg      string
	HomebrewCask   bool
}

// Extras lists shared assets installed alongside the tool binaries.
var Extras = []ExtraSpec{
	{
		Name:           "SecLists",
		GitURL:         "https://github.com/danielmiessler/SecLists.git",
		DestinationEnv: "WORDLIST_DIR",
		DefaultPath:    ".autotron/wordlists/SecLists",
	},
	{
		Name:         "Chromium",
		SystemPkg:    "chromium",
		HomebrewCask: true,
	},
}

// ToolSpec is the canonical definition of one wrapped tool.
type ToolSpec struct {
	Name      string        // logical/objective name: "discover_subdomains"
	Binary    string        // binary on PATH: "subfinder"
	Active    bool          // requires active-scanning scope permission
	Parser    string        // registered parser name; "" disables persistence
	Timeout   int           // default seconds
	MaxBytes  int           // output cap (0 = unlimited)
	StdinArgs bool          // if true, target is piped on stdin, not passed in argv
	BuildArgs BuildArgsFunc // flags builder (excludes the stdin target when StdinArgs)
	Install   InstallSpec
	DependsOn []string // other spec names this tool shells out to (for installers)
}

// Get returns the spec for a logical name.
func Get(name string) (ToolSpec, error) {
	s, ok := Registry[name]
	if !ok {
		return ToolSpec{}, fmt.Errorf("toolspec: unknown tool %q", name)
	}
	return s, nil
}

// Names returns all registered logical names (sorted callers can sort).
func Names() []string {
	out := make([]string, 0, len(Registry))
	for n := range Registry {
		out = append(out, n)
	}
	return out
}

// ---- small helpers for BuildArgs funcs ---------------------------------

func boolParam(p map[string]any, key string) bool {
	b, _ := p[key].(bool)
	return b
}
func strParam(p map[string]any, key string) string {
	s, _ := p[key].(string)
	return s
}
func intParam(p map[string]any, key string, def int) int {
	switch v := p[key].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64: // JSON numbers decode as float64
		return int(v)
	}
	return def
}

// ---- The Registry: every external tool, defined once -------------------

var Registry = map[string]ToolSpec{

	// ===================== ProjectDiscovery suite =====================

	"discover_subdomains": {
		Name: "discover_subdomains", Binary: "subfinder", Active: false,
		Parser: "subscope_json", Timeout: 300, MaxBytes: 50_000,
		BuildArgs: func(target string, p map[string]any) ([]string, error) {
			args := []string{"-d", target, "-silent"}
			if boolParam(p, "recursive") {
				args = append(args, "-recursive")
			}
			if s := strParam(p, "sources"); s != "" {
				args = append(args, "-sources", s)
			}
			if s := strParam(p, "exclude_sources"); s != "" {
				args = append(args, "-exclude-sources", s)
			}
			return args, nil
		},
		Install: InstallSpec{
			GoPackage: "github.com/projectdiscovery/subfinder/v2/cmd/subfinder",
			Version:   "v2.6.6", VersionCmd: []string{"-version"},
			VersionRe: `Current Version: (v[\d.]+)`,
		},
	},

	"enumerate_dns": {
		Name: "enumerate_dns", Binary: "dnsx", Active: false,
		Parser: "dns_resolver", Timeout: 300, MaxBytes: 100_000, StdinArgs: true,
		BuildArgs: func(target string, p map[string]any) ([]string, error) {
			args := []string{"-silent", "-json"}
			// record_types: []string{"a","aaaa","cname",...}
			if rt, ok := p["record_types"].([]string); ok {
				for _, r := range rt {
					args = append(args, "-"+r)
				}
			}
			if boolParam(p, "resp_only") {
				args = append(args, "-resp-only")
			}
			return args, nil
		},
		Install: InstallSpec{
			GoPackage: "github.com/projectdiscovery/dnsx/cmd/dnsx",
			Version:   "v1.2.1", VersionCmd: []string{"-version"},
			VersionRe: `Current Version: (v[\d.]+)`,
		},
	},

	"probe_http": {
		Name: "probe_http", Binary: "httpx", Active: false,
		Parser: "http_probe", Timeout: 300, MaxBytes: 500_000, StdinArgs: true,
		BuildArgs: func(target string, p map[string]any) ([]string, error) {
			// target comes via stdin (StdinArgs). httpx probes the list.
			args := []string{"-silent", "-json", "-tech-detect", "-status-code", "-title"}
			if boolParam(p, "follow_redirects") {
				args = append(args, "-follow-redirects")
			}
			return args, nil
		},
		Install: InstallSpec{
			GoPackage: "github.com/projectdiscovery/httpx/cmd/httpx",
			Version:   "v1.6.9", VersionCmd: []string{"-version"},
			VersionRe: `Current Version: (v[\d.]+)`,
		},
	},

	"resolve_dns_fast": {
		Name: "resolve_dns_fast", Binary: "shuffledns", Active: false,
		Parser: "dns_resolver", Timeout: 300, StdinArgs: true,
		BuildArgs: func(target string, p map[string]any) ([]string, error) {
			args := []string{"-silent", "-mode", "resolve"}
			if r := strParam(p, "resolvers"); r != "" {
				args = append(args, "-r", r)
			}
			return args, nil
		},
		Install: InstallSpec{
			GoPackage: "github.com/projectdiscovery/shuffledns/cmd/shuffledns",
			Version:   "v1.1.0", VersionCmd: []string{"-version"},
			VersionRe: `Current Version: (v[\d.]+)`,
		},
	},

	"permute_subdomains": {
		Name: "permute_subdomains", Binary: "alterx", Active: false,
		Parser: "", Timeout: 120, StdinArgs: true,
		BuildArgs: func(target string, p map[string]any) ([]string, error) {
			return []string{"-silent"}, nil
		},
		Install: InstallSpec{
			GoPackage: "github.com/projectdiscovery/alterx/cmd/alterx",
			Version:   "v0.0.5", VersionCmd: []string{"-version"},
			VersionRe: `Current Version: (v[\d.]+)`,
		},
	},

	"scan_vulnerabilities": {
		Name: "scan_vulnerabilities", Binary: "nuclei", Active: true,
		Parser: "nuclei_jsonl", Timeout: 900, MaxBytes: 2_000_000, StdinArgs: true,
		BuildArgs: func(target string, p map[string]any) ([]string, error) {
			args := []string{"-silent", "-jsonl"}
			if sev := strParam(p, "severity"); sev != "" {
				args = append(args, "-severity", sev)
			}
			if tags := strParam(p, "tags"); tags != "" {
				args = append(args, "-tags", tags)
			}
			if rl := intParam(p, "rate_limit", 0); rl > 0 {
				args = append(args, "-rate-limit", fmt.Sprint(rl))
			}
			return args, nil
		},
		Install: InstallSpec{
			GoPackage: "github.com/projectdiscovery/nuclei/v3/cmd/nuclei",
			Version:   "v3.3.7", VersionCmd: []string{"-version"},
			VersionRe: `Engine Version: (v?[\d.]+)`,
		},
	},

	"web_crawl": {
		Name: "web_crawl", Binary: "katana", Active: true,
		Parser: "url_list", Timeout: 600, MaxBytes: 1_000_000,
		BuildArgs: func(target string, p map[string]any) ([]string, error) {
			args := []string{"-u", target, "-silent", "-jsonl"}
			if d := intParam(p, "depth", 0); d > 0 {
				args = append(args, "-depth", fmt.Sprint(d))
			}
			if boolParam(p, "js_crawl") {
				args = append(args, "-js-crawl")
			}
			return args, nil
		},
		Install: InstallSpec{
			GoPackage: "github.com/projectdiscovery/katana/cmd/katana",
			Version:   "v1.1.2", VersionCmd: []string{"-version"},
			VersionRe: `Current Version: (v[\d.]+)`,
		},
	},

	"port_scan": {
		Name: "port_scan", Binary: "naabu", Active: true,
		Parser: "port_scan", Timeout: 600, StdinArgs: true,
		BuildArgs: func(target string, p map[string]any) ([]string, error) {
			args := []string{"-silent", "-json"}
			if tp := strParam(p, "top_ports"); tp != "" {
				args = append(args, "-top-ports", tp)
			} else if ports := strParam(p, "ports"); ports != "" {
				args = append(args, "-p", ports)
			} else {
				args = append(args, "-top-ports", "100")
			}
			return args, nil
		},
		Install: InstallSpec{
			GoPackage: "github.com/projectdiscovery/naabu/v2/cmd/naabu",
			Version:   "v2.3.3", VersionCmd: []string{"-version"},
			VersionRe: `Current Version: (v[\d.]+)`,
		},
	},

	// ===================== Other Go tools =====================

	"archive_urls": {
		Name: "archive_urls", Binary: "waybackurls", Active: false,
		Parser: "url_list", Timeout: 120, StdinArgs: true,
		BuildArgs: func(target string, p map[string]any) ([]string, error) {
			return nil, nil // reads target on stdin, no flags
		},
		Install: InstallSpec{
			GoPackage: "github.com/tomnomnom/waybackurls",
			// waybackurls is untagged; pin to a commit via replace in go.mod,
			// or vendor it. Version here documents the intended pin.
			Version: "v0.1.0", VersionCmd: nil,
		},
	},

	"fuzz_content": {
		Name: "fuzz_content", Binary: "ffuf", Active: true,
		Parser: "", Timeout: 600, MaxBytes: 1_000_000,
		BuildArgs: func(target string, p map[string]any) ([]string, error) {
			wordlist := strParam(p, "wordlist")
			if wordlist == "" {
				return nil, fmt.Errorf("fuzz_content requires 'wordlist'")
			}
			// target must contain FUZZ, e.g. https://host/FUZZ
			return []string{"-u", target, "-w", wordlist, "-of", "json", "-s"}, nil
		},
		Install: InstallSpec{
			GoPackage: "github.com/ffuf/ffuf/v2",
			Version:   "v2.1.0", VersionCmd: []string{"-V"},
			VersionRe: `ffuf version: (v[\d.]+)`,
		},
	},

	"hunt_secrets": {
		Name: "hunt_secrets", Binary: "trufflehog", Active: false,
		Parser: "secret_scanner", Timeout: 900, MaxBytes: 2_000_000,
		BuildArgs: func(target string, p map[string]any) ([]string, error) {
			// target is a git URL or filesystem path depending on mode.
			mode := strParam(p, "mode")
			if mode == "" {
				mode = "git"
			}
			args := []string{mode, target, "--json"}
			if boolParam(p, "only_verified") {
				args = append(args, "--only-verified")
			}
			return args, nil
		},
		Install: InstallSpec{
			GoPackage: "github.com/trufflesecurity/trufflehog/v3",
			Version:   "v3.82.0", VersionCmd: []string{"--version"},
			VersionRe: `trufflehog (v?[\d.]+)`,
		},
	},

	// ===================== Your own tools =====================

	"recon_subscope": {
		Name: "recon_subscope", Binary: "subscope", Active: false,
		Parser: "subscope_json", Timeout: 900, MaxBytes: 5_000_000,
		BuildArgs: func(target string, p map[string]any) ([]string, error) {
			args := []string{"-d", target, "-o", "-", "-of", "json"}
			if boolParam(p, "all") {
				args = append(args, "-all")
			}
			if profile := strParam(p, "rate_profile"); profile != "" {
				args = append(args, "-rate", profile)
			}
			return args, nil
		},
		Install: InstallSpec{
			GoPackage: "github.com/resistanceisuseless/subscope/cmd/subscope",
			Version:   "v1.2.0", // set to your real tag
		},
		DependsOn: []string{"discover_subdomains", "probe_http", "resolve_dns_fast", "permute_subdomains"},
	},

	"recon_webscope": {
		Name: "recon_webscope", Binary: "webscope", Active: true,
		Parser: "webscope_json", Timeout: 900, MaxBytes: 5_000_000,
		BuildArgs: func(target string, p map[string]any) ([]string, error) {
			flow := strParam(p, "flow")
			if flow == "" {
				flow = "in-depth"
			}
			args := []string{"-target", target, "-flow", flow, "-of", "jsonl"}
			if n := intParam(p, "max_requests", 0); n > 0 {
				args = append(args, "-max-requests", fmt.Sprint(n))
			}
			if t := intParam(p, "timeout", 0); t > 0 {
				args = append(args, "-timeout", fmt.Sprint(t)) // raise the 2s default when needed
			}
			return args, nil
		},
		Install: InstallSpec{
			GoPackage: "github.com/resistanceisuseless/webscope",
			Version:   "v2.0.2", // matches README badge
		},
		DependsOn: []string{"web_crawl", "probe_http"},
	},

	"lookup_ip_dns": {
		Name: "lookup_ip_dns", Binary: "ipintel", Active: false,
		Parser: "ipintel_json", Timeout: 120,
		BuildArgs: func(target string, p map[string]any) ([]string, error) {
			return []string{"-target", target, "-json"}, nil
		},
		Install: InstallSpec{
			GoPackage: "github.com/ResistanceIsUseless/ipintel/cmd/ipintel",
			Version:   "v0.1.0",
		},
	},

	"scan_reposentry": {
		Name: "scan_reposentry", Binary: "reposentry", Active: false,
		Parser: "repo_leak_json", Timeout: 600,
		BuildArgs: func(target string, p map[string]any) ([]string, error) {
			return []string{"-repo", target, "-json"}, nil
		},
		Install: InstallSpec{
			GoPackage: "github.com/ResistanceIsUseless/reposentry",
			Version:   "v0.1.0", Private: true, // GOPRIVATE; tolerate install failure
		},
	},

	// ===================== Python tools =====================

	"harvest_osint": {
		Name: "harvest_osint", Binary: "theHarvester", Active: false,
		Parser: "", Timeout: 600,
		BuildArgs: func(target string, p map[string]any) ([]string, error) {
			sources := strParam(p, "sources")
			if sources == "" {
				sources = "all"
			}
			return []string{"-d", target, "-b", sources, "-f", "json"}, nil
		},
		Install: InstallSpec{PipPackage: "theHarvester", Version: "4.6.0"},
	},

	"code_scan": {
		Name: "code_scan", Binary: "semgrep", Active: false,
		Parser: "", Timeout: 900, MaxBytes: 5_000_000,
		BuildArgs: func(target string, p map[string]any) ([]string, error) {
			config := strParam(p, "config")
			if config == "" {
				config = "auto"
			}
			return []string{"--config", config, "--json", target}, nil
		},
		Install: InstallSpec{PipPackage: "semgrep", Version: "1.96.0"},
	},

	"dep_audit": {
		Name: "dep_audit", Binary: "pip-audit", Active: false,
		Parser: "", Timeout: 300,
		BuildArgs: func(target string, p map[string]any) ([]string, error) {
			// target is a path to a requirements file or project dir.
			return []string{"-r", target, "-f", "json"}, nil
		},
		Install: InstallSpec{PipPackage: "pip-audit", Version: "2.7.3"},
	},

	// ===================== System packages =====================

	"port_service_scan": {
		Name: "port_service_scan", Binary: "nmap", Active: true,
		Parser: "nmap_xml", Timeout: 1800, MaxBytes: 5_000_000,
		BuildArgs: func(target string, p map[string]any) ([]string, error) {
			args := []string{"-oX", "-"} // XML to stdout for nmap_xml parser
			if boolParam(p, "service_detection") {
				args = append(args, "-sV")
			}
			if ports := strParam(p, "ports"); ports != "" {
				args = append(args, "-p", ports)
			}
			args = append(args, target)
			return args, nil
		},
		Install: InstallSpec{SystemPkg: "nmap"}, // distro version; pin via base image
	},
}
