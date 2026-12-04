package engine

import (
	"net"
	"testing"

	"github.com/resistanceisuseless/autotron/graph"
	"github.com/resistanceisuseless/autotron/internal/config"
)

func TestShouldEnrichURLHostInScope(t *testing.T) {
	sv := NewScopeValidator(&config.Config{Scope: config.ScopeConfig{Domains: []string{"example.com"}}})

	node := graph.Node{
		Type:       graph.NodeURL,
		PrimaryKey: "https://api.example.com/v1",
		Props: map[string]any{
			"url":      "https://api.example.com/v1",
			"host":     "api.example.com",
			"in_scope": true,
		},
	}

	if !sv.ShouldEnrich(node) {
		t.Fatal("expected in-scope URL to be enrichable")
	}
}

func TestShouldEnrichURLHostOutOfScope(t *testing.T) {
	sv := NewScopeValidator(&config.Config{Scope: config.ScopeConfig{Domains: []string{"example.com"}}})

	node := graph.Node{
		Type:       graph.NodeURL,
		PrimaryKey: "https://cdn.thirdparty.net/app.js",
		Props: map[string]any{
			"url":      "https://cdn.thirdparty.net/app.js",
			"host":     "cdn.thirdparty.net",
			"in_scope": true,
		},
	}

	if sv.ShouldEnrich(node) {
		t.Fatal("expected out-of-scope URL host to be blocked")
	}
}

func TestShouldEnrichIPAddressURLRespectsIPDirectHTTP(t *testing.T) {
	svDisabled := NewScopeValidator(&config.Config{Scope: config.ScopeConfig{IPDirect: false}})
	_, cidr, err := net.ParseCIDR("1.2.3.0/24")
	if err != nil {
		t.Fatal(err)
	}
	svEnabled := &ScopeValidator{ipDirectHTTP: true, cidrs: []*net.IPNet{cidr}}
	svUnscoped := NewScopeValidator(&config.Config{Scope: config.ScopeConfig{IPDirect: true}})

	node := graph.Node{
		Type:       graph.NodeURL,
		PrimaryKey: "https://1.2.3.4/",
		Props: map[string]any{
			"url":      "https://1.2.3.4/",
			"in_scope": true,
		},
	}

	if svDisabled.ShouldEnrich(node) {
		t.Fatal("expected IP-direct URL blocked when ip_direct_http=false")
	}
	if !svEnabled.ShouldEnrich(node) {
		t.Fatal("expected IP-direct URL allowed when explicitly in a configured CIDR")
	}
	if svUnscoped.ShouldEnrich(node) {
		t.Fatal("expected IP-direct URL blocked when no IP scope is configured")
	}
}

func TestShouldEnrichServiceRequiresScopedHost(t *testing.T) {
	sv := NewScopeValidator(&config.Config{Scope: config.ScopeConfig{Domains: []string{"example.com"}}})

	inScope := graph.Node{
		Type:       graph.NodeService,
		PrimaryKey: "api.example.com:443",
		Props: map[string]any{
			"fqdn":      "api.example.com",
			"fqdn_port": "api.example.com:443",
			"in_scope":  true,
		},
	}
	outOfScope := graph.Node{
		Type:       graph.NodeService,
		PrimaryKey: "cdn.thirdparty.net:443",
		Props: map[string]any{
			"fqdn":      "cdn.thirdparty.net",
			"fqdn_port": "cdn.thirdparty.net:443",
			"in_scope":  true,
		},
	}

	if !sv.ShouldEnrich(inScope) {
		t.Fatal("expected service on an in-scope hostname to be enrichable")
	}
	if sv.ShouldEnrich(outOfScope) {
		t.Fatal("expected service on an out-of-scope hostname to be blocked")
	}
}

func TestIsInScopeWithParent_ServiceDoesNotBlindlyInherit(t *testing.T) {
	sv := NewScopeValidator(&config.Config{Scope: config.ScopeConfig{Domains: []string{"example.com"}}})
	node := graph.Node{
		Type:       graph.NodeService,
		PrimaryKey: "cdn.thirdparty.net:443",
		Props: map[string]any{
			"fqdn":      "cdn.thirdparty.net",
			"fqdn_port": "cdn.thirdparty.net:443",
		},
	}

	if sv.IsInScopeWithParent(node, true) {
		t.Fatal("expected service host to be validated instead of inheriting scope blindly")
	}
}

func TestShouldEnrichIPServiceRequiresConfiguredCIDR(t *testing.T) {
	_, cidr, err := net.ParseCIDR("192.0.2.0/24")
	if err != nil {
		t.Fatal(err)
	}

	node := graph.Node{
		Type:       graph.NodeService,
		PrimaryKey: "192.0.2.10:443",
		Props: map[string]any{
			"fqdn":      "192.0.2.10",
			"fqdn_port": "192.0.2.10:443",
			"in_scope":  true,
		},
	}
	unscoped := &ScopeValidator{}
	scoped := &ScopeValidator{cidrs: []*net.IPNet{cidr}}

	if unscoped.ShouldEnrich(node) {
		t.Fatal("expected IP service to be blocked without configured IP scope")
	}
	if !scoped.ShouldEnrich(node) {
		t.Fatal("expected IP service within configured CIDR to be enrichable")
	}
}

func TestIsInScopeWithParent_URLNoLongerBlindlyInherits(t *testing.T) {
	sv := NewScopeValidator(&config.Config{Scope: config.ScopeConfig{Domains: []string{"example.com"}}})

	node := graph.Node{
		Type:       graph.NodeURL,
		PrimaryKey: "https://outside.net/",
		Props: map[string]any{
			"url": "https://outside.net/",
		},
	}

	if sv.IsInScopeWithParent(node, true) {
		t.Fatal("expected URL scope to be validated by host, not inherited blindly")
	}
}
