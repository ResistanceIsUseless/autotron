// Package engine implements the ASM pipeline dispatcher. It manages the
// enrichment loop: query pending nodes, dispatch to parsers via runners,
// persist results, and repeat until convergence or budget exhaustion.
package engine

import (
	"context"
	"net"
	"net/url"
	"strings"

	pkgscope "github.com/ResistanceIsUseless/zoidberg/pkg/scope"
	"github.com/resistanceisuseless/autotron/graph"
	"github.com/resistanceisuseless/autotron/internal/config"
)

// ScopeValidator checks whether a node is in-scope for further enrichment.
// Out-of-scope nodes are recorded as findings but do not trigger enrichers.
// When a canonical scope file is loaded (via config scope.file), domain and
// CIDR matching delegates to zoidberg/pkg/scope.
type ScopeValidator struct {
	canonical    *pkgscope.Scope // from engagement YAML — preferred path
	domains      []string        // suffix match list (legacy config path)
	cidrs        []*net.IPNet
	asns         map[int]bool
	ipDirectHTTP bool
}

// NewScopeValidator creates a validator from the loaded config.
func NewScopeValidator(cfg *config.Config) *ScopeValidator {
	asns := make(map[int]bool, len(cfg.Scope.ASNs))
	for _, asn := range cfg.Scope.ASNs {
		asns[asn] = true
	}
	sv := &ScopeValidator{
		domains:      cfg.Scope.Domains,
		cidrs:        cfg.ParsedCIDRs(),
		asns:         asns,
		ipDirectHTTP: cfg.Scope.IPDirect,
	}

	// Load canonical scope if a file is configured.
	if cfg.Scope.File != "" {
		canonical, err := pkgscope.Load(cfg.Scope.File)
		if err == nil {
			sv.canonical = canonical
		}
		// On error, fall back to inline config silently — the config
		// was already validated at load time.
	}

	return sv
}

// IsInScope checks whether a node should be considered in-scope based on
// its own properties (domain suffix match, CIDR match). For IP nodes with
// no matching CIDR, use IsInScopeWithParent to allow inheritance from
// an in-scope trigger node.
//
// Rules by node type:
//   - Domain/Subdomain: FQDN must match a configured scope
//   - URL-like nodes: URL host must match a configured scope
//   - Service: service hostname must match a configured scope
//   - Other nodes: inherit scope from their parent
func (sv *ScopeValidator) IsInScope(node graph.Node) bool {
	return sv.IsInScopeWithParent(node, false)
}

// IsInScopeWithParent checks scope with an additional inheritance rule:
// IP nodes that don't match any configured CIDR can inherit in-scope status
// from their parent (trigger) node. This handles the common ASM case where
// IPs are discovered by resolving in-scope subdomains and no CIDRs are
// configured upfront.
//
// The parentInScope parameter reflects the in_scope status of the node that
// triggered the enricher which produced this child node.
func (sv *ScopeValidator) IsInScopeWithParent(node graph.Node, parentInScope bool) bool {
	switch node.Type {
	case graph.NodeDomain, graph.NodeSubdomain:
		return sv.domainInScope(node)
	case graph.NodeService:
		return sv.serviceInScope(node)
	case graph.NodeURL, graph.NodeEndpoint, graph.NodeForm, graph.NodeJSFile:
		return sv.urlBearingNodeInScope(node)
	default:
		// Other node types (Service, URL, etc.) inherit scope from parent
		// context. The engine passes this through props or the parent flag.
		if parentInScope {
			return true
		}
		if v, ok := node.Props["in_scope"]; ok {
			if b, ok := v.(bool); ok {
				return b
			}
		}
		return false
	}
}

// ShouldEnrich is a strict gate for active probing. It requires persisted
// in_scope=true and re-validates host-bearing nodes to avoid drifting into
// out-of-scope external assets discovered from in-scope pages.
func (sv *ScopeValidator) ShouldEnrich(node graph.Node) bool {
	inScope, _ := node.Props["in_scope"].(bool)
	if !inScope {
		return false
	}

	switch node.Type {
	case graph.NodeDomain, graph.NodeSubdomain:
		return sv.domainInScope(node)
	case graph.NodeService:
		return sv.serviceInScope(node)
	case graph.NodeURL, graph.NodeEndpoint, graph.NodeForm, graph.NodeJSFile:
		return sv.urlBearingNodeInScope(node)
	default:
		return true
	}
}

// domainInScope checks if a domain/subdomain FQDN matches any scope domain
// via suffix matching. Delegates to canonical scope when available.
func (sv *ScopeValidator) domainInScope(node graph.Node) bool {
	fqdn, _ := node.Props["fqdn"].(string)
	if fqdn == "" {
		return false
	}
	fqdn = normalizeDomainLike(fqdn)

	if sv.canonical != nil {
		return sv.canonical.ValidateTarget(context.Background(), fqdn) == nil
	}

	for _, domain := range sv.domains {
		domain = normalizeDomainLike(domain)
		if fqdn == domain || strings.HasSuffix(fqdn, "."+domain) {
			return true
		}
	}
	return false
}

func (sv *ScopeValidator) urlBearingNodeInScope(node graph.Node) bool {
	host, ok := hostFromNode(node)
	if !ok || host == "" {
		return false
	}

	if ip := net.ParseIP(host); ip != nil {
		if !sv.ipDirectHTTP {
			return false
		}
		return sv.ipInScope(ip)
	}

	return sv.domainHostInScope(host)
}

func (sv *ScopeValidator) serviceInScope(node graph.Node) bool {
	host, ok := hostFromNode(node)
	if !ok || host == "" {
		return false
	}

	if ip := net.ParseIP(host); ip != nil {
		return sv.ipInScope(ip)
	}
	return sv.domainHostInScope(host)
}

func (sv *ScopeValidator) domainHostInScope(host string) bool {
	host = normalizeDomainLike(host)
	if host == "" {
		return false
	}
	if sv.canonical != nil {
		return sv.canonical.ValidateTarget(context.Background(), host) == nil
	}

	for _, domain := range sv.domains {
		domain = normalizeDomainLike(domain)
		if host == domain || strings.HasSuffix(host, "."+domain) {
			return true
		}
	}
	return false
}

func hostFromNode(node graph.Node) (string, bool) {
	switch node.Type {
	case graph.NodeDomain, graph.NodeSubdomain:
		fqdn, _ := node.Props["fqdn"].(string)
		if strings.TrimSpace(fqdn) == "" {
			return "", false
		}
		return normalizeDomainLike(fqdn), true
	case graph.NodeURL:
		if host, _ := node.Props["host"].(string); strings.TrimSpace(host) != "" {
			return normalizeDomainLike(host), true
		}
		urlStr, _ := node.Props["url"].(string)
		return hostFromURLString(urlStr)
	case graph.NodeEndpoint, graph.NodeForm, graph.NodeJSFile:
		urlStr, _ := node.Props["url"].(string)
		return hostFromURLString(urlStr)
	case graph.NodeService:
		if fqdn, _ := node.Props["fqdn"].(string); strings.TrimSpace(fqdn) != "" {
			return normalizeDomainLike(fqdn), true
		}
		key, _ := node.Props["fqdn_port"].(string)
		host, _, err := net.SplitHostPort(key)
		if err == nil && host != "" {
			return normalizeDomainLike(host), true
		}
		if strings.Count(key, ":") == 1 {
			host, _, _ := strings.Cut(key, ":")
			if host != "" {
				return normalizeDomainLike(host), true
			}
		}
	default:
		return "", false
	}
	return "", false
}

func hostFromURLString(rawURL string) (string, bool) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return "", false
	}

	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "", false
	}
	host := strings.TrimSpace(parsed.Hostname())
	if host == "" {
		return "", false
	}
	return normalizeDomainLike(host), true
}

func normalizeDomainLike(s string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
}

// ipInScope checks if an IP address falls within the canonical scope or a configured CIDR.
func (sv *ScopeValidator) ipInScope(ip net.IP) bool {
	if ip == nil {
		return false
	}
	addr := ip.String()
	if addr == "" {
		return false
	}
	if sv.canonical != nil {
		return sv.canonical.ValidateTarget(context.Background(), addr) == nil
	}
	for _, cidr := range sv.cidrs {
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}

// ASNInScope checks if an ASN number is in scope.
func (sv *ScopeValidator) ASNInScope(asn int) bool {
	return sv.asns[asn]
}

// AllowIPDirectHTTP returns whether HTTP probing of bare IPs is permitted.
func (sv *ScopeValidator) AllowIPDirectHTTP() bool {
	return sv.ipDirectHTTP
}
