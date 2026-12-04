package graph

import (
	"context"
	"fmt"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

type NodeCount struct {
	Label string `json:"label"`
	Count int64  `json:"count"`
}

type JSFileAsset struct {
	JSFileID     string `json:"jsfile_id"`
	URL          string `json:"url"`
	SHA256       string `json:"sha256"`
	Size         int64  `json:"size"`
	LastSeen     string `json:"last_seen"`
	ParentURL    string `json:"parent_url"`
	FindingCount int64  `json:"finding_count"`
	EndpointHint int64  `json:"endpoint_hint"`
}

type ScanRunView struct {
	ID          string `json:"id"`
	Target      string `json:"target"`
	StartedAt   string `json:"started_at"`
	CompletedAt string `json:"completed_at"`
	Status      string `json:"status"`
}

type URLView struct {
	URL        string `json:"url"`
	Host       string `json:"host"`
	StatusCode int64  `json:"status_code"`
	Title      string `json:"title"`
	LastSeen   string `json:"last_seen"`
}

type ServiceView struct {
	Service  string `json:"service"`
	DNSName  string `json:"dns_name"`
	DNSCount int64  `json:"dns_count"`
	IP       string `json:"ip"`
	Port     int64  `json:"port"`
	Product  string `json:"product"`
	Version  string `json:"version"`
	Status   string `json:"status"`
	TLS      bool   `json:"tls"`
	Server   string `json:"server"`
	Banner   string `json:"banner"`
	LastSeen string `json:"last_seen"`

	// TLS certificate details (from httpx_probe)
	TLSVersion   string `json:"tls_version,omitempty"`
	TLSCipher    string `json:"tls_cipher,omitempty"`
	TLSSubjectCN string `json:"tls_subject_cn,omitempty"`
	TLSIssuerCN  string `json:"tls_issuer_cn,omitempty"`
	TLSIssuerOrg string `json:"tls_issuer_org,omitempty"`
	TLSNotBefore string `json:"tls_not_before,omitempty"`
	TLSNotAfter  string `json:"tls_not_after,omitempty"`
	TLSSANs      string `json:"tls_sans,omitempty"`
	TLSWildcard  bool   `json:"tls_wildcard,omitempty"`
	TLSSHA256    string `json:"tls_fingerprint_sha256,omitempty"`

	// JARM fingerprint
	JARM string `json:"jarm,omitempty"`

	// CDN detection
	CDN     bool   `json:"cdn,omitempty"`
	CDNName string `json:"cdn_name,omitempty"`
	CDNType string `json:"cdn_type,omitempty"`
}

func (c *Client) NodeCounts(ctx context.Context) ([]NodeCount, error) {
	session := c.driver.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	query := `
MATCH (n)
RETURN labels(n)[0] AS label, count(n) AS count
ORDER BY count DESC, label ASC`

	result, err := session.Run(ctx, query, nil)
	if err != nil {
		return nil, fmt.Errorf("query node counts: %w", err)
	}

	var out []NodeCount
	for result.Next(ctx) {
		rec := result.Record()
		label, _ := rec.Get("label")
		count, _ := rec.Get("count")
		out = append(out, NodeCount{
			Label: fmt.Sprintf("%v", label),
			Count: toInt64(count),
		})
	}
	if err := result.Err(); err != nil {
		return nil, fmt.Errorf("query node counts: %w", err)
	}

	return out, nil
}

func (c *Client) ListJSFiles(ctx context.Context, limit int) ([]JSFileAsset, error) {
	if limit <= 0 {
		limit = 100
	}

	session := c.driver.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	query := `
MATCH (j:JSFile)
OPTIONAL MATCH (u:URL)-[:LOADS]->(j)
OPTIONAL MATCH (j)-[:HAS_FINDING]->(f:Finding)
OPTIONAL MATCH (u)-[:EXPOSES]->(e:Endpoint)
RETURN
  coalesce(j.jsfile_id, '') AS jsfile_id,
  coalesce(j.url, '') AS url,
  coalesce(j.sha256, '') AS sha256,
  toInteger(coalesce(j.size, 0)) AS size,
  coalesce(j.last_seen, '') AS last_seen,
  coalesce(head(collect(DISTINCT u.url)), '') AS parent_url,
  count(DISTINCT f) AS finding_count,
  count(DISTINCT e) AS endpoint_hint
ORDER BY last_seen DESC
LIMIT $limit`

	result, err := session.Run(ctx, query, map[string]any{"limit": limit})
	if err != nil {
		return nil, fmt.Errorf("query js files: %w", err)
	}

	var out []JSFileAsset
	for result.Next(ctx) {
		rec := result.Record()
		asset := JSFileAsset{}
		if v, ok := rec.Get("jsfile_id"); ok {
			asset.JSFileID = fmt.Sprintf("%v", v)
		}
		if v, ok := rec.Get("url"); ok {
			asset.URL = fmt.Sprintf("%v", v)
		}
		if v, ok := rec.Get("sha256"); ok {
			asset.SHA256 = fmt.Sprintf("%v", v)
		}
		if v, ok := rec.Get("size"); ok {
			asset.Size = toInt64(v)
		}
		if v, ok := rec.Get("last_seen"); ok {
			asset.LastSeen = fmt.Sprintf("%v", v)
		}
		if v, ok := rec.Get("parent_url"); ok {
			asset.ParentURL = fmt.Sprintf("%v", v)
		}
		if v, ok := rec.Get("finding_count"); ok {
			asset.FindingCount = toInt64(v)
		}
		if v, ok := rec.Get("endpoint_hint"); ok {
			asset.EndpointHint = toInt64(v)
		}
		out = append(out, asset)
	}
	if err := result.Err(); err != nil {
		return nil, fmt.Errorf("query js files: %w", err)
	}

	return out, nil
}

func (c *Client) ListScanRuns(ctx context.Context, limit int) ([]ScanRunView, error) {
	if limit <= 0 {
		limit = 50
	}

	session := c.driver.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	query := `
MATCH (r:ScanRun)
RETURN
  coalesce(r.id, '') AS id,
  coalesce(r.target, '') AS target,
  coalesce(r.started_at, '') AS started_at,
  coalesce(r.completed_at, '') AS completed_at,
  coalesce(r.status, '') AS status
ORDER BY started_at DESC
LIMIT $limit`

	result, err := session.Run(ctx, query, map[string]any{"limit": limit})
	if err != nil {
		return nil, fmt.Errorf("query scan runs: %w", err)
	}

	var out []ScanRunView
	for result.Next(ctx) {
		rec := result.Record()
		out = append(out, ScanRunView{
			ID:          fmt.Sprintf("%v", recordValue(rec, "id")),
			Target:      fmt.Sprintf("%v", recordValue(rec, "target")),
			StartedAt:   fmt.Sprintf("%v", recordValue(rec, "started_at")),
			CompletedAt: fmt.Sprintf("%v", recordValue(rec, "completed_at")),
			Status:      fmt.Sprintf("%v", recordValue(rec, "status")),
		})
	}
	if err := result.Err(); err != nil {
		return nil, fmt.Errorf("query scan runs: %w", err)
	}

	return out, nil
}

func (c *Client) ListURLs(ctx context.Context, limit int) ([]URLView, error) {
	if limit <= 0 {
		limit = 100
	}

	session := c.driver.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	query := `
MATCH (u:URL)
RETURN
  coalesce(u.url, '') AS url,
  coalesce(u.host, '') AS host,
  toInteger(coalesce(u.status_code, 0)) AS status_code,
  coalesce(u.title, '') AS title,
  coalesce(u.last_seen, '') AS last_seen
ORDER BY last_seen DESC
LIMIT $limit`

	result, err := session.Run(ctx, query, map[string]any{"limit": limit})
	if err != nil {
		return nil, fmt.Errorf("query urls: %w", err)
	}

	var out []URLView
	for result.Next(ctx) {
		rec := result.Record()
		out = append(out, URLView{
			URL:        fmt.Sprintf("%v", recordValue(rec, "url")),
			Host:       fmt.Sprintf("%v", recordValue(rec, "host")),
			StatusCode: toInt64(recordValue(rec, "status_code")),
			Title:      fmt.Sprintf("%v", recordValue(rec, "title")),
			LastSeen:   fmt.Sprintf("%v", recordValue(rec, "last_seen")),
		})
	}
	if err := result.Err(); err != nil {
		return nil, fmt.Errorf("query urls: %w", err)
	}

	return out, nil
}

func (c *Client) ListServices(ctx context.Context, limit int) ([]ServiceView, error) {
	if limit <= 0 {
		limit = 100
	}

	session := c.driver.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	query := `
MATCH (s:Service)
OPTIONAL MATCH (sub:Subdomain)-[:HAS_SERVICE]->(s)
WITH s,
     collect(DISTINCT sub.fqdn) AS dns_names,
     coalesce(s.fqdn, '') AS fqdn,
     coalesce(s.ip, '') AS ip,
     toInteger(coalesce(s.port, 0)) AS port,
     coalesce(s.product, '') AS product,
     coalesce(s.version, '') AS version,
     coalesce(s.status, 'open') AS status,
     coalesce(s.tls, false) AS tls,
     coalesce(s.server, '') AS server,
     coalesce(s.banner, '') AS banner,
     coalesce(s.last_seen, '') AS last_seen,
     coalesce(s.tls_version, '') AS tls_version,
     coalesce(s.tls_cipher, '') AS tls_cipher,
     coalesce(s.tls_subject_cn, '') AS tls_subject_cn,
     coalesce(s.tls_issuer_cn, '') AS tls_issuer_cn,
     coalesce(s.tls_issuer_org, '') AS tls_issuer_org,
     coalesce(s.tls_not_before, '') AS tls_not_before,
     coalesce(s.tls_not_after, '') AS tls_not_after,
     coalesce(s.tls_sans, '') AS tls_sans,
     coalesce(s.tls_wildcard, false) AS tls_wildcard,
     coalesce(s.tls_fingerprint_sha256, '') AS tls_sha256,
     coalesce(s.jarm, '') AS jarm,
     coalesce(s.cdn, false) AS cdn,
     coalesce(s.cdn_name, '') AS cdn_name,
     coalesce(s.cdn_type, '') AS cdn_type
RETURN
  fqdn, ip, port, product, version, status, tls, server, banner, last_seen,
  tls_version, tls_cipher, tls_subject_cn, tls_issuer_cn, tls_issuer_org,
  tls_not_before, tls_not_after, tls_sans, tls_wildcard, tls_sha256,
  jarm, cdn, cdn_name, cdn_type,
  CASE WHEN size(dns_names) > 0 THEN dns_names[0] ELSE fqdn END AS dns_name,
  size(dns_names) AS dns_count
ORDER BY last_seen DESC
LIMIT $limit`

	result, err := session.Run(ctx, query, map[string]any{"limit": limit})
	if err != nil {
		return nil, fmt.Errorf("query services: %w", err)
	}

	var out []ServiceView
	for result.Next(ctx) {
		rec := result.Record()
		fqdn := fmt.Sprintf("%v", recordValue(rec, "fqdn"))
		port := toInt64(recordValue(rec, "port"))
		out = append(out, ServiceView{
			Service:      fmt.Sprintf("%s:%d", fqdn, port),
			DNSName:      fmt.Sprintf("%v", recordValue(rec, "dns_name")),
			DNSCount:     toInt64(recordValue(rec, "dns_count")),
			IP:           fmt.Sprintf("%v", recordValue(rec, "ip")),
			Port:         port,
			Product:      fmt.Sprintf("%v", recordValue(rec, "product")),
			Version:      fmt.Sprintf("%v", recordValue(rec, "version")),
			Status:       fmt.Sprintf("%v", recordValue(rec, "status")),
			TLS:          toBool(recordValue(rec, "tls")),
			Server:       fmt.Sprintf("%v", recordValue(rec, "server")),
			Banner:       fmt.Sprintf("%v", recordValue(rec, "banner")),
			LastSeen:     fmt.Sprintf("%v", recordValue(rec, "last_seen")),
			TLSVersion:   fmt.Sprintf("%v", recordValue(rec, "tls_version")),
			TLSCipher:    fmt.Sprintf("%v", recordValue(rec, "tls_cipher")),
			TLSSubjectCN: fmt.Sprintf("%v", recordValue(rec, "tls_subject_cn")),
			TLSIssuerCN:  fmt.Sprintf("%v", recordValue(rec, "tls_issuer_cn")),
			TLSIssuerOrg: fmt.Sprintf("%v", recordValue(rec, "tls_issuer_org")),
			TLSNotBefore: fmt.Sprintf("%v", recordValue(rec, "tls_not_before")),
			TLSNotAfter:  fmt.Sprintf("%v", recordValue(rec, "tls_not_after")),
			TLSSANs:      fmt.Sprintf("%v", recordValue(rec, "tls_sans")),
			TLSWildcard:  toBool(recordValue(rec, "tls_wildcard")),
			TLSSHA256:    fmt.Sprintf("%v", recordValue(rec, "tls_sha256")),
			JARM:         fmt.Sprintf("%v", recordValue(rec, "jarm")),
			CDN:          toBool(recordValue(rec, "cdn")),
			CDNName:      fmt.Sprintf("%v", recordValue(rec, "cdn_name")),
			CDNType:      fmt.Sprintf("%v", recordValue(rec, "cdn_type")),
		})
	}
	if err := result.Err(); err != nil {
		return nil, fmt.Errorf("query services: %w", err)
	}

	return out, nil
}

// EnricherProgress represents how far each enricher has progressed through its
// eligible node pool.
type EnricherProgress struct {
	Enricher string  `json:"enricher"`
	NodeType string  `json:"node_type"`
	Done     int64   `json:"done"`
	Total    int64   `json:"total"`
	Pct      float64 `json:"pct"`
}

// EnricherInfo pairs an enricher name with the node type it subscribes to.
type EnricherInfo struct {
	Name     string
	NodeType string
}

// ListEnricherProgress returns per-enricher completion stats by matching
// each enricher against only the node type it subscribes to.
func (c *Client) ListEnricherProgress(ctx context.Context, enrichers []EnricherInfo) ([]EnricherProgress, error) {
	session := c.driver.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	// Build a list of {name, node_type} maps for the UNWIND.
	var items []map[string]any
	for _, e := range enrichers {
		items = append(items, map[string]any{"name": e.Name, "node_type": e.NodeType})
	}
	if len(items) == 0 {
		return nil, nil
	}

	// We need separate queries per node type because Cypher doesn't support
	// dynamic labels in MATCH. Group enrichers by node type, run one query
	// per group, then merge.
	byType := make(map[string][]string)
	for _, e := range enrichers {
		byType[e.NodeType] = append(byType[e.NodeType], e.Name)
	}

	var out []EnricherProgress
	for nodeType, names := range byType {
		query := fmt.Sprintf(`
UNWIND $names AS ename
MATCH (n:%s)
WITH ename, count(n) AS total,
     sum(CASE WHEN ename IN coalesce(n.enriched_by, []) THEN 1 ELSE 0 END) AS done
RETURN ename AS enricher, done, total
ORDER BY enricher`, nodeType)

		result, err := session.Run(ctx, query, map[string]any{"names": names})
		if err != nil {
			return nil, fmt.Errorf("query enricher progress for %s: %w", nodeType, err)
		}

		for result.Next(ctx) {
			rec := result.Record()
			done := toInt64(recordValue(rec, "done"))
			total := toInt64(recordValue(rec, "total"))
			pct := float64(0)
			if total > 0 {
				pct = float64(done) / float64(total) * 100
			}
			out = append(out, EnricherProgress{
				Enricher: fmt.Sprintf("%v", recordValue(rec, "enricher")),
				NodeType: nodeType,
				Done:     done,
				Total:    total,
				Pct:      pct,
			})
		}
		if err := result.Err(); err != nil {
			return nil, fmt.Errorf("query enricher progress for %s: %w", nodeType, err)
		}
	}
	return out, nil
}

// HostFinding represents a single finding associated with a host's services/URLs.
type HostFinding struct {
	FindingID  string `json:"finding_id"`
	Title      string `json:"title"`
	Type       string `json:"type"`
	Severity   string `json:"severity"`
	Confidence string `json:"confidence"`
	Tool       string `json:"tool"`
	Evidence   string `json:"evidence"`
	FirstSeen  string `json:"first_seen"`
	LastSeen   string `json:"last_seen"`
	ParentType string `json:"parent_type"`
	ParentKey  string `json:"parent_key"`
}

// FindingsByFQDN returns all findings linked to services (and their URLs) for a given FQDN.
func (c *Client) FindingsByFQDN(ctx context.Context, fqdn string) ([]HostFinding, error) {
	session := c.driver.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	query := `
MATCH (s:Service)
WHERE s.fqdn = $fqdn
OPTIONAL MATCH (s)-[:HAS_FINDING]->(f1:Finding)
WITH s, collect({f: f1, ptype: 'Service', pkey: coalesce(s.fqdn_port, '')}) AS svc_findings
OPTIONAL MATCH (s)-[:EXPOSES]->(u:URL)-[:HAS_FINDING]->(f2:Finding)
WITH svc_findings + collect({f: f2, ptype: 'URL', pkey: coalesce(u.url, '')}) AS all_findings
UNWIND all_findings AS item
WITH item.f AS f, item.ptype AS ptype, item.pkey AS pkey
WHERE f IS NOT NULL
RETURN DISTINCT
  coalesce(f.id, f.finding_id, '') AS finding_id,
  coalesce(f.title, '') AS title,
  coalesce(f.type, '') AS type,
  coalesce(f.severity, 'info') AS severity,
  coalesce(f.confidence, '') AS confidence,
  coalesce(f.tool, '') AS tool,
  coalesce(f.evidence, '') AS evidence,
  coalesce(f.first_seen, '') AS first_seen,
  coalesce(f.last_seen, '') AS last_seen,
  ptype AS parent_type,
  pkey AS parent_key
ORDER BY
  CASE coalesce(f.severity, 'info')
    WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1
  END DESC,
  f.last_seen DESC`

	result, err := session.Run(ctx, query, map[string]any{"fqdn": fqdn})
	if err != nil {
		return nil, fmt.Errorf("query findings by fqdn: %w", err)
	}

	var out []HostFinding
	for result.Next(ctx) {
		rec := result.Record()
		out = append(out, HostFinding{
			FindingID:  fmt.Sprintf("%v", recordValue(rec, "finding_id")),
			Title:      fmt.Sprintf("%v", recordValue(rec, "title")),
			Type:       fmt.Sprintf("%v", recordValue(rec, "type")),
			Severity:   fmt.Sprintf("%v", recordValue(rec, "severity")),
			Confidence: fmt.Sprintf("%v", recordValue(rec, "confidence")),
			Tool:       fmt.Sprintf("%v", recordValue(rec, "tool")),
			Evidence:   fmt.Sprintf("%v", recordValue(rec, "evidence")),
			FirstSeen:  fmt.Sprintf("%v", recordValue(rec, "first_seen")),
			LastSeen:   fmt.Sprintf("%v", recordValue(rec, "last_seen")),
			ParentType: fmt.Sprintf("%v", recordValue(rec, "parent_type")),
			ParentKey:  fmt.Sprintf("%v", recordValue(rec, "parent_key")),
		})
	}
	if err := result.Err(); err != nil {
		return nil, fmt.Errorf("query findings by fqdn: %w", err)
	}
	return out, nil
}

// FindingsByDomain returns findings linked to any service (and its
// URLs) whose fqdn equals `domain` or ends with `.domain`. The dot
// boundary prevents `notcbord.com` from matching when the caller asks
// for `cbord.com`. Result is severity-then-recency ordered like
// FindingsByFQDN, capped by `limit` (caller-side scope guard so a
// noisy engagement can't flood chat output).
//
// This complements FindingsByFQDN: FQDN does exact-host lookup (used
// when the caller knows the precise asset); Domain does engagement-
// suffix lookup (used when the caller has the root target and wants
// every subdomain rolled up). Both share the HostFinding shape.
func (c *Client) FindingsByDomain(ctx context.Context, domain string, limit int) ([]HostFinding, error) {
	if limit <= 0 {
		limit = 50
	}
	session := c.driver.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	dotSuffix := "." + domain

	query := `
MATCH (s:Service)
WHERE s.fqdn = $domain OR s.fqdn ENDS WITH $dotSuffix
OPTIONAL MATCH (s)-[:HAS_FINDING]->(f1:Finding)
WITH s, collect({f: f1, ptype: 'Service', pkey: coalesce(s.fqdn_port, s.fqdn, '')}) AS svc_findings
OPTIONAL MATCH (s)-[:EXPOSES]->(u:URL)-[:HAS_FINDING]->(f2:Finding)
WITH svc_findings + collect({f: f2, ptype: 'URL', pkey: coalesce(u.url, '')}) AS all_findings
UNWIND all_findings AS item
WITH item.f AS f, item.ptype AS ptype, item.pkey AS pkey
WHERE f IS NOT NULL
RETURN DISTINCT
  coalesce(f.id, f.finding_id, '') AS finding_id,
  coalesce(f.title, '') AS title,
  coalesce(f.type, '') AS type,
  coalesce(f.severity, 'info') AS severity,
  coalesce(f.confidence, '') AS confidence,
  coalesce(f.tool, '') AS tool,
  coalesce(f.evidence, '') AS evidence,
  coalesce(f.first_seen, '') AS first_seen,
  coalesce(f.last_seen, '') AS last_seen,
  ptype AS parent_type,
  pkey AS parent_key
ORDER BY
  CASE coalesce(f.severity, 'info')
    WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1
  END DESC,
  f.last_seen DESC
LIMIT $limit`

	result, err := session.Run(ctx, query, map[string]any{
		"domain":    domain,
		"dotSuffix": dotSuffix,
		"limit":     int64(limit),
	})
	if err != nil {
		return nil, fmt.Errorf("query findings by domain: %w", err)
	}

	var out []HostFinding
	for result.Next(ctx) {
		rec := result.Record()
		out = append(out, HostFinding{
			FindingID:  fmt.Sprintf("%v", recordValue(rec, "finding_id")),
			Title:      fmt.Sprintf("%v", recordValue(rec, "title")),
			Type:       fmt.Sprintf("%v", recordValue(rec, "type")),
			Severity:   fmt.Sprintf("%v", recordValue(rec, "severity")),
			Confidence: fmt.Sprintf("%v", recordValue(rec, "confidence")),
			Tool:       fmt.Sprintf("%v", recordValue(rec, "tool")),
			Evidence:   fmt.Sprintf("%v", recordValue(rec, "evidence")),
			FirstSeen:  fmt.Sprintf("%v", recordValue(rec, "first_seen")),
			LastSeen:   fmt.Sprintf("%v", recordValue(rec, "last_seen")),
			ParentType: fmt.Sprintf("%v", recordValue(rec, "parent_type")),
			ParentKey:  fmt.Sprintf("%v", recordValue(rec, "parent_key")),
		})
	}
	if err := result.Err(); err != nil {
		return nil, fmt.Errorf("query findings by domain: %w", err)
	}
	return out, nil
}

// TechnologyView represents a Technology node with the URLs/hosts
// it runs on, scoped to a target domain. Tier-2 chain proposers
// (zoidberg's dispatcher) use these as CVE-matching signals — knowing
// "Jenkins 2.541.2 runs on jenkins-qa.cbhzdev.com" is exactly the
// pivot a CVE-lookup proposer needs to choose technique-* chains.
type TechnologyView struct {
	Name    string   `json:"name"`    // e.g. "Jenkins:2.541.2" — http_probe's tech_id encoded form
	Version string   `json:"version"` // separate version when the parser split them; often empty
	Hosts   []string `json:"hosts"`   // FQDNs of URLs running this technology
	URLs    []string `json:"urls"`    // sample URL nodes for prompt anchoring (capped server-side)
}

// TechnologiesByDomain returns the Technology nodes reachable from
// any URL whose host equals `domain` or ends with `.domain`. Dot-
// boundary match prevents lookalike-domain leakage (notcbord.com
// vs cbord.com), mirroring FindingsByDomain.
//
// The query traverses URL --[:RUNS]--> Technology, the relationship
// the http_probe parser writes when httpx -tech-detect surfaces a
// technology on a URL. Tech nodes without an inbound RUNS from a
// target URL are excluded — Technology is a hub label (many URLs
// can run the same tech) and we don't want to bleed in techs from
// unrelated engagements just because the apex domain matches.
//
// `limit` caps both the number of techs returned and the per-tech
// URL sample (capped at 5 server-side so the prompt payload stays
// bounded for the LLM proposer).
func (c *Client) TechnologiesByDomain(ctx context.Context, domain string, limit int) ([]TechnologyView, error) {
	if limit <= 0 {
		limit = 25
	}
	session := c.driver.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	dotSuffix := "." + domain

	query := `
MATCH (u:URL)-[:RUNS]->(t:Technology)
WHERE u.host = $domain OR u.host ENDS WITH $dotSuffix
WITH t, collect(DISTINCT u.host) AS hosts, collect(DISTINCT u.url)[..5] AS urls
RETURN
  coalesce(t.name, t.tech_id, '') AS name,
  coalesce(t.version, '') AS version,
  hosts,
  urls
ORDER BY size(hosts) DESC, name ASC
LIMIT $limit`

	result, err := session.Run(ctx, query, map[string]any{
		"domain":    domain,
		"dotSuffix": dotSuffix,
		"limit":     int64(limit),
	})
	if err != nil {
		return nil, fmt.Errorf("query technologies by domain: %w", err)
	}

	var out []TechnologyView
	for result.Next(ctx) {
		rec := result.Record()
		tv := TechnologyView{
			Name:    fmt.Sprintf("%v", recordValue(rec, "name")),
			Version: fmt.Sprintf("%v", recordValue(rec, "version")),
		}
		if hs, ok := rec.Get("hosts"); ok {
			if arr, ok := hs.([]any); ok {
				for _, h := range arr {
					tv.Hosts = append(tv.Hosts, fmt.Sprintf("%v", h))
				}
			}
		}
		if us, ok := rec.Get("urls"); ok {
			if arr, ok := us.([]any); ok {
				for _, u := range arr {
					tv.URLs = append(tv.URLs, fmt.Sprintf("%v", u))
				}
			}
		}
		out = append(out, tv)
	}
	if err := result.Err(); err != nil {
		return nil, fmt.Errorf("query technologies by domain: %w", err)
	}
	return out, nil
}

// RecentActivity represents a recent graph event for the activity feed.
type RecentActivity struct {
	Type      string `json:"type"`
	Label     string `json:"label"`
	Detail    string `json:"detail"`
	Timestamp string `json:"timestamp"`
}

// ListRecentActivity returns the most recent graph events (new nodes, findings, etc).
func (c *Client) ListRecentActivity(ctx context.Context, limit int) ([]RecentActivity, error) {
	if limit <= 0 {
		limit = 30
	}

	session := c.driver.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	query := `
MATCH (n)
WHERE n.last_seen IS NOT NULL AND labels(n)[0] IS NOT NULL AND NOT 'IP' IN labels(n)
WITH labels(n)[0] AS lbl, n
ORDER BY n.last_seen DESC
LIMIT $limit
RETURN
  lbl AS type,
  CASE lbl
    WHEN 'Finding' THEN coalesce(n.title, n.type, 'finding')
    WHEN 'Subdomain' THEN coalesce(n.fqdn, '')
    WHEN 'Service' THEN coalesce(n.fqdn, '') + ':' + toString(coalesce(n.port, 0))
    WHEN 'URL' THEN coalesce(n.url, '')
    WHEN 'Domain' THEN coalesce(n.fqdn, '')
    ELSE coalesce(n.id, n.fqdn, n.url, '')
  END AS label,
  CASE lbl
    WHEN 'Finding' THEN coalesce(n.severity, '') + ' / ' + coalesce(n.tool, '')
    WHEN 'Service' THEN coalesce(n.product, '')
    ELSE ''
  END AS detail,
  coalesce(n.last_seen, '') AS timestamp`

	result, err := session.Run(ctx, query, map[string]any{"limit": limit})
	if err != nil {
		return nil, fmt.Errorf("query recent activity: %w", err)
	}

	var out []RecentActivity
	for result.Next(ctx) {
		rec := result.Record()
		out = append(out, RecentActivity{
			Type:      fmt.Sprintf("%v", recordValue(rec, "type")),
			Label:     fmt.Sprintf("%v", recordValue(rec, "label")),
			Detail:    fmt.Sprintf("%v", recordValue(rec, "detail")),
			Timestamp: fmt.Sprintf("%v", recordValue(rec, "timestamp")),
		})
	}
	if err := result.Err(); err != nil {
		return nil, fmt.Errorf("query recent activity: %w", err)
	}
	return out, nil
}
