package parsers

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/resistanceisuseless/autotron/graph"
)

// uncoverJSONLParser handles projectdiscovery's uncover (`-j`) output.
// uncover wraps Shodan, Censys, FOFA, Hunter, Quake, ZoomEye, Netlas
// and other internet-asset search engines under one CLI; each line of
// JSONL output represents a host:port observation from one of those
// sources.
//
// Output schema (uncover v1.x):
//
//	{
//	  "timestamp": <epoch>,
//	  "source":    "shodan" | "censys" | ...,
//	  "ip":        "1.2.3.4",
//	  "port":      443,
//	  "host":      "example.com",   // hostname; may be empty
//	  "url":       ""               // populated by some engines
//	}
//
// The parser maps each line to a Service node keyed on `host:port`
// (falling back to `ip:port` when host is empty), matching the key
// convention used by port_scan.go (naabu/masscan). This means
// uncover-discovered services merge cleanly with locally-discovered
// services in Neo4j — same key = same node, properties enrich.
//
// Why this matters: uncover sees services exposed to the internet
// from passive sources, including hosts our subfinder→naabu flow
// never reached (alt subdomain on a different IP, services on
// non-standard ports the local scan didn't probe, etc.). Merging
// by `host:port` means a Service node gains shodan-sourced
// metadata if it was already discovered locally, OR appears fresh
// in the graph if only Shodan saw it. Either way Tier-2 sees more
// signal in `Signals.Services` for fan-out decisions.
//
// Graceful degradation: when SHODAN_API_KEY (or whichever engine's
// key) is unset, uncover exits non-zero with stderr noise and
// produces no JSONL. The runner's persist gate
// (sr.ExitCode == 0 || len(sr.Stdout) > 0) drops the empty case
// silently — no fake findings, no broken pipeline. Operators
// without API keys see a step error in the audit log but their
// pentest still completes.
type uncoverJSONLParser struct{}

func init() {
	Register(&uncoverJSONLParser{})
}

func (p *uncoverJSONLParser) Name() string { return "uncover_jsonl" }

type uncoverRecord struct {
	Timestamp int64  `json:"timestamp"`
	Source    string `json:"source"`
	IP        string `json:"ip"`
	Port      int    `json:"port"`
	Host      string `json:"host"`
	URL       string `json:"url"`
}

func (p *uncoverJSONLParser) Parse(ctx context.Context, trigger graph.Node, stdout io.Reader, stderr io.Reader) (Result, error) {
	var result Result
	seen := make(map[string]bool)

	// Trigger FQDN for HAS_SERVICE edges and as a fallback when
	// uncover's `host` field is empty (some Shodan records don't
	// reverse-resolve cleanly).
	triggerFQDN := ""
	switch trigger.Type {
	case graph.NodeDomain, graph.NodeSubdomain:
		triggerFQDN = trigger.PrimaryKey
	}

	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 0, 512*1024), 512*1024)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}

		var rec uncoverRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}

		if rec.Port <= 0 || rec.Port > 65535 {
			continue
		}

		// Resolve a fqdn for the Service primary key. Priority:
		// uncover host > trigger fqdn > IP. The IP fallback exists
		// because Shodan sometimes returns hosts with IP but no
		// reverse DNS — we still want those as Service nodes
		// (keyed by IP) rather than dropping them.
		fqdn := strings.TrimSpace(rec.Host)
		if fqdn == "" {
			fqdn = triggerFQDN
		}
		if fqdn == "" {
			fqdn = rec.IP
		}
		if fqdn == "" {
			continue
		}

		fqdnPort := fmt.Sprintf("%s:%d", fqdn, rec.Port)
		if seen[fqdnPort] {
			continue
		}
		seen[fqdnPort] = true

		props := map[string]any{
			"fqdn_port":      fqdnPort,
			"fqdn":           fqdn,
			"port":           rec.Port,
			"status":         "open",
			"discovered_via": "uncover",
		}
		if rec.Source != "" {
			props["uncover_source"] = rec.Source
		}
		if rec.IP != "" {
			props["ip"] = rec.IP
		}
		// Infer product/tls from well-known ports so downstream
		// enrichers (httpx_probe, tlsx, etc.) see the same hints
		// as naabu-discovered services.
		if product, ok := wellKnownProducts[rec.Port]; ok {
			props["product"] = product
		}
		if tlsPorts[rec.Port] {
			props["tls"] = true
		}

		result.Nodes = append(result.Nodes, graph.Node{
			Type:       graph.NodeService,
			PrimaryKey: fqdnPort,
			Props:      props,
		})

		// Edge: trigger Subdomain/Domain → HAS_SERVICE → Service.
		// Only emit when the trigger is a (sub)domain — when
		// invoked in domain-direct mode (uncover -q hostname:foo),
		// the trigger is typically a Domain node and we want the
		// edge to land there.
		if triggerFQDN != "" {
			fromType := trigger.Type
			result.Edges = append(result.Edges, graph.Edge{
				Type:     graph.RelHAS_SERVICE,
				FromType: fromType,
				FromKey:  triggerFQDN,
				ToType:   graph.NodeService,
				ToKey:    fqdnPort,
			})
		}
	}

	return result, scanner.Err()
}
