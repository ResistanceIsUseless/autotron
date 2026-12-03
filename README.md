# Autotron

Deterministic tool-chain execution engine and graph-driven attack-surface management platform. Zero LLM calls, ever.

## What it does

Autotron has two execution modes:

**Chain engine** (`autotron run`) — Executes YAML-defined tool chains with scope enforcement and audit logging. Chains are shareable, replayable, and composable. Used by [zoidberg](https://github.com/ResistanceIsUseless/zoidberg) to run techniques, or standalone from the CLI.

**ASM pipeline** (`asm scan`) — Graph-driven enrichment loop over discovered assets. Seeds domains into Neo4j, dispatches enrichers based on node type, parses output into normalized graph updates, and iterates until convergence or budget exhaustion.

### Three-repo architecture

| Repo | Role |
|------|------|
| [zoidberg](https://github.com/ResistanceIsUseless/zoidberg) | Operator layer — decides what to run, LLM routing, scope enforcement |
| **autotron** (this repo) | Execution layer — deterministic chains and ASM pipeline |
| [fieldkit-mcp](https://github.com/ResistanceIsUseless/fieldkit-mcp) | Tool layer — MCP server exposing security tools |

Autotron imports `zoidberg/pkg/scope` for target validation and `zoidberg/pkg/audit` for hash-chained JSONL logging. It does **not** import fieldkit-mcp — autotron shells out to binaries directly via `exec.Command`.

## Repository layout

- `runner.go` — public `Runner`, `Step`, `Chain` types (embeddable library)
- `cmd/autotron/` — chain CLI (`run`, `validate`)
- `cmd/asm/` — ASM pipeline CLI (`scan`, `validate`, `report`, `webui`)
- `chains/` — built-in canonical chain definitions
- `internal/loader/` — YAML chain loader and validator
- `internal/engine/` — ASM enrichment dispatcher, scope, scheduling
- `internal/graph/` — Neo4j schema + query/write logic
- `internal/parsers/` — tool output parser implementations
- `toolspec/` — canonical tool invocation and pinned install manifest
- `configs/asm.yaml` — global ASM config (Neo4j, scope, budget, scan settings)
- `configs/enrichers.yaml` — enricher catalog and runtime wiring
- `docs/` — setup docs and [ARCHITECTURE.md](docs/ARCHITECTURE.md)

## Chain engine

Run deterministic tool chains with scope enforcement:

```bash
# Run a chain
autotron run chains/recon-basic.yaml --target example.com --scope engagement.yaml

# Validate a chain definition
autotron validate chains/recon-basic.yaml
```

### Chain format

```yaml
name: recon-basic
description: "Passive recon: subdomains -> DNS -> HTTP"
scope_required: true
active_required: false

steps:
  - id: subfinder
    tool: subfinder
    args: ["-d", "{{target}}", "-silent"]
    timeout: "120s"

  - id: dnsx
    tool: dnsx
    args: ["-silent", "-resp"]
    input_from: subfinder   # pipes subfinder stdout as stdin
    timeout: "120s"

  - id: httpx
    tool: httpx
    args: ["-silent", "-status-code", "-title", "-tech-detect"]
    input_from: subfinder
    timeout: "180s"
```

`{{target}}` is expanded to the `--target` argument. `input_from` pipes the referenced step's stdout as stdin. Steps with `active: true` require the scope file to have `active_enabled: true`.

### Install

```bash
go install github.com/ResistanceIsUseless/autotron/cmd/autotron@latest
```

Install the external tools declared by Autotron's manifest and check the
installed versions:

```bash
autotron tools install
autotron doctor
```

System packages may require `sudo`; installation of the private `reposentry`
tool is optional and reports a warning when unavailable. The installer also
clones SecLists into `WORDLIST_DIR` (default `~/.autotron/wordlists/SecLists`)
and installs Chromium using the system package manager (Homebrew cask on macOS).

---

## ASM pipeline

The ASM pipeline is the graph-driven enrichment engine.

## Feature matrix

Current default profile (`configs/enrichers.yaml`): `18 / 82` enrichers enabled.

Enabled by default (core pipeline):

- Surface expansion: `subscope_domain`, `subfinder_domain`, `dnsx_resolve`, `naabu_scan`
- Service enrichment: `nmap_ssh`, `nmap_smb`, `nmap_http_scripts`, `nmap_ssl_enum`, `tlsx_cert`
- Web discovery: `httpx_probe`, `webscope_crawl`, `katana_crawl`, `gau_historical`
- Security signal generation: `subzy_takeover`, `trufflehog_exposed`, `jsrecon_analyze`, `nuclei_tech`, `nuclei_network`

Optional modules (disabled by default, enable in stages):

- Passive intel providers: Google/Bing/Yandex dorking, Shodan/FOFA host passive, GitHub/GitLab repo intel
- Cloud and exposure posture: S3/GCS/Azure bucket checks, mail posture (MX/SPF/DMARC)
- API and auth surface: OpenAPI/GraphQL/authz heuristics, OIDC/OAuth/SAML checks
- Advanced web classes: desync/cache-poison/WAF diff plus SSRF/IDOR/CSRF heuristic mappings
- Mobile and visual workflows: APK/IPA artifact endpoint extraction, screenshot clustering
- Drift intelligence: delta new-exposure/new-findings/surface-regression checks

### Suggested enablement profiles

`passive-plus` (low-noise, lowest risk):

- `google_dork_passive`, `bing_dork_passive`, `yandex_dork_passive`
- `url_shortener_search_passive`
- `shodan_host_passive`, `censys_host_passive`, `fofa_host_passive`
- `github_code_search_passive`, `gitlab_code_search_passive`
- `s3_bucket_enum`, `gcs_bucket_enum`, `azure_blob_enum`
- `mx_posture_audit`, `spf_dkim_dmarc_audit`

`auth-api` (focused app posture):

- `openapi_discovery`, `graphql_surface`, `api_authz_heuristics`
- `oidc_discovery`, `oauth_misconfig_probe`, `saml_metadata_enum`

`advanced-web` (higher signal variance):

- `http_desync_probe`, `cache_poison_probe`, `waf_diff_probe`
- `ssrf_gadget_discovery`, `idor_candidate_mapper`, `csrf_policy_audit`
- keep concurrency low and scope strict

To view the exact active set at runtime:

```bash
go run ./cmd/asm validate
```

## Prerequisites

- Go `1.24+`
- Neo4j reachable at your configured URI
- External tools/helpers referenced by enabled enrichers

## Install

**Requirements:** Go 1.24+, Neo4j 5+ (for ASM pipeline)

```bash
# Chain engine CLI
go install github.com/ResistanceIsUseless/autotron/cmd/autotron@latest

# ASM pipeline CLI
go install github.com/ResistanceIsUseless/autotron/cmd/asm@latest
```

Verify:

```bash
autotron --help
asm --help
```

If your `GOBIN` is not on `PATH`, add it first (commonly `$(go env GOPATH)/bin` or `$(go env GOBIN)`).

## Start dependencies

### 1) Start Neo4j

Default Autotron config expects:

- URI: `bolt://localhost:7687`
- Username: `neo4j`
- Password: `changeme`

Run Neo4j with Docker:

```bash
docker run -d --name autotron-neo4j \
  -p 7474:7474 -p 7687:7687 \
  -e NEO4J_AUTH=neo4j/changeme \
  neo4j:5
```

### 2) Start jsRecon API

Autotron default expects jsRecon at `http://localhost:37232`.

From a local `jsRecon` checkout:

```bash
cd jsRecon
npm install
npm start
```

Or with Docker:

```bash
docker build -t jsrecon:latest ./jsRecon
docker run --rm -p 37232:37232 jsrecon:latest serve --port 37232
```

If you use different ports/hosts, update `configs/asm.yaml` (`neo4j.*` and `scan.jsrecon_base`).

## Quick start

1. Configure Neo4j and scope in `configs/asm.yaml`.
2. Review enabled enrichers in `configs/enrichers.yaml`.
3. Validate wiring:

```bash
go run ./cmd/asm validate
```

4. Run a scan:

```bash
go run ./cmd/asm scan -d example.com
```

5. Get findings summary:

```bash
go run ./cmd/asm report --top 25
```

6. Generate host markdown report:

```bash
go run ./cmd/asm report --host api.example.com --format markdown --save
```

7. Start web UI:

```bash
go run ./cmd/asm webui --addr :8090
```

8. Preview or apply enricher profiles:

```bash
# list profiles
asm profile --list

# dry-run preview
asm profile --name passive-plus

# apply profile changes to configs/enrichers.yaml
asm profile --name passive-plus --apply

# disable a profile set
asm profile --name passive-plus --apply --disable
```

## Build

```bash
go build -o asm ./cmd/asm
./asm validate
```

## Development checks

```bash
go test ./...
go vet ./...
go run ./cmd/asm validate
```

## Notable docs

- `docs/ARCHITECTURE.md` — boundary document, cross-linked with zoidberg and fieldkit-mcp
- `asm-pipeline-plan.md`
- `docs/report_example.md`
- `docs/missing-checks-implementation-backlog.md`
- `docs/api-surface-setup.md`
- `docs/auth-surface-setup.md`
- `docs/cloud-bucket-check-setup.md`
- `docs/mail-posture-setup.md`
- `docs/web-advanced-setup.md`

## Safety and usage

Only scan assets you are explicitly authorized to test. Keep scope constraints strict, and enable high-impact enrichers in stages.
