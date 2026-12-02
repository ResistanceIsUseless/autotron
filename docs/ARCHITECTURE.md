# Autotron — Architecture Document

**Deterministic tool-chain execution engine. Zero LLM calls, ever.**

> Autotron owns chain definitions, step execution, and parallel fan-out. It is a library embeddable in zoidberg and a standalone CLI. Every action is replayable as `autotron run <chain.yaml>`.

---

## 1. Design philosophy

**Determinism boundary.** Every action a session takes is replayable as a sequence of autotron chain runs plus ad-hoc fieldkit-mcp tool invocations. If the agent layer shells out directly, reasoning and execution entangle and audits stop being reproducible.

**Shareable techniques.** A YAML chain is data — other operators can fork, contribute, and extend. A technique baked into agent Go code is closed to anyone not writing Go.

**Swappable agents.** Chains can be driven by Claude Code, by a manual operator running `autotron run`, by CI, or by a future agent. Chains in autotron are not locked to any specific agent shape.

**No LLM calls.** Autotron never calls an LLM. Branching in chains is deterministic (response parsing, exit codes, value matching). If a decision requires reasoning, it belongs in zoidberg.

---

## 2. Repo boundaries

| Repo | Role | Imports from autotron? |
|------|------|----------------------|
| **zoidberg** | Operator interface + agent orchestration. Decides what to run. | Yes — embeds `autotron.Runner` |
| **autotron** | Deterministic chain execution. Runs what it's told. | — |
| **fieldkit-mcp** | MCP server exposing individual tools. | No — autotron shells out directly |

**Decision rule:** "Is it deterministic and reusable?" → autotron chain. "Is it a single tool worth exposing to mid-reasoning LLM calls?" → fieldkit-mcp tool. "Is it a decision *about* execution?" → zoidberg.

---

## 3. Package layout

```
autotron/
├── runner.go                            # Public Runner, Step, Chain types
├── cmd/
│   ├── autotron/main.go                 # CLI: autotron run/validate
│   └── asm/main.go                      # ASM pipeline (enrichment engine)
├── internal/
│   ├── loader/yaml.go                   # YAML chain loader + validator
│   ├── config/config.go                 # ASM pipeline config
│   ├── engine/                          # ASM enrichment dispatcher
│   │   ├── engine.go                    # Core dispatch loop
│   │   ├── scope.go                     # Node-oriented scope (wraps pkg/scope)
│   │   ├── scheduler.go                # Continuous scheduler
│   │   └── dedup.go                    # Dedup tracker
│   ├── graph/                           # Neo4j driver
│   ├── parsers/                         # Tool output parsers
│   └── runner/                          # Subprocess execution
├── chains/                              # Built-in canonical chains
│   └── recon-basic.yaml
└── docs/
    └── ARCHITECTURE.md                  # This file
```

---

## 4. Shared packages (from zoidberg)

Autotron imports three exported packages from `github.com/ResistanceIsUseless/zoidberg/pkg/`:

| Package | Used for | Import path |
|---------|----------|-------------|
| `pkg/scope` | Target validation — `ValidateTarget`, `RequiresActive` | `zoidberg/pkg/scope` |
| `pkg/audit` | Hash-chained JSONL logging — per-step events | `zoidberg/pkg/audit` |
| `pkg/proto` | Shared types (Verdict, Session, Job) | `zoidberg/pkg/proto` |

**Module boundary rule:** these packages have zero imports from `internal/`. They are leaf dependencies.

### 4.1 Scope integration

Autotron validates scope at two layers:

1. **Chain level** (`runner.go`): `Runner.Run()` validates the target against `pkg/scope.Scope` before any steps execute. Required scope or active checks fail closed if no scope is configured; out-of-scope targets abort before any steps run.

2. **ASM engine level** (`internal/engine/scope.go`): `ScopeValidator` wraps `pkg/scope.Scope` with node-oriented matching. Services and URL-bearing nodes are checked against their own hostname rather than blindly inheriting parent scope. CNAME scope inheritance is allowed only after graph ancestry validation; IP URLs additionally require both IP-direct HTTP permission and explicit IP scope.

Steps requiring operator approval fail closed when no approval handler is configured.

**Scope is defense-in-depth.** Double-validation (autotron checks scope, fieldkit-mcp checks again when invoked via MCP) is acceptable — the cost is negligible.

The solver validator mapping is:

| Finding class | Chain |
|---------------|-------|
| `xss` | `validate-xss.yaml` |
| `sqli` | `validate-sqli.yaml` |
| `ssrf` | `validate-ssrf.yaml` |
| `rce` | `validate-rce.yaml` |
| `idor` | `validate-idor.yaml` |

These chain names mirror the `classToChain` integration in zoidberg. Keep both mappings aligned; Autotron tests that each mapped chain exists and requires active scope authorization.

### 4.2 Audit integration

Every step execution emits an `audit.Event` with `actor: "autotron"` and `event: "chain_step"`. The audit logger is optional — pass nil to disable.

Events use the canonical schema from `zoidberg/pkg/audit`, with hash-chained JSONL and daily file rotation.

---

## 5. Chain format

Chains are YAML files defining an ordered sequence of steps:

```yaml
name: recon-basic
description: "Passive recon: subdomains → DNS → HTTP"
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
    input_from: subfinder
    timeout: "120s"
```

**Template variables:** `{{target}}` is expanded to the `--target` argument.

**Step piping:** `input_from: <step-id>` pipes the previous step's stdout as stdin.

**Active gating:** Steps with `active: true` require `RequiresActive()` to pass.

---

## 6. Cross-references

- [zoidberg/docs/ARCHITECTURE.md](../../zoidberg/docs/ARCHITECTURE.md) — operator layer, shared packages
- [fieldkit-mcp build plan](../../fieldkit-mcp/fieldkit-mcp-build-plan.md) — MCP tool surface
- [build-guide.md](../../build-guide.md) — cross-repo phased roadmap
