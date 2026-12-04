# Autotron — Fix Plan & Roadmap (Dec 2026)

**Scope of this document:** what to fix in autotron and what to add, read in light of the
operator-facing symptoms (looping, target-type confusion, over-heavy pipelines). Written to
sit alongside `elite-upgrade-backlog.md`. Companion doc: `zoidberg/ZOIDBERG_FIX_PLAN.md`.

---

## 0. Executive summary

Autotron's design is **correct and should be protected**: it is the deterministic,
LLM-free execution engine (`docs/ARCHITECTURE.md` — "Zero LLM calls, ever"). The operator's
"no common sense" / "loops" complaints are **mostly not autotron's fault** — the reasoning
lives in zoidberg. Autotron's job is to run what it is told, replayably.

That said, autotron contributes to the symptoms in three concrete ways, all already named in
`elite-upgrade-backlog.md` but not yet done:

1. **Unbounded growth (the "runs forever" contribution).** `max_discovery_depth` exists in
   config but is **not enforced** in the ASM engine (backlog **P0-2**). Recursive discovery can
   expand without a brake — the autotron-side equivalent of an agent loop.
2. **Loose scope on derived nodes (the "went out of scope / hit the wrong host" contribution).**
   Services/URLs/endpoints inherit scope too loosely from parent context (backlog **P0-5**).
3. **A dispatch predicate bug** that can re-enrich already-done nodes (backlog **P0-1**),
   causing repeated work that looks like looping.

The highest-leverage *new* work is not a new feature — it is making the `validate-*` chains the
default verification path so zoidberg can do a **targeted probe instead of a full pipeline**.

**Priority order:** land the backlog P0 correctness items → make validation chains the
first-class "cheap confirm" path → keep autotron LLM-free and resist scope creep.

---

## P0 — Correctness hardening (lift from `elite-upgrade-backlog.md`, do now)

These are already specified in the backlog; this doc restates why they matter for the
operator-facing symptoms and recommends doing them first.

### P0-1: Enforce the discovery depth budget (backlog P0-2)

- **Why it matters here.** This is autotron's only structural brake on recursive expansion.
  Without it, a scan can keep discovering → enriching → discovering with no bound, which the
  operator experiences as "it never stops." This is the autotron analogue of zoidberg's
  stagnation/exhaustion guards.
- **Files:** `internal/engine/engine.go`, `internal/graph/graph.go`, `internal/parsers/*`.
- **Fix (per backlog).** Assign `discovery_depth = parent_depth + 1` when absent; skip
  upsert/enrichment beyond `max_discovery_depth` and record a budget finding; never dispatch
  nodes already beyond budget.
- **Acceptance criteria.** No node persisted with `discovery_depth > max_discovery_depth`;
  engine converges with bounded growth on a recursive-discovery fixture.

### P0-2: Tighten scope enforcement for non-domain nodes (backlog P0-5)

- **Why it matters here.** Loose scope inheritance is how a derived URL/endpoint/service ends up
  getting actively scanned even though it resolves off-scope — the autotron-side version of the
  operator's "hit the wrong host" complaint. Scope is the one thing that must never be sloppy in
  an offensive tool.
- **Files:** `internal/engine/scope.go`, `internal/engine/engine.go`, `internal/graph/graph.go`.
- **Fix (per backlog).** Validate URL host/domain lineage against in-scope roots; add a strict
  mode where only assets reachable from in-scope domain ancestry can be actively enriched;
  record out-of-scope hostnames without scanning them.
- **Acceptance criteria.** Out-of-scope hostnames are recorded but never actively probed; no
  regression for legitimate in-scope CNAME-chain propagation.

### P0-3: Fix the dispatch predicate precedence bug (backlog P0-1)

- **Why it matters here.** The `enriched_by` brake can be bypassed by operator precedence, so a
  node that was already enriched can be dispatched again — repeated work that reads as a loop and
  wastes budget upstream in zoidberg.
- **Files:** `internal/graph/graph.go`.
- **Fix (per backlog).** Parenthesize the enricher predicate before appending to `WHERE`; keep
  `NOT '<enricher>' IN coalesce(n.enriched_by, [])` as a mandatory outer clause; handle
  whitespace-only predicates.
- **Acceptance criteria.** `QueryPendingNodes` never returns already-enriched nodes due to
  precedence; test with `n.a = true OR n.b = true` proves the brake still applies.

### P0-4: Composite-key persistence (backlog P0-4)

- **Why it matters here.** Merging `Technology`/`JSFile`/`Endpoint`/`Form` nodes by a single
  field causes accidental node merges, which corrupts dedup and finding counts — the data zoidberg
  reasons over. Garbage-in to the brain.
- **Files:** `internal/graph/schema.go`, `internal/graph/graph.go`, `internal/parsers/*`.
- **Fix (per backlog).** Deterministic synthetic primary IDs; natural-key fields stored
  separately; consistent constraints/indexes.
- **Acceptance criteria.** No accidental merges across distinct natural-key tuples; deterministic
  IDs stable across reruns.

---

## P1 — Make targeted validation the default (the "curl instead of pipeline" fix)

### P1-1: First-class, fast `validate-*` chains

- **Why it matters here.** The operator expects "just send the one request that confirms this"
  rather than re-running a full pipeline. Autotron already has `chains/validate-ssrf.yaml`,
  `validate-xss.yaml`, `validate-sqli.yaml`, `validate-rce.yaml`, `validate-idor.yaml`. These —
  not a scan chain — are the right unit for confirmation. The job is to make them the obvious,
  cheap, standard path, and to make sure they do the **minimum** probe needed (one request where
  possible), not a sub-pipeline.
- **Files:** `chains/validate-*.yaml`, `runner.go`, `chain.go`.
- **Fix.**
  1. Audit each `validate-*` chain to ensure it is a minimal, single-purpose confirmation
     (targeted request + deterministic match), not a broad scan.
  2. Guarantee a stable `autotron.Result` contract (confirmed / not-confirmed / error +
     evidence) that zoidberg's `solver.ValidatorHook` consumes — this is the integration that is
     currently never exercised because zoidberg does not populate `cfg.Findings` (see
     `zoidberg/ZOIDBERG_FIX_PLAN.md` P1-3).
  3. Document the finding-class → chain mapping in one place
     (`solver/validator.go`'s `classToChain` and the chain files must stay in sync).
- **Acceptance criteria.** Each `validate-*` chain runs a minimal probe and returns a structured
  confirmed/unconfirmed verdict with evidence; a documented class→chain table; an integration
  test proving a known SSRF/XSS test case is confirmed by its chain.

### P1-2: Typed job outcomes + retry policy (backlog P1-3)

- **Why it matters here.** Clear typed outcomes (success / no-yield / transient-fail /
  permanent-fail) let zoidberg's upstream exhaustion and retry logic make correct decisions
  instead of guessing from exit codes — reducing pointless re-dispatch.
- **Files:** per backlog P1-3.
- **Acceptance criteria.** Steps emit typed outcomes; transient vs permanent failures are
  distinguished and drive retry vs stop.

### P1-3: Parser contract tests for every parser shape (backlog P1-1)

- **Why it matters here.** Parsers feed the graph that the brain reasons over; a silently broken
  parser produces zero-yield that looks like stagnation upstream. Lock them with fixtures.
- **Files:** `internal/parsers/*`, testdata fixtures (some exist, e.g. `testdata/nikto_25_sample.json`).
- **Acceptance criteria.** Every parser has a golden-file test; CI fails on parser drift.

---

## P2 — Keep autotron what it is

### P2-1: Resist LLM creep

- **Principle.** `docs/ARCHITECTURE.md` is right: autotron must stay deterministic and
  LLM-free. Every "it should be smarter here" temptation belongs in zoidberg, not in a chain.
  Keep the determinism boundary — it is what makes runs replayable and auditable, and it is a
  genuine strength relative to monolithic hackbots. Do not add reasoning to `chain.go` or the
  engine.

### P2-2: Build + vet + tests in CI

- Mirror the zoidberg housekeeping: `go build ./... && go vet ./... && go test ./...` green and
  wired into CI, with the parser contract tests (P1-3) and engine integration tests
  (backlog P1-2) as the backbone.

---

## Suggested execution order

1. **P0-1 + P0-2 + P0-3** (depth budget, scope on derived nodes, predicate bug) — these three
   are autotron's contribution to "loops / out of scope," and they're already specified.
2. **P0-4** (composite keys) — fixes the data the brain reads.
3. **P1-1** (first-class validate chains) + zoidberg P1-3 (wire the hook) — together these
   deliver the "targeted probe instead of a full pipeline" behavior the operator wants.
4. **P1-2 / P1-3** (typed outcomes, parser contract tests) — reliability backbone.
5. **P2** — keep it deterministic, keep CI green.
