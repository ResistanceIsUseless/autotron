# Staged Enricher Enable Plan

This runbook describes a safe way to move from the current baseline to broader coverage without overwhelming runtime, introducing noisy findings too early, or breaking parser/tool compatibility.

## Current Baseline

At the time of writing, `configs/enrichers.yaml` has:

- `85` total enrichers
- `19` enabled
- Core path already active: Domain -> DNS -> Ports -> HTTP -> Crawl -> JS -> Nuclei/Nikto

### What is already working well

- DNS-first HTTP flow
- Subdomain-centric port scanning
- Nmap service follow-up + TLS cert checks
- Web crawling (`webscope`, `katana`, `gau`)
- JS analysis (`jsrecon`)
- Nuclei + Nikto in baseline

### Current operational bottleneck

- `nmap_http_scripts` on some `:80` targets can hit long retries/timeouts.

Before enabling more active checks, keep an eye on queue health and iteration duration.

---

## Rollout Principles

1. Enable in small batches (3-6 enrichers), not all at once.
2. Prefer passive/high-signal enrichers first.
3. Gate each stage with measurable checks (runtime, finding quality, parser health).
4. Keep rollback simple (`asm profile --disable` or flip `enabled: false`).
5. Do not add new heavy probes until the prior stage is stable for at least one full run.

---

## Stage 0 - Stabilize Current Baseline

Goal: remove obvious runtime friction before expanding.

Actions:

- Watch repeated timeout offenders in logs (`nmap_http_scripts` on specific services).
- Consider reducing/segmenting heavy checks if queue latency spikes.
- Confirm these are stable for a full run:
  - `webscope_crawl`
  - `jsrecon_analyze`
  - `nuclei_tech`
  - `nuclei_network`
  - `nikto_scan`

Exit criteria:

- No parser fatal loops.
- Timeouts are bounded and do not stall convergence.

---

## Stage 1 - Passive Intelligence Expansion (Low Risk)

Recommended profile:

```bash
./asm profile --name passive-plus --apply
```

Enables passive/dataset-based enrichers (search, internet-wide intel, repo intel, cloud posture, mail posture) with lower active probing risk.

Why now:

- Increases discovery breadth with minimal scan pressure.
- Adds high triage value for external exposure and leak signal.

Validation gate:

- `./asm validate -c configs/asm.yaml -e configs/enrichers.yaml --strict-tools`
- One full scan on known target, then review:
  - Top findings relevance
  - False-positive rate
  - Runtime increase vs baseline

Rollback:

```bash
./asm profile --name passive-plus --apply --disable
```

---

## Stage 2 - Auth + API Surface Depth (Medium Risk)

Recommended profile:

```bash
./asm profile --name auth-api --apply
```

Focus:

- OpenAPI/GraphQL surface
- Auth/identity metadata posture
- AuthZ heuristic checks

Why now:

- Builds actionable attack surface map before deep active fuzzing.

Validation gate:

- Check Endpoint growth quality (new API paths are real and reachable).
- Confirm auth findings are actionable, not just informational noise.

Rollback:

```bash
./asm profile --name auth-api --apply --disable
```

---

## Stage 3 - Advanced Web Probes (Higher Active Risk)

Recommended profile:

```bash
./asm profile --name advanced-web --apply
```

Includes:

- Desync, cache poisoning, WAF diff, SSRF gadget, IDOR mapping, CSRF policy checks
- (`nikto_scan` is also part of this profile, but already enabled by default)

Why later:

- Higher runtime and noise potential.
- Better after URL/endpoint inventory is mature.

Validation gate:

- Compare finding quality over one full run:
  - New critical/high count
  - Verified vs tentative ratio
  - Timeouts and retries impact

Rollback:

```bash
./asm profile --name advanced-web --apply --disable
```

---

## Stage 4 - Selective Heavy Scanners (Opt-In, Case-by-Case)

Do **not** bulk-enable everything in the "disabled" list. Pick only what adds value for your targets and toolchain.

Candidates to evaluate individually:

- `wapiti_scan`
- `dalfox_xss`
- `corsy_cors`
- `arjun_params`
- `gospider_crawl`
- `feroxbuster_brute`
- `ffuf_fuzz`
- `gowitness_shot` + `screenshot_cluster`

Approach:

1. Enable one (or two) enrichers.
2. Run one scan.
3. Evaluate signal/noise/runtime.
4. Keep or disable.

---

## Tool Availability Checklist

Before each stage:

```bash
./asm validate -c configs/asm.yaml -e configs/enrichers.yaml --strict-tools
```

If strict validation fails, either:

- Install missing binaries, or
- Keep those enrichers disabled.

---

## Suggested Immediate Next Step

For your current setup, the most efficient next move is:

1. Stage 1 (`passive-plus`) on one production-like domain.
2. Compare runtime and finding quality against baseline.
3. If stable, proceed to Stage 2 (`auth-api`).

This keeps risk low while expanding useful coverage significantly.
