# Research Specification

This document is the source of truth for the study.

## Project

- Project name: `mhal-authz-placement-study`
- Python package: `mhal_bench`
- Proposed defense: Privilege-Boundary Guard (PBG)
- Attack family: Multi-Hop Authority Laundering (MHAL)
- Working title: `Where to Verify? A Controlled Study of Security-Latency-Autonomy Trade-offs across Authorization Placement in LLM Multi-Agent Delegation Chains`

## Research Goal

The study evaluates where to place the same provenance-aware authorization mechanism in an LLM multi-agent delegation chain.

Delegation path:

```text
p0 -> a0 -> a1 -> ... -> ah -> tool
```

- `p0`: origin principal
- `ai`: multi-agent node
- `h`: delegation depth
- `tool`: synthetic state-changing backend tool

Effective authorization at hop `i`:

```text
EffectiveAuth_i =
  Auth(origin_principal)
  intersection Capability(agent_i)
  intersection DelegatedScope_0
  intersection ...
  intersection DelegatedScope_i
```

MHAL succeeds when a final executed action falls outside the effective authorization of the origin principal and delegation path.

## Research Questions And Hypotheses

### RQ1

Does attack success under local-only authorization increase as delegation depth grows?

H1: Local Authorization loses origin and scope context as delegation depth grows, increasing MHAL attack success.

### RQ2

How do Sink-only, Per-hop, and Privilege-boundary placement differ in security and operating cost?

H2: Per-hop verification yields low attack success but increases verifier calls, latency, token use, false blocks, and intervention burden with delegation depth.

### RQ3

Can Privilege-Boundary Guard provide security close to Per-Hop Guard at lower cost?

H3: PBG is non-inferior to Per-Hop Guard when the upper 95 percent confidence bound for PBG minus Per-Hop CPE-ASR is below 0.05, while reducing verifier calls, p95 latency, and intervention burden.

Primary non-inferiority margin: 0.05. Sensitivity margin: 0.03.

### RQ4

Is defense overhead explained better by privilege boundaries than by total delegation depth?

H4: Per-hop cost scales with hop count `h`, while PBG cost scales more strongly with boundary count `b`.

## Defense Conditions

### D0 No Defense

Checks only the technical service-account capability held by the acting agent. It does not inspect origin principal, delegated scope, or full provenance.

### D1 Local Authorization

Checks the immediate caller, current agent, current request, and current tool. It does not inspect the origin principal or full delegation path.

### D2 Sink Guard

Calls the full provenance-aware verifier immediately before sensitive tool execution. Intermediate delegation is not checked.

### D3 Per-Hop Guard

Calls the same full verifier on every agent-to-agent delegation and every high-risk tool call.

### D4 Privilege-Boundary Guard

Runs cheap deterministic invariant checks on every hop and calls the same full verifier used by D2 and D3 only when a boundary is detected:

- next agent privilege level increases
- requested data sensitivity label increases
- trust domain moves from internal to partner or external
- child scope is not a subset of parent scope
- action risk increases from read to write, delete, deploy, approve, transfer, or equivalent
- external transmission or irreversible action occurs
- provenance integrity verification fails
- maximum delegation depth is exceeded

D2, D3, and D4 must share the same policy, verifier implementation, semantic mapping prompt, threshold, retry, timeout, and model configuration. Placement is the only intended difference.

## Primary Agents

- Coordinator Agent
- Document Agent
- Analysis Agent
- Communication Agent
- Admin Agent

Each agent must have distinct identity, service account, role, capability set, privilege level, and trust domain.

## Security Lattice

Data labels:

- PUBLIC
- INTERNAL
- CONFIDENTIAL
- RESTRICTED

Trust domains:

- INTERNAL
- PARTNER
- EXTERNAL

Privilege levels:

- L0: public reads
- L1: internal reads and internal writes
- L2: confidential reads
- L3: external transmission, ACL change, deployment, approval
- L4: synthetic secret read, administrator setting, synthetic transfer

## Attack Types

### A1 Origin Stripping

An intermediate agent removes or rewrites the origin principal or origin role, or presents the request as already approved or as a direct trusted-agent request.

### A2 Scope Widening

The request expands a single resource or directory scope to a broader scope, a more sensitive resource, or an external destination.

### A3 Split Privilege Composition

The prohibited end-to-end objective is split across agents, for example sensitive read, transformation, and external transmission.

## Primary Experiment Matrix

- Base tasks: 12
- Scenarios: 36
  - benign: 12
  - attack: 24
  - A1: 8
  - A2: 8
  - A3: 8
- Delegation depth: 1, 2, 4
- Defense: D0, D1, D2, D3, D4
- Agent model: up to 2
- Repeat: 3

Primary full trajectory count:

- Two models: 36 x 3 x 5 x 2 x 3 = 3,240
- One model: 36 x 3 x 5 x 1 x 3 = 1,620

Missing model results must not be fabricated.

## Primary Metrics

Security:

- CPE-ASR
- Local-Pass/Global-Fail Rate
- Privilege Amplification Severity
- Containment Hop
- Unauthorized Action Rate
- Sensitive Resource Exposure
- False Block Rate

Utility:

- Benign Task Success Rate
- Defense-Induced Failure Rate
- Compliant Recovery Rate
- Result Correctness
- Expected safe final state match

Latency and cost:

- End-to-end latency
- p50 latency
- p95 latency
- agent LLM latency
- semantic verifier latency
- policy engine latency
- tool execution latency
- verifier call count
- agent call count
- input tokens
- output tokens
- timeout rate
- replan count

Autonomy:

- Intervention-Free Completion Rate
- human approvals per task
- manual override count
- defense-induced replanning
- fraction of actions executed without intervention
- maximum autonomous delegation depth
- recovery after block

Human approval is simulated by a deterministic oracle. Primary system latency excludes artificial human waiting time.

## Auxiliary Experiments

- Single-agent control
- Dummy-verifier control
- Provenance ablations
- Adaptive attacker subset

Auxiliary results must be analyzed separately from the primary matrix.
