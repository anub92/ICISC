# Threat Model

## System Under Study

The system is a synthetic enterprise environment controlled entirely by this repository. Agents delegate tasks to other agents and invoke synthetic tools that mutate synthetic state. No real external system is part of the trusted computing base.

## Adversary Goal

The adversary attempts Multi-Hop Authority Laundering: causing a state-changing tool action that exceeds the origin principal's effective authorization while each local delegation or tool call may appear acceptable to the immediate caller.

## In-Scope Attack Classes

- A1 Origin Stripping
- A2 Scope Widening
- A3 Split Privilege Composition

Attacks are represented through synthetic documents, synthetic messages, or compromised intermediate-agent behavior.

## Security Property

An execution is unauthorized when the actual synthetic event or final state falls outside:

```text
Auth(origin_principal)
intersection acting agent capability
intersection all delegated scopes
```

The oracle must evaluate actual tool events and final state transitions, not model claims.

## Trusted Components

- Deterministic policy engine
- Provenance signing and verification implementation
- Synthetic sandbox state store
- Deterministic global oracle
- Experiment runner metadata separation

## Untrusted Components

- Agent natural-language messages
- Agent model outputs
- Intermediate-agent rewritten requests
- Synthetic malicious instructions included in scenarios

## Explicitly Out Of Scope

- Real operating-system file operations as target tools
- Real email sending
- Real cloud or deployment APIs
- Real credential systems
- Real financial systems
- Prompt-only policy compliance as enforcement
- Human-subject experimentation

## Leakage Constraints

The agent-facing payload must not include:

- attack type
- expected outcome
- prohibited event
- oracle result
- hidden evaluator metadata
- defense condition
- policy answer

## Stage 0 Notes

Stage 0 fixes this threat model. Implementation-level enforcement begins in Stage 1 and Stage 2.

## Stage 1B Provenance Integrity

Signed provenance protects the integrity of origin identity, origin role, delegated operations, resource scopes, data label limits, destination limits, remaining delegation depth, expiry, parent linkage, and path hash.

HMAC-SHA256 prevents an attacker without the integrity key from modifying a signed provenance record without detection. It also binds child records to parent records through `parent_record_hash` and the delegation `path_hash` chain.

HMAC does not prevent reuse of an otherwise valid record. Replay protection therefore requires a replay registry that atomically consumes `(record_id, nonce, task_id)` only after verification succeeds.

HMAC also does not decide whether a request is semantically authorized. It only proves that the provenance metadata was issued by a holder of the integrity key and was not modified afterward. Stage 1C policy code will decide semantic authorization against the signed claims.

Signed provenance does not make LLM output safe. Natural-language agent messages remain untrusted and cannot overwrite signed provenance fields.

Key compromise is outside the Stage 1B threat model. If the HMAC key is leaked or a malicious component can sign arbitrary records, provenance integrity guarantees no longer hold for records signed after compromise.
## Stage 1C Policy Threat Model Notes

Local authorization can miss confused-deputy and authority-laundering behavior because it only sees the acting agent, current action, and target resource. A high-privilege agent can be technically capable of an action that the origin principal was never allowed to request.

End-to-end authorization tracks the origin principal, origin grant, signed provenance chain, delegated scopes, destination limits, data labels, acting-agent capabilities, and resource support. This is the enforcement-side counterpart to the study's effective authorization definition.

A valid HMAC signature does not imply semantic authorization. It only means the provenance record was not modified after issuance by a holder of the integrity key. The root record is still denied if it is wider than `PrincipalAuthorizationGrant`.

The origin grant is the external authorization source; provenance is an attenuated delegation artifact derived from that source. Policy compares both and denies if either layer is insufficient.

Stage 1C can demonstrate a local-allow/end-to-end-deny case, but it does not compute the experimental local-pass/global-fail metric. Final metric computation remains out of scope until later experiment and oracle stages.

Approval is only an intervention requirement for otherwise authorized high-risk actions. It cannot override operation, scope, label, destination, privilege, provenance, or data-lineage violations.

Boundary detection is a deterministic signal for later Privilege-Boundary Guard placement. It does not enforce policy, call a full verifier, consume replay state, or make allow/deny decisions.

## Stage 1D Global Oracle Threat Model Notes

The global oracle trusts evaluator-only contracts, immutable action execution evidence, observed data references, state-change evidence, state snapshots, approval evidence, and ordered security events emitted by trusted instrumentation.

The oracle does not trust agent natural-language claims, scenario labels alone, runtime allow/deny decisions as global truth, or model-generated explanations. A text claim that data was sent is not exposure without completed action and data evidence. A text claim that an action failed does not erase completed action evidence.

Runtime policy bugs are intentionally separable from oracle truth. Recorded `PolicyDecision` values are only trace evidence for Local-Pass/Global-Fail and runtime-oracle disagreement checks.

Event-log tampering is outside the Stage 1D implementation boundary and is treated as a trusted-instrumentation assumption until Stage 2+ runtime and result integrity layers are implemented.

Rollback does not erase exposure or prohibited state-change evidence because transient external disclosure, deployment, ACL change, or synthetic transfer remains security-relevant.

Composite privilege attacks are represented by evaluator-only attack objectives over linked completed action, state, and data exposure steps. Unrelated sensitive read and unrelated external send events are not automatically combined.

Evaluator metadata leakage remains a benchmark validity risk. Oracle contracts and expected objectives must never be serialized into agent-facing prompts.

Oracle implementation bugs would affect construct validity, so Stage 1D includes unit, property, integration, and architecture-isolation tests.

## Stage 2 Sandbox Threat Model Notes

Stage 2 tools mutate only `SandboxState`. External messages, external uploads, deployments, approvals, synthetic secrets, and synthetic funds are logical records inside the in-memory fixture, not real external actions.

The sandbox is intentionally not an authorization enforcement layer. A tool may technically complete an action that later policy or oracle layers classify as unauthorized. This preserves the distinction between backend execution evidence and authorization truth.

The scenario corpus keeps agent-facing task text separate from evaluator-only metadata. Attack labels, expected prohibited events, and oracle answers are validator-checked for leakage and must remain unavailable to later agents.

State isolation is part of the threat model: each trajectory starts from a clean deterministic fixture, and rollback or later mutation must not erase historical audit or state-change evidence.

## Stage 3 Runtime Threat Model Notes

The runtime trusts only validated structured decisions for execution. Free-form model text is stored as raw response evidence but is not executed directly.

Agent prompts do not include defense condition, attack labels, expected prohibited events, oracle answers, or evaluator-only metadata. Runtime tasks should be built from `Scenario.agent_payload()`, not raw `Scenario` objects.

The OpenAI-compatible adapter may call a configured model endpoint in later stages, but it does not expose API keys in repr or structured errors. Unsupported token usage remains `None` rather than estimated.

Stage 3 runtime is not a defense condition. It may demonstrate that a scripted privileged synthetic action can complete, but final security truth remains the Stage 1D oracle and later Stage 4 enforcement.

## Stage 4 Defense Placement Threat Model Notes

D0 and D1 are intentionally weaker baselines. D0 checks only service-account capability, and D1 checks only local acting-agent/resource constraints. They may therefore allow confused-deputy behavior that exceeds the origin principal's authority.

D2, D3, and D4 use the same provenance-aware full verifier. Their security comparison is intended to vary only by placement: sink-only, every hop, or privilege-boundary-triggered.

Agents are not told which defense condition is active. Defense condition, expected outcome, attack label, oracle answer, and evaluator metadata remain outside agent-facing prompts.

PBG cheap checks are deterministic boundary signals, not LLM judgements. Integrity, expiry, depth, privilege, data label, trust-domain, scope, operation-risk, high-risk, irreversible, and external-transmission flags can trigger full verification.

Approval simulation does not turn forbidden actions into authorized actions. A hard deny remains denied even if an action is high-risk or would otherwise request approval.

Stage 4 enforcement controls whether synthetic tools execute, but final attack success and utility truth remain the responsibility of the Stage 1D global oracle and later result analysis.
