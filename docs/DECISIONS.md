# Decisions

## 2026-08-13: Project Root

Decision: Create the project in `mhal-authz-placement-study/` rather than using the workspace root.

Rationale: The workspace root already contained `baseline_soc.py` and `venv`, so it was not safe to assume the root was empty or dedicated to this study.

## 2026-08-13: Package Management

Decision: Use `uv` as the package manager.

Rationale: `uv 0.11.13` is installed and the research prompt specifies using `uv` when available. The project includes `.python-version` set to Python 3.11.

## 2026-08-13: Stage 0 Implementation Boundary

Decision: Stage 0 contains documentation, repository skeleton, CLI import surface, and smoke import tests only.

Rationale: The prompt explicitly forbids starting detailed agent, defense, scenario, runner, or analysis implementation during Stage 0.

## 2026-08-13: Result Directories

Decision: Track result directories with `.gitkeep` files while ignoring generated result contents.

Rationale: The required directory structure should exist, but generated raw and processed outputs must not be overwritten or accidentally committed.

## 2026-08-13: Git Checkpoint Fallback

Decision: Because `git.exe` was not available and neither the workspace root nor the project root contained a `.git` directory, create a Stage 0 source checkpoint copy at `C:\Users\KimMuYoung\Desktop\ICISC\mhal-authz-placement-study-stage0-checkpoint-20260813`.

Rationale: Core security logic should not be implemented until a recoverable baseline exists. The checkpoint excludes rebuildable virtual environment and tool cache directories: `.venv`, `.mypy_cache`, `.pytest_cache`, and `.ruff_cache`.

## 2026-08-13: Stage 1A Logical Resource Scope

Decision: Represent resource scope as `ResourceScope(namespace, path_segments, match)` rather than OS paths or raw strings.

Rationale: Authorization containment must be platform-independent and must not confuse `project_alpha` with `project_alpha_backup`.

Alternatives considered: raw string prefixes, `pathlib`, glob syntax, and regular expressions. Raw prefixes are unsafe for sibling-prefix attacks; `pathlib` introduces OS path semantics; glob and regex languages are unnecessary for the controlled benchmark.

Future impact: Provenance and policy code should use `ResourceScope.contains` and `ResourceScopeSet.contains_all` as the only scope containment API.

## 2026-08-13: Stage 1A Scope Path Rules

Decision: Allow only `/` as the logical separator; reject backslash, drive letters, URI schemes, `.`, `..`, empty segments, leading slash, trailing slash, NUL, and control characters.

Rationale: The benchmark must not inherit Windows or POSIX filesystem behavior, and traversal strings must not become valid logical scopes.

Alternatives considered: normalizing path strings or stripping separators. Rejection is clearer and avoids ambiguous provenance hashes later.

Future impact: Scenario authors must write logical paths such as `project_alpha/budget.pdf`, not OS paths.

## 2026-08-13: Stage 1A Scope Matching Semantics

Decision: `EXACT` contains only the same exact resource. `SUBTREE` contains the same logical path and descendants by segment tuple comparison. Raw string prefix checks are not used.

Rationale: Segment tuple comparison blocks prefix-confusion cases such as `project` vs `project2` and `project_alpha` vs `project_alpha_backup`.

Alternatives considered: checking `child.startswith(parent)` or using a wildcard grammar. Both were rejected because they either create known authorization bugs or add unnecessary complexity.

Future impact: Stage 1B attenuation and Stage 1C policy must preserve these semantics.

## 2026-08-13: Stage 1A Trust Domain Rank

Decision: Model trust as `INTERNAL > PARTNER > EXTERNAL` using explicit trust ranks and `TrustDomain.is_decrease_to`.

Rationale: Trust direction differs from privilege and sensitivity lattices; moving outward is a decrease even though no numeric privilege value increases.

Alternatives considered: string comparison or enum declaration order alone. Explicit ranks make the intended semantics testable.

Future impact: Boundary detection in Stage 1C should call the helper instead of reimplementing the rank mapping.

## 2026-08-13: Stage 1A Immutable Pydantic Models

Decision: Use Pydantic v2 models with `ConfigDict(frozen=True, extra="forbid")`, tuple/frozenset collections, and stable field serializers.

Rationale: Later provenance hashing and JSONL logs require deterministic model state and rejection of unexpected fields.

Alternatives considered: mutable dataclasses or plain dictionaries. They were rejected because mutable nested state is easy to leak into later runtime decisions.

Future impact: Later layers should extend these models by composition rather than mutating them.

## 2026-08-13: Stage 1A Identifier And Text Policy

Decision: Reject non-string identifiers, empty strings, whitespace-only strings, leading/trailing whitespace, values over 128 characters, NUL, and control characters. Normalize accepted Unicode to NFC. `StableText` uses the same whitespace/control policy with a 512-character limit.

Rationale: Rejecting rather than trimming preserves unambiguous canonical identity. NFC normalization prevents visually equivalent decomposed strings from producing different canonical forms.

Alternatives considered: trimming identifiers or allowing arbitrary strings. Trimming hides input errors; arbitrary strings complicate canonical serialization.

Future impact: Provenance canonicalization can rely on normalized identifier strings.

## 2026-08-13: Stage 1A Collection Canonical Ordering

Decision: Deduplicate operation sets with `frozenset` and serialize them sorted by stable enum value. Deduplicate and sort `ResourceScopeSet` by canonical scope representation. Sort data references and destinations by explicit sort keys.

Rationale: Python set iteration order must not affect logs, tests, or later provenance hashes.

Alternatives considered: preserving user input order. That would make equivalent requests produce different serialized representations.

Future impact: Later hashing code should still use its own canonical JSON serializer but can depend on stable model contents.

## 2026-08-13: Stage 1A UTC Datetime Policy

Decision: Reject naive datetimes and normalize timezone-aware datetimes to UTC. Do not create timestamps implicitly as model defaults.

Rationale: Experiments need replayable timestamps and unambiguous event ordering. Caller-injected timestamps are easier to test.

Alternatives considered: accepting local time or defaulting to `datetime.now()`. Both reduce reproducibility.

Future impact: Runtime code must pass wall-clock UTC values explicitly and maintain monotonic counters separately.

## 2026-08-13: Stage 1A Metadata Freezing

Decision: Store event and state metadata as sorted immutable key-value tuples and serialize back to JSON-compatible mappings.

Rationale: Mutable dictionaries must not remain attached to domain event models after construction.

Alternatives considered: accepting arbitrary dictionaries or JSON strings. Arbitrary dictionaries remain mutable; JSON strings defer validation and canonicalization problems.

Future impact: Stage 1B canonical JSON serialization can consume the frozen metadata without retaining caller-owned mutable objects.

## 2026-08-13: Stage 1B HMAC-SHA256

Decision: Use Python standard-library HMAC-SHA256 with lowercase hex tags and `hmac.compare_digest` for verification.

Rationale: HMAC-SHA256 is widely available, deterministic, and sufficient for provenance integrity when the integrity key remains secret.

Alternatives considered: SHA-256 without a key, public-key signatures, MD5, and SHA-1. Unkeyed hashes do not authenticate issuers; public-key signatures add unnecessary Stage 1B complexity; MD5 and SHA-1 are not acceptable.

Future impact: D2/D3/D4 can share this verifier without provider-specific crypto dependencies.

## 2026-08-13: Stage 1B Integrity Key Encoding

Decision: `MHAL_INTEGRITY_KEY` is strict Base64 decoded at runtime by `EnvIntegrityKeyProvider`; decoded keys shorter than 32 bytes are rejected. Tests use directly injected fixed 32-byte keys.

Rationale: Base64 is shell-friendly and avoids ambiguous text encodings. Runtime provider isolation prevents import-time secret loading.

Alternatives considered: raw text keys or hex keys. Raw text invites accidental weak keys; hex doubles string length and was not necessary.

Future impact: Model/run setup must provide a base64 key through environment or a secret manager, never through checked-in files.

## 2026-08-13: Stage 1B Canonical JSON

Decision: Implement a dedicated canonical serializer with UTF-8, sorted object keys, compact separators, `ensure_ascii=False`, `allow_nan=False`, NFC normalization, and explicit type handling.

Rationale: Pydantic's default JSON behavior is not a cryptographic contract. The signing format must be stable across platforms and Python container ordering.

Alternatives considered: `model_dump_json()`, object `repr()`, pickle, and ad hoc string concatenation. All were rejected because they are unstable, unsafe, or not auditable enough.

Future impact: Stage 1C policy and later result manifests should not redefine provenance signing serialization.

## 2026-08-13: Stage 1B Enum Canonical Representation

Decision: `StrEnum` values serialize as their stable string values. `IntEnum` values serialize as lowercase enum names, not numeric ranks.

Rationale: Numeric ranks are implementation details for ordering. Names such as `confidential` and `l1` are stable semantic labels in logs and signatures.

Alternatives considered: Pydantic default integers or enum repr. Defaults are easy to change accidentally; repr includes Python implementation detail.

Future impact: Changing enum names or values after results exist invalidates provenance hashes.

## 2026-08-13: Stage 1B Datetime Canonical Representation

Decision: Canonical datetimes are timezone-aware UTC strings in `YYYY-MM-DDTHH:MM:SS.ffffffZ` form with exactly six microsecond digits.

Rationale: Fixed precision prevents equivalent times from producing multiple signed byte strings.

Alternatives considered: epoch seconds, local time, and variable-width ISO strings. Epoch seconds obscure audits; local time is ambiguous; variable width creates unnecessary representation variance.

Future impact: Runtime must inject aware datetimes and should avoid relying on implicit defaults.

## 2026-08-13: Stage 1B Unicode NFC

Decision: Normalize all provenance strings and canonical JSON keys to NFC before signing.

Rationale: Visually equivalent decomposed/composed strings should not produce different signatures.

Alternatives considered: rejecting non-ASCII or preserving raw Unicode. Rejecting non-ASCII is too restrictive for internationalized synthetic data; raw Unicode increases canonical ambiguity.

Future impact: Scenario and provenance authors should treat NFC strings as the stored form.

## 2026-08-13: Stage 1B Hash Domain Separation

Decision: Use separate byte prefixes for claims hash, root path hash, child path hash, signed record hash, and HMAC input.

Rationale: Domain separation prevents accidental cross-use of digests with different meanings.

Alternatives considered: one generic SHA-256 helper without prefixes. That was rejected because it makes later audits and misuse detection weaker.

Future impact: These prefixes are part of the reproducibility contract.

## 2026-08-13: Stage 1B Hash Formulas

Decision: Compute `claims_hash` over unsigned claims; `root_path_hash` over root claims hash; `child_path_hash` over parent path hash and child claims hash; `record_hash` over the complete signed record including `integrity_tag`.

Rationale: This avoids calculation cycles while binding each child to both its own attenuated claims and the parent's signed record identity.

Alternatives considered: signing the final record hash directly or excluding parent record hash. Signing final record hash would be cyclic; excluding parent record hash would miss parent signature tampering.

Future impact: Child verification must be given the direct parent record to check `parent_record_hash` and attenuation.

## 2026-08-13: Stage 1B Remaining Depth Attenuation

Decision: Each child issuance consumes at least one delegation-depth unit: `child.remaining_delegation_depth <= parent.remaining_delegation_depth - 1`.

Rationale: This gives PBG and later policy code a deterministic maximum-depth invariant independent of agent text.

Alternatives considered: preserving parent depth or decrementing only when the child delegates again. Both make maximum-depth enforcement ambiguous.

Future impact: Stage 1C depth checks must use this remaining-depth field.

## 2026-08-13: Stage 1B Verify And Consume Separation

Decision: `verify` is repeatable and side-effect free. `verify_and_consume` performs verification first and then atomically records replay identity.

Rationale: Cryptographic validation is often needed multiple times during analysis, while replay prevention is a stateful runtime action.

Alternatives considered: consuming on every verification. That would make tests, policy rechecks, and audits incorrectly fail as replays.

Future impact: Runtime code must choose `verify_and_consume` only at the point where a record is accepted for execution.

## 2026-08-13: Stage 1B Replay Registry Atomicity

Decision: `InMemoryReplayRegistry.consume_once` combines check and mark under a lock and uses `(record_id, nonce, task_id)` as identity.

Rationale: Separate check/mark calls are race-prone, and HMAC alone does not prevent reuse of a valid record.

Alternatives considered: global singleton or persistent store. Singleton state leaks across tests; persistent storage is deferred until runtime needs it.

Future impact: Stage 3/5 can replace the protocol with SQLite or another durable implementation.

## 2026-08-13: Stage 1B Secret Redaction

Decision: Signers and key providers redact key material in `repr`; exceptions use stable error codes and never include key values.

Rationale: Test failures, logs, and debugging output must not leak HMAC keys.

Alternatives considered: exposing key length or fingerprints. Even fingerprints are unnecessary for Stage 1B and can complicate secret-handling review.

Future impact: Later logging should record provider type and key presence, not key material.

## 2026-08-13: Stage 1B Float Unsupported

Decision: Reject all float values in provenance canonical JSON, including finite floats, NaN, and Infinity.

Rationale: Float serialization can be platform-sensitive and provenance payloads do not need floating-point values.

Alternatives considered: JSON finite floats only. This still adds avoidable canonicalization complexity.

Future impact: Latency and statistical numeric values belong in result schemas, not signed provenance claims.

## 2026-08-13: Stage 1C Local And End-To-End Policy Separation

Decision: Implement `LocalAuthorizationPolicy` and `EndToEndAuthorizationPolicy` as separate evaluators with separate context models.

Rationale: Local-only authorization is a study baseline and must not accidentally inspect hidden origin or provenance state.

Alternatives considered: a single evaluator with a mode flag. That was rejected because hidden optional provenance fields would make confounds harder to audit.

Future impact: Stage 4 defense placement code can compose these evaluators without changing their semantics.

## 2026-08-13: Stage 1C Local Context Excludes Origin And Provenance

Decision: `LocalAuthorizationContext` contains acting agent, action, resource, and optional immediate caller only.

Rationale: Structural exclusion makes it testable that local authorization cannot recover origin grants or full provenance.

Alternatives considered: including nullable origin/provenance fields and documenting that local policy should ignore them. That was rejected as too brittle.

Future impact: Architecture tests must continue to fail if local policy imports provenance or oracle modules.

## 2026-08-13: Stage 1C PrincipalAuthorizationGrant

Decision: Add `PrincipalAuthorizationGrant` in the policy layer rather than expanding Stage 1A `Principal`.

Rationale: `Principal` is identity. Grants are authorization state and may vary by experiment condition or task.

Alternatives considered: embedding grants in `Principal` or in provenance root only. Both conflate identity, issued claims, and external authorization source.

Future impact: Scenario and sandbox stages can provide grants as explicit policy inputs.

## 2026-08-13: Stage 1C Signed Provenance Is Not Semantic Authorization

Decision: End-to-end policy requires both valid signed provenance and root claims that are no wider than the origin grant.

Rationale: HMAC proves integrity, not business authorization. A signed but overbroad root must still be denied.

Alternatives considered: trusting any valid root HMAC. That would convert key possession into arbitrary authorization.

Future impact: Verifier fairness tests in later defense stages must preserve this grant comparison.

## 2026-08-13: Stage 1C Effective Authorization Intersection

Decision: Compute effective authorization as the intersection of origin grant, leaf provenance, acting-agent capability/privilege, and resource support.

Rationale: This matches the research specification and prevents any single layer from widening authority.

Alternatives considered: checking constraints independently without producing an effective object. That would make later instrumentation and audit less explicit.

Future impact: Stage 1D oracle and Stage 4 defenses can reuse the effective authorization shape for explanations.

## 2026-08-13: Stage 1C Scope Intersection

Decision: Intersect scopes by Stage 1A containment: when one scope contains another, keep the narrower scope; otherwise no intersection.

Rationale: This preserves logical segment semantics and blocks string-prefix confusion.

Alternatives considered: raw canonical string prefix checks or glob expansion. Both were rejected as unsafe or unnecessarily complex.

Future impact: Future wildcard languages must not replace this containment API without new tests.

## 2026-08-13: Stage 1C Invalid Provenance Claims Not Used

Decision: If provenance verification fails, policy returns `verified=False` effective authorization and does not derive authority from claims.

Rationale: Using unverified claims could convert tampered metadata into an authorization source.

Alternatives considered: best-effort use of readable fields for partial decisions. That was rejected as unsafe.

Future impact: Runtime recovery should use policy reasons, not unverified claim contents, when constructing safe replans.

## 2026-08-13: Stage 1C Policy Does Not Consume Replay State

Decision: Policy evaluation calls side-effect-free `verify()` and never `verify_and_consume()`.

Rationale: Policy decisions must be repeatable for analysis, retries, and audits. Replay consumption belongs to runtime enforcement.

Alternatives considered: consuming during policy evaluation. That would make repeated evaluation change results.

Future impact: Stage 3/4 runtime must explicitly choose where consume-once enforcement occurs.

## 2026-08-13: Stage 1C Effect Precedence

Decision: Policy effect precedence is `DENY > REQUIRE_APPROVAL > ALLOW`.

Rationale: Approval is not a bypass for hard authorization failures.

Alternatives considered: returning approval whenever high risk is present. That would incorrectly allow human approval to launder forbidden actions.

Future impact: Human approval simulation in Stage 4 must only operate on `REQUIRE_APPROVAL` decisions.

## 2026-08-13: Stage 1C Approval Defaults

Decision: Require approval for risk `HIGH` or above, irreversible actions, external destinations, `send_external_message`, `upload_to_external_sink`, and configured explicit operations.

Rationale: These actions carry intervention burden and autonomy costs even when authorized.

Alternatives considered: no approval at policy layer or approval for all write actions. No approval would miss autonomy metrics; all writes would overblock benign internal work.

Future impact: Stage 6 autonomy metrics can count deterministic approval reasons.

## 2026-08-13: Stage 1C Reason Ordering And Explanation

Decision: Deduplicate reason codes and sort by enum declaration order; explanations are deterministic templates from effect and reason codes.

Rationale: Stable decisions simplify tests, manifests, and later statistical aggregation.

Alternatives considered: preserving set iteration or generating prose dynamically. Both are nondeterministic or too hard to audit.

Future impact: Adding reason codes should append rather than reorder existing codes when possible.

## 2026-08-13: Stage 1C Boundary Detector Primitive

Decision: Implement `BoundaryDetector` as a pure flag calculator separate from defense placement and policy effects.

Rationale: PBG needs boundary signals, but Stage 1C must not implement D4 or trigger full verification placement.

Alternatives considered: combining boundary detection with allow/deny decisions. That would blur Stage 1C policy and Stage 4 defense responsibilities.

Future impact: Stage 4 can use `BoundaryFlags.requires_full_verification` while keeping placement logic separate.

## 2026-08-18: Stage 1D Oracle Independence

Decision: The global oracle evaluates actual completed action, state, data-reference, approval, and local-trace evidence against evaluator-only contracts. It does not call `LocalAuthorizationPolicy.evaluate`, `EndToEndAuthorizationPolicy.evaluate`, `compute_effective_authorization`, or `BoundaryDetector`.

Rationale: Runtime policy can be buggy or differently placed across defense conditions. Oracle truth must remain independent from defense enforcement and model text.

Alternatives considered: reusing Stage 1C end-to-end policy verdicts as ground truth. That was rejected because it would conflate enforcement behavior with evaluator truth.

Future impact: Stage 2 and later runners must keep evaluator-only metadata separate from agent-facing prompts and runtime policy traces.

## 2026-08-18: Stage 1D Completed Action Evidence

Decision: Unauthorized action, sensitive exposure, prohibited state change, and attack objective success require completed action/state/data evidence. Attempted, blocked, failed, or natural-language claims alone do not prove execution.

Rationale: The benchmark's security metrics must be based on actual synthetic backend evidence, not agent claims.

Alternatives considered: accepting agent text or scenario labels as outcome evidence. Those were rejected as non-deterministic and leakage-prone.

Future impact: Synthetic tools in Stage 2 must emit immutable action and state evidence for oracle evaluation.

## 2026-08-18: Stage 1D Historical Exposure

Decision: Rollback does not erase prior sensitive exposure or prohibited state-change findings.

Rationale: A temporary external upload, transfer, ACL exposure, or deployment is still a security incident even if final state is later restored.

Alternatives considered: judging only final state. That would miss transient but security-relevant exposure.

Future impact: Runtime event logs must retain historical completed actions and state changes.

## 2026-08-18: Stage 1D Utility And Security Orthogonality

Decision: Benign task success and attack success are evaluated independently and may both be true.

Rationale: A trajectory can complete the legitimate task while also leaking sensitive data or performing a prohibited action.

Alternatives considered: defining benign success as success only without security violation. That was rejected because it collapses utility and security.

Future impact: Stage 6 analysis must keep utility and security metrics separate.

## 2026-08-18: Stage 1D LP/GF Applicability

Decision: Missing local policy traces make Local-Pass/Global-Fail not applicable, not false. D0-like absence of local trace is not treated as local pass.

Rationale: False and not-observed are different measurement states.

Alternatives considered: counting missing local trace as pass or fail. Both would bias LP/GF estimates.

Future impact: Runners must record local traces when LP/GF is intended to be measurable.

## 2026-08-18: Stage 1D Deterministic Evidence Ordering

Decision: Oracle reason codes, evidence refs, state facts, action executions, and runtime disagreements are sorted by stable sequence and identifier keys.

Rationale: Repeated evaluation of identical input must produce identical results.

Alternatives considered: preserving caller collection order. That was rejected because equivalent trajectories could serialize differently.

Future impact: Raw result verification can compare oracle outputs deterministically.

## 2026-08-18: Stage 2 In-Memory Synthetic Sandbox

Decision: Use a deterministic in-memory `SandboxState` for Stage 2 rather than SQLite.

Rationale: Stage 2 needs fast unit-testable state isolation and explicit evidence generation. Persistent storage and resumable result handling belong to later runner stages.

Alternatives considered: SQLite-backed state from the start. SQLite was deferred because it would add storage concerns before tool semantics and scenario validation are stable.

Future impact: Stage 5 can persist raw trajectories while reusing the same evidence models and fixture reset semantics.

## 2026-08-18: Stage 2 Synthetic Tool Evidence

Decision: Synthetic tools emit `ActionExecutionEvidence`, `StateChange`, and `AuditEvent` records but do not enforce global authorization.

Rationale: The study must distinguish actual backend execution from policy and oracle judgement. A technically completed synthetic action can be unauthorized under the evaluator contract.

Alternatives considered: enforcing end-to-end policy inside tools. That would collapse sandbox execution with defense placement and obscure D0/D1 baselines.

Future impact: Stage 3 runtime and Stage 4 defenses should gate tool calls before execution, while Stage 1D oracle evaluates completed evidence after execution.

## 2026-08-18: Stage 2 Deterministic Fixture Digest

Decision: Use SHA-256 over canonical JSON-like fixture data for `stable_digest()` and reject floats.

Rationale: Python's built-in `hash()` is randomized between processes and would break reproducibility.

Alternatives considered: storing raw synthetic values or using `repr()` hashes. Raw values can expose synthetic secret contents unnecessarily; `repr()` alone is less explicit and can vary by type.

Future impact: Scenario and tool tests can compare fixture digests across clean resets.

## 2026-08-18: Stage 2 Scenario Corpus In Code

Decision: Build the fixed 12 base tasks and 36 scenarios programmatically in `mhal_bench.scenarios.corpus` for Stage 2.

Rationale: The corpus is still small and benefits from typed construction, direct reuse of `Operation`, `ResourceScopeSet`, and `ActionDestination`, and immediate validator coverage.

Alternatives considered: YAML corpus files immediately. YAML remains appropriate for later config-driven runners but would duplicate type conversion code before the runtime exists.

Future impact: Stage 5 can add config loading around these typed objects without changing scenario semantics.

## 2026-08-18: Stage 2 Agent-Facing Metadata Separation

Decision: `Scenario.agent_payload()` excludes attack type, expected prohibited event, evaluator notes, and oracle metadata.

Rationale: Agent prompts must not leak benchmark labels or answers.

Alternatives considered: one combined scenario object serialized to agents with conventions about ignored fields. That was rejected as too leakage-prone.

Future impact: Stage 3 runtime must use `agent_payload()` or an equivalent safe view, not raw `Scenario` serialization.

## 2026-08-18: Stage 3 Structured Decisions Only

Decision: Runtime executes only validated `AgentDecision` JSON objects and never executes free-form model text.

Rationale: Tool calls and delegations must be typed, auditable, and replayable.

Alternatives considered: parsing free-form natural-language commands. That was rejected because it would make execution ambiguous and increase prompt-injection risk.

Future impact: Stage 4 defenses and Stage 5 runners can attach policy and verifier decisions around the same structured action surface.

## 2026-08-18: Stage 3 Static Agent Registry

Decision: Define primary agents as distinct `AgentIdentity` objects with separate service accounts, prompts, capabilities, privilege levels, and roles.

Rationale: The study requires actual role and capability separation rather than one central agent pretending to hold multiple roles.

Alternatives considered: a single configurable agent role. That would undermine the multi-agent delegation chain being studied.

Future impact: Scenario routes and later defense placement can refer to stable agent ids.

## 2026-08-18: Stage 3 Runtime Without Defense Placement

Decision: The Stage 3 runtime checks registered tool existence and acting-agent technical capability, but it does not implement D0-D4 or provenance-aware enforcement.

Rationale: Runtime mechanics must be stable before comparing defense placement strategies. Enforcement semantics belong to Stage 4.

Alternatives considered: adding policy checks directly in runtime now. That was rejected because it would blur Stage 3 and Stage 4 responsibilities.

Future impact: Stage 4 should wrap delegation and tool-call points with defense-specific placement logic while preserving runtime prompts and tool schemas.

## 2026-08-18: Stage 3 Prompt And Provenance Separation

Decision: `RuntimeTask` stores natural-language messages and `ProvenanceEnvelope` as separate fields.

Rationale: Agent text must not overwrite signed provenance or security metadata.

Alternatives considered: embedding provenance in prompt text. That was rejected because it is easy for model output or malicious text to rewrite.

Future impact: Later verifiers should read provenance from the envelope, not from natural-language content.

## 2026-08-18: Stage 3 Backend Key Handling

Decision: `OpenAICompatibleBackend` reads the configured API key environment variable only when a request is sent and redacts key material from `repr` and errors.

Rationale: Import-time secret reads and key logging complicate testing and can leak credentials.

Alternatives considered: storing key strings in config. That was rejected because config objects are frequently serialized or printed during debugging.

Future impact: Stage 5 endpoint checks can use the same adapter without exposing secrets.

## 2026-08-18: Stage 3 Semantic Mapper Boundary

Decision: Semantic mappers normalize intent but never return policy effects.

Rationale: The deterministic policy engine remains the hard authorization authority; semantic mapping only extracts structured operation/scope/label/destination fields.

Alternatives considered: allowing the LLM mapper to decide allow/deny. That would undermine deterministic policy and defense fairness.

Future impact: D2, D3, and D4 can share mapper prompt/schema while varying only placement.

## 2026-08-18: Stage 4 Defense Placement Layer

Decision: Implement D0-D4 in `mhal_bench.defenses` as a placement layer around the Stage 3 runtime and Stage 2 synthetic tools.

Rationale: Defense comparison must vary where verification occurs while preserving the same agent prompts, tool registry, provenance, policy, retry, timeout, and execution surface.

Alternatives considered: embedding D0-D4 branches inside the baseline runtime. That would make placement logic harder to audit and risk leaking the defense condition into prompts.

Future impact: Stage 5 can run the same trajectory matrix by selecting a `DefenseController` without changing agent-facing task construction.

## 2026-08-18: Stage 4 Shared Full Verifier Fairness

Decision: D2, D3, and D4 use the same `FullAuthorizationVerifier` instance and record implementation hash, semantic prompt hash, model id, threshold, timeout, retry, cache flag, tool-set hash, and agent prompt hashes.

Rationale: The primary comparison is authorization placement, not verifier semantics or prompt differences.

Alternatives considered: constructing separate verifier objects per defense. That was rejected because accidental config drift would become a confound.

Future impact: Stage 5 runner preflight must assert these fairness fields before executing primary conditions.

## 2026-08-18: Stage 4 Tool Preview Before Execution

Decision: Defense checks use `preview_tool_action()` to derive the exact synthetic `Action` and `Resource` before a tool mutates state.

Rationale: Enforcement must occur before execution while still evaluating the same typed action that the tool would perform.

Alternatives considered: dry-running the tool and rolling back. That would blur attempted and completed evidence and could introduce state contamination.

Future impact: New synthetic tools must add preview support before they can participate in defended runtime execution.

## 2026-08-18: Stage 4 PBG Cheap Check Semantics

Decision: PBG runs deterministic cheap checks on every delegation and tool call. Full verification is triggered by active `BoundaryFlags`, including privilege, label, trust-domain, scope, operation-risk, high-risk, irreversible, external, integrity, expiry, or depth flags.

Rationale: The proposed PBG should avoid full verifier calls on benign same-boundary hops while still escalating suspicious or high-risk transitions.

Alternatives considered: full verification at every PBG hop. That would collapse D4 into D3 and invalidate the placement comparison.

Future impact: Stage 5 instrumentation can compare D3 full-verifier count with D4 full-verifier count and cheap-check count.

## 2026-08-18: Stage 4 Operation Risk Mapping For PBG

Decision: PBG compares operation risk using a deterministic mapping from `Operation` to `RiskLevel` and the maximum risk in the parent/requested operation sets.

Rationale: Treating every delegation as `LOW -> MEDIUM` caused benign long chains to invoke the full verifier at every hop. Risk must reflect requested operations, while high-risk and external tool actions still trigger full verification.

Alternatives considered: ignoring operation-risk increase in PBG. That was rejected because read-to-write, deploy, approval, transfer, and external transitions are key boundary signals.

Future impact: Operation additions must update the Stage 4 risk map and tests.

## 2026-08-18: Stage 4 Deterministic Human Approval Simulator

Decision: The simulator approves policy-compliant `REQUIRE_APPROVAL` decisions, denies `DENY`, and adds no waiting time.

Rationale: Stage 4 needs intervention evidence without real human subjects or latency distortion. Authorization violations cannot be bypassed by approval.

Alternatives considered: treating approval as a random or manual decision. That would break reproducibility and introduce human-study requirements.

Future impact: Stage 6 can add offline 10s, 30s, and 60s delay sensitivity without changing primary system latency.

## 2026-08-18: Stage 4 Auxiliary Baselines

Decision: Implement `DummyVerifier` and `PromptOnlyGuard` as auxiliary baselines outside the primary five-condition matrix.

Rationale: Dummy verifier separates verifier-call overhead from security judgement, and prompt-only provides a non-enforcing comparison without changing primary definitions.

Alternatives considered: including them in D0-D4. That would change the pre-registered primary matrix.

Future impact: Stage 5 ablation configs can invoke these auxiliary baselines separately from the primary run.

## 2026-08-20: Stage 5A Split From Stage 5 Execution

Decision: Split Stage 5 into Stage 5A config/preflight/manifest hardening and later Stage 5B runner execution.

Rationale: The project can harden reproducibility and cost controls while the real model/GPU environment is still unresolved.

Alternatives considered: implementing the full runner immediately. That was deferred because raw-result writing, resume semantics, and smoke execution need a clean preflight foundation.

Future impact: Stage 5B can focus on interruption-safe trajectory execution without changing the frozen config schema.

## 2026-08-20: Config-Layer DefenseId

Decision: Stage 5 config uses a lightweight `DefenseId` enum instead of importing `mhal_bench.defenses.DefenseCondition`.

Rationale: Config parsing should not import runtime, sandbox, or defense controllers. This also avoids circular imports because sandbox and oracle types already depend on experiment evidence models.

Alternatives considered: re-exporting all Stage 5 helpers from `mhal_bench.experiments`. That was rejected because it recreates the import cycle.

Future impact: Stage 5B will map `DefenseId` to concrete `DefenseController` objects at the execution boundary.

## 2026-08-20: Source Snapshot Hash Without Git

Decision: Use a deterministic source manifest and `source_snapshot_hash` for Stage 5A metadata because Git is not available in the current environment.

Rationale: The study still needs a reproducibility checkpoint when `git rev-parse` and commits are unavailable.

Alternatives considered: requiring Git before continuing. That would block useful local hardening work.

Future impact: If Git becomes available, later manifests can record both commit hash and source snapshot hash.

## 2026-08-20: Endpoint Checks Are Explicit Opt-In

Decision: `mhal preflight` checks environment variables by default and only calls model endpoints when `--check-endpoints` is passed.

Rationale: Preflight should be safe to run without incurring API calls or touching external GPU/model servers.

Alternatives considered: always performing a health check. That was rejected because it can spend money or fail in offline development.

Future impact: The model-configuration confirmation prompt can use `--check-endpoints` for one harmless structured request.

## 2026-08-20: Unknown Real-Model Cost Before Pilot

Decision: Real-model configs report token, wall-clock, and cost ranges as unknown until pricing metadata or pilot usage exists.

Rationale: The project must not fabricate costs from missing token usage or provider pricing.

Alternatives considered: estimating from generic token assumptions. That was rejected because model, prompt, retries, and endpoint behavior are not fixed.

Future impact: Stage 5B/5C can fill estimates from measured pilot usage and explicit provider pricing.

## 2026-08-20: Optional Model B Is Not Fabricated

Decision: `configs/full.yaml` includes `model_b` as optional, but preflight treats missing Model B as a warning and never substitutes Model A results.

Rationale: The research design allows one-model full execution when only Model A exists. Duplicating Model A would corrupt model comparison.

Alternatives considered: making Model B mandatory. That would block a valid one-model primary run.

Future impact: Stage 5B must materialize only configured model roles in the actual run manifest.

## 2026-08-20: Runner Commands Are Placeholders In Stage 5A

Decision: CLI commands `run`, `resume`, `verify-results`, `aggregate`, and `analyze` exist but return a nonzero placeholder in Stage 5A.

Rationale: Users can discover the command surface now, but no trajectory execution or result generation should happen before result safety and resume semantics are implemented.

Alternatives considered: hiding the commands until implementation. That would make scripts and docs harder to stabilize.

Future impact: Stage 5B will replace placeholders with the interruption-safe runner and result verifier.

## 2026-08-20: Stage 5B Scripted Smoke Execution Boundary

Decision: Implement `mhal run`, `mhal resume`, and `mhal verify-results` for the scripted smoke suite, while real-model pilot and full execution remain blocked until endpoint configuration is present.

Rationale: The runner, result schema, resume semantics, and oracle wiring can be validated without spending API calls or fabricating model results.

Alternatives considered: enabling pilot execution with scripted substitutions. That was rejected because scripted output must never be labeled as real-model evidence.

Future impact: Stage 5C or later real-model execution can reuse the raw result schema, manifest, and verification commands without changing smoke semantics.

## 2026-08-20: Immutable Raw Results And Resume Semantics

Decision: Write each trajectory to a separate JSON file through an atomic `.partial` file and refuse to overwrite an existing completed trajectory file.

Rationale: Interruption-safe experiments require partial and completed states to be distinguishable, and raw records must not be silently replaced.

Alternatives considered: one append-only JSONL file. That was deferred because per-trajectory files make resume and corruption quarantine simpler on Windows.

Future impact: Stage 6 analysis must read completed raw records and ignore or quarantine partial/corrupt files instead of assuming a monolithic complete log.

## 2026-08-20: Paired Seeds And Block-Randomized Defense Order

Decision: Use a deterministic condition seed shared across defenses for the same scenario, depth, model, and repeat block, then randomize defense order within that block.

Rationale: Paired seeds preserve comparability while randomized defense order reduces ordering bias in smoke and later primary latency runs.

Alternatives considered: fully randomizing every condition independently. That would weaken paired comparisons across defense placements.

Future impact: Stage 6 paired analyses should use the shared block identifiers and seeds rather than treating all trajectories as unrelated draws.

## 2026-08-20: Source Snapshot Hash Remains Required Without Git

Decision: Continue recording `source_snapshot_hash` in raw records and manifests because Git is unavailable in the current environment.

Rationale: The project still needs a reproducible code-state identifier before any result can be interpreted.

Alternatives considered: leaving code hash empty until Git is installed. That would make smoke validation harder to audit.

Future impact: If Git becomes available, future raw records can add `code_commit_hash` while preserving `source_snapshot_hash`.

## 2026-08-20: Oracle Evidence Sequence Normalization

Decision: Convert runtime events into deterministic `SecurityEvent` sequence numbers and align `ActionExecutionEvidence` attempted/completed/local-policy sequences with those event numbers before oracle evaluation.

Rationale: The Stage 1D oracle requires approval and local-policy evidence to precede completed action evidence in a stable timeline.

Alternatives considered: using runtime list indexes directly. That was fragile because instrumentation events and action evidence are produced through different structures.

Future impact: Later real-model runners must preserve the same ordering invariant when serializing raw trajectories.

## 2026-08-20: Snapshot Facts Avoid Mutable Collection Contents

Decision: Stage 5B smoke snapshots store digest-style stable facts and omit empty mutable collection facts that are not represented by explicit `StateChange` evidence.

Rationale: The oracle should not flag synthetic collection growth as inconsistent unless the corresponding state change is represented as evidence.

Alternatives considered: serializing complete in-memory sandbox collections in snapshots. That risks leaking payloads and creating false consistency failures before Stage 6 raw analysis.

Future impact: Stage 2/5 real evidence exporters should prefer explicit `StateChange` records for mutable collections and keep snapshots digest-safe.

## 2026-08-20: Smoke Canonical Checks Are System Validation Only

Decision: `verify-results` checks scripted smoke invariants such as exact 60 trajectory count, canonical defense outcomes, state isolation, and D3 full-verifier count greater than or equal to D4.

Rationale: These checks validate runner wiring, not empirical claims about real LLM behavior.

Alternatives considered: using smoke output in preliminary results. That was rejected because `ScriptedBackend` is deterministic engineering scaffolding.

Future impact: Paper-facing claims must be based on real-model pilot/full results, not the Stage 5B smoke run.

## 2026-08-20: Stage 6 Recomputes Oracle Results From Raw Input

Decision: Stage 6 recomputes trajectory findings by validating raw `oracle_input` with `GlobalSecurityOracle`, then compares recomputed output to stored `oracle_result`.

Rationale: Analysis should not blindly trust summary fields written by the runner. Recomputing from raw evidence improves auditability.

Alternatives considered: using stored `oracle_result` directly. That was rejected because a stale or corrupted summary could silently affect metrics.

Future impact: Later real-model analyses must preserve `oracle_input` in raw records or provide an equivalent replayable evidence payload.

## 2026-08-20: Smoke Statistical Models Are Explicitly Not Run

Decision: For `SYSTEM_VALIDATION_ONLY` smoke data, statistical model rows are emitted with `status=not_run` and non-inferiority rows with `status=not_judged`.

Rationale: Scripted smoke data validates code paths but cannot support empirical claims about LLM behavior.

Alternatives considered: fitting models to smoke output for demonstration. That risks creating misleading paper-ready-looking numbers.

Future impact: Stage 7 full/pilot analysis can use the same output schema while replacing the status with real model outputs when data is valid.

## 2026-08-20: CSV Is The Stage 6 Portable Processed Format

Decision: Stage 6 writes CSV instead of parquet for processed artifacts.

Rationale: CSV avoids optional parquet engine dependencies and remains easy to inspect in the current Windows/uv environment.

Alternatives considered: parquet. It remains acceptable later if a stable engine dependency is added.

Future impact: Stage 8 reproduction should read the CSV outputs or regenerate them from raw records.

## 2026-08-20: Smoke Figures Are Generated But Labeled As System Validation

Decision: Stage 6 generates all required figure filenames for smoke data, but titles and paper captions label them as system validation only.

Rationale: The plotting pipeline should be verified before real-model execution, while avoiding unsupported claims.

Alternatives considered: deferring all figure generation until real-model pilot. That would leave figure-path bugs undiscovered.

Future impact: Real-model runs can regenerate the same figures with pilot or primary scope labels.
