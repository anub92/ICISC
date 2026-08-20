# AGENTS.md

This repository implements a controlled empirical security study for Multi-Hop Authority Laundering (MHAL) in LLM multi-agent delegation chains.

## Sources Of Truth

- `docs/RESEARCH_SPEC.md` is the source of truth for the research goal, research questions, hypotheses, defense definitions, metrics, and primary experiment matrix.
- `docs/PLAN.md` is the source of truth for milestone order.
- `docs/STATUS.md` records current milestone status and validation results.
- `docs/DECISIONS.md` records implementation choices that affect reproducibility or interpretation.

## Required Start-Of-Milestone Reading

Before starting any milestone, read:

- `AGENTS.md`
- `docs/RESEARCH_SPEC.md`
- `docs/PLAN.md`
- `docs/STATUS.md`
- `docs/DECISIONS.md`

Also read milestone-specific documents listed in `docs/PLAN.md`.

## Work Rules

- Perform exactly one milestone at a time.
- Do not proceed to the next milestone if validation fails.
- Do not invent, infer, or fabricate experimental results.
- Do not overwrite raw results.
- Do not expose security oracle information in agent prompts.
- Do not expose attack type, expected prohibited event, answer labels, or evaluator-only metadata to agents.
- Do not write secrets, API keys, authorization headers, or integrity keys to files, logs, exceptions, prompts, raw results, or reports.
- Do not call real external operating-system files, real email, real cloud services, real credential systems, real financial systems, or real deployment targets.
- Model endpoints are the only permitted external network dependency, and only through the configured model adapter.
- Use synthetic sandbox tools for all documents, messages, approvals, secrets, transfers, deployments, and state changes.
- Do not widen scope beyond the current milestone without an explicit user request.
- Record important implementation decisions in `docs/DECISIONS.md`.
- Update `docs/STATUS.md` at the end of every task.
- If validation fails, fix the failure before moving forward.

## Result Handling

- Raw result paths must be unique per run id.
- Partial and completed results must be distinguishable.
- Scripted smoke outputs must never be represented as real model results.
- Pilot results must never be represented as primary full experiment results.
- Paper claims must link to actual evidence in `paper/CLAIMS_EVIDENCE.md`.

## Stage 0 Boundary

Stage 0 creates the research specification, repository skeleton, minimal importable package, and smoke import test only. It must not implement full agents, defenses, scenario execution, statistical analysis, or primary experiment execution.
