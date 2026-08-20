# Claims And Evidence

No empirical research claim is supported yet.

## System-Validation Claim Registry

- claim id: `SV-001`
- claim text: The Stage 6 analysis pipeline can parse the scripted smoke raw result, recompute trajectory metrics from raw oracle input, and generate the required CSV, JSON, figure, and table artifact shapes.
- related RQ/H: none; engineering validation only
- source table: `results/processed/data_quality_report.json`
- source figure: generated smoke figures under `results/figures/`
- source statistical output: `results/processed/model_coefficients.csv` marked `not_run`
- effect size: not applicable
- confidence interval: not applicable
- limitations: scripted smoke data only; no real model endpoint; no pilot/full result
- support status: supported for system validation only
