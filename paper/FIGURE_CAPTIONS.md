# Figure Captions

All current figure captions apply to `SYSTEM VALIDATION ONLY` scripted smoke artifacts from `results/raw/stage5b_smoke_validation_003`.

- `fig_asr_vs_depth`: Scripted smoke CPE-ASR by defense and delegation depth. Error bars are not shown because this is a deterministic system-validation run.
- `fig_local_pass_global_fail`: Scripted smoke LP/GF rates. Not-applicable LP/GF findings are displayed as zero for plotting only and remain blank in processed CSV.
- `fig_latency_by_depth`: Scripted smoke p95 wall-clock latency by defense and depth.
- `fig_latency_decomposition`: Scripted smoke wall-clock and call-count proxy decomposition.
- `fig_autonomy_tax`: Scripted smoke intervention-free completion rate for benign conditions.
- `fig_pareto_frontier`: Scripted smoke Pareto point generation check using security, p95 latency, and IFCR axes.
- `fig_boundary_vs_hop_cost`: Scripted smoke verifier-call comparison for Per-Hop and PBG.
- `fig_containment_hop`: Scripted smoke containment-hop distribution; empty if no applicable containment evidence exists.

These captions must be replaced or relabeled after real-model pilot/full results are generated.
