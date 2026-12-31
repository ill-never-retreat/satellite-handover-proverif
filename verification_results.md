# Guide to the recorded results

## Symbolic verification · Section 5.2.1

The [eight models](Supplementary_Material_S1/models/) were run with ProVerif 2.05. Each row counts the RESULT lines in the corresponding [log](Supplementary_Material_S1/recorded_results/), including separately reported weaker queries. The [query list](Supplementary_Material_S1/recorded_results/results.json) gives the exact statements.

| Model | RESULT lines | True | False | Unproved |
| --- | --- | --- | --- | --- |
| CRT_baseline.pv | 17 | 16 | 0 | 1 |
| CRT_candidates_m2.pv | 4 | 4 | 0 | 0 |
| CRT_candidates_m3.pv | 5 | 5 | 0 | 0 |
| CRT_candidates_m4.pv | 6 | 6 | 0 | 0 |
| CRT_candidates_m5.pv | 7 | 7 | 0 | 0 |
| CRT_modulus_exposure.pv | 17 | 12 | 4 | 1 |
| CRT_non_target_joint_exposure.pv | 9 | 6 | 3 | 0 |
| CRT_serving_compromise.pv | 17 | 15 | 1 | 1 |
| **Total** | 82 | 71 | 8 | 3 |

The full-access models establish injective access correspondence and non-injective handover correspondence. Injective handover correspondence remains unproved. The false results occur in the disclosure models. The [S1 guide](Supplementary_Material_S1/README.md) identifies the disclosure in each model.

## Target registration · Section 5.2.1 and Appendix A

A [separate bounded search](Supplementary_Material_S2/state/state_readme.txt) explores concurrent requests and restarts under atomic registration. Both capacities admit a trace in which a full cache prevents acceptance of a legitimate request. Neither search found duplicate acceptance. The counts describe the explored states and give no estimate of rejection probability.

| Cache slots | Reachable states | Labelled transitions | Invariant violations |
| --- | --- | --- | --- |
| 1 | 2,415 | 9,851 | 0 |
| 2 | 3,889 | 16,135 | 0 |

The [state records](Supplementary_Material_S2/state/state_results.json) include the shortest recorded refusal for each capacity under `shortest_examples.commit_full`.

## Component costs and handover simulations · Section 6

| Article | Records | Measure or comparison |
| --- | --- | --- |
| Table 4 and Figure 3 | [Component estimates](Supplementary_Material_S2/component_addendum/component_results.json) and [control counts](Supplementary_Material_S2/recorded_results/crt_ablation_summary.csv) | Prepared exchange and control traffic per use |
| Table 5 and Figure 4 | [Paired comparison](Supplementary_Material_S2/recorded_results/crt_ablation_summary.csv) | CRT encoding and per-candidate encryption |
| Table 6 | [Candidate pools](Supplementary_Material_S2/component_addendum/pool_results.csv) | Withdrawals and shared failures after successful preparation |
| Figure 5 | [Matched simulations](Supplementary_Material_S2/matched/README.md) and [summary](Supplementary_Material_S2/matched/data/summary.json) | First target acceptance and first reply verified by the router |

**Three candidates in Table 5.** CRT encoding uses 151 bytes of router storage and 872 activation control bits. Per-candidate encryption uses 235 bytes and 776 bits. CRT therefore saves 35.7% of encoded storage and adds 96 control bits per activation.

**Which gateway timing applies?** Table 5 reports medians from [paired batches](Supplementary_Material_S2/recorded_results/crt_ablation.json). At three candidates, the medians are 78.475 µs for CRT and 39.362 µs for per-candidate encryption. The [separate CRT measurement](Supplementary_Material_S2/recorded_results/gateway_prepare_refresh.json) records 112.804 µs for the same pool size with 128-bit recovery tags. Only the paired batches support the comparison in Table 5.

**Preparation and retries.** The simulations used the same schedules for all three protocols, with 15,000 handover initiations per protocol. The proposed protocol used more control traffic than either baseline and showed no consistent advantage in time to a verified reply. The two endpoints in Figure 5 are distinct. Neither establishes completion of the radio handover.

| Protocol | Mean control bits per initiation | Verified replies within one second |
| --- | --- | --- |
| Proposed | 10,150 | 14,313 |
| AHA-BV | 8,267 | 14,295 |
| LPHA | 8,742 | 14,295 |

The [S2 instructions](Supplementary_Material_S2/README.md) describe the desktop measurements, synthetic schedules and timing exclusions. The study does not measure end-to-end delay on a live satellite network.
