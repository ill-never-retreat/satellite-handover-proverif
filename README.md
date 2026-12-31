# One-message handover activation

Reproducibility materials for **Proactive Key Distribution for One-Message Handover Activation in 6G Integrated Satellite–Terrestrial Networks**.

The gateway prepares a separate key for each candidate satellite. The router chooses its target at handover and sends the recovery token with its first protected request. The target can verify the request locally and begin processing it once it registers the credential. A verified service reply alone does not confirm that registration or completion of the radio handover.

## Where to start

For the [recorded results](verification_results.md), start with the summary tables. For a complete download, use the two ZIP files in the [v1.2.0 release](https://github.com/ill-never-retreat/satellite-handover-proverif/releases/tag/v1.2.0). Each archive includes a short reading guide.

| Article | Files | What they cover |
| --- | --- | --- |
| Section 5.2.1 | [S1 guide](Supplementary_Material_S1/00_Reading_Guide.txt) · [Query results](Supplementary_Material_S1/recorded_results/results.json) | Eight ProVerif models and their logs |
| Section 5.2.1 and Appendix A | [S2 state checks](Supplementary_Material_S2/state/state_readme.txt) | Concurrent requests, restarts and full caches |
| Tables 4–6 and Figures 3–5 | [S2 guide](Supplementary_Material_S2/00_Reading_Guide.txt) · [Data and scripts](Supplementary_Material_S2/README.md) | Component costs, candidate availability and handover simulations |

## Reproduction and file integrity

The [S1 instructions](Supplementary_Material_S1/README.md) describe the ProVerif 2.05 queries. The [S2 instructions](Supplementary_Material_S2/README.md) give the software versions and commands for each analysis. The plotting scripts use recorded data, so you can reproduce the plots without repeating the timing measurements.

Use the release asset `SHA256SUMS_release.txt` to check the two downloaded ZIP files. For individual files in the repository, use [SHA256SUMS.txt](SHA256SUMS.txt). The two manifests inside S1 and S2 describe the scope of version 2.0.0 for the model outputs and measurement records. The repository release has its own version, v1.2.0.

## Citation and license

See [CITATION.cff](CITATION.cff) for citation details and [LICENSE](LICENSE) for the MIT license. The [v1.1.0 release](https://github.com/ill-never-retreat/satellite-handover-proverif/releases/tag/v1.1.0) preserves the eight models and recorded outputs cited in the article.
