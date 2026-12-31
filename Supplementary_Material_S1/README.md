# Supplementary Material S1

Proactive Key Distribution for One-Message Handover Activation in 6G Integrated Satellite–Terrestrial Networks

## Reading the results

Section 5.2.1 reports the symbolic verification. Each entry in `recorded_results/results.json` identifies a model and lists its query outcomes. The matching `.result.txt` log gives the verifier output. `MANIFEST.json` records the model and output version, software and file digests.

| Model in `models/` | Scope of the recorded checks |
|---|---|
| `CRT_baseline.pv` | Initial access and distribution for a pool of three candidates, with handover to two targets. |
| `CRT_modulus_exposure.pv` | Disclosure of the first target modulus. The log distinguishes the exposed residue from the target keys. |
| `CRT_serving_compromise.pv` | Disclosure of the historical serving link. The queries distinguish the serving branch from the two target branches. |
| `CRT_candidates_m2.pv` through `CRT_candidates_m5.pv` | Four prepared pools of two to five candidates. Each model exercises all candidates in its pool. |
| `CRT_non_target_joint_exposure.pv` | Joint disclosure for one candidate. Read the results for that candidate separately from those for the other two. |

## Reproducing the queries

Install [ProVerif 2.05](https://bblanche.gitlabpages.inria.fr/proverif/). With the executable on the search path, run a single model from this directory with `proverif models/CRT_baseline.pv`. Run all eight models with `python -B run_models.py` using Python 3. The optional `--proverif` argument specifies the executable. The runner writes to `reproduced_results/`. Preserve any previous run before invoking it again. Compare the query outcomes with `recorded_results/`. Elapsed times can vary.

## Scope and interpretation

The models distinguish the encryption and authentication keys. Candidate key derivation binds the link key, recovery tag, expiration and both identities. The gateway samples the serving-session master independently. In the full-access models, `BegAccess` and `EndAccess` bind the router, serving satellite and nonce. `GWIssue` binds the router, target, token and session key. `BegHandover` and `EndHandover` also bind the ciphertext. The prepared models use `Issue`, `Begin` and `End`.

The full-access models establish injective access correspondence and non-injective handover correspondence. Injective handover correspondence remains unproved. The disclosure models include negative outcomes. A query reported as “cannot be proved” remains unresolved.

The symbolic model abstracts CRT operations, message parsing and key derivation. It provides no concrete arithmetic hardness or forward-secrecy guarantee. The four prepared pool sizes give finite examples. Clock arithmetic, atomic registration, cache capacity, crash persistence and erasure lie outside the symbolic model. For the bounded target-registration checks reported in Appendix A, see `state/` in Supplementary Material S2.
