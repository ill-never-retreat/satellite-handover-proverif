# Supplementary Material S2

Proactive Key Distribution for One-Message Handover Activation in 6G Integrated Satellite–Terrestrial Networks

## Reproduce the figures and tables

Run the commands below in this directory with fresh output names. Use Python 3.12 with NumPy 2.3.5 for the numerical analysis. Plotting needs NumPy and Matplotlib. The vector PDFs were checked with Python 3.9.13, NumPy 1.21.5 and Matplotlib 3.5.2. Separate environments can be used. The plots and summaries require no new timings.

~~~text
python -B matched/figures.py figures
python -B component_addendum/recheck.py . verify_components.json
python -B component_addendum/pool_study.py verify_pool.csv
python -B matched/analyze.py matched/data/formal verify_matched.json --reps 500
python -B state/state_check.py
~~~

| Article | Inputs and checks |
|---|---|
| Table 4 | The `operations` object in [component_results.json](component_addendum/component_results.json) reports counts, unit costs, estimated times and control bits. The input measurements are in `component_addendum/raw/`. |
| Figure 3 | `figures/fig3.pdf` uses the Table 4 field sizes, the AHA-BV vector fields and the preparation and activation counts in [crt_ablation_summary.csv](recorded_results/crt_ablation_summary.csv). In panel (b), divide preparation bits by the number of distinct uses, add activation bits and divide by 1,000 for kbit/use. |
| Table 5 and Figure 4 | The same CSV contains the eight paired pool sizes. `crt` denotes CRT encoding and `encrypted_bundle` denotes per-candidate encryption. `figures/fig4.pdf` plots `router_cache_encoded_bytes`. The batch measurements are in `recorded_results/crt_ablation.json`. |
| Table 6 | Compare `verify_pool.csv` with [pool_results.csv](component_addendum/pool_results.csv). Multiply `no_reply_exact` by 100 and divide `bits_exact` by 1,000. The simulation columns check the expectations. |
| Figure 5 | `figures/fig5.pdf` plots the conditional mean and 95th percentile of `T_A` and `T_R` in `component_results.json` under `matched.arms`. Compare `verify_matched.json` with `matched/data/summary.json`. The corresponding fields are `first_accept` and `verified_return`. |
| Section 5.2.1 and Appendix A | Compare the final command's JSON output with [state_results.json](state/state_results.json). The [state description](state/state_readme.txt) gives the assumptions, search bounds and rejection examples. |

Compare `verify_components.json` with `component_addendum/component_results.json`. This checks the common costs, both encodings and the three principal arms against the recorded inputs. Allow for rounding in the article and small floating-point differences between environments. See the [component analysis](component_addendum/README.md) for the formulas and the [matched evaluation](matched/README.md) for the event definitions.

Table 4 and Figure 3 use 64-byte P-256 points for both reference schemes. The matched executions in Figure 5 use 40-byte AHA-BV points and 128-byte LPHA points. Their time and traffic measurements apply to those implementations. The matched executions include the service reply and its verification. All recorded workloads use synthetic inputs.

## Paired encoding measurements

This comparison measures two ways to make prepared candidate keys recoverable offline. The CRT arm uses the principal 128-bit recovery tags and 160-bit moduli. The per-candidate encryption arm issues independent 128-bit candidate master keys and uses a purpose-separated AES-128-GCM key derived from each target's independent satellite–gateway link root. The encrypted item contains the master and the 4-byte expiry, with the router and target identities authenticated as associated data. Its wire encoding is 48 bytes, comprising a 12-byte nonce, 20-byte ciphertext and 16-byte GCM tag. A counter supplies distinct nonces under the independently generated fixture keys. The gateway delivers the masters and all items in the router-protected bundle. The router sends only the selected immutable item at activation. The target opens it locally and then uses the same activation MAC and payload protection as the CRT arm.

Both arms use the same candidate sets, trusted gateway and protected router delivery, independent target link roots and fresh-target assumptions. The shared fixture uses a 60-second maximum lifetime and 1-second clock tolerance. Functional checks exercise each candidate and enforce the same router consumption, target expiry and target-local replay/capacity rules in sequential tests. A retry requiring a different credential uses an unused candidate or a new bundle. The replay record binds the router and the immutable recovery material at that target, so a new packet IV does not create a new credential. The nonce counter and replay fixture illustrate the comparison conditions. Durable nonce coordination, restart and overlap/rotation behavior require separate deployment mechanisms.

The paired cohort uses Windows 11, Intel Core i9-12900H, Python 3.12.14 and cryptography 50.0.2. For each candidate pool size 2, 3, 4, 5, 6, 8, 10 and 16, each arm is warmed up and there are nine paired batches with alternating arm order. Each batch uses 100 fresh gateway preparations or 1,000 endpoint operations, depending on the stage. The recorded JSON contains each batch mean, its range and median, and paired per-candidate encryption minus CRT differences. The summary CSV gives the arm medians and exact size totals.

Gateway preparation times both protected downlinks and fresh issuance. CRT recomputes its coefficients and inverses for each prepared bundle, as in the CRT-only profile. Moduli and the comparator's derived AES-GCM keys are provisioned before measurement. Endpoint timings use one representative target with a 256-byte payload. Router timing includes indexed selection from the prepared cache and protected packet construction. Target timing includes verification through expiry checking, master recovery, packet MAC and payload decryption. Target state commitment, persistence and all link, scheduling, return-traffic and fallback costs are outside these timings. The packet parser uses fixed-length workload framing. The reported timings are desktop software component measurements under one active epoch.

The byte counts include both preparation downlinks and the two common request hops, which are accounted for analytically as in the manuscript. The activation count excludes the application payload and includes the encryption IV and MAC. The cache count is the size of the encoded credentials and metadata, before allocator or bookkeeping overhead. Under these encodings the CRT arm has lower preparation and encoded-cache sizes across the sweep. Sending only the selected encrypted item gives the smaller activation packet for three or more candidates. Gateway-preparation and target-processing batch medians are lower for per-candidate encryption across the sweep. These results apply to the stated encoding and implementation choices.

To reproduce from the S2 directory with Python 3.12 and cryptography 50.0.2, use a fresh output name on each run.

```text
python -B benchmark_crt_ablation.py --validate-only --sizes 3 4 --output reproduced_results/crt_ablation_pilot.json
python -B benchmark_crt_ablation.py --output reproduced_results/crt_ablation.json
```

The first command checks the pilot and byte counts. The second repeats the checks and records the paired measurements. Timing varies with host and system load.

## Additional profiles and independent-input simulations

These records support separate component and sensitivity checks. The independent-input simulation permits preparation losses. Table 6 conditions on delivered preparation, and Figure 5 uses the matched event records.

The 16 CRT profiles in `recorded_results/results.json` cover 128- and 80-bit recovery tags and eight pool sizes. The modulus width is the tag width plus 32 bits. Each timing has nine batch means, a median and a range. A batch comprises 20,000 reductions, 300 uncached CRT constructions, 100 gateway preparations or 1,000 endpoint operations, as applicable. Timings use fixed representative operands with freshly sampled keys and initialization vectors.

The recorded host ran Windows 11 on an Intel Core i9-12900H with Python 3.12.14. The `platform` entry describes arithmetic and endpoint timings with cryptography 50.0.1. The `gateway_prepare_measurement` entry describes a separate cohort with cryptography 50.0.2. See `recorded_results/gateway_prepare_refresh.json` for the gateway batches. The script digest in that file identifies `evaluate.py`. The baseline digest refers to the input before the separate measurements were merged. Use `MANIFEST.json` to verify the distributed result. Differences between cohorts cannot be attributed to encoding alone.

The 72 independent-input conditions each contain 20,000 episodes. Candidate availability takes values 0.3, 0.6 and 0.9. Packet loss takes values 0, 0.05 and 0.10. Preparation restarts after a failed hop. The link uses 10 ms propagation, 1 Mbit/s serialization and a 50 ms timeout. Loss of an activation or its return consumes a credential. Upon exhaustion the model charges another online preparation and a fixed 20 ms return opportunity, assuming gateway reachability. It stops before any subsequent activation. Control counts include failed preparations and exclude service plaintext and return traffic. The 256-byte payload affects serialization. Component processing times are evaluated separately.

The fields `mean_confirmation_ms_after_trigger` and `p95_confirmation_ms_after_trigger` measure a modeled return indication with the fixed external wait. They establish neither target acceptance nor radio handover completion. These fields do not supply either endpoint in Figure 5.

For an independent-input rerun use `python -B evaluate.py`. For the separate gateway cohort use `python -B refresh_gateway_prepare.py`. Use each program in a fresh copy with its stated dependencies. `python -B validate_protocol.py` checks reproduced results and `python -B validate_protocol.py --recorded` checks the distributed results. Generated files go to `reproduced_results/`. `python -B matched/check_reference.py` checks recorded unit timings, role costs, profiles, paired counts and independent-input episodes.

The distribution includes `recorded_results/functional_checks.json` for the encoding, authentication, identity, resource and independent-input checks. Its small registration example has 23 states and 51 transitions. The two capacity searches in Appendix A use `state/state_check.py`. The workloads do not measure flight hardware, physical erasure, channel conditions or a complete radio protocol stack.

## File integrity

`MANIFEST.json` lists the software versions and SHA-256 digests for the reading guide, core files and `EXTENSION_SHA256SUMS.txt`. The latter covers `state/` and `component_addendum/`. The component directory also has its own checksum list. The component recheck verifies the distributed files before reading their measurements. Keep the pilot and formal event streams compressed in their own directories.
