# Supplementary Material S2 — Component and sensitivity analyses

This directory supplies the common operation costs for Table 4, control counts for Figure 3, the paired encoding analysis for Table 5 and Figure 4, the shared-failure experiment for Table 6, and the matched endpoint analysis for Figure 5. The workloads use desktop measurements and synthetic schedules. They contain no orbital, radio-interruption or flight-processor measurements.

## Reproduce the results

Use Python 3.12 and NumPy 2.3.5. The recorded analysis used Python 3.12.14. Run from the directory containing this file, using output names that do not yet exist. Leave assertions enabled.

~~~
python -B pool_study.py verify_pool.csv
python -B recheck.py .. verify_components.json
~~~

Compare the first output with **pool_results.csv** and the second with **component_results.json**. The second command reads the parent S2 directory. Its first argument can also be the S2 ZIP or the directory of separate S2_ files. The program verifies the manifest and both checksum lists and reads the measurements and event streams from the same input. It compares all 48 paired medians with the CSV at its three-decimal precision in microseconds. Line endings and the last floating-point digits may vary between environments.

The article uses the following sections of the output.

- **operations** contains the eight unrounded unit costs, the operation counts, the endpoint estimates and the transmitted control bits for the prepared exchanges.
- **encoding** contains all eight candidate counts and both methods. Medians come directly from the recorded nine batch means per workload in S2. No additional encoding benchmark is needed.
- **pool_results.csv** contains the eight sizes, three withdrawal levels and nine pairs of sharing probabilities. Columns ending in **exact** give the expectations reported in the text and table. The other columns give the Monte Carlo checks.
- **matched** contains the matched cohort counts, traffic, endpoint times and registration durations from individual events. An interval or percentile of reached endpoints excludes unsuccessful initiations. An initiation always contributes its control bytes, even if it times out. The conditional tail is not an unconditional outage percentile.

## Uniform operation prices

The **raw** directory contains three timing files. Use the median of nine batch means for each input size or variant. Average these medians with equal weight within each operation class and apply the same weights to both endpoints of all protocols. The six workload estimates in **raw/uniform_timings.json** use separate variants. Table 4 uses the eight common costs that **recheck.py** computes from the batches. They estimate local computational work.

- **M** is one keyed SHA-256 call over a preassembled input of 14, 16, 64 or 363 bytes. One traffic-key extraction and two expansions require three calls. Request authentication adds one call. The target derives the master with a further extraction and expansion. For **E**, average encryption and decryption of 256 bytes with the Advanced Encryption Standard in counter mode and a 128-bit key.
- **D** averages reduction of a 60-byte token modulo a 160-bit integer and a 48-byte hash output modulo the P-256 group order. **H** weights twelve distinct SHA-256 input lengths equally. An exclusive OR uses 32- or 77-byte operands. **P** averages generator and variable-base point multiplication. **A** is one point addition. **S** averages addition and multiplication of scalars modulo the group order.
- In the common P-256 comparison for Figure 3, the AHA-BV vector has 13 + 64 + 32 + 20 + 20 bytes, or 1,192 bits, excluding the 512-bit mobile point. The challenge has 32 + 13 + 64 + 20 + 4 bytes and the response 20 + 4 bytes. LPHA sends 77 + 64 + 32 + 4 bytes and returns 64 + 13 + 32 + 4 bytes. Each endpoint maps four values to scalars. Each first-pass mapping takes three SHA-256 calls, one exclusive OR and one reduction. Mask generation and application add four hashes and three exclusive OR operations.
- The prepared activation carries 60 + 13 + 16 + 20 control bytes at three candidates. It needs no separate authentication reply from the target. Application bytes, link framing, preparation, key registration, random generation, state access and message assembly carry no additional price in this operation model.

### Optional remeasurement

To repeat the timings, use a separate copy of **measurement** on Windows. The common measurements used Python 3.12.16, cryptography 50.0.2 and OpenSSL 1.1.1q for group arithmetic. Set CEE_LIBCRYPTO to a compatible library if automatic detection fails. The timing records identify the sources used during measurement. The distributed programs use relative imports for the group adapter, so use the supplied checksum lists to verify the packaged scripts. Reanalysis of the recorded timings requires only Python and NumPy.

~~~
cd measurement
python -B benchmark.py --check-only
python -B benchmark.py
python -B measure_hmac.py
python -B baseline_primitives.py
~~~

The last three commands write JSON files in **measurement**. Keep these files separate from **raw**. To compute estimates with the new measurements, run `python -B recheck.py .. fresh_components.json --timings measurement` from the component directory of the separate copy. This option changes only the three timing inputs for **operations**. The encoding and matched results still use the distributed records. Timings vary with hardware and software.

## Candidate stress experiment

We hold the marginal availability a = 0.60 and directional delivery rate 1-p = 0.95 fixed. For each m in (2, 3, 4, 5, 6, 8, 10, 16), the gateway prepares all m credentials. An external withdrawal removes 0, floor(m/2), or m candidates before the trigger. Withdrawal is known to the router and does not revoke a credential cryptographically. Candidate exchangeability lets the experiment remove a suffix. Write k for the remaining count.

Choose two independent switches once per trial. With probability c, all k candidates share the same Bernoulli availability draw. Otherwise each has its own draw. With probability d they share a single pair of independent forward and reverse packet delivery draws. Otherwise they each have a private pair. Both switch probabilities take values 0, 0.5 and 1 in a full factorial design. Availability is independent of delivery. These switches express hypothetical dependence across alternatives and have no orbital interpretation.

Try the remaining candidates in order. Skip unavailable targets. Spend one credential on each transmission even if it or the reply is lost. Stop at the first successful return. Charge B = 2912 + 784m bits for each delivered preparation and L = 392 + 160m bits for every transmitted activation. If the initial pool yields no reply, charge one delivered replacement preparation and stop before the next activation. Replacement assumes gateway reachability. This study deliberately holds delivery of preparation fixed. It omits return bits, management traffic and failed preparation attempts. Its mean control differs from both the entire lifecycle and the independent-input study, which allowed preparation losses. The stress experiment uses no timing model. Its results cannot establish an outage duration. The separate three-target matched experiment evaluates timing under its own schedules.

### Finite-pool expectation

Let s = (1-p)^2. For k > 0, define

~~~
U = (1-c)(1-a)^k + c(1-a)
I = (1-c)(1-as)^k + c[1-a + a(1-s)^k]
J = (1-s) + sU
F = (1-d)I + dJ
N = (1-d)(1-I)/s + d[(1-s)ka + s(1-U)]
C = B(1+F) + LN
~~~

U is the probability of no available target. I and J give the no-reply probability for independent and shared deliveries, respectively. Thus F is also the probability of charging a replacement. Under private deliveries, each transmission succeeds independently with probability s until the first return. The expected number of successes is 1-I, hence the expected send count is (1-I)/s. If all targets share a working delivery pair, at most one message is sent. If that pair fails, all available targets are tried. Their expected count is ka. These cases give the mean send count N and mean control C in bits per initiation. For k = 0 set F = 1, N = 0 and C = 2B.

The Monte Carlo check runs 100,000 trials per cell with NumPy PCG64 seed 2026122301. All cells reuse the same random bank to facilitate comparisons. Trials within a cell are independent. The 216 cells are dependent and must not be pooled as 21.6 million independent trials. The CSV contains per-cell Wilson 95% intervals for no reply and an empirical upper 99th percentile of control bits. For the rare events use the closed-form expectation. The script also checks that observed no-reply proportions, mean sends and mean control agree with the formula to six estimated standard errors. This is a programming diagnostic, not a simultaneous confidence region. Counts for all m consumed include successes on the final transmission. No initial reply can also occur with zero transmissions.

## Matched execution records

The raw S2 records use protocol-specific field widths, including 40- and 128-byte points in the two reference implementations. Their timing results are separate from the P-256 unit-price comparison. The external schedules are common across arms, with 5,000 initiations each for uninterrupted delivery, shared loss windows and withdrawal at the trigger. In the latter two cohorts the impairment or absence of replacement targets can persist beyond the one-second observation window. The S2 matched README specifies the input distributions and field interpretation.

For each external schedule and each main protocol, the analysis reconstructs control bits from every attempted send, subtracting service plaintext, and adds the setup share for the window. It checks event times and matches every proposed acceptance to its own synchronous SQLite commit. T_A is the first target acceptance, T_S the first service-return transmission start, and T_R the first verified return. These times use milliseconds from the trigger. **commit_event_us** contains the duration of each local target replay commit in microseconds. The 17,761 observations include multiple commitments in some initiations and exclude cases that never committed. This sequential workload tests neither contention nor overload.

Among the 5,000 uninterrupted schedules, the two preparation subsets have 4,026 advance starts and 974 starts at the trigger. The timing comparison in the article uses all three cohorts. Paired differences use proposed minus comparator on jointly observed endpoints. Resample 50 complete windows of 100 initiations with replacement inside each stratum, using the same windows for all arms. Report percentile intervals from 500 replicates, seed 202612013. For time differences take the mean over joint successes in each replicate. For the control difference use all initiations. These intervals describe variation within this synthetic design. They do not include uncertainty about satellite or traffic conditions.
