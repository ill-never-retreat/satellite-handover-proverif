Target registration check
=========================

Files: state_check.py, state_results.json. Python 3.9 or newer with the
standard library is sufficient. Run "python state_check.py" and compare the
JSON on standard output with state_results.json. Whitespace is immaterial.
The script writes no files. Section 5.2.1 and Appendix A report these two
searches. The separate functional tests use a smaller state model.

Scope
-----
One target receives copies of three distinct authentic credentials A, B
and C. A worker's verification action represents a successful read-only
precheck and message verification. Key derivation and message construction
are outside the model. Unauthenticated failures cannot modify registration
state and are omitted. Two workers can hold copies of the same credential.
Every enabled worker action, clock tick, crash and recovery choice is
enumerated from every reachable state. A breadth-first search stores the
first predecessor of each state and halts when no new state is reachable.

The trusted local clock has integer ticks 0 through 9. The maximum lifetime
is 2, the clock tolerance is 1 and the expiration values are 3, 4 and 7.
Inclusive local admission windows are [0,4], [1,5] and [4,8]. Thus all
three credentials can be live at tick 4. Time is nondecreasing throughout
recovery. The check covers local gate boundaries, without simulating
independent oscillator drift. Cleanup occurs as a tick passes each upper
bound. The check uses capacities of one and two entries in separate runs.

At commit, one atomic step rechecks time, membership and space and makes
the accepted record durable. Each worker can then release once. A crash
discards both workers. Recovery either restores every unexpired entry and
any outstanding blackout, or discards the entries and rejects all requests
through the recovery tick plus 4, inclusive. The model covers repeat crashes
and a crash between acceptance and release. It does not require delivery.
The accepted and released fields are observer histories, never inputs to
the admission policy.

Results
-------
For capacities 1 and 2 respectively, there are 2,415 and 3,889 reachable
states and 9,851 and 16,135 labelled transitions. Each enabled action
instance counts once per source state, including rejected self-loops.
There were no repeated acceptances, repeated releases, overflows, releases
without a commit or live commitments left unprotected. A shortest schedule
in each run shows a valid request denied for lack of space. See
shortest_examples.commit_full. Counts are reachability statistics and
cannot estimate rejection probabilities. The finite runs do not verify
clock hardware, storage implementations, real-time throughput, unbounded
issuance or the symbolic protocol model.
