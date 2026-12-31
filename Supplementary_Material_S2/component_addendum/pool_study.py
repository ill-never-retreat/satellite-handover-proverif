"""Control-budget sensitivity under shared availability and shared delivery.

No network trace or hardware timing is inferred. Program output consists of
an analytic finite-pool reference and an independently sampled sequential run.
"""
from pathlib import Path
from argparse import ArgumentParser
from csv import DictWriter
from math import sqrt
import numpy as np

SIZES = (2, 3, 4, 5, 6, 8, 10, 16)
N, A, P, SEED = 100000, .60, .05, 2026122301
MIX = (0, .5, 1)


def exact(k, c, d):
    # c and d are the probabilities of sharing availability and the
    # delivery pair, independently chosen once per episode.
    if not k:
        return 1., 0.
    s = (1-P)**2
    no_available = (1-c)*(1-A)**k + c*(1-A)
    no_reply_ind = (1-c)*(1-A*s)**k + c*(1-A + A*(1-s)**k)
    no_reply_shared = (1-s) + s*no_available
    sends_ind = (1-no_reply_ind)/s
    sends_shared = (1-s)*k*A + s*(1-no_available)
    return (1-d)*no_reply_ind + d*no_reply_shared, (1-d)*sends_ind + d*sends_shared


def wilson(p):
    z = 1.95996398454
    center, margin = p+z*z/(2*N), z*sqrt(p*(1-p)/N + z*z/(4*N*N))
    return max(0.,(center-margin)/(1+z*z/N)), min(1.,(center+margin)/(1+z*z/N))


def check(mean, expected, sd):
    # Check per-cell sampling discrepancies to catch coding errors.
    # The simultaneous diagnostic is deliberately wider than a 95% interval.
    assert abs(mean-expected) <= 6*sd/sqrt(N) + 1.e-9, (mean,expected,sd)


def generate():
    rng=np.random.Generator(np.random.PCG64(SEED))
    gate_a, gate_d, shared_a, shared_u, shared_r = rng.random((5,N))
    avail, uplink, reply = rng.random((3, max(SIZES), N))
    for c in MIX:
        for d in MIX:
            # Common random numbers hold the trial bank fixed across cells.
            # The candidates are exchangeable. A withdrawal removes the suffix.
            sent = np.zeros(N, dtype=np.int32)
            no_reply = np.ones(N, dtype=bool)
            no_uplink = no_reply.copy()
            path = {0:(sent.copy(),no_reply.copy(),no_uplink.copy())}
            for j in range(max(SIZES)):
                eligible = np.where(gate_a<c, shared_a, avail[j])<A
                forward = np.where(gate_d<d, shared_u, uplink[j])>=P
                reverse = np.where(gate_d<d, shared_r, reply[j])>=P
                send = no_reply & eligible
                sent += send
                no_uplink &= ~(send & forward)
                no_reply &= ~(send & forward & reverse)
                path[j+1] = (sent.copy(),no_reply.copy(),no_uplink.copy())
            for m in SIZES:
                prep, act = 2912+784*m, 392+160*m
                for removed in (0, m//2, m):
                    k = m-removed
                    sends, missing, no_request = path[k]
                    assert np.all(sends <= k) and np.all(missing | ~no_request)
                    # Charge one delivered issuance and one fresh issuance after
                    # failure. Stop before retrying with the new credentials.
                    bits = prep*(1+missing.astype(np.int64)) + act*sends
                    no, avg = exact(k,c,d)
                    total = prep*(1+no)+act*avg
                    check(missing.mean(), no, missing.std())
                    check(sends.mean(), avg, sends.std())
                    check(bits.mean(), total, bits.std())
                    lo, hi = wilson(missing.mean())
                    yield dict(m=m, withdrawn=removed, eligible_pool=k, c=c, d=d,
                        episodes=N, marginal_availability=A, directional_loss=P,
                        preparation_bits=prep, activation_bits=act,
                        no_reply_exact=no, sends_exact=avg, bits_exact=total,
                        no_reply_n=missing.sum(), no_reply=missing.mean(),
                        no_reply_lo95=lo, no_reply_hi95=hi, no_request_n=no_request.sum(),
                        first_pool_returns_n=N-missing.sum(), reissuance_charged_n=missing.sum(),
                        no_transmissions_n=(sends==0).sum(), retransmission_episodes_n=(sends>1).sum(),
                        all_m_consumed_n=(sends==m).sum(), all_m_consumed_without_return_n=((sends==m)&missing).sum(),
                        mean_sends=sends.mean(),mean_retries=np.maximum(sends-1,0).mean(),
                        mean_bits=bits.mean(), p99_bits=np.percentile(bits,99,method="higher"))


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    target=parser.parse_args().output
    rows=list(generate())
    assert len(rows)==216
    with target.open("x",encoding="utf8",newline="") as f:
        w=DictWriter(f,fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print("Checked",len(rows),"cells and their analytic rates, counts and costs.")
