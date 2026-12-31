"""Finite reachability check for a single target registration cache.

Run with Python 3.9+ and no third-party dependencies. Output goes to stdout.
This abstraction starts with authenticated credentials. It assumes the
specified atomic durable insert, reliable retention or a recovery blackout,
and a nondecreasing trusted local clock. There are no cryptographic operations.
"""
from collections import Counter, deque
import json
from typing import NamedTuple

EXPIRY = (3, 4, 7)
NAMES = "ABC"
SKEW, LIFETIME = 1, 2
HORIZON = LIFETIME + 2 * SKEW
LAST = max(EXPIRY) + SKEW + 1
EMPTY = (0, 0)


class State(NamedTuple):
    t: int = 0
    rows: int = 0
    # Two worker slots. 0 = idle, i+1 = verified, -(i+1) = registered.
    workers: tuple = EMPTY
    down: bool = False
    blocked_until: int = -1
    # Observer history only. Neither field affects admission.
    accepted: int = 0
    released: int = 0


def live(i, t):
    return -SKEW <= EXPIRY[i] - t <= LIFETIME + SKEW


def require(cond, label, s):
    if not cond:
        raise RuntimeError((label, s))


def steps(s, capacity):
    t, rows, workers, down, stop, accepted, released = s
    if t < LAST:
        # A local tick includes removal of rows past the inclusive upper bound.
        # A reboot with persistent memory performs the same cleanup before use.
        retained = sum((1 << i) & rows for i, e in enumerate(EXPIRY)
                       if t + 1 <= e + SKEW)
        yield "tick", "", s._replace(t=t+1, rows=retained,
                                     blocked_until=stop if t+1 <= stop else -1)
    if down:
        yield "restore", "", s._replace(down=False)
        yield "quarantine", "", s._replace(down=False, rows=0,
                                            blocked_until=t+HORIZON)
        return
    yield "crash", "", s._replace(down=True, workers=EMPTY)
    if t <= stop:
        yield "blocked", "", s
        return
    full = bin(rows).count("1") == capacity
    for w, pending in enumerate(workers):
        def slot(value):
            return workers[:w] + (value,) + workers[w+1:]
        if not pending:
            for i, name in enumerate(NAMES):
                code = "w%d %s" % (w+1, name)
                if rows & (1 << i):
                    yield "hit", code, s
                elif full and live(i, t):
                    yield "lookup_full", code, s
                elif not live(i, t):
                    yield "lookup_time", code, s
                else:
                    yield "verify", code, s._replace(workers=slot(i+1))
            continue
        i = abs(pending) - 1
        bit = 1 << i
        code = "w%d %s" % (w+1, NAMES[i])
        done = s._replace(workers=slot(0))
        if pending < 0:
            require(not (released & bit), "repeated release", s)
            yield "release", code, done._replace(released=released | bit)
        elif not live(i, t):
            yield "commit_time", code, done
        elif rows & bit:
            yield "commit_duplicate", code, done
        elif full:
            yield "commit_full", code, done
        else:
            # One linearization point covers recheck, insertion and acceptance.
            require(not (accepted & bit), "repeated acceptance", s)
            yield "accept", code, s._replace(workers=slot(-pending),
                                               rows=rows | bit,
                                               accepted=accepted | bit)


def search(capacity):
    start = State()
    queue = deque([start])
    parent = {start: None}
    counts = Counter()
    examples = {}

    def trace(s):
        history = []
        while parent[s] is not None:
            s, label = parent[s]
            history.append(label)
        return history[::-1]

    while queue:
        s = queue.popleft()
        require(bin(s.rows).count("1") <= capacity, "over capacity", s)
        require(not (s.released & ~s.accepted), "release without commit", s)
        require(not (s.rows & ~s.accepted), "record without commit", s)
        for i in range(len(EXPIRY)):
            bit = 1 << i
            # A live commitment must be retained or protected by a blackout.
            if s.accepted & bit and live(i, s.t):
                require(s.rows & bit or s.t <= s.blocked_until,
                        "live commitment unprotected", s)
        for action, info, dest in steps(s, capacity):
            counts[action] += 1
            label = ("%d %s %s" % (s.t, action, info)).rstrip()
            if action in ("commit_duplicate", "commit_time", "commit_full",
                          "lookup_full", "hit", "blocked", "lookup_time"):
                require(dest.rows == s.rows and dest.accepted == s.accepted,
                        "rejection changed a commitment", s)
            if action in ("commit_duplicate", "commit_time", "commit_full",
                          "lookup_full", "blocked") and action not in examples:
                examples[action] = trace(s) + [label]
            if action == "restore" and s.rows and "restore_live" not in examples:
                examples["restore_live"] = trace(s) + [label]
            if action == "quarantine" and s.rows and "lost_live" not in examples:
                examples["lost_live"] = trace(s) + [label]
            if dest not in parent:
                parent[dest] = (s, label)
                queue.append(dest)
    for name in ("commit_duplicate", "commit_time", "restore_live", "lost_live"):
        require(name in examples, "missing witness " + name, capacity)
    if capacity in (1, 2):
        require("commit_full" in examples, "missing full rejection", capacity)
    return dict(capacity=capacity, reachable_states=len(parent),
                labelled_transitions=sum(counts.values()), by_action=dict(counts),
                invariant_violations=0, shortest_examples=examples)


if __name__ == "__main__":
    print(json.dumps(dict(
        expirations=dict(zip(NAMES, EXPIRY)), workers=2,
        clock_tolerance=SKEW, max_lifetime=LIFETIME,
        local_time=[0, LAST], wait_through=HORIZON,
        runs=[search(k) for k in (1, 2)]), sort_keys=True, indent=2))

