"""Measure the native-path P-256 comparison profile in a single process."""
import argparse
import ctypes
from datetime import datetime, timezone
import gc
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import ssl
import statistics
import sys
import time
import winreg

import cryptography
from cryptography.hazmat.backends.openssl.backend import backend

HERE = Path(__file__).resolve().parent
from groups import openssl_version
from public_costs import make_public_workloads
from proposed_costs import make_proposed_workloads

# The ordered dictionaries give the cost of a single native success, before
# assigning any price to preparation, persistent state or a service reply.
ROLES = {
    "Proposed.mobile": ({"sub": 1, "enc": 1, "tag": 1}, 872),
    "Proposed.target": ({"mod": 1, "key": 1, "sub": 1, "ver": 1, "dec": 1}, 0),
    "AHA-BV.mobile": ({"V": 1, "H216": 1, "H69": 1, "H108": 1, "H137": 1, "H73": 1}, 192),
    "AHA-BV.target": ({"V": 2, "H108": 1, "H137": 1, "H73": 1}, 1064),
    "LPHA.mobile": ({"F": 1, "V": 3, "A": 2, "M": 2, "S": 1, "X": 1, "W": 1,
                     "Q77": 1, "Q132": 1, "Q68": 1, "Q205": 1}, 1416),
    "LPHA.target": ({"F": 2, "V": 4, "A": 3, "M": 1, "X": 1, "W": 1,
                     "Q141": 1, "Q132": 1, "Q68": 1, "Q205": 1}, 904),
}


def pin_measuring_thread():
    """Keep the measuring thread on one allowed logical CPU, including warmup."""
    dll = ctypes.WinDLL("kernel32", use_last_error=True)
    dll.GetCurrentProcess.restype = dll.GetCurrentThread.restype = ctypes.c_void_p
    dll.GetProcessAffinityMask.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t),
                                           ctypes.POINTER(ctypes.c_size_t)]
    dll.SetThreadAffinityMask.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    dll.SetThreadAffinityMask.restype = ctypes.c_size_t
    allowed, system = ctypes.c_size_t(), ctypes.c_size_t()
    if not dll.GetProcessAffinityMask(dll.GetCurrentProcess(), ctypes.byref(allowed), ctypes.byref(system)):
        raise ctypes.WinError(ctypes.get_last_error())
    chosen = allowed.value & -allowed.value
    if not dll.SetThreadAffinityMask(dll.GetCurrentThread(), chosen):
        raise ctypes.WinError(ctypes.get_last_error())
    return chosen.bit_length() - 1


def time_cycle(operation, fixtures):
    start = time.perf_counter_ns()
    for index in fixtures:
        operation(index)
    return time.perf_counter_ns() - start


def calibrate(operation):
    """At least one run covering all fixtures, and ~40 ms per batch."""
    count = 32
    while True:
        fixtures = tuple(range(32)) * (count // 32)
        elapsed = time_cycle(operation, fixtures)
        if elapsed >= 4_000_000:
            cycles = max(1, round(count * 40_000_000 / elapsed / 32))
            return tuple(range(32)) * cycles
        count *= 2


def measure(workloads):
    fixtures = {key: calibrate(operation) for key, operation in workloads.items()}
    results = {key: {"batch_us": [], "loops": len(batch)} for key, batch in fixtures.items()}
    rng = random.Random(20261205)
    order_log = []
    for _ in range(9):
        order = list(workloads)
        rng.shuffle(order)
        order_log.append(order)
        for key in order:
            elapsed = time_cycle(workloads[key], fixtures[key])
            results[key]["batch_us"].append(elapsed / len(fixtures[key]) / 1000)
    for record in results.values():
        record["median_us"] = statistics.median(record["batch_us"])
    return results, order_log


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-only", action="store_true")
    parser.add_argument("--output", default="uniform_timings.json")
    flags = parser.parse_args()
    if not flags.check_only and (HERE / flags.output).exists():
        raise SystemExit("Result file exists; choose a new output name.")
    pin = pin_measuring_thread()
    public, public_checks = make_public_workloads()
    proposed, proposed_checks = make_proposed_workloads()
    checks = {"public": public_checks, "proposed": proposed_checks}
    workloads = {**proposed, **public}
    expected = {k for counts, _ in ROLES.values() for k in counts} | {"CRT", "seal", "open"}
    assert set(workloads) == expected and len(workloads) == len(public) + len(proposed) == 27
    if flags.check_only:
        print(json.dumps(checks, ensure_ascii=True))
        return

    start = datetime.now(timezone.utc)
    gc.collect()
    gc.disable()
    try:
        units, order = measure(workloads)
    finally:
        gc.enable()
    end = datetime.now(timezone.utc)
    roles = {}
    for role, (counts, bits) in ROLES.items():
        estimate = sum(count * units[key]["median_us"] for key, count in counts.items())
        roles[role] = {"counts": counts, "estimate_us": estimate, "bits": bits}
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as key:
        cpu = winreg.QueryValueEx(key, "ProcessorNameString")[0].strip()
    origin = {f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in
              (Path(__file__), HERE/"proposed_costs.py", HERE/"public_costs.py")}
    origin["S2/matched/groups.py"] = hashlib.sha256((HERE / "groups.py").read_bytes()).hexdigest()
    data = {"measured_start_utc": start.isoformat(), "measured_end_utc": end.isoformat(),
            "platform": {"cpu": cpu, "logical_cpu": pin, "os": platform.platform(),
                         "python": sys.version.split()[0], "cryptography": cryptography.__version__,
                         "openssl_ec": openssl_version, "openssl_hashlib": ssl.OPENSSL_VERSION,
                         "openssl_cryptography": backend.openssl_version_text()},
            "method": {"fixtures": 32, "batches": 9, "aggregation": "median of batch means in microseconds",
                       "timing": "warm, single measuring thread, perf_counter_ns, callback and fixture selection included, no overhead subtraction"},
            "hashes": origin, "checks": checks, "units": units, "batch_order": order, "roles": roles}
    with (HERE / flags.output).open("x", encoding="utf-8") as out:
        json.dump(data, out, indent=2, ensure_ascii=False)
        out.write("\n")
    print(json.dumps({"platform": data["platform"], "unit_medians_us": {k:v["median_us"] for k,v in units.items()},
                      "role_times_us": {k:v["estimate_us"] for k,v in roles.items()}}, indent=2))


if __name__ == "__main__":
    main()

