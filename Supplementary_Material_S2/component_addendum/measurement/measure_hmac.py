"""Measure one HMAC-SHA-256 over each distinct (key size, input size) workload.

Run with python -B from the measurement directory. An alternative output name allows
independent reruns without overwriting a prior measurement.
"""
import argparse
from datetime import datetime, timezone
import gc
import hashlib
import hmac
import json
from pathlib import Path
import platform
import random
import ssl
import statistics
import sys
from unittest.mock import patch
import winreg

HERE = Path(__file__).resolve().parent
BASE = HERE
import benchmark
import proposed_costs as scheme

DIGEST = hmac.digest


def captured_calls(function, *operands):
    calls = []

    def capture(key, message, algorithm):
        assert algorithm == "sha256"
        calls.append((key, message))
        return DIGEST(key, message, algorithm)

    with patch.object(scheme.hmac, "digest", capture):
        result = function(*operands)
    return calls, result


def workloads():
    rng = random.Random(20260924)
    rows = {"extract": [], "session_expand": [], "traffic_expand": [], "packet": []}
    for index in range(32):
        f = scheme.make_fixture(rng)
        eta = f.residues[0].to_bytes(20, "big")[:16]
        sess, master = captured_calls(
            scheme.session_key, f.key, eta, scheme.EXPIRY, scheme.ROUTER, scheme.TARGETS[0])
        traffic, (enc_key, mac_key) = captured_calls(scheme.traffic_keys, master)
        assert len(sess) == 2 and len(traffic) == 3
        assert [len(message) for _, message in sess] == [16, 64]
        assert [len(message) for _, message in traffic] == [16, 14, 14]
        assert master == DIGEST(*sess[1], "sha256")[:16]
        assert enc_key == DIGEST(*traffic[1], "sha256")[:16]
        assert mac_key == DIGEST(*traffic[2], "sha256")
        ciphertext = scheme.encrypt(enc_key, scheme.PAYLOAD, f.iv)
        packet = scheme.PREFIX + b"handover" + f.token.to_bytes(60, "big") + scheme.ROUTER + ciphertext
        tag = DIGEST(mac_key, packet, "sha256")[:20]
        auth, _ = captured_calls(scheme.verify, mac_key, packet, tag)
        assert auth == [(mac_key, packet)] and len(packet) == 363
        assert all(len(key) == 32 for key, _ in sess + traffic + auth)
        rows["extract"].append((sess[0], traffic[0])[index % 2])
        rows["session_expand"].append(sess[1])
        rows["traffic_expand"].append(traffic[1 + index % 2])
        rows["packet"].append(auth[0])
    def indexed(pairs):
        def compute(index):
            key, message = pairs[index]
            return DIGEST(key, message, "sha256")
        return compute
    return {label: indexed(pairs) for label, pairs in rows.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default="hmac_timings.json")
    args = parser.parse_args()
    if Path(args.output).name != args.output or Path(args.output).suffix != ".json":
        raise SystemExit("Output must be a JSON filename in this script's directory")
    output = HERE / args.output
    if output.exists():
        raise SystemExit("Choose a new output filename")
    processor = benchmark.pin_measuring_thread()
    operations = workloads()
    started = datetime.now(timezone.utc).isoformat()
    gc.collect()
    gc.disable()
    try:
        units, order = benchmark.measure(operations)
    finally:
        gc.enable()
    finished = datetime.now(timezone.utc).isoformat()
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as key:
        cpu = winreg.QueryValueEx(key, "ProcessorNameString")[0].strip()
    result = {
        "measured_start_utc": started, "measured_end_utc": finished,
        "platform": {"cpu": cpu, "logical_cpu": processor, "os": platform.platform(),
                     "python": platform.python_version(), "openssl_hashlib": ssl.OPENSSL_VERSION},
        "implementation": "hmac.digest(key, message, 'sha256') on preassembled operands",
        "profile": {"key_bytes": 32, "message_bytes": {"extract": 16, "session_expand": 64,
                    "traffic_expand": 14, "packet": 363}, "fixture_count": 32,
                    "extract": "alternating session-master and traffic-key extraction",
                    "traffic_expand": "alternating encryption-key and MAC-key expansion",
                    "packet": "same HMAC digest on generation and acceptance; comparison and slicing excluded"},
        "method": "Equal weight for each distinct key/message length pair. Nine shuffled batches per shape, median of batch means; arithmetic mean of the four medians. The callback and operand selection are included.",
        "source_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in
                          (Path(__file__), BASE / "benchmark.py", BASE / "proposed_costs.py")},
        "checks": {"session_hmac_calls": 2, "traffic_hmac_calls": 3, "verify_hmac_calls": 1,
                   "digest_and_truncation_verified_fixtures": 32},
        "units": units, "batch_order": order,
        "equal_weight_us": statistics.mean(unit["median_us"] for unit in units.values()),
    }
    with output.open("x", encoding="utf-8") as fp:
        json.dump(result, fp, indent=2)
        fp.write("\n")
    print(result["platform"], {k: v["median_us"] for k, v in units.items()}, result["equal_weight_us"])


if __name__ == "__main__":
    main()
