"""Single-call costs used to express the public protocols in common units.

Run with python -B from the measurement directory. The original pinned-thread timing
runner supplies the warmup, calibration, nine batches and 32-input rotation.
"""
from collections import defaultdict
from datetime import datetime, timezone
import gc
import hashlib
import json
from pathlib import Path
import platform
import random
import ssl
from statistics import fmean
import sys
from unittest.mock import patch


QA = Path(__file__).resolve().parent
ORIGINAL = QA
sys.dont_write_bytecode = True
sys.path.insert(0, str(ORIGINAL))
import benchmark
import public_costs as public
import proposed_costs as proposed


def hash_call(message):
    return hashlib.sha256(message).digest()


def xor32(left, right):
    return (int.from_bytes(left, "big") ^ int.from_bytes(right, "big")).to_bytes(32, "big")


def reduce_integer(value, modulus):
    return value % modulus


def trace_xmd(message, domain, output_bytes):
    """Capture SHA inputs from the implemented mapping, outside timing."""
    inputs = []

    def record(data):
        inputs.append(data)
        return hashlib.sha256(data)

    with patch.object(public, "sha256", record):
        uniform = public.xmd_sha256(message, domain, output_bytes)
    return inputs, uniform


def make_operands():
    curve = public.Curve(public.named(public.nid(b"prime256v1")), 32, public.ORDER)
    expected_lengths = {58, 69, 73, 108, 137, 156, 164, 173, 216, 228, 237, 301}
    domain_number = {"Q77": 3, "Q141": 2, "Q132": 2, "Q68": 3, "Q205": 5}
    operands = defaultdict(list)
    scalar_shapes = {}
    rng = random.Random(20260924)
    # Obtain deterministic, protocol-valid CRT tokens for the profile.
    fixture_bytes = random.Random(20261205)
    for index in range(32):
        packets = defaultdict(list)
        for name, fields in public.aha_fixture(curve, index).items():
            raw = (b"4" if name == "H108" else b"3") + b"".join(fields)
            assert len(raw) == int(name[1:])
            packets[len(raw)].append(raw)

        row = public.lpha_fixture(curve, index)
        reduction_inputs = []
        xor_operands = []
        for name, number in domain_number.items():
            fields = row[name]
            dst = public.DOMAIN[number]
            raw_calls, uniform = trace_xmd(b"".join(fields) + bytes(4), dst, 48)
            assert len(raw_calls) == 3 and [len(x) for x in raw_calls[1:]] == [58, 58]
            scalar_shapes[name] = list(map(len, raw_calls))
            value = int.from_bytes(uniform, "big")
            assert value % public.ORDER == public.lpha_scalar(dst, *fields) != 0
            reduction_inputs.append((value, public.ORDER))
            for message in raw_calls:
                packets[len(message)].append(message)
            pair = (hash_call(raw_calls[0]), hash_call(raw_calls[1]))
            assert xor32(*pair) == raw_calls[2][:32]
            xor_operands.append(pair)

        mask_calls, mask = trace_xmd(row["W"][0], public.DOMAIN[4], 77)
        assert list(map(len, mask_calls)) == [156, 58, 58, 58]
        assert mask == row["X"][0] == public.lpha_mask(*row["W"])
        for message in mask_calls:
            packets[len(message)].append(message)
        for step in (2, 3):
            pair = (hash_call(mask_calls[0]), hash_call(mask_calls[step - 1]))
            assert xor32(*pair) == mask_calls[step][:32]
            xor_operands.append(pair)

        assert set(packets) == expected_lengths
        for length, messages in sorted(packets.items()):
            operands[f"sha_{length}"].append((messages[index % len(messages)],))
        operands["xor_32"].append(xor_operands[index % len(xor_operands)])
        operands["xor_77"].append(row["X"])
        operands["mod_lpha"].append(reduction_inputs[index % len(reduction_inputs)])
        with patch.object(proposed.os, "urandom", fixture_bytes.randbytes):
            fixed = proposed.make_fixture(rng)
        token, modulus = fixed.token, fixed.moduli[0]
        assert token.bit_length() <= 480 and modulus.bit_length() == 160
        assert token % modulus == fixed.residues[0]
        operands["mod_crt"].append((token, modulus))
    return operands, scalar_shapes


def main():
    output = QA / "baseline_primitives.json"
    if output.exists():
        raise SystemExit("The timing output already exists.")
    cpu = benchmark.pin_measuring_thread()
    operands, scalar_shapes = make_operands()
    callbacks = {}
    functions = {"xor_32": xor32, "xor_77": public.xor_fields,
                 "mod_crt": reduce_integer, "mod_lpha": reduce_integer}
    for name, rows in operands.items():
        assert len(rows) == 32
        function = hash_call if name.startswith("sha_") else functions[name]
        callbacks[name] = public.indexed_call(function, rows)
    start = datetime.now(timezone.utc)
    gc.collect()
    gc.disable()
    try:
        timings, order = benchmark.measure(callbacks)
    finally:
        gc.enable()
    finish = datetime.now(timezone.utc)
    families = {"H": [k for k in callbacks if k.startswith("sha_")],
                "XOR": ["xor_32", "xor_77"], "mod": ["mod_crt", "mod_lpha"]}
    result = {
        "method": "Mean of the scenario medians in each class, weighting distinct SHA input lengths equally, the two XOR scenarios equally and the two integer-reduction scenarios equally. Median of nine batch means per scenario, shuffled sequence, 32 indexed fixtures, pinned thread, calibrated batch durations; Python callback and input selection included, no overhead subtraction.",
        "unit_us": {name: fmean(timings[k]["median_us"] for k in keys)
                    for name, keys in families.items()},
        "families": families, "scenario_timings": timings, "batch_order": order,
        "details": {
            "sha256": "One full digest of a preassembled byte string, excluding concatenation and truncation.",
            "AHA_input_bytes_including_label": [216, 69, 108, 137, 73],
            "LPHA_hash_to_scalar_sha_inputs_bytes": scalar_shapes,
            "LPHA_mask_sha_inputs_bytes": [156, 58, 58, 58],
            "xor_32": "Original XMD integer XOR on two 32-byte strings, including from/to-bytes in the XOR primitive.",
            "xor_77": "Original bytewise XOR of two 77-byte strings.",
            "mod_crt": "Integer remainder of a three-candidate, 60-byte CRT token by its target's 160-bit modulus; deterministic valid CRT fixture generation.",
            "mod_lpha": "Integer remainder of a 48-byte XMD output by the 256-bit group order; integers prepared before timing in both remainder profiles.",
            "validation": "All 32 public handovers checked; SHA sizes observed in the protocol XMD calls, XMD XORs checked against the subsequent SHA input, all five scalar reductions nonzero and reference-checked, mask and CRT recovery reference-checked.",
        },
        "cpu": benchmark.winreg.QueryValueEx(
            benchmark.winreg.OpenKey(benchmark.winreg.HKEY_LOCAL_MACHINE,
                                     r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"),
            "ProcessorNameString")[0].strip(),
        "logical_cpu": cpu, "platform": platform.platform(), "python": sys.version,
        "hashlib_ssl": ssl.OPENSSL_VERSION, "cryptography": benchmark.cryptography.__version__,
        "start_utc": start.isoformat(), "finish_utc": finish.isoformat(),
        "sha256_source_fingerprints": {
            p.name: hashlib.sha256(p.read_bytes()).hexdigest()
            for p in [Path(__file__), ORIGINAL / "benchmark.py",
                      ORIGINAL / "public_costs.py", ORIGINAL / "proposed_costs.py"]
        },
    }
    with output.open("x", encoding="utf-8") as out:
        json.dump(result, out, indent=2)
        out.write("\n")
    print(json.dumps(result["unit_us"], indent=2))


if __name__ == "__main__":
    main()
