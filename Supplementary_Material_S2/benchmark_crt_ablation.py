"""Paired desktop benchmark of CRT and encrypted per-target key bundles."""

import argparse
import hmac
import itertools
import json
import os
import platform
import statistics
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import cryptography
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import evaluate as protocol


SIZES = (2, 3, 4, 5, 6, 8, 10, 16)
ARMS = ("crt", "encrypted_bundle")
TAG_BITS = 128
MODULUS_BYTES = 20
ID_BYTES = 13
MASTER_BYTES = 16
EXPIRY_BYTES = 4
IV_BYTES = 16
MAC_BYTES = 20
TICKET_NONCE_BYTES = 12
GCM_TAG_BYTES = 16
TICKET_BYTES = TICKET_NONCE_BYTES + MASTER_BYTES + EXPIRY_BYTES + GCM_TAG_BYTES
ACTIVATION_OVERHEAD = ID_BYTES + IV_BYTES + MAC_BYTES
MAX_LIFETIME = 60
CLOCK_SKEW = 1
VALID_TIME = int.from_bytes(protocol.EXP, "big") - MAX_LIFETIME
WRAP_PURPOSE = b"candidate-master-wrap"


@dataclass(frozen=True)
class Target:
    identity: bytes
    link_key: bytes
    modulus: int
    ticket_cipher: AESGCM


@dataclass(frozen=True)
class Fixture:
    targets: tuple[Target, ...]
    router_key: bytes
    serving_key: bytes
    ticket_nonces: itertools.count


@dataclass(frozen=True)
class Delivery:
    to_serving: bytes
    to_router: bytes


@dataclass(frozen=True)
class RouterCache:
    material: bytes
    expiry: bytes
    masters: dict[bytes, bytes]
    tickets: dict[bytes, bytes]


@dataclass(frozen=True)
class Activation:
    material: bytes
    router_id: bytes
    ciphertext: bytes
    tag: bytes


def fixture_for(size):
    targets = []
    for identity, modulus in zip(
        protocol.IDS, protocol.moduli(MODULUS_BYTES * 8, size)
    ):
        link_key = os.urandom(MASTER_BYTES)
        wrap_key = protocol.kdf(link_key, WRAP_PURPOSE)
        targets.append(Target(identity, link_key, modulus, AESGCM(wrap_key)))
    # Test-only nonce counters are scoped to independently generated fixture keys.
    return Fixture(tuple(targets), os.urandom(16), os.urandom(16), itertools.count())


def ticket_aad(router_id, target_id):
    return protocol.PREFIX + WRAP_PURPOSE + router_id + target_id


def issue_crt_material(fixture):
    residues = []
    masters = []
    for target in fixture.targets:
        residue, tag = protocol.residue(target.modulus, TAG_BITS, target.identity)
        residues.append(residue)
        masters.append(
            protocol.session_key(
                target.link_key, tag, protocol.EXP, protocol.IDR, target.identity
            )
        )
    moduli = [target.modulus for target in fixture.targets]
    token = protocol.crt(residues, moduli)
    return token.to_bytes(MODULUS_BYTES * len(moduli), "big"), masters


def issue_encrypted_material(fixture):
    tickets = []
    masters = []
    for target in fixture.targets:
        master = os.urandom(MASTER_BYTES)
        nonce = next(fixture.ticket_nonces).to_bytes(TICKET_NONCE_BYTES, "big")
        encrypted = target.ticket_cipher.encrypt(
            nonce, master + protocol.EXP, ticket_aad(protocol.IDR, target.identity)
        )
        tickets.append(nonce + encrypted)
        masters.append(master)
    return b"".join(tickets), masters


ISSUE_MATERIAL = {
    "crt": issue_crt_material,
    "encrypted_bundle": issue_encrypted_material,
}


def prepare(arm, fixture):
    """Issue a fresh bundle using the common gateway delivery path."""
    material, masters = ISSUE_MATERIAL[arm](fixture)
    entries = b"".join(
        target.identity + master
        for target, master in zip(fixture.targets, masters, strict=True)
    )
    nonce = os.urandom(IV_BYTES)
    serving_master = os.urandom(MASTER_BYTES)
    router_ct, router_tag = protocol.seal(
        fixture.router_key, b"router-down", b"",
        nonce + material + protocol.EXP + entries + serving_master,
    )
    to_router = router_ct + router_tag
    serving_ct, serving_tag = protocol.seal(
        fixture.serving_key, b"satellite-down", nonce,
        protocol.IDR + serving_master, to_router,
    )
    return Delivery(nonce + serving_ct + to_router + serving_tag, to_router)


def read_delivery(arm, fixture, delivery):
    """Verify the shared serving relay and recover the protected router cache."""
    nonce = delivery.to_serving[:IV_BYTES]
    serving_ct_end = 2 * IV_BYTES + ID_BYTES + MASTER_BYTES
    serving_ct = delivery.to_serving[IV_BYTES:serving_ct_end]
    forwarded = delivery.to_serving[serving_ct_end:-MAC_BYTES]
    if forwarded != delivery.to_router:
        raise ValueError("forwarded router message differs")
    serving_fields = protocol.open_message(
        fixture.serving_key, b"satellite-down", nonce, serving_ct,
        delivery.to_serving[-MAC_BYTES:], forwarded,
    )
    router_fields = protocol.open_message(
        fixture.router_key, b"router-down", b"", forwarded[:-MAC_BYTES],
        forwarded[-MAC_BYTES:],
    )
    if (router_fields[:IV_BYTES] != nonce
            or serving_fields != protocol.IDR + router_fields[-MASTER_BYTES:]):
        raise ValueError("inconsistent shared delivery fields")

    unit_bytes = MODULUS_BYTES if arm == "crt" else TICKET_BYTES
    material_end = IV_BYTES + unit_bytes * len(fixture.targets)
    entries_start = material_end + EXPIRY_BYTES
    entry_bytes = ID_BYTES + MASTER_BYTES
    entries_end = entries_start + entry_bytes * len(fixture.targets)
    if len(router_fields) != entries_end + MASTER_BYTES:
        raise ValueError("unexpected router delivery length")
    material = router_fields[IV_BYTES:material_end]
    expiry = router_fields[material_end:entries_start]
    masters = {}
    tickets = {}
    for index, target in enumerate(fixture.targets):
        start = entries_start + index * entry_bytes
        identity = router_fields[start:start + ID_BYTES]
        if identity != target.identity:
            raise ValueError("unexpected target in protected router cache")
        masters[identity] = router_fields[start + ID_BYTES:start + entry_bytes]
        if arm == "encrypted_bundle":
            ticket_start = index * TICKET_BYTES
            tickets[identity] = material[ticket_start:ticket_start + TICKET_BYTES]
    return RouterCache(material, expiry, masters, tickets)


def encode_activation(material, router_id, master):
    header = material + router_id
    ciphertext, tag = protocol.seal(master, b"handover", header, protocol.PAYLOAD)
    return header + ciphertext + tag


def activate(arm, cache, identity):
    material = cache.material if arm == "crt" else cache.tickets[identity]
    return encode_activation(material, protocol.IDR, cache.masters[identity])


def consume_and_activate(arm, cache, identity, now, unused):
    if identity not in unused or int.from_bytes(cache.expiry, "big") < now:
        raise ValueError("router credential used or expired")
    packet = activate(arm, cache, identity)
    unused.remove(identity)
    return packet


def parse_activation(arm, packet):
    # The fixture has a fixed payload length shared by both arms.
    material_end = len(packet) - ACTIVATION_OVERHEAD - len(protocol.PAYLOAD)
    if arm == "crt":
        if (not 2 * MODULUS_BYTES <= material_end <= max(SIZES) * MODULUS_BYTES
                or material_end % MODULUS_BYTES):
            raise ValueError("unexpected CRT token length")
    elif material_end != TICKET_BYTES:
        raise ValueError("unexpected encrypted credential length")
    router_end = material_end + ID_BYTES
    return Activation(
        packet[:material_end], packet[material_end:router_end],
        packet[router_end:-MAC_BYTES], packet[-MAC_BYTES:],
    )


def admissible_expiry(expiry, now):
    value = int.from_bytes(expiry, "big")
    if not -CLOCK_SKEW <= value - now <= MAX_LIFETIME + CLOCK_SKEW:
        raise ValueError("expiration outside admissible window")
    return value


def recover_crt(target, activation, now):
    residue = int.from_bytes(activation.material, "big") % target.modulus
    recovered = residue.to_bytes(MODULUS_BYTES, "big")
    recovery_tag = recovered[:-EXPIRY_BYTES]
    expiry = recovered[-EXPIRY_BYTES:]
    expiration = admissible_expiry(expiry, now)
    master = protocol.session_key(
        target.link_key, recovery_tag, expiry, activation.router_id, target.identity
    )
    return master, expiration


def recover_encrypted(target, activation, now):
    nonce = activation.material[:TICKET_NONCE_BYTES]
    encrypted = activation.material[TICKET_NONCE_BYTES:]
    try:
        recovered = target.ticket_cipher.decrypt(
            nonce, encrypted, ticket_aad(activation.router_id, target.identity)
        )
    except InvalidTag as error:
        raise ValueError("encrypted credential authentication failed") from error
    expiry = recovered[MASTER_BYTES:]
    return recovered[:MASTER_BYTES], admissible_expiry(expiry, now)


RECOVER_MASTER = {"crt": recover_crt, "encrypted_bundle": recover_encrypted}


def verify_activation(arm, target, activation, now):
    master, expiration = RECOVER_MASTER[arm](target, activation, now)
    payload = protocol.open_message(
        master, b"handover", activation.material + activation.router_id,
        activation.ciphertext, activation.tag,
    )
    return payload, expiration


def target_crypto(arm, target, packet, now):
    return verify_activation(arm, target, parse_activation(arm, packet), now)


def functional_accept(arm, target, packet, now, records, capacity):
    """Exercise shared target-local state rules in a sequential fixture."""
    activation = parse_activation(arm, packet)
    credential = (activation.router_id, activation.material)
    current = {key: expiry for key, expiry in records.items() if now <= expiry}
    if credential in current:
        raise ValueError("duplicate credential")
    payload, expiration = verify_activation(arm, target, activation, now)
    if len(current) >= capacity:
        raise ValueError("full replay cache")
    current[credential] = expiration + CLOCK_SKEW
    records.clear()
    records.update(current)
    return payload


def wire_cost(arm, fixture, delivery, cache, packet):
    # S2's unchanged initial access uplinks occur before bundle delivery.
    historical = protocol.cost(len(fixture.targets), MODULUS_BYTES * 8)
    uplink_bits = historical["m1_bits"] + historical["m2_bits"]
    serving_bits = len(delivery.to_serving) * 8
    router_bits = len(delivery.to_router) * 8
    preparation_bits = uplink_bits + serving_bits + router_bits
    activation_bits = (len(packet) - len(protocol.PAYLOAD)) * 8
    material_bytes = len(parse_activation(arm, packet).material)
    cache_bytes = (
        len(cache.material) + len(cache.expiry)
        + sum(len(identity) + len(master) for identity, master in cache.masters.items())
    )
    costs = {
        "preparation_material_bits": len(cache.material) * 8,
        "activation_material_bits": material_bytes * 8,
        "gateway_to_serving_bits": serving_bits,
        "serving_to_router_bits": router_bits,
        "preparation_control_bits": preparation_bits,
        "activation_control_bits": activation_bits,
        "router_cache_encoded_bytes": cache_bytes,
        "amortized_control_bits_one_success": preparation_bits + activation_bits,
        "amortized_control_bits_all_candidates": (
            preparation_bits / len(fixture.targets) + activation_bits
        ),
    }
    if arm == "crt":
        assert serving_bits == historical["mdown_bits"]
        assert router_bits == historical["mr_bits"]
        assert preparation_bits == historical["prepare_bits"]
        assert activation_bits == historical["ho_control_bits"]
        assert cache_bytes * 8 == historical["router_cache_bits"]
    else:
        bundle_growth_bits = len(fixture.targets) * (TICKET_BYTES - MODULUS_BYTES) * 8
        assert preparation_bits == historical["prepare_bits"] + 2 * bundle_growth_bits
        assert cache_bytes * 8 == historical["router_cache_bits"] + bundle_growth_bits
        assert activation_bits == (TICKET_BYTES + ACTIVATION_OVERHEAD) * 8
    return costs


def require_rejection(action):
    try:
        action()
    except ValueError:
        return
    raise AssertionError("invalid input accepted")


def flip_first(value):
    return bytes((value[0] ^ 1,)) + value[1:]


def validate_arm(arm, fixture, delivery, cache):
    second_delivery = prepare(arm, fixture)
    second_cache = read_delivery(arm, fixture, second_delivery)
    wrong_router = flip_first(protocol.IDR)
    expiry_value = int.from_bytes(cache.expiry, "big")
    unused = set(cache.masters)

    for index, target in enumerate(fixture.targets):
        require_rejection(lambda: consume_and_activate(
            arm, cache, target.identity, expiry_value + 1, unused
        ))
        packet = consume_and_activate(arm, cache, target.identity, VALID_TIME, unused)
        require_rejection(lambda: consume_and_activate(
            arm, cache, target.identity, VALID_TIME, unused
        ))
        activation = parse_activation(arm, packet)
        other_target = fixture.targets[(index + 1) % len(fixture.targets)]
        records = {}
        assert target_crypto(arm, target, packet, VALID_TIME) == (
            protocol.PAYLOAD, expiry_value
        )
        require_rejection(lambda: target_crypto(arm, other_target, packet, VALID_TIME))
        wrong_router_packet = encode_activation(
            activation.material, wrong_router, cache.masters[target.identity]
        )
        require_rejection(
            lambda: target_crypto(arm, target, wrong_router_packet, VALID_TIME)
        )
        require_rejection(lambda: target_crypto(arm, target, flip_first(packet), VALID_TIME))
        require_rejection(lambda: target_crypto(
            arm, target, packet[:-MAC_BYTES] + flip_first(activation.tag), VALID_TIME
        ))
        altered_ciphertext = (
            activation.material + activation.router_id
            + flip_first(activation.ciphertext) + activation.tag
        )
        require_rejection(lambda: target_crypto(
            arm, target, altered_ciphertext, VALID_TIME
        ))
        for boundary in (VALID_TIME - CLOCK_SKEW, expiry_value + CLOCK_SKEW):
            assert target_crypto(arm, target, packet, boundary)[0] == protocol.PAYLOAD
        require_rejection(lambda: target_crypto(
            arm, target, packet, expiry_value + CLOCK_SKEW + 1
        ))
        require_rejection(lambda: target_crypto(
            arm, target, packet, VALID_TIME - CLOCK_SKEW - 1
        ))
        require_rejection(lambda: functional_accept(
            arm, target, flip_first(packet), VALID_TIME, records, 1
        ))
        assert not records
        assert functional_accept(arm, target, packet, VALID_TIME, records, 1) == (
            protocol.PAYLOAD
        )
        committed = records.copy()
        # A party with the old master changes the payload IV and recomputes its MAC.
        # The stable replay credential remains the same.
        retransmitted = activate(arm, cache, target.identity)
        require_rejection(lambda: functional_accept(
            arm, target, retransmitted, VALID_TIME, records, 1
        ))
        assert records == committed
        next_packet = activate(arm, second_cache, target.identity)
        assert parse_activation(arm, next_packet).material != activation.material
        assert target_crypto(arm, target, next_packet, VALID_TIME)[0] == protocol.PAYLOAD
        require_rejection(lambda: functional_accept(
            arm, target, next_packet, VALID_TIME, records, 1
        ))
        assert records == committed
        require_rejection(lambda: functional_accept(
            arm, target, packet, expiry_value + CLOCK_SKEW, records, 1
        ))
        assert records == committed
    assert not unused

    require_rejection(lambda: read_delivery(
        arm, fixture, Delivery(flip_first(delivery.to_serving), delivery.to_router)
    ))
    return {
        "targets_checked": len(fixture.targets),
        "checks_passed": [
            "matched master, payload and decoded expiry",
            "wrong target and retagged wrong router rejected",
            "altered material, activation ciphertext and MAC, and downlink rejected",
            "both temporal boundaries accepted and out-of-window credentials rejected",
            "router rejects expired credentials and consumes each selected entry once",
            "invalid activation cannot claim replay state",
            "new ciphertext for an already accepted credential rejected through expiry tolerance",
            "new credential rejected when the live replay record occupies capacity",
        ],
    }


def summarize(samples):
    return {
        "median_us": statistics.median(samples),
        "min_us": min(samples),
        "max_us": max(samples),
        "batch_means_us": samples,
    }


def paired_timing(actions, loops, batches, first):
    samples = {arm: [] for arm in ARMS}
    for arm in ARMS:
        for _ in range(min(loops, 20)):
            actions[arm]()
    for batch in range(batches):
        order = ARMS if (batch + first) % 2 == 0 else ARMS[::-1]
        for arm in order:
            action = actions[arm]
            start = time.perf_counter_ns()
            for _ in range(loops):
                action()
            samples[arm].append((time.perf_counter_ns() - start) / loops / 1000)
    differences = [
        encrypted - crt
        for crt, encrypted in zip(samples["crt"], samples["encrypted_bundle"], strict=True)
    ]
    return {
        "loops_per_batch": loops,
        "first_arm": ARMS[first],
        **{arm: summarize(values) for arm, values in samples.items()},
        "encrypted_minus_crt_us": summarize(differences),
    }


def compare(size, options):
    fixture = fixture_for(size)
    deliveries = {arm: prepare(arm, fixture) for arm in ARMS}
    caches = {arm: read_delivery(arm, fixture, deliveries[arm]) for arm in ARMS}
    target = fixture.targets[0]
    packets = {arm: activate(arm, caches[arm], target.identity) for arm in ARMS}
    row = {
        "m": size,
        "validation": {
            arm: validate_arm(arm, fixture, deliveries[arm], caches[arm]) for arm in ARMS
        },
        "wire_cost": {
            arm: wire_cost(arm, fixture, deliveries[arm], caches[arm], packets[arm])
            for arm in ARMS
        },
    }
    if not options.validate_only:
        phases = {
            "gateway_prepare": (
                {arm: lambda arm=arm: prepare(arm, fixture) for arm in ARMS},
                options.gateway_loops,
            ),
            "router_activation": (
                {arm: lambda arm=arm: activate(arm, caches[arm], target.identity)
                 for arm in ARMS},
                options.endpoint_loops,
            ),
            "target_crypto": (
                {arm: lambda arm=arm: target_crypto(arm, target, packets[arm], VALID_TIME)
                 for arm in ARMS},
                options.endpoint_loops,
            ),
        }
        size_index = SIZES.index(size)
        row["timing"] = {
            phase: paired_timing(actions, loops, options.batches, (size_index + index) % 2)
            for index, (phase, (actions, loops)) in enumerate(phases.items())
        }
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sizes", nargs="+", type=int, choices=SIZES, default=SIZES)
    parser.add_argument("--batches", type=int, default=9)
    parser.add_argument("--gateway-loops", type=int, default=100)
    parser.add_argument("--endpoint-loops", type=int, default=1000)
    parser.add_argument("--validate-only", action="store_true")
    parser.add_argument("--output", type=Path, help="New JSON result path")
    options = parser.parse_args()
    if not __debug__:
        parser.error("run Python without -O so functional assertions are enabled")
    if min(options.batches, options.gateway_loops, options.endpoint_loops) < 1:
        parser.error("batch and loop counts must be positive")
    if not options.output and not options.validate_only:
        parser.error("supply --output for timing runs")
    if options.output and options.output.exists():
        parser.error("the output file already exists")
    if len(set(options.sizes)) != len(options.sizes):
        parser.error("candidate sizes must be distinct")

    protocol.RNG.seed(20260924)
    started = datetime.now(timezone.utc)
    rows = []
    for size in options.sizes:
        row = compare(size, options)
        rows.append(row)
        print(f"m={size}: both arms validated"
              + ("" if options.validate_only else " and timed"), file=sys.stderr, flush=True)
    report = {
        "mode": "validation_only" if options.validate_only else "paired_timing",
        "environment": {
            "python": sys.version,
            "os": platform.platform(),
            "machine": platform.machine(),
            "processor": platform.processor(),
            "cryptography": cryptography.__version__,
            "openssl": backend.openssl_version_text(),
            "clock": "perf_counter_ns",
            "started_at_utc": started.isoformat(),
        },
        "parameters": {
            "sizes": options.sizes,
            "crt_recovery_tag_bits": TAG_BITS,
            "crt_modulus_bits": MODULUS_BYTES * 8,
            "encrypted_credential_bytes": TICKET_BYTES,
            "encrypted_credential_encoding": "12-byte nonce, AES-128-GCM of 16-byte master "
                                             "and 4-byte expiry, 16-byte tag",
            "payload_bytes": len(protocol.PAYLOAD),
            "maximum_lifetime_seconds": MAX_LIFETIME,
            "clock_tolerance_seconds": CLOCK_SKEW,
            "batches": options.batches,
            "gateway_loops": options.gateway_loops,
            "endpoint_loops": options.endpoint_loops,
        },
        "scope": {
            "gateway": "fresh credential issuance and protected downlink construction",
            "router": "selected credential lookup and authenticated activation construction",
            "target": "packet parsing, master recovery, expiry gate, MAC and payload decryption",
            "excluded": "key and modulus provisioning, network and scheduling, replay-store "
                        "persistence, return traffic, fallback and flight hardware",
            "validation": "target-local replay and capacity rules in a sequential fixture",
        },
        "rows": rows,
    }
    if options.output:
        with options.output.open("x", encoding="utf-8") as output:
            json.dump(report, output, indent=2)
            output.write("\n")
    else:
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
