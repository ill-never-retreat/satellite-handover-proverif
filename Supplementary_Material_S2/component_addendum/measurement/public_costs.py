"""Public-protocol workloads for the common P-256 profile; no timing on import."""
from functools import partial
from hashlib import sha256, shake_256

from groups import Curve, ctx, group_check, named, nid


ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
GENERATOR = bytes.fromhex(
    "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
    "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
)
FIXTURES = 32
DOMAIN = {i: f"CEE-uniform-P256-LPHA-h{i}".encode("ascii") for i in (2, 3, 4, 5)}


def xmd_sha256(message, dst, length):
    """RFC 9380 §5.3.1 for this profile's short DSTs."""
    blocks = (length + 31) // 32
    if not 1 <= blocks <= 255 or not 1 <= len(dst) <= 255:
        raise ValueError("Unsupported XMD output length or domain tag")
    dst_prime = dst + bytes([len(dst)])
    b0 = sha256(bytes(64) + message + length.to_bytes(2, "big") + b"\0" + dst_prime).digest()
    previous = sha256(b0 + b"\x01" + dst_prime).digest()
    output = bytearray(previous)
    for index in range(2, blocks + 1):
        combined = (int.from_bytes(b0, "big") ^ int.from_bytes(previous, "big")).to_bytes(32, "big")
        previous = sha256(combined + bytes([index]) + dst_prime).digest()
        output.extend(previous)
    return bytes(output[:length])


def lpha_scalar(domain, *fields):
    """Hash to a nonzero integer; wire serialization is accounted outside this unit."""
    message = b"".join(fields)
    counter = 0
    while True:
        uniform = xmd_sha256(message + counter.to_bytes(4, "big"), domain, 48)
        result = int.from_bytes(uniform, "big") % ORDER
        if result:
            return result
        counter += 1


def lpha_mask(point):
    return xmd_sha256(point, DOMAIN[4], 77)


def aha_hash(label, output_length, *fields):
    return sha256(label + b"".join(fields)).digest()[:output_length]


def xor_fields(left, right):
    return bytes(a ^ b for a, b in zip(left, right, strict=True))


def scalar_mul(left, right):
    return (left * right) % ORDER


def scalar_add(left, right):
    return (left + right) % ORDER


def fixture_material(index, name, length):
    seed = b"CEE-uniform-fixture-v1/" + bytes([index]) + name.encode("ascii")
    return shake_256(seed).digest(length)


def fixture_scalar(index, name):
    return 1 + int.from_bytes(fixture_material(index, name, 48), "big") % (ORDER - 1)


def checked(condition, message):
    if not condition:
        raise ValueError(message)


def aha_fixture(curve, index):
    """A single-user vector/challenge/response from an established access context."""
    router, previous, target = (fixture_material(index, role, 13) for role in ("r", "s", "t"))
    rand = fixture_material(index, "vector-random", 32)
    prior_key = fixture_material(index, "established-access-key", 16)
    challenge_ts = (65535 + index).to_bytes(4, "big")
    response_ts = (65536 + index).to_bytes(4, "big")
    cert = curve.mul(fixture_scalar(index, "aha-certificate"))
    z = fixture_scalar(index, "aha-mobile-access-nonce")
    v = fixture_scalar(index, "aha-target-challenge-nonce")
    old, challenge = curve.mul(z, cert), curve.mul(v, cert)

    av_args = (rand, router, previous, target, cert, old, prior_key)
    av = aha_hash(b"3", 20, *av_args)
    xres_args = (rand, av, prior_key)
    xres = aha_hash(b"3", 20, *xres_args)
    key_suffix = (router, previous, target, challenge_ts)
    key_args = (curve.mul(v, old), *key_suffix)
    target_key = aha_hash(b"4", 16, *key_args)
    auth_args = (rand, av, challenge, target_key, challenge_ts)
    target_auth = aha_hash(b"3", 20, *auth_args)

    mobile_av = aha_hash(b"3", 20, rand, router, previous, target, cert, old, prior_key)
    mobile_key = aha_hash(b"4", 16, curve.mul(z, challenge), *key_suffix)
    mobile_auth = aha_hash(b"3", 20, rand, mobile_av, challenge, mobile_key, challenge_ts)
    checked(target_auth == mobile_auth and target_key == mobile_key, "AHA-BV challenge or key disagreement")
    mobile_xres = aha_hash(b"3", 20, rand, mobile_av, prior_key)
    mobile_response = aha_hash(b"3", 20, rand, mobile_xres, mobile_key, response_ts)
    final_args = (rand, xres, target_key, response_ts)
    checked(mobile_response == aha_hash(b"3", 20, *final_args), "AHA-BV final response disagreement")
    return {"H216": av_args, "H69": xres_args, "H108": key_args, "H137": auth_args, "H73": final_args}


def lpha_fixture(curve, index):
    """Single-user credential binding, request verification and session confirmation."""
    router, target = (fixture_material(index, role, 13) for role in ("r", "t"))
    first_ts = (65535 + index).to_bytes(4, "big")
    reply_ts = (65536 + index).to_bytes(4, "big")
    master = fixture_scalar(0, "long-term-AMF")
    pk_amf = curve.mul(master)
    qi, qj = (fixture_scalar(index, role) for role in ("lpha-mobile-credential", "lpha-target-credential"))
    pk_i, pk_j = curve.mul(qi), curve.mul(qj)
    user_binding, target_binding = (router, pk_i, pk_amf), (target, pk_j)
    user_h = lpha_scalar(DOMAIN[2], *user_binding)
    target_h = lpha_scalar(DOMAIN[3], *target_binding)
    user_sk = scalar_add(qi, scalar_mul(user_h, master))
    target_sk = scalar_add(qj, scalar_mul(target_h, master))

    ri, rj = (fixture_scalar(index, role) for role in ("lpha-user-ephemeral", "lpha-target-ephemeral"))
    ri_point, rj_point = curve.mul(ri), curve.mul(rj)
    target_pub = curve.add(pk_j, curve.mul(target_h, pk_amf))
    mobile_shared = curve.mul(ri, target_pub)
    mask = lpha_mask(mobile_shared)
    masked = xor_fields(mask, router + pk_i)
    challenge = (first_ts, ri_point, mobile_shared)
    user_sig = scalar_add(ri, scalar_mul(lpha_scalar(DOMAIN[2], *challenge), user_sk))

    target_shared = curve.mul(target_sk, ri_point)
    recovered = xor_fields(lpha_mask(target_shared), masked)
    checked(recovered == router + pk_i, "LPHA recovered credential disagreement")
    recovered_id, recovered_pk = recovered[:13], recovered[13:]
    recovered_h = lpha_scalar(DOMAIN[2], recovered_id, recovered_pk, pk_amf)
    user_pub = curve.add(recovered_pk, curve.mul(recovered_h, pk_amf))
    target_c = lpha_scalar(DOMAIN[2], first_ts, ri_point, target_shared)
    checked(curve.mul(user_sig) == curve.add(ri_point, curve.mul(target_c, user_pub)), "LPHA signature disagreement")

    reply = (reply_ts, rj_point)
    target_factor = scalar_mul(lpha_scalar(DOMAIN[3], *reply), rj)
    key = curve.add(target_shared, curve.mul(target_factor, ri_point))
    confirmation = (target, ri_point, rj_point, key)
    sent = lpha_scalar(DOMAIN[5], *confirmation).to_bytes(32, "big")
    mobile_factor = scalar_mul(lpha_scalar(DOMAIN[3], *reply), ri)
    mobile_key = curve.add(mobile_shared, curve.mul(mobile_factor, rj_point))
    expected = lpha_scalar(DOMAIN[5], target, ri_point, rj_point, mobile_key).to_bytes(32, "big")
    checked(sent == expected and key == mobile_key, "LPHA confirmation or key disagreement")

    return {
        "F": (ri,), "V": (ri, target_pub), "A": (pk_j, curve.mul(target_h, pk_amf)),
        "M": (target_c, user_sk), "S": (ri, scalar_mul(target_c, user_sk)),
        "X": (mask, router + pk_i), "W": (mobile_shared,),
        "Q77": target_binding, "Q141": user_binding, "Q132": challenge,
        "Q68": reply, "Q205": confirmation,
    }


def indexed_call(function, operands):
    def call(index):
        return function(*operands[index])
    return call


def make_public_workloads():
    """Return one indexed callable per primitive and JSON-serializable audit evidence."""
    vector = bytes.fromhex(
        "af84c27ccfd45d41914fdff5df25293e221afc53d8ad2ac0"
        "6d5e3e29485dadbee0d121587713a3e0dd4d5e69e93eb7cd4f5df4"
        "cd103e188cf60cb02edc3edf18eda8576c412b18ffb658e3dd6ec8"
        "49469b979d444cf7b26911a08e63cf31f9dcc541708d3491184472"
        "c2c29bb749d4286b004ceb5ee6b9a7fa5b646c993f0ced"
    )
    checked(xmd_sha256(b"", b"QUUX-V01-CS02-with-expander-SHA256-128", 128) == vector,
            "RFC 9380 K.1 four-block vector mismatch")
    curve = Curve(named(nid(b"prime256v1")), 32, ORDER)
    checked(curve.group and group_check(curve.group, ctx) == 1, "Invalid P-256 group")
    checked(curve.mul(1) == GENERATOR and curve.mul(ORDER + 1) == GENERATOR, "P-256 generator or order mismatch")
    checked(curve.mul(2, GENERATOR) == curve.add(GENERATOR, GENERATOR) == curve.mul(2),
            "P-256 fixed, explicit-point or addition API mismatch")
    functions = {
        "F": curve.mul, "V": curve.mul, "A": curve.add,
        "M": scalar_mul, "S": scalar_add, "X": xor_fields, "W": lpha_mask,
        "H216": partial(aha_hash, b"3", 20), "H69": partial(aha_hash, b"3", 20),
        "H108": partial(aha_hash, b"4", 16), "H137": partial(aha_hash, b"3", 20),
        "H73": partial(aha_hash, b"3", 20),
        "Q77": partial(lpha_scalar, DOMAIN[3]), "Q141": partial(lpha_scalar, DOMAIN[2]),
        "Q132": partial(lpha_scalar, DOMAIN[2]), "Q68": partial(lpha_scalar, DOMAIN[3]),
        "Q205": partial(lpha_scalar, DOMAIN[5]),
    }
    operands = {key: [] for key in functions}
    for index in range(FIXTURES):
        row = aha_fixture(curve, index) | lpha_fixture(curve, index)
        checked(row.keys() == functions.keys(), "Missing workload fixture")
        for key, args in row.items():
            if key.startswith(("H", "Q")):
                field_bytes = sum(map(len, args))
                checked(field_bytes + int(key.startswith("H")) == int(key[1:]), "Wrong field width for " + key)
            operands[key].append(args)
    workloads = {key: indexed_call(function, operands[key]) for key, function in functions.items()}
    checks = {
        "group": "P-256", "fixtures": FIXTURES, "point_bytes": 64, "scalar_bytes": 32,
        "id_bytes": 13, "timestamp_bytes": 4, "rfc9380_k1_four_block_vector": True,
        "generator_order_and_addition": True, "aha_native_handovers_verified": FIXTURES,
        "lpha_native_handovers_verified": FIXTURES, "lpha_h5_wire_bytes": 32,
        "lpha_domains": {str(i): dst.decode("ascii") for i, dst in DOMAIN.items()},
        "lpha_counter_bytes": 4, "lpha_uniform_bytes_before_reduction": 48,
        "lpha_mask_output_bytes": 77, "aha_h3_output_bytes": 20, "aha_h4_output_bytes": 16,
        "aha_input_key_includes_one_byte_label": True, "lpha_q_key_counts_field_bytes_only": True,
        "fixture_generation": "SHAKE256, CEE-uniform-fixture-v1/, index 0..31 and distinct role names",
    }
    return workloads, checks
