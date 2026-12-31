"""Three-candidate S2 workloads for an indexed, same-batch timing runner.

In S2, matched/primitives.py:profile defines the ten
timed calls. evaluate.py supplies CRT, recovery residues, HKDF and AES-CTR;
benchmark_crt_ablation.py:fixture_for and ticket_aad supply the profile.
The routines are reproduced here to avoid the output-directory creation on
import in evaluate.py. Test fixtures and their preflight checks are untimed.
"""

import hashlib
import hmac
import math
import os
import random
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


PREFIX = b"CEE-HO-v1:"
SALT = bytes(32)
ROUTER = (1).to_bytes(13, "big")
TARGETS = tuple(i.to_bytes(13, "big") for i in (100, 101, 102))
EXPIRY = (1800000000).to_bytes(4, "big")
PAYLOAD = bytes(256)
AAD = PREFIX + b"candidate-master-wrap" + ROUTER + TARGETS[0]


def crt(residues, moduli):
    product = math.prod(moduli)
    return sum(r * (product // n) * pow(product // n, -1, n)
               for r, n in zip(residues, moduli)) % product


def expand(prk, info, length):
    return hmac.digest(prk, PREFIX + info + b"\x01", "sha256")[:length]


def kdf(key, info, length=16):
    return expand(hmac.digest(SALT, key, "sha256"), info, length)


def session_key(key, eta, expiry, router, target):
    return kdf(key, b"session" + router + target + eta + expiry)


def traffic_keys(master):
    prk = hmac.digest(SALT, master, "sha256")
    return expand(prk, b"enc", 16), expand(prk, b"mac", 32)


def encrypt(key, data, iv):
    context = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
    return iv + context.update(data) + context.finalize()


def decrypt(key, ciphertext):
    context = Cipher(algorithms.AES(key), modes.CTR(ciphertext[:16])).decryptor()
    return context.update(ciphertext[16:]) + context.finalize()


def verify(mac_key, message, tag):
    if not hmac.compare_digest(hmac.digest(mac_key, message, "sha256")[:20], tag):
        raise ValueError("MAC")


@dataclass
class Fixture:
    moduli: list
    residues: list
    token: int
    key: bytes
    enc_key: bytes
    mac_key: bytes
    iv: bytes
    ciphertext: bytes
    packed: bytes
    tag: bytes
    aead: AESGCM
    nonce: bytes
    ticket: bytes
    sealed: bytes


def make_fixture(rng):
    moduli = []
    while len(moduli) < 3:
        n = rng.getrandbits(160) | (1 << 159) | 1
        if all(math.gcd(n, old) == 1 for old in moduli):
            moduli.append(n)

    residues = []
    for modulus, target in zip(moduli, TARGETS):
        while True:
            seed = os.urandom(16)
            eta = hashlib.sha256(PREFIX + b"recovery" + seed + ROUTER + target).digest()[:16]
            residue = int.from_bytes(eta + EXPIRY, "big")
            if residue < modulus:
                residues.append(residue)
                break
    token = crt(residues, moduli)
    key = os.urandom(16)
    enc_key, mac_key = traffic_keys(key)
    iv = os.urandom(16)
    ciphertext = encrypt(enc_key, PAYLOAD, iv)
    packed = PREFIX + b"handover" + token.to_bytes(60, "big") + ROUTER + ciphertext
    tag = hmac.digest(mac_key, packed, "sha256")[:20]
    aead = AESGCM(key)
    nonce = os.urandom(12)
    ticket = key + EXPIRY
    sealed = aead.encrypt(nonce, ticket, AAD)
    return Fixture(moduli, residues, token, key, enc_key, mac_key, iv,
                   ciphertext, packed, tag, aead, nonce, ticket, sealed)


def make_proposed_workloads():
    """Return {operation: callback(fixture_index)} and JSON-compatible checks."""
    rng = random.Random(20260924)
    fixtures = [make_fixture(rng) for _ in range(32)]

    def seal(i):
        f = fixtures[i]
        return f.aead.encrypt(f.nonce, f.ticket, AAD)

    def open_ticket(i):
        f = fixtures[i]
        return f.aead.decrypt(f.nonce, f.sealed, AAD)

    def make_tag(i):
        f = fixtures[i]
        return hmac.digest(f.mac_key, f.packed, "sha256")[:20]

    def check_tag(i):
        f = fixtures[i]
        verify(f.mac_key, f.packed, f.tag)

    def derive_key(i):
        key = fixtures[i].key
        # The S2 unit test intentionally uses the same 16-byte sample for eta.
        return session_key(key, key, EXPIRY, ROUTER, TARGETS[0])

    workloads = {
        "CRT": lambda i: crt(fixtures[i].residues, fixtures[i].moduli),
        "mod": lambda i: fixtures[i].token % fixtures[i].moduli[0],
        "key": derive_key,
        "sub": lambda i: traffic_keys(fixtures[i].key),
        "enc": lambda i: encrypt(fixtures[i].enc_key, PAYLOAD, fixtures[i].iv),
        "dec": lambda i: decrypt(fixtures[i].enc_key, fixtures[i].ciphertext),
        "tag": make_tag,
        "ver": check_tag,
        "seal": seal,
        "open": open_ticket,
    }
    for i, f in enumerate(fixtures):
        rebuilt = workloads["CRT"](i)
        if (not all(rebuilt % n == r for n, r in zip(f.moduli, f.residues))
                or workloads["mod"](i) != f.residues[0]):
            raise ValueError("CRT residue check failed")

        def reference_hkdf(info, length):
            return HKDF(hashes.SHA256(), length, SALT, PREFIX + info).derive(f.key)

        info = b"session" + ROUTER + TARGETS[0] + f.key + EXPIRY
        if (workloads["key"](i) != reference_hkdf(info, 16)
                or workloads["sub"](i) != (reference_hkdf(b"enc", 16),
                                            reference_hkdf(b"mac", 32))):
            raise ValueError("HKDF output mismatch")
        if (len(f.packed) != 363 or len(AAD) != 57 or len(f.ticket) != 20
                or workloads["enc"](i) != f.ciphertext or workloads["dec"](i) != PAYLOAD
                or workloads["tag"](i) != f.tag or workloads["seal"](i) != f.sealed
                or workloads["open"](i) != f.ticket):
            raise ValueError("Cipher, MAC or input-length check failed")
        workloads["ver"](i)
        wrong_tag = bytes([f.tag[0] ^ 1]) + f.tag[1:]
        try:
            verify(f.mac_key, f.packed, wrong_tag)
        except ValueError:
            pass
        else:
            raise ValueError("Invalid MAC accepted")
        try:
            f.aead.decrypt(f.nonce, f.sealed, AAD + b"x")
        except InvalidTag:
            pass
        else:
            raise ValueError("Mismatched ticket AAD accepted")
    checks = {
        "fixtures_checked": len(fixtures), "operations_checked": list(workloads),
        "candidates": 3, "modulus_bits": 160, "recovery_tag_bits": 128,
        "token_bytes": 60, "payload_bytes": len(PAYLOAD), "mac_input_bytes": 363,
        "gcm_plaintext_bytes": 20, "gcm_aad_bytes": len(AAD),
        "hkdf_reference_verified": True, "modified_mac_and_aad_rejected": True,
    }
    return workloads, checks
