#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""DoubleDummy signature scheme (for testing only; see doc/design/New_signature_scheme_exercise.md).

- A private key is two independent secp256k1 private keys (64 bytes).
- A public key is two BIP340 x-only public keys (64 bytes).
- A signature is two BIP340-style Schnorr signatures over the same message (128 bytes),
  with "DoubleDummy/challenge" as the challenge hash tag instead of "BIP0340/challenge".

This is a Python reimplementation of src/doubledummy/, and is slow and not constant time.
"""

import unittest

from .key import (
    compute_xonly_pubkey,
    generate_privkey,
    sign_schnorr,
    verify_schnorr,
)

DD_CHALLENGE_TAG = "DoubleDummy/challenge"
DD_PRIVKEY_SIZE = 64
DD_PUBKEY_SIZE = 64
DD_SIGNATURE_SIZE = 128


def generate_dd_privkey():
    """Generate a random DoubleDummy private key (64 bytes)."""
    return generate_privkey() + generate_privkey()


def compute_dd_pubkey(privkey):
    """Compute the DoubleDummy public key (64 bytes) for a private key (64 bytes)."""
    assert len(privkey) == DD_PRIVKEY_SIZE
    return compute_xonly_pubkey(privkey[:32])[0] + compute_xonly_pubkey(privkey[32:])[0]


def sign_dd(privkey, msg, aux=None):
    """Create a DoubleDummy signature (128 bytes) over a 32-byte message."""
    assert len(privkey) == DD_PRIVKEY_SIZE
    assert len(msg) == 32
    return (sign_schnorr(privkey[:32], msg, aux, challenge_tag=DD_CHALLENGE_TAG) +
            sign_schnorr(privkey[32:], msg, aux, challenge_tag=DD_CHALLENGE_TAG))


def verify_dd(pubkey, sig, msg):
    """Verify a DoubleDummy signature (128 bytes, without hash type) over a 32-byte message."""
    if len(pubkey) != DD_PUBKEY_SIZE or len(sig) != DD_SIGNATURE_SIZE or len(msg) != 32:
        return False
    return (verify_schnorr(pubkey[:32], sig[:64], msg, challenge_tag=DD_CHALLENGE_TAG) and
            verify_schnorr(pubkey[32:], sig[64:], msg, challenge_tag=DD_CHALLENGE_TAG))


class TestFrameworkDoubleDummy(unittest.TestCase):
    def test_vector(self):
        """Same test vector as doubledummy_test_vector in src/test/doubledummy_tests.cpp."""
        privkey = bytes.fromhex("B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF"
                                "C90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B14E5C9")
        msg = bytes.fromhex("243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89")
        aux = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000001")
        pubkey = compute_dd_pubkey(privkey)
        self.assertEqual(pubkey.hex(), "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659"
                                       "dd308afec5777e13121fa72b9cc1b7cc0139715309b086c960e18fd969774eb8")
        sig = sign_dd(privkey, msg, aux)
        self.assertEqual(sig.hex(), "6896bd60eeae296db48a229ff71dfe071bde413e6d43f917dc8dcf8c78de3341"
                                    "3fb8ec827a01731a0521024e5d0ba4ef0d276a11ad24eb2f62027d1088abc011"
                                    "bd4c342617435cc06d128a1576594826c536413e558f8f2c5d783977b0d39cb9"
                                    "6ffa9ef5278320b7a089f09a8bfada4b61530ba4a7fa695a2533cfcd6b47c2e4")
        self.assertTrue(verify_dd(pubkey, sig, msg))

    def test_sign_verify(self):
        privkey = generate_dd_privkey()
        pubkey = compute_dd_pubkey(privkey)
        msg = bytes(range(32))
        sig = sign_dd(privkey, msg)
        self.assertTrue(verify_dd(pubkey, sig, msg))
        self.assertFalse(verify_dd(pubkey, sig, bytes(32)))
        self.assertFalse(verify_dd(pubkey[32:] + pubkey[:32], sig, msg))
        corrupted = bytearray(sig)
        corrupted[100] ^= 1
        self.assertFalse(verify_dd(pubkey, bytes(corrupted), msg))
        # Neither half is a valid BIP340 signature.
        self.assertFalse(verify_schnorr(pubkey[:32], sig[:64], msg))
        self.assertFalse(verify_schnorr(pubkey[32:], sig[64:], msg))
