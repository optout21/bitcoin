#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test P2MRDD outputs (DoubleDummy signature scheme exercise, Lesson 3).

See doc/design/New_signature_scheme_exercise.md.

P2MRDD outputs are witness v13 outputs committing to the Merkle root of a tapscript tree, with no key path.
This test:
- checks P2MRDD addresses and scripts in RPCs;
- funds P2MRDD outputs through their addresses;
- spends them before activation (non-standard, but anything is valid in a block, as they are unencumbered),
  and after activation (valid spends are accepted, invalid ones are rejected by the mempool and in blocks);
- checks the policy rules for P2MRDD spends.
"""

from test_framework.blocktools import COINBASE_MATURITY
from test_framework.doubledummy import (
    compute_dd_pubkey,
    generate_dd_privkey,
    sign_dd,
)
from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
)
from test_framework.script import (
    ANNEX_TAG,
    CScript,
    OP_CHECKDDSIG,
    OP_CHECKSEQUENCEVERIFY,
    OP_DROP,
    SIGHASH_DEFAULT,
    TaprootSignatureHash,
    p2mrdd_construct,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)
from test_framework.wallet import MiniWallet

ACTIVATION_HEIGHT = 200
AMOUNT = 100_000
FEE = 1_000
CSV_DELAY = 5


class P2MRDDTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[f"-testactivationheight=checkddsig@{ACTIVATION_HEIGHT}"]]

    def fund(self):
        """Create a P2MRDD output, through its address."""
        res = self.wallet.send_to(from_node=self.nodes[0], scriptPubKey=self.script_pubkey, amount=AMOUNT, fee=FEE)
        return {"txid": res["txid"], "vout": res["sent_vout"]}

    def create_tx(self, utxo, *, sequence=0):
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(COutPoint(int(utxo["txid"], 16), utxo["vout"]), nSequence=sequence)]
        tx.vout = [CTxOut(AMOUNT - FEE, self.wallet.get_output_script())]
        return tx

    def set_witness(self, tx, stack):
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = stack
        return tx

    def control_block(self, leaf_name):
        leaf = self.p2mrdd.leaves[leaf_name]
        return bytes([leaf.version]) + leaf.merklebranch

    def spend(self, utxo, leaf_name, privkey, *, sequence=0, corrupt=False, annex=None):
        """Create a transaction spending utxo through a "<DD pubkey> ... OP_CHECKDDSIG" leaf."""
        tx = self.create_tx(utxo, sequence=sequence)
        leaf = self.p2mrdd.leaves[leaf_name]
        sighash = TaprootSignatureHash(tx, [CTxOut(AMOUNT, self.p2mrdd.scriptPubKey)], SIGHASH_DEFAULT, 0,
                                       scriptpath=True, leaf_script=leaf.script, codeseparator_pos=0xffffffff, annex=annex)
        sig = sign_dd(privkey, sighash)
        if corrupt:
            sig = sig[:100] + bytes([sig[100] ^ 1]) + sig[101:]
        stack = [sig, leaf.script, self.control_block(leaf_name)]
        if annex is not None:
            stack.append(annex)
        return self.set_witness(tx, stack)

    def assert_mempool_reject(self, tx, reason):
        res = self.nodes[0].testmempoolaccept([tx.serialize().hex()])[0]
        assert_equal(res["allowed"], False)
        assert_equal(res["reject-reason"], reason)

    def assert_block_reject(self, tx, reason):
        assert_raises_rpc_error(-25, reason, self.generateblock, self.nodes[0],
                                output=self.wallet.get_address(), transactions=[tx.serialize().hex()])

    def mine(self, tx):
        self.generateblock(self.nodes[0], output=self.wallet.get_address(), transactions=[tx.serialize().hex()])

    def assert_spent(self, utxo):
        assert_equal(self.nodes[0].gettxout(utxo["txid"], utxo["vout"]), None)

    def run_test(self):
        node = self.nodes[0]
        self.wallet = MiniWallet(node)
        self.generate(self.wallet, COINBASE_MATURITY + 10)

        # A script tree with two leaves: a DoubleDummy key A, or after a relative timelock a DoubleDummy key B.
        self.privkey_a = generate_dd_privkey()
        self.privkey_b = generate_dd_privkey()
        self.p2mrdd = p2mrdd_construct([
            ("a", CScript([compute_dd_pubkey(self.privkey_a), OP_CHECKDDSIG])),
            ("b", CScript([CSV_DELAY, OP_CHECKSEQUENCEVERIFY, OP_DROP, compute_dd_pubkey(self.privkey_b), OP_CHECKDDSIG])),
        ])

        self.log.info("P2MRDD addresses and scripts in RPCs")
        decoded = node.decodescript(self.p2mrdd.scriptPubKey.hex())
        assert_equal(decoded["type"], "witness_v13_p2mrdd")
        address = decoded["address"]
        assert address.startswith("bcrt1d")
        assert_equal(len(address), 64)
        info = node.validateaddress(address)
        assert_equal(info["isvalid"], True)
        assert_equal(info["iswitness"], True)
        assert_equal(info["witness_version"], 13)
        assert_equal(info["witness_program"], self.p2mrdd.merkle_root.hex())
        assert_equal(info["scriptPubKey"], self.p2mrdd.scriptPubKey.hex())
        assert_equal(node.getdescriptorinfo(f"addr({address})")["descriptor"].split("#")[0], f"addr({address})")
        # Fund P2MRDD outputs using the scriptPubKey decoded from the address by the node.
        self.script_pubkey = bytes.fromhex(info["scriptPubKey"])

        utxos = [self.fund() for _ in range(5)]
        self.generate(node, 1)
        assert node.getblockcount() + 1 < ACTIVATION_HEIGHT

        self.log.info("Before activation: P2MRDD spends are non-standard")
        self.assert_mempool_reject(self.spend(utxos[0], "a", self.privkey_a),
                                   "mempool-script-verify-flag-failed (Witness version reserved for soft-fork upgrades)")

        self.log.info("Before activation: P2MRDD outputs are unencumbered, any witness is valid in a block")
        self.mine(self.set_witness(self.create_tx(utxos[0]), [b"\x01"]))
        self.assert_spent(utxos[0])

        self.log.info("Activate")
        self.generate(node, ACTIVATION_HEIGHT - 1 - node.getblockcount())

        self.log.info("After activation: no key path")
        tx = self.set_witness(self.create_tx(utxos[1]), [bytes(64)])
        self.assert_mempool_reject(tx, "bad-witness-nonstandard")
        self.assert_block_reject(tx, "block-script-verify-flag-failed (P2MRDD spend requires a script and a control block)")

        self.log.info("After activation: wrong control blocks are rejected")
        tx = self.spend(utxos[1], "a", self.privkey_a)
        tx.wit.vtxinwit[0].scriptWitness.stack[-1] = self.control_block("b")
        self.assert_block_reject(tx, "block-script-verify-flag-failed (Witness program hash mismatch)")
        tx.wit.vtxinwit[0].scriptWitness.stack[-1] = self.control_block("a") + b"\x00"
        self.assert_block_reject(tx, "block-script-verify-flag-failed (Invalid P2MRDD control block size)")
        tx.wit.vtxinwit[0].scriptWitness.stack[-1] = bytes([self.control_block("a")[0] | 1]) + self.control_block("a")[1:]
        self.assert_block_reject(tx, "block-script-verify-flag-failed (Invalid P2MRDD control block leaf version byte)")

        self.log.info("After activation: an invalid signature is rejected")
        tx = self.spend(utxos[1], "a", self.privkey_a, corrupt=True)
        self.assert_mempool_reject(tx, "mempool-script-verify-flag-failed (Invalid DoubleDummy signature)")
        self.assert_block_reject(tx, "block-script-verify-flag-failed (Invalid DoubleDummy signature)")
        # The key of the other leaf.
        self.assert_mempool_reject(self.spend(utxos[1], "a", self.privkey_b),
                                   "mempool-script-verify-flag-failed (Invalid DoubleDummy signature)")

        self.log.info("After activation: an annex is valid, but non-standard")
        tx = self.spend(utxos[1], "a", self.privkey_a, annex=bytes([ANNEX_TAG, 0x01]))
        self.assert_mempool_reject(tx, "bad-witness-nonstandard")
        self.mine(tx)
        self.assert_spent(utxos[1])

        self.log.info("After activation: valid spends through the mempool, using both leaves")
        txid_a = node.sendrawtransaction(self.spend(utxos[2], "a", self.privkey_a).serialize().hex())
        # Leaf b: the relative timelock is enforced (the output is already old enough, but nSequence must be set).
        self.assert_mempool_reject(self.spend(utxos[3], "b", self.privkey_b, sequence=CSV_DELAY - 1),
                                   "mempool-script-verify-flag-failed (Locktime requirement not satisfied)")
        txid_b = node.sendrawtransaction(self.spend(utxos[3], "b", self.privkey_b, sequence=CSV_DELAY).serialize().hex())
        assert_equal(sorted(node.getrawmempool()), sorted([txid_a, txid_b]))
        self.generate(node, 1)
        assert_equal(node.getrawmempool(), [])
        self.assert_spent(utxos[2])
        self.assert_spent(utxos[3])

        self.log.info("After activation: a valid spend directly in a block")
        self.mine(self.spend(utxos[4], "a", self.privkey_a))
        self.assert_spent(utxos[4])


if __name__ == '__main__':
    P2MRDDTest(__file__).main()
