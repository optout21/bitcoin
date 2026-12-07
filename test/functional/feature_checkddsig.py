#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test OP_CHECKDDSIG (DoubleDummy signature scheme exercise, Lesson 2).

See doc/design/New_signature_scheme_exercise.md.

A P2TR output with a tapscript leaf "<DD pubkey> OP_CHECKDDSIG" (key path disabled
with the NUMS point H) is spent:
- before activation, where 0xdd is OP_SUCCESS221: spends are non-standard, but anything is valid in a block;
- after activation: valid DoubleDummy signatures are accepted, invalid ones are rejected
  by both the mempool and block validation.
Also, the larger stack item size limit (policy) only applies to scripts using OP_CHECKDDSIG.
"""

from test_framework.blocktools import COINBASE_MATURITY
from test_framework.doubledummy import (
    compute_dd_pubkey,
    generate_dd_privkey,
    sign_dd,
)
from test_framework.key import H_POINT
from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
)
from test_framework.script import (
    CScript,
    OP_CHECKDDSIG,
    OP_DROP,
    OP_TRUE,
    SIGHASH_ALL,
    SIGHASH_ANYONECANPAY,
    SIGHASH_DEFAULT,
    SIGHASH_SINGLE,
    TaprootSignatureHash,
    taproot_construct,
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


class CheckDDSigTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[f"-testactivationheight=checkddsig@{ACTIVATION_HEIGHT}"]]

    def fund(self):
        """Create a P2TR output spendable with the DoubleDummy key."""
        res = self.wallet.send_to(from_node=self.nodes[0], scriptPubKey=self.tap.scriptPubKey, amount=AMOUNT, fee=FEE)
        return {"txid": res["txid"], "vout": res["sent_vout"]}

    def create_tx(self, utxo):
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(utxo["txid"], 16), utxo["vout"]))]
        tx.vout = [CTxOut(AMOUNT - FEE, self.wallet.get_output_script())]
        return tx

    def add_witness(self, tx, leaf_name, inputs):
        leaf = self.tap.leaves[leaf_name]
        control_block = bytes([leaf.version + self.tap.negflag]) + self.tap.internal_pubkey + leaf.merklebranch
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = inputs + [leaf.script, control_block]
        return tx

    def spend_drop(self, utxo, item_size):
        """Create a transaction spending utxo through the OP_DROP leaf, with a stack item of the given size."""
        return self.add_witness(self.create_tx(utxo), "drop", [bytes(item_size)])

    def spend(self, utxo, *, hash_type=SIGHASH_DEFAULT, corrupt=False, empty_sig=False):
        """Create a transaction spending utxo through the OP_CHECKDDSIG leaf."""
        tx = self.create_tx(utxo)
        spent_outputs = [CTxOut(AMOUNT, self.tap.scriptPubKey)]

        leaf = self.tap.leaves["dd"]
        if empty_sig:
            sig = b""
        else:
            sighash = TaprootSignatureHash(tx, spent_outputs, hash_type, 0, scriptpath=True, leaf_script=leaf.script,
                                           codeseparator_pos=0xffffffff)
            sig = sign_dd(self.privkey, sighash)
            if hash_type != SIGHASH_DEFAULT:
                sig += bytes([hash_type])
            if corrupt:
                sig = sig[:100] + bytes([sig[100] ^ 1]) + sig[101:]
        return self.add_witness(tx, "dd", [sig])

    def assert_mempool_reject(self, tx, reason):
        res = self.nodes[0].testmempoolaccept([tx.serialize().hex()])[0]
        assert_equal(res["allowed"], False)
        assert_equal(res["reject-reason"], reason)

    def assert_spent(self, utxo):
        assert_equal(self.nodes[0].gettxout(utxo["txid"], utxo["vout"]), None)

    def run_test(self):
        node = self.nodes[0]
        self.wallet = MiniWallet(node)
        self.generate(self.wallet, COINBASE_MATURITY + 10)

        self.privkey = generate_dd_privkey()
        pubkey = compute_dd_pubkey(self.privkey)
        self.tap = taproot_construct(bytes.fromhex(H_POINT), [
            ("dd", CScript([pubkey, OP_CHECKDDSIG])),
            ("drop", CScript([OP_DROP, OP_TRUE])),
        ])

        utxos = [self.fund() for _ in range(7)]
        self.generate(node, 1)
        assert node.getblockcount() + 1 < ACTIVATION_HEIGHT

        self.log.info("Before activation: OP_CHECKDDSIG spends are non-standard (OP_SUCCESS221)")
        self.assert_mempool_reject(self.spend(utxos[0]), "mempool-script-verify-flag-failed (OP_SUCCESSx reserved for soft-fork upgrades)")

        self.log.info("Before activation: even an invalid signature is valid in a block")
        tx = self.spend(utxos[0], corrupt=True)
        self.generateblock(node, output=self.wallet.get_address(), transactions=[tx.serialize().hex()])
        self.assert_spent(utxos[0])

        self.log.info("Activate OP_CHECKDDSIG")
        self.generate(node, ACTIVATION_HEIGHT - 1 - node.getblockcount())
        assert_equal(node.getblockcount() + 1, ACTIVATION_HEIGHT)

        self.log.info("After activation: an invalid signature is rejected by the mempool")
        tx = self.spend(utxos[1], corrupt=True)
        self.assert_mempool_reject(tx, "mempool-script-verify-flag-failed (Invalid DoubleDummy signature)")

        self.log.info("After activation: an invalid signature is rejected in a block")
        assert_raises_rpc_error(-25, "block-script-verify-flag-failed (Invalid DoubleDummy signature)",
                                self.generateblock, node, output=self.wallet.get_address(), transactions=[tx.serialize().hex()])

        self.log.info("After activation: an empty signature results in false")
        self.assert_mempool_reject(self.spend(utxos[1], empty_sig=True),
                                   "mempool-script-verify-flag-failed (Script evaluated without error but finished with a false/empty top stack element)")

        self.log.info("After activation: valid signatures are accepted, with various hash types")
        txids = []
        for utxo, hash_type in zip(utxos[1:5], [SIGHASH_DEFAULT, SIGHASH_ALL, SIGHASH_SINGLE, SIGHASH_ALL | SIGHASH_ANYONECANPAY]):
            tx = self.spend(utxo, hash_type=hash_type)
            txids.append(node.sendrawtransaction(tx.serialize().hex()))
        assert_equal(sorted(node.getrawmempool()), sorted(txids))
        self.generate(node, 1)
        assert_equal(node.getrawmempool(), [])
        for utxo in utxos[1:5]:
            self.assert_spent(utxo)

        self.log.info("After activation: a valid signature is also accepted directly in a block")
        tx = self.spend(utxos[5])
        self.generateblock(node, output=self.wallet.get_address(), transactions=[tx.serialize().hex()])
        self.assert_spent(utxos[5])

        self.log.info("Stack items larger than 80 bytes are only standard in scripts using OP_CHECKDDSIG")
        self.assert_mempool_reject(self.spend_drop(utxos[6], 81), "bad-witness-nonstandard")
        self.assert_mempool_reject(self.spend_drop(utxos[6], 129), "bad-witness-nonstandard")
        node.sendrawtransaction(self.spend_drop(utxos[6], 80).serialize().hex())


if __name__ == '__main__':
    CheckDDSigTest(__file__).main()
