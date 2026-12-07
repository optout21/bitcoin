#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test wallet support for P2MRDD outputs (DoubleDummy signature scheme exercise, Lesson 4).

See doc/design/New_signature_scheme_exercise.md.

P2MRDD addresses use stand-alone (non-HD) DoubleDummy keys: every new address gets a new random key, in a new
mrdd(ddpk(KEY)) descriptor.
"""

from decimal import Decimal

from test_framework.descriptors import descsum_create
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_raises_rpc_error,
)

PASSPHRASE = "dd passphrase"


class WalletP2MRDDTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        # Encrypting a wallet that already has P2MRDD keys is tested with encryptwallet
        self.extra_args = [[], ["-deprecatedrpc=encryptwallet"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def fund(self, address, amount):
        txid = self.funder.sendtoaddress(address, amount)
        self.generate(self.nodes[0], 1)
        return txid

    def assert_p2mrdd_address(self, wallet, address, *, ischange=False, label=None):
        assert address.startswith("bcrt1d")
        info = wallet.getaddressinfo(address)
        assert_equal(info["ismine"], True)
        assert_equal(info["solvable"], True)
        assert_equal(info["iswitness"], True)
        assert_equal(info["witness_version"], 13)
        assert_equal(info["ischange"], ischange)
        assert info["desc"].startswith("mrdd(ddpk(")
        if label is not None:
            assert_equal(info["labels"], [label])
        return info

    def assert_spends_p2mrdd(self, wallet, txid):
        """Check that a wallet transaction spends P2MRDD outputs (at least one input), with P2MRDD witnesses."""
        tx = wallet.gettransaction(txid, verbose=True)["decoded"]
        num_p2mrdd = 0
        for txin in tx["vin"]:
            prevout = wallet.gettransaction(txin["txid"], verbose=True)["decoded"]["vout"][txin["vout"]]
            if prevout["scriptPubKey"]["type"] != "witness_v13_p2mrdd":
                continue
            num_p2mrdd += 1
            assert_equal(len(txin["txinwitness"]), 3)  # signature, leaf script, control block
            assert_equal(len(txin["txinwitness"][0]), 2 * 128)  # SIGHASH_DEFAULT
        assert_greater_than(num_p2mrdd, 0)
        return tx

    def spend_p2mrdd_utxo(self, wallet, dest):
        """Spend a P2MRDD UTXO of the wallet (explicitly selected) with signrawtransactionwithwallet."""
        utxo = [u for u in wallet.listunspent() if u["desc"].startswith("mrdd(")][0]
        raw = wallet.createrawtransaction([{"txid": utxo["txid"], "vout": utxo["vout"]}], {dest: utxo["amount"] - Decimal("0.001")})
        signed = wallet.signrawtransactionwithwallet(raw)
        assert_equal(signed["complete"], True)
        txid = wallet.sendrawtransaction(signed["hex"])
        self.assert_spends_p2mrdd(wallet, txid)
        return txid

    def p2mrdd_balance(self, wallet):
        return sum(u["amount"] for u in wallet.listunspent() if u["desc"].startswith("mrdd("))

    def run_test(self):
        self.funder = self.nodes[0].get_wallet_rpc(self.default_wallet_name)
        self.generate(self.nodes[0], 101)
        self.nodes[1].createwallet("w")
        w = self.nodes[1].get_wallet_rpc("w")

        self.log.info("New P2MRDD addresses, with new keys and descriptors")
        num_descs = len(w.listdescriptors()["descriptors"])
        addr1 = w.getnewaddress("label1", "p2mrdd")
        addr2 = w.getnewaddress("", "p2mrdd")
        assert addr1 != addr2
        info1 = self.assert_p2mrdd_address(w, addr1, label="label1")
        info2 = self.assert_p2mrdd_address(w, addr2, label="")
        assert info1["desc"] != info2["desc"]
        assert_equal(len(w.listdescriptors()["descriptors"]), num_descs + 2)
        # Change addresses
        change_addr = w.getrawchangeaddress("p2mrdd")
        self.assert_p2mrdd_address(w, change_addr, ischange=True)

        self.log.info("Receive coins")
        self.fund(addr1, 1)
        self.fund(addr2, 2)
        self.sync_all()
        assert_equal(w.getbalance(), 3)
        utxos = w.listunspent()
        assert_equal(len(utxos), 2)
        for utxo in utxos:
            assert_equal(utxo["spendable"], True)
            assert_equal(utxo["solvable"], True)
            assert utxo["desc"].startswith("mrdd(ddpk(")
        assert_equal(w.getreceivedbylabel("label1"), 1)

        self.log.info("Spend with sendtoaddress (with bech32 change)")
        dest = self.funder.getnewaddress()
        txid = w.sendtoaddress(dest, Decimal("0.5"))
        self.sync_mempools()
        tx = self.assert_spends_p2mrdd(w, txid)
        self.generate(self.nodes[0], 1)
        assert_equal(self.funder.gettransaction(txid)["confirmations"], 1)
        assert_equal(len(tx["vin"]), 1)

        self.log.info("Spend with sendmany, using several P2MRDD inputs")
        self.fund(w.getnewaddress("", "p2mrdd"), 1)
        self.fund(w.getnewaddress("", "p2mrdd"), 1)
        self.sync_all()
        p2mrdd_utxos = [u for u in w.listunspent() if u["desc"].startswith("mrdd(")]
        assert_equal(len(p2mrdd_utxos), 3)  # 2 + 1 + 1 (and bech32 change)
        txid = w.sendmany("", {dest: Decimal("3.9")})
        tx = self.assert_spends_p2mrdd(w, txid)
        assert_greater_than(len(tx["vin"]), 1)
        self.sync_mempools()
        self.generate(self.nodes[0], 1)

        self.log.info("P2MRDD change (fundrawtransaction with change_type, signrawtransactionwithwallet)")
        self.fund(w.getnewaddress("", "p2mrdd"), 1)
        self.sync_all()
        raw = w.createrawtransaction([], {dest: Decimal("0.3")})
        funded = w.fundrawtransaction(raw, {"change_type": "p2mrdd"})
        signed = w.signrawtransactionwithwallet(funded["hex"])
        assert_equal(signed["complete"], True)
        txid = self.nodes[1].sendrawtransaction(signed["hex"])
        change = self.nodes[1].decoderawtransaction(signed["hex"])["vout"][funded["changepos"]]
        assert_equal(change["scriptPubKey"]["type"], "witness_v13_p2mrdd")
        self.assert_p2mrdd_address(w, change["scriptPubKey"]["address"], ischange=True)
        self.sync_mempools()
        self.generate(self.nodes[0], 1)
        # The change is not listed as received
        assert all(entry["category"] != "receive" or entry["address"] != change["scriptPubKey"]["address"] for entry in w.listtransactions())
        # And it can be spent
        self.sync_all()
        txid = w.sendtoaddress(dest, w.getbalance(), subtractfeefromamount=True)
        self.sync_mempools()
        self.generate(self.nodes[0], 1)
        assert_equal(w.getbalance(), 0)

        self.log.info("bumpfee")
        self.fund(w.getnewaddress("", "p2mrdd"), 1)
        self.sync_all()
        txid = w.sendtoaddress(dest, Decimal("0.4"))
        bumped = w.bumpfee(txid)
        self.assert_spends_p2mrdd(w, bumped["txid"])
        assert_greater_than(bumped["fee"], bumped["origfee"])
        self.sync_mempools()
        assert bumped["txid"] in self.nodes[0].getrawmempool()
        self.generate(self.nodes[0], 1)

        self.log.info("-changetype / -addresstype p2mrdd")
        self.restart_node(1, extra_args=self.extra_args[1] + ["-changetype=p2mrdd", "-addresstype=p2mrdd"])
        self.connect_nodes(0, 1)
        self.nodes[1].loadwallet("w")
        w = self.nodes[1].get_wallet_rpc("w")
        addr = w.getnewaddress()
        self.assert_p2mrdd_address(w, addr)
        self.fund(addr, 1)
        self.sync_all()
        txid = w.sendtoaddress(dest, Decimal("0.2"))
        tx = w.gettransaction(txid, verbose=True)["decoded"]
        change = [o for o in tx["vout"] if o["scriptPubKey"]["address"] != dest]
        assert_equal(len(change), 1)
        assert_equal(change[0]["scriptPubKey"]["type"], "witness_v13_p2mrdd")
        self.sync_mempools()
        self.generate(self.nodes[0], 1)
        self.restart_node(1)
        self.connect_nodes(0, 1)
        self.nodes[1].loadwallet("w")
        w = self.nodes[1].get_wallet_rpc("w")

        self.log.info("The keys survive a wallet reload")
        balance = w.getbalance()
        assert_greater_than(balance, 0)
        txid = w.sendtoaddress(dest, Decimal("0.1"))
        self.assert_spends_p2mrdd(w, txid)
        self.sync_mempools()
        self.generate(self.nodes[0], 1)

        self.log.info("Encrypted wallets")
        self.nodes[1].createwallet("enc", passphrase=PASSPHRASE)
        enc = self.nodes[1].get_wallet_rpc("enc")
        enc.walletlock()
        assert_raises_rpc_error(-12, "Please enter the wallet passphrase with walletpassphrase first", enc.getnewaddress, "", "p2mrdd")
        enc.walletpassphrase(PASSPHRASE, 60)
        enc_addr = enc.getnewaddress("", "p2mrdd")
        self.assert_p2mrdd_address(enc, enc_addr)
        enc.walletlock()
        self.fund(enc_addr, 1)
        self.sync_all()
        assert_raises_rpc_error(-13, "Please enter the wallet passphrase", enc.sendtoaddress, dest, Decimal("0.1"))
        enc.walletpassphrase(PASSPHRASE, 60)
        txid = enc.sendtoaddress(dest, Decimal("0.1"))
        self.assert_spends_p2mrdd(enc, txid)
        # Also after a reload, and encrypting a wallet that already has P2MRDD keys
        self.nodes[1].unloadwallet("enc")
        self.nodes[1].loadwallet("enc")
        enc.walletpassphrase(PASSPHRASE, 60)
        enc.sendtoaddress(dest, Decimal("0.1"))
        w.encryptwallet(PASSPHRASE)
        assert_raises_rpc_error(-13, "Please enter the wallet passphrase", self.spend_p2mrdd_utxo, w, dest)
        w.walletpassphrase(PASSPHRASE, 60)
        self.spend_p2mrdd_utxo(w, dest)
        self.sync_mempools()
        self.generate(self.nodes[0], 1)

        self.log.info("listdescriptors and importdescriptors")
        self.fund(w.getnewaddress("", "p2mrdd"), 1)
        self.sync_all()
        assert_greater_than(self.p2mrdd_balance(w), 0)
        descs = [d for d in w.listdescriptors(True)["descriptors"] if d["desc"].startswith("mrdd(")]
        assert_greater_than(len(descs), 3)
        for d in descs:
            assert_equal(d["active"], False)
            assert "range" not in d
        pub_descs = [d["desc"] for d in w.listdescriptors()["descriptors"] if d["desc"].startswith("mrdd(")]
        assert_equal(len(pub_descs), len(descs))
        # Private keys are in Base58Check, public keys in hex
        assert all(len(d.split("(")[2].split(")")[0]) == 128 for d in pub_descs)
        assert all(len(d["desc"].split("(")[2].split(")")[0]) != 128 for d in descs)

        # Import with private keys into a new wallet, which can then spend
        self.nodes[1].createwallet("imp", blank=True)
        imp = self.nodes[1].get_wallet_rpc("imp")
        res = imp.importdescriptors([{"desc": d["desc"], "timestamp": 0} for d in descs])
        assert all(r["success"] for r in res)
        assert_equal(imp.getbalance(), self.p2mrdd_balance(w))
        # A blank wallet with private keys can also create P2MRDD addresses (no HD key needed)
        self.assert_p2mrdd_address(imp, imp.getnewaddress("", "p2mrdd"))

        # Watch-only import, with public keys
        self.nodes[1].createwallet("watch", disable_private_keys=True)
        watch = self.nodes[1].get_wallet_rpc("watch")
        res = watch.importdescriptors([{"desc": d, "timestamp": 0} for d in pub_descs])
        assert all(r["success"] for r in res)
        assert_equal(watch.getbalance(), self.p2mrdd_balance(w))
        assert_raises_rpc_error(-12, "Error: P2MRDD addresses can only be created in descriptor wallets with private keys", watch.getnewaddress, "", "p2mrdd")
        raw = watch.createrawtransaction([], {dest: Decimal("0.1")})
        funded = watch.fundrawtransaction(raw, {"changeAddress": w.getrawchangeaddress()})
        assert_equal(watch.signrawtransactionwithwallet(funded["hex"])["complete"], False)
        assert_equal(w.signrawtransactionwithwallet(funded["hex"])["complete"], True)
        # Private keys can't be imported into a watch-only wallet
        res = watch.importdescriptors([{"desc": descs[0]["desc"], "timestamp": 0}])
        assert_equal(res[0]["success"], False)
        assert_equal(res[0]["error"]["message"], "Cannot import private keys to a wallet with private keys disabled")

        # The wallet with the imported private keys can spend
        # (it has no HD keys for bech32 change, so spend without change)
        self.spend_p2mrdd_utxo(imp, dest)

        # P2MRDD descriptors can't be active (as they are not ranged)
        res = imp.importdescriptors([{"desc": descs[0]["desc"], "timestamp": 0, "active": True}])
        assert_equal(res[0]["success"], False)
        assert_equal(res[0]["error"]["message"], "Active descriptors must be ranged")

        self.log.info("Descriptor RPCs")
        desc = pub_descs[0]
        assert_equal(self.nodes[1].getdescriptorinfo(desc)["descriptor"], desc)
        assert_equal(self.nodes[1].getdescriptorinfo(desc)["isrange"], False)
        assert_equal(self.nodes[1].getdescriptorinfo(desc)["issolvable"], True)
        address = self.nodes[1].deriveaddresses(desc)[0]
        assert address.startswith("bcrt1d")
        assert_equal(w.getaddressinfo(address)["desc"], desc)
        assert_equal(self.nodes[1].getdescriptorinfo(descsum_create(desc.split("#")[0]))["descriptor"], desc)

        self.log.info("PSBTs: a wallet with the descriptor and keys can sign (there are no P2MRDD PSBT fields)")
        self.fund(w.getnewaddress("", "p2mrdd"), 1)
        self.fund(w.getnewaddress("", "p2mrdd"), 1)
        self.sync_all()
        p2mrdd_utxo = [u for u in w.listunspent() if u["desc"].startswith("mrdd(")][0]
        psbt = w.walletcreatefundedpsbt([{"txid": p2mrdd_utxo["txid"], "vout": p2mrdd_utxo["vout"]}], {dest: Decimal("0.1")})["psbt"]
        processed = w.walletprocesspsbt(psbt)
        assert_equal(processed["complete"], True)
        assert_equal(self.nodes[1].testmempoolaccept([processed["hex"]])[0]["allowed"], True)
        # A signer without the descriptor can't
        self.nodes[1].createwallet("other")
        assert_equal(self.nodes[1].get_wallet_rpc("other").walletprocesspsbt(psbt)["complete"], False)
        # send (uses PSBTs internally)
        p2mrdd_utxo = [u for u in w.listunspent() if u["desc"].startswith("mrdd(")][1]
        res = w.send(outputs={dest: Decimal("0.1")}, inputs=[{"txid": p2mrdd_utxo["txid"], "vout": p2mrdd_utxo["vout"]}])
        assert_equal(res["complete"], True)
        self.assert_spends_p2mrdd(w, res["txid"])

        self.log.info("Unsupported: createwalletdescriptor, createmultisig")
        assert_raises_rpc_error(-5, "P2MRDD addresses use stand-alone keys", w.createwalletdescriptor, "p2mrdd")
        pubkey = self.funder.getaddressinfo(self.funder.getnewaddress())["pubkey"]
        assert_raises_rpc_error(-5, "createmultisig cannot create p2mrdd multisig addresses", self.nodes[0].createmultisig, 1, [pubkey], "p2mrdd")


if __name__ == '__main__':
    WalletP2MRDDTest(__file__).main()
