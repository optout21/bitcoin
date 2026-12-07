// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <crypto/sha256.h>
#include <doubledummy/key.h>
#include <doubledummy/pubkey.h>
#include <key_io.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/solver.h>
#include <test/util/common.h>
#include <test/util/setup_common.h>
#include <uint256.h>

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

using doubledummy::DDKey;
using doubledummy::GenerateRandomDDKey;
using valtype = std::vector<unsigned char>;

namespace {

constexpr script_verify_flags BASE_FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT};
constexpr script_verify_flags DD_FLAGS{BASE_FLAGS | SCRIPT_VERIFY_CHECKDDSIG | SCRIPT_VERIFY_P2MRDD};
constexpr CAmount AMOUNT{100'000};
constexpr unsigned char ANNEX{ANNEX_TAG};

valtype ToVec(const doubledummy::DDPubKey& pubkey) { return valtype(pubkey.begin(), pubkey.end()); }

/**
 * A P2MRDD output with a script tree of 1 leaf, or of 3 leaves with the shape ((leaf 0, leaf 1), leaf 2),
 * and a transaction spending it.
 */
class P2MRDDSpend
{
public:
    explicit P2MRDDSpend(std::vector<CScript> leaves, uint8_t leaf_version = TAPROOT_LEAF_TAPSCRIPT)
        : m_leaves{std::move(leaves)}, m_leaf_version{leaf_version}
    {
        BOOST_REQUIRE(m_leaves.size() == 1 || m_leaves.size() == 3);
        for (const auto& leaf : m_leaves) m_leaf_hashes.push_back(ComputeTapleafHash(m_leaf_version, leaf));
        if (m_leaves.size() == 1) {
            m_root = m_leaf_hashes[0];
            m_controls.push_back({m_leaf_version});
        } else {
            const uint256 branch01{ComputeTapbranchHash(m_leaf_hashes[0], m_leaf_hashes[1])};
            m_root = ComputeTapbranchHash(branch01, m_leaf_hashes[2]);
            m_controls.push_back(Control({m_leaf_hashes[1], m_leaf_hashes[2]}));
            m_controls.push_back(Control({m_leaf_hashes[0], m_leaf_hashes[2]}));
            m_controls.push_back(Control({branch01}));
        }
        m_prevout = CTxOut{AMOUNT, GetScriptForDestination(WitnessV13P2MRDD{m_root})};

        m_tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
        m_tx.vout.emplace_back(AMOUNT - 1000, CScript() << OP_TRUE);
        m_sign_txdata.Init(m_tx, {m_prevout}, /*force=*/true);
    }

    const CScript& ScriptPubKey() const { return m_prevout.scriptPubKey; }
    const uint256& MerkleRoot() const { return m_root; }
    valtype Leaf(size_t i) const { return valtype(m_leaves.at(i).begin(), m_leaves.at(i).end()); }
    const valtype& ControlBlock(size_t i) const { return m_controls.at(i); }

    /** Create a DoubleDummy signature (SIGHASH_DEFAULT) for an OP_CHECKDDSIG in the given leaf. */
    valtype SignDD(const DDKey& key, size_t leaf) const
    {
        ScriptExecutionData execdata;
        execdata.m_annex_init = true;
        execdata.m_annex_present = false;
        execdata.m_tapleaf_hash_init = true;
        execdata.m_tapleaf_hash = m_leaf_hashes.at(leaf);
        execdata.m_codeseparator_pos_init = true;
        execdata.m_codeseparator_pos = 0xFFFFFFFF;
        uint256 hash;
        BOOST_REQUIRE(SignatureHashSchnorr(hash, execdata, m_tx, 0, SIGHASH_DEFAULT, SigVersion::TAPSCRIPT, m_sign_txdata, MissingDataBehavior::FAIL));
        valtype sig(doubledummy::SIGNATURE_SIZE);
        BOOST_REQUIRE(key.Sign(hash, sig, /*aux=*/uint256::ZERO));
        return sig;
    }

    /** Verify the spend with the given full witness stack. */
    ScriptError VerifyWitness(std::vector<valtype> stack, script_verify_flags flags, const CScript& script_sig = {}, const std::optional<CTxOut>& prevout = {}) const
    {
        // Put the witness in the transaction before precomputing, as the node does (no forcing), so that
        // the detection of P2MRDD spends in PrecomputedTransactionData::Init is also tested.
        CMutableTransaction tx{m_tx};
        tx.vin[0].scriptSig = script_sig;
        tx.vin[0].scriptWitness = CScriptWitness{stack};
        const CTxOut spent{prevout.value_or(m_prevout)};
        PrecomputedTransactionData txdata;
        txdata.Init(tx, {spent});
        ScriptError err;
        const bool ok{VerifyScript(tx.vin[0].scriptSig, spent.scriptPubKey, &tx.vin[0].scriptWitness, flags,
                                   MutableTransactionSignatureChecker(&tx, 0, AMOUNT, txdata, MissingDataBehavior::FAIL), &err)};
        BOOST_CHECK_EQUAL(ok, err == SCRIPT_ERR_OK);
        return err;
    }

    /** Verify a spend through the given leaf, with the given script inputs. */
    ScriptError Verify(size_t leaf, std::vector<valtype> inputs, script_verify_flags flags) const
    {
        inputs.push_back(Leaf(leaf));
        inputs.push_back(ControlBlock(leaf));
        return VerifyWitness(std::move(inputs), flags);
    }

private:
    valtype Control(const std::vector<uint256>& path) const
    {
        valtype control{m_leaf_version};
        for (const auto& node : path) control.insert(control.end(), node.begin(), node.end());
        return control;
    }

    std::vector<CScript> m_leaves;
    uint8_t m_leaf_version;
    std::vector<uint256> m_leaf_hashes;
    uint256 m_root;
    std::vector<valtype> m_controls;
    CTxOut m_prevout;
    CMutableTransaction m_tx;
    PrecomputedTransactionData m_sign_txdata;
};

} // namespace

#define CHECK_ERR(expr, expected) BOOST_CHECK_EQUAL(ScriptErrorString(expr), ScriptErrorString(expected))

BOOST_FIXTURE_TEST_SUITE(p2mrdd_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(output_script)
{
    const WitnessV13P2MRDD dest{uint256::ONE};
    const CScript spk{GetScriptForDestination(dest)};
    BOOST_CHECK(spk == CScript() << OP_13 << ToByteVector(uint256::ONE));
    BOOST_CHECK(spk.IsPayToP2MRDD());
    BOOST_CHECK(!spk.IsPayToTaproot());
    BOOST_CHECK(!(CScript() << OP_1 << ToByteVector(uint256::ONE)).IsPayToP2MRDD());
    BOOST_CHECK(!(CScript() << OP_2 << ToByteVector(uint256::ONE)).IsPayToP2MRDD());
    BOOST_CHECK(!(CScript() << OP_13 << valtype(33, 1)).IsPayToP2MRDD());

    std::vector<valtype> solutions;
    BOOST_CHECK_EQUAL(Solver(spk, solutions), TxoutType::WITNESS_V13_P2MRDD);
    BOOST_CHECK_EQUAL(GetTxnOutputType(TxoutType::WITNESS_V13_P2MRDD), "witness_v13_p2mrdd");
    BOOST_REQUIRE_EQUAL(solutions.size(), 1U);
    BOOST_CHECK(solutions[0] == ToByteVector(uint256::ONE));

    CTxDestination extracted;
    BOOST_CHECK(ExtractDestination(spk, extracted));
    BOOST_REQUIRE(std::holds_alternative<WitnessV13P2MRDD>(extracted));
    BOOST_CHECK_EQUAL(std::get<WitnessV13P2MRDD>(extracted).GetMerkleRoot(), uint256::ONE);
    BOOST_CHECK(IsValidDestination(extracted));
}

BOOST_AUTO_TEST_CASE(address)
{
    // The example address from doc/design/New_signature_scheme_exercise.md (on signet; here on mainnet),
    // for the Merkle root SHA256("example script tree root").
    const std::string example{"example script tree root"};
    uint256 root;
    CSHA256().Write(UCharCast(example.data()), example.size()).Finalize(root.begin());
    const std::string address{"bc1d2ydj0dym0k7pf6dkg38sh95xlfx7whhq7thv30pxfq3vdjy7702qca6agg"};

    BOOST_CHECK_EQUAL(EncodeDestination(WitnessV13P2MRDD{root}), address);
    const CTxDestination decoded{DecodeDestination(address)};
    BOOST_REQUIRE(std::holds_alternative<WitnessV13P2MRDD>(decoded));
    BOOST_CHECK_EQUAL(std::get<WitnessV13P2MRDD>(decoded).GetMerkleRoot(), root);

    // Witness v13 with another program size, and witness v2, are still unknown witness programs.
    for (const CTxDestination& unknown : {CTxDestination{WitnessUnknown{13, valtype(33, 1)}}, CTxDestination{WitnessUnknown{2, ToByteVector(root)}}}) {
        const CTxDestination decoded_unknown{DecodeDestination(EncodeDestination(unknown))};
        BOOST_CHECK(std::holds_alternative<WitnessUnknown>(decoded_unknown));
        BOOST_CHECK(decoded_unknown == unknown);
    }
}

BOOST_AUTO_TEST_CASE(single_leaf)
{
    const DDKey key{GenerateRandomDDKey()};
    const P2MRDDSpend spend{{CScript() << ToVec(key.GetPubKey()) << OP_CHECKDDSIG}};
    // With a single leaf, the Merkle root is the leaf hash, and the control block is just the leaf version.
    BOOST_CHECK_EQUAL(spend.MerkleRoot(), ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, spend.Leaf(0)));
    BOOST_CHECK(spend.ControlBlock(0) == valtype{TAPROOT_LEAF_TAPSCRIPT});

    CHECK_ERR(spend.Verify(0, {spend.SignDD(key, 0)}, DD_FLAGS), SCRIPT_ERR_OK);
    CHECK_ERR(spend.Verify(0, {spend.SignDD(key, 0)}, DD_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM), SCRIPT_ERR_OK);
    CHECK_ERR(spend.Verify(0, {spend.SignDD(GenerateRandomDDKey(), 0)}, DD_FLAGS), SCRIPT_ERR_DD_SIG);
    CHECK_ERR(spend.Verify(0, {{}}, DD_FLAGS), SCRIPT_ERR_EVAL_FALSE);
}

BOOST_AUTO_TEST_CASE(three_leaves)
{
    const DDKey key_a{GenerateRandomDDKey()};
    const DDKey key_b{GenerateRandomDDKey()};
    const P2MRDDSpend spend{{
        CScript() << ToVec(key_a.GetPubKey()) << OP_CHECKDDSIG,
        CScript() << ToVec(key_b.GetPubKey()) << OP_CHECKDDSIG,
        CScript() << OP_1,
    }};
    CHECK_ERR(spend.Verify(0, {spend.SignDD(key_a, 0)}, DD_FLAGS), SCRIPT_ERR_OK);
    CHECK_ERR(spend.Verify(1, {spend.SignDD(key_b, 1)}, DD_FLAGS), SCRIPT_ERR_OK);
    CHECK_ERR(spend.Verify(2, {}, DD_FLAGS), SCRIPT_ERR_OK);
    // The signature commits to the leaf.
    CHECK_ERR(spend.Verify(0, {spend.SignDD(key_a, 1)}, DD_FLAGS), SCRIPT_ERR_DD_SIG);

    // A leaf with the control block of another leaf.
    CHECK_ERR(spend.VerifyWitness({spend.SignDD(key_a, 0), spend.Leaf(0), spend.ControlBlock(1)}, DD_FLAGS), SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);
    // A modified Merkle path.
    valtype bad_control{spend.ControlBlock(0)};
    bad_control.back() ^= 1;
    CHECK_ERR(spend.VerifyWitness({spend.SignDD(key_a, 0), spend.Leaf(0), bad_control}, DD_FLAGS), SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);
    // A script that is not in the tree.
    CHECK_ERR(spend.VerifyWitness({ToByteVector(CScript() << OP_2), spend.ControlBlock(2)}, DD_FLAGS), SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);
}

BOOST_AUTO_TEST_CASE(witness_structure)
{
    const P2MRDDSpend spend{{CScript() << OP_1}};
    const valtype leaf{spend.Leaf(0)};

    // There is no key path: a single witness element (e.g. a signature) is not enough.
    CHECK_ERR(spend.VerifyWitness({valtype(64, 1)}, DD_FLAGS), SCRIPT_ERR_P2MRDD_WITNESS_SIZE);
    // A single element and an annex isn't either.
    CHECK_ERR(spend.VerifyWitness({valtype(64, 1), {ANNEX}}, DD_FLAGS), SCRIPT_ERR_P2MRDD_WITNESS_SIZE);

    // Control block sizes: 1 + 32 * m bytes, with m <= 128.
    for (const size_t size : {size_t{0}, size_t{2}, size_t{32}, size_t{34}, P2MRDD_CONTROL_MAX_SIZE + 32}) {
        valtype control(size, 0);
        if (!control.empty()) control[0] = TAPROOT_LEAF_TAPSCRIPT;
        CHECK_ERR(spend.VerifyWitness({leaf, control}, DD_FLAGS), SCRIPT_ERR_P2MRDD_WRONG_CONTROL_SIZE);
    }
    // A valid size but a wrong path.
    valtype control(1 + 32, 0);
    control[0] = TAPROOT_LEAF_TAPSCRIPT;
    CHECK_ERR(spend.VerifyWitness({leaf, control}, DD_FLAGS), SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);

    // The lowest bit of the leaf version byte must be 0.
    CHECK_ERR(spend.VerifyWitness({leaf, valtype{static_cast<unsigned char>(TAPROOT_LEAF_TAPSCRIPT | 1)}}, DD_FLAGS), SCRIPT_ERR_P2MRDD_CONTROL_BYTE);

    // An annex is allowed by consensus rules.
    CHECK_ERR(spend.VerifyWitness({leaf, spend.ControlBlock(0)}, DD_FLAGS), SCRIPT_ERR_OK);
    CHECK_ERR(spend.VerifyWitness({leaf, spend.ControlBlock(0), {ANNEX, 0x01}}, DD_FLAGS), SCRIPT_ERR_OK);

    // The script is executed as tapscript (e.g. OP_CHECKMULTISIG is not available).
    const P2MRDDSpend spend_multisig{{CScript() << OP_0 << OP_0 << OP_0 << OP_CHECKMULTISIG}};
    CHECK_ERR(spend_multisig.Verify(0, {}, DD_FLAGS), SCRIPT_ERR_TAPSCRIPT_CHECKMULTISIG);
}

BOOST_AUTO_TEST_CASE(unknown_leaf_version)
{
    // Unknown leaf versions are reserved for future upgrades: valid, but non-standard.
    const P2MRDDSpend spend{{CScript() << OP_RETURN}, /*leaf_version=*/0xc2};
    CHECK_ERR(spend.Verify(0, {}, DD_FLAGS), SCRIPT_ERR_OK);
    CHECK_ERR(spend.Verify(0, {}, DD_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION);
}

BOOST_AUTO_TEST_CASE(not_enabled)
{
    const DDKey key{GenerateRandomDDKey()};
    const P2MRDDSpend spend{{CScript() << ToVec(key.GetPubKey()) << OP_CHECKDDSIG}};
    // Without the flag, witness v13 programs are unencumbered (but non-standard to spend).
    for (const auto flags : {BASE_FLAGS, BASE_FLAGS | SCRIPT_VERIFY_CHECKDDSIG}) {
        CHECK_ERR(spend.VerifyWitness({valtype(64, 1)}, flags), SCRIPT_ERR_OK);
        CHECK_ERR(spend.VerifyWitness({}, flags), SCRIPT_ERR_OK);
        CHECK_ERR(spend.VerifyWitness({valtype(64, 1)}, flags | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM),
                  SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM);
    }
}

BOOST_AUTO_TEST_CASE(p2sh_wrapped)
{
    // P2SH-wrapped witness v13 programs remain unencumbered, also with the flag.
    const P2MRDDSpend spend{{CScript() << OP_1}};
    const CScript redeem_script{spend.ScriptPubKey()};
    const CTxOut p2sh_prevout{AMOUNT, GetScriptForDestination(ScriptHash(redeem_script))};
    const CScript script_sig{CScript() << ToByteVector(redeem_script)};
    CHECK_ERR(spend.VerifyWitness({valtype(64, 1)}, DD_FLAGS, script_sig, p2sh_prevout), SCRIPT_ERR_OK);
    CHECK_ERR(spend.VerifyWitness({valtype(64, 1)}, DD_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM, script_sig, p2sh_prevout),
              SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM);
}

BOOST_AUTO_TEST_CASE(other_witness_programs)
{
    // Witness v13 programs with other sizes remain unencumbered, also with the flag; and so do witness v2 programs.
    const P2MRDDSpend spend{{CScript() << OP_1}};
    for (const CScript& spk : {CScript() << OP_13 << valtype(33, 1), CScript() << OP_2 << ToByteVector(spend.MerkleRoot())}) {
        CHECK_ERR(spend.VerifyWitness({valtype(64, 1)}, DD_FLAGS, {}, CTxOut{AMOUNT, spk}), SCRIPT_ERR_OK);
    }
}

BOOST_AUTO_TEST_SUITE_END()
