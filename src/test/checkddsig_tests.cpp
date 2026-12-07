// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <doubledummy/key.h>
#include <doubledummy/pubkey.h>
#include <key.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/signingprovider.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <uint256.h>

#include <cstdint>
#include <optional>
#include <vector>

#include <boost/test/unit_test.hpp>

using doubledummy::DDKey;
using doubledummy::DDPubKey;
using doubledummy::GenerateRandomDDKey;
using valtype = std::vector<unsigned char>;

namespace {

constexpr script_verify_flags BASE_FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT};
constexpr script_verify_flags DD_FLAGS{BASE_FLAGS | SCRIPT_VERIFY_CHECKDDSIG};
constexpr CAmount AMOUNT{100'000};

/** A transaction spending a P2TR output through a single tapscript leaf (key path disabled with NUMS_H). */
class TapscriptSpend
{
public:
    explicit TapscriptSpend(const CScript& leaf) : m_leaf{leaf}
    {
        TaprootBuilder builder;
        builder.Add(/*depth=*/0, m_leaf, TAPROOT_LEAF_TAPSCRIPT);
        builder.Finalize(XOnlyPubKey::NUMS_H);
        m_prevout = CTxOut{AMOUNT, GetScriptForDestination(builder.GetOutput())};
        const TaprootSpendData spenddata{builder.GetSpendData()};
        m_control = *spenddata.scripts.at({valtype(m_leaf.begin(), m_leaf.end()), TAPROOT_LEAF_TAPSCRIPT}).begin();

        m_tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
        m_tx.vout.emplace_back(AMOUNT - 1000, CScript() << OP_TRUE);
        m_txdata.Init(m_tx, {m_prevout}, /*force=*/true);
    }

    /** The signature message for the leaf (same as for OP_CHECKSIG in tapscript). */
    std::optional<uint256> SigHash(uint8_t hash_type) const
    {
        ScriptExecutionData execdata;
        execdata.m_annex_init = true;
        execdata.m_annex_present = false;
        execdata.m_tapleaf_hash_init = true;
        execdata.m_tapleaf_hash = ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, m_leaf);
        execdata.m_codeseparator_pos_init = true;
        execdata.m_codeseparator_pos = 0xFFFFFFFF;
        uint256 hash;
        if (!SignatureHashSchnorr(hash, execdata, m_tx, 0, hash_type, SigVersion::TAPSCRIPT, m_txdata, MissingDataBehavior::FAIL)) {
            return std::nullopt;
        }
        return hash;
    }

    /** Create a DoubleDummy signature, with the hash type appended unless it is SIGHASH_DEFAULT. */
    valtype SignDD(const DDKey& key, uint8_t hash_type = SIGHASH_DEFAULT) const
    {
        const auto hash{SigHash(hash_type)};
        BOOST_REQUIRE(hash);
        valtype sig(doubledummy::SIGNATURE_SIZE);
        BOOST_REQUIRE(key.Sign(*hash, sig, /*aux=*/uint256::ZERO));
        if (hash_type != SIGHASH_DEFAULT) sig.push_back(hash_type);
        return sig;
    }

    /** Create a BIP340 signature with SIGHASH_DEFAULT. */
    valtype SignSchnorr(const CKey& key) const
    {
        const auto hash{SigHash(SIGHASH_DEFAULT)};
        BOOST_REQUIRE(hash);
        valtype sig(64);
        BOOST_REQUIRE(key.SignSchnorr(*hash, sig, /*merkle_root=*/nullptr, /*aux=*/uint256::ZERO));
        return sig;
    }

    /** Verify the spend with the given initial witness stack (the script and control block are appended). */
    ScriptError Verify(std::vector<valtype> stack, script_verify_flags flags) const
    {
        stack.emplace_back(m_leaf.begin(), m_leaf.end());
        stack.push_back(m_control);
        const CScriptWitness witness{stack};
        ScriptError err;
        const bool ok{VerifyScript(CScript(), m_prevout.scriptPubKey, &witness, flags,
                                   MutableTransactionSignatureChecker(&m_tx, 0, AMOUNT, m_txdata, MissingDataBehavior::FAIL), &err)};
        BOOST_CHECK_EQUAL(ok, err == SCRIPT_ERR_OK);
        return err;
    }

private:
    CScript m_leaf;
    CTxOut m_prevout;
    valtype m_control;
    CMutableTransaction m_tx;
    PrecomputedTransactionData m_txdata;
};

valtype ToVec(const DDPubKey& pubkey) { return valtype(pubkey.begin(), pubkey.end()); }

} // namespace

#define CHECK_ERR(expr, expected) BOOST_CHECK_EQUAL(ScriptErrorString(expr), ScriptErrorString(expected))

BOOST_FIXTURE_TEST_SUITE(checkddsig_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(opcode)
{
    BOOST_CHECK_EQUAL(OP_CHECKDDSIG, 0xdd);
    BOOST_CHECK_EQUAL(GetOpName(OP_CHECKDDSIG), "OP_CHECKDDSIG");
    // It redefines an OP_SUCCESSx opcode.
    BOOST_CHECK(IsOpSuccess(OP_CHECKDDSIG));
    BOOST_CHECK_EQUAL(VALIDATION_WEIGHT_PER_DDSIGOP_PASSED, 100);
}

BOOST_AUTO_TEST_CASE(valid_signatures)
{
    const DDKey key{GenerateRandomDDKey()};
    const TapscriptSpend spend{CScript() << ToVec(key.GetPubKey()) << OP_CHECKDDSIG};

    // SIGHASH_DEFAULT (128 bytes), and explicit hash types (129 bytes).
    CHECK_ERR(spend.Verify({spend.SignDD(key)}, DD_FLAGS), SCRIPT_ERR_OK);
    for (const int hash_type : {int{SIGHASH_ALL}, int{SIGHASH_NONE}, int{SIGHASH_SINGLE}, SIGHASH_ALL | SIGHASH_ANYONECANPAY}) {
        CHECK_ERR(spend.Verify({spend.SignDD(key, static_cast<uint8_t>(hash_type))}, DD_FLAGS), SCRIPT_ERR_OK);
    }
    // Also with the standard (policy) flags.
    CHECK_ERR(spend.Verify({spend.SignDD(key)}, DD_FLAGS | SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(invalid_signatures)
{
    const DDKey key{GenerateRandomDDKey()};
    const TapscriptSpend spend{CScript() << ToVec(key.GetPubKey()) << OP_CHECKDDSIG};
    const valtype sig{spend.SignDD(key)};

    // Wrong sizes.
    for (const size_t size : {1, 64, 65, 127, 130, 200}) {
        valtype bad_sig{sig};
        bad_sig.resize(size, 0x01);
        CHECK_ERR(spend.Verify({bad_sig}, DD_FLAGS), SCRIPT_ERR_DD_SIG_SIZE);
    }

    // Explicit SIGHASH_DEFAULT is not allowed, nor are undefined hash types.
    valtype bad_sig{sig};
    bad_sig.push_back(SIGHASH_DEFAULT);
    CHECK_ERR(spend.Verify({bad_sig}, DD_FLAGS), SCRIPT_ERR_DD_SIG_HASHTYPE);
    bad_sig.back() = 0x04;
    CHECK_ERR(spend.Verify({bad_sig}, DD_FLAGS), SCRIPT_ERR_DD_SIG_HASHTYPE);

    // Hash type mismatch: signed with SIGHASH_DEFAULT, but SIGHASH_ALL appended.
    bad_sig.back() = SIGHASH_ALL;
    CHECK_ERR(spend.Verify({bad_sig}, DD_FLAGS), SCRIPT_ERR_DD_SIG);

    // A corrupted first or second half.
    for (const size_t pos : {10, 70}) {
        valtype corrupted{sig};
        corrupted[pos] ^= 0x01;
        CHECK_ERR(spend.Verify({corrupted}, DD_FLAGS), SCRIPT_ERR_DD_SIG);
    }

    // A signature by a different key.
    CHECK_ERR(spend.Verify({spend.SignDD(GenerateRandomDDKey())}, DD_FLAGS), SCRIPT_ERR_DD_SIG);

    // Two BIP340 signatures by the component keys are not a valid DoubleDummy signature.
    valtype bip340_sigs{spend.SignSchnorr(key.GetComponent(0))};
    const valtype second{spend.SignSchnorr(key.GetComponent(1))};
    bip340_sigs.insert(bip340_sigs.end(), second.begin(), second.end());
    CHECK_ERR(spend.Verify({bip340_sigs}, DD_FLAGS), SCRIPT_ERR_DD_SIG);
}

BOOST_AUTO_TEST_CASE(empty_signature)
{
    const DDKey key{GenerateRandomDDKey()};
    // An empty signature pushes false, without failing the script.
    const TapscriptSpend spend{CScript() << ToVec(key.GetPubKey()) << OP_CHECKDDSIG};
    CHECK_ERR(spend.Verify({{}}, DD_FLAGS), SCRIPT_ERR_EVAL_FALSE);
    const TapscriptSpend spend_not{CScript() << ToVec(key.GetPubKey()) << OP_CHECKDDSIG << OP_NOT};
    CHECK_ERR(spend_not.Verify({{}}, DD_FLAGS), SCRIPT_ERR_OK);
    CHECK_ERR(spend_not.Verify({spend_not.SignDD(key)}, DD_FLAGS), SCRIPT_ERR_EVAL_FALSE);
}

BOOST_AUTO_TEST_CASE(public_keys)
{
    const DDKey key{GenerateRandomDDKey()};
    const valtype pubkey{ToVec(key.GetPubKey())};

    // Wrong public key sizes fail, even with an empty signature.
    for (const size_t size : {0, 32, 33, 63, 65}) {
        const valtype bad_pubkey(size, 0x02);
        const TapscriptSpend spend{CScript() << bad_pubkey << OP_CHECKDDSIG << OP_NOT};
        CHECK_ERR(spend.Verify({{}}, DD_FLAGS), SCRIPT_ERR_DD_PUBKEY_SIZE);
        CHECK_ERR(spend.Verify({valtype(128, 0x01)}, DD_FLAGS), SCRIPT_ERR_DD_PUBKEY_SIZE);
    }

    // A 64-byte public key that is not valid (x = p is not a valid x coordinate):
    // an empty signature results in false, a non-empty one fails.
    valtype invalid_pubkey{pubkey};
    std::fill(invalid_pubkey.begin() + 32, invalid_pubkey.end(), 0xff);
    BOOST_REQUIRE(!DDPubKey{invalid_pubkey}.IsFullyValid());
    const TapscriptSpend spend{CScript() << invalid_pubkey << OP_CHECKDDSIG << OP_NOT};
    CHECK_ERR(spend.Verify({{}}, DD_FLAGS), SCRIPT_ERR_OK);
    CHECK_ERR(spend.Verify({spend.SignDD(key)}, DD_FLAGS), SCRIPT_ERR_DD_SIG);
}

BOOST_AUTO_TEST_CASE(stack)
{
    const DDKey key{GenerateRandomDDKey()};
    // Too few stack elements.
    const TapscriptSpend spend{CScript() << ToVec(key.GetPubKey()) << OP_CHECKDDSIG};
    CHECK_ERR(spend.Verify({}, DD_FLAGS), SCRIPT_ERR_INVALID_STACK_OPERATION);
    // The public key can also come from the witness.
    const TapscriptSpend spend_witness_key{CScript() << OP_CHECKDDSIG};
    CHECK_ERR(spend_witness_key.Verify({spend_witness_key.SignDD(key), ToVec(key.GetPubKey())}, DD_FLAGS), SCRIPT_ERR_OK);
    CHECK_ERR(spend_witness_key.Verify({ToVec(key.GetPubKey())}, DD_FLAGS), SCRIPT_ERR_INVALID_STACK_OPERATION);
}

BOOST_AUTO_TEST_CASE(not_enabled)
{
    const DDKey key{GenerateRandomDDKey()};
    const TapscriptSpend spend{CScript() << ToVec(key.GetPubKey()) << OP_CHECKDDSIG};
    // Without the flag, 0xdd is OP_SUCCESS221: anything goes (consensus), but it is non-standard.
    const valtype garbage(128, 0x01);
    CHECK_ERR(spend.Verify({garbage}, DD_FLAGS), SCRIPT_ERR_DD_SIG);
    CHECK_ERR(spend.Verify({garbage}, BASE_FLAGS), SCRIPT_ERR_OK);
    CHECK_ERR(spend.Verify({}, BASE_FLAGS), SCRIPT_ERR_OK);
    CHECK_ERR(spend.Verify({garbage}, BASE_FLAGS | SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS), SCRIPT_ERR_DISCOURAGE_OP_SUCCESS);
    // In an unexecuted branch it has no effect when enabled.
    const TapscriptSpend spend_branch{CScript() << OP_0 << OP_IF << OP_CHECKDDSIG << OP_ENDIF << OP_1};
    CHECK_ERR(spend_branch.Verify({}, DD_FLAGS), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(non_tapscript)
{
    // In P2WSH, 0xdd is an invalid opcode, regardless of the flag.
    const DDKey key{GenerateRandomDDKey()};
    const CScript witness_script{CScript() << ToVec(key.GetPubKey()) << OP_CHECKDDSIG};
    const CScript spk{GetScriptForDestination(WitnessV0ScriptHash(witness_script))};
    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    tx.vout.emplace_back(AMOUNT - 1000, CScript() << OP_TRUE);
    const CScriptWitness witness{std::vector<valtype>{valtype(128, 0x01), valtype(witness_script.begin(), witness_script.end())}};
    for (const auto flags : {BASE_FLAGS, DD_FLAGS}) {
        ScriptError err;
        BOOST_CHECK(!VerifyScript(CScript(), spk, &witness, flags, MutableTransactionSignatureChecker(&tx, 0, AMOUNT, MissingDataBehavior::FAIL), &err));
        CHECK_ERR(err, SCRIPT_ERR_BAD_OPCODE);
    }
}

BOOST_AUTO_TEST_CASE(validation_weight)
{
    // Each passing OP_CHECKDDSIG uses 100 units of the validation weight budget (witness size + 50).
    // The witness here is about 235 bytes plus 3 per repetition, so 2 checks fit, but 3 don't.
    const DDKey key{GenerateRandomDDKey()};
    for (int repeat = 0; repeat <= 2; ++repeat) {
        CScript leaf;
        for (int i = 0; i < repeat; ++i) leaf << OP_2DUP << OP_CHECKDDSIG << OP_VERIFY;
        leaf << OP_CHECKDDSIG;
        const TapscriptSpend spend{leaf};
        const ScriptError expected{repeat < 2 ? SCRIPT_ERR_OK : SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT};
        CHECK_ERR(spend.Verify({spend.SignDD(key, SIGHASH_ALL), ToVec(key.GetPubKey())}, DD_FLAGS), expected);
    }
}

BOOST_AUTO_TEST_CASE(mixed_with_bip340)
{
    // 2-of-2 between a DoubleDummy key and a BIP340 key.
    const DDKey dd_key{GenerateRandomDDKey()};
    const CKey key{GenerateRandomKey()};
    const TapscriptSpend spend{CScript() << ToVec(dd_key.GetPubKey()) << OP_CHECKDDSIG << OP_VERIFY
                                         << ToByteVector(XOnlyPubKey{key.GetPubKey()}) << OP_CHECKSIG};
    CHECK_ERR(spend.Verify({spend.SignSchnorr(key), spend.SignDD(dd_key)}, DD_FLAGS), SCRIPT_ERR_OK);
    CHECK_ERR(spend.Verify({spend.SignSchnorr(key), {}}, DD_FLAGS), SCRIPT_ERR_VERIFY);
    CHECK_ERR(spend.Verify({{}, spend.SignDD(dd_key)}, DD_FLAGS), SCRIPT_ERR_EVAL_FALSE);
}

BOOST_AUTO_TEST_SUITE_END()
