// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <coins.h>
#include <doubledummy/key.h>
#include <doubledummy/pubkey.h>
#include <key_io.h>
#include <outputtype.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <test/util/common.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>
#include <util/translation.h>

#include <map>
#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

using doubledummy::DDKey;
using doubledummy::GenerateRandomDDKey;

namespace {

std::string AddChecksum(const std::string& desc) { return desc + "#" + GetDescriptorChecksum(desc); }

std::string PubHex(const DDKey& key)
{
    const auto pubkey{key.GetPubKey()};
    return HexStr(std::span{pubkey.begin(), pubkey.end()});
}

CScript LeafScript(const DDKey& key) { return CScript() << ToByteVector(key.GetPubKey()) << OP_CHECKDDSIG; }

/** Parse a single descriptor (which must succeed), and expand it. */
std::unique_ptr<Descriptor> ParseAndExpand(const std::string& desc_str, FlatSigningProvider& keys, CScript& spk, FlatSigningProvider& provider)
{
    std::string error;
    auto descs{Parse(desc_str, keys, error)};
    BOOST_REQUIRE_MESSAGE(descs.size() == 1, error);
    std::vector<CScript> scripts;
    BOOST_REQUIRE(descs[0]->Expand(0, keys, scripts, provider));
    BOOST_REQUIRE_EQUAL(scripts.size(), 1U);
    spk = scripts[0];
    return std::move(descs[0]);
}

/** Spend a P2MRDD output with SignTransaction(), and verify the result. Returns the witness (empty if failed). */
CScriptWitness SignSpend(const CScript& spk, const SigningProvider& provider, int sighash_type = SIGHASH_DEFAULT)
{
    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    tx.vout.emplace_back(90'000, CScript() << OP_TRUE);
    const CTxOut prevout{100'000, spk};
    std::map<COutPoint, Coin> coins{{tx.vin[0].prevout, Coin{prevout, 1, false}}};
    std::map<int, bilingual_str> errors;
    if (!SignTransaction(tx, &provider, coins, {.sighash_type = sighash_type}, errors)) return {};
    PrecomputedTransactionData txdata;
    txdata.Init(tx, {prevout});
    ScriptError err;
    BOOST_CHECK(VerifyScript(tx.vin[0].scriptSig, spk, &tx.vin[0].scriptWitness, STANDARD_SCRIPT_VERIFY_FLAGS,
                             MutableTransactionSignatureChecker(&tx, 0, prevout.nValue, txdata, MissingDataBehavior::FAIL), &err));
    BOOST_CHECK_EQUAL(ScriptErrorString(err), ScriptErrorString(SCRIPT_ERR_OK));
    return tx.vin[0].scriptWitness;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(p2mrdd_descriptor_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(secret_encoding)
{
    const DDKey key{GenerateRandomDDKey()};
    const std::string encoded{doubledummy::EncodeDDSecret(key)};
    const auto decoded{doubledummy::DecodeDDSecret(encoded)};
    BOOST_REQUIRE(decoded);
    BOOST_CHECK(*decoded == key);
    BOOST_CHECK(decoded->GetPubKey() == key.GetPubKey());

    // Invalid: corrupted, a WIF key, hex, empty.
    std::string corrupted{encoded};
    corrupted[10] = corrupted[10] == 'a' ? 'b' : 'a';
    BOOST_CHECK(!doubledummy::DecodeDDSecret(corrupted));
    BOOST_CHECK(!doubledummy::DecodeDDSecret(EncodeSecret(GenerateRandomKey())));
    BOOST_CHECK(!doubledummy::DecodeDDSecret(PubHex(key)));
    BOOST_CHECK(!doubledummy::DecodeDDSecret(""));
}

BOOST_AUTO_TEST_CASE(single_leaf)
{
    const DDKey key{GenerateRandomDDKey()};

    // Public key: watch-only.
    FlatSigningProvider keys, provider;
    CScript spk;
    const auto desc{ParseAndExpand("mrdd(ddpk(" + PubHex(key) + "))", keys, spk, provider)};
    const uint256 leaf_hash{ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, LeafScript(key))};
    BOOST_CHECK(spk == GetScriptForDestination(WitnessV13P2MRDD{leaf_hash}));
    BOOST_CHECK_EQUAL(desc->ToString(), AddChecksum("mrdd(ddpk(" + PubHex(key) + "))"));
    BOOST_CHECK(!desc->IsRange());
    BOOST_CHECK(desc->IsSolvable());
    BOOST_CHECK(desc->IsSingleType());
    BOOST_CHECK(desc->GetOutputType() == OutputType::P2MRDD);
    BOOST_CHECK(!desc->HavePrivateKeys(keys));
    std::string priv_str;
    BOOST_CHECK(!desc->ToPrivateString(keys, priv_str));
    BOOST_CHECK(keys.dd_keys.empty());

    // The spend data is in the provider.
    P2MRDDSpendData spenddata;
    BOOST_REQUIRE(provider.GetP2MRDDSpendData(leaf_hash, spenddata));
    BOOST_REQUIRE_EQUAL(spenddata.scripts.size(), 1U);
    BOOST_CHECK(spenddata.scripts.begin()->second == (std::set<std::vector<unsigned char>, ShortestVectorFirstComparator>{{TAPROOT_LEAF_TAPSCRIPT}}));

    // Can't sign without the private key.
    BOOST_CHECK(SignSpend(spk, provider).empty());

    // Private key.
    FlatSigningProvider priv_keys, priv_provider;
    CScript priv_spk;
    const std::string priv_desc_str{"mrdd(ddpk(" + doubledummy::EncodeDDSecret(key) + "))"};
    const auto priv_desc{ParseAndExpand(priv_desc_str, priv_keys, priv_spk, priv_provider)};
    BOOST_CHECK(priv_spk == spk);
    BOOST_CHECK_EQUAL(priv_desc->ToString(), desc->ToString()); // without private keys
    BOOST_CHECK(priv_desc->HavePrivateKeys(priv_keys));
    BOOST_CHECK(priv_desc->ToPrivateString(priv_keys, priv_str));
    BOOST_CHECK_EQUAL(priv_str, AddChecksum(priv_desc_str));
    BOOST_REQUIRE_EQUAL(priv_keys.dd_keys.size(), 1U);
    BOOST_CHECK(priv_keys.dd_keys.begin()->second == key);
    // The private key is also found through the public descriptor, with a provider that has it.
    FlatSigningProvider expanded_priv;
    desc->ExpandPrivate(0, priv_keys, expanded_priv);
    BOOST_CHECK_EQUAL(expanded_priv.dd_keys.size(), 1U);

    // Signing, with SIGHASH_DEFAULT and SIGHASH_ALL.
    priv_provider.Merge(FlatSigningProvider{priv_keys});
    const CScriptWitness witness{SignSpend(spk, priv_provider)};
    BOOST_REQUIRE_EQUAL(witness.size(), 3U);
    BOOST_CHECK_EQUAL(witness[0].size(), doubledummy::SIGNATURE_SIZE);
    BOOST_CHECK(std::ranges::equal(witness[1], LeafScript(key)));
    BOOST_CHECK(std::ranges::equal(witness[2], std::vector<unsigned char>{TAPROOT_LEAF_TAPSCRIPT}));
    const CScriptWitness witness_all{SignSpend(spk, priv_provider, SIGHASH_ALL)};
    BOOST_REQUIRE_EQUAL(witness_all.size(), 3U);
    BOOST_CHECK_EQUAL(witness_all[0].size(), doubledummy::SIGNATURE_SIZE + 1);

    // Size estimation: the maximum satisfaction weight (without the number of elements) matches the real
    // witness with a hash type.
    BOOST_CHECK_EQUAL(desc->MaxSatisfactionElems().value(), 3);
    BOOST_CHECK_EQUAL(desc->MaxSatisfactionWeight(/*use_max_sig=*/true).value(), static_cast<int64_t>(::GetSerializeSize(witness_all)) - 1);
    BOOST_CHECK_EQUAL(desc->MaxSatisfactionWeight(/*use_max_sig=*/false).value(), static_cast<int64_t>(::GetSerializeSize(witness)) - 1);
    BOOST_CHECK_EQUAL(desc->MaxSatisfactionWeight(/*use_max_sig=*/true).value(), 199);

    // Dummy signing (as used for size estimation) also produces a complete witness of the maximum size.
    SignatureData sigdata;
    BOOST_CHECK(ProduceSignature(provider, DUMMY_MAXIMUM_SIGNATURE_CREATOR, spk, sigdata));
    BOOST_CHECK_EQUAL(::GetSerializeSize(sigdata.scriptWitness), ::GetSerializeSize(witness_all));

    // Inference, with and without the spend data.
    BOOST_CHECK_EQUAL(InferDescriptor(spk, provider)->ToString(), desc->ToString());
    CTxDestination dest;
    BOOST_REQUIRE(ExtractDestination(spk, dest));
    BOOST_CHECK_EQUAL(InferDescriptor(spk, FlatSigningProvider{})->ToString(), AddChecksum("addr(" + EncodeDestination(dest) + ")"));
}

BOOST_AUTO_TEST_CASE(two_leaves)
{
    const DDKey key_a{GenerateRandomDDKey()};
    const DDKey key_b{GenerateRandomDDKey()};
    const std::string desc_str{"mrdd({ddpk(" + PubHex(key_a) + "),ddpk(" + PubHex(key_b) + ")})"};
    FlatSigningProvider keys, provider;
    CScript spk;
    const auto desc{ParseAndExpand(desc_str, keys, spk, provider)};
    BOOST_CHECK_EQUAL(desc->ToString(), AddChecksum(desc_str));
    const uint256 root{ComputeTapbranchHash(ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, LeafScript(key_a)),
                                            ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, LeafScript(key_b)))};
    BOOST_CHECK(spk == GetScriptForDestination(WitnessV13P2MRDD{root}));
    // Inference gives an equivalent descriptor (the order of the leaves within a branch can't be recovered,
    // as branch hashes are computed from sorted children).
    const auto inferred{InferDescriptor(spk, provider)};
    const std::string swapped{"mrdd({ddpk(" + PubHex(key_b) + "),ddpk(" + PubHex(key_a) + ")})"};
    BOOST_CHECK(inferred->ToString() == desc->ToString() || inferred->ToString() == AddChecksum(swapped));
    FlatSigningProvider inferred_provider;
    std::vector<CScript> inferred_scripts;
    BOOST_REQUIRE(inferred->Expand(0, FlatSigningProvider{}, inferred_scripts, inferred_provider));
    BOOST_CHECK(inferred_scripts == std::vector<CScript>{spk});
    // Control block: leaf version and one path element.
    BOOST_CHECK_EQUAL(desc->MaxSatisfactionWeight(true).value(), 199 + 32);

    // Sign with either key (each through its own leaf).
    for (const DDKey* key : {&key_a, &key_b}) {
        FlatSigningProvider signer{provider};
        signer.dd_keys.emplace(key->GetPubKey(), *key);
        const CScriptWitness witness{SignSpend(spk, signer)};
        BOOST_REQUIRE_EQUAL(witness.size(), 3U);
        BOOST_CHECK(std::ranges::equal(witness[1], LeafScript(*key)));
        BOOST_CHECK_EQUAL(witness[2].size(), 1U + 32U);
    }
}

BOOST_AUTO_TEST_CASE(parse_errors)
{
    const DDKey key{GenerateRandomDDKey()};
    const std::string pub{PubHex(key)};
    const std::string priv{doubledummy::EncodeDDSecret(key)};
    const std::vector<std::pair<std::string, std::string>> cases{
        {"ddpk(" + pub + ")", "Can only have ddpk() in mrdd()"},
        {"tr(" + HexStr(XOnlyPubKey::NUMS_H) + ",ddpk(" + pub + "))", "Can only have ddpk() in mrdd()"},
        {"sh(mrdd(ddpk(" + pub + ")))", "Can only have mrdd at top level"},
        {"mrdd(pk(" + HexStr(XOnlyPubKey::NUMS_H) + "))", "mrdd(): only ddpk() leaves are supported"},
        {"mrdd()", "mrdd(): only ddpk() leaves are supported"},
        {"mrdd(ddpk(" + pub.substr(2) + "))", "is not a valid DoubleDummy key"},
        {"mrdd(ddpk(" + EncodeSecret(GenerateRandomKey()) + "))", "is not a valid DoubleDummy key"},
        {"mrdd(ddpk(" + std::string(128, 'f') + "))", "ddpk(): invalid DoubleDummy public key"},
        {"mrdd({ddpk(" + pub + ")})", "mrdd(): expected ',' after script expression"},
        {"mrdd(ddpk(" + pub + "),ddpk(" + pub + "))", "mrdd(): expected ')' after script expression"},
    };
    for (const auto& [desc_str, expected_error] : cases) {
        FlatSigningProvider keys;
        std::string error;
        BOOST_CHECK_MESSAGE(Parse(desc_str, keys, error).empty(), desc_str);
        BOOST_CHECK_MESSAGE(error.find(expected_error) != std::string::npos, desc_str + ": " + error);
    }
}

BOOST_AUTO_TEST_SUITE_END()
