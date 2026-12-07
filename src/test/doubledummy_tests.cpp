// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <doubledummy/key.h>
#include <doubledummy/pubkey.h>
#include <key.h>
#include <pubkey.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <array>
#include <string>
#include <utility>
#include <vector>

#include <boost/test/unit_test.hpp>

using doubledummy::CHALLENGE_TAG;
using doubledummy::COMPONENT_SIGNATURE_SIZE;
using doubledummy::DDKey;
using doubledummy::DDPubKey;
using doubledummy::GenerateRandomDDKey;
using doubledummy::PRIVKEY_SIZE;
using doubledummy::PUBKEY_SIZE;
using doubledummy::SIGNATURE_SIZE;
namespace dd_detail = doubledummy::detail;

namespace {
constexpr std::string_view BIP340_CHALLENGE_TAG{"BIP0340/challenge"};

dd_detail::Scalar ScalarFromHex(std::string_view hex)
{
    const auto bytes{ParseHex(hex)};
    assert(bytes.size() == 32);
    dd_detail::Scalar x;
    std::copy(bytes.begin(), bytes.end(), x.begin());
    return x;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(doubledummy_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(reduce_mod_order)
{
    static const std::vector<std::pair<std::string, std::string>> CASES{
        // 0, 1 and n-1 are unchanged.
        {"0000000000000000000000000000000000000000000000000000000000000000", "0000000000000000000000000000000000000000000000000000000000000000"},
        {"0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000001"},
        {"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364140", "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364140"},
        // n -> 0, n+1 -> 1, 2^256-1 -> 2^256-1-n.
        {"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", "0000000000000000000000000000000000000000000000000000000000000000"},
        {"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364142", "0000000000000000000000000000000000000000000000000000000000000001"},
        {"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", "000000000000000000000000000000014551231950B75FC4402DA1732FC9BEBE"},
    };
    for (const auto& [in, expected] : CASES) {
        dd_detail::Scalar x{ScalarFromHex(in)};
        dd_detail::ReduceModOrder(x);
        BOOST_CHECK_EQUAL(HexStr(x), HexStr(ScalarFromHex(expected)));
        BOOST_CHECK_EQUAL(dd_detail::IsZero(x), expected == std::string(64, '0'));
    }
}

/** With the BIP340 challenge tag, the generic implementation must be exactly BIP340. */
BOOST_AUTO_TEST_CASE(bip340_test_vectors_with_bip340_tag)
{
    // Verification test vectors from BIP340 (same as in key_tests.cpp).
    static const std::vector<std::pair<std::array<std::string, 3>, bool>> VECTORS = {
        {{"F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9", "0000000000000000000000000000000000000000000000000000000000000000", "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0"}, true},
        {{"DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659", "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89", "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE33418906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A"}, true},
        {{"DD308AFEC5777E13121FA72B9CC1B7CC0139715309B086C960E18FD969774EB8", "7E2D58D8B3BCDF1ABADEC7829054F90DDA9805AAB56C77333024B9D0A508B75C", "5831AAEED7B44BB74E5EAB94BA9D4294C49BCF2A60728D8B4C200F50DD313C1BAB745879A5AD954A72C45A91C3A51D3C7ADEA98D82F8481E0E1E03674A6F3FB7"}, true},
        {{"25D1DFF95105F5253C4022F628A996AD3A0D95FBF21D468A1B33F8C160D8F517", "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", "7EB0509757E246F19449885651611CB965ECC1A187DD51B64FDA1EDC9637D5EC97582B9CB13DB3933705B32BA982AF5AF25FD78881EBB32771FC5922EFC66EA3"}, true},
        {{"D69C3509BB99E412E68B0FE8544E72837DFA30746D8BE2AA65975F29D22DC7B9", "4DF3C3F68FCC83B27E9D42C90431A72499F17875C81A599B566C9889B9696703", "00000000000000000000003B78CE563F89A0ED9414F5AA28AD0D96D6795F9C6376AFB1548AF603B3EB45C9F8207DEE1060CB71C04E80F593060B07D28308D7F4"}, true},
        {{"EEFDEA4CDB677750A420FEE807EACF21EB9898AE79B9768766E4FAA04A2D4A34", "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89", "6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E17776969E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B"}, false},
        {{"DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659", "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89", "FFF97BD5755EEEA420453A14355235D382F6472F8568A18B2F057A14602975563CC27944640AC607CD107AE10923D9EF7A73C643E166BE5EBEAFA34B1AC553E2"}, false},
        {{"DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659", "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89", "1FA62E331EDBC21C394792D2AB1100A7B432B013DF3F6FF4F99FCB33E0E1515F28890B3EDB6E7189B630448B515CE4F8622A954CFE545735AAEA5134FCCDB2BD"}, false},
        {{"DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659", "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89", "6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E177769961764B3AA9B2FFCB6EF947B6887A226E8D7C93E00C5ED0C1834FF0D0C2E6DA6"}, false},
        {{"DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659", "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89", "0000000000000000000000000000000000000000000000000000000000000000123DDA8328AF9C23A94C1FEECFD123BA4FB73476F0D594DCB65C6425BD186051"}, false},
        {{"DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659", "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89", "00000000000000000000000000000000000000000000000000000000000000017615FBAF5AE28864013C099742DEADB4DBA87F11AC6754F93780D5A1837CF197"}, false},
        {{"DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659", "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89", "4A298DACAE57395A15D0795DDBFD1DCB564DA82B0F269BC70A74F8220429BA1D69E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B"}, false},
        {{"DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659", "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89", "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F69E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B"}, false},
        {{"DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659", "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89", "6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E177769FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141"}, false},
        {{"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC30", "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89", "6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E17776969E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B"}, false},
    };
    for (const auto& [test, expected] : VECTORS) {
        const auto pubkey{ParseHex(test[0])};
        const uint256 msg{ParseHex(test[1])};
        const auto sig{ParseHex(test[2])};
        BOOST_CHECK_EQUAL(dd_detail::VerifySchnorrTagged(BIP340_CHALLENGE_TAG, pubkey, msg, sig), expected);
        // The same signatures must never be valid with the DoubleDummy tag.
        BOOST_CHECK(!dd_detail::VerifySchnorrTagged(CHALLENGE_TAG, pubkey, msg, sig));
    }

    // Signing test vectors from BIP340: secret key, public key, aux, message, signature.
    static const std::vector<std::array<std::string, 5>> SIGN_VECTORS = {
        {{"0000000000000000000000000000000000000000000000000000000000000003", "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9", "0000000000000000000000000000000000000000000000000000000000000000", "0000000000000000000000000000000000000000000000000000000000000000", "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0"}},
        {{"B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF", "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659", "0000000000000000000000000000000000000000000000000000000000000001", "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89", "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE33418906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A"}},
        {{"C90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B14E5C9", "DD308AFEC5777E13121FA72B9CC1B7CC0139715309B086C960E18FD969774EB8", "C87AA53824B4D7AE2EB035A2B5BBBCCC080E76CDC6D1692C4B0B62D798E6D906", "7E2D58D8B3BCDF1ABADEC7829054F90DDA9805AAB56C77333024B9D0A508B75C", "5831AAEED7B44BB74E5EAB94BA9D4294C49BCF2A60728D8B4C200F50DD313C1BAB745879A5AD954A72C45A91C3A51D3C7ADEA98D82F8481E0E1E03674A6F3FB7"}},
        {{"0B432B2677937381AEF05BB02A66ECD012773062CF3FA2549E44F58ED2401710", "25D1DFF95105F5253C4022F628A996AD3A0D95FBF21D468A1B33F8C160D8F517", "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", "7EB0509757E246F19449885651611CB965ECC1A187DD51B64FDA1EDC9637D5EC97582B9CB13DB3933705B32BA982AF5AF25FD78881EBB32771FC5922EFC66EA3"}},
    };
    for (const auto& [sec_hex, pub_hex, aux_hex, msg_hex, sig_hex] : SIGN_VECTORS) {
        const auto sec{ParseHex(sec_hex)};
        const auto pub{ParseHex(pub_hex)};
        const uint256 aux{ParseHex(aux_hex)};
        const uint256 msg{ParseHex(msg_hex)};
        const auto expected_sig{ParseHex(sig_hex)};

        CKey key;
        key.Set(sec.begin(), sec.end(), true);
        BOOST_REQUIRE(key.IsValid());
        std::array<unsigned char, 64> sig;
        BOOST_REQUIRE(dd_detail::SignSchnorrTagged(BIP340_CHALLENGE_TAG, key, msg, sig, aux));
        BOOST_CHECK_EQUAL(HexStr(sig), HexStr(expected_sig));
        BOOST_CHECK(dd_detail::VerifySchnorrTagged(BIP340_CHALLENGE_TAG, pub, msg, sig));
        BOOST_CHECK(XOnlyPubKey{pub}.VerifySchnorr(msg, sig));
    }
}

/** Generic sign/verify must agree with libsecp256k1's BIP340 implementation for random inputs. */
BOOST_AUTO_TEST_CASE(bip340_tag_matches_libsecp256k1)
{
    for (int i = 0; i < 50; ++i) {
        const CKey key{GenerateRandomKey()};
        const XOnlyPubKey pubkey{key.GetPubKey()};
        const uint256 msg{m_rng.rand256()};
        const uint256 aux{m_rng.rand256()};

        std::array<unsigned char, 64> sig_ours, sig_libsecp;
        BOOST_REQUIRE(dd_detail::SignSchnorrTagged(BIP340_CHALLENGE_TAG, key, msg, sig_ours, aux));
        BOOST_REQUIRE(key.SignSchnorr(msg, sig_libsecp, /*merkle_root=*/nullptr, aux));
        BOOST_CHECK(sig_ours == sig_libsecp);
        BOOST_CHECK(dd_detail::VerifySchnorrTagged(BIP340_CHALLENGE_TAG, pubkey, msg, sig_libsecp));
    }
}

BOOST_AUTO_TEST_CASE(sizes)
{
    BOOST_CHECK_EQUAL(PRIVKEY_SIZE, 64U);
    BOOST_CHECK_EQUAL(PUBKEY_SIZE, 64U);
    BOOST_CHECK_EQUAL(SIGNATURE_SIZE, 128U);
    BOOST_CHECK_EQUAL(DDPubKey::size(), PUBKEY_SIZE);
}

BOOST_AUTO_TEST_CASE(key_construction)
{
    const CKey key0{GenerateRandomKey()};
    const CKey key1{GenerateRandomKey()};
    std::vector<unsigned char> bytes(UCharCast(key0.begin()), UCharCast(key0.end()));
    bytes.insert(bytes.end(), UCharCast(key1.begin()), UCharCast(key1.end()));

    DDKey key;
    BOOST_CHECK(!key.IsValid());
    key.Set(bytes);
    BOOST_REQUIRE(key.IsValid());
    BOOST_CHECK(key.GetComponent(0) == key0);
    BOOST_CHECK(key.GetComponent(1) == key1);

    const DDPubKey pubkey{key.GetPubKey()};
    BOOST_CHECK(pubkey.IsFullyValid());
    BOOST_CHECK(!pubkey.IsNull());
    BOOST_CHECK(pubkey.GetComponent(0) == XOnlyPubKey{key0.GetPubKey()});
    BOOST_CHECK(pubkey.GetComponent(1) == XOnlyPubKey{key1.GetPubKey()});
    BOOST_CHECK((DDPubKey{std::span{pubkey.begin(), pubkey.end()}} == pubkey));

    // An invalid half (zero is not a valid private key) makes the whole key invalid.
    std::vector<unsigned char> bad_bytes{bytes};
    std::fill(bad_bytes.begin() + 32, bad_bytes.end(), 0);
    DDKey bad_key;
    bad_key.Set(bad_bytes);
    BOOST_CHECK(!bad_key.IsValid());

    // Empty and partially invalid public keys.
    BOOST_CHECK(DDPubKey{}.IsNull());
    BOOST_CHECK(!DDPubKey{}.IsFullyValid());
    std::vector<unsigned char> bad_pub(pubkey.begin(), pubkey.end());
    // x = p (the field size) is not a valid x coordinate.
    const auto p_bytes{ParseHex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F")};
    std::copy(p_bytes.begin(), p_bytes.end(), bad_pub.begin() + 32);
    BOOST_CHECK(!DDPubKey{bad_pub}.IsFullyValid());
}

BOOST_AUTO_TEST_CASE(sign_verify)
{
    for (int i = 0; i < 20; ++i) {
        const DDKey key{GenerateRandomDDKey()};
        BOOST_REQUIRE(key.IsValid());
        const DDPubKey pubkey{key.GetPubKey()};
        const uint256 msg{m_rng.rand256()};
        const uint256 aux{m_rng.rand256()};

        std::array<unsigned char, SIGNATURE_SIZE> sig;
        BOOST_REQUIRE(key.Sign(msg, sig, aux));
        BOOST_CHECK(pubkey.Verify(msg, sig));

        // Signing is deterministic given the same aux, and depends on aux.
        std::array<unsigned char, SIGNATURE_SIZE> sig2;
        BOOST_REQUIRE(key.Sign(msg, sig2, aux));
        BOOST_CHECK(sig == sig2);
        BOOST_REQUIRE(key.Sign(msg, sig2, m_rng.rand256()));
        BOOST_CHECK(sig != sig2);
        BOOST_CHECK(pubkey.Verify(msg, sig2));

        // Wrong message.
        BOOST_CHECK(!pubkey.Verify(m_rng.rand256(), sig));

        // Wrong key.
        BOOST_CHECK(!GenerateRandomDDKey().GetPubKey().Verify(msg, sig));

        // Swapped component keys.
        BOOST_CHECK(!(DDPubKey{pubkey.GetComponent(1), pubkey.GetComponent(0)}.Verify(msg, sig)));

        // Any single bit flip anywhere in the signature invalidates it.
        for (size_t bit = 0; bit < 8 * SIGNATURE_SIZE; bit += 37) {
            auto bad_sig{sig};
            bad_sig[bit / 8] ^= (1 << (bit % 8));
            BOOST_CHECK(!pubkey.Verify(msg, bad_sig));
        }

        // Wrong sizes.
        BOOST_CHECK(!pubkey.Verify(msg, std::span{sig}.first(SIGNATURE_SIZE - 1)));
        std::vector<unsigned char> long_sig(sig.begin(), sig.end());
        long_sig.push_back(0);
        BOOST_CHECK(!pubkey.Verify(msg, long_sig));
        std::array<unsigned char, SIGNATURE_SIZE - 1> short_buf;
        BOOST_CHECK(!key.Sign(msg, short_buf, aux));
    }
}

/** DoubleDummy signatures and BIP340 signatures must not be interchangeable. */
BOOST_AUTO_TEST_CASE(incompatible_with_bip340)
{
    for (int i = 0; i < 20; ++i) {
        const DDKey key{GenerateRandomDDKey()};
        const DDPubKey pubkey{key.GetPubKey()};
        const uint256 msg{m_rng.rand256()};
        const uint256 aux{m_rng.rand256()};

        // Neither half of a DoubleDummy signature is a valid BIP340 signature.
        std::array<unsigned char, SIGNATURE_SIZE> dd_sig;
        BOOST_REQUIRE(key.Sign(msg, dd_sig, aux));
        for (size_t j = 0; j < 2; ++j) {
            const auto half{std::span{dd_sig}.subspan(j * COMPONENT_SIGNATURE_SIZE, COMPONENT_SIGNATURE_SIZE)};
            BOOST_CHECK(!pubkey.GetComponent(j).VerifySchnorr(msg, half));
        }

        // Two concatenated BIP340 signatures are not a valid DoubleDummy signature.
        std::array<unsigned char, SIGNATURE_SIZE> bip340_sigs;
        for (size_t j = 0; j < 2; ++j) {
            const auto half{std::span{bip340_sigs}.subspan(j * COMPONENT_SIGNATURE_SIZE, COMPONENT_SIGNATURE_SIZE)};
            BOOST_REQUIRE(key.GetComponent(j).SignSchnorr(msg, half, /*merkle_root=*/nullptr, aux));
            BOOST_CHECK(pubkey.GetComponent(j).VerifySchnorr(msg, half));
        }
        BOOST_CHECK(!pubkey.Verify(msg, bip340_sigs));

        // The nonce is the same as in BIP340, so R matches; only s differs (because of the challenge).
        for (size_t j = 0; j < 2; ++j) {
            const size_t off{j * COMPONENT_SIGNATURE_SIZE};
            BOOST_CHECK(std::equal(dd_sig.begin() + off, dd_sig.begin() + off + 32, bip340_sigs.begin() + off));
            BOOST_CHECK(!std::equal(dd_sig.begin() + off + 32, dd_sig.begin() + off + 64, bip340_sigs.begin() + off + 32));
        }
    }
}

/** Fixed DoubleDummy test vector, to detect unintended changes to the scheme. */
BOOST_AUTO_TEST_CASE(doubledummy_test_vector)
{
    // The component keys are the private keys of BIP340 signing test vectors 1 and 2.
    const auto sec{ParseHex("B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF"
                            "C90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B14E5C9")};
    const uint256 msg{ParseHex("243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89")};
    const uint256 aux{ParseHex("0000000000000000000000000000000000000000000000000000000000000001")};

    DDKey key;
    key.Set(sec);
    BOOST_REQUIRE(key.IsValid());
    const DDPubKey pubkey{key.GetPubKey()};
    // The public key is the concatenation of the corresponding BIP340 public keys.
    BOOST_CHECK_EQUAL(HexStr(pubkey), "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659"
                                      "dd308afec5777e13121fa72b9cc1b7cc0139715309b086c960e18fd969774eb8");

    std::array<unsigned char, SIGNATURE_SIZE> sig;
    BOOST_REQUIRE(key.Sign(msg, sig, aux));
    // The first R equals the R of BIP340 signing test vector 1 (same key, aux and message),
    // but s differs because of the different challenge tag.
    BOOST_CHECK_EQUAL(HexStr(sig), "6896bd60eeae296db48a229ff71dfe071bde413e6d43f917dc8dcf8c78de3341"
                                   "3fb8ec827a01731a0521024e5d0ba4ef0d276a11ad24eb2f62027d1088abc011"
                                   "bd4c342617435cc06d128a1576594826c536413e558f8f2c5d783977b0d39cb9"
                                   "6ffa9ef5278320b7a089f09a8bfada4b61530ba4a7fa695a2533cfcd6b47c2e4");
    BOOST_CHECK(pubkey.Verify(msg, sig));
}

BOOST_AUTO_TEST_SUITE_END()
