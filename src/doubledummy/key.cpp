// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <doubledummy/key.h>

#include <base58.h>
#include <hash.h>
#include <support/cleanse.h>

#include <secp256k1.h>

#include <algorithm>
#include <cassert>
#include <string>

namespace doubledummy {

namespace detail {
namespace {

const HashWriter HASHER_BIP340_AUX{TaggedHash("BIP0340/aux")};
const HashWriter HASHER_BIP340_NONCE{TaggedHash("BIP0340/nonce")};

/** Compute the compressed serialization of x*G. x must be a valid private key. */
bool PointFromScalar(const Scalar& x, std::array<unsigned char, 33>& out)
{
    secp256k1_pubkey point;
    if (!secp256k1_ec_pubkey_create(GetSecp256k1SignContext(), &point, x.data())) return false;
    size_t out_len{out.size()};
    secp256k1_ec_pubkey_serialize(secp256k1_context_static, out.data(), &out_len, &point, SECP256K1_EC_COMPRESSED);
    return true;
}

/** Holds the secret scalars used during signing, and wipes them on destruction. */
struct SigningSecrets {
    Scalar d{};    //!< private key, negated if needed so that P has even y
    Scalar t{};    //!< d xor hash_aux(aux)
    Scalar k{};    //!< nonce, negated if needed so that R has even y
    Scalar ed{};   //!< e * d
    Scalar s{};    //!< k + e * d

    ~SigningSecrets()
    {
        for (Scalar* x : {&d, &t, &k, &ed, &s}) memory_cleanse(x->data(), x->size());
    }
};

} // namespace

bool SignSchnorrTagged(std::string_view challenge_tag,
                       const CKey& key,
                       const uint256& msg,
                       std::span<unsigned char> sig,
                       const uint256& aux)
{
    if (!key.IsValid() || sig.size() != 64) return false;
    const secp256k1_context* ctx{secp256k1_context_static};
    SigningSecrets sec;

    // P = d'*G; d = d' if P has even y, otherwise n - d'.
    std::copy(UCharCast(key.begin()), UCharCast(key.end()), sec.d.begin());
    std::array<unsigned char, 33> P;
    if (!PointFromScalar(sec.d, P)) return false;
    if (P[0] == 0x03 && !secp256k1_ec_seckey_negate(ctx, sec.d.data())) return false;
    const auto P_x{std::span{P}.subspan<1, 32>()};

    // Nonce generation, as in BIP340:
    // t = d xor hash_aux(aux); k' = int(hash_nonce(t || P || msg)) mod n.
    const uint256 aux_hash{(HashWriter{HASHER_BIP340_AUX} << aux).GetSHA256()};
    for (size_t i = 0; i < 32; ++i) sec.t[i] = sec.d[i] ^ aux_hash.data()[i];
    uint256 rand{(HashWriter{HASHER_BIP340_NONCE} << sec.t << P_x << msg).GetSHA256()};
    std::copy(rand.begin(), rand.end(), sec.k.begin());
    memory_cleanse(rand.data(), rand.size());
    ReduceModOrder(sec.k);
    if (IsZero(sec.k)) return false;

    // R = k'*G; k = k' if R has even y, otherwise n - k'.
    std::array<unsigned char, 33> R;
    if (!PointFromScalar(sec.k, R)) return false;
    if (R[0] == 0x03 && !secp256k1_ec_seckey_negate(ctx, sec.k.data())) return false;
    const auto R_x{std::span{R}.subspan<1, 32>()};

    // e = int(hash_challenge(R || P || msg)) mod n. This is where DoubleDummy differs from BIP340.
    const Scalar e{ComputeChallenge(challenge_tag, R_x, P_x, msg)};

    // s = k + e*d mod n. (A zero tweak is allowed for addition, but not for multiplication.)
    if (!IsZero(e)) {
        sec.ed = sec.d;
        if (!secp256k1_ec_seckey_tweak_mul(ctx, sec.ed.data(), e.data())) return false;
    }
    sec.s = sec.k;
    if (!secp256k1_ec_seckey_tweak_add(ctx, sec.s.data(), sec.ed.data())) return false;

    std::copy(R_x.begin(), R_x.end(), sig.begin());
    std::copy(sec.s.begin(), sec.s.end(), sig.begin() + 32);

    // Verify the signature, for good measure.
    return VerifySchnorrTagged(challenge_tag, P_x, msg, sig);
}

} // namespace detail

void DDKey::Set(std::span<const unsigned char> bytes)
{
    assert(bytes.size() == PRIVKEY_SIZE);
    m_keys[0].Set(bytes.begin(), bytes.begin() + 32, /*fCompressedIn=*/true);
    m_keys[1].Set(bytes.begin() + 32, bytes.end(), /*fCompressedIn=*/true);
}

void DDKey::MakeNewKey()
{
    m_keys[0].MakeNewKey(/*fCompressed=*/true);
    m_keys[1].MakeNewKey(/*fCompressed=*/true);
}

DDPubKey DDKey::GetPubKey() const
{
    assert(IsValid());
    return DDPubKey{XOnlyPubKey{m_keys[0].GetPubKey()}, XOnlyPubKey{m_keys[1].GetPubKey()}};
}

std::vector<unsigned char, secure_allocator<unsigned char>> DDKey::GetPrivKey() const
{
    assert(IsValid());
    std::vector<unsigned char, secure_allocator<unsigned char>> ret;
    ret.reserve(PRIVKEY_SIZE);
    for (const CKey& key : m_keys) ret.insert(ret.end(), UCharCast(key.begin()), UCharCast(key.end()));
    return ret;
}

bool DDKey::Sign(const uint256& msg, std::span<unsigned char> sig, const uint256& aux) const
{
    if (!IsValid() || sig.size() != SIGNATURE_SIZE) return false;
    for (size_t i = 0; i < 2; ++i) {
        if (!detail::SignSchnorrTagged(CHALLENGE_TAG, m_keys[i], msg,
                                       sig.subspan(i * COMPONENT_SIGNATURE_SIZE, COMPONENT_SIGNATURE_SIZE), aux)) {
            return false;
        }
    }
    return true;
}

DDKey GenerateRandomDDKey() noexcept
{
    DDKey key;
    key.MakeNewKey();
    return key;
}

std::string EncodeDDSecret(const DDKey& key)
{
    std::vector<unsigned char, secure_allocator<unsigned char>> data{PRIVKEY_BASE58_VERSION};
    const auto privkey{key.GetPrivKey()};
    data.insert(data.end(), privkey.begin(), privkey.end());
    std::string ret{EncodeBase58Check(data)};
    memory_cleanse(data.data(), data.size());
    return ret;
}

std::optional<DDKey> DecodeDDSecret(std::string_view str)
{
    std::vector<unsigned char> data;
    std::optional<DDKey> ret;
    if (DecodeBase58Check(str, data, 1 + PRIVKEY_SIZE) && data.size() == 1 + PRIVKEY_SIZE && data[0] == PRIVKEY_BASE58_VERSION) {
        DDKey key;
        key.Set(std::span{data}.subspan(1));
        if (key.IsValid()) ret = std::move(key);
    }
    if (!data.empty()) memory_cleanse(data.data(), data.size());
    return ret;
}

} // namespace doubledummy
