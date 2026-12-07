// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <doubledummy/pubkey.h>

#include <hash.h>
#include <support/cleanse.h>

#include <secp256k1.h>

#include <algorithm>
#include <cassert>
#include <cstring>
#include <string>

namespace doubledummy {

namespace detail {
namespace {

/** The secp256k1 group order n, big-endian. */
constexpr Scalar ORDER{
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41};

/** The secp256k1 generator point G, compressed serialization. */
constexpr std::array<unsigned char, 33> GENERATOR{
    0x02, 0x79, 0xBE, 0x66, 0x7E, 0xF9, 0xDC, 0xBB, 0xAC, 0x55, 0xA0, 0x62, 0x95, 0xCE, 0x87, 0x0B,
    0x07, 0x02, 0x9B, 0xFC, 0xDB, 0x2D, 0xCE, 0x28, 0xD9, 0x59, 0xF2, 0x81, 0x5B, 0x16, 0xF8, 0x17,
    0x98};

/** Whether x < n. */
bool IsBelowOrder(std::span<const unsigned char, 32> x)
{
    return std::lexicographical_compare(x.begin(), x.end(), ORDER.begin(), ORDER.end());
}

} // namespace

bool IsZero(const Scalar& x)
{
    unsigned char acc{0};
    for (unsigned char b : x) acc |= b;
    return acc == 0;
}

void ReduceModOrder(Scalar& x)
{
    // Since 2^256 < 2n, a single conditional subtraction of n suffices.
    // Always compute x - n and select the result without branching, as x may be secret
    // (e.g. a nonce).
    Scalar diff;
    unsigned int borrow{0};
    for (int i = 31; i >= 0; --i) {
        const int d{int{x[i]} - int{ORDER[i]} - int(borrow)};
        borrow = d < 0 ? 1 : 0;
        diff[i] = static_cast<unsigned char>(d);
    }
    // borrow == 0 means x >= n: take diff.
    const unsigned char mask{static_cast<unsigned char>(borrow - 1)};
    for (size_t i = 0; i < 32; ++i) {
        x[i] = static_cast<unsigned char>((diff[i] & mask) | (x[i] & ~mask));
    }
    memory_cleanse(diff.data(), diff.size());
}

Scalar ComputeChallenge(std::string_view challenge_tag,
                        std::span<const unsigned char, 32> r,
                        std::span<const unsigned char, 32> pubkey,
                        const uint256& msg)
{
    HashWriter hasher{TaggedHash(std::string{challenge_tag})};
    hasher << r << pubkey << msg;
    const uint256 hash{hasher.GetSHA256()};
    Scalar e;
    std::copy(hash.begin(), hash.end(), e.begin());
    ReduceModOrder(e);
    return e;
}

bool VerifySchnorrTagged(std::string_view challenge_tag,
                         std::span<const unsigned char> pubkey,
                         const uint256& msg,
                         std::span<const unsigned char> sig)
{
    if (pubkey.size() != 32 || sig.size() != 64) return false;
    const secp256k1_context* ctx{secp256k1_context_static};

    // P = lift_x(pubkey): the point with this x coordinate and even y.
    std::array<unsigned char, 33> ser;
    ser[0] = 0x02;
    std::copy(pubkey.begin(), pubkey.end(), ser.begin() + 1);
    secp256k1_pubkey P;
    if (!secp256k1_ec_pubkey_parse(ctx, &P, ser.data(), ser.size())) return false;

    const auto r{sig.first<32>()};
    const auto s_bytes{sig.subspan<32, 32>()};
    if (!IsBelowOrder(s_bytes)) return false;
    Scalar s;
    std::copy(s_bytes.begin(), s_bytes.end(), s.begin());

    const Scalar e{ComputeChallenge(challenge_tag, r, pubkey.first<32>(), msg)};

    // R = s*G - e*P. A zero scalar contributes the point at infinity, which libsecp256k1
    // cannot represent, so such terms are skipped.
    secp256k1_pubkey terms[2];
    size_t num_terms{0};
    if (!IsZero(s)) {
        secp256k1_pubkey& sG{terms[num_terms++]};
        if (!secp256k1_ec_pubkey_parse(ctx, &sG, GENERATOR.data(), GENERATOR.size())) return false;
        if (!secp256k1_ec_pubkey_tweak_mul(ctx, &sG, s.data())) return false;
    }
    if (!IsZero(e)) {
        secp256k1_pubkey& eP{terms[num_terms++]};
        eP = P;
        if (!secp256k1_ec_pubkey_tweak_mul(ctx, &eP, e.data())) return false;
        if (!secp256k1_ec_pubkey_negate(ctx, &eP)) return false;
    }
    secp256k1_pubkey R;
    if (num_terms == 0) {
        return false; // R is the point at infinity
    } else if (num_terms == 1) {
        R = terms[0];
    } else {
        const secp256k1_pubkey* ptrs[2]{&terms[0], &terms[1]};
        // Fails if the sum is the point at infinity.
        if (!secp256k1_ec_pubkey_combine(ctx, &R, ptrs, 2)) return false;
    }

    // Fail unless R has even y and x(R) == r.
    size_t ser_len{ser.size()};
    secp256k1_ec_pubkey_serialize(ctx, ser.data(), &ser_len, &R, SECP256K1_EC_COMPRESSED);
    return ser[0] == 0x02 && std::equal(r.begin(), r.end(), ser.begin() + 1);
}

} // namespace detail

DDPubKey::DDPubKey(std::span<const unsigned char> bytes)
{
    assert(bytes.size() == PUBKEY_SIZE);
    std::copy(bytes.begin(), bytes.end(), m_keydata.begin());
}

DDPubKey::DDPubKey(const XOnlyPubKey& key0, const XOnlyPubKey& key1)
{
    std::copy(key0.begin(), key0.end(), m_keydata.begin());
    std::copy(key1.begin(), key1.end(), m_keydata.begin() + COMPONENT_PUBKEY_SIZE);
}

XOnlyPubKey DDPubKey::GetComponent(size_t index) const
{
    assert(index < 2);
    return XOnlyPubKey{std::span{m_keydata}.subspan(index * COMPONENT_PUBKEY_SIZE, COMPONENT_PUBKEY_SIZE)};
}

bool DDPubKey::IsFullyValid() const
{
    return GetComponent(0).IsFullyValid() && GetComponent(1).IsFullyValid();
}

bool DDPubKey::IsNull() const
{
    return std::all_of(m_keydata.begin(), m_keydata.end(), [](unsigned char b) { return b == 0; });
}

bool DDPubKey::Verify(const uint256& msg, std::span<const unsigned char> sig) const
{
    if (sig.size() != SIGNATURE_SIZE) return false;
    const std::span<const unsigned char> keys{m_keydata};
    for (size_t i = 0; i < 2; ++i) {
        if (!detail::VerifySchnorrTagged(CHALLENGE_TAG,
                                         keys.subspan(i * COMPONENT_PUBKEY_SIZE, COMPONENT_PUBKEY_SIZE),
                                         msg,
                                         sig.subspan(i * COMPONENT_SIGNATURE_SIZE, COMPONENT_SIGNATURE_SIZE))) {
            return false;
        }
    }
    return true;
}

} // namespace doubledummy
