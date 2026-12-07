// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_DOUBLEDUMMY_PUBKEY_H
#define BITCOIN_DOUBLEDUMMY_PUBKEY_H

#include <pubkey.h>
#include <uint256.h>

#include <array>
#include <compare>
#include <cstddef>
#include <span>
#include <string_view>

/**
 * DoubleDummy: an artificial signature scheme for exercise purposes only
 * (see doc/design/New_signature_scheme_exercise.md). It is NOT meant to be secure
 * or to be used for anything real.
 *
 * - A private key is two independent secp256k1 private keys (2 x 32 = 64 bytes).
 * - A public key is two BIP340 x-only public keys (2 x 32 = 64 bytes).
 * - A signature is two BIP340-style Schnorr signatures, one for each key, over the
 *   same 32-byte message (2 x 64 = 128 bytes).
 * - The challenge hash uses the tag "DoubleDummy/challenge" instead of
 *   "BIP0340/challenge", so neither half of a DoubleDummy signature is a valid
 *   BIP340 signature. Everything else (key encoding, nonce generation) follows BIP340.
 */
namespace doubledummy {

/** Tag used for the challenge hash (BIP340 uses "BIP0340/challenge"). */
inline constexpr std::string_view CHALLENGE_TAG{"DoubleDummy/challenge"};

/** Size of one component (x-only) public key. */
inline constexpr size_t COMPONENT_PUBKEY_SIZE{32};
/** Size of one component Schnorr signature. */
inline constexpr size_t COMPONENT_SIGNATURE_SIZE{64};

/** Size of a serialized DoubleDummy private key. */
inline constexpr size_t PRIVKEY_SIZE{2 * 32};
/** Size of a serialized DoubleDummy public key. */
inline constexpr size_t PUBKEY_SIZE{2 * COMPONENT_PUBKEY_SIZE};
/** Size of a serialized DoubleDummy signature. */
inline constexpr size_t SIGNATURE_SIZE{2 * COMPONENT_SIGNATURE_SIZE};

/** A DoubleDummy public key: the concatenation of two x-only public keys. */
class DDPubKey
{
private:
    std::array<unsigned char, PUBKEY_SIZE> m_keydata{};

public:
    /** Construct an empty (all-zero, invalid) public key. */
    DDPubKey() = default;

    /** Construct from exactly PUBKEY_SIZE bytes. */
    explicit DDPubKey(std::span<const unsigned char> bytes);

    /** Construct from two x-only public keys. */
    DDPubKey(const XOnlyPubKey& key0, const XOnlyPubKey& key1);

    /** Return one of the two component keys (index 0 or 1). */
    XOnlyPubKey GetComponent(size_t index) const;

    /** Whether both component keys are valid x-only public keys. */
    bool IsFullyValid() const;

    /** Whether this is the all-zero key (the result of default construction). */
    bool IsNull() const;

    /**
     * Verify a DoubleDummy signature against this public key.
     * Returns false if sig is not exactly SIGNATURE_SIZE bytes.
     */
    bool Verify(const uint256& msg, std::span<const unsigned char> sig) const;

    const unsigned char* data() const { return m_keydata.data(); }
    static constexpr size_t size() { return PUBKEY_SIZE; }
    const unsigned char* begin() const { return m_keydata.data(); }
    const unsigned char* end() const { return m_keydata.data() + m_keydata.size(); }

    friend bool operator==(const DDPubKey&, const DDPubKey&) = default;
    friend auto operator<=>(const DDPubKey&, const DDPubKey&) = default;
};

namespace detail {

/** A 32-byte big-endian scalar (an integer modulo the secp256k1 group order). */
using Scalar = std::array<unsigned char, 32>;

/** Whether all bytes of the scalar are zero. */
bool IsZero(const Scalar& x);

/** Reduce a 32-byte big-endian integer modulo the secp256k1 group order, in place. */
void ReduceModOrder(Scalar& x);

/** Compute the challenge e = int(hash_tag(r || pubkey || msg)) mod n. */
Scalar ComputeChallenge(std::string_view challenge_tag,
                        std::span<const unsigned char, 32> r,
                        std::span<const unsigned char, 32> pubkey,
                        const uint256& msg);

/**
 * Verify a BIP340-style Schnorr signature, using challenge_tag for the challenge hash.
 * With challenge_tag == "BIP0340/challenge" this is exactly BIP340 verification.
 */
bool VerifySchnorrTagged(std::string_view challenge_tag,
                         std::span<const unsigned char> pubkey,
                         const uint256& msg,
                         std::span<const unsigned char> sig);

} // namespace detail
} // namespace doubledummy

#endif // BITCOIN_DOUBLEDUMMY_PUBKEY_H
