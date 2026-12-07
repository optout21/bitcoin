// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_DOUBLEDUMMY_KEY_H
#define BITCOIN_DOUBLEDUMMY_KEY_H

#include <doubledummy/pubkey.h>
#include <key.h>
#include <uint256.h>

#include <support/allocators/secure.h>

#include <array>
#include <cstddef>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace doubledummy {

/**
 * A DoubleDummy private key: two independent secp256k1 private keys.
 * See doubledummy/pubkey.h for a description of the scheme.
 */
class DDKey
{
private:
    std::array<CKey, 2> m_keys;

public:
    DDKey() = default;

    /** Initialize from exactly PRIVKEY_SIZE bytes. The result is invalid if either half is not a valid private key. */
    void Set(std::span<const unsigned char> bytes);

    /** Generate a new private key using a cryptographic PRNG. */
    void MakeNewKey();

    /** Whether both component keys are valid. */
    bool IsValid() const { return m_keys[0].IsValid() && m_keys[1].IsValid(); }

    /** Return one of the two component keys (index 0 or 1). */
    const CKey& GetComponent(size_t index) const { return m_keys.at(index); }

    /** Compute the public key. Requires IsValid(). */
    DDPubKey GetPubKey() const;

    /** Get the serialized private key (PRIVKEY_SIZE bytes, opaque; can be loaded with Set()). Requires IsValid(). */
    std::vector<unsigned char, secure_allocator<unsigned char>> GetPrivKey() const;

    /**
     * Create a DoubleDummy signature over msg. sig must be exactly SIGNATURE_SIZE bytes.
     * Additional nonce entropy is provided through aux (as in BIP340).
     */
    bool Sign(const uint256& msg, std::span<unsigned char> sig, const uint256& aux) const;

    friend bool operator==(const DDKey&, const DDKey&) = default;
};

/** Generate a new random DoubleDummy private key. */
DDKey GenerateRandomDDKey() noexcept;

/** Version byte of the Base58Check encoding of DoubleDummy private keys (the same on all networks). */
inline constexpr unsigned char PRIVKEY_BASE58_VERSION{0xdd};

/** Encode a private key as Base58Check of PRIVKEY_BASE58_VERSION and the serialized private key. Requires IsValid(). */
std::string EncodeDDSecret(const DDKey& key);

/** Decode a private key encoded with EncodeDDSecret(). Returns std::nullopt if invalid. */
std::optional<DDKey> DecodeDDSecret(std::string_view str);

namespace detail {

/**
 * Create a BIP340-style Schnorr signature with key, using challenge_tag for the challenge hash.
 * With challenge_tag == "BIP0340/challenge" this is exactly BIP340 signing.
 * sig must be exactly 64 bytes.
 */
bool SignSchnorrTagged(std::string_view challenge_tag,
                       const CKey& key,
                       const uint256& msg,
                       std::span<unsigned char> sig,
                       const uint256& aux);

} // namespace detail
} // namespace doubledummy

#endif // BITCOIN_DOUBLEDUMMY_KEY_H
