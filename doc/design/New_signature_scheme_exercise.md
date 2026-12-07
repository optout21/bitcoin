# New Signature Scheme Exercise

## Overview

The goal of this exercise is to go through the steps needed to introduce a new signature scheme.
Based on the current state of research, Bitcoin could gain quantum resistance by introducing a new Post-Quantum (PQ) signature scheme.
The cryptography behind the signature scheme is not the focus; in fact, an artificially modified elliptic curve signature scheme is used
(we double the keys and signatures, and change some parameters to make the scheme incompatible with the existing one).
The focus is on the other changes needed to support a new signature scheme.

The motivation is to help interested developers get an overview of, and hands-on experience with, the changes beyond the cryptography that are needed to introduce a new signature scheme.


## Lesson 0: Signatures Overview

In Bitcoin, transactions are protected by public key cryptography. A signature attests that a coin is controlled by a user in possession of a secret (a private key). Anyone can verify the signature using the user's public key, but only the holder of the private key can create a signature.

Bitcoin uses elliptic curve cryptography (specifically, based on the secp256k1 curve), with two signature schemes: ECDSA and, since Taproot, Schnorr signatures (BIP340).
A private key is a 32-byte number in both cases. For ECDSA, a (compressed) public key is 33 bytes, and signatures are around 71-72 bytes.
For Schnorr, a public key is 32 bytes (x-only), and signatures are a fixed 64 bytes.
A "regular" Bitcoin address (P2WPKH) is an encoding of a hash of the public key corresponding to the address.

To introduce a completely new signature scheme, the following parts are needed:

1. **Cryptography**. The implementation of the public key cryptography primitives:
private and public key handling, signature creation, and signature verification.
In this exercise we don't use genuinely new cryptography, but a tweaked form of the existing one.

2. **A new opcode** for verifying the new signatures. The opcode allows signature verification to be used in Bitcoin scripts.

3. **A new output type**, with a corresponding address format. (Note: this step is optional; existing P2WSH or P2TR outputs can be used to commit to scripts containing the new opcode.)

4. **Wallet support**. Receiving from and sending to new addresses (including creation of new keys).

5. **Activation logic**. The new opcode (and a new output type, if any) is a consensus change that has to be introduced via a soft fork, which requires activation logic.
This part is out of scope of the exercise, as it's difficult to test.

The new scheme is incompatible with the mainnet bitcoin, and it will be tested on a custom signet.


## Lesson 1: The new DoubleDummy signature scheme

For the sake of the exercise, we introduce an artificial dummy signature scheme called DoubleDummy.
It is not based on new cryptography, but on the existing secp256k1 Schnorr signature scheme (BIP340), with some tweaks to make it incompatible.
We double the keys and signatures to create a new scheme.

1. A private key consists of TWO independent Schnorr private keys. It can be represented in 2 x 32 = 64 bytes.
2. A public key consists of two Schnorr (x-only) public keys. It can be represented in 2 x 32 = 64 bytes.
3. A signature consists of two Schnorr signatures, one for each key, over the same message. It can be represented in 2 x 64 = 128 bytes.
4. For the challenge hash, a different tag is used: `DoubleDummy/challenge` instead of `BIP0340/challenge`.
The challenge is used both in signing and in verification, so neither half of a DoubleDummy signature is a valid BIP340 signature.

Some properties of the scheme:

1. It is incompatible with the existing ECDSA and Schnorr schemes. This will be true of any eventual PQ scheme.
2. It is not based on a new cryptographic primitive. A real PQ scheme will be based on a new implementation (likely in the form of a new library).
3. Keys and signatures are longer, so they don't fit in the existing data structures. Most PQ signature schemes under discussion also have larger keys and signatures.
4. The longer keys make it incompatible with the BIP32/BIP39 multi-key standards.


## Lesson 2: New opcode

TODO


## Lesson 3: New output type

TODO


## Lesson 4: Wallet support

TODO


