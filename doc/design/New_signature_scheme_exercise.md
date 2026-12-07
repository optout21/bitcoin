# New Signature Scheme Exercise

## Overview

The goal of this exercise is to go over the steps needed to introduce a new signature scheme.
According to current state, bitcoin will be able to gain quantum resistance by introducing a new Post-Quantum (PQ) signature scheme. 
The cryptography behind the signature scheme is not in the focus, in fact an artificially modified elliptic curve signature is used
(we double the keys and signatures used, and change some parameters to have a scheme incompatible with the existing one).
The focus is the other changes needed to be able to support a new signature scheme.


## Lesson 0: Signatures Overview

In Bitcoin, transactions are protected by public key cryptography. A signature attests that a bitcoin coin is controlled by a user in the possession of a secret (a private key). Anyone can verify the signature, using the public key of the user, but only the one with the private key can create a signature.

Bitcoin uses elliptic curve cryptography (specifically based on the secp256k1 curve). A private key is a 32-byte number, a public key is 33, and signatures are around 70 bytes.
A "regular" bitcoin address (P2WPKH) is an encoding of a hash of the public key corresponding to the address.

To introduce a completely new signature scheme, the following parts are needed:

1. Cryptography. The implementation of the primitives for the public key cryptography.
Private and public keys handling, signature creation and verification are needed.
In this exercise we don't use a real new cryptography, but a tweaked form of the existing one.

2. A new opcode for verification of a new signature. The opcode allows signature verification to be plugged into bitcoin scripts.

3. A new address format. (Note: this step is optional, existing P2WSH or P2TR addresses can be used to include scripts with the new opcodes.)

4. Activation logic. A new address scheme can be introduced via a soft fork, which requires an activation logic.
This part is not covered in the exercise, as it's difficult to test.


## Lesson 1: The new DoubleDummy signature scheme

For the sake of the exercise, we introduce an artificial dummy signature scheme, called DoubleDummy.
It is not based on new cryptography, but based on the existing secp256k1 signature, with some tweaks, to make it incompatible.
We double the keys and signatures to create a new scheme.

1. A private key consists of TWO independent ECDSA private keys. They can be represented in 2 x 32 = 64 bytes.
2. A public key consists of two ECDSA public keys. It can be represented in 2 x 33 = 66 bytes.
3. A signature consists of two ECDSA signatures
4. For the nonce generation, a different string is used. TODO exact string.

Some properties of the scheme:

1. Incompatible with the existing ECDSA scheme. This will be true of any eventual PQ scheme.
2. Not based on new cryptographic primitive. A new PQ scheme will be based on some new implementation (likely in the form of a new library).
3. Keys and signatures are longer, so they don't fit in existing slots. Most discussed PQ signature schemes have larger signatures.


## Lesson 2: New opcode

TODO


## Lesson 3: New address format

TODO



