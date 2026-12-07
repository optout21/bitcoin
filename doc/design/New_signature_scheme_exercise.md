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

A new opcode, `OP_CHECKDDSIG`, verifies a DoubleDummy signature against a DoubleDummy public key in a script.
It is modeled closely on `OP_CHECKSIG` in tapscript (BIP342), to keep the changes small and familiar.

### Design choices

1. **Tapscript only.** The opcode is introduced by redefining one of the `OP_SUCCESSx` opcodes of tapscript (BIP342).
This is the upgrade mechanism intended for new opcodes: an `OP_SUCCESSx` opcode makes the script succeed unconditionally,
so giving it a meaning that can make a script fail is a soft fork.
In legacy and witness v0 (P2WSH) scripts the opcode byte stays an invalid opcode, and the script fails when it is executed.
(An `OP_NOPx` redefinition would also work in P2WSH, but would only allow a VERIFY-style opcode that can't push a result.)

2. **Opcode value: `0xdd` (221)**, chosen for the mnemonic. It is in the `OP_SUCCESSx` range (187-254); any unused value from that range would do.

3. **Only one opcode.** There are no `OP_CHECKDDSIGVERIFY` or `OP_CHECKDDSIGADD` variants;
`OP_CHECKDDSIG OP_VERIFY` and `OP_CHECKDDSIG OP_ADD` can be used instead.

4. **Same signature message as tapscript `OP_CHECKSIG`.** The message signed is the BIP341 signature message with the BIP342 extension
(`SigVersion::TAPSCRIPT`, `key_version` = 0), so the existing sighash code is reused unchanged.
Signatures of the two schemes can't be confused, as the challenge tag of DoubleDummy differs from BIP340.

(Note: an alternative design would be to reuse `OP_CHECKSIG` with a new public key type, using the "upgradable public key type"
mechanism of BIP342: public keys with a size other than 32 bytes are currently treated as an unconditional success.
A separate opcode is used here as it is the more general approach, and it is applicable to any new signature scheme.)

### Specification

`OP_CHECKDDSIG` (`0xdd`), when executed in a tapscript with the `SCRIPT_VERIFY_CHECKDDSIG` flag set:

1. If there are fewer than 2 elements on the stack, the script fails.
2. The public key (top element) and the signature (second element) are popped from the stack.
3. If the public key is not exactly 64 bytes, the script fails.
4. If the signature is empty, the result is false (see step 9).
5. If the signature is not empty, the validation weight budget is reduced by 100 (2 x 50, as a DoubleDummy signature consists of two Schnorr signatures).
If the budget becomes negative, the script fails.
6. The signature must be 128 or 129 bytes, otherwise the script fails.
If it is 128 bytes, the hash type is `SIGHASH_DEFAULT` (0x00).
If it is 129 bytes, the last byte is the hash type; it must be a valid BIP341 hash type other than 0x00, otherwise the script fails.
7. The signature message is computed as for tapscript `OP_CHECKSIG`, with the given hash type.
8. The first 128 bytes of the signature are verified against the public key and the signature message, as specified in Lesson 1.
If verification fails, the script fails (a non-empty invalid signature is never allowed, as in BIP342).
9. If the signature was empty, an empty vector (false) is pushed onto the stack, otherwise the value 1 (true) is pushed.

If the public key is 64 bytes but not a valid DoubleDummy public key, verification of a non-empty signature fails (step 8),
and an empty signature results in false.

If the `SCRIPT_VERIFY_CHECKDDSIG` flag is not set, `0xdd` remains an `OP_SUCCESSx` opcode (with no change in behavior).

Sizes: the 64-byte public key and the 129-byte signature are within the 520-byte stack element limit,
so no other script limits need to change. (This would be different for many real PQ schemes.)

### Enabling the opcode

The rule is enforced when the new script verification flag `SCRIPT_VERIFY_CHECKDDSIG` is set.
As activation logic is out of scope, the flag is controlled by a new buried deployment, `checkddsig` (an activation height):

- regtest: active from height 1; the height can be changed with `-testactivationheight=checkddsig@<height>`;
- custom signets (with `-signetchallenge`): active from height 1;
- mainnet, testnet3, testnet4 and the default signet: never active.

The flag is used for block validation of blocks at or above the activation height, and for mempool acceptance
once the next block would be at or above it. Before that, `0xdd` remains `OP_SUCCESS221`, and scripts containing it
are non-standard due to `SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS`.

### Policy

Standardness rules limit tapscript witness stack items to 80 bytes (`MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE`),
which a DoubleDummy signature (128 or 129 bytes) exceeds. For tapscripts that contain `OP_CHECKDDSIG`,
the limit is raised to 129 bytes (`MAX_STANDARD_TAPSCRIPT_DD_STACK_ITEM_SIZE`); other tapscripts are not affected.
(This is a simple rule for the exercise; a real proposal would likely define a more precise one.)

### Example

A tapscript leaf that can be spent with a single DoubleDummy key:

```
<64-byte DD pubkey> OP_CHECKDDSIG
```

Spending witness: `<128/129-byte DD signature> <script> <control block>`.

To make the output spendable only with the DoubleDummy key, the key path can be disabled by using the
"nothing up my sleeve" point H (see BIP341, and `XOnlyPubKey::NUMS_H`) as the internal key.

A 2-of-2 between a DoubleDummy and a BIP340 key: `<DD pubkey> OP_CHECKDDSIG OP_VERIFY <x-only pubkey> OP_CHECKSIG`.

### Implementation notes

- `src/script/script.h`, `script.cpp`: add `OP_CHECKDDSIG = 0xdd` to `opcodetype`, and its name to `GetOpName()`.
- `src/script/interpreter.h`: add the `SCRIPT_VERIFY_CHECKDDSIG` flag;
add a virtual `CheckDDSignature()` to `BaseSignatureChecker` (returning false by default), and forward it in `DeferringSignatureChecker`.
- `src/script/interpreter.cpp`:
  - in `ExecuteWitnessScript()`, don't treat `0xdd` as `OP_SUCCESSx` when the flag is set;
  - in `EvalScript()`, implement the opcode (only reachable in tapscript, if the flag is set);
  - implement `GenericTransactionSignatureChecker::CheckDDSignature()`: hash type handling and
`SignatureHashSchnorr()`, as in `CheckSchnorrSignature()`, then `doubledummy::DDPubKey::Verify()`.
- `src/script/script_error.h`, `.cpp`: new errors for wrong public key size, wrong signature size, invalid hash type, and failed verification.
- `src/consensus/params.h`, `src/deploymentinfo.cpp`, `src/kernel/chainparams.cpp`, `src/chainparamsbase.cpp`:
the `checkddsig` buried deployment and its activation heights.
- `src/validation.h`, `src/validation.cpp`, `src/policy/policy.h`: add the flag to the consensus (and mandatory) flags,
and enable it for blocks and for the mempool based on the deployment.
- `src/policy/policy.cpp`: the stack item size limit for tapscripts using `OP_CHECKDDSIG`.
- Not done (optional): signature cache support (`CachingTransactionSignatureChecker`), script parsing support in `core_io.cpp`
(which currently only parses opcodes up to `OP_NOP10`), and listing the deployment in the `getdeploymentinfo` RPC
(the active `CHECKDDSIG` script flag is already shown there).

### Testing

- Unit tests (`src/test/checkddsig_tests.cpp`): valid and invalid signatures, empty signature, wrong sizes, hash types,
validation weight, behavior without the flag (`OP_SUCCESSx`), and in non-tapscript contexts (fails).
- Functional test on regtest (`test/functional/feature_checkddsig.py`): create P2TR outputs with an `OP_CHECKDDSIG` leaf,
and spend them before and after activation, through the mempool and directly in blocks; also the policy rule above.
Until Lesson 4, the transactions are constructed and signed in the test framework,
using a Python implementation of DoubleDummy (`test/functional/test_framework/doubledummy.py`).
- `feature_taproot.py` no longer treats `0xdd` as `OP_SUCCESSx` on regtest, as `OP_CHECKDDSIG` is active there.


## Lesson 3: New output type

TODO


## Lesson 4: Wallet support

TODO


