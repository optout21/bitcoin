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

3. **A new output type**, with a corresponding address format. (Note: this step is optional; existing P2TR outputs can be used to commit to scripts containing the new opcode.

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

A new output type, P2MRDD ("Pay to Merkle Root, DoubleDummy exercise"), commits to a tree of tapscript leaves,
like the script path of P2TR, but without a key path.

### Motivation

`OP_CHECKDDSIG` can already be used in P2TR outputs (see Lesson 2), but a P2TR output always contains
an elliptic curve point, the output key Q, which can always be spent through the key path with a BIP340 signature.
Even if the internal key is the "nothing up my sleeve" point H (so that today nobody knows the private key of Q),
an attacker with a quantum computer could compute the private key of Q, and spend the output through the key path,
bypassing the scripts. So for a PQ signature scheme, an output type with no key path is needed.

(Note: P2MRDD is not specific to DoubleDummy; any tapscript leaf can be used, including ones with only `OP_CHECKSIG`.
The DD in the name is to avoid confusion with other possible P2MR definitions. Similar output types have been proposed
for Bitcoin, e.g. in later revisions of BIP360.)

### Design choices

1. **A new witness version: v13.** The rules of witness v1 with 32-byte programs (P2TR) are fixed by BIP341,
so a new output type needs a new witness version (or program length). Version 13 is chosen so that addresses start
with `bc1d` (`d` is 13 in the bech32 alphabet), for DoubleDummy; this also leaves the next versions free for real proposals.
Witness v13 programs are currently unencumbered
(anyone can spend them), so giving them a meaning is a soft fork.
2. **The program is the Merkle root** of the script tree (32 bytes), not a public key.
3. **Same script tree as P2TR.** Leaves, leaf versions, and the Merkle tree are computed exactly as in BIP341
(`TapLeaf` and `TapBranch` tagged hashes), and leaves with version `0xc0` are executed as tapscript (BIP342).
So tapscript, including `OP_CHECKDDSIG`, and its signature message, are reused unchanged.
Signatures are not reusable between a P2TR and a P2MRDD output with the same script tree,
as the signature message commits to the spent output's scriptPubKey.
4. **No key path.** A spend always reveals a leaf script.
5. **Same activation** as `OP_CHECKDDSIG`: the `checkddsig` deployment (see Lesson 2), with a new script verification flag.

### Specification

A P2MRDD output is a native (not P2SH-wrapped) witness v13 output with a 32-byte program:
`OP_13 <32-byte Merkle root>`.

When the `SCRIPT_VERIFY_P2MRDD` flag is set, a P2MRDD output is spent as follows:

1. If the witness stack has at least 2 elements and the first byte of the last element is `0x50`,
the last element is the annex. It is removed from the stack, and committed to in the signature message, as in BIP341.
2. The witness stack (without the annex) must have at least 2 elements, otherwise validation fails.
(There is no key path, so there is no 1-element spend.)
3. The last element is the control block, the one before it is the leaf script; the rest is the initial stack for the script.
4. The control block must be `1 + 32 * m` bytes, with `0 <= m <= 128`, otherwise validation fails.
5. The first byte of the control block is the leaf version. Its lowest bit must be 0, otherwise validation fails
(it has no meaning here; in P2TR it is the parity of the output key).
6. The leaf hash is `hash_TapLeaf(leaf_version || compact_size(script) || script)`, and the Merkle root is computed
from it and the `m` 32-byte path elements of the control block, as in BIP341.
If the result is not equal to the program, validation fails.
7. If the leaf version is `0xc0`, the script is executed as tapscript (BIP342), with the remaining stack elements
as the initial stack, and with the same validation weight budget (the size of the witness + 50).
The signature message for the signature opcodes is the BIP341 message with the BIP342 extension (with this leaf hash).
8. If the leaf version is not `0xc0`, validation succeeds (reserved for future leaf versions, as in BIP341).

If the `SCRIPT_VERIFY_P2MRDD` flag is not set, witness v13 programs remain unencumbered, as before.
Witness v13 programs with other lengths, and P2SH-wrapped witness v13 programs, remain unencumbered also with the flag.

### Enabling the output type

The new script verification flag `SCRIPT_VERIFY_P2MRDD` is enabled by the same `checkddsig` deployment as
`SCRIPT_VERIFY_CHECKDDSIG` (see Lesson 2), for blocks and for the mempool.
Before activation, spending P2MRDD outputs is non-standard due to `SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM`.
(Creating outputs to witness v13 programs is already standard, so they can be funded before activation, but
until activation they are anyone-can-spend by consensus. On a custom signet the deployment is active from block 1.)

### Policy

- P2MRDD outputs are standard (as a new output type, instead of an unknown witness program).
- Spending: the same rules as for the script path of P2TR apply: an annex is non-standard, unknown leaf versions are
non-standard (`SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION`), and the tapscript stack item size limit applies
(80 bytes, or 129 bytes for scripts using `OP_CHECKDDSIG`, see Lesson 2).

### Address format

P2MRDD addresses are the bech32m (BIP350) encoding of witness v13 programs, so they start with
`bc1d` (mainnet), `tb1d` (testnet and signet), and `bcrt1d` (regtest), and have the same length as P2TR addresses.
For example: `tb1d2ydj0dym0k7pf6dkg38sh95xlfx7whhq7thv30pxfq3vdjy7702q04vjj8`.
No new encoding is needed: such addresses can already be parsed (as an unknown witness program),
and BIP350-compliant wallets can already send to them.

### Example

An output spendable only with a DoubleDummy key: a tree with a single leaf `<64-byte DD pubkey> OP_CHECKDDSIG`.
The Merkle root is the leaf hash, and the control block is the single byte `0xc0`.

Spending witness: `<128/129-byte DD signature> <script> <0xc0>`.

A tree with more leaves, e.g. a DoubleDummy key, or after a timelock a different DoubleDummy key:

```
leaf 1: <DD pubkey A> OP_CHECKDDSIG
leaf 2: <timeout> OP_CHECKSEQUENCEVERIFY OP_DROP <DD pubkey B> OP_CHECKDDSIG
```

Here the control block is `0xc0` followed by the hash of the other leaf.

### Bitcoin Core types

| | P2TR | P2MRDD |
|---|---|---|
| Witness version / program | v1, 32-byte output key | v13, 32-byte Merkle root |
| Key path | yes (BIP340) | no |
| Control block | leaf version + internal key + path (33 + 32m bytes) | leaf version + path (1 + 32m bytes) |
| Leaf scripts | tapscript | tapscript |
| `TxoutType` | `WITNESS_V1_TAPROOT` | `WITNESS_V13_P2MRDD` (`witness_v13_p2mrdd` in RPCs) |
| `CTxDestination` | `WitnessV1Taproot` | `WitnessV13P2MRDD` |
| Address | `bc1p...` | `bc1d...` |

The wallet `OutputType` (`p2mrdd`) and the output descriptor (`mrdd(...)`) are part of Lesson 4.

### Implementation notes

- `src/script/interpreter.h`, `.cpp`:
  - add the `SCRIPT_VERIFY_P2MRDD` flag;
  - in `VerifyWitnessProgram()`, add the witness v13 branch: annex handling, control block checks, Merkle root check,
and execution with `ExecuteWitnessScript()` and `SigVersion::TAPSCRIPT`, sharing code with the P2TR script path where possible;
  - a variant of `ComputeTaprootMerkleRoot()` for control blocks without the internal key;
  - in `PrecomputedTransactionData::Init()`, detect P2MRDD spends (currently only 34-byte `OP_1` outputs are
detected as Taproot), so that the BIP341 signature message data is precomputed.
- `src/script/script_error.h`, `.cpp`: new errors, e.g. for the wrong control block size or leaf version byte
(a Merkle root mismatch can reuse `SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH`).
- `src/script/script.h`: `WITNESS_VERSION_P2MRDD` (13).
- `src/script/solver.h`, `.cpp`: the `WITNESS_V13_P2MRDD` output type.
- `src/addresstype.h`, `.cpp`: the `WitnessV13P2MRDD` destination, and the conversions to and from scripts.
- `src/key_io.cpp`: encode and decode P2MRDD addresses (bech32m, witness v13, 32-byte program).
- `src/script/script.h`, `.cpp`: a helper to recognize P2MRDD scripts (similar to `IsPayToTaproot()`).
- `src/policy/policy.cpp`: standardness of P2MRDD outputs and spends.
- `src/validation.h`, `src/validation.cpp`, `src/policy/policy.h`: the new flag, enabled by the `checkddsig` deployment.
- `src/script/sign.cpp`, `src/rpc/rawtransaction.cpp`, `src/wallet/scriptpubkeyman.cpp`: handle the new output type
in the switches over output types (signing P2MRDD spends is not supported yet, see Lesson 4).
- RPCs: `decodescript` and `validateaddress` report P2MRDD outputs and addresses through the above
(`WitnessV13P2MRDD` is a `WitnessUnknown` with a defined meaning, like `PayToAnchor`, so generic code handles it).

### Testing

- Unit tests (`src/test/p2mrdd_tests.cpp`): valid spends with one and with more leaves; wrong control block sizes and
leaf version byte; Merkle root mismatch; 1-element witness (no key path); annex; unknown leaf version; behavior without
the flag (unencumbered); P2SH-wrapped and other-size witness v13 programs, and witness v2 programs; output script, solver, and
address encoding and decoding (including the example address above, on mainnet).
- Functional test on regtest (`test/functional/feature_p2mrdd.py`): RPCs for P2MRDD scripts and addresses;
fund P2MRDD outputs, and spend them with `OP_CHECKDDSIG` leaves (including a timelocked one),
before activation (non-standard, but valid in blocks) and after activation (through the mempool and in blocks);
policy rules (no key path, annex).
As in Lesson 2, the spending transactions are built in the test framework,
with a Python helper for P2MRDD script trees (`p2mrdd_construct()` in `test_framework/script.py`).
- Existing tests that used 32-byte witness v13 programs as undefined witness programs were adjusted, as these are
P2MRDD outputs now (`feature_taproot.py`, `p2p_segwit.py`, `transaction_tests.cpp`, `script_standard_tests.cpp`),
and `rpc_blockchain.py` expects the `P2MRDD` script flag.

### Manual test: sending to a P2MRDD address on a custom signet

These steps send coins from a regular ("old") wallet address to a new P2MRDD address, on a custom signet
with two nodes, using wallet RPCs. Spending from the P2MRDD address with the wallet needs Lesson 4.

1. **Build** `bitcoind` and `bitcoin-cli` (with wallet support), e.g. in `build/bin`.

2. **Configure two nodes.** The challenge `51` (`OP_TRUE`) makes a custom signet on which blocks don't need
to be signed, so they can be mined with `generatetoaddress`. On custom signets, `OP_CHECKDDSIG` and P2MRDD are
active from block 1. Node A listens, node B connects to it (note that `connect` also disables listening).

   ```
   DIR=/tmp/dd-signet
   mkdir -p $DIR/nodeA $DIR/nodeB

   cat > $DIR/nodeA/bitcoin.conf <<'EOF'
   signet=1
   [signet]
   signetchallenge=51
   bind=127.0.0.1:39001
   rpcport=39101
   rpcuser=dd
   rpcpassword=dd
   fallbackfee=0.0001
   EOF

   cat > $DIR/nodeB/bitcoin.conf <<'EOF'
   signet=1
   [signet]
   signetchallenge=51
   connect=127.0.0.1:39001
   rpcport=39102
   rpcuser=dd
   rpcpassword=dd
   EOF
   ```

3. **Start the nodes**, and check that they are connected (both should show 1 connection):

   ```
   build/bin/bitcoind -datadir=$DIR/nodeA -daemon
   build/bin/bitcoind -datadir=$DIR/nodeB -daemon
   A="build/bin/bitcoin-cli -datadir=$DIR/nodeA"
   B="build/bin/bitcoin-cli -datadir=$DIR/nodeB"
   $A -rpcwait getconnectioncount
   $B -rpcwait getconnectioncount
   ```

   The new rules are active from block 1, so with only the genesis block, `$B getdeploymentinfo` lists just
   `P2SH`, `TAPROOT`, and `WITNESS` in `script_flags`; check them again after step 5.

4. **Create a wallet and an "old" address** on node A (the default address type, `bech32`):

   ```
   $A createwallet alice
   OLD=$($A -rpcwallet=alice getnewaddress)
   ```

5. **Fund the old address** by mining 101 blocks to it (coinbase outputs can be spent after 100 confirmations).
Signet keeps proof of work at its minimum difficulty, which needs a few million hashes per block, so the
maximum number of tries (the third argument) has to be raised from its default of 1 million.
This takes several minutes (about 2-4 seconds per block).

   ```
   $A generatetoaddress 101 $OLD 1000000000
   $A -rpcwallet=alice getbalance    # 50.00000000
   $B getblockcount                  # 101
   ```

   Now the new rules are active: `$B getdeploymentinfo` lists `CHECKDDSIG` and `P2MRDD` in `script_flags`
   (besides the other active flags).

6. **Generate a new P2MRDD address.** The wallet can't create DoubleDummy keys or P2MRDD addresses yet (Lesson 4),
so use the Python test framework, which can. Run this from `test/functional`; it creates a DoubleDummy key,
a script tree with the single leaf `<DD pubkey> OP_CHECKDDSIG`, and its signet address (keep the output, e.g. to
spend the coins later):

   ```
   cd test/functional
   python3 -I - <<'EOF'
   import sys
   sys.path.insert(0, ".")
   from test_framework.doubledummy import generate_dd_privkey, compute_dd_pubkey
   from test_framework.script import CScript, OP_CHECKDDSIG, p2mrdd_construct
   from test_framework.segwit_addr import encode_segwit_address

   privkey = generate_dd_privkey()
   leaf = CScript([compute_dd_pubkey(privkey), OP_CHECKDDSIG])
   p2mrdd = p2mrdd_construct([("dd", leaf)])
   print("privkey:     ", privkey.hex())
   print("leaf script: ", leaf.hex())
   print("merkle root: ", p2mrdd.merkle_root.hex())
   print("scriptPubKey:", p2mrdd.scriptPubKey.hex())
   print("address:     ", encode_segwit_address("tb", 13, p2mrdd.merkle_root))
   EOF
   cd -
   NEW=tb1d...    # the address printed above
   ```

   Check the address with the node:

   ```
   $B validateaddress $NEW    # "isvalid": true, "witness_version": 13
   ```

7. **Send from the old address to the new one**, with the wallet:

   ```
   TXID=$($A -rpcwallet=alice sendtoaddress $NEW 1.0)
   ```

   The transaction is relayed to node B; its output to the new address has the type `witness_v13_p2mrdd`:

   ```
   $B getrawmempool                 # contains $TXID
   $B getrawtransaction $TXID 1     # vout: "type": "witness_v13_p2mrdd", "address": "tb1d..."
   ```

8. **Mine a block**, and find the new output in the UTXO set of node B:

   ```
   $A generatetoaddress 1 $OLD 1000000000
   $B getrawmempool                                     # []
   $B scantxoutset start "[\"addr($NEW)\"]"             # "total_amount": 1.00000000
   ```

9. **Clean up:**

   ```
   $A stop
   $B stop
   rm -rf $DIR
   ```

(These steps were verified with two local nodes: the transaction was relayed from node A to node B, and
mined in block 102.)


## Lesson 4: Wallet support

The goal is that the wallet can handle P2MRDD outputs end-to-end with its usual RPCs: generate P2MRDD addresses
(`getnewaddress "" p2mrdd`), detect incoming payments and show them in the balance, and spend them
(e.g. with `sendtoaddress`), without external tools.

The wallet treats DoubleDummy keys as opaque: it only uses the interface of the scheme (Lesson 1): generating a
random key, getting its public key, and signing. It doesn't rely on how DoubleDummy works internally (e.g. that it
consists of secp256k1 keys), as this wouldn't be possible with a real PQ scheme either.

### Scope

In scope:

- Stand-alone (non-HD) DoubleDummy keys, generated randomly, and stored in the wallet (also encrypted).
- Output descriptors for P2MRDD outputs with DoubleDummy keys.
- A new address type, `p2mrdd`.
- Signing P2MRDD spends, and estimating their size (for coin selection and fees).
- The RPCs that sign transactions: `sendtoaddress`, `sendmany`, `signrawtransactionwithwallet`, `bumpfee`, and also
those using PSBTs (`send`, `walletprocesspsbt`, ...), when the signing wallet has the descriptor and keys (see below).

Out of scope (possible extensions):

- HD (deterministic) derivation of DoubleDummy keys. BIP32 is specific to secp256k1 keys, and is not used.
- PSBT fields for P2MRDD inputs (DoubleDummy keys and signatures, P2MRDD leaves). PSBT signing works if the signing
wallet has the descriptor and keys of the input (it produces the final witness directly), but P2MRDD data can't be
passed between parties in a PSBT; e.g. a signer that doesn't have the descriptor can't sign.
- Other leaf types in P2MRDD trees (e.g. BIP340 keys, timelocks, miniscript).
- A key pool of pre-generated keys, external signers, and legacy (non-descriptor) wallets.

### Keys

- A DoubleDummy private key is generated randomly (`doubledummy::DDKey::MakeNewKey()`), and is used and stored as an
opaque 64-byte value; the public key is an opaque 64-byte value.
- There is no derivation: every new address has a new, independent key. As with wallets before HD wallets,
**a backup only contains the keys that existed when it was made**, so the wallet has to be backed up again after
new P2MRDD addresses are created (including change addresses).
- Encodings, in descriptors and RPCs:
  - public key: 128 hex characters;
  - private key: Base58Check of the version byte `0xdd` followed by the 64 bytes
  (like WIF, but with its own version byte, and the same on all networks).

### Descriptors

Two new descriptor functions:

- `ddpk(DDKEY)`: a leaf script with a DoubleDummy key, `<DD pubkey> OP_CHECKDDSIG`. Only allowed as a leaf of `mrdd()`.
`DDKEY` is a DoubleDummy public key (hex) or private key (Base58Check), as above.
There are no derivation paths, ranges (`*`), or key origin info.
- `mrdd(TREE)`: a P2MRDD output (Lesson 3), with a script tree written as in `tr()`:
either a single leaf, or `{TREE,TREE}` for a branch. Unlike `tr()`, there is no internal key.

Examples:

```
mrdd(ddpk(<128 hex chars>))                      # single leaf, public key (watch-only)
mrdd(ddpk(<Base58Check private key>))            # single leaf, private key
mrdd({ddpk(<key A>),ddpk(<key B>)})              # two leaves
```

`mrdd()` descriptors are not ranged. They expand to the P2MRDD scriptPubKey `OP_13 <Merkle root>`, and provide the
spend data (leaf scripts and control blocks) and the DoubleDummy private keys (if known) to the signing provider.
They are "solvable" (the wallet can produce a witness, given the private keys), and have a maximum satisfaction size.
When converted to a string without private keys, private keys are replaced by public keys.

Descriptor inference (`InferDescriptor()`, used e.g. by `getaddressinfo` and `decodescript`): a P2MRDD scriptPubKey
is inferred as `mrdd()` if the signing provider knows its spend data and all leaves are `ddpk()` scripts,
otherwise as `addr()` (or `raw()`).

### Wallet storage

Descriptor wallets store each descriptor with its private keys stored separately. DoubleDummy private keys are stored
in new database records, analogous to the existing ones for secp256k1 keys:

- `walletdescriptorddkey`: descriptor ID and DoubleDummy public key -> private key (and a checksum);
- `walletdescriptorddckey`: the same, encrypted with the wallet's master key (when the wallet is encrypted),
in the same way as other private keys.

`DescriptorScriptPubKeyMan` keeps the DoubleDummy keys (plain or encrypted) besides its secp256k1 keys, and handles
them in encryption, unlocking, locking, and in the signing provider it creates.

### Address type and address generation

- A new output type `OutputType::P2MRDD`, named `p2mrdd`, usable in `getnewaddress`, `getrawchangeaddress`,
`-addresstype`, and `-changetype`. The default address type is unchanged.
- The type is only available when the `checkddsig` deployment (Lessons 2 and 3) is enabled on the chain
(regtest, custom signets); elsewhere, using it gives an error (also at startup for `-addresstype` and `-changetype`).
- P2MRDD addresses can be created in any descriptor wallet with private keys, also in one without HD keys
(e.g. a blank wallet), but not in wallets with private keys disabled.
- As the descriptors are not ranged, there are no active P2MRDD descriptors. Instead, each `getnewaddress` or
`getrawchangeaddress` with the `p2mrdd` type:
  1. generates a new random DoubleDummy key;
  2. adds a new descriptor `mrdd(ddpk(KEY))` to the wallet (as with `importdescriptors`, without rescan);
  3. returns its address. (`getnewaddress` also adds the address to the address book, with the label, as usual.)
- An encrypted wallet must be unlocked to create a P2MRDD address, as the new key has to be encrypted.
- Change: the wallet considers an output change if it belongs to the wallet but its address is not in the address
book. P2MRDD change addresses are not added to the address book, so this works without changes.
- Incoming payments are detected from the scriptPubKeys of the wallet's descriptors, as for other types.
- As every P2MRDD address is a separate descriptor, the wallet gets one more descriptor per address. This is fine for
the exercise; a real implementation might store many keys in a single descriptor or key store.

### Importing and exporting

- `importdescriptors` accepts `mrdd()` descriptors, with private keys (for spending) or public keys (watch-only),
e.g. to import a key generated elsewhere, or into another wallet. They are not ranged, so `range` and `next_index`
are not used.
- `listdescriptors` lists the `mrdd()` descriptors of the wallet; with `private=true`, with the private keys.
This, or a backup of the wallet file, is how the keys are backed up.

### Signing

In `src/script/sign.cpp` and `src/script/signingprovider.h`, `.cpp`:

1. **Spend data and keys.** Signing providers can look up P2MRDD spend data by Merkle root (the leaf scripts with
their control blocks; like `TaprootSpendData`, without the internal key), and DoubleDummy private keys by public key.
`FlatSigningProvider` stores both, filled by `mrdd()` descriptors, and merges them.
2. **Signature creation.** A new `BaseSignatureCreator::CreateDDSig()`, for a DoubleDummy public key and a leaf hash:
   - `MutableTransactionSignatureCreator`: looks up the private key, computes the signature message as for
   `OP_CHECKDDSIG` (BIP341/342, `SigVersion::TAPSCRIPT`, with the leaf hash), signs with `DDKey::Sign()` with
   all-zero auxiliary data (as the wallet does for BIP340 signatures), and appends the hash type unless it is
   `SIGHASH_DEFAULT`;
   - `DummySignatureCreator` (for size estimation): returns a dummy signature of the same size
   (128 bytes, or 129 with a hash type).
3. **Producing the witness.** For `TxoutType::WITNESS_V13_P2MRDD`, `ProduceSignature()` takes the spend data for the
Merkle root, and tries the leaves (smallest witness first). A leaf can be signed if it matches the template
`<64-byte DD pubkey> OP_CHECKDDSIG`, and the signature can be created. The witness is `<sig> <script> <control block>`.
4. **Signature data.** `SignatureData` stores created DoubleDummy signatures (by public key and leaf hash), so that
signatures from several signing providers can be combined.

After signing, the input is verified with the standard script verification flags, which include
`SCRIPT_VERIFY_CHECKDDSIG` and `SCRIPT_VERIFY_P2MRDD`.

### Size estimation

Coin selection and fee calculation need the maximum size of an input's witness. For an `mrdd()` descriptor it is the
maximum over its leaves of:

```
1                                     # number of witness elements
+ 1 + 129                             # signature (with hash type)
+ compact_size(len(script)) + 66      # leaf script: push of the 64-byte key (1 + 64), OP_CHECKDDSIG (1)
+ 1 + 1 + 32 * depth                  # control block
```

e.g. 1 + 130 + 67 + 2 = 200 bytes (weight units) for a single leaf (depth 0).

### RPCs

No new RPCs are needed:

- `getnewaddress`, `getrawchangeaddress`: with the `p2mrdd` type, return new `bc1d...`/`tb1d...`/`bcrt1d...` addresses.
- `getaddressinfo`: `ismine`, `solvable`, and `desc` (`mrdd(...)`) for the wallet's P2MRDD addresses.
- `listdescriptors`, `importdescriptors`, `getdescriptorinfo`, `deriveaddresses`: `mrdd()` descriptors.
- `sendtoaddress`, `sendmany`, `signrawtransactionwithwallet`, `bumpfee`: spend P2MRDD outputs.
- `send`, `walletprocesspsbt`, and other RPCs using PSBTs: sign P2MRDD inputs if the wallet has their descriptors and
keys. As for taproot inputs, the default hash type is `SIGHASH_DEFAULT`.
- Not supported, with an error: `createwalletdescriptor p2mrdd` (P2MRDD addresses don't come from HD keys), and
`createmultisig` with the `p2mrdd` type. `importdescriptors` with `active` gives "Active descriptors must be ranged".

### Implementation notes

- `src/doubledummy/`: encoding and decoding of private keys (Base58Check).
- `src/script/descriptor.cpp`: the `ddpk()` and `mrdd()` descriptors (parsing, expansion with spend data and keys,
string conversion with and without private keys, maximum satisfaction size, inference), reusing the `tr()` tree
parsing. DoubleDummy keys don't use `PubkeyProvider` (which is for secp256k1 keys): `ddpk()` stores the public key,
and the private key is passed through the signing provider (`ExpandPrivate()`).
- `src/script/signingprovider.h`, `.cpp`: P2MRDD spend data and DoubleDummy keys in signing providers (including
`MultiSigningProvider`, used by the wallet for size estimation). The script tree is built with `TaprootBuilder`
(with a placeholder internal key, which is then removed from the control blocks), and inferred with
`InferTaprootTree()`. Note that the order of the leaves within a branch can't be inferred (branch hashes are
computed from sorted children), so an inferred descriptor can differ in the order of leaves, but is equivalent.
- `src/script/sign.h`, `.cpp`: `CreateDDSig()`, P2MRDD signing in `ProduceSignature()`, DoubleDummy signatures in
`SignatureData`.
- `src/outputtype.h`, `.cpp`: `OutputType::P2MRDD`.
- `src/wallet/walletdb.h`, `.cpp`: the new database records.
- `src/wallet/scriptpubkeyman.h`, `.cpp`: DoubleDummy keys in `DescriptorScriptPubKeyMan` (storage, encryption,
signing provider).
- `src/wallet/wallet.cpp`, `src/wallet/rpc/`: creating P2MRDD addresses (new key and descriptor), and accepting the
`p2mrdd` type only where the deployment is enabled.
- `src/wallet/imports.cpp`: DoubleDummy private keys in the private key checks of `importdescriptors`.
- `src/wallet/spend.cpp`, `src/wallet/walletutil.cpp`, `src/rpc/output_script.cpp`, `src/wallet/rpc/wallet.cpp`:
handling the new output type (coin grouping, and errors where it is not supported).
- `src/psbt.cpp`: `SIGHASH_DEFAULT` as default hash type for P2MRDD inputs, as for taproot inputs.

### Testing

- Unit tests (`src/test/p2mrdd_descriptor_tests.cpp`): private key encoding; `ddpk()` and `mrdd()` descriptors
(parsing, errors, expansion to the expected scripts and addresses, string conversion with and without private keys,
inference); signing a P2MRDD spend with a `FlatSigningProvider` from a descriptor, and verifying it; dummy signature
size and maximum satisfaction size against real witnesses.
- Functional test on regtest (`wallet_p2mrdd.py`): `getnewaddress` and `getrawchangeaddress` with the `p2mrdd` type;
receive coins, and check the balance and `getaddressinfo`; spend with `sendtoaddress` and `sendmany`, also with
P2MRDD change (`fundrawtransaction` with `change_type`, and `-changetype`; recognized as change);
`signrawtransactionwithwallet`; `bumpfee`; `-addresstype`; encrypted wallets (locked and unlocked, and encrypting a
wallet that has P2MRDD keys); the keys survive a wallet reload; `listdescriptors` and `importdescriptors` into
another wallet (with private keys to spend, and watch-only); descriptor RPCs; PSBT signing (`walletprocesspsbt`,
`send`), and a signer without the descriptor; unsupported RPCs.
Storing and loading DoubleDummy keys in the wallet database (also encrypted) is tested through reloading wallets.
- Manual test on a custom signet: see below.

### Manual end-to-end test on a custom signet

These steps extend the manual test of Lesson 3 ("Manual test: sending to a P2MRDD address on a custom signet"):
instead of generating the P2MRDD address with the Python test framework, node B's wallet creates it, receives coins
on it, and spends them back to node A's wallet, also with P2MRDD change.

1. **Set up and fund node A as in Lesson 3, steps 1-5**, with one change in step 2: also add `fallbackfee=0.0001` to the
`[signet]` section of node B's `bitcoin.conf`, as node B's wallet sends transactions too (a fresh signet has no fee
estimates; without it, sending fails with "Fee estimation failed. Fallbackfee is disabled").
The variables `$DIR`, `$A`, `$B`, and `$OLD` are as in Lesson 3.

2. **Create a wallet and a P2MRDD address on node B** (this replaces Lesson 3, step 6):

   ```
   $B createwallet bob
   NEW=$($B -rpcwallet=bob getnewaddress "from alice" p2mrdd)    # tb1d...
   $B -rpcwallet=bob getaddressinfo $NEW
   ```

   The address belongs to the wallet (`"ismine": true`, `"solvable": true`), and its descriptor is a new
   `mrdd(ddpk(...))` descriptor with a new stand-alone key (`"desc"`), with `"witness_version": 13`.

3. **Send to the new address from node A, and mine a block**, as in Lesson 3, steps 7-8.
Node B's wallet shows the coins (unconfirmed before the block, then confirmed):

   ```
   $B -rpcwallet=bob getbalance      # 1.00000000
   $B -rpcwallet=bob listunspent     # "address": "tb1d...", "spendable": true, "desc": "mrdd(ddpk(...))"
   ```

4. **Spend from the P2MRDD address back to node A's wallet:**

   ```
   BACK=$($A -rpcwallet=alice getnewaddress "from bob")
   TXID=$($B -rpcwallet=bob sendtoaddress $BACK 0.4)
   $B -rpcwallet=bob -named gettransaction txid=$TXID verbose=true
   ```

   If sending fails with "Fee estimation failed. Fallbackfee is disabled", node B is missing the `fallbackfee`
   setting (see step 1). Add it, and restart node B (bob's wallet and coins are kept):

   ```
   $B stop
   echo "fallbackfee=0.0001" >> $DIR/nodeB/bitcoin.conf    # appended to the [signet] section
   build/bin/bitcoind -datadir=$DIR/nodeB -daemon
   $B -rpcwait getconnectioncount    # 1
   $B loadwallet bob
   ```

   In `"decoded"`, the input's `"txinwitness"` has 3 elements: the DoubleDummy signature (128 bytes), the leaf script
   `<DD pubkey> OP_CHECKDDSIG` (66 bytes), and the control block (1 byte, `c0`). The change goes to a regular
   (`bech32`) change address of bob's wallet.

   The transaction is relayed to node A within a few seconds; wait until it is in node A's mempool
   before mining, otherwise it only gets into a later block:

   ```
   $A getrawmempool                                 # contains $TXID
   $A generatetoaddress 1 $OLD 1000000000
   $A -rpcwallet=alice getreceivedbyaddress $BACK   # 0.40000000
   ```

5. **Send with P2MRDD change**, using the `change_type` option of `send`:

   ```
   RES=$($B -rpcwallet=bob -named send outputs="{\"$BACK\": 0.1}" change_type=p2mrdd)
   echo "$RES"                      # "txid": "...", "complete": true
   TXID=$(echo "$RES" | python3 -c 'import json, sys; print(json.load(sys.stdin)["txid"])')
   $B -rpcwallet=bob -named gettransaction txid=$TXID verbose=true     # the change output is "witness_v13_p2mrdd"
   ```

   The change output is the one with the type `witness_v13_p2mrdd` (the other one goes to `$BACK`); check it with the
   wallet:

   ```
   CHANGE=$($B -rpcwallet=bob -named gettransaction txid=$TXID verbose=true | python3 -c 'import json, sys; print([o["scriptPubKey"]["address"] for o in json.load(sys.stdin)["decoded"]["vout"] if o["scriptPubKey"]["type"] == "witness_v13_p2mrdd"][0])')
   $B -rpcwallet=bob getaddressinfo $CHANGE    # "ismine": true, "ischange": true
   ```

   The change address also gets a new key and descriptor. (It is created before the transaction is built, so a failed
   `send` with `change_type=p2mrdd` still leaves a new, unused P2MRDD descriptor in the wallet.)
   Wait for the transaction in node A's mempool, and mine a block, as above:

   ```
   $A getrawmempool                                 # contains $TXID
   $A generatetoaddress 1 $OLD 1000000000
   ```

6. **Spend the P2MRDD change** (by now the only coin of bob's wallet):

   ```
   TXID=$($B -rpcwallet=bob sendtoaddress $BACK 0.3)
   $B -rpcwallet=bob -named gettransaction txid=$TXID verbose=true     # again a P2MRDD input, with 3 witness elements
   ```

   Wait for the transaction in node A's mempool, and mine a block. Then node A's wallet has received
   0.4 + 0.1 + 0.3 = 0.8 on `$BACK`:

   ```
   $A getrawmempool                                 # contains $TXID
   $A generatetoaddress 1 $OLD 1000000000
   $A -rpcwallet=alice getreceivedbyaddress $BACK   # 0.80000000
   ```

7. **Back up the keys.** As the keys are not derived from a seed, every new P2MRDD address (including change) needs a
new backup. `listdescriptors` with private keys shows one non-active `mrdd()` descriptor per P2MRDD address, with the
private key in Base58Check:

   ```
   $B -rpcwallet=bob listdescriptors true    # "desc": "mrdd(ddpk(<private key>))#...", "active": false
   ```

8. **Clean up** as in Lesson 3, step 9.

(These steps were verified with two local nodes: the coins went from node A's wallet to the P2MRDD address of node B's
wallet, and back, also through P2MRDD change.)


