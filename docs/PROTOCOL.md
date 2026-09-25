# Protocol

## Primitives

* **Field.** BN254 `Fr`. Every consensus-visible field element is encoded as 32
  little-endian bytes and rejected unless it is the canonical representative, so
  one in-circuit value has exactly one byte string.
* **Hash.** Poseidon, rate 3, capacity 1, alpha 5, 8 full and 56 partial rounds,
  with the round constants and MDS matrix produced by the arkworks Grain LFSR.
  Every hash absorbs a domain tag first (`Note`, `TreeNode`, `EmptyLeaf`,
  `Nullifier`, `Owner`, …), so a digest made for one purpose cannot be replayed
  as another.
* **Note.** `commitment = H(Note, owner, asset, value, salt)`; `value` is a
  `u64`, `salt` is fresh per note.
* **Owner.** `owner = H(Owner, ivk)`. Proving knowledge of `ivk` is what
  authorizes a spend, so the viewing key is also the spending key. Splitting
  them is future work.
* **Nullifier.** `nullifier = H(Nullifier, ivk, leaf_index)`. Binding the
  position means two identical notes still produce distinct tags, a note has
  exactly one tag, and only its owner can compute it in advance.
* **Note tree.** Fixed depth 20 (about a million notes), Poseidon two-to-one
  nodes, precomputed empty-subtree roots. The ledger appends; the circuit
  recomputes the same path.
* **Anchors.** The last 128 roots are accepted, so wallets that built a proof
  against a slightly older state are not forced to retry on every block.

## Spend relation

Public inputs, in this order: `anchor`, `nullifier`, `output[0]`, `output[1]`,
`asset`, `fee`, `public_value`, `binding`.

Private witness: `ivk`, the input note's value and salt, its leaf index as bits,
its Merkle path, and both outputs' owner, value, and salt.

Constraints:

1. `leaf = H(Note, H(Owner, ivk), asset, input_value, input_salt)`.
2. Folding the path with the index bits reproduces `anchor`.
3. `H(Nullifier, ivk, leaf_index) == nullifier`, where `leaf_index` is
   recomposed from the same bits that steered the path — a note cannot be proven
   at one position and nullified as if it were at another.
4. Both output commitments are well formed and carry the input's `asset`.
5. `input_value`, both output values, `fee`, and `public_value` are each
   constrained to 64 bits.
6. `input_value == output[0] + output[1] + fee + public_value`.
7. `binding` is squared into the system. A Groth16 public input that appears in
   no constraint is not bound to the proof at all; squaring is the cheap way to
   make it bind.

`binding` is a hash of everything else in the transaction that a relayer could
otherwise rewrite: the asset, the fee, the public value, both note ciphertexts,
and the withdrawal intent including its sealed destination.

## Mint relation

Public: `commitment`, `asset`, `value`, `binding`. Private: `owner`, `salt`.
It proves the commitment opens to exactly the deposited asset and amount, so a
confirmed deposit cannot be turned into a larger shielded note. `value` is
range-constrained and `binding` covers the deposit reference and the ciphertext.

## Ledger rules

* A deposit ID may be minted once. The ID is derived from chain, contract,
  transaction, and log index.
* A nullifier may appear once.
* An anchor must be in the recent window.
* `public_value > 0` if and only if a withdrawal intent is present, and the
  sealed destination must be non-empty.
* Shielded supply per asset increases on mint and decreases by
  `fee + public_value` on spend; the fee moves to a per-asset fee pot. The
  supply check is redundant with the circuit's conservation constraint and is
  kept as a backstop.
* The state root covers the note tree root and size, the nullifier set, minted
  deposits, supplies, fees, and the bridge's state.

## Bridge

**Deposits.** Observers sign
`H("deposit-attestation", id, chain, contract, transaction, event_index, asset,
amount, confirmations)`. A mint is authorized when a threshold of distinct
members signed, the payment went to the configured contract, the amount is above
the configured minimum, and the confirmations meet the chain's requirement.

**Withdrawals.** `pending → authorized → settled`. Authorization is a threshold
signature over the withdrawal's fields *and* the external transaction that will
pay it, so an authorization cannot be reused for a different payout. Settlement
is a second threshold signature over the same pair.

**Circuit breakers.** A per-asset cap on value leaving the pool per epoch, and a
pause switch that a threshold of signers can flip. The guard carries a nonce
that increments on every use, so a pause message cannot be replayed later. Both
are checked before the ledger burns anything.

## Blocks and consensus

A header carries the chain ID, height, parent hash, timestamp, proposer index,
transaction root, and the state root *after* executing the block. The proposer
for a height is `height mod validators`. Validators execute the proposal on a
copy of their state, and precommit only if the state root matches. A block
commits when precommits carrying more than two thirds of the voting power exist,
and those precommits are stored with the block as its certificate.

Safety: one proposer per height, one precommit per validator per height, and a
two-thirds quorum mean two conflicting blocks cannot both commit unless a third
or more of the power is Byzantine. Liveness: there is no round change, so an
offline proposer stalls its height. That is the next consensus milestone.

Blocks are the only durable state. A restarting node replays them, re-verifying
every certificate and every proof rather than trusting a snapshot.

## RPC

`POST /` with `{"method": ..., "params": ...}`; `GET /` returns status.

| Method | Purpose |
|---|---|
| `status` | Height, head, anchor, note and nullifier counts, mempool, pause state, verifier fingerprint. |
| `genesis` | Chain parameters, signer set, chain policies. |
| `submit_tx` | Submit a ledger or bridge transaction. |
| `notes` | Note records from an index, for wallet scanning. |
| `note_path` | Merkle path and current anchor for a leaf. |
| `anchor` | Current root and note count. |
| `is_spent` | Whether a nullifier has been used. |
| `supply` | Shielded supply and collected fees per asset. |
| `withdrawals`, `withdrawal_payload`, `guard_payload` | Bridge state and the exact bytes signers must sign. |
| `block` | A committed block by height. |
| `verifier_key` | The verifying keys and their fingerprint. |

## Build order from here

1. **Trusted setup or a transparent proof system.** Today's parameters come from
   a fixed seed; the trapdoor is public. Either run a ceremony or move to Halo2
   or Plonky3.
2. **Light clients.** Replace observer attestation with in-consensus
   verification of source-chain finality, per chain.
3. **Threshold custody.** Distributed key generation and threshold signing for
   the external side of payouts, plus threshold decryption of destinations so no
   single signer learns them.
4. **Consensus rounds.** Tendermint-style rounds with locking, so a failed
   proposer does not stall a height.
5. **Wallet hardening.** Separate viewing and spending keys, multi-note spends,
   encrypted wallet storage, and note-scanning that does not require fetching
   every ciphertext.
6. **Transport privacy.** Noise-encrypted peer links and Dandelion++-style
   relaying, so submitting a transaction does not reveal who submitted it.
7. **Audit.** Circuits, parameters, protocol, and implementation.

## Oracle-priced conversion

Price conversion must never be an instantaneous mint/redemption against one
relayer-provided value. `private-bridge-bridge::OracleBook` now implements the
consensus-safe guard that a conversion transaction will use:

1. Each independent configured source signs its *own* canonical price payload.
2. Validators only accept a report with enough distinct valid sources and use
   their median, not a mean.
3. Settlement waits the configured number of blocks and consumes a bounded
   TWAP window, limiting a one-block manipulation.
4. A large median jump automatically halts that asset; fresh conversion quotes
   and settlement cannot proceed while halted.
5. A conversion must also enforce `max_quote_microusd`, reserve accounting, and
   the existing epoch outflow cap before it burns a note or releases liquidity.

The current chain bridges the same asset in/out, so it does not yet have a
conversion transaction to wire to this guard. That is intentional: conversion
will be added only with explicit reserve and liability accounting, never as an
unbounded `asset → USD` mint operation.
