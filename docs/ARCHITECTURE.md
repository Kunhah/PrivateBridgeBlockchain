# Architecture

```
                      ┌──────────────┐
 external chain ─────▶│  observers   │── threshold signatures ──┐
   (deposit)          └──────────────┘                          │
                                                                ▼
 wallet ── mint proof ─────────────────────────────────▶ ┌─────────────┐
 wallet ── spend proof ────────────────────────────────▶ │   ledger    │
                                                         │ note tree   │
                                                         │ nullifiers  │
                                                         │ supply/fees │
                                                         └──────┬──────┘
                                                                │ withdrawal record
                                                                ▼
                                                         ┌─────────────┐
 signer set ── authorize / settle / pause ─────────────▶ │   bridge    │
                                                         └─────────────┘
```

Everything above runs inside deterministic block execution. Blocks commit only
with a quorum certificate, and only if executing them reproduces the state root
the proposer claimed.

## Layers

**`private-bridge-crypto`** owns the primitives that must not diverge: one
Poseidon configuration, one note commitment, one nullifier derivation, one
fixed-depth (20) incremental note tree, and one canonical 32-byte field
encoding that rejects non-canonical representatives.

**`private-bridge-zk`** mirrors those primitives as circuit gadgets and proves
two relations over BN254 with Groth16. The gadget tests assert equality with the
native implementations; that equality is the only reason a wallet's proof and a
validator's check agree.

**`private-bridge-core`** holds the state machine: the note tree, the anchor
window, the nullifier set, per-asset shielded supply, and the fee pot. It takes
proof verification and deposit authorization as injected traits, so it stays
deterministic and cannot silently run against a stub verifier.

**`private-bridge-bridge`** decides who may mint and who may be paid: threshold
Ed25519 signatures over canonical payloads, per-chain confirmation depths, the
withdrawal state machine, an outflow cap per asset per epoch, and a pause
switch.

**`private-bridge-cryptonote`** is wallet-side privacy: shielded addresses, the
sealed box (Ristretto ECDH plus ChaCha20-Poly1305) used for note ciphertexts and
withdrawal destinations, and CryptoNote-style stealth addresses kept for the
planned alternative spend path.

**`private-bridge-node`** turns all of it into a chain: blocks, round-robin
proposers, precommit votes, quorum certificates, an append-only block store that
is replayed on startup, TCP gossip, and a JSON-over-HTTP RPC.

**`private-bridge-wallet`** is the only component that knows a note's value or
owner. It scans ciphertexts, selects notes, builds witnesses, and proves.

## Transaction lifecycle

1. **Deposit.** Observers watch an external chain and sign a canonical statement
   of what they saw once it has enough confirmations. A wallet turns that into a
   `Mint` transaction: the attestation, a note commitment, a ciphertext for the
   recipient, and a proof that the commitment opens to exactly the deposited
   asset and amount.
2. **Execution.** The ledger checks the deposit has not been minted before,
   asks the bridge whether the attestation is valid, verifies the mint proof,
   increases the asset's shielded supply, and appends the commitment.
3. **Spend.** A wallet picks one of its notes, fetches its Merkle path, and
   proves membership under a recent anchor, ownership, the nullifier, two
   well-formed output notes, and conservation. Only the asset, the fee, and any
   amount leaving the pool are public.
4. **Bridge-out.** A spend with a non-zero public value must carry a withdrawal
   intent whose destination is sealed to the signer set. The bridge's circuit
   breakers are checked *before* the note is burned. A withdrawal record is
   emitted for the signers.
5. **Payout.** The signer set authorizes a specific external transaction, then
   reports settlement. Both are threshold-signed and both are consensus state.

## What the chain can see

| Public | Private |
|---|---|
| Note commitments and their positions | Note values |
| Nullifiers (only when a note is spent) | Note owners |
| Asset identifiers | Which output belongs to whom |
| Fees and amounts deliberately bridged out | Withdrawal destinations |
| Per-asset shielded supply | The link between a deposit and a later withdrawal |

The supply figure is an aggregate: it says how much of an asset the pool holds,
not who holds it.

## Deliberate boundaries

* The ledger never learns a value it does not have to. The redundant supply
  check exists so that a circuit bug cannot pay out more than was deposited.
* Bridge trust is concentrated in one place — the signer set — rather than
  spread through the codebase, so replacing it with light clients is a
  contained change.
* Consensus is intentionally minimal (one proposer per height, no round change).
  Safety is argued; liveness under proposer failure is not yet provided.
