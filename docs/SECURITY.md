# Security

This software has not been audited. It is a development network: the proving
parameters have a publicly derivable trapdoor and every devnet key is derived
from the chain ID. Do not attach assets, custody keys, or public endpoints to it.

The point of this document is to separate what the code actually enforces from
what it merely assumes, because the second list is where a deployment would be
attacked.

## Enforced by the code

* **A note cannot be spent twice.** The nullifier is derived from the owner's
  key and the note's position, and the ledger rejects a repeated nullifier.
* **A spend cannot create value.** The circuit constrains every amount to 64
  bits and requires `input = output₀ + output₁ + fee + public_value`. The range
  checks are what stop the equation being satisfied by wrapping the field.
* **A spend cannot change an asset.** Both outputs are constrained to the
  input's asset identifier.
* **A deposit mints exactly what was deposited.** The mint proof binds the
  commitment to the attested asset and amount.
* **An external payment mints once.** The deposit ID is derived from chain,
  contract, transaction, and log index.
* **A relayer cannot rewrite a transaction in flight.** The fee, the public
  value, both ciphertexts, and the sealed withdrawal destination are hashed into
  a `binding` public input that the proof commits to.
* **A validator cannot lie about execution.** Blocks carry the post-execution
  state root; every other validator recomputes it, and a mismatch is rejected.
* **A minority cannot commit a block.** Certificates require more than two
  thirds of voting power, from distinct validators, over that exact block.
* **A single bridge signer cannot act alone.** Deposits, payouts, settlements,
  and the pause switch all require a threshold of distinct signatures over a
  canonical payload.
* **A withdrawal cannot exceed the configured outflow.** Per-asset, per-epoch
  caps and the pause switch are checked before the note is burned, so a refused
  withdrawal never destroys value.

## Assumed, and therefore the risk

* **The proving parameters.** `ProvingSystem::devnet()` derives both circuits'
  keys from a fixed seed. Anyone can re-derive the toxic waste and forge proofs
  for arbitrary amounts. This alone makes the network unusable for value, and it
  cannot be fixed by configuration: it needs a ceremony or a transparent proof
  system.
* **The observers.** Deposits are minted because a threshold of observers signed
  a statement about another chain. Nothing verifies that chain. A colluding
  threshold mints assets that do not exist.
* **The payout side.** Nothing here signs an Ethereum or Bitcoin transaction.
  "Settled" means the signer set said so.
* **The Poseidon parameters.** They are standard arkworks Grain-LFSR
  parameters, generated deterministically, not parameters selected and reviewed
  for this protocol.
* **The circuit.** It has tests, including tests that try to create value and to
  spend other people's notes, but tests are not a proof of soundness and no
  independent reviewer has looked at it.
* **Wallet storage.** The seed is written to `wallet.json` in the clear.
* **The transport.** Peer links are plain TCP. IP addresses and message timing
  are visible, and submitting a transaction identifies the submitter to its
  peers. On-chain privacy does not survive a network observer.
* **Consensus liveness.** One proposer per height and no round change: a height
  stalls if its proposer is offline. Safety is unaffected.
* **The RPC.** Unauthenticated and unmetered. It only serves public data, but it
  will happily accept transactions from anyone who can reach it.

## Privacy boundaries

What an observer of the chain learns from a spend: that some note was spent, its
asset, the fee, and any amount that left the pool. What they do not learn: the
value transferred, who sent it, who received it, or which earlier note funded it.

What they learn from a withdrawal: that value left the pool and for which chain.
The destination is sealed to the signer set — which does mean the signers learn
it. Threshold decryption, so that no individual signer sees a destination, is
not implemented.

Two limitations worth naming. Both outputs of every spend are always present,
which keeps transaction shape uniform, but amounts of `0` are still notes and a
wallet that always sends everything to one recipient produces a recognisable
pattern of zero-value change. And a spend uses exactly one input note, so a
wallet that has to pay more than its largest note simply cannot, rather than
combining notes — that is a usability limit today and, once multi-input spends
exist, will become a privacy consideration too.

## Reporting

There is no security contact and no bounty, because there is nothing to protect
yet. If you find a flaw in the protocol as described in
[docs/PROTOCOL.md](PROTOCOL.md), it is worth writing down before any of this
gets closer to holding value.
