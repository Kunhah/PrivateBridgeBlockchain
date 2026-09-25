# How It All Works

A complete walkthrough of the Private Bridge Blockchain: what it does, why each
piece exists, what happens step by step when you use it, and what is still
missing. No prior knowledge of zero-knowledge proofs is assumed.

It is long on purpose. Read section 1 and 2 to understand the ideas, sections
4–6 to follow the actual flows, and the rest as reference.

---

## Table of contents

1. [The problem](#1-the-problem)
2. [Five ideas that make private money work](#2-five-ideas-that-make-private-money-work)
3. [Map of the system](#3-map-of-the-system)
4. [The life of a deposit](#4-the-life-of-a-deposit)
5. [The life of a private payment](#5-the-life-of-a-private-payment)
6. [The life of a withdrawal](#6-the-life-of-a-withdrawal)
7. [How blocks get made](#7-how-blocks-get-made)
8. [The bridge, honestly](#8-the-bridge-honestly)
9. [Paying the user's wallet](#9-paying-the-users-wallet)
10. [What leaks, and when](#10-what-leaks-and-when)
11. [Cryptography corner](#11-cryptography-corner)
12. [Running it yourself](#12-running-it-yourself)
13. [What the tests prove](#13-what-the-tests-prove)
14. [What is still missing](#14-what-is-still-missing)
15. [Glossary](#15-glossary)

---

## 1. The problem

### Public blockchains remember everything

When you send USDC on Ethereum, the world learns four things forever: your
address, their address, the amount, and the time. Anyone can then walk backwards
through your entire financial history. This is not a bug — it is how the ledger
proves nothing was invented from nothing. Every full node re-adds the sums.

For most software that is fine. For money it is strange: it is as if every card
payment you ever made were printed in a public newspaper, indexed by your name.

### Bridges make it worse

A bridge moves value between chains. The usual design locks your ETH in a
contract on Ethereum and mints "wrapped ETH" on the other chain. Two problems:

1. **The honeypot.** That contract accumulates everyone's ETH. Ronin lost
   $624M, Wormhole $326M, Nomad $190M — all lock-and-mint bridges, all drained
   through the same class of bug: something authorized a release that shouldn't
   have been authorized.
2. **The trail.** Bridging is a *linking* event. You had ETH here, now you have
   wETH there, at the same moment, in the same amount. Anyone watching both
   chains joins the two identities with a spreadsheet.

### What this project is

A blockchain where:

- balances are held as **encrypted notes**, not as public account balances;
- moving value is authorized by a **zero-knowledge proof** instead of a
  signature that names you;
- assets enter from other chains (**bridge in**) and leave to them
  (**bridge out**), and the two events cannot be linked to each other.

The last point is the interesting one. Someone watching Bitcoin sees 10 BTC go
into a vault. Someone watching Arbitrum sees 10 ETH come out. Nothing on either
chain, and nothing on this chain, says those were the same person.

### What it is not

It is a **development network**. The proving parameters were generated from a
fixed seed, which means anyone can regenerate the secret behind them and forge
proofs. The bridge believes a group of signers rather than verifying another
chain. Nothing has been audited. It runs, it enforces what this document says it
enforces, and it must not hold real value. Section 14 lists every gap.

---

## 2. Five ideas that make private money work

If you understand these five ideas, everything else in this document is
mechanics.

### Idea 1: Notes instead of accounts

Ethereum uses **accounts**: a table that says `0xAlice → 500`. You cannot hide
that table. If the balance is secret, no one can check that Alice's transfer of
600 is invalid.

This chain uses **notes** (the same idea as Bitcoin's UTXOs, and as Zcash's
shielded notes). A note is a sealed envelope containing four things:

```
Note {
    owner:  who can spend it
    asset:  which asset it is (ETH, BTC, …)
    value:  how much
    salt:   32 bytes of randomness
}
```

Your balance is not a number stored anywhere. Your balance is *the set of notes
you can open*. Spending is destroying one note and creating new ones.

The salt matters more than it looks. Without it, two notes for "1 ETH owned by
Alice" would be byte-identical, and identical things are linkable. With a fresh
random salt each time, every note is unique even when its contents are not.

### Idea 2: Commitments — sealing an envelope you can still reason about

The chain never sees a note. It sees the note's **commitment**: a hash.

```
commitment = Poseidon(owner, asset, value, salt)
```

A commitment has two properties, and they sound contradictory until you see them
work together:

- **Hiding.** The commitment reveals nothing about what's inside. Because the
  salt is random, an attacker who guesses "Alice, ETH, 1.0" cannot confirm the
  guess — they'd need the salt too.
- **Binding.** The person who made it cannot later claim it contained something
  else. There is no second set of inputs that produces the same hash.

So the chain stores a list of sealed envelopes. It knows how many exist. It does
not know what any of them are worth, or whose they are.

### Idea 3: The tree and the anchor

Storing commitments in a list works, but proving "my note is in this list of two
million" would mean handing over the whole list. Instead they go into a **Merkle
tree**.

```
                    ROOT  ← one 32-byte number summarizing everything
                   /    \
                 H1      H2
                /  \    /  \
              C1   C2  C3   C4   ← note commitments (the leaves)
```

Each parent is the hash of its two children. To prove `C3` is in the tree, you
provide `C4` and `H1` — the **path** — and the verifier recomputes the root. If
it matches, `C3` was in there. Two hashes instead of four million.

This tree is **20 levels deep**, so it holds 2²⁰ = 1,048,576 notes, and any proof
of membership is exactly 20 hashes long regardless of how full it is.

A root is called an **anchor**. Every time a note is added the root changes, so
the chain remembers the **last 128 anchors**. Without that window, your proof
would go stale the instant anyone else's transaction landed — you'd be racing
every other user forever.

### Idea 4: Nullifiers — spending without pointing at what you spent

Here is the hard part. To spend a note you must prove it hasn't already been
spent. But if you *point* at the note you're spending, you've deanonymized
yourself.

The trick is a **nullifier**: a tag derived from the note that

- only the owner can compute (it uses their secret key),
- is unique to that one note,
- and reveals nothing about which note it came from.

```
nullifier = Poseidon(ivk, leaf_index)
```

where `ivk` is your secret viewing/spending key and `leaf_index` is the note's
position in the tree.

When you spend, you publish the nullifier. The chain keeps a set of every
nullifier ever seen. If yours is already there, your transaction is rejected —
that's the double-spend check. If it isn't, it's added.

An observer sees a random-looking 32-byte value appear. They cannot tell which
of the million notes it corresponds to. The owner, and only the owner, could have
computed it.

Why include the position rather than just the note's contents? Because two notes
could legitimately be identical in content (same owner, asset, value — different
salt handles that, but position is what makes the derivation cheap and total).
Binding to position guarantees: one note, one nullifier, always the same one, and
never colliding with another note's.

### Idea 5: Zero-knowledge proofs — the referee that sees nothing

We now have hidden notes, a tree, and untraceable spend tags. The missing piece:
how does the network check that a transaction is *valid* when it can't see any of
the numbers?

A **zero-knowledge proof** is a small piece of data (here: 128 bytes) that proves
a mathematical statement is true, without revealing anything beyond the statement.

The statement this chain proves for a spend, in English:

> I know a note that is in the tree under anchor *A*.
> I know its owner key, so it is mine.
> Its nullifier is *N*.
> Its value splits exactly into two new notes, plus fee *F*, plus the amount *P*
> that I am taking out of the pool.
> And I am not lying about any of it.

The words in italics are **public** — the network sees them. Everything else —
which note, whose, how much it held, who the new notes belong to — stays in the
prover's head. The proof is checked in about a millisecond, and it is
*impossible* to produce a valid proof for a false statement.

That last claim deserves a caveat, and it's the reason this is a devnet: it holds
only if nobody knows a secret number generated when the system's parameters were
created. Ours were generated from a public seed. See section 14.

### Putting it together: Alice's first payment

Concrete numbers, exactly as they behaved in a real run of this software.

Alice deposits **1,000,000** units of ETH. The chain gains one commitment. Its
shielded supply of ETH is 1,000,000. Nobody can tell who owns it.

Alice pays Bob **250,000** with a **100** fee. Her wallet:

1. finds her note (value 1,000,000, at leaf index 0),
2. asks the node for that leaf's Merkle path,
3. builds two new notes: 250,000 for Bob, 749,900 back to herself,
4. proves `1,000,000 = 250,000 + 749,900 + 100 + 0`,
5. publishes: the anchor, one nullifier, two commitments, the fee (100), the
   public value (0), and the proof.

The chain now shows: three commitments, one nullifier, 100 in collected fees,
shielded supply 999,900. What it does not show: that Alice paid Bob, that the
payment was 250,000, or which of the three commitments is Bob's.

Bob's wallet finds his note by trying to decrypt every new note's attached
ciphertext. One of them opens. That's how he learns he was paid — nobody told
the chain, and the chain told nobody.

---

## 3. Map of the system

Seven Rust crates, about 8,400 lines. Each has one job, and the dependency
direction is deliberate: the parts that must never disagree sit at the bottom.

```mermaid
graph TD
    crypto["private-bridge-crypto<br/>Poseidon · notes · nullifiers · the tree"]
    core["private-bridge-core<br/>transactions · ledger rules"]
    zk["private-bridge-zk<br/>spend + mint circuits · Groth16"]
    cn["private-bridge-cryptonote<br/>addresses · note encryption"]
    bridge["private-bridge-bridge<br/>deposit attestation · withdrawals"]
    node["private-bridge-node<br/>blocks · consensus · storage · RPC"]
    wallet["private-bridge-wallet<br/>scanning · proving · CLI"]

    core --> crypto
    zk --> crypto
    zk --> core
    cn --> crypto
    bridge --> core
    node --> core
    node --> zk
    node --> bridge
    wallet --> node
    wallet --> cn
    wallet --> zk
```

| Crate | Responsible for | Key files |
|---|---|---|
| `private-bridge-crypto` | The primitives that must be identical everywhere: one hash, one note format, one tree, one byte encoding. | `poseidon.rs`, `note.rs`, `tree.rs`, `field.rs` |
| `private-bridge-core` | What a transaction is and what it does to the state. No networking, no crypto backend. | `transaction.rs`, `ledger.rs` |
| `private-bridge-zk` | The two circuits and the Groth16 prover/verifier. | `circuit.rs`, `gadgets.rs`, `lib.rs` |
| `private-bridge-cryptonote` | Shielded addresses, note encryption, sealed messages. | `wallet_keys.rs`, `sealed.rs`, `stealth.rs` |
| `private-bridge-bridge` | Who may mint, who may be paid, and the circuit breakers. | `deposits.rs`, `signers.rs`, `withdrawals.rs` |
| `private-bridge-node` | Turning all of it into a chain: blocks, voting, storage, gossip, RPC. | `consensus.rs`, `node.rs`, `state.rs`, `rpc.rs` |
| `private-bridge-wallet` | The only component that knows a note's value or owner. | `wallet.rs`, `bin/pbb-wallet.rs` |

### The one rule that holds it together

**The ledger and the circuit must compute identical hashes.**

If the ledger's Merkle tree used SHA-256 and the circuit used Poseidon, every
proof would be about a tree that doesn't exist. Nothing would work, or worse,
something would half-work. So both call the *same* code in
`private-bridge-crypto`, and `gadgets.rs` has tests that assert the in-circuit
version produces the same field element as the native version:

```rust
assert_eq!(in_circuit.value().unwrap(), native);
```

That single assertion is the seam that everything else rests on.

### Two binaries

- **`pbb-node`** — runs a validator or a full node. Sub-commands: `init`, `run`,
  `keys`.
- **`pbb-wallet`** — creates wallets, scans, sends, bridges, and (on the devnet)
  acts as the bridge signer tooling. Sub-commands: `new`, `address`, `scan`,
  `balance`, `deposit`, `send`, `withdraw`, `withdrawals`, `authorize`,
  `settle`, `pause`, `resume`, `status`.

---

## 4. The life of a deposit

Bringing value in from another chain. This is the direction with the weakest
trust story today; section 8 is honest about it. Here is the mechanism as built.

### Step 0 — What exists on the other chain

**Today: nothing.** There is no Solidity in this repository and the chain does
not connect to any Ethereum node. The deposit is described to us by observers.

**Designed:** a vault contract that holds the locked assets and emits an event
for each deposit.

### Step 1 — Observers see the payment and sign a statement

A deposit is described by exactly this structure
(`private-bridge-bridge/src/deposits.rs`):

```rust
ExternalDeposit {
    chain:         Ethereum,
    contract:      "0xvault…",     // where the payment went
    transaction:   "0xabc…",       // the tx hash on Ethereum
    event_index:   3,              // which log inside that tx
    asset:         ETH,
    amount:        1_000_000,
    confirmations: 64,             // how deep it is buried
}
```

Each observer signs a canonical byte encoding of all of it with Ed25519. The
amount is inside the signed bytes, which is why a signature for a 10-token
deposit cannot be replayed as a 10,000-token one.

### Step 2 — The deposit gets a unique identity

```
deposit_id = SHA256("private-bridge/deposit-id/v1" ‖ chain ‖ contract ‖ tx ‖ log_index)
```

Nothing else can produce that ID. This is what makes "one payment, one mint"
enforceable: the ledger keeps a set of consumed deposit IDs and rejects repeats.

### Step 3 — The user builds a mint transaction

The user's wallet creates a note for the recipient, encrypts it to them, and
builds:

```
MintTx {
    deposit:       { id, chain, asset, amount }
    authorization: the attestation + signatures
    commitment:    the new note's commitment
    ciphertext:    the note, encrypted to the recipient
    proof:         a Groth16 proof
}
```

### Step 4 — Why a mint needs a proof at all

This surprises people. The deposit amount is public, so what is there to prove?

The commitment is opaque. Without a proof, a user could deposit 1 ETH and submit
a commitment to a note worth 1,000 ETH — the chain has no way to look inside.
The **mint circuit** closes that hole. It proves:

> I know an `owner` and a `salt` such that
> `commitment = Poseidon(owner, asset, value, salt)`,
> where `asset` and `value` are the ones the deposit says.

Public inputs: `commitment`, `asset`, `value`, `binding`.
Private: `owner`, `salt`.

So the note is opaque, and provably worth exactly what was deposited.

### Step 5 — What the chain checks, in order

From `Ledger::apply_mint`:

1. Amount is non-zero.
2. This deposit ID has never been minted. → `DuplicateDeposit`
3. The commitment is a canonical field element. → `NonCanonicalField`
4. The bridge authority accepts the attestation → `UnauthorizedDeposit`, which
   means all of:
   - the attestation matches the deposit reference in the transaction,
   - the chain is configured for deposits,
   - the payment went to the *configured* contract, not an attacker's,
   - the amount is above the minimum,
   - confirmations ≥ the chain's requirement,
   - a threshold of *distinct* signers signed those exact bytes.
5. The mint proof verifies against `(commitment, asset, amount, binding)`.
   → `InvalidProof`
6. Shielded supply of that asset increases by the amount.
7. The commitment is appended to the tree; a new anchor is recorded.

Any failure leaves the state completely untouched — there is a test for that.

### Step 6 — What is public afterwards

The mint transaction names the Ethereum transaction it consumes *and* the new
commitment. **The link between the depositor and their first note is public.**

This is not a flaw, it is how shielding works — the same as a `t→z` transfer in
Zcash. Value enters transparently; privacy begins once it is inside the pool and
starts moving. Unlinkability is between a *deposit* and a later *withdrawal*, not
at the moment of entry.

### The confirmation-depth rule, and why it makes bridging slow

If the chain minted after 1 confirmation and Ethereum then reorganized, the
deposit would vanish while the minted note lived on — permanently unbacked. So a
deposit must be buried under N blocks first (64 for Ethereum is a common choice,
6 for Bitcoin). It makes bridging feel slow. The alternative is a bridge that can
be made insolvent by a reorg.

### A hole worth knowing about

Nothing currently ties a confirmed deposit to the person who made it. The mint
transaction chooses its own commitment, so **once attestations are public,
whoever submits a mint for a given deposit ID first gets the note.** The
depositor can be front-run.

It doesn't show up on the devnet because the wallet manufactures its own
attestations, so no one else sees them first. The fix belongs in the vault
contract: the depositor supplies a `claimCommitment` (a hash of a secret they
hold), and the mint circuit gains one constraint proving knowledge of the
preimage. Cheap now, painful later.

---

## 5. The life of a private payment

This is the core operation, and the one place where every idea from section 2
shows up at once.

### Step 1 — Finding your own money

Your wallet has no list of what you own. It has to *discover* it.

Every note added to the chain carries a **ciphertext**: the note's contents,
encrypted to the recipient. The wallet downloads new notes and tries to decrypt
each one:

```
for each new note on chain:
    try to open its ciphertext with my key
    if it opens → check the decrypted note actually hashes
                  to the commitment on chain
    if it matches → it's mine, remember it
```

The second check matters. A sender could encrypt a plaintext that doesn't match
the note they actually created — you'd think you were paid, and later fail to
spend it. So the wallet only trusts a plaintext that reproduces the on-chain
commitment (`WalletKeys::try_open_note`).

The encryption is a **sealed box**: the sender generates a throwaway key, does
Diffie-Hellman with your public key to derive a shared secret, and encrypts with
ChaCha20-Poly1305. Only your key opens it. Trying to open someone else's simply
fails the authentication tag — which is exactly how a wallet knows the note isn't
its own, and it costs one cheap operation per note.

The cost of this design: scanning is O(all notes). Every wallet downloads every
ciphertext. That is the price of not telling a server which notes are yours.

### Step 2 — Choosing a note

You want to send 250,000 with a fee of 100. The wallet looks for a single
unspent note of the right asset worth at least 250,100 and picks the largest.

**A spend consumes exactly one note.** If you hold three notes of 100,000 each
and want to send 250,000, the wallet cannot do it and says so:

```
error: no single note holds 250100; the wallet has 100000 available
       (a spend uses one note)
```

That is a real limitation of the current circuit, not a wallet bug. Fixing it
means a 2-in/2-out circuit, which roughly doubles the constraint count.

### Step 3 — Getting the Merkle path

The wallet asks the node: *what is the path from leaf 0 to the current root?*

```
→ note_path { index: 0 }
← { anchor: "ad10…", leaf_index: 0, depth: 20,
    siblings: [ {sibling: "…", is_right: false}, … ] }   // 20 entries
```

Then it checks the path itself before spending any time proving:

```rust
if root_from_path(input.commitment(), &path) != anchor {
    return Err("the wallet's note does not match the chain's tree; run `scan`");
}
```

### Step 4 — Building the two outputs

```
input note:      1,000,000
├── output 0:      250,000   → Bob      (encrypted to Bob's address)
├── output 1:      749,900   → yourself (encrypted to your own address)
├── fee:               100   → the chain's fee pot
└── public value:        0   → nothing leaves the pool
```

Both outputs always exist, even when one is worth zero. A withdrawal, for
instance, sends nothing to a "recipient" — it still creates a zero-value note.
Uniform shape means a spend that kept change and one that didn't look identical.

### Step 5 — The binding: gluing the proof to the transaction

A proof commits to its public inputs and nothing else. But the transaction also
carries things the proof doesn't naturally cover — the fee, the ciphertexts, the
withdrawal destination. If those were loose, a relayer could rewrite them in
flight and the proof would still verify.

So all of it is hashed into one field element:

```
binding = H( asset ‖ fee ‖ public_value ‖ ciphertext₀ ‖ ciphertext₁ ‖ withdrawal )
```

and `binding` is a public input to the circuit. Change any byte and the proof
becomes invalid. Three tests cover this — rewriting the fee, rewriting the
destination, swapping a ciphertext.

### Step 6 — What the circuit actually enforces

Public inputs, in the exact order the verifier supplies them:

```
[ anchor, nullifier, output₀, output₁, asset, fee, public_value, binding ]
```

Private witness: `ivk`, the input note's value and salt, its leaf index as 20
bits, the 20 Merkle siblings, and both outputs' owner/value/salt.

The seven constraint groups, in plain English:

1. **Reconstruct the note.**
   `leaf = H(Note, H(Owner, ivk), asset, input_value, input_salt)`.
   Deriving the owner from `ivk` inside the circuit is what proves ownership —
   you cannot build this leaf without the secret.
2. **Prove it's in the tree.** Fold the 20 siblings using the index bits to
   choose left/right at each level; the result must equal `anchor`.
3. **Derive the nullifier.** `H(Nullifier, ivk, leaf_index)` must equal the
   published nullifier — where `leaf_index` is rebuilt from *the same bits* that
   steered the path. A note cannot be proven at one position and nullified as if
   it sat at another.
4. **Both outputs are well formed** and carry the *input's* asset. This is what
   stops a spend from turning ETH into BTC.
5. **Every amount is 64 bits.** Explained in section 11 — without this, the next
   constraint is trivially satisfiable by wrapping around the field.
6. **Conservation.**
   `input_value = output₀ + output₁ + fee + public_value`.
7. **The binding is bound.** It gets squared into the constraint system, for a
   subtle reason explained in section 11.

Roughly **11,456 constraints** in total. On a release build, generating the proof
takes about a second; verifying it takes about a millisecond.

### Step 7 — Submitting, and what the chain does

The node checks, in order:

1. `public_value` and `withdrawal` agree (both zero/absent, or both present).
2. The anchor is one of the last 128 roots. → `UnknownAnchor`
3. The nullifier has never been seen. → `DuplicateNullifier`
4. All the identifiers are canonical field elements.
5. The proof verifies against all eight public inputs. → `InvalidProof`
6. `fee + public_value` is subtracted from that asset's shielded supply — a
   deliberately redundant check, so that even a broken circuit cannot pay out
   more than was deposited. → `SupplyUnderflow`
7. The fee moves to the fee pot, the nullifier is recorded, both commitments are
   appended, a new anchor is stored.

### Step 8 — What a block explorer would show

```
tx  a0b6757942cf65…
    anchor        ad109cdca1a9e1…
    nullifier     ab80eff1fc9667…
    outputs       [ 41b9…, 7c02… ]
    asset         ETH
    fee           100
    public_value  0
    proof         128 bytes
```

That is the entire public record. No sender, no recipient, no amount. An
observer knows *someone* moved *some* ETH and paid 100.

---

## 6. The life of a withdrawal

Getting value back out. On this chain a withdrawal is just a spend with one field
set: `public_value > 0`. The interesting part is what happens on the other side.

### Step 1 — The burn

Bob wants 100,000 ETH units sent to `0xBobOnEthereum`, paying a fee of 50. His
wallet builds a spend where:

```
input note:      250,000
├── output 0:          0   → a zero-value note back to himself
├── output 1:    149,950   → his change
├── fee:              50
└── public value: 100,000  ← this leaves the shielded pool
```

Same circuit, same proof, one difference: `public_value` is not zero, so the
transaction must carry a **withdrawal intent** naming the destination chain and
the destination address. The intent is covered by the binding, so nobody can
redirect it in flight.

### Step 2 — Circuit breakers run *before* the burn

This ordering is deliberate and easy to get wrong. If the chain burned the note
first and *then* discovered the bridge refuses the withdrawal, the user's money
would be destroyed with nothing to show for it. So `ChainState::apply_ledger_tx`
checks first:

- Is the bridge paused? → refuse
- Is this asset withdrawable at all? → refuse
- Would this exceed the per-asset outflow cap for this epoch? → refuse

Only then does the ledger burn.

The **outflow cap** is a per-asset ceiling on how much may leave per epoch
(default: 1,000 blocks). It exists so that a bug — or a compromised signer set —
cannot drain everything in a single block. It is consensus state, so all
validators agree on how much has already left.

The **pause switch** is the emergency stop. A threshold of signers can flip it,
and every guard action carries a nonce that increments, so a pause message
captured today cannot be replayed next month to freeze the chain.

### Step 3 — The withdrawal record

Once the burn is applied, the chain emits:

```rust
WithdrawalRecord {
    tx:                  the spend's transaction id,
    nullifier:           the burned note's nullifier,
    chain:               Ethereum,
    asset:               ETH,
    amount:              100_000,
    encrypted_recipient: <sealed to the signer set>,
}
```

and stores it as `Pending`. This record is consensus state — every validator has
it, identically.

### Step 4 — Authorize, then settle

```mermaid
stateDiagram-v2
    [*] --> Pending: note burned
    Pending --> Authorized: threshold signs (record + external tx id)
    Authorized --> Settled: threshold signs (payout is final)
```

**Authorize** is a threshold signature over the withdrawal's fields *and* the
specific external transaction that will pay it. Binding those together means an
authorization cannot be reused for a different payout.

**Settle** is a second threshold signature reporting the payout is final.

Both are ordinary transactions on this chain, so the whole lifecycle is auditable
after the fact.

### Step 5 — And here is the honest part

**Nothing in this repository sends an Ethereum transaction.** "Settled" means the
signer set said so. The actual movement of tokens on the destination chain is the
piece that does not exist yet — section 9 is entirely about how to build it.

### What this looked like in a real run

```
$ pbb-wallet withdraw --asset ETH --amount 100000 --fee 50 --destination 0xdest
withdrawal requested: 100000 ETH to ethereum
  chain tx dfb060e9ddcad4c3…
  the destination is sealed to the signer set; the chain does not see it

$ pbb-wallet balance
ETH    149950
(2 unspent note(s))          ← the change note, and the zero-value one

$ curl -s -X POST localhost:8545 -d '{"method":"supply"}'
{ "asset": "42a2eb…", "shielded": "899850", "fees": "150" }
```

The arithmetic closes: 1,000,000 deposited − 100,000 withdrawn − 150 in fees
= 899,850 still shielded.

---

## 7. How blocks get made

The chain needs many machines to agree on one ordering. This is a small BFT
consensus — small enough to read in an afternoon, and deliberately honest about
what it does not do.

### The pieces

- **Validators**: a fixed set from genesis, each with an Ed25519 key and voting
  power.
- **Mempool**: pending transactions, rejecting anything whose *conflict key* (a
  nullifier, a deposit ID, a guard nonce) is already pending, so two conflicting
  transactions never race into one block.
- **Proposer**: for height *h*, it is validator `h mod n`. Pure rotation, no
  election.
- **Quorum**: strictly more than two thirds of voting power.

### One round, step by step

```mermaid
sequenceDiagram
    participant U as User
    participant P as Proposer for height h
    participant V as Other validators
    U->>P: submit transaction
    Note over P: validate against current state<br/>then hold in mempool
    Note over P: on tick: execute all pending txs<br/>compute the resulting state root
    P->>V: Proposal (header + txs + signature)
    Note over V: execute the same txs on a COPY<br/>does my state root match theirs?
    V->>V: precommit (signed vote for this block hash)
    Note over V: > 2/3 of power precommitted?
    V->>V: commit: apply for real, append to disk
```

1. **Submit.** The node validates the transaction against a *copy* of current
   state before accepting it. An invalid transaction never occupies a block slot.
2. **Propose.** When it's your height, execute up to 100 pending transactions in
   order, dropping any that no longer apply, and build a header:

   ```
   BlockHeader { chain_id, height, parent, timestamp_ms,
                 proposer, tx_root, state_root }
   ```

   `state_root` is the state **after** execution. Sign the header hash.
3. **Validate.** Every other validator replays the same transactions on a copy of
   their own state and compares the resulting root. A proposer cannot lie about
   what execution produced, because everyone recomputes it.
4. **Precommit.** Each validator signs `(chain_id, height, block hash)`. The
   chain ID is in there so a vote can never be replayed on another network.
5. **Commit.** Once precommits carrying more than two thirds of power exist, they
   are bundled into the block as its **certificate**, and the block is applied and
   appended to `blocks.jsonl`.

### Why it cannot fork

One proposer per height, and an honest validator precommits at most one block per
height. For two different blocks to both gather more than ⅔, some validators
would have to sign both — which requires more than ⅓ of the power to be
Byzantine. That is the standard BFT bound, and it is why the certificate is
enough on its own to prove a block is final.

### What it gives up

**There is no round change.** If the proposer for height 7 is offline, height 7
stalls until it returns. Safety is unaffected — nothing wrong gets committed —
but liveness depends on the current proposer. Real Tendermint solves this with
rounds and locking rules; that is the next consensus milestone and it is more
subtle than it looks (locking is what keeps rounds safe).

### Restarting

Blocks on disk are the only durable state. On startup the node replays every one
of them: re-verifying each certificate and re-verifying every proof inside every
transaction. It never trusts a snapshot it wrote earlier. A tampered block file
is caught rather than adopted — there is a test that restarts a node and checks
the state root matches.

### Peer-to-peer

Newline-delimited JSON over TCP. Each node dials its configured peers and
broadcasts proposals, votes, blocks, and transactions. A node that sees a block
for a height beyond the next one asks its peers to fill the gap.

The transport is deliberately dumb, and it is safe for it to be dumb: nothing it
delivers is trusted. Every block still has to carry a quorum certificate and
re-execute locally. What the transport does *not* provide is privacy — see
section 10.

---

## 8. The bridge, honestly

A bridge has to answer one question: **why should this chain believe something
happened on another chain?** There are three possible answers, and this codebase
currently gives the weakest one.

### The three levels

| Level | What convinces the chain | Trust | Status |
|---|---|---|---|
| 1. Attestation | *k* of *n* observers signed a statement | The observers | **Built** |
| 2. Proof-carrying | A Merkle-Patricia proof of the log against a block header's `receiptsRoot` | Whoever says which header is canonical | Not built |
| 3. Light client | The chain verifies the source chain's consensus itself | Cryptography and the source chain's own security | Not built |

### Level 1 — what is actually implemented

Everything in `ExternalDeposit` — including the confirmation count — is a *claim
inside a signed message*, not a fact anyone verified. `AttestedDeposits::check`
confirms the claim is internally consistent and that a threshold of distinct
signers signed those exact bytes.

So the real security statement is: **k-of-n observers can mint assets that never
existed.** What the code does enforce is worth stating too — no *single*
observer can act, an attestation for a small deposit cannot be replayed for a
large one, and one external transaction+log can only ever mint once.

On the devnet it is weaker still: the *wallet* generates the observer signatures
using keys derived from the chain ID (`devnet_signatures`), so one machine can
demonstrate the whole flow. That is a demo convenience and it is also precisely
why the devnet proves nothing about security.

### Level 2 — proof-carrying deposits

The mint transaction carries the transaction receipt plus a Merkle-Patricia proof
against the block header's `receiptsRoot`, and consensus verifies the path and
decodes the log itself. Nobody is trusted about *what the log said* any more —
only about *which header is canonical*. This is a contained piece of work: RLP
decoding plus MPT verification, running inside block execution.

### Level 3 — the light client

The chain tracks Ethereum's sync committee, verifying BLS12-381 signatures over
headers inside its own consensus. Then the header used in level 2 is verified
rather than trusted, and observers become relayers: they carry data and hold no
authority at all. This is the expensive piece — BLS verification in a runtime is
heavy, which is why projects like Helios verify sync-committee updates inside a
zero-knowledge proof and check the proof instead.

### The direction that cannot be fixed this way

Reading another chain is a *verification* problem, so it can become trustless.
Writing to another chain is a *custody* problem: something must produce a
signature that releases funds. That is section 9.

### Bitcoin is the exception, and it is permanent

Bitcoin cannot verify our certificates — it has no general computation. For BTC
the only option is threshold signing (Schnorr on a taproot output). This is why
the honest architecture is *contract-verified payouts on EVM chains, threshold
signing only where the chain can't verify anything*, and why BTC should be the
last asset supported, not the first.

### The uncomfortable consequence

The vault gets drained through the **deposit** side, not the withdrawal side. If
a threshold of observers attests to a deposit that never happened, the chain
mints a real note, and its owner withdraws it through a completely legitimate
path — every signature checks out, every proof verifies. That is why the light
client in the deposit direction matters more than anything on the payout path.

---

## 9. Paying the user's wallet

The burn already happened; the note is destroyed and the amount is public. What
convinces an EVM vault to release the tokens?

### Push versus pull

**Push** — the signer set holds an EVM key, builds a transfer, and sends it.
Needs threshold ECDSA with distributed key generation. A live quorum can steal
everything; a censoring quorum can freeze you out.

**Pull** — the vault verifies this chain's quorum certificate itself and pays
whoever the burn named. No custody key exists to steal. Anyone may submit the
proof, so nobody can censor a payout.

**Pull is the right answer for EVM chains,** and it fits this chain especially
well because BFT finality means a committed block *is* final. The certificate is
the entire finality proof — no challenge period, no fraud window.

### How a pull payout works

```mermaid
sequenceDiagram
    participant C as This chain
    participant R as User or relayer
    participant V as Vault contract (Ethereum)
    C->>C: burn → withdrawal record → included in a block
    Note over C: block commits with a certificate (> 2/3 signatures)
    R->>C: fetch header + certificate + Merkle branch
    R->>V: withdraw(header, sigs, branch, record)
    Note over V: 1. recover signers, sum power, require > 2/3
    Note over V: 2. verify branch against header.withdrawalsRoot
    Note over V: 3. require !paid[record.tx], then mark paid
    V->>R: transfer amount − fee to recipient, fee to submitter
```

The vault becomes a light client of *us* — the mirror image of section 8.

### What has to change in this repository

1. **Validator keys: Ed25519 → secp256k1.** The EVM has `ecrecover` at 3,000 gas
   and no Ed25519 precompile. About 67 signatures ≈ 200k gas: fine. Touches
   `consensus.rs`, `ValidatorInfo`, `devnet.rs`. **Do this before there is a
   network to migrate.**
2. **Add `withdrawals_root` to `BlockHeader`** — a Merkle root over the
   withdrawals finalized in that block. Without it the contract would have to
   re-execute the whole block; with it, one branch proves one payout.
3. **Hash the certificate payload with keccak256**, so verification is native
   EVM gas rather than a precompile call.
4. **Make the destination public** for contract-paid chains. Sealing it only made
   sense when signers built the transaction; a contract has to read it. Nothing
   is lost — the payout transaction is public anyway, and unlinkability comes
   from the pool, not from hiding the exit.
5. **The vault contract**, plus validator-set rotation: each new set signed by
   the old one, the standard light-client pattern.

```solidity
function withdraw(Header h, Sig[] sigs, bytes32[] branch, Record r) external {
    require(!paid[r.txId], "paid");
    verifyQuorum(h, sigs);                        // > 2/3 of current power
    verifyBranch(branch, h.withdrawalsRoot, hash(r));
    paid[r.txId] = true;
    IERC20(r.token).safeTransfer(r.recipient, r.amount - r.relayerFee);
    IERC20(r.token).safeTransfer(msg.sender, r.relayerFee);
}
```

### The gas problem, and the relayer fee

A first-time user withdrawing to a fresh address has no ETH to pay for the
submission. That's what `relayerFee` is for: the burn names a fee, the contract
pays it to whoever submits, and relaying becomes a competitive service rather
than a permission. The user never needs gas on the destination chain.

### What stops someone stealing the withdrawal?

The short answer: **the recipient address is inside the data the validators
signed.** A submitter can pay for your withdrawal; they cannot redirect it.

There are three distinct places to attempt theft.

**Before the burn, on this chain.** Could someone repoint your withdrawal while
it sits in the mempool? No — the destination is folded into `binding`, so
rewriting it invalidates the proof. Could someone burn a note that isn't theirs?
Only by knowing `ivk`, which is what the circuit proves knowledge of.

**In flight, at the vault:**

| Attempt | What stops it |
|---|---|
| Swap the recipient in the calldata | `hash(record)` no longer matches the Merkle branch |
| Inflate the amount | Same — the amount is in the leaf |
| Forge the header | Needs more than ⅔ of validator power |
| Submit the same proof twice | `paid[txId]`, and `txId` derives from the nullifier, so it is globally unique |
| Front-run the relayer | Works, and is harmless: the attacker pays the gas, the *user* still gets paid, and the fee goes to whoever landed first. A fee auction, not a theft |

**In the contract's own code — this is where bridges actually lose money:**

- **Duplicate signers.** One validator's signature submitted 67 times reads as
  67-of-100 unless you dedupe. Require strictly increasing validator indices.
  (The Rust side already rejects this; the Solidity must too.)
- **`ecrecover` returning `address(0)`.** A malformed signature recovers to zero.
  If a zero entry ever lands in the validator set, garbage validates. Require
  `recovered != address(0)` *and* set membership.
- **Signature malleability.** Reject `s > n/2` and `v ∉ {27,28}`.
- **Missing domain separation.** Deploy the same vault on Ethereum, Arbitrum and
  Optimism and one certificate pays out on all three. The leaf must commit to the
  destination chain ID *and* the vault address.
- **Reentrancy and non-standard tokens.** Set `paid[txId] = true` before
  transferring, and use `safeTransfer` — USDT does not return a bool.

### Two problems people discover late

**Amounts do not fit.** Note values are `u64` and the circuit range-checks 64
bits, but 1 ETH is 10¹⁸ wei — only about 18 ETH fits in a `u64`. You need a
per-asset scale (say 1 unit = 10¹⁰ wei, giving 10⁸ units per ETH and a ceiling
around 1.8 × 10¹¹ ETH), enforced identically in the chain's policy and in the
vault, with deposits required to be exact multiples so no dust is silently eaten.
This is a genesis-time decision: changing it later re-denominates every note in
existence.

**Failed transfers.** If the destination is a contract that reverts on receipt,
a naive implementation burns the withdrawal permanently. Fall back to crediting a
balance the recipient can pull.

### What this design still cannot fix

A halted chain means locked funds — no certificate can ever be produced. And the
vault's stored validator set must be refreshed within the unbonding period,
otherwise validators who have exited can sign a certificate for a chain that no
longer exists and drain it (the classic long-range attack). Both are inherent to
light-client bridges; the mitigations are a liveness requirement on set updates
and a freeze-plus-governance path if the set goes stale.

---

## 10. What leaks, and when

Privacy claims are only useful if they're precise. Here is exactly what an
observer learns.

### On-chain

| Visible to everyone | Never on chain |
|---|---|
| Note commitments and their positions | Note values |
| Nullifiers — but only when a note is spent | Note owners |
| Asset identifiers | Which output belongs to whom |
| Fees | Which earlier note funded a spend |
| Amounts deliberately bridged out | Withdrawal destinations (today) |
| Per-asset shielded supply (an aggregate) | Anyone's individual balance |

### The three moments where privacy is weaker than you'd hope

**1. Entry is transparent.** A mint names the external transaction it consumes
and the commitment it creates. Depositing is a public act. Privacy starts when
that note moves.

**2. Exit reveals an amount.** A withdrawal publishes `public_value`. It does not
say which deposit funded it — that's the unlinkability that matters — but the
amount is public. Withdraw exactly what you deposited, minutes later, and
correlation does the rest of the work for an observer. Timing and amounts are the
oldest attack on any mixing system, and no cryptography here defends against it.

**3. Anonymity loves company.** With ten users on the chain, "the sender is one
of ten" is a weak claim. The privacy of the pool grows with the number of notes
and the number of independent participants — a fact that no protocol change can
substitute for.

### Off-chain

The peer-to-peer transport is plain TCP. Your peers see your IP address and the
moment you submitted a transaction. On-chain privacy does not survive a network
observer who can match "this IP sent a transaction at 14:03:22" to "a spend
appeared at 14:03:22". Fixing it means Noise-encrypted links and Dandelion++
style relaying, or routing through Tor.

Similarly, the wallet asks the node for `note_path(index)` — which tells that node
exactly which leaf you are about to spend. Running your own node avoids this;
private information retrieval is the general fix and it is expensive.

### One design detail that helps

Every spend has the same shape: one nullifier, two outputs, one proof. A payment
that kept change and one that spent a note exactly are indistinguishable. A
withdrawal still creates a (zero-value) recipient note, so it does not stand out
structurally either — only its non-zero `public_value` marks it.

---

## 11. Cryptography corner

Details that matter if you plan to touch the code, each with the reason it exists.

### Canonical field encoding

Every consensus-visible field element is 32 bytes, little-endian, and **rejected
unless it is the canonical representative** (`field.rs`). Field elements live
modulo a prime *p*, so `x` and `x + p` denote the same value. If both encodings
were accepted, one nullifier would have two byte strings — and the second one
would not be in the spent set. That is a double-spend.

```rust
pub fn from_bytes(bytes: &FieldBytes) -> Option<Field> {
    let value = Field::from_le_bytes_mod_order(bytes);
    (to_bytes(value) == *bytes).then_some(value)   // reject anything ≥ p
}
```

Note the comment in that file warning against a reduce-on-decode helper. That is
exactly the shortcut that would reintroduce the bug.

### Why Poseidon instead of SHA-256

SHA-256 is fast on a CPU and *catastrophically* slow inside a circuit: it is
built from bit operations, and every bit becomes constraints — tens of thousands
per hash. A 20-level Merkle path would be hundreds of thousands of constraints.

Poseidon is designed to be cheap in a circuit: it works directly on field
elements using arithmetic (x⁵ S-boxes and a matrix multiplication). One
two-to-one hash costs a few hundred constraints. That is what makes a
depth-20 tree practical at ~11,500 constraints total.

Parameters here: rate 3, capacity 1 (state width 4), α = 5, 8 full rounds and 56
partial rounds, with round constants and the MDS matrix generated by the arkworks
Grain LFSR. Standard reference parameters — deterministic, reproducible, and *not*
the output of a review process specific to this protocol.

### Domain separation

Every hash absorbs a domain tag first: `Note`, `TreeNode`, `EmptyLeaf`,
`Nullifier`, `Owner`, `ExternalPayload`, `LedgerState`. So a digest produced for
one purpose can never be reinterpreted as another. Without it, a value that
happens to be a valid note commitment might also be a valid tree node, and an
attacker would go looking for exactly that coincidence.

The same discipline applies to byte encodings: everything hashed by consensus goes
through a length-prefixed `Encoder`, so `("ab", "c")` and `("a", "bc")` cannot
produce the same digest. There is a test for precisely that.

### Range checks and the wrap-around attack

This is the subtlest thing in the circuit, and the reason constraint group 5
exists.

Field arithmetic wraps. In the BN254 scalar field, *p* ≈ 2²⁵⁴. Suppose the
circuit only enforced

```
input_value = output₀ + output₁ + fee + public_value
```

An attacker with a note worth 1 could set `output₀ = p − 999` and
`output₁ = 1000`. In field arithmetic that sums back to 1, so the equation holds
— and they have created a note worth "p − 999", which as a `u64` is nonsense but
as a field element is perfectly real. Value from nothing.

The fix is to constrain every amount to 64 bits by decomposing it into bits and
forcing bits 64 and up to zero. Then the sum of four 64-bit numbers is at most
2⁶⁶, far below *p*, so it cannot wrap and the equation means what it looks like it
means. `value_cannot_be_created_by_wrapping_the_field` is the test.

### The unconstrained public input trap

Groth16 has a footgun: a public input that appears in **no constraint** is not
actually bound to the proof. Its polynomial in the underlying QAP is zero, so the
verifier's input commitment ignores it, and anyone can change that value after
the fact and the proof still verifies.

The `binding` input is exactly such a value — it exists to be committed to, not to
be computed with. So the circuit squares it into the system:

```rust
let squared = FpVar::new_witness(cs, || Ok(value.value()? * value.value()?))?;
squared.enforce_equal(&(value * value))
```

Two constraints, and now the destination address of your withdrawal is genuinely
protected.

### The sealed box

Note ciphertexts and withdrawal destinations both use the same construction
(`sealed.rs`):

1. Generate a throwaway (ephemeral) Ristretto255 keypair.
2. Diffie-Hellman with the recipient's public key → a shared point.
3. Derive a key: `SHA3-256(domain ‖ shared ‖ ephemeral_pub ‖ recipient_pub)`.
4. Encrypt with ChaCha20-Poly1305.
5. Publish `ephemeral_pub ‖ ciphertext`.

Two details worth noticing. The key derivation includes **both** public keys, not
just the shared point, so a ciphertext cannot be replayed towards a different
recipient. And the nonce is all zeros — safe *only* because every message derives
a fresh key from a fresh ephemeral secret. Reuse the ephemeral key and the
construction breaks completely; the module documents this in a warning.

### The two circuits at a glance

| | Spend | Mint |
|---|---|---|
| Public inputs | anchor, nullifier, output₀, output₁, asset, fee, public_value, binding | commitment, asset, value, binding |
| Private witness | ivk, input value/salt, index bits, 20 siblings, both outputs | owner, salt |
| Proves | membership, ownership, nullifier, conservation, asset identity | the commitment opens to exactly this asset and amount |
| Size | ~11,456 constraints | a few hundred |

---

## 12. Running it yourself

### Build

```sh
cargo build --release --bin pbb-node --bin pbb-wallet
```

Use `--release`. A debug build is ten to twenty times slower at proving, because
the circuit code is your code and only the dependencies are optimized in the dev
profile.

### A one-node network

```sh
target/release/pbb-node init --home ./devnet/node0
target/release/pbb-node run  --home ./devnet/node0 &
```

`init` writes three files:

- `genesis.json` — chain ID, validators, bridge signer set, per-chain deposit
  policies, outflow caps, and the fingerprint of the verifying keys.
- `validator.key` — this node's signing key.
- `verifier.key` — the verifying keys, cached so the first block does not stall.

`run` replays any stored blocks, then starts three threads: the RPC server, the
P2P listener, and the block production loop.

### A wallet, and a deposit

```sh
target/release/pbb-wallet --home ./devnet/alice new
target/release/pbb-wallet --home ./devnet/alice deposit --asset ETH --amount 1000000
target/release/pbb-wallet --home ./devnet/alice balance
```

The first command that needs to prove anything generates the proving parameters
(a few seconds) and caches them in the wallet's directory.

`deposit` on the devnet also fabricates the observer attestation, because the
signer keys are derived from the chain ID. On a real network that step belongs to
independent observer processes.

### A private payment

```sh
target/release/pbb-wallet --home ./devnet/bob new
BOB=$(target/release/pbb-wallet --home ./devnet/bob address)
target/release/pbb-wallet --home ./devnet/alice send --to "$BOB" --amount 250000 --fee 100
target/release/pbb-wallet --home ./devnet/bob balance
```

Bob's balance updates because his wallet scanned the chain and found a ciphertext
it could open — not because anything told the node who he is.

### A withdrawal, and the signer steps

```sh
target/release/pbb-wallet --home ./devnet/bob withdraw \
    --amount 100000 --destination 0xYourAddress --fee 50
target/release/pbb-wallet --home ./devnet/bob withdrawals

# development signer tooling
target/release/pbb-wallet --home ./devnet/bob authorize --withdrawal <tx> --external-tx 0xpayout
target/release/pbb-wallet --home ./devnet/bob settle    --withdrawal <tx> --external-tx 0xpayout
```

### Four validators over TCP

```sh
scripts/devnet.sh 4
```

Each node gets its own directory, RPC port, and P2P port, and dials the other
three. Submit a transaction to any of them and watch all four commit the same
block — proposers rotate 1, 2, 3, 0 as heights advance.

### Talking to the node directly

```sh
curl -s http://127.0.0.1:8545/                                  # status
curl -s -X POST http://127.0.0.1:8545/ -d '{"method":"supply"}'
curl -s -X POST http://127.0.0.1:8545/ -d '{"method":"block","params":{"height":1}}'
```

| Method | Returns |
|---|---|
| `status` | height, head, anchor, note and nullifier counts, mempool size, pause state, verifier fingerprint |
| `genesis` | chain parameters, signer set, chain policies |
| `submit_tx` | accepts a ledger or bridge transaction |
| `notes` | note records from an index — what wallets scan |
| `note_path` | Merkle path and current anchor for a leaf |
| `is_spent` | whether a nullifier has been used |
| `supply` | shielded supply and collected fees per asset |
| `withdrawals` | every withdrawal and its state |
| `withdrawal_payload`, `guard_payload` | the exact bytes a signer must sign |
| `block` | a committed block by height |
| `verifier_key` | the verifying keys and their fingerprint |

### A safety rail you will meet

If a wallet's proving parameters do not match the chain's, it refuses to prove
rather than wasting a minute producing something the chain will reject:

```
error: this wallet's proving parameters (4a1f…) do not match the chain's (cca1…)
```

The node applies the same check to itself at startup against
`genesis.verifier_fingerprint`.

---

## 13. What the tests prove

119 tests, all passing. Worth knowing which ones are load-bearing.

```sh
cargo test --workspace                                   # everything
cargo test -p private-bridge-wallet --test end_to_end    # the full flow, real proofs
```

### The ones that would catch a catastrophe

| Test | What it would catch |
|---|---|
| `matches_the_native_hash` and friends (`gadgets.rs`) | The circuit and the ledger computing different hashes — the failure that would silently break everything |
| `value_cannot_be_created_by_wrapping_the_field` | A missing range check letting someone mint from nothing |
| `a_note_cannot_fund_more_than_it_holds` | A broken conservation constraint |
| `tampering_with_any_public_input_invalidates_the_proof` | Any public input not actually bound to the proof — checked one field at a time, including `binding` |
| `the_two_outputs_cannot_be_swapped_after_proving` | Output ordering not being committed to |
| `a_different_owner_cannot_spend_the_note` | Ownership not really enforced |
| `a_note_cannot_be_spent_twice` (end-to-end) | The nullifier set failing in the real system, not just in a unit test |
| `a_block_whose_state_root_lies_is_rejected` | A proposer being able to fake execution results |
| `a_block_without_a_quorum_is_not_adopted` | A minority committing a block |
| `one_signer_cannot_pause_the_bridge` | Threshold logic that isn't really a threshold |
| `inflating_the_amount_after_signing_is_refused` | An attestation being malleable |
| `the_pool_cannot_pay_out_more_than_it_took_in` | The supply backstop failing |

### The end-to-end test

`crates/private-bridge-wallet/tests/end_to_end.rs` starts a real node with its
RPC server and block production loop, creates two wallets, and runs a deposit, a
private transfer, and a bridge-out with **real proofs** — then checks the
accounting closes and that replaying a spend is rejected on its nullifier. If the
ledger's tree and the circuit's tree ever drift apart, this test fails.

### What tests cannot tell you

They show the code does what the author expected. They do not show the design is
sound. No test here would catch a subtly wrong Poseidon parameter, an
under-constrained circuit that admits witnesses nobody thought to try, or a
protocol-level mistake. That is what audits and formal analysis are for.

---

## 14. What is still missing

Ordered by how badly it blocks real use. Each entry says what breaks without it.

### Blocking — the chain cannot hold value until these are done

**1. A trusted setup, or no setup at all.**
`ProvingSystem::devnet()` derives both circuits' proving keys from a fixed seed.
Anyone can rerun it and recover the "toxic waste" — the secret randomness Groth16
requires to be destroyed. With it, forged proofs for arbitrary amounts are
trivial. Nothing else on this list matters while this is true.
*Fix:* a multi-party ceremony, or move to Halo2 / Plonky3, which need no setup.

**2. Light clients for deposits.**
Today a threshold of observers can mint assets that do not exist, and those
assets are then withdrawn through a perfectly legitimate path.
*Fix:* levels 2 and 3 from section 8, per source chain.

**3. The payout path.**
Nothing signs a transaction on any external chain. "Settled" is currently a
claim, not an event.
*Fix:* section 9 — vault contract, certificate verification, relayer fee. And
threshold Schnorr for Bitcoin, which cannot verify anything.

**4. Deposit claim binding.**
Whoever mints first takes a confirmed deposit. See the end of section 4.
*Fix:* a claim commitment in the vault's deposit event plus one constraint in the
mint circuit.

**5. Amount scaling.**
`u64` note values cannot represent 1 ETH in wei beyond ~18 ETH.
*Fix:* a per-asset scale, decided at genesis, enforced identically on both sides.

### Important — needed before anyone but you runs it

**6. Consensus rounds.** No round change today: an offline proposer stalls its
height. Safety is fine; liveness is not. Tendermint-style rounds with locking is
the fix, and locking is the subtle part.

**7. Encrypted wallet storage.** The seed sits in `wallet.json` in plaintext.

**8. Separate viewing and spending keys.** `ivk` currently does both, so handing
someone read access hands them spend authority.

**9. Multi-note spends.** One input note per spend means "you cannot pay this
amount" even when the total balance is sufficient. A 2-in/2-out circuit is the
standard answer.

**10. Transport privacy.** Peers see IPs and timing, which undoes on-chain
privacy for anyone watching the network. Noise plus Dandelion++, or Tor.

**11. Threshold decryption of destinations.** Today every signer learns every
withdrawal destination. (Moot on EVM chains if section 9's pull model lands,
since destinations become public there — but it still matters for Bitcoin.)

### Eventually

**12. Persistent tree paging.** The note tree lives in memory; a million-note
tree wants disk.
**13. Wallet scanning that scales.** Every wallet downloads every ciphertext.
**14. Fee economics.** Fees accumulate in a pot that nothing distributes yet.
**15. Governance and validator-set changes.** The set is fixed at genesis.
**16. Audit.** Circuits, parameters, protocol, implementation — by people who did
not write it.

### Deliberately not built

The `$PRI` native coin with oracle-priced conversion, and the insurance treasury
from the original design notes. Both were left out on purpose: oracle-priced
minting is where the largest economic risk sits, and it cannot be evaluated until
the pool and external verification actually exist. The per-asset fee pot in the
ledger is the treasury's precursor.

A ZK-AMM. The wrapped assets and shielded pool are the substrate it would need,
and building an AMM on an unaudited pool would multiply the attack surface before
the base is sound.

---

## 15. Glossary

**Anchor** — a Merkle root of the note tree that proofs may be made against. The
last 128 are accepted.

**Attestation** — a signed statement by bridge observers that a deposit happened
on another chain. Currently believed rather than verified.

**Binding** — a hash of the transaction fields a proof does not otherwise cover
(fee, ciphertexts, withdrawal destination), included as a public input so they
cannot be rewritten in flight.

**Certificate** — the set of precommit signatures carrying more than two thirds
of voting power, stored with a block to prove it committed.

**Commitment** — a hash of a note. Hiding (reveals nothing) and binding (cannot
be reopened as something else).

**Conflict key** — the value two transactions must not share: a nullifier, a
deposit ID, or a guard nonce. Used by the mempool to reject conflicts early.

**Constraint** — one equation in a circuit. Proving cost scales with their count.

**Deposit ID** — a hash of chain, contract, transaction and log index. Makes
"one external payment, one mint" enforceable.

**Field element** — a number modulo a large prime; the native data type of a
circuit. Encoded canonically as 32 little-endian bytes here.

**Groth16** — the proof system used: tiny proofs (128 bytes), fast verification,
but a per-circuit trusted setup.

**ivk** — the incoming viewing key. Derives the note owner and the nullifier, so
here it is both the viewing key and the spend authority.

**Merkle path** — the sibling hashes needed to recompute a root from one leaf.
20 of them in this tree.

**Nullifier** — a one-time tag published when a note is spent. Only the owner can
compute it; it reveals nothing about which note it came from.

**Note** — the unit of value: owner, asset, value, salt. Your balance is the set
of notes you can open.

**Poseidon** — a hash function designed to be cheap inside a circuit.

**Public value** — the part of a spend that leaves the shielded pool, i.e. a
bridge-out amount. Zero for a fully private transfer.

**Quorum** — strictly more than two thirds of validator voting power.

**Relayer** — anyone who submits someone else's transaction. In the pull payout
model, relayers earn a fee named in the burn.

**Salt** — per-note randomness that keeps two otherwise identical notes from
having identical commitments.

**Sealed box** — the one-shot public-key encryption used for note ciphertexts and
withdrawal destinations.

**Shielded pool** — the set of all notes; the private part of the chain.

**State root** — a digest of all consensus state, committed in every block header
so validators cannot disagree silently.

**Withdrawal record** — the consensus-state entry created when a note is burned
for a bridge-out; it moves pending → authorized → settled.

---

*Everything in this document describes a development network. Nothing here has
been audited, and the proving parameters are public. Do not put value on it.*
