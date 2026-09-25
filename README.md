# Private Bridge Blockchain

A runnable privacy-preserving settlement chain: shielded notes, zero-knowledge
spends, BFT block production, and a threshold-authorized bridge to external
chains.

**It is a development network. Do not put value on it.** The proving parameters
have a publicly derivable trapdoor, the bridge trusts a signer set instead of a
light client, and none of it has been audited. See
[docs/SECURITY.md](docs/SECURITY.md) for the full list of what is enforced and
what is merely assumed.

## What works today

```
external deposit → attested by signers → shielded note (Groth16 mint proof)
        ↓
  private transfer (1 note in, 2 notes out, amounts and owners hidden)
        ↓
  bridge-out: burn a note, reveal only the amount, seal the destination
        ↓
  signer set authorizes and settles the external payout
```

* **One note tree.** The ledger and the circuit use the same Poseidon
  parameters, the same depth-20 tree, and the same note format, so an anchor
  consensus accepts is exactly an anchor a wallet can prove against.
* **Real proofs.** Every spend and every mint carries a Groth16 proof over BN254
  that the node verifies before it changes state. Value conservation, 64-bit
  range checks, Merkle membership, nullifier derivation, and asset identity are
  all constrained.
* **Real consensus.** Multiple validators, round-robin proposers, Ed25519
  precommits, and a quorum certificate stored with each block. A block only
  commits if executing it locally reproduces the state root it claims.
* **A working bridge lifecycle.** Deposits require a threshold of observer
  signatures and a confirmation depth; withdrawals move pending → authorized →
  settled, bounded by a per-asset outflow cap and a signer-controlled pause.
* **A wallet that scans.** Notes are delivered as ciphertexts on chain; only the
  holder of the viewing key can find and open them.

## Quickstart

```sh
cargo build --release --bin pbb-node --bin pbb-wallet

# one-node devnet
target/release/pbb-node init --home ./devnet/node0
target/release/pbb-node run  --home ./devnet/node0 &

# a wallet
target/release/pbb-wallet --home ./devnet/alice new
target/release/pbb-wallet --home ./devnet/alice deposit --asset ETH --amount 1000000
target/release/pbb-wallet --home ./devnet/alice balance

# pay someone privately
target/release/pbb-wallet --home ./devnet/bob new
BOB=$(target/release/pbb-wallet --home ./devnet/bob address)
target/release/pbb-wallet --home ./devnet/alice send --to "$BOB" --amount 250000 --fee 100
target/release/pbb-wallet --home ./devnet/bob balance

# bridge out; the chain sees the amount, not the destination
target/release/pbb-wallet --home ./devnet/bob withdraw --amount 100000 --destination 0xYourAddress
target/release/pbb-wallet --home ./devnet/bob withdrawals
```

On a release build, the spend circuit is about 11,500 constraints and a complete
private transfer — scanning, proving, submitting — takes roughly a second; a
withdrawal about half that. A debug build is ten to twenty times slower, which is
why the quickstart builds with `--release`.

A four-validator network over TCP:

```sh
scripts/devnet.sh 4
```

The first command in a fresh directory generates the proving parameters, which
takes a few seconds; they are then cached per node and per wallet.

## Tests

```sh
cargo test --workspace            # unit tests plus in-process integration tests
cargo test -p private-bridge-wallet --test end_to_end   # full flow with real proofs
```

The end-to-end test starts a node with its RPC server, runs two wallets through
a deposit, a private transfer, and a bridge-out, and checks that a replayed
spend is rejected on its nullifier.

## Workspace

| Crate | Contents |
|---|---|
| `private-bridge-crypto` | Poseidon parameters, note format, nullifiers, the note tree. |
| `private-bridge-core` | Transaction formats and the ledger state machine. |
| `private-bridge-zk` | Spend and mint circuits, Groth16 proving and verification. |
| `private-bridge-cryptonote` | Shielded addresses, note encryption, stealth-address primitives. |
| `private-bridge-bridge` | Deposit attestation, withdrawal lifecycle, circuit breakers. |
| `private-bridge-node` | Blocks, consensus, storage, P2P, RPC, `pbb-node`. |
| `private-bridge-wallet` | Scanning, proof construction, `pbb-wallet`. |

## What is not built

Named plainly, because the difference between this and a deployable chain is
mostly in this list:

* **No light clients.** Deposits are believed because a threshold of observers
  signed for them. A real bridge verifies source-chain finality in consensus.
* **No custody.** Nothing signs transactions on Ethereum or Bitcoin; the payout
  side of a withdrawal is a signer set reporting what it did. Threshold signing
  with distributed key generation is a separate project.
* **No trusted setup.** Development parameters come from a fixed seed, so the
  trapdoor is public and proofs are forgeable by anyone who regenerates them.
* **No round changes in consensus.** Safety holds, but an offline proposer
  stalls its height.
* **No transport privacy.** Peers see IP addresses and message timing.
* **No audit.** Not of the circuits, not of the parameters, not of the protocol.

**New here? Start with [Private Bridge, Explained](docs/PRIVATE-BRIDGE-EXPLAINED.md)** —
a full walkthrough of how every piece works, from what a shielded note is to how
a withdrawal reaches a wallet on another chain.

See also: [architecture](docs/ARCHITECTURE.md), [protocol](docs/PROTOCOL.md),
[security](docs/SECURITY.md), and the [upstream inventory](docs/UPSTREAMS.md).
