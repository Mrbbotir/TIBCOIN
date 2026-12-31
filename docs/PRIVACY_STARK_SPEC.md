# Shielded V2 State and STARK Integration Boundary

## Status and safety

`TX_VERSION_V2` is consensus-gated by `ConsensusParams::shielded_activation_height`
(Regtest defaults to height 1; Testnet and Mainnet default to disabled). The node
stores nullifiers and commitments and validates the public state transition, but this
repository does **not** implement a STARK prover or verifier. `NodeEngine` starts
without a verifier and rejects every otherwise-active V2 transaction with
`MissingStarkVerifier`. Do not configure an activation height on a public network
until an independently audited verifier, test vectors, and an upgrade procedure are
available. No fake proof format or cryptographic fallback is accepted.

## V2 data and canonical encodings

`ShieldedBundleV2` currently carries ordered 32-byte note commitments, ordered
32-byte nullifiers, a signed `i64` value balance, and opaque proof bytes. Its outer
transaction encoding is the existing canonical `bincode` encoding used for `txid`
and block transaction Merkle roots. V2 is allowed only at or after the configured
activation height. Its absolute value balance cannot exceed the network's total
scheduled coin supply.

The byte encodings below define the circuit boundary. Integers are little-endian;
hashes are raw 32-byte values. `domain_hash(domain, data)` is exactly
`BLAKE3(LE32(domain.len) || domain || data)`, matching `tib-crypto`.

* Private note: `(amount: u64, spend_secret: [u8; 32], rho: [u8; 32], r: [u8; 32])`.
* Owner tag: `domain_hash("TIBCOIN-SHIELDED-OWNER-V1", spend_secret)`.
* Note commitment:
  `domain_hash("TIBCOIN-SHIELDED-NOTE-V1", chain_id_le || amount_le || owner_tag || rho || r)`.
* Nullifier:
  `domain_hash("TIBCOIN-SHIELDED-NULLIFIER-V1", chain_id_le || spend_secret || rho)`.

The prover must prove, for every spend, that its opening recomputes a note commitment
in the supplied anchor tree and that the public nullifier is derived from the same
spending secret and `rho`. For every output, it must prove that the public commitment
has a valid opening and amount. It must constrain all amounts to the unsigned
64-bit range, constrain aggregate values to the network supply bound, and prove
value conservation. `value_balance` is `shielded input value - shielded output
value`; the verifier checks
`transparent_inputs + value_balance = transparent_outputs + fee`, with no overflow
and a nonnegative fee. Transparent input values are gathered from the UTXO view and
passed to the verifier; transparent output values come from the transaction.

Public verifier inputs, in order, are: protocol/transaction version, chain ID,
spending height, current anchor root, anchor leaf count, ordered nullifier list,
ordered new commitment list, signed value balance, transparent input total, and
transparent output total. The verified transaction's fee is returned to consensus
for coinbase accounting. The proof must bind every public input and reject
non-canonical encodings.

## Note tree and consensus state

The note tree appends commitments in block transaction order and per-bundle order.
The persistent table uses a 16-byte big-endian position key
`height || tx_index || commitment_index`; this preserves canonical chronological
iteration. Before activation, `BlockHeader.state_root` is zero. At and after activation it is
`tib_crypto::compute_merkle_root` over the ordered commitment list, including the
defined empty-tree root when there are no commitments, using its
existing BLAKE3 leaf/node domains and duplicate-last rule.

Nullifiers are globally unique on the active chain. They are inserted with the
canonical block transition, checked against both persistent state and earlier
transactions in the same block, and removed on disconnect using `BlockUndo`.
Commitment positions and values are recorded in the same undo record. Reorg
simulation rolls back UTXOs, nullifiers, and commitments before validating the new
branch; the final redb changes occur in one write transaction.

## Plonky3 / Winterfell adapter boundary

An implementation must provide `tib_consensus::StarkProofVerifier` and be injected
through `NodeEngine::open_with_options`. The trait receives the transaction, active
consensus parameters, spending height, anchor root/count, and transparent value
totals; it returns only a proof-verified fee or an error. Consensus owns activation,
nullifier uniqueness, value bounds, note-tree roots, and persistence. The proof
library adapter owns proof parsing, circuit-version selection, public-input binding,
membership, nullifier derivation, and value-conservation constraints.

Plonky3 or Winterfell may be integrated behind that trait after choosing and auditing
the circuit, field, transcript, hash gadget, and proof parameters. This repository
does not claim interoperability with either framework, does not derive a prover
format, and does not mark a mock verifier as a valid STARK implementation. The
current bundle also has no encrypted note ciphertext field; recipient recovery and
wallet scanning must be specified before privacy transactions can be considered
production-ready.
