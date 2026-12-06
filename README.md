# tesserak

A quantum-resistant fork of CometBFT, based on v0.38.17.

The fork predates upstream's post-quantum work and goes past it in two places.
Upstream CometBFT shipped an opt-in `mldsa65` validator key type in v0.40.0
(July 2026) and backported verification to the v0.38 line in v0.38.26. That
covers consensus keys. This fork also removes classical cryptography from the
network transport and makes post-quantum the only path, with no opt-in flag.

## What is different from upstream

| Component | Upstream (v0.40.0) | This fork |
|---|---|---|
| Vote / commit signatures | ed25519, opt-in `mldsa65` | ML-DSA-65 only, by default |
| P2P handshake key exchange | X25519 | ML-KEM-768 (FIPS 203), X25519 removed |
| Node identity keys (`p2p/key.go`) | ed25519 | ML-DSA-65 |
| Private validator keys (`privval`) | ed25519 | ML-DSA-65 |
| Default consensus params | ed25519 | accepts ML-DSA-65 only |

There is no hybrid mode and no classical fallback. A chain started from this
fork never generates an ed25519 consensus, node or validator key.

## Cryptography

- Signatures: ML-DSA-65 (FIPS 204) through [cloudflare/circl](https://github.com/cloudflare/circl). Public key 1952 bytes, signature 3309 bytes.
- Transport: the secret connection handshake encapsulates ML-KEM-768 (FIPS 203) on both sides and derives the shared secret from it. The X25519 code path is deleted, not disabled.
- Implementation note: circl ships audited Go implementations of both primitives. No FIPS-validated module is used.

## Known tradeoff, stated plainly

CometBFT does not aggregate commit signatures, upstream or here. With ML-DSA-65
every commit carries 3309 bytes per voting validator, so commit size grows
linearly with validator count: 100 validators add roughly 331 KB of signatures
per block. Block params and gossip limits need retuning. Signature aggregation
is the open problem in every Tendermint-family engine; this fork does not
solve it.

## Status

- Builds on current Go (1.27.x).
- Test suites for `crypto/dilithium3`, `p2p/conn` (handshake included) and `privval` pass.
- Full test suite passes: 80 packages, zero failures, current Go.

## Attribution

Fork of [cometbft/cometbft](https://github.com/cometbft/cometbft), Apache 2.0.
The upstream license and notices are retained. Changes for post-quantum
operation by DiSpectra Labs.

Related work from the same team: [standhaft](https://github.com/dispectralabs/standhaft),
a post-quantum vault engine for Ethereum (ERC-4337 accounts secured by ML-DSA-44,
verification fully on chain).
