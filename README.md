# qvitrn-agility — Q-VITRN Enterprise PQ Compliance Receipt Tool

Standalone, zero-dependency compliance receipt generator and live verifier combining:
- **Midnight Preprod Asset Profiles** (`token-1`, `nft-1`, `sft-et-1` with expressed terms; `evidence/preprod-suite.json` run `49734027026`), statically verifying `register` (`ed25519Verify`) vs. Keccak-256 preimage spend-path separation.
- **Hedera Testnet HCS Mirror Desk (`BikramBiswas786/qvitrn`)** evidence: topic `0.0.11345042`, off-ledger ML-DSA-65 (NIST FIPS 204) + SHA-384 commitment, 4,096-file batch sealed in `26.8 s`, and `tools/verify.mjs` offline-site mirror verification proof.
- **NIST CNSA 2.0 & EU DORA Evidence Mapping** with deterministic SHA-256-sealed JSON bundles and Markdown audit reports.

Runs on **Node.js >= 22** with built-in modules only (no `npm install`, no wallet secrets, and zero chain writes).

## 5-Minute Quickstart

```bash
# 1. Run unit and tamper-rejection tests
npm test

# 2. Generate deterministic compliance receipt bundle (JSON + Markdown)
npm run generate-receipt

# 3. Run read-only live verification against Midnight Preprod indexer + Hedera Testnet Mirror Node
npm run verify-live

# 4. Verify SHA-256 manifests of exported JSON bundles and Markdown reports offline
npm run verify-bundle
```

Generated bundles and Markdown reports are written to `output/` (gitignored).

## Exact Technical Limits

- **Testnet Evidence Only:** Midnight Preview/Preprod and Hedera Testnet only (`mainnet: false`).
- **Cryptographic Boundary:** Midnight Compact circuits prove over an elliptic-curve zk-SNARK; `register` uses classical Ed25519; spend paths use Keccak-256 preimages; Hedera HCS desk ML-DSA-65 signatures are verified off-ledger with SHA-384 commitments anchored to topic `0.0.11345042`; no on-chain ML-DSA verification (`mlDsaOnChain: false`, `endToEndPostQuantum: false`).
- **Regulatory Scope:** Produces technical evidence artifacts supporting NIST CNSA 2.0 transition readiness and EU DORA ICT audit trails; not a legal certification.
- **Mainnet Gate:** An independent third-party security audit is required before any mainnet deployment or regulated production use.
