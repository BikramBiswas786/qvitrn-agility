# Q-VITRN Enterprise PQ Compliance Receipts (`qvitrn-agility`) — Submission Packet

- **Repository:** https://github.com/BikramBiswas786/qvitrn-agility
- **Live Read-Only Web Verifier (GitHub Pages):** https://bikrambiswas786.github.io/qvitrn-agility/
- **Author:** Bikram Biswas (`BikramBiswas786`)

## Problem

Enterprise security and compliance teams preparing for post-quantum readiness under **NIST CNSA 2.0** and **EU DORA** ICT risk rules need deterministic, tamper-evident technical evidence artifacts rather than static documentation — verifying exact contract auth boundaries and live testnet mirror receipts without deploying third-party runtimes or exposing keys.

## Architecture

```mermaid
flowchart LR
  A[Midnight Preprod Asset Profiles\ntoken-1 / nft-1 / sft-et-1\nSuite Run 49734027026] --> C[qvitrn-agility Verifier\nStatic Auth Separation +\nCNSA 2.0 / DORA Mapping]
  B[Hedera Testnet HCS Desk\nTopic 0.0.11345042\nOff-ledger ML-DSA-65 + SHA-384] --> C
  C --> D[Deterministic SHA-256 JSON Bundle\n+ Markdown Audit Report]
  C --> E[docs/ Read-Only GitHub Pages\nLive Preprod & Mirror Check]
```

## Verified Testnet Evidence

- **Midnight Preprod Asset Profiles (`evidence/preprod-suite.json`, run `49734027026`):** `6/6` indexed profiles passing; static Compact inspection verifies `register` (`ed25519Verify`) vs. Keccak-256 preimage spend-path separation on `token-1` (`b1a55cdb…`), `nft-1` (`eafe1b44…`), and `sft-et-1` (`2956a31a…`), plus deterministic expressed-terms digest (`200b277f…`).
- **Hedera Testnet HCS Mirror Desk (`BikramBiswas786/qvitrn`):** Live Mirror Node verification of topic `0.0.11345042`, off-ledger ML-DSA-65 (NIST FIPS 204, 1,952-byte public key / 3,309-byte signature) + SHA-384 commitments, recorded 4,096-file batch sealed in `26.8 s`, and `tools/verify.mjs` offline-site mirror verification proof (`verify.sha384` `7c62bb7f…`).

## 5-Minute Judge Reproduction

```bash
git clone https://github.com/BikramBiswas786/qvitrn-agility.git
cd qvitrn-agility
npm test
npm run generate-receipt
npm run verify-live
npm run verify-bundle
npm run build-web
```

Runs on **Node.js >= 22** with zero npm dependencies, zero secrets, and zero chain writes.

## Exact Cryptographic & Operational Limits

- **Testnet Evidence Only:** Midnight Preprod/Preview and Hedera Testnet only (`mainnet: false`).
- **Cryptographic Boundary:** Midnight Compact circuits prove over an elliptic-curve zk-SNARK; `register` uses classical Ed25519; spend paths use Keccak-256 preimages; Hedera HCS desk ML-DSA-65 signatures are verified off-ledger with SHA-384 commitments anchored to topic `0.0.11345042`. No on-chain ML-DSA (`mlDsaOnChain: false`) and no end-to-end post-quantum proof.
- **Regulatory Scope:** Generates technical evidence artifacts supporting NIST CNSA 2.0 transition readiness and EU DORA ICT audit trails; not a legal certification.
- **Specification & Audit Gate:** Specification draft MIP #462 is open for review (not accepted), and an independent third-party security audit is required before any mainnet or regulated production use.
