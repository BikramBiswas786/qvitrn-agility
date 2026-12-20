#!/usr/bin/env node
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { canonicalJson, sha256Hex } from "./lib/crypto.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
export const DEFAULT_OUT_DIR = resolve(HERE, "output");

export const ASSET_PROFILES = [
  {
    key: "token-1",
    label: "Fungible Token (`token-1`)",
    previewAddressPrefix: "af84a5e8",
    preprodAddress: "b1a55cdbff20953288bc3cb927b28a61e2c4d734233f019cffc98496301028df",
    contractFile: "contracts-snapshot/qvitrn-token-1.compact",
    registerCircuit: "register",
    spendCircuits: ["transfer", "burn"],
  },
  {
    key: "nft-1",
    label: "Non-Fungible Token (`nft-1`)",
    previewAddressPrefix: "915fdc5d",
    preprodAddress: "eafe1b44287827b94a68909fa4f19879bc037cc2e6611759b25d0f8ad95659b4",
    contractFile: "contracts-snapshot/qvitrn-nft-1.compact",
    registerCircuit: "register",
    spendCircuits: ["transfer", "freeze"],
  },
  {
    key: "sft-et-1",
    label: "Semi-Fungible Token + Expressed Terms (`sft-et-1`)",
    previewAddressPrefix: "33d10e68",
    preprodAddress: "2956a31a0df764f1ce9c64a85f19f1df30143028553de4cadac7b79dc4e6b3af",
    contractFile: "contracts-snapshot/qvitrn-sft-et-1.compact",
    registerCircuit: "register",
    spendCircuits: ["transferLot", "closeLot", "putRecord", "retireRecord"],
  },
];

function extractCircuitBody(source, circuitName) {
  const re = new RegExp(`(?:export\\s+)?circuit\\s+${circuitName}\\s*\\([\\s\\S]*?\\)\\s*:[\\s\\S]*?\\{`, "m");
  const match = re.exec(source);
  if (!match) return null;
  let depth = 1;
  let idx = match.index + match[0].length;
  while (idx < source.length && depth > 0) {
    if (source[idx] === "{") depth += 1;
    else if (source[idx] === "}") depth -= 1;
    idx += 1;
  }
  return source.slice(match.index, idx);
}

function inspectAssetContract(rootDir, spec) {
  const fullPath = resolve(rootDir, spec.contractFile);
  if (!existsSync(fullPath)) throw new Error(`Contract snapshot missing: ${fullPath}`);
  const source = readFileSync(fullPath, "utf8");
  const registerBody = extractCircuitBody(source, spec.registerCircuit);
  if (!registerBody) throw new Error(`Circuit '${spec.registerCircuit}' not found in ${spec.contractFile}`);

  const registerUsesEd25519 = /ed25519Verify(?:\s*<[^>]+>)?\s*\(/.test(registerBody);
  const authorizeBody = extractCircuitBody(source, "authorize");
  const authorizeIsPureKeccakPreimage =
    Boolean(authorizeBody) &&
    !/ed25519Verify(?:\s*<[^>]+>)?\s*\(/.test(authorizeBody) &&
    /keyOf\s*\(/.test(authorizeBody);

  const spendPaths = spec.spendCircuits.map((name) => {
    const body = extractCircuitBody(source, name);
    if (!body) throw new Error(`Circuit '${name}' not found in ${spec.contractFile}`);
    const usesEd25519 = /ed25519Verify(?:\s*<[^>]+>)?\s*\(/.test(body);
    const usesDirectKeccak = /keccak256|keyOf\s*\(/.test(body);
    const usesAuthorizeHelper = /\bauthorize\s*\(/.test(body) && authorizeIsPureKeccakPreimage;
    return { circuit: name, usesEd25519, usesKeccakPreimage: usesDirectKeccak || usesAuthorizeHelper };
  });

  const spendPathSeparationVerified =
    registerUsesEd25519 && spendPaths.every((p) => !p.usesEd25519 && p.usesKeccakPreimage);

  return {
    key: spec.key,
    label: spec.label,
    contractFile: spec.contractFile,
    contractSha256: sha256Hex(source),
    previewAddressPrefix: spec.previewAddressPrefix,
    preprodAddress: spec.preprodAddress,
    registerCircuit: spec.registerCircuit,
    registerUsesEd25519,
    spendPaths,
    spendPathSeparationVerified,
  };
}

function extractTxMap(entry) {
  const txs = {};
  for (const [k, v] of Object.entries(entry)) {
    if (k.endsWith("Tx") && typeof v === "string") txs[k] = v;
  }
  return txs;
}

function buildComplianceReport(bundle) {
  const c = bundle.compliance;
  const h = c.hederaHcsDesk;
  const lines = [
    "# Q-VITRN Enterprise PQ Compliance & Audit Receipt Report (`qvitrn-agility`)",
    "",
    `- **Schema Version:** \`${bundle.schemaVersion}\``,
    `- **Overall Status:** \`${bundle.status.toUpperCase()}\``,
    `- **Midnight Preprod Suite Run ID:** \`${c.preprodSuite.runId}\` (\`${c.preprodSuite.profilesPassed}/${c.preprodSuite.profilesTotal}\` profiles passed and indexed)`,
    `- **Hedera Testnet HCS Desk Topic:** \`${h.topicId}\` (\`${h.signatureAlgorithm}\` + \`${h.hashAlgorithm}\`, \`${h.batchBenchmark.largeBatchFiles}\`-file batch in \`${h.batchBenchmark.largeBatchSeconds} s\`)`,
    `- **Network Scope:** Midnight Preprod & Hedera Testnet only (\`mainnet: false\`)`,
    "",
    "## 1. Midnight Asset Profile Path Separation (`register` vs. Spend)",
    "",
    "| Profile | Preprod Contract | `register` (`ed25519Verify`) | Spend Circuits (Keccak-256 preimage, no Ed25519) | Separation Verified |",
    "| --- | --- | --- | --- | --- |",
  ];
  for (const p of c.assetProfiles) {
    const spendList = p.spendPaths.map((s) => `\`${s.circuit}\``).join(", ");
    lines.push(
      `| \`${p.key}\` | \`${p.preprodAddress.slice(0, 12)}…\` | \`${p.registerUsesEd25519}\` | ${spendList} | **${p.spendPathSeparationVerified}** |`
    );
  }
  lines.push(
    "",
    "## 2. Hedera Testnet HCS ML-DSA-65 + SHA-384 Mirror Evidence (`BikramBiswas786/qvitrn`)",
    "",
    `- **Topic:** \`${h.topicId}\` (mirror-only verification without website dependency)`,
    `- **Signature / Digest:** \`${h.signatureAlgorithm}\` (\`${h.publicKeyBytes}\`-byte pubkey, \`${h.signatureBytes}\`-byte sig, verified off-ledger) + \`${h.hashAlgorithm}\` (\`${h.hashHexLength}\` hex chars)`,
    `- **Recorded Batch Throughput:** \`${h.batchBenchmark.largeBatchFiles}\` files sealed under one signature in \`${h.batchBenchmark.largeBatchSeconds} s\`; \`${h.batchBenchmark.smallBatchFiles}\` files in \`${h.batchBenchmark.smallBatchSeconds} s\``,
    `- **Offline-Site Verifier (\`${h.offlineSiteVerifier.script}\`):** SHA-384 \`${h.offlineSiteVerifier.sha384.slice(0, 24)}…\` (passed with website blocked: \`${h.offlineSiteVerifier.passedWithWebsiteBlocked}\`)`,
    "",
    "## 3. Regulatory & Standards Evidence Mapping (Testnet Readiness)",
    "",
    "| Framework | Control Area | Q-VITRN Testnet Evidence | Honest Boundary / Gap |",
    "| --- | --- | --- | --- |",
    "| **NIST CNSA 2.0** | Hash-based spend authorization & FIPS 204 off-ledger sealing | Midnight spend circuits use Keccak-256 preimages with `register` isolated; Hedera HCS desk seals SHA-384 file commitments with ML-DSA-65 off-ledger. | Midnight Compact proof is an elliptic-curve zk-SNARK; `register` uses classical Ed25519; no on-chain ML-DSA verification (`mlDsaOnChain: false`). |",
    "| **EU DORA (ICT Risk & Audit Trail)** | Deterministic, tamper-evident operational & asset receipts | SHA-256-sealed canonical JSON + Markdown receipts, expressed-terms (`sft-et-1`) digest, and mirror-verifiable HCS topic `0.0.11345042` (`verify.mjs` offline-site proof). | Testnet evidence only; independent third-party audit and production operational controls required before mainnet. |",
    "",
    "## 4. Expressed Terms (`sft-et-1`) Receipt Verification",
    "",
    `- **Contract:** \`${c.expressedTerms.contract}\``,
    `- **Indexed:** \`${c.expressedTerms.indexed}\` | **Suite Status:** \`${c.expressedTerms.status}\` | **Recorded Transactions:** ${c.expressedTerms.operations.map((o) => `\`${o}\``).join(", ")}`,
    `- **Deterministic Terms Receipt Digest (SHA-256):** \`${c.expressedTerms.receiptSha256}\``,
    "",
    "## Honest Technical Limits",
    "",
    "- **Not End-to-End Post-Quantum:** Midnight Compact circuits prove over an elliptic-curve zk-SNARK; `register` uses classical Ed25519; ML-DSA-65 in the Hedera HCS desk is verified off-ledger with SHA-384 commitments on HCS.",
    "- **Testnet Evidence Only:** All addresses, topics, and transactions are Midnight Preview/Preprod and Hedera Testnet (`mainnet: false`).",
    "- **Mainnet Gate:** Independent third-party security audit required before any mainnet deployment or regulated production use.",
    ""
  );
  return `${lines.join("\n")}\n`;
}

export function runGenerateComplianceReceipt(options = {}) {
  const rootDir = options.rootDir ? resolve(options.rootDir) : HERE;
  const outDir = options.outDir ? resolve(options.outDir) : DEFAULT_OUT_DIR;
  const writeFiles = options.writeFiles !== false;

  const suitePath = resolve(rootDir, "evidence/preprod-suite.json");
  const hederaPath = resolve(rootDir, "evidence/hedera-hcs-desk.json");
  if (!existsSync(suitePath)) throw new Error(`Required evidence file missing: ${suitePath}`);
  if (!existsSync(hederaPath)) throw new Error(`Required evidence file missing: ${hederaPath}`);

  const suite = JSON.parse(readFileSync(suitePath, "utf8"));
  const hedera = JSON.parse(readFileSync(hederaPath, "utf8"));

  const suiteProfiles = Array.isArray(suite.profiles) ? suite.profiles : [];
  const byProfile = new Map(suiteProfiles.map((p) => [p.profile, p]));
  const profilesPassed = suiteProfiles.filter((p) => p.status === "pass" && p.indexed === true).length;
  if (suiteProfiles.length < 6 || profilesPassed !== suiteProfiles.length) {
    throw new Error(`Expected all preprod-suite profiles to pass and be indexed (got ${profilesPassed}/${suiteProfiles.length})`);
  }

  const assetProfiles = ASSET_PROFILES.map((spec) => {
    const inspected = inspectAssetContract(rootDir, spec);
    const recorded = byProfile.get(spec.key);
    if (!recorded || recorded.address !== spec.preprodAddress || recorded.status !== "pass" || recorded.indexed !== true) {
      throw new Error(`preprod-suite.json mismatch for profile ${spec.key}`);
    }
    return {
      ...inspected,
      preprodIndexed: recorded.indexed,
      preprodStatus: recorded.status,
      preprodTxs: extractTxMap(recorded),
    };
  });

  if (!assetProfiles.every((p) => p.spendPathSeparationVerified)) {
    throw new Error("Asset profile register/spend path separation check failed");
  }

  const hederaValid =
    hedera.topicId === "0.0.11345042" &&
    hedera.hashAlgorithm === "SHA-384" &&
    hedera.hashHexLength === 96 &&
    hedera.verifiedOffLedger === true &&
    hedera.onChainMlDsaVerifier === false &&
    hedera.batchBenchmark?.largeBatchFiles === 4096 &&
    hedera.offlineSiteVerifier?.passedWithWebsiteBlocked === true &&
    /^[0-9a-f]{96}$/.test(hedera.offlineSiteVerifier?.sha384 ?? "");
  if (!hederaValid) throw new Error("Hedera HCS desk evidence validation failed");

  const sftSuite = byProfile.get("sft-et-1");
  const sftTxs = extractTxMap(sftSuite);
  const expressedTermsReceipt = {
    profile: "sft-et-1",
    contract: sftSuite.address,
    chainLiteral: sftSuite.chainLiteral,
    indexed: sftSuite.indexed,
    status: sftSuite.status,
    operations: Object.keys(sftTxs).sort(),
    txs: sftTxs,
  };
  const expressedTerms = {
    ...expressedTermsReceipt,
    receiptSha256: sha256Hex(canonicalJson(expressedTermsReceipt)),
  };

  const regulatoryMapping = {
    nistCnsa20: {
      scope: "transition-readiness-evidence-only",
      hashBasedSpendPathsVerified: true,
      registerEd25519Isolated: true,
      hederaOffLedgerMlDsa65WithSha384: true,
      onChainMlDsaPresent: false,
      zkProofCurveClass: "elliptic-curve zk-SNARK",
      endToEndPostQuantum: false,
    },
    euDora: {
      scope: "deterministic-audit-receipt-evidence",
      tamperEvidentSha256Manifest: true,
      expressedTermsHashBinding: true,
      mirrorOnlyOfflineSiteProof: true,
      testnetOnly: true,
      thirdPartyAuditRequiredBeforeProduction: true,
    },
  };

  const baseBundle = {
    schemaVersion: "qvitrn-pq-compliance-bundle-v1",
    deterministic: true,
    readOnly: true,
    status: "pass",
    claims: {
      networkScope: "midnight-preprod-and-hedera-testnet-only",
      proofSystem: "elliptic-curve zk-SNARK",
      signatureScheme: "Midnight: classical Ed25519 on register + Keccak-256 preimage on spend; Hedera HCS desk: off-ledger ML-DSA-65 + SHA-384 topic commitment",
      mlDsaOnChain: false,
      endToEndPostQuantum: false,
      mainnet: false,
      auditGateRequiredBeforeMainnet: true,
    },
    compliance: {
      preprodSuite: {
        runId: suite.run,
        network: suite.network,
        profilesTotal: suiteProfiles.length,
        profilesPassed,
        evidenceSha256: sha256Hex(readFileSync(suitePath)),
      },
      assetProfiles,
      hederaHcsDesk: {
        ...hedera,
        evidenceSha256: sha256Hex(readFileSync(hederaPath)),
      },
      expressedTerms,
      regulatoryMapping,
    },
  };

  const reportMarkdown = buildComplianceReport(baseBundle);
  const manifest = {
    algorithm: "sha256",
    reportFile: "pq-compliance-report.md",
    reportSha256: sha256Hex(reportMarkdown),
    sources: [
      { file: "evidence/preprod-suite.json", sha256: baseBundle.compliance.preprodSuite.evidenceSha256 },
      { file: "evidence/hedera-hcs-desk.json", sha256: baseBundle.compliance.hederaHcsDesk.evidenceSha256 },
      ...assetProfiles.map((p) => ({ file: p.contractFile, sha256: p.contractSha256 })),
    ],
  };

  const bundleWithoutRootHash = { ...baseBundle, manifest };
  const manifestSha256 = sha256Hex(canonicalJson(bundleWithoutRootHash));
  const finalBundle = { ...bundleWithoutRootHash, manifestSha256 };

  const bundlePath = join(outDir, "pq-compliance-bundle.json");
  const reportPath = join(outDir, "pq-compliance-report.md");

  if (writeFiles) {
    mkdirSync(outDir, { recursive: true });
    writeFileSync(bundlePath, `${JSON.stringify(finalBundle, null, 2)}\n`, "utf8");
    writeFileSync(reportPath, reportMarkdown, "utf8");
  }

  return { bundle: finalBundle, bundlePath, reportPath };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const args = process.argv.slice(2);
  let outDir = DEFAULT_OUT_DIR;
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === "--out-dir" && args[i + 1]) {
      outDir = resolve(args[i + 1]);
      i += 1;
    }
  }
  const { bundle, bundlePath, reportPath } = runGenerateComplianceReceipt({ outDir });
  console.log(
    JSON.stringify(
      {
        status: bundle.status,
        preprodSuiteRunId: bundle.compliance.preprodSuite.runId,
        profilesPassed: `${bundle.compliance.preprodSuite.profilesPassed}/${bundle.compliance.preprodSuite.profilesTotal}`,
        allSpendSeparationsVerified: bundle.compliance.assetProfiles.every((p) => p.spendPathSeparationVerified),
        hederaTopicId: bundle.compliance.hederaHcsDesk.topicId,
        hederaBatchFiles: bundle.compliance.hederaHcsDesk.batchBenchmark.largeBatchFiles,
        expressedTermsReceiptSha256: bundle.compliance.expressedTerms.receiptSha256,
        manifestSha256: bundle.manifestSha256,
        bundlePath,
        reportPath,
      },
      null,
      2
    )
  );
}
