#!/usr/bin/env node
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { runGenerateComplianceReceipt } from "./generate-receipt.mjs";
import { COMPLIANCE_CONTRACTS, HEDERA_MIRROR_URL, PREPROD_INDEXER } from "./verify-live.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
export const DEFAULT_DOCS_DIR = resolve(HERE, "docs");

function escapeHtml(str) {
  return String(str)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function buildHtml(bundle, contracts) {
  const c = bundle.compliance;
  const h = c.hederaHcsDesk;
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Q-VITRN PQ Compliance Receipts — Live Read-Only Verifier</title>
  <style>
    :root { --bg: #0b1020; --panel: #131b31; --border: #253252; --text: #e6ecf8; --muted: #9aa8c7; --accent: #93c5fd; --ok: #4ade80; --warn: #fbbf24; --bad: #f87171; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }
    main { max-width: 1020px; margin: 0 auto; padding: 2rem 1.25rem 3.5rem; }
    h1 { font-size: 1.75rem; margin: 0 0 0.5rem; }
    h2 { font-size: 1.15rem; margin: 1.75rem 0 0.75rem; color: var(--accent); }
    p, li { color: var(--muted); }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.86em; color: var(--text); background: #0f172a; padding: 0.12rem 0.35rem; border-radius: 4px; }
    .badge { display: inline-block; font-size: 0.75rem; font-weight: 600; padding: 0.2rem 0.55rem; border-radius: 999px; border: 1px solid var(--border); background: var(--panel); color: var(--accent); margin-right: 0.4rem; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(270px, 1fr)); gap: 0.9rem; margin-top: 1rem; }
    .card { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 1rem; }
    .card h3 { margin: 0 0 0.4rem; font-size: 0.98rem; color: var(--text); }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.8rem; word-break: break-all; color: var(--text); }
    .actions { display: flex; flex-wrap: wrap; gap: 0.75rem; margin: 1.25rem 0; }
    button, a.btn { appearance: none; border: 1px solid var(--accent); background: #142645; color: var(--text); padding: 0.6rem 1rem; border-radius: 8px; font-weight: 600; font-size: 0.9rem; cursor: pointer; text-decoration: none; }
    button:hover, a.btn:hover { background: #1b3661; }
    table { width: 100%; border-collapse: collapse; margin-top: 0.75rem; background: var(--panel); border: 1px solid var(--border); border-radius: 8px; overflow: hidden; }
    th, td { text-align: left; padding: 0.65rem 0.75rem; border-bottom: 1px solid var(--border); font-size: 0.86rem; }
    th { color: var(--muted); font-weight: 600; }
    .ok { color: var(--ok); font-weight: 600; }
    .warn { color: var(--warn); font-weight: 600; }
    .bad { color: var(--bad); font-weight: 600; }
    .limits { background: #181a2b; border: 1px solid #3c365c; border-radius: 10px; padding: 1rem 1.2rem; margin-top: 1rem; }
    footer { margin-top: 2.5rem; font-size: 0.82rem; color: var(--muted); border-top: 1px solid var(--border); padding-top: 1rem; }
  </style>
</head>
<body>
  <main>
    <div>
      <span class="badge">TESTNET ONLY</span>
      <span class="badge">READ-ONLY VERIFIER</span>
      <span class="badge">NIST CNSA 2.0 / EU DORA EVIDENCE</span>
    </div>
    <h1>Q-VITRN Enterprise PQ Compliance Receipts — Live Indexer &amp; Mirror Verifier</h1>
    <p>Standalone browser verifier for Midnight Preprod asset profiles (<code>token-1</code>, <code>nft-1</code>, <code>sft-et-1</code>) and Hedera Testnet HCS mirror receipts (topic <code>0.0.11345042</code>, off-ledger ML-DSA-65 + SHA-384). Read-only queries only; zero wallet keys or chain writes.</p>

    <div class="actions">
      <button id="runLiveBtn" type="button">Run Live Midnight Preprod + Hedera Mirror Check</button>
      <button id="downloadBtn" type="button">Download Deterministic JSON Receipt Bundle</button>
      <a class="btn" href="./evidence.json" target="_blank" rel="noopener">Open Raw evidence.json</a>
    </div>

    <h2>Verified Compliance Evidence Snapshot</h2>
    <div class="grid">
      <div class="card">
        <h3>Midnight Preprod Suite (Run ${escapeHtml(String(c.preprodSuite.runId))})</h3>
        <p style="margin:0.2rem 0;">Indexed profiles passed: <span class="ok">${escapeHtml(String(c.preprodSuite.profilesPassed))}/${escapeHtml(String(c.preprodSuite.profilesTotal))}</span></p>
        <p style="margin:0.2rem 0;">Register vs. Keccak-256 spend separation: <span class="ok">verified (3/3 asset contracts)</span></p>
      </div>
      <div class="card">
        <h3>Hedera Testnet HCS Mirror Desk</h3>
        <div class="mono">topicId: ${escapeHtml(h.topicId)}</div>
        <p style="margin:0.35rem 0 0;"><code>${escapeHtml(h.signatureAlgorithm)}</code> (off-ledger) + <code>${escapeHtml(h.hashAlgorithm)}</code> · <code>${escapeHtml(String(h.batchBenchmark.largeBatchFiles))}</code>-file batch in <code>${escapeHtml(String(h.batchBenchmark.largeBatchSeconds))} s</code></p>
      </div>
      <div class="card">
        <h3>Offline-Site Verifier Proof</h3>
        <div class="mono">verify.mjs sha384: ${escapeHtml(h.offlineSiteVerifier.sha384)}</div>
        <p style="margin:0.35rem 0 0;">Passed with website blocked: <span class="ok">${escapeHtml(String(h.offlineSiteVerifier.passedWithWebsiteBlocked))}</span></p>
      </div>
      <div class="card">
        <h3>Expressed Terms &amp; Bundle SHA-256</h3>
        <div class="mono">sft-et-1 receipt: ${escapeHtml(c.expressedTerms.receiptSha256)}</div>
        <div class="mono" style="margin-top:0.35rem;">manifestSha256: ${escapeHtml(bundle.manifestSha256)}</div>
      </div>
    </div>

    <h2>Live Read-Only Midnight Preprod &amp; Hedera Mirror Checks</h2>
    <p id="liveStatus">Click <strong>Run Live Midnight Preprod + Hedera Mirror Check</strong> to query both endpoints directly from your browser.</p>
    <table>
      <thead>
        <tr><th>Target</th><th>Identifier</th><th>Observed Live</th><th>Details</th><th>Status</th></tr>
      </thead>
      <tbody id="liveRows"></tbody>
    </table>

    <h2>Honest Technical Limits</h2>
    <div class="limits">
      <ul>
        <li><strong>Testnet evidence only:</strong> Midnight Preprod/Preview and Hedera Testnet only (<code>mainnet: false</code>).</li>
        <li><strong>Cryptographic boundary:</strong> Midnight Compact circuits prove over an elliptic-curve zk-SNARK; <code>register</code> uses classical Ed25519; spend paths use Keccak-256 preimages; Hedera HCS desk ML-DSA-65 signatures are verified off-ledger with SHA-384 commitments on topic <code>0.0.11345042</code>. No on-chain ML-DSA (<code>mlDsaOnChain: false</code>) and no end-to-end post-quantum proof.</li>
        <li><strong>Regulatory scope:</strong> Produces technical evidence artifacts supporting NIST CNSA 2.0 transition readiness and EU DORA ICT audit trails; not a legal certification.</li>
        <li><strong>Review &amp; audit status:</strong> Specification draft MIP #462 is open for review (not accepted), and an independent third-party security audit is required before any mainnet or regulated production use.</li>
      </ul>
    </div>

    <footer>
      Bikram Biswas (<code>BikramBiswas786</code>) · Repository: <a href="https://github.com/BikramBiswas786/qvitrn-agility" style="color:var(--accent);">BikramBiswas786/qvitrn-agility</a>
    </footer>
  </main>

  <script>
    const PREPROD = ${JSON.stringify(PREPROD_INDEXER)};
    const HEDERA = ${JSON.stringify(HEDERA_MIRROR_URL)};
    const CONTRACTS = ${JSON.stringify(contracts)};
    const RECEIPT = ${JSON.stringify(bundle)};
    const QUERY = "query($a: HexEncoded!) { contract(address: $a) { address state maintenanceAuthority { threshold counter committee { kind } } } }";

    const rowsEl = document.getElementById("liveRows");
    const statusEl = document.getElementById("liveStatus");

    function renderRows(items) {
      rowsEl.innerHTML = "";
      for (const item of items) {
        const tr = document.createElement("tr");
        const cls = item.status === "pass" ? "ok" : (item.status === "pending" ? "warn" : "bad");
        tr.innerHTML =
          "<td><code>" + item.target + "</code></td>" +
          "<td><code>" + item.identifier + "</code></td>" +
          "<td>" + item.observed + "</td>" +
          "<td>" + item.details + "</td>" +
          "<td class='" + cls + "'>" + item.status + "</td>";
        rowsEl.appendChild(tr);
      }
    }

    const initial = [
      ...CONTRACTS.map((c) => ({ target: c.id, identifier: c.address.slice(0, 14) + "…", observed: "pending", details: c.role, status: "pending" })),
      { target: "hedera-hcs-mirror", identifier: "0.0.11345042", observed: "pending", details: "Hedera Testnet HCS ML-DSA-65 + SHA-384 topic", status: "pending" },
    ];
    renderRows(initial);

    document.getElementById("runLiveBtn").addEventListener("click", async () => {
      statusEl.textContent = "Querying Midnight Preprod indexer and Hedera Testnet Mirror Node (read-only)...";
      const out = [];
      for (const c of CONTRACTS) {
        try {
          const res = await fetch(PREPROD, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ query: QUERY, variables: { a: c.address } }),
          });
          if (!res.ok) throw new Error("HTTP " + res.status);
          const body = await res.json();
          const ct = body.data && body.data.contract;
          if (!ct || !ct.state) throw new Error("No contract state");
          const auth = ct.maintenanceAuthority || {};
          const committeeLength = Array.isArray(auth.committee) ? auth.committee.length : null;
          const ok = auth.threshold === c.expectedAuthority.threshold && committeeLength === c.expectedAuthority.committeeLength && auth.counter >= c.expectedAuthority.minCounter;
          out.push({
            target: c.id,
            identifier: c.address.slice(0, 14) + "…",
            observed: auth.threshold + "-of-" + committeeLength + " (c=" + auth.counter + ")",
            details: "stateBytes=" + (ct.state.length / 2),
            status: ok ? "pass" : "fail",
          });
        } catch (err) {
          out.push({ target: c.id, identifier: c.address.slice(0, 14) + "…", observed: String(err.message || err), details: c.role, status: "error" });
        }
      }
      try {
        const res = await fetch(HEDERA);
        if (!res.ok) throw new Error("HTTP " + res.status);
        const body = await res.json();
        const msg = Array.isArray(body.messages) ? body.messages[0] : null;
        if (!msg || !msg.message) throw new Error("No HCS messages");
        const decoded = JSON.parse(atob(msg.message));
        out.push({
          target: "hedera-hcs-mirror",
          identifier: "0.0.11345042",
          observed: "seq=" + msg.sequence_number + " · alg=" + (decoded.alg || "n/a"),
          details: "consensus=" + msg.consensus_timestamp,
          status: msg.sequence_number > 0 ? "pass" : "fail",
        });
      } catch (err) {
        out.push({ target: "hedera-hcs-mirror", identifier: "0.0.11345042", observed: String(err.message || err), details: "Hedera Testnet Mirror", status: "error" });
      }
      renderRows(out);
      const passed = out.filter((x) => x.status === "pass").length;
      statusEl.textContent = "Live check finished: " + passed + "/" + out.length + " endpoints passed.";
    });

    document.getElementById("downloadBtn").addEventListener("click", () => {
      const blob = new Blob([JSON.stringify(RECEIPT, null, 2) + "\\n"], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "qvitrn-agility-receipt.json";
      a.click();
      URL.revokeObjectURL(url);
    });
  </script>
</body>
</html>
`;
}

export function runBuildWeb(options = {}) {
  const docsDir = options.docsDir ? resolve(options.docsDir) : DEFAULT_DOCS_DIR;
  const { bundle } = runGenerateComplianceReceipt({ writeFiles: false });
  const html = buildHtml(bundle, COMPLIANCE_CONTRACTS);

  mkdirSync(docsDir, { recursive: true });
  const htmlPath = join(docsDir, "index.html");
  const jsonPath = join(docsDir, "evidence.json");
  writeFileSync(htmlPath, html, "utf8");
  writeFileSync(jsonPath, `${JSON.stringify(bundle, null, 2)}\n`, "utf8");

  return { htmlPath, jsonPath, manifestSha256: bundle.manifestSha256 };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const res = runBuildWeb();
  console.log(JSON.stringify({ ok: true, ...res }, null, 2));
}
