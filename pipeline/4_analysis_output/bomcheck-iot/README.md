# bomcheck-iot: analysis output

This directory holds one complete example run of the harness on OpenWrt 24.10.8 (TP-Link Archer C7 v2), checked
against the SBOM OpenWrt publishes for the target. Regenerate it with:

    BOMCHECK_UPDATE_EXAMPLE=1 sh pipeline/pipeline_harness/bomcheck-iot/run.sh

| File | Contents |
|---|---|
| `report.md` | Human-readable report: a summary, then each finding with its evidence and verification level. |
| `report.json` | Every finding as JSON: class, subject, detail, evidence, severity and verification level. |
| `report.sarif` | SARIF 2.1.0, for code-scanning dashboards. |
| `evidence.sbom.cdx.json`, `evidence.cbom.cdx.json` | CycloneDX 1.6 BOMs generated from the evidence. Each component points to the files that support it. |
| `tamper_proof.md` | The three tampered copies, each checked once trusting the device database and once against the signed reference. |
| `expected-findings.json` | The findings the harness requires. |
